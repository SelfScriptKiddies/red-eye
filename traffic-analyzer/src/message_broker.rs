use anyhow::{Context, Result};
use async_nats::{Client, ConnectOptions};
use futures::{FutureExt, StreamExt};
use log::{error, info, trace};
use prost::Message as _;
use std::collections::{hash_map::RandomState, HashMap, VecDeque};
use std::future::Future;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task;

use crate::batch_flusher::ShardedBatchSender;
use crate::cache::streams::FlowKey;
use crate::cache::Cache;
use crate::configuration::ApplicationConfig;
use crate::db::DB;
use crate::ethernet::{self, parse_packet, PacketInfo};
use crate::metrics;
use crate::process_packet::PacketProcessor;
use crate::wire::{PacketBatch, WireRawPacket};

// One NATS message carries a BATCH of packets (agent batches up to K packets or ~10 ms, whichever first)
// version 4: protobuf contract with batch-level agent attribution (agent_id)
pub const RAW_PACKET_WIRE_VERSION: u32 = 4;

/// One raw packet as consumed downstream, converted from the protobuf
/// type at the decode boundary: (tv_usec, tv_sec, ethernet_frame).
pub type RawPacket = (i64, i64, Vec<u8>);

/// Decoded batch: producing agent identity plus the packets.
pub struct DecodedBatch {
    pub agent_id: String,
    pub packets: Vec<RawPacket>,
}

pub(crate) const SYN_ROUTE_GRACE: Duration = Duration::from_secs(2);

/// Remembers plain SYNs routed before a lane marks the handshake pending, so
/// a trailing ACK in the same batch is not dropped at arrival.
pub(crate) struct RoutedSyns {
    window: Duration,
    seen: HashMap<FlowKey, Instant>,
    order: VecDeque<(Instant, FlowKey)>,
}

impl RoutedSyns {
    pub(crate) fn new(window: Duration) -> Self {
        Self {
            window,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn mark(&mut self, key: &FlowKey, now: Instant) {
        self.seen.insert(key.clone(), now);
        self.order.push_back((now, key.clone()));
        let mut pruned = 0;
        while pruned < 1024 {
            let Some((at, queued)) = self.order.front() else {
                break;
            };
            if now.duration_since(*at) <= self.window {
                break;
            }
            let at = *at;
            let queued = queued.clone();
            self.order.pop_front();
            if self.seen.get(&queued) == Some(&at) {
                self.seen.remove(&queued);
            }
            pruned += 1;
        }
    }

    pub(crate) fn is_recent(&self, key: &FlowKey, now: Instant) -> bool {
        self.seen
            .get(key)
            .is_some_and(|at| now.duration_since(*at) <= self.window)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Decode the versioned batch envelope
fn decode_raw_packet_batch(payload: &[u8]) -> Result<DecodedBatch, String> {
    let batch = PacketBatch::decode(payload).map_err(|e| format!("protobuf decode failed: {e}"))?;
    if batch.version != RAW_PACKET_WIRE_VERSION {
        return Err(format!(
            "unknown raw-packet wire version {} (expected {}) — analyzer/agent skew?",
            batch.version, RAW_PACKET_WIRE_VERSION
        ));
    }
    Ok(DecodedBatch {
        agent_id: batch.agent_id,
        packets: batch
            .packets
            .into_iter()
            .map(|p: WireRawPacket| (p.tv_usec as i64, p.tv_sec as i64, p.ethernet_frame))
            .collect(),
    })
}

pub async fn create_consumer(config: &ApplicationConfig) -> Result<Client> {
    let host = config.nats_host.clone();
    let client = ConnectOptions::with_user_and_password(
        config.nats_login.clone(),
        config.nats_password.clone(),
    )
    .connect(&host)
    .await
    .with_context(|| format!("Error connecting to NATS: {}", &host))?;

    Ok(client)
}

async fn run_packet_worker<T, F: Future<Output = std::io::Result<()>>>(
    mut receiver: mpsc::Receiver<T>,
    mut process: impl FnMut(T) -> F,
) {
    while let Some(packet) = receiver.recv().await {
        // A fault belongs to this packet. Preserve the queued work and keep
        // the subscriber running when a decoder or filter unwinds.
        match AssertUnwindSafe(async { process(packet).await })
            .catch_unwind()
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => error!("Error processing packet: {}", e),
            Err(_) => error!("Packet processing panicked; continuing with the next packet"),
        }
    }
}

pub(crate) enum Routed {
    Queued,
    Dropped,
}

pub(crate) fn route_lane<T>(
    lane: &mpsc::Sender<T>,
    item: T,
) -> Result<Routed, mpsc::error::TrySendError<T>> {
    use mpsc::error::TrySendError;
    match lane.try_send(item) {
        Ok(()) => Ok(Routed::Queued),
        Err(TrySendError::Full(_)) => Ok(Routed::Dropped),
        Err(e @ TrySendError::Closed(_)) => Err(e),
    }
}

pub(crate) fn needs_lane(packet: &PacketInfo, pending: bool, recent: bool) -> bool {
    !ethernet::tcp_is_pure_ack(packet) || pending || recent
}

pub async fn consume_raw_packets(
    client: Client,
    cache: Arc<Cache>,
    config: Arc<ApplicationConfig>,
    db: DB,
    batch_tx: Arc<ShardedBatchSender>,
    retention: Arc<crate::retention::RetentionTracker>,
) -> Result<()> {
    let subject = config.nats_raw_packets_topic.clone();

    let mut subscriber = client.subscribe(subject.clone()).await?;
    info!("Starting to consume packets from topic {}", &subject);

    let concurrency = config.analyzer_concurrency.max(1);
    // A lane keeps at most 65 permits: 64 queued and the one its worker holds.
    // The global count still backpressures NATS when every lane stalls.
    const LANE_CAPACITY: usize = 64;
    let packet_processor = Arc::new(PacketProcessor::new(
        cache.clone(),
        config,
        db,
        batch_tx,
        retention,
    ));
    let semaphore = Arc::new(Semaphore::new(concurrency));

    // Route in broker order before spawning any per-flow work. The permit
    // bounds all queued and running packets across the workers together.
    let hash_builder = RandomState::new();
    let mut lanes = Vec::with_capacity(concurrency);
    let mut workers = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let (sender, receiver) =
            mpsc::channel::<(PacketInfo, FlowKey, IpAddr, OwnedSemaphorePermit)>(LANE_CAPACITY);
        lanes.push(sender);
        let processor = packet_processor.clone();
        workers.push(task::spawn(async move {
            let processor = &*processor;
            run_packet_worker(receiver, |item| async move {
                let (packet, key, machine_ip, _permit) = item;
                processor
                    .process_flow_packet(packet, &key, machine_ip)
                    .await
            })
            .await;
        }));
    }

    let mut routed_syns = RoutedSyns::new(SYN_ROUTE_GRACE);
    while let Some(message) = subscriber.next().await {
        let payload = &message.payload;

        // Unpack the versioned batch envelope
        // Malformed or skewed messages error and drop one batch.
        let batch: DecodedBatch = match decode_raw_packet_batch(payload) {
            Ok(p) => p,
            Err(e) => {
                error!(
                    "Error decoding packet batch ({} bytes): {}",
                    payload.len(),
                    e
                );
                continue;
            }
        };

        // Per-agent machine IP: direction detection depends on it, so a
        // batch from an unknown agent is dropped and counted rather than
        // misattributed through any global default.
        let machine_ip: IpAddr = match cache.agent_machine_ip(&batch.agent_id) {
            Some(ip) => ip,
            None => {
                let dropped = metrics::UNKNOWN_AGENT_DROPS
                    .fetch_add(batch.packets.len() as u64, Ordering::Relaxed)
                    + 1;
                let agent_id = batch.agent_id.clone();
                metrics::rate_limited_log("unknown-agent", dropped, || {
                    format!(
                        "dropping packets from unregistered agent '{}': waiting for its configuration snapshot",
                        agent_id
                    )
                });
                continue;
            }
        };

        trace!(
            "Decoded batch of {} packets ({} bytes) from agent '{}'",
            batch.packets.len(),
            payload.len(),
            batch.agent_id
        );

        let agent_id: Arc<str> = batch.agent_id.into();
        for raw in batch.packets {
            trace!(
                "Processing packet of size {} bytes: {:?}",
                raw.2.len(),
                raw.2
            );
            let packet = match catch_unwind(|| parse_packet((raw.0 as u64, raw.1 as u64), raw.2)) {
                Ok(Some(packet)) => packet,
                Ok(None) => continue,
                Err(_) => {
                    error!("Packet parsing panicked; continuing with the next packet");
                    continue;
                }
            };
            let key = FlowKey::new(&packet, agent_id.clone());
            // A payload-less ACK is admitted only for a pending handshake or
            // a flow whose SYN was routed inside the grace window.
            if ethernet::tcp_is_pure_ack(&packet)
                && !needs_lane(
                    &packet,
                    cache.streams.is_pending(&key),
                    routed_syns.is_recent(&key, Instant::now()),
                )
            {
                continue;
            }
            if ethernet::tcp_is_new_connection_syn(packet.tcp_flags) {
                routed_syns.mark(&key, Instant::now());
            }
            let lane = hash_builder.hash_one(&key) as usize % lanes.len();
            let permit = semaphore.clone().acquire_owned().await?;
            let overflow_key = key.clone();
            match route_lane(&lanes[lane], (packet, key, machine_ip, permit)) {
                Ok(Routed::Queued) => {}
                Ok(Routed::Dropped) => {
                    let dropped =
                        metrics::TCP_LANE_OVERFLOW_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                    metrics::rate_limited_log("lane-overflow", dropped, || {
                        format!(
                            "lane queue full, dropped packet for {}",
                            overflow_key.describe()
                        )
                    });
                }
                Err(_) => return Err(anyhow::anyhow!("packet worker stopped")),
            }
        }
    }

    drop(lanes);
    for worker in workers {
        worker.await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_lane_sheds_a_full_lane() {
        let (tx, rx) = mpsc::channel(1);
        assert!(matches!(route_lane(&tx, 1), Ok(Routed::Queued)));
        assert!(matches!(route_lane(&tx, 2), Ok(Routed::Dropped)));
        drop(rx);
        assert!(route_lane(&tx, 3).is_err());
    }

    fn packet(flags: u8, payload: Vec<u8>) -> PacketInfo {
        PacketInfo {
            payload,
            timestamp_seconds: 0,
            timestamp_microseconds: 0,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: 41000,
            dst_ip: "192.0.2.2".parse().unwrap(),
            dst_port: 80,
            protocol: crate::ethernet::Protocol::TCP,
            ip_version: crate::ethernet::IpVersion::IPv4,
            stream_id: None,
            tcp_flags: flags,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            ttl: 64,
        }
    }

    #[test]
    fn needs_lane_admits_a_pure_ack_only_for_a_pending_or_recent_flow() {
        let ack = packet(0x10, Vec::new());
        assert!(!needs_lane(&ack, false, false));
        assert!(needs_lane(&ack, true, false));
        assert!(needs_lane(&ack, false, true));

        let data = packet(0x10, vec![1]);
        for (pending, recent) in [(false, false), (true, false), (false, true)] {
            assert!(needs_lane(&data, pending, recent));
        }
    }

    #[test]
    fn a_full_lane_sheds_while_another_lane_keeps_receiving() {
        let (one, _one_rx) = mpsc::channel(2);
        let (two, _two_rx) = mpsc::channel(2);
        assert!(matches!(route_lane(&one, 1), Ok(Routed::Queued)));
        assert!(matches!(route_lane(&one, 2), Ok(Routed::Queued)));
        assert!(matches!(route_lane(&one, 3), Ok(Routed::Dropped)));
        assert!(matches!(route_lane(&two, 4), Ok(Routed::Queued)));
    }

    #[tokio::test]
    async fn a_dropped_routing_gives_its_permit_back() {
        let semaphore = Arc::new(Semaphore::new(1));
        let (tx, _rx) = mpsc::channel::<(u8, Option<OwnedSemaphorePermit>)>(1);
        assert!(matches!(route_lane(&tx, (0, None)), Ok(Routed::Queued)));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        assert!(matches!(
            route_lane(&tx, (1, Some(permit))),
            Ok(Routed::Dropped)
        ));
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[test]
    fn mark_prunes_at_most_1024_expired_keys() {
        let mut routed = RoutedSyns::new(Duration::from_secs(2));
        let t0 = Instant::now();
        for port in 42000..44000u16 {
            routed.mark(&flow(port), t0);
        }
        assert_eq!(routed.len(), 2000);
        routed.mark(&flow(44000), t0 + Duration::from_secs(3));
        assert_eq!(routed.len(), 2001 - 1024);
    }

    #[tokio::test]
    async fn worker_preserves_fifo_across_a_failed_item() {
        let (tx, rx) = mpsc::channel(4);
        for value in 0..4 {
            tx.send(value).await.unwrap();
        }
        drop(tx);
        let finished = std::sync::Mutex::new(Vec::new());
        let ready = tokio::sync::Notify::new();
        let release = tokio::sync::Notify::new();
        let (seen, waiting, gate) = (&finished, &ready, &release);
        let lane = run_packet_worker(rx, |value| async move {
            if value == 0 {
                waiting.notify_one();
                gate.notified().await;
            }
            match value {
                1 => panic!("simulated processing failure"),
                2 => return Err(std::io::Error::other("simulated error")),
                _ => seen.lock().unwrap().push(value),
            }
            Ok(())
        });
        let (other_tx, other_rx) = mpsc::channel(1);
        other_tx.send(()).await.unwrap();
        drop(other_tx);
        let other_lane = run_packet_worker(other_rx, |()| async {
            ready.notified().await;
            release.notify_one();
            Ok(())
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(lane, other_lane);
        })
        .await
        .unwrap();
        assert_eq!(finished.into_inner().unwrap(), [0, 3]);
    }

    fn batch_bytes(version: u32, packets: Vec<WireRawPacket>) -> Vec<u8> {
        PacketBatch {
            version,
            agent_id: "agent-a".into(),
            packets,
        }
        .encode_to_vec()
    }

    #[test]
    fn decode_roundtrips_what_the_agent_encodes() {
        let wire_packets = vec![
            WireRawPacket {
                tv_sec: 1_700_000_000,
                tv_usec: 111_111,
                ethernet_frame: vec![0x01, 0x02, 0x03, 0xff],
            },
            WireRawPacket {
                tv_sec: 1_700_000_001,
                tv_usec: 0,
                ethernet_frame: vec![],
            },
        ];
        let bytes = batch_bytes(RAW_PACKET_WIRE_VERSION, wire_packets);

        let decoded = decode_raw_packet_batch(&bytes).unwrap();
        assert_eq!(decoded.agent_id, "agent-a");
        assert_eq!(
            decoded.packets,
            vec![
                (111_111, 1_700_000_000, vec![0x01, 0x02, 0x03, 0xff]),
                (0, 1_700_000_001, vec![]),
            ]
        );
    }

    #[test]
    fn wrong_version_is_a_clean_error() {
        // A version-2 bincode-era producer (or an empty proto3 payload,
        // which decodes as version 0) must be rejected by the version gate.
        assert!(decode_raw_packet_batch(&batch_bytes(2, vec![])).is_err());
        assert!(decode_raw_packet_batch(&[]).is_err());
    }

    #[test]
    fn garbage_and_lying_lengths_error_instead_of_allocating() {
        // Random garbage (the first bytes of the outdated bincode format that caused the 10.10.2026 crash loop).
        assert!(decode_raw_packet_batch(&[0xfc, 0x28, 0x5c, 0x22, 0x06, 0x00]).is_err());

        // A lying frame length: field 2 (packets, length-delimited) declares ~34 GB.
        // prost validates the length against the bytes that remain and return error - no oversized allocation is attempted.
        let mut lie = batch_bytes(RAW_PACKET_WIRE_VERSION, vec![]);
        lie.extend_from_slice(&[0x12, 0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert!(decode_raw_packet_batch(&lie).is_err());
    }

    fn flow(port: u16) -> FlowKey {
        let packet = PacketInfo {
            payload: Vec::new(),
            timestamp_seconds: 0,
            timestamp_microseconds: 0,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: port,
            dst_ip: "192.0.2.2".parse().unwrap(),
            dst_port: 80,
            protocol: crate::ethernet::Protocol::TCP,
            ip_version: crate::ethernet::IpVersion::IPv4,
            stream_id: None,
            tcp_flags: 0,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            ttl: 64,
        };
        FlowKey::new(&packet, Arc::from("a"))
    }

    #[test]
    fn a_routed_syn_keeps_its_ack_allowed_for_the_grace_window() {
        let mut routed = RoutedSyns::new(SYN_ROUTE_GRACE);
        let t0 = Instant::now();
        let key = flow(41000);
        routed.mark(&key, t0);

        assert!(routed.is_recent(&key, t0 + Duration::from_secs(1)));
        assert!(!routed.is_recent(&key, t0 + Duration::from_secs(3)));
        assert!(!routed.is_recent(&flow(41001), t0));
    }

    #[test]
    fn routed_syns_forget_entries_past_the_window() {
        let mut routed = RoutedSyns::new(SYN_ROUTE_GRACE);
        let t0 = Instant::now();
        let a = flow(41000);
        routed.mark(&a, t0);
        assert!(!routed.is_empty());
        routed.mark(&flow(41001), t0 + Duration::from_secs(3));

        assert_eq!(routed.len(), 1);
    }

    #[test]
    fn a_remarked_syn_survives_the_pruning_of_its_older_slot() {
        let mut routed = RoutedSyns::new(SYN_ROUTE_GRACE);
        let t0 = Instant::now();
        let a = flow(41000);
        routed.mark(&a, t0);
        routed.mark(&a, t0 + Duration::from_secs(1));
        routed.mark(&flow(41001), t0 + Duration::from_secs(3));

        assert_eq!(routed.len(), 2);
        assert!(routed.is_recent(&a, t0 + Duration::from_secs(3)));
    }
}
