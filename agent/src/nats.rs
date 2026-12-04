use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_nats::{Client, ConnectOptions};
use log::{error, warn};
use prost::Message as _;
use tokio::sync::mpsc;

use crate::config::AgentConfig;
use crate::wire::{PacketBatch, WireRawPacket};

// WIRE FORMAT - agent → analyzer, raw packets topic (protobuf):
//   proto/wire.proto (top level of the repo, symlinked into this crate
//   as ./proto): PacketBatch { version, agent_id, repeated RawPacket packets }.
// One NATS message carries a BATCH of packets: up to `nats_batch_size`
// packets or `nats_batch_interval_ms` (whichever first); single packets
// travel as one-element batches. The decoder lives in
// traffic-analyzer/src/message_broker.rs and MUST mirror this constant
// and the schema.
pub const RAW_PACKET_WIRE_VERSION: u32 = 4;

/// One raw packet queued format: (tv_usec, tv_sec, frame).
pub type RawPacket = (i64, i64, Vec<u8>);

/// Capacity of the batching queue inside the NATS client. Bounded so a
/// stalled/slow broker degrades into counted packet drops, never into a
/// blocked capture pipeline (the sniffer's own queue sits in front of
/// this one and keeps the same guarantee for the capture thread itself).
const PACKET_QUEUE_CAPACITY: usize = 4096;

#[derive(Clone)]
pub struct NatsClient {
    client: Client,
    pub raw_packets_topic: String,
    pub agent_id: String,
    packet_tx: mpsc::Sender<RawPacket>,
    batch_drops: Arc<AtomicU64>,
}

impl NatsClient {
    pub async fn connect(config: &AgentConfig, agent_id: &str) -> anyhow::Result<Self> {
        let client = connect_options(config)?.connect(&config.nats_host).await?;

        let (packet_tx, packet_rx) = mpsc::channel::<RawPacket>(PACKET_QUEUE_CAPACITY);
        let batch_drops = Arc::new(AtomicU64::new(0));
        let agent_id = agent_id.to_string();
        tokio::spawn(run_packet_batcher(
            client.clone(),
            config.nats_raw_packets_topic.clone(),
            agent_id.clone(),
            packet_rx,
            config.nats_batch_size,
            config.nats_batch_interval_ms,
            batch_drops.clone(),
        ));

        Ok(Self {
            client,
            raw_packets_topic: config.nats_raw_packets_topic.clone(),
            agent_id,
            packet_tx,
            batch_drops,
        })
    }

    pub fn inner(&self) -> &Client {
        &self.client
    }

    /// Packets lost in the batcher: queue full (broker slow or down) or a
    /// failed publish. Losing packets is acceptable; blocking capture is not.
    pub fn batch_queue_drops(&self) -> u64 {
        self.batch_drops.load(Ordering::Relaxed)
    }

    /// Queue one raw packet for batched publishing. Never blocks: a full
    /// queue drops the packet with a counter (warn every 1000th drop).
    /// Sync on purpose — callers are packet-forwarding loops that must not
    /// await a broker.
    pub fn send_packet(&self, packet: RawPacket) {
        queue_packet(&self.packet_tx, &self.batch_drops, packet);
    }

    pub async fn send_heartbeat(&self, status_json: Vec<u8>) {
        let topic = format!("agent_status.{}", self.agent_id);
        if let Err(e) = self.client.publish(topic, status_json.into()).await {
            error!("Failed to send heartbeat: {}", e);
        }
    }

    /// Publish a Docker containers listing reply (DockerListContainers
    /// command handler) — same pattern as the heartbeat topic.
    pub async fn send_docker_containers(&self, status_json: Vec<u8>) {
        let topic = format!("agent_docker.{}", self.agent_id);
        if let Err(e) = self.client.publish(topic, status_json.into()).await {
            error!("Failed to send docker containers: {}", e);
        }
    }

    pub async fn subscribe_commands(&self) -> anyhow::Result<async_nats::Subscriber> {
        let topic = format!("agent_commands.{}", self.agent_id);
        let sub = self.client.subscribe(topic).await?;
        Ok(sub)
    }
}

/// Empty or unset nats_ca_file means the bundled roots only.
fn ca_root_path(config: &AgentConfig) -> Option<PathBuf> {
    let trimmed = config.nats_ca_file.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

/// A `tls://` or `tlsfirst://` host needs the ClientHello before any INFO:
/// behind the nginx stream edge the TLS listener is implicit and waits for us.
fn is_tls_host(url: &str) -> bool {
    match url.split_once("://") {
        Some((scheme, _)) => {
            scheme.eq_ignore_ascii_case("tls") || scheme.eq_ignore_ascii_case("tlsfirst")
        }
        None => false,
    }
}

/// Credentials plus the optional CA root; every agent connect goes through
/// this so TLS setup cannot drift between call sites.
fn connect_options(config: &AgentConfig) -> anyhow::Result<ConnectOptions> {
    let options = ConnectOptions::with_user_and_password(
        config.nats_login.clone(),
        config.nats_password.clone(),
    );
    let options = if is_tls_host(&config.nats_host) {
        options.tls_first()
    } else {
        options
    };
    let Some(path) = ca_root_path(config) else {
        return Ok(options);
    };
    // Fail here naming the path: async-nats would surface a missing file
    // only as an inner io error at connect time.
    let meta = std::fs::metadata(&path)
        .map_err(|e| anyhow::anyhow!("NATS CA file {} is unreadable: {}", path.display(), e))?;
    if !meta.is_file() {
        anyhow::bail!("NATS CA file {} is not a regular file", path.display());
    }
    Ok(options.add_root_certificates(path))
}

/// Packets lost in the batcher (queue full or a failed publish loses the
/// whole batch); the heartbeat reports the total as batcher_queue_drops.
fn note_batch_loss(drops: &AtomicU64, packets: usize) -> u64 {
    drops.fetch_add(packets as u64, Ordering::Relaxed) + packets as u64
}

/// Never-blocking enqueue with counting: a full queue is a counted drop, a
/// gone batcher is an error (the pipeline is dying anyway), not a drop.
fn queue_packet(tx: &mpsc::Sender<RawPacket>, drops: &AtomicU64, packet: RawPacket) {
    match tx.try_send(packet) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            let dropped = note_batch_loss(drops, 1);
            if dropped.is_multiple_of(1000) {
                warn!(
                    "NATS packet batching queue full, packets dropped so far: {}",
                    dropped
                );
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            error!("Packet batcher task is gone, dropping packet");
        }
    }
}

/// Encode the versioned batch envelope (see RAW_PACKET_WIRE_VERSION).
/// `agent_id` is the batch-level attribution the analyzer resolves the
/// per-agent machine IP from. Public for tests; the wire contract is
/// mirrored in the analyzer.
pub fn encode_packet_batch(agent_id: &str, packets: Vec<RawPacket>) -> anyhow::Result<Vec<u8>> {
    let batch = PacketBatch {
        version: RAW_PACKET_WIRE_VERSION,
        agent_id: agent_id.to_string(),
        packets: packets
            .into_iter()
            .map(|(tv_usec, tv_sec, ethernet_frame)| WireRawPacket {
                tv_sec: tv_sec as u64,
                tv_usec: tv_usec as u32,
                ethernet_frame,
            })
            .collect(),
    };
    Ok(batch.encode_to_vec())
}

/// The batcher: collects packets and publishes one NATS message per batch
/// (K packets or `interval_ms`, whichever first). Publishing inside this
/// task is the only place the pipeline ever awaits the broker — backpressure
/// surfaces as a filling queue and counted drops upstream.
async fn run_packet_batcher(
    client: Client,
    topic: String,
    agent_id: String,
    mut rx: mpsc::Receiver<RawPacket>,
    max_batch: usize,
    interval_ms: u64,
    drops: Arc<AtomicU64>,
) {
    let max_batch = max_batch.max(1);
    // interval (NOT sleep-in-select): a sleep would be recreated on every
    // loop iteration, so steady drip traffic below `max_batch` would keep
    // resetting it and partial batches would sit far longer than
    // `interval_ms`. interval() ticks on a fixed schedule regardless of
    // recv activity.
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_millis(interval_ms.max(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await; // first tick fires immediately — consume it
    let mut buffer: Vec<RawPacket> = Vec::with_capacity(max_batch);

    loop {
        tokio::select! {
            biased;
            maybe = rx.recv() => {
                match maybe {
                    Some(pkt) => {
                        buffer.push(pkt);
                        if buffer.len() >= max_batch {
                            publish_batch(&client, &topic, &agent_id, &mut buffer, &drops).await;
                        }
                    }
                    None => {
                        // Queue closed (client dropped) — flush and exit.
                        publish_batch(&client, &topic, &agent_id, &mut buffer, &drops).await;
                        return;
                    }
                }
            }
            _ = ticker.tick() => {
                publish_batch(&client, &topic, &agent_id, &mut buffer, &drops).await;
            }
        }
    }
}

async fn publish_batch(
    client: &Client,
    topic: &str,
    agent_id: &str,
    buffer: &mut Vec<RawPacket>,
    drops: &Arc<AtomicU64>,
) {
    if buffer.is_empty() {
        return;
    }
    let count = buffer.len();
    // std::mem::take leaves an (empty) Vec behind so the caller's buffer is
    // reusable even on the error path.
    let payload = match encode_packet_batch(agent_id, std::mem::take(buffer)) {
        Ok(p) => p,
        Err(e) => {
            // Encode of a Vec of tuples cannot realistically fail; if it
            // does, count the loss and move on (degradation, not crash).
            error!("Failed to encode packet batch ({} packets): {}", count, e);
            note_batch_loss(drops, count);
            return;
        }
    };
    if let Err(e) = client.publish(topic.to_string(), payload.into()).await {
        // A failed publish loses the whole batch: count it, not just log it.
        note_batch_loss(drops, count);
        error!(
            "Failed to send packet batch ({} packets) to NATS: {}",
            count, e
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use futures::StreamExt;

    #[test]
    fn envelope_roundtrip_matches_analyzer_decoder_shape() {
        // Encode-decode chain
        let packets: Vec<RawPacket> = vec![
            (111_111i64, 1_700_000_000i64, vec![0x00, 0x01, 0xFF, 0x0a]),
            (222_222i64, 1_700_000_001i64, vec![]),
        ];
        let bytes = encode_packet_batch("batcher-test", packets.clone()).unwrap();

        let batch = PacketBatch::decode(bytes.as_slice()).unwrap();
        assert_eq!(batch.version, RAW_PACKET_WIRE_VERSION);
        let decoded: Vec<RawPacket> = batch
            .packets
            .into_iter()
            .map(|p| (p.tv_usec as i64, p.tv_sec as i64, p.ethernet_frame))
            .collect();
        assert_eq!(decoded, packets);
        // Version must match the analyzer's constant
        assert_eq!(RAW_PACKET_WIRE_VERSION, 4);
    }

    #[test]
    fn single_packet_is_a_one_element_envelope() {
        let bytes = encode_packet_batch("batcher-test", vec![(1i64, 2i64, vec![9u8])]).unwrap();
        let batch = PacketBatch::decode(bytes.as_slice()).unwrap();
        assert_eq!(batch.version, RAW_PACKET_WIRE_VERSION);
        assert_eq!(batch.packets.len(), 1);
        assert_eq!(batch.packets[0].tv_usec, 1);
        assert_eq!(batch.packets[0].tv_sec, 2);
        assert_eq!(batch.packets[0].ethernet_frame, vec![9]);
    }

    #[test]
    fn nats_ca_file_empty_means_no_extra_roots() {
        let config = AgentConfig::parse_from(["red-eye-agent", "--nats-ca-file", ""]);
        assert_eq!(config.nats_ca_file, "");
        assert!(ca_root_path(&config).is_none());
        assert!(connect_options(&config).is_ok());
    }

    #[test]
    fn nats_ca_file_set_adds_the_file_as_root() {
        let dir =
            std::env::temp_dir().join(format!("red-eye-agent-ca-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("stand-ca.pem");
        // Invented PEM: the options builder stores the path only; a bad
        // certificate would surface at handshake time, not here.
        std::fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let config =
            AgentConfig::parse_from(["red-eye-agent", "--nats-ca-file", ca.to_str().unwrap()]);
        assert_eq!(ca_root_path(&config).as_deref(), Some(ca.as_path()));
        assert!(connect_options(&config).is_ok());

        let missing = dir.join("no-such-ca.pem");
        let config =
            AgentConfig::parse_from(["red-eye-agent", "--nats-ca-file", missing.to_str().unwrap()]);
        let err = connect_options(&config).unwrap_err().to_string();
        assert!(
            err.contains(missing.to_str().unwrap()),
            "error must name the path: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(non_snake_case)] // the name is specified by the spec verbatim
    fn nats_host_tls_scheme_is_kept_asIs() {
        let config = AgentConfig::parse_from([
            "red-eye-agent",
            "--nats-host",
            "tls://nats.example:4222",
            "--nats-ca-file",
            "",
        ]);
        // The scheme is async-nats' business: the agent must not strip or
        // rewrite it on the way to connect().
        assert_eq!(config.nats_host, "tls://nats.example:4222");
        assert!(connect_options(&config).is_ok());
    }

    /// `tls://` (and `tlsfirst://`) must flip async-nats into tls-first
    /// mode; the flag is pub(crate) so Debug output is the only window.
    #[test]
    fn tls_host_connects_tls_first() {
        assert!(is_tls_host("tls://nats.example:4222"));
        assert!(is_tls_host("tlsfirst://nats.example:4222"));
        let config =
            AgentConfig::parse_from(["red-eye-agent", "--nats-host", "tls://nats.example:4222"]);
        let debug = format!("{:?}", connect_options(&config).unwrap());
        assert!(
            debug.contains(r#""tls_first": true"#),
            "tls_first must be on for a tls host: {debug}"
        );
    }

    #[test]
    fn plaintext_host_does_not() {
        for url in ["nats://nats.example:4222", "nats.example:4222"] {
            assert!(!is_tls_host(url));
            let config = AgentConfig::parse_from(["red-eye-agent", "--nats-host", url]);
            let debug = format!("{:?}", connect_options(&config).unwrap());
            assert!(
                debug.contains(r#""tls_first": false"#),
                "tls_first must stay off for {url}: {debug}"
            );
        }
    }

    /// Batch losses are counted in packets, not events: a failed publish of
    /// a 32-packet batch costs 32, a full-queue drop costs 1.
    #[test]
    fn batch_loss_counter_sums_packets_not_events() {
        let drops = AtomicU64::new(0);
        assert_eq!(note_batch_loss(&drops, 1), 1);
        assert_eq!(note_batch_loss(&drops, 32), 33);
        assert_eq!(drops.load(Ordering::Relaxed), 33);
    }

    /// The fake-channel pattern for send_packet: a full queue is a counted
    /// drop, a closed queue (batcher gone) is an error and not a drop.
    #[test]
    fn full_queue_drops_are_counted_and_closed_are_not() {
        let (tx, mut rx) = mpsc::channel::<RawPacket>(1);
        let drops = Arc::new(AtomicU64::new(0));

        queue_packet(&tx, &drops, (1, 0, vec![1]));
        assert_eq!(drops.load(Ordering::Relaxed), 0, "queued, not dropped");
        queue_packet(&tx, &drops, (2, 0, vec![2]));
        queue_packet(&tx, &drops, (3, 0, vec![3]));
        assert_eq!(drops.load(Ordering::Relaxed), 2, "both full-queue hits");

        assert_eq!(rx.try_recv().unwrap(), (1, 0, vec![1]));
        drop(rx);
        queue_packet(&tx, &drops, (4, 0, vec![4]));
        assert_eq!(
            drops.load(Ordering::Relaxed),
            2,
            "a closed queue is an error, not a drop"
        );
    }

    /// Live measurement: 50k packets through the scratch broker, one
    /// message per packet vs batched (K=32) — messages/s and wire bytes.
    /// Run with:
    /// `NATS_TEST_URL=nats://127.0.0.1:4433 cargo test -p red-eye-agent nats_batching -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "requires a scratch NATS broker (NATS_TEST_URL, default nats://127.0.0.1:4222)"]
    async fn nats_batching_50k_single_vs_batched_live() {
        let url = std::env::var("NATS_TEST_URL").unwrap_or_else(|_| "nats://127.0.0.1:4222".into());
        let client = async_nats::connect(&url)
            .await
            .expect("scratch NATS reachable");
        let topic = format!("bench-raw-{}", std::process::id());
        let mut sub = client.subscribe(topic.clone()).await.unwrap();

        let make_packets = |n: usize| -> Vec<RawPacket> {
            (0..n)
                .map(|i| (i as i64, 1_700_000_000 + (i as i64 / 1000), vec![0xAB; 200]))
                .collect()
        };

        // Leg 1: one NATS message per packet (the pre-batching wire shape:
        // an envelope of exactly one packet, so both legs pay the same
        // envelope cost and the delta isolates message rate).
        let packets = make_packets(50_000);
        let t0 = std::time::Instant::now();
        for p in &packets {
            let msg = encode_packet_batch("batcher-test", vec![p.clone()]).unwrap();
            client.publish(topic.clone(), msg.into()).await.unwrap();
        }
        let mut received = 0usize;
        let mut wire_bytes = 0usize;
        while received < 50_000 {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(10), sub.next())
                .await
                .expect("timed out waiting for messages")
                .expect("subscriber alive");
            received += 1;
            wire_bytes += msg.payload.len();
        }
        let single_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Leg 2: batched, K=32 (what run_packet_batcher publishes).
        const K: usize = 32;
        let t0 = std::time::Instant::now();
        for chunk in packets.chunks(K) {
            let msg = encode_packet_batch("batcher-test", chunk.to_vec()).unwrap();
            client.publish(topic.clone(), msg.into()).await.unwrap();
        }
        let mut received_batches = 0usize;
        let mut batched_wire_bytes = 0usize;
        let expected_batches = 50_000usize.div_ceil(K);
        while received_batches < expected_batches {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(10), sub.next())
                .await
                .expect("timed out waiting for batches")
                .expect("subscriber alive");
            received_batches += 1;
            batched_wire_bytes += msg.payload.len();
        }
        let batched_ms = t0.elapsed().as_secs_f64() * 1000.0;

        eprintln!(
            "BENCH nats 50k packets (200 B payload each):\n  single-msg : {:8.1} ms total, {:8.0} msgs/s, {:7.2} MB wire\n  batched K={} : {:8.1} ms total, {:8.0} msgs/s, {:7.2} MB wire  (msg rate reduced {}x)",
            single_ms, 50_000.0 / (single_ms / 1000.0), wire_bytes as f64 / 1e6,
            K, batched_ms, expected_batches as f64 / (batched_ms / 1000.0), batched_wire_bytes as f64 / 1e6,
            32,
        );
    }

    /// Live: a partial batch (below K) must be flushed by the INTERVAL
    /// timer, not wait for more packets — guards the interval-vs-sleep
    /// distinction in run_packet_batcher.
    #[tokio::test]
    #[ignore = "requires a scratch NATS broker (NATS_TEST_URL, default nats://127.0.0.1:4222)"]
    async fn nats_partial_batch_flushes_on_timer_live() {
        use futures::StreamExt;

        let url = std::env::var("NATS_TEST_URL").unwrap_or_else(|_| "nats://127.0.0.1:4222".into());
        let config = AgentConfig::parse_from([
            "red-eye-agent",
            "--nats-host",
            &url,
            "--nats-batch-size",
            "32",
            "--nats-batch-interval-ms",
            "10",
        ]);
        let nats = NatsClient::connect(&config, "batcher-test").await.unwrap();
        let mut sub = nats
            .inner()
            .subscribe(config.nats_raw_packets_topic.clone())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // 3 packets (< K=32): must arrive as ONE batch within a few ticks.
        for i in 0..3i64 {
            nats.send_packet((i, 1_700_000_000, vec![0xCD; 64]));
        }
        let t0 = std::time::Instant::now();
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), sub.next())
            .await
            .expect("partial batch must flush on the interval timer, not stall")
            .expect("subscriber alive");
        let elapsed = t0.elapsed();

        let batch = PacketBatch::decode(msg.payload.as_ref()).unwrap();
        assert_eq!(batch.version, RAW_PACKET_WIRE_VERSION);
        assert_eq!(
            batch.packets.len(),
            3,
            "all three packets in the timed batch"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "flushed by timer quickly, took {:?}",
            elapsed
        );
        assert_eq!(nats.batch_queue_drops(), 0, "no drops in this scenario");
    }
}
