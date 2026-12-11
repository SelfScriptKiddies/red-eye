use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use log::{debug, error, info, trace, warn};
use pnet::datalink::{self, Channel, Config as DatalinkConfig};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocol;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;
use pnet::packet::vlan::VlanPacket;
use pnet::packet::Packet;
use tokio::sync::mpsc::error as mpsc_timeout;

use crate::nats::NatsClient;
use crate::updates::{ExcludedPortsCache, PortsCache, SharedConfig, TransportProto};

/// Shared sniffer health, reported via heartbeat.
#[derive(Debug, Default)]
pub struct SnifferHealth {
    /// Whether the sniffer capture thread is currently running.
    active: AtomicBool,
    /// True when passive capture is idle because the passive port set is
    /// empty (no services, or every key is proxied): a healthy waiting
    /// state, not an error.
    idle_no_services: AtomicBool,
    /// Packets dropped because the capture -> NATS queue was full.
    queue_drops: AtomicU64,
    /// Generation of the passive port set the capture thread last loaded:
    /// transitions wait for this to advance before trusting an exclusion.
    applied_generation: AtomicU64,
    /// Frames seen for keys that are effectively proxied. Any increment is
    /// a capture-source state bug (passive must be excluded) and is
    /// surfaced via diagnostics, never silently dropped.
    capture_source_conflicts: AtomicU64,
}

/// Capacity of the capture -> NATS queue. A packet that cannot enter it
/// within SEND_TIMEOUT is dropped (and counted): losing packets is
/// acceptable, stalling capture beyond that is not.
const PACKET_QUEUE_CAPACITY: usize = 4096;

/// How long the capture thread holds a packet waiting for queue space:
/// absorbs short bursts (parallel transfers) that a bare try_send would
/// drop whole GRO packets of.
const SEND_TIMEOUT: Duration = Duration::from_millis(250);

pub type SharedSnifferHealth = Arc<SnifferHealth>;

impl SnifferHealth {
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
    }

    pub fn idle_no_services(&self) -> bool {
        self.idle_no_services.load(Ordering::Relaxed)
    }

    pub fn set_idle_no_services(&self, idle: bool) {
        self.idle_no_services.store(idle, Ordering::Relaxed);
    }

    pub fn queue_drops(&self) -> u64 {
        self.queue_drops.load(Ordering::Relaxed)
    }

    /// Count a capture-queue drop, return the running total for the warn.
    fn add_queue_drop(&self) -> u64 {
        self.queue_drops.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn applied_generation(&self) -> u64 {
        self.applied_generation.load(Ordering::SeqCst)
    }

    pub fn capture_source_conflicts(&self) -> u64 {
        self.capture_source_conflicts.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_applied_generation_test_only(&self, generation: u64) {
        self.set_applied_generation(generation);
    }

    fn set_applied_generation(&self, generation: u64) {
        self.applied_generation.store(generation, Ordering::SeqCst);
    }

    fn add_capture_source_conflict(&self) {
        let conflicts = self
            .capture_source_conflicts
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        // Rate-limited visibility: a conflict is a bug, not normal traffic.
        if conflicts == 1 || conflicts.is_multiple_of(1000) {
            warn!(
                "Capture-source conflict: passive sniffer captured a frame for a \
                 proxied key (total: {}) - exclusion must never be lost",
                conflicts
            );
        }
    }
}

/// A capture channel opened and validated but not yet forwarding. Opening
/// is the step that fails (missing interface, permission denied), so it
/// runs BEFORE the working capture is retired: on failure the previous
/// capture stays active (prepare-before-retire handoff).
struct PreparedCapture {
    interface: String,
    rx: Box<dyn pnet::datalink::DataLinkReceiver>,
}

pub struct SnifferEngine {
    active: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    nats: Option<NatsClient>,
    /// Interface the current capture is bound to.
    interface: String,
    ports: PortsCache,
    excluded_ports: ExcludedPortsCache,
    ports_generation: Arc<AtomicU64>,
    /// Port-set refreshes are triggered through the same watch that
    /// carries interface changes; the capture thread reacts without a
    /// restart.
    restart_rx: tokio::sync::watch::Receiver<()>,
    health: SharedSnifferHealth,
}

impl SnifferEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nats: NatsClient,
        interface: String,
        ports_cache: PortsCache,
        excluded_ports: ExcludedPortsCache,
        ports_generation: Arc<AtomicU64>,
        restart_rx: tokio::sync::watch::Receiver<()>,
        health: SharedSnifferHealth,
    ) -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            handle: None,
            nats: Some(nats),
            interface,
            ports: ports_cache,
            excluded_ports,
            ports_generation,
            restart_rx,
            health,
        }
    }

    #[cfg(test)]
    fn new_for_test(health: SharedSnifferHealth) -> Self {
        let (_restart_tx, restart_rx) = tokio::sync::watch::channel(());
        Self {
            active: Arc::new(AtomicBool::new(false)),
            handle: None,
            nats: None,
            interface: "test0".into(),
            ports: Arc::new(RwLock::new(HashSet::new())),
            excluded_ports: Arc::new(RwLock::new(HashSet::new())),
            ports_generation: Arc::new(AtomicU64::new(0)),
            restart_rx,
            health,
        }
    }

    pub fn current_interface(&self) -> &str {
        &self.interface
    }

    pub fn is_running(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Look up the interface and open the capture channel without
    /// forwarding anything yet.
    fn prepare(&self, interface_name: &str) -> Result<PreparedCapture> {
        let interface = datalink::interfaces()
            .into_iter()
            .find(|i| i.name == interface_name)
            .ok_or_else(|| anyhow!("Interface '{}' not found", interface_name))?;

        // Loopback is a known Linux trap for AF_PACKET captures: the kernel
        // taps every loopback transmission TWICE (egress + ingress), so the
        // sniffer receives, publishes and the analyzer stores EVERY packet
        // duplicated (byte-identical payloads, µs timestamps a few µs
        // apart). This is a kernel property, not a bug we can filter at
        // capture time (pnet discards the sockaddr_ll packet type) — warn
        // loudly and let the operator pick a real interface.
        if interface.is_loopback() {
            warn!(
                "Interface '{}' is loopback: every packet will be captured TWICE \
                 (Linux AF_PACKET loopback double-tap) and stored duplicated in Red Eye. \
                 Use a non-loopback interface for clean captures.",
                interface_name
            );
        }

        let config = DatalinkConfig {
            promiscuous: true,
            read_timeout: Some(Duration::from_millis(1000)),
            read_buffer_size: 2 * 1024 * 1024,
            ..Default::default()
        };

        let rx = match datalink::channel(&interface, config) {
            Ok(Channel::Ethernet(_tx, rx)) => rx,
            Ok(_) => return Err(anyhow!("Unsupported channel type for {}", interface_name)),
            Err(e) => {
                return Err(anyhow!(
                    "Failed to open channel on {}: {}",
                    interface_name,
                    e
                ))
            }
        };

        Ok(PreparedCapture {
            interface: interface_name.to_string(),
            rx,
        })
    }

    /// Open a capture on the configured interface (prepare + start).
    pub async fn start(&mut self) -> Result<()> {
        let prepared = self.prepare(&self.interface)?;
        self.start_prepared(prepared)
    }

    /// Start the forwarding loop on an already-opened channel.
    fn start_prepared(&mut self, prepared: PreparedCapture) -> Result<()> {
        // Generation read BEFORE the port set: the writer swaps the set
        // first and bumps the generation second, so applied_generation >= g
        // implies the loaded snapshot includes every exclusion of g.
        let initial_generation = self.ports_generation.load(Ordering::SeqCst);
        let ports: Vec<(TransportProto, u16)> =
            self.ports.read().unwrap().iter().cloned().collect();
        let ports_desc = ports
            .iter()
            .map(|(p, port)| format!("{}{}", port, p.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        info!(
            "Sniffer started on {} with filter: {} (AF_PACKET, promiscuous)",
            prepared.interface, ports_desc
        );

        let nats = self.nats.clone();
        let ports = self.ports.clone();
        let excluded_ports = self.excluded_ports.clone();
        let ports_generation = self.ports_generation.clone();
        let mut restart_rx = self.restart_rx.clone();
        let health = Arc::clone(&self.health);
        let runtime = tokio::runtime::Handle::try_current().ok();
        // Bounded async channel: capture waits up to SEND_TIMEOUT for space;
        // the consumer awaits recv(), the batcher does the per-batch encode.
        let (tx, mut packet_rx) =
            tokio::sync::mpsc::channel::<crate::nats::RawPacket>(PACKET_QUEUE_CAPACITY);
        self.active.store(true, Ordering::SeqCst);
        self.health.set_active(true);
        self.health.set_idle_no_services(false);
        self.interface = prepared.interface.clone();
        self.health.set_applied_generation(initial_generation);
        let active = Arc::clone(&self.active);

        self.handle = Some(thread::spawn(move || {
            info!("Capture thread started on {}", prepared.interface);
            let raw_ip = is_raw_ip(&prepared.interface);
            let mut rx = prepared.rx;
            let mut ports_snapshot: Vec<(TransportProto, u16)> =
                ports.read().unwrap().iter().cloned().collect();
            let mut excluded_snapshot: Vec<(TransportProto, u16)> =
                excluded_ports.read().unwrap().iter().cloned().collect();
            let mut pkt_count: u64 = 0;

            while active.load(Ordering::SeqCst) {
                pkt_count += 1;
                // Refresh the passive/excluded snapshots when a config
                // change is signalled (port set) or periodically. No
                // restart: the matcher set swap is atomic under the lock,
                // so unrelated keys keep capturing without a gap.
                let change_signalled = restart_rx.has_changed().unwrap_or(false);
                let periodic = pkt_count.is_multiple_of(1000);
                if change_signalled || periodic {
                    // On a lock miss the signal stays pending and the next
                    // iteration retries; the generation is published only
                    // after both snapshots are loaded together.
                    if let (Ok(ports_guard), Ok(excluded_guard)) =
                        (ports.try_read(), excluded_ports.try_read())
                    {
                        ports_snapshot = ports_guard.iter().cloned().collect();
                        excluded_snapshot = excluded_guard.iter().cloned().collect();
                        health.set_applied_generation(ports_generation.load(Ordering::SeqCst));
                        if change_signalled {
                            restart_rx.mark_changed();
                        }
                    }
                }

                let frame = match rx.next() {
                    Ok(frame) => frame,
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::TimedOut
                            || e.kind() == std::io::ErrorKind::WouldBlock
                        {
                            continue;
                        }
                        warn!("Capture error: {}", e);
                        break;
                    }
                };
                let wrapped;
                let frame: &[u8] = if raw_ip {
                    wrapped = wrap_raw_ip(frame);
                    wrapped.as_slice()
                } else {
                    frame
                };

                if let Some(conflict) = ports_snapshot_match_excluded(frame, &excluded_snapshot) {
                    // A frame for a proxied key must never reach the
                    // passive sniffer: count it, never publish it.
                    health.add_capture_source_conflict();
                    trace!(
                        "Excluded frame not published (conflicting key {}/{})",
                        conflict.1,
                        conflict.0.as_str()
                    );
                    continue;
                }

                if !ports_snapshot_match(frame, &ports_snapshot) {
                    continue;
                }

                let (tv_sec, tv_usec) = match SystemTime::now().duration_since(UNIX_EPOCH) {
                    Ok(d) => (d.as_secs() as i64, d.subsec_micros() as i32),
                    Err(_) => (0, 0),
                };

                let packet = (tv_usec as i64, tv_sec, frame.to_vec());
                let payload_len = packet.2.len();
                // Hold the packet up to SEND_TIMEOUT to absorb bursts; only
                // a queue that stays full loses it (counted, one warn each).
                match send_bounded(runtime.as_ref(), &tx, packet) {
                    Ok(_) => trace!("Packet captured, {} bytes", payload_len),
                    Err(mpsc_timeout::SendTimeoutError::Timeout(_)) => {
                        let dropped = health.add_queue_drop();
                        warn!(
                            "Packet queue stayed full {} ms, packet dropped ({} so far, {} bytes)",
                            SEND_TIMEOUT.as_millis(),
                            dropped,
                            payload_len
                        );
                    }
                    Err(mpsc_timeout::SendTimeoutError::Closed(_)) => {
                        warn!("Receiver dropped, stopping capture");
                        break;
                    }
                }
            }
            // A thread that stopped on its own must not look alive, or the
            // next port-set update refreshes it in place instead of starting.
            // Health first: a restart may already have set it for a new thread.
            health.set_active(false);
            active.store(false, Ordering::SeqCst);
            info!("Capture thread stopped");
            drop(tx);
        }));

        tokio::spawn(async move {
            // Forward into the NATS client's batching queue (which does the
            // per-batch protobuf encode + publish); recv() stays async so the
            // runtime is never starved on single-vCPU hosts.
            while let Some(packet) = packet_rx.recv().await {
                if let Some(nats) = &nats {
                    nats.send_packet(packet);
                }
            }
            trace!("NATS sender task finished");
        });

        Ok(())
    }

    pub fn stop(&mut self) -> Option<()> {
        debug!("Stopping sniffer...");
        self.active.store(false, Ordering::SeqCst);
        self.health.set_active(false);
        self.handle.take()?.join().ok()
    }
}

/// Bounded enqueue from the capture thread: block that plain thread on the
/// runtime handle (its documented off-runtime use) for up to SEND_TIMEOUT.
fn send_bounded(
    runtime: Option<&tokio::runtime::Handle>,
    tx: &tokio::sync::mpsc::Sender<crate::nats::RawPacket>,
    packet: crate::nats::RawPacket,
) -> Result<(), mpsc_timeout::SendTimeoutError<crate::nats::RawPacket>> {
    match runtime {
        Some(rt) => rt.block_on(tx.send_timeout(packet, SEND_TIMEOUT)),
        // No runtime (started outside tokio): degrade to never-blocking.
        None => tx.try_send(packet).map_err(|e| match e {
            mpsc_timeout::TrySendError::Full(p) => mpsc_timeout::SendTimeoutError::Timeout(p),
            mpsc_timeout::TrySendError::Closed(p) => mpsc_timeout::SendTimeoutError::Closed(p),
        }),
    }
}

/// Snapshot the port set as a small Vec for the capture thread's periodic
/// refresh; matching checks membership linearly (sets hold at most dozens
/// of entries).
type PortSet = Vec<(TransportProto, u16)>;

/// TUN and WireGuard devices carry IP packets with no link header; sysfs
/// reports their type as ARPHRD_NONE.
const ARPHRD_NONE: u32 = 65534;

fn is_raw_ip(interface: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/type"))
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .is_some_and(|t| t == ARPHRD_NONE)
}

// Both the port matcher below and the analyzer parse Ethernet frames only,
// so a link-header-less packet gets a synthetic one.
fn wrap_raw_ip(raw: &[u8]) -> Vec<u8> {
    const IPV4: u16 = 0x0800;
    const IPV6: u16 = 0x86dd;
    let ethertype = match raw.first().map(|b| b >> 4) {
        Some(4) => IPV4,
        Some(6) => IPV6,
        _ => return Vec::new(),
    };
    let mut frame = Vec::with_capacity(14 + raw.len());
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&[0x02; 6]);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(raw);
    frame
}

/// Extract the (protocol, src_port, dst_port) triple of a frame, if it is
/// a TCP/UDP frame.
fn frame_transport(frame: &[u8]) -> Option<(TransportProto, u16, u16)> {
    let eth = EthernetPacket::new(frame)?;
    let (transport, src, dst) = match eth.get_ethertype() {
        EtherTypes::Ipv4 => {
            let ipv4 = Ipv4Packet::new(eth.payload())?;
            match_transport(ipv4.get_next_level_protocol(), ipv4.payload())?
        }
        EtherTypes::Ipv6 => {
            let ipv6 = Ipv6Packet::new(eth.payload())?;
            match_transport(ipv6.get_next_header(), ipv6.payload())?
        }
        EtherTypes::Vlan => {
            let vlan = VlanPacket::new(eth.payload())?;
            match vlan.get_ethertype() {
                EtherTypes::Ipv4 => {
                    let ipv4 = Ipv4Packet::new(vlan.payload())?;
                    match_transport(ipv4.get_next_level_protocol(), ipv4.payload())?
                }
                EtherTypes::Ipv6 => {
                    let ipv6 = Ipv6Packet::new(vlan.payload())?;
                    match_transport(ipv6.get_next_header(), ipv6.payload())?
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    Some((transport, src, dst))
}

fn match_transport(
    proto: IpNextHeaderProtocol,
    payload: &[u8],
) -> Option<(TransportProto, u16, u16)> {
    if proto == IpNextHeaderProtocols::Tcp {
        let t = TcpPacket::new(payload)?;
        Some((TransportProto::Tcp, t.get_source(), t.get_destination()))
    } else if proto == IpNextHeaderProtocols::Udp {
        let u = UdpPacket::new(payload)?;
        Some((TransportProto::Udp, u.get_source(), u.get_destination()))
    } else {
        None
    }
}

/// Match TCP/UDP packets against a (protocol, port) filter. Test-only:
/// production matching goes through ports_snapshot_match / the excluded
/// conflict check. An empty filter matches nothing: empty must never mean
/// "capture everything", or the agent's own NATS traffic would be fed
/// back into the analyzer.
#[cfg(test)]
fn packet_matches_filter(frame: &[u8], ports: &HashSet<(TransportProto, u16)>) -> bool {
    let Some((transport, src, dst)) = frame_transport(frame) else {
        return false;
    };
    if ports.is_empty() {
        // Defense in depth: empty means disabled, never "capture all".
        return false;
    }
    ports.contains(&(transport, src)) || ports.contains(&(transport, dst))
}

/// Returns the conflicting (protocol, port) key when the frame belongs to
/// a key excluded from passive capture (effectively proxied).
fn ports_snapshot_match_excluded(
    frame: &[u8],
    excluded: &PortSet,
) -> Option<(TransportProto, u16)> {
    let (transport, src, dst) = frame_transport(frame)?;
    excluded
        .iter()
        .find(|(proto, port)| *proto == transport && (*port == src || *port == dst))
        .copied()
}

fn ports_snapshot_match(frame: &[u8], ports: &PortSet) -> bool {
    let Some((transport, src, dst)) = frame_transport(frame) else {
        return false;
    };
    if ports.is_empty() {
        // Defense in depth: the port snapshot can briefly become empty
        // during a config sync - capture nothing rather than everything.
        return false;
    }
    ports.contains(&(transport, src)) || ports.contains(&(transport, dst))
}

/// What the sniffer loop does with a restart signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transition {
    /// No passive key: the capture thread is stopped, the agent stays idle.
    Idle,
    /// The thread is alive on the right interface: it reloads its keys.
    RefreshInPlace,
    /// The thread was stopped (empty port set before) and must come up.
    Start,
    /// The snapshot names another interface.
    SwitchInterface,
}

fn transition(running: bool, current: &str, desired: &str, ports_empty: bool) -> Transition {
    if ports_empty {
        return Transition::Idle;
    }
    if current != desired {
        return Transition::SwitchInterface;
    }
    if running {
        Transition::RefreshInPlace
    } else {
        Transition::Start
    }
}

/// Sniffer lifecycle: reacts to restart signals from applied snapshots and
/// proxy transitions. Port-set-only changes never restart the capture
/// thread (the matcher set is refreshed in place, so enabling one service
/// does not disturb unrelated keys). Interface changes are prepared before
/// the working capture is retired. An empty passive set disables capture
/// while the agent stays healthy and idle.
#[allow(clippy::too_many_arguments)]
pub async fn run_sniffer_loop(
    nats: NatsClient,
    ports_cache: PortsCache,
    excluded_ports: ExcludedPortsCache,
    ports_generation: Arc<AtomicU64>,
    mut restart_rx: tokio::sync::watch::Receiver<()>,
    health: SharedSnifferHealth,
    config: SharedConfig,
    last_sync_error: Arc<RwLock<Option<String>>>,
    acker: Arc<crate::updates::RevisionAcker>,
) {
    let initial = config.read().unwrap().interface.clone();
    let mut sniffer = SnifferEngine::new(
        nats.clone(),
        initial,
        ports_cache.clone(),
        excluded_ports.clone(),
        ports_generation.clone(),
        restart_rx.clone(),
        health.clone(),
    );

    match sniffer.start().await {
        Ok(_) => {
            info!("Sniffer engine started");
            confirm_passive_applied(&ports_generation, &health, &acker).await;
        }
        Err(e) => {
            warn!(
                "Failed to start sniffer (waiting for a config update): {}",
                e
            );
            *last_sync_error.write().unwrap() =
                Some(e.to_string().chars().take(300).collect::<String>());
        }
    }

    loop {
        // SIGTERM/SIGINT are handled centrally (see lib.rs spawn_signal_handler);
        // this loop only reacts to sniffer restarts.
        if restart_rx.changed().await.is_err() {
            info!("Restart notifier dropped, shutting down sniffer");
            sniffer.stop();
            break;
        }

        let desired_interface = config.read().unwrap().interface.clone();
        let ports_now: HashSet<(TransportProto, u16)> = ports_cache.read().unwrap().clone();
        let plan = transition(
            sniffer.is_running(),
            sniffer.current_interface(),
            &desired_interface,
            ports_now.is_empty(),
        );

        // Empty passive set: sniffer disabled, agent healthy and idle
        // while heartbeat, proxy capture and update processing continue.
        if plan == Transition::Idle {
            if sniffer.is_running() {
                info!("Passive port set is empty, disabling sniffer (idle)");
                sniffer.stop();
            }
            health.set_idle_no_services(true);
            // Nothing to capture: the passive side is trivially applied.
            acker.confirm_passive();
            continue;
        }
        health.set_idle_no_services(false);

        if plan == Transition::Start {
            // A thread stopped by an empty port set cannot refresh in
            // place: nothing confirms the generation until it runs again.
            match sniffer.start().await {
                Ok(()) => {
                    info!("Passive port set is not empty any more, sniffer started");
                    confirm_passive_applied(&ports_generation, &health, &acker).await;
                }
                Err(e) => {
                    error!("Failed to start sniffer on {}: {}", desired_interface, e);
                    *last_sync_error.write().unwrap() =
                        Some(e.to_string().chars().take(300).collect::<String>());
                }
            }
            continue;
        }

        if plan == Transition::RefreshInPlace {
            // Port-set change on the same interface: NO restart. The
            // capture thread refreshes its matcher set from the generation
            // watch within milliseconds; unrelated keys keep capturing and
            // established state is untouched.
            debug!("Passive port set changed, refreshing in place");
            confirm_passive_applied(&ports_generation, &health, &acker).await;
        } else {
            // Interface change: open the new capture BEFORE retiring the
            // working one. On failure the old capture stays active and the
            // revision stays unapplied (the backend re-delivers).
            info!(
                "Interface change {} -> {}: preparing new capture",
                sniffer.current_interface(),
                desired_interface
            );
            let mut replacement = SnifferEngine::new(
                nats.clone(),
                desired_interface.clone(),
                ports_cache.clone(),
                excluded_ports.clone(),
                ports_generation.clone(),
                restart_rx.clone(),
                health.clone(),
            );
            match replacement.prepare(&desired_interface) {
                Ok(prepared) => {
                    sniffer.stop();
                    match replacement.start_prepared(prepared) {
                        Ok(_) => {
                            sniffer = replacement;
                            info!("Interface handoff complete");
                            confirm_passive_applied(&ports_generation, &health, &acker).await;
                        }
                        Err(e) => {
                            error!("Prepared capture failed to start: {}", e);
                            *last_sync_error.write().unwrap() =
                                Some(e.to_string().chars().take(300).collect());
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "Interface handoff to '{}' failed, keeping '{}' active: {}",
                        desired_interface,
                        sniffer.current_interface(),
                        e
                    );
                    *last_sync_error.write().unwrap() =
                        Some(format!("interface '{}': {}", desired_interface, e));
                }
            }
        }
    }
}

/// The passive side of the pending revision counts as applied once the
/// capture thread has loaded the latest port-set generation. Bounded: a
/// stale generation means the sniffer is unhealthy; the revision stays
/// unacknowledged and the backend re-delivers.
async fn confirm_passive_applied(
    ports_generation: &Arc<AtomicU64>,
    health: &SnifferHealth,
    acker: &Arc<crate::updates::RevisionAcker>,
) {
    let target = ports_generation.load(Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while health.applied_generation() < target {
        if std::time::Instant::now() >= deadline {
            warn!(
                "Sniffer did not confirm port set generation {} in time; revision stays unacknowledged",
                target
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    acker.confirm_passive();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_sniffer_starts_again_when_a_port_appears() {
        // Fresh deploy: the first snapshot carries no service, later ones
        // do. The stopped thread must be started, not refreshed in place.
        assert_eq!(transition(false, "eth0", "eth0", true), Transition::Idle);
        assert_eq!(transition(true, "eth0", "eth0", true), Transition::Idle);
        assert_eq!(transition(false, "eth0", "eth0", false), Transition::Start);
        assert_eq!(
            transition(true, "eth0", "eth0", false),
            Transition::RefreshInPlace
        );
        assert_eq!(
            transition(false, "eth0", "eth1", false),
            Transition::SwitchInterface
        );
        assert_eq!(
            transition(true, "eth0", "eth1", false),
            Transition::SwitchInterface
        );
    }

    #[test]
    fn raw_ipv4_gets_an_ethernet_header() {
        let frame = wrap_raw_ip(&tcp_frame(5, 8282)[14..]);
        assert_eq!(frame[..6], [0xff; 6]);
        assert_eq!(frame[6..12], [0x02; 6]);
        assert_eq!(frame[12..14], [0x08, 0x00]);
        assert_eq!(
            frame_transport(&frame),
            Some((TransportProto::Tcp, 5, 8282))
        );
    }

    #[test]
    fn raw_ipv6_gets_an_ethernet_header() {
        let mut raw = vec![0u8; 48];
        raw[0] = 0x60;
        raw[4..6].copy_from_slice(&8u16.to_be_bytes());
        raw[6] = 17;
        raw[41] = 7;
        raw[42] = 0x1e;
        raw[43] = 0x61;
        let frame = wrap_raw_ip(&raw);
        assert_eq!(frame[12..14], [0x86, 0xdd]);
        assert_eq!(
            frame_transport(&frame),
            Some((TransportProto::Udp, 7, 7777))
        );
    }

    #[test]
    fn raw_non_ip_is_dropped() {
        assert!(wrap_raw_ip(&[0x00, 1, 2, 3]).is_empty());
        assert!(wrap_raw_ip(&[]).is_empty());
        assert!(!is_raw_ip("no-such-interface-red-eye-test"));
    }

    #[test]
    fn empty_filter_matches_nothing() {
        // Even if an empty snapshot reaches the matcher, it must not
        // capture all: empty means disabled, never "capture everything".
        let frame = tcp_frame(1234, 80);
        assert!(!packet_matches_filter(&frame, &HashSet::new()));
    }

    #[test]
    fn tcp_ports_match_tcp_packets() {
        let mut ports = HashSet::new();
        ports.insert((TransportProto::Tcp, 80));
        assert!(packet_matches_filter(&tcp_frame(1234, 80), &ports));
        assert!(packet_matches_filter(&tcp_frame(80, 1234), &ports));
        assert!(!packet_matches_filter(&tcp_frame(1234, 81), &ports));
    }

    #[test]
    fn tcp_port_does_not_match_udp_packet_on_same_port() {
        // TCP and UDP services on the same port are independent: a UDP
        // packet must not match a TCP-only port set.
        let mut ports = HashSet::new();
        ports.insert((TransportProto::Tcp, 53));
        assert!(!packet_matches_filter(&udp_frame(1234, 53), &ports));

        ports.insert((TransportProto::Udp, 53));
        assert!(packet_matches_filter(&udp_frame(1234, 53), &ports));
        assert!(packet_matches_filter(&udp_frame(53, 1234), &ports));
    }

    #[test]
    fn excluded_keys_are_detected_as_conflicts_not_captured() {
        // A proxied key's frame must be recognized as a conflict so the
        // capture thread counts it instead of publishing it.
        let excluded: PortSet = vec![(TransportProto::Tcp, 80)];
        assert_eq!(
            ports_snapshot_match_excluded(&tcp_frame(1234, 80), &excluded),
            Some((TransportProto::Tcp, 80))
        );
        assert_eq!(
            ports_snapshot_match_excluded(&tcp_frame(80, 1234), &excluded),
            Some((TransportProto::Tcp, 80))
        );
        assert_eq!(
            ports_snapshot_match_excluded(&tcp_frame(1234, 81), &excluded),
            None
        );
        // Protocol independence: a UDP frame for the same numeric port is
        // NOT a conflict of a TCP exclusion.
        assert_eq!(
            ports_snapshot_match_excluded(&udp_frame(1234, 80), &excluded),
            None
        );

        let health = SnifferHealth::default();
        health.add_capture_source_conflict();
        assert_eq!(health.capture_source_conflicts(), 1);
    }

    /// Minimal Ethernet + IPv4 + TCP frame (enough header context for the
    /// pnet parsers used by the filter).
    fn tcp_frame(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // ethertype: IPv4
        frame[14] = 0x45; // version 4, IHL 5
        frame[16..18].copy_from_slice(&40u16.to_be_bytes()); // total length
        frame[23] = 6; // IPv4 protocol: TCP
        frame[34..36].copy_from_slice(&src_port.to_be_bytes());
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame
    }

    /// Minimal Ethernet + IPv4 + UDP frame.
    fn udp_frame(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // ethertype: IPv4
        frame[14] = 0x45; // version 4, IHL 5
        frame[16..18].copy_from_slice(&28u16.to_be_bytes()); // total length
        frame[23] = 17; // IPv4 protocol: UDP
        frame[34..36].copy_from_slice(&src_port.to_be_bytes());
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame[38..40].copy_from_slice(&8u16.to_be_bytes()); // UDP length
        frame
    }

    #[test]
    fn sniffer_health_tracks_active_state() {
        let health = SnifferHealth::default();
        assert!(!health.active());
        assert!(!health.idle_no_services());
        health.set_active(true);
        health.set_idle_no_services(true);
        assert!(health.active());
        assert!(health.idle_no_services());
        assert_eq!(health.queue_drops(), 0);
        health.set_applied_generation(7);
        assert_eq!(health.applied_generation(), 7);
    }

    #[test]
    fn queue_drop_counter_returns_the_running_total() {
        let health = SnifferHealth::default();
        assert_eq!(health.add_queue_drop(), 1);
        assert_eq!(health.add_queue_drop(), 2);
        assert_eq!(health.queue_drops(), 2);
    }

    /// Bounded send absorbs a burst: once the consumer drains, the held
    /// packet still lands (a bare try_send would have dropped it).
    #[test]
    fn bounded_send_delivers_after_the_consumer_drains() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let sender_handle = rt.handle().clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::nats::RawPacket>(1);
        rt.block_on(tx.send((1, 0, vec![1]))).unwrap();

        let sender = thread::spawn(move || {
            send_bounded(Some(&sender_handle), &tx, (2, 0, vec![2]))
                .expect("wait must end in a successful send");
        });
        thread::sleep(Duration::from_millis(30));
        let got = rt.block_on(async {
            let first = rx.recv().await.unwrap();
            let second = rx.recv().await.unwrap();
            (first, second)
        });
        sender.join().unwrap();
        assert_eq!(got, ((1, 0, vec![1]), (2, 0, vec![2])));
    }

    /// A queue that stays full for the whole timeout must time out (the
    /// caller counts a drop) without losing the already-queued packet.
    #[test]
    fn bounded_send_times_out_when_the_queue_stays_full() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let sender_handle = rt.handle().clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::nats::RawPacket>(1);
        rt.block_on(tx.send((1, 0, vec![1]))).unwrap();

        let sender = thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let outcome = send_bounded(Some(&sender_handle), &tx, (2, 0, vec![2]));
            (outcome, t0.elapsed())
        });
        thread::sleep(Duration::from_millis(30));
        let (outcome, waited) = sender.join().unwrap();
        assert!(
            matches!(outcome, Err(mpsc_timeout::SendTimeoutError::Timeout(_))),
            "a queue that never drains must yield Timeout, got {:?}",
            outcome
        );
        assert!(
            waited >= Duration::from_millis(250),
            "the wait must cover the full timeout, took {:?}",
            waited
        );
        assert_eq!(
            rt.block_on(rx.recv()).unwrap(),
            (1, 0, vec![1]),
            "only the held packet was dropped, not the queued one"
        );
    }

    #[test]
    fn bounded_send_reports_a_closed_channel() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel::<crate::nats::RawPacket>(4);
        drop(rx);
        let outcome = send_bounded(Some(rt.handle()), &tx, (1, 0, vec![]));
        assert!(matches!(
            outcome,
            Err(mpsc_timeout::SendTimeoutError::Closed(_))
        ));
    }

    #[test]
    fn bounded_send_without_runtime_degrades_to_try_send() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::nats::RawPacket>(1);
        send_bounded(None, &tx, (1, 0, vec![1])).expect("open queue accepts");
        assert!(
            send_bounded(None, &tx, (2, 0, vec![2])).is_err(),
            "full queue drops instead of blocking"
        );
        assert_eq!(rx.try_recv().unwrap(), (1, 0, vec![1]));
    }

    struct FailingReceiver {
        released: Arc<AtomicBool>,
    }

    impl pnet::datalink::DataLinkReceiver for FailingReceiver {
        fn next(&mut self) -> std::io::Result<&[u8]> {
            while !self.released.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(1));
            }
            Err(std::io::Error::other("capture failed"))
        }
    }

    #[tokio::test]
    async fn a_capture_thread_that_stops_by_itself_reports_stopped() {
        let health: SharedSnifferHealth = SharedSnifferHealth::default();
        let mut engine = SnifferEngine::new_for_test(Arc::clone(&health));
        let released = Arc::new(AtomicBool::new(false));
        let prepared = PreparedCapture {
            interface: "test0".into(),
            rx: Box::new(FailingReceiver {
                released: Arc::clone(&released),
            }),
        };
        engine.start_prepared(prepared).unwrap();
        assert!(engine.is_running());
        assert!(health.active());

        released.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while engine.is_running() {
            assert!(
                std::time::Instant::now() < deadline,
                "the capture thread must clear the running flag by itself"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!health.active());
    }

    struct TimeoutReceiver;

    impl pnet::datalink::DataLinkReceiver for TimeoutReceiver {
        fn next(&mut self) -> std::io::Result<&[u8]> {
            thread::sleep(Duration::from_millis(5));
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no frame",
            ))
        }
    }

    #[tokio::test]
    async fn stop_joins_a_live_thread_and_the_engine_starts_again() {
        let health: SharedSnifferHealth = SharedSnifferHealth::default();
        let mut engine = SnifferEngine::new_for_test(Arc::clone(&health));
        engine
            .start_prepared(PreparedCapture {
                interface: "test0".into(),
                rx: Box::new(TimeoutReceiver),
            })
            .unwrap();
        assert!(engine.is_running());
        assert_eq!(engine.stop(), Some(()));
        assert!(!engine.is_running());
        assert!(!health.active());

        engine
            .start_prepared(PreparedCapture {
                interface: "test0".into(),
                rx: Box::new(TimeoutReceiver),
            })
            .unwrap();
        assert!(engine.is_running());
        assert!(health.active());
        assert_eq!(engine.stop(), Some(()));
        assert!(!engine.is_running());
        assert!(!health.active());
    }

    #[test]
    fn empty_port_list_rejection_is_gone_in_favor_of_idle_state() {
        // Empty service sets are a healthy idle state now (see
        // run_sniffer_loop); the matcher side still refuses to capture
        // everything when the set is empty.
        assert!(!packet_matches_filter(&tcp_frame(1, 2), &HashSet::new()));
    }
}
