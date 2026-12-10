use crate::ethernet::{PacketInfo, Protocol};
use crate::metrics;
use crate::process_packet::Direction;
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Both directions of a captured flow share one worker and one cache entry.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FlowKey {
    pub agent_id: Arc<str>,
    protocol: Protocol,
    endpoints: [(IpAddr, u16); 2],
}

impl FlowKey {
    pub fn new(packet: &PacketInfo, agent_id: Arc<str>) -> Self {
        let mut endpoints = [
            (packet.src_ip, packet.src_port),
            (packet.dst_ip, packet.dst_port),
        ];
        endpoints.sort_unstable();
        Self {
            agent_id,
            protocol: packet.protocol,
            endpoints,
        }
    }

    pub fn describe(&self) -> String {
        let protocol: &'static str = self.protocol.into();
        let (a, b) = (self.endpoints[0], self.endpoints[1]);
        format!(
            "agent {} {} {}:{} <> {}:{}",
            self.agent_id,
            protocol.to_ascii_lowercase(),
            a.0,
            a.1,
            b.0,
            b.1
        )
    }
}

/// Handshakes waiting for their row: bounded and short-lived so a SYN
/// flood cannot grow the map without limit.
pub const PENDING_CAP: usize = 1_000_000;
pub const PENDING_TTL: Duration = Duration::from_secs(10);
pub const MIN_GENERATION_AGE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
pub struct CachedStream {
    pub id: usize,
    pub inbound_syn: Option<u32>,
    pub outbound_syn: Option<u32>,
    /// Only a locally observed, unconfirmed opening can acquire a peer SYN.
    pub accepts_peer_syn: bool,
    pub opened_at: Option<Instant>,
    pub closed: bool,
}

impl CachedStream {
    pub fn without_syn(id: usize) -> Self {
        Self {
            id,
            inbound_syn: None,
            outbound_syn: None,
            accepts_peer_syn: false,
            opened_at: None,
            closed: false,
        }
    }

    pub fn opened(id: usize, inbound_syn: Option<u32>, outbound_syn: Option<u32>) -> Self {
        Self {
            id,
            inbound_syn,
            outbound_syn,
            accepts_peer_syn: true,
            opened_at: Some(Instant::now()),
            closed: false,
        }
    }

    pub fn slot(&self, direction: Direction) -> Option<u32> {
        match direction {
            Direction::Inbound => self.inbound_syn,
            Direction::Outbound => self.outbound_syn,
        }
    }

    pub fn matches_syn(&self, direction: Direction, sequence: u32) -> bool {
        self.slot(direction) == Some(sequence)
    }

    pub fn may_be_replaced(&self, now: Instant) -> bool {
        if self.closed {
            return true;
        }
        match self.opened_at {
            None => true,
            Some(opened_at) => now.duration_since(opened_at) >= MIN_GENERATION_AGE,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SynLookup {
    New,
    Cold,
    Crossing,
}

#[derive(Clone, Copy)]
pub struct PendingSyn {
    pub inbound_syn: Option<u32>,
    pub outbound_syn: Option<u32>,
    pub accepts_peer_syn: bool,
    pub lookup: SynLookup,
    pub first_packet_time: i64,
    pub last_syn_at: Instant,
    /// Open generation this handshake replaces; retired once its row opens.
    pub replaces: Option<usize>,
    pub previous_opened_at: Option<Instant>,
    pub serial: u64,
}

impl PendingSyn {
    fn fresh(lookup: SynLookup, first_packet_time: i64, now: Instant) -> Self {
        Self {
            inbound_syn: None,
            outbound_syn: None,
            accepts_peer_syn: true,
            lookup,
            first_packet_time,
            last_syn_at: now,
            replaces: None,
            previous_opened_at: None,
            serial: 0,
        }
    }

    pub fn slot(&self, direction: Direction) -> Option<u32> {
        match direction {
            Direction::Inbound => self.inbound_syn,
            Direction::Outbound => self.outbound_syn,
        }
    }

    pub fn set_slot(&mut self, direction: Direction, sequence: u32) {
        match direction {
            Direction::Inbound => self.inbound_syn = Some(sequence),
            Direction::Outbound => self.outbound_syn = Some(sequence),
        }
    }

    pub fn deadline(&self) -> Instant {
        self.last_syn_at + PENDING_TTL
    }

    pub fn is_completed_by(&self, direction: Direction, sequence: u32) -> bool {
        self.slot(direction) == Some(sequence.wrapping_sub(1))
    }
}

fn opposite(direction: Direction) -> Direction {
    match direction {
        Direction::Inbound => Direction::Outbound,
        Direction::Outbound => Direction::Inbound,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SynDecision {
    Reuse,
    Fold,
    Begin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SynOutcome {
    Reuse(usize),
    Fold(usize),
    Pending { replaces: Option<usize> },
}

pub fn syn_decision(
    state: Option<FlowState>,
    direction: Direction,
    sequence: u32,
    now: Instant,
) -> SynDecision {
    match state {
        Some(FlowState::Open(stream)) if stream.matches_syn(direction, sequence) => {
            SynDecision::Reuse
        }
        Some(FlowState::Open(stream)) if !stream.may_be_replaced(now) => SynDecision::Fold,
        _ => SynDecision::Begin,
    }
}

#[derive(Clone, Copy)]
pub enum FlowState {
    Open(CachedStream),
    Opening(PendingSyn),
}

/// Ordered pending entry deadlines; `len` tracks the live `Opening` entries
/// so cap checks never scan the map.
#[derive(Default)]
struct PendingQueue {
    len: usize,
    next_serial: u64,
    slots: BTreeMap<(Instant, u64), FlowKey>,
}

pub struct StreamsCache {
    entries: DashMap<FlowKey, (FlowState, Instant)>,
    direct_locks: DashMap<FlowKey, Arc<Mutex<()>>>,
    pending: StdMutex<PendingQueue>,
    pending_cap: usize,
    ttl_secs: u64,
}

impl StreamsCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self::with_pending_cap(ttl_secs, PENDING_CAP)
    }

    pub fn with_pending_cap(ttl_secs: u64, pending_cap: usize) -> Self {
        Self {
            entries: DashMap::new(),
            direct_locks: DashMap::new(),
            pending: StdMutex::new(PendingQueue::default()),
            pending_cap,
            ttl_secs,
        }
    }

    /// Read-only view that leaves `last_seen` untouched.
    pub fn peek(&self, key: &FlowKey) -> Option<FlowState> {
        self.entries.get(key).map(|entry| entry.value().0)
    }

    pub fn is_pending(&self, key: &FlowKey) -> bool {
        matches!(self.peek(key), Some(FlowState::Opening(_)))
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().unwrap().len
    }

    #[cfg(test)]
    pub fn pending_slots(&self) -> usize {
        self.pending.lock().unwrap().slots.len()
    }

    #[cfg(test)]
    pub fn opening_entries(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.value().0, FlowState::Opening(_)))
            .count()
    }

    pub fn state(&self, key: &FlowKey) -> Option<FlowState> {
        let mut entry = self.entries.get_mut(key)?;
        let (stream, last_seen) = entry.value_mut();
        *last_seen = Instant::now();
        Some(*stream)
    }

    pub fn get(&self, key: &FlowKey) -> Option<CachedStream> {
        match self.state(key)? {
            FlowState::Open(stream) => Some(stream),
            FlowState::Opening(_) => None,
        }
    }

    pub fn insert(&self, key: &FlowKey, stream: CachedStream) {
        let mut queue = self.pending.lock().unwrap();
        if let Some(previous) = self
            .entries
            .insert(key.clone(), (FlowState::Open(stream), Instant::now()))
        {
            if let FlowState::Opening(syn) = previous.0 {
                queue.len = queue.len.saturating_sub(1);
                queue.slots.remove(&(syn.deadline(), syn.serial));
            }
        }
    }

    /// Remove one live pending entry for the cap, dropping ordered keys whose
    /// entry is gone or promoted before taking the next one.
    fn evict_one_pending(&self, now: Instant) {
        loop {
            let mut queue = self.pending.lock().unwrap();
            let Some((&(deadline, serial), key)) = queue.slots.first_key_value() else {
                return;
            };
            let key = key.clone();
            queue.slots.remove(&(deadline, serial));
            let live = matches!(
                self.peek(&key),
                Some(FlowState::Opening(syn))
                    if syn.serial == serial && syn.deadline() == deadline
            );
            if !live {
                drop(queue);
                continue;
            }
            self.entries.remove(&key);
            queue.len = queue.len.saturating_sub(1);
            if deadline <= now {
                metrics::TCP_HANDSHAKE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
            } else {
                metrics::TCP_PENDING_CAP_EVICTIONS.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
    }

    pub fn on_syn(
        &self,
        key: &FlowKey,
        direction: Direction,
        sequence: u32,
        timestamp: i64,
        now: Instant,
    ) -> SynOutcome {
        let state = self.peek(key);
        match syn_decision(state, direction, sequence, now) {
            SynDecision::Reuse => {
                let Some(FlowState::Open(stream)) = state else {
                    unreachable!("reuse implies an open stream");
                };
                SynOutcome::Reuse(stream.id)
            }
            SynDecision::Fold => {
                let Some(FlowState::Open(stream)) = state else {
                    unreachable!("fold implies an open stream");
                };
                metrics::TCP_GENERATION_FOLDS.fetch_add(1, Ordering::Relaxed);
                SynOutcome::Fold(stream.id)
            }
            SynDecision::Begin => {
                let mut queue = self.pending.lock().unwrap();
                let replaces = loop {
                    // The entry and its count are written from the state read under this lock;
                    // the cap may be exceeded by lanes that begin a handshake at the same moment.
                    let state = self.peek(key);
                    let prior_order = match state {
                        Some(FlowState::Opening(prior)) => Some((prior.deadline(), prior.serial)),
                        _ => None,
                    };
                    if prior_order.is_none() && queue.len >= self.pending_cap {
                        let before = queue.len;
                        drop(queue);
                        self.evict_one_pending(now);
                        queue = self.pending.lock().unwrap();
                        if queue.len < before {
                            continue;
                        }
                    }
                    let (mut handshake, replaces) = match state {
                        Some(FlowState::Opening(prior))
                            if prior.accepts_peer_syn || prior.slot(direction).is_some() =>
                        {
                            let mut prior = prior;
                            if prior.slot(direction).is_none() {
                                prior.lookup = SynLookup::Crossing;
                            }
                            prior.set_slot(direction, sequence);
                            prior.last_syn_at = now;
                            (prior, None)
                        }
                        Some(FlowState::Open(stream)) => {
                            let mut handshake = PendingSyn::fresh(SynLookup::New, timestamp, now);
                            handshake.set_slot(direction, sequence);
                            handshake.replaces = Some(stream.id);
                            handshake.previous_opened_at = stream.opened_at;
                            (handshake, Some(stream.id))
                        }
                        _ => {
                            let mut handshake = PendingSyn::fresh(SynLookup::Cold, timestamp, now);
                            handshake.set_slot(direction, sequence);
                            (handshake, None)
                        }
                    };
                    if let Some((old_deadline, serial)) = prior_order {
                        queue.slots.remove(&(old_deadline, serial));
                        handshake.serial = serial;
                    } else {
                        handshake.serial = queue.next_serial;
                        queue.next_serial = queue.next_serial.wrapping_add(1);
                        queue.len += 1;
                    }
                    queue
                        .slots
                        .insert((handshake.deadline(), handshake.serial), key.clone());
                    self.entries
                        .insert(key.clone(), (FlowState::Opening(handshake), Instant::now()));
                    break replaces;
                };
                SynOutcome::Pending { replaces }
            }
        }
    }

    /// Drop timed-out handshakes from the front of the ordered map.
    pub fn expire_pending(&self, now: Instant) -> (usize, Option<FlowKey>) {
        let mut queue = self.pending.lock().unwrap();
        let mut removed = 0;
        let mut last = None;
        let mut scanned = 0usize;
        loop {
            if scanned >= 1024 {
                drop(queue);
                queue = self.pending.lock().unwrap();
                scanned = 0;
            }
            let Some((&(deadline, serial), key)) = queue.slots.first_key_value() else {
                break;
            };
            if deadline > now {
                break;
            }
            let key = key.clone();
            queue.slots.remove(&(deadline, serial));
            scanned += 1;
            let live = matches!(
                self.peek(&key),
                Some(FlowState::Opening(syn))
                    if syn.serial == serial && syn.deadline() == deadline
            );
            if !live {
                continue;
            }
            self.entries.remove(&key);
            queue.len = queue.len.saturating_sub(1);
            metrics::TCP_HANDSHAKE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
            removed += 1;
            last = Some(key);
        }
        (removed, last)
    }

    pub fn observe_syn_ack(&self, key: &FlowKey, direction: Direction, acknowledgement: u32) {
        let Some(mut entry) = self.entries.get_mut(key) else {
            return;
        };
        let (state, last_seen) = entry.value_mut();
        let opener = match state {
            FlowState::Open(stream) => stream.slot(opposite(direction)),
            FlowState::Opening(syn) => syn.slot(opposite(direction)),
        };
        if opener.map(|seq| seq.wrapping_add(1)) == Some(acknowledgement) {
            match state {
                FlowState::Open(stream) => stream.accepts_peer_syn = false,
                FlowState::Opening(syn) => syn.accepts_peer_syn = false,
            }
            *last_seen = Instant::now();
        }
    }

    /// Direct submissions can arrive concurrently without the broker's FIFO worker.
    pub async fn lock_direct(&self, key: &FlowKey) -> OwnedMutexGuard<()> {
        let lock = self.direct_locks.entry(key.clone()).or_default().clone();
        lock.lock_owned().await
    }

    /// Keep the id for data after a half-close. A later SYN starts a connection.
    pub fn close(&self, key: &FlowKey) -> Option<usize> {
        let mut queue = self.pending.lock().unwrap();
        match self.peek(key) {
            Some(FlowState::Open(stream)) => {
                if let Some(mut entry) = self.entries.get_mut(key) {
                    let (state, last_seen) = entry.value_mut();
                    *last_seen = Instant::now();
                    if let FlowState::Open(stream) = state {
                        stream.inbound_syn = None;
                        stream.outbound_syn = None;
                        stream.accepts_peer_syn = false;
                        stream.closed = true;
                    }
                }
                Some(stream.id)
            }
            Some(FlowState::Opening(syn)) => {
                queue.slots.remove(&(syn.deadline(), syn.serial));
                queue.len = queue.len.saturating_sub(1);
                self.entries.remove(key);
                None
            }
            None => None,
        }
    }

    pub fn evict_expired(&self) -> usize {
        let cutoff = Instant::now() - Duration::from_secs(self.ttl_secs);
        let mut removed = 0;
        self.entries.retain(|_, (state, last_seen)| {
            let expired = matches!(state, FlowState::Open(_)) && *last_seen < cutoff;
            removed += usize::from(expired);
            !expired
        });
        self.direct_locks
            .retain(|_, lock| Arc::strong_count(lock) > 1);
        removed
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethernet::IpVersion;

    fn packet(port: u16) -> PacketInfo {
        PacketInfo {
            payload: Vec::new(),
            timestamp_seconds: 0,
            timestamp_microseconds: 0,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: port,
            dst_ip: "192.0.2.2".parse().unwrap(),
            dst_port: 80,
            protocol: Protocol::TCP,
            ip_version: IpVersion::IPv4,
            stream_id: None,
            tcp_flags: 0,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            ttl: 64,
        }
    }

    fn key(port: u16) -> FlowKey {
        FlowKey::new(&packet(port), Arc::from("a"))
    }

    fn pending(first_packet_time: i64, now: Instant) -> PendingSyn {
        PendingSyn {
            inbound_syn: None,
            outbound_syn: None,
            accepts_peer_syn: true,
            lookup: SynLookup::Cold,
            first_packet_time,
            last_syn_at: now,
            replaces: None,
            previous_opened_at: None,
            serial: 0,
        }
    }

    fn opening(cache: &StreamsCache, key: &FlowKey) -> PendingSyn {
        match cache.state(key) {
            Some(FlowState::Opening(syn)) => syn,
            other => panic!("expected an opening, got {:?}", other.is_some()),
        }
    }

    #[test]
    fn syn_decision_reuses_folds_or_begins() {
        let now = Instant::now();
        let open = CachedStream::opened(7, Some(100), None);
        assert_eq!(
            syn_decision(Some(FlowState::Open(open)), Direction::Inbound, 100, now),
            SynDecision::Reuse
        );
        assert_eq!(
            syn_decision(Some(FlowState::Open(open)), Direction::Inbound, 101, now),
            SynDecision::Fold
        );
        assert_eq!(
            syn_decision(
                Some(FlowState::Open(open)),
                Direction::Inbound,
                101,
                now + Duration::from_secs(2)
            ),
            SynDecision::Begin
        );
        let closed = CachedStream {
            closed: true,
            ..CachedStream::opened(7, Some(100), None)
        };
        assert_eq!(
            syn_decision(Some(FlowState::Open(closed)), Direction::Inbound, 101, now),
            SynDecision::Begin
        );
        let without = CachedStream::without_syn(9);
        assert_eq!(
            syn_decision(Some(FlowState::Open(without)), Direction::Inbound, 101, now),
            SynDecision::Begin
        );
        assert_eq!(
            syn_decision(
                Some(FlowState::Opening(pending(0, now))),
                Direction::Inbound,
                101,
                now
            ),
            SynDecision::Begin
        );
        assert_eq!(
            syn_decision(None, Direction::Inbound, 101, now),
            SynDecision::Begin
        );
    }

    #[test]
    fn a_first_syn_waits_in_memory() {
        let cache = StreamsCache::new(60);
        let now = Instant::now();
        assert_eq!(
            cache.on_syn(&key(41000), Direction::Inbound, 100, 5, now),
            SynOutcome::Pending { replaces: None }
        );
        assert!(cache.is_pending(&key(41000)));
        assert!(cache.get(&key(41000)).is_none());
        assert_eq!(cache.pending_len(), 1);
    }

    #[test]
    fn a_matching_syn_reuses_the_generation() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let now = Instant::now();
        cache.insert(&key, CachedStream::opened(7, Some(100), None));
        assert_eq!(
            cache.on_syn(&key, Direction::Inbound, 100, 0, now),
            SynOutcome::Reuse(7)
        );
    }

    #[test]
    fn a_new_sequence_on_a_young_generation_folds() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        cache.insert(&key, CachedStream::opened(7, Some(100), None));
        assert_eq!(
            cache.on_syn(&key, Direction::Inbound, 101, 0, Instant::now()),
            SynOutcome::Fold(7)
        );
        assert_eq!(cache.get(&key).unwrap().inbound_syn, Some(100));
        assert_eq!(cache.pending_len(), 0);
    }

    #[test]
    fn a_new_sequence_on_an_old_generation_begins() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let old = CachedStream {
            opened_at: Some(Instant::now() - Duration::from_secs(2)),
            ..CachedStream::opened(7, Some(100), None)
        };
        cache.insert(&key, old);
        assert_eq!(
            cache.on_syn(&key, Direction::Inbound, 101, 0, Instant::now()),
            SynOutcome::Pending { replaces: Some(7) }
        );
        assert!(cache.get(&key).is_none());
        assert!(cache.is_pending(&key));
    }

    #[test]
    fn the_peer_syn_joins_a_pending_opening() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let now = Instant::now();
        cache.on_syn(&key, Direction::Inbound, 100, 5, now);
        cache.on_syn(&key, Direction::Outbound, 200, 6, now);
        let handshake = opening(&cache, &key);
        assert_eq!(handshake.inbound_syn, Some(100));
        assert_eq!(handshake.outbound_syn, Some(200));
        assert!(handshake.lookup == SynLookup::Crossing);
        assert_eq!(handshake.first_packet_time, 5);
        assert_eq!(cache.pending_len(), 1);
    }

    #[test]
    fn a_new_sequence_on_the_same_side_replaces_it() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let now = Instant::now();
        cache.on_syn(&key, Direction::Inbound, 100, 0, now);
        cache.on_syn(&key, Direction::Inbound, 300, 0, now);
        let handshake = opening(&cache, &key);
        assert_eq!(handshake.inbound_syn, Some(300));
        assert_eq!(handshake.outbound_syn, None);
        assert!(handshake.lookup == SynLookup::Cold);
    }

    #[test]
    fn a_syn_ack_confirms_a_pending_opening() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let now = Instant::now();
        cache.on_syn(&key, Direction::Inbound, 100, 0, now);
        cache.observe_syn_ack(&key, Direction::Outbound, 101);
        assert!(!opening(&cache, &key).accepts_peer_syn);
        cache.on_syn(&key, Direction::Outbound, 200, 0, now);
        let handshake = opening(&cache, &key);
        assert_eq!(handshake.inbound_syn, None);
        assert_eq!(handshake.outbound_syn, Some(200));
        assert_eq!(cache.pending_len(), 1);
    }

    #[test]
    fn a_wrong_syn_ack_leaves_the_opening_unconfirmed() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let now = Instant::now();
        cache.on_syn(&key, Direction::Inbound, 100, 0, now);
        cache.observe_syn_ack(&key, Direction::Outbound, 999);
        assert!(opening(&cache, &key).accepts_peer_syn);
    }

    #[test]
    fn the_third_packet_completes_the_handshake() {
        let now = Instant::now();
        let handshake = PendingSyn {
            inbound_syn: Some(u32::MAX),
            ..pending(0, now)
        };
        assert!(handshake.is_completed_by(Direction::Inbound, 0));
        assert!(!handshake.is_completed_by(Direction::Inbound, u32::MAX));
        assert!(!handshake.is_completed_by(Direction::Outbound, 0));
    }

    #[test]
    fn a_close_discards_a_pending_handshake() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        cache.on_syn(&key, Direction::Inbound, 100, 0, Instant::now());
        assert_eq!(cache.close(&key), None);
        assert!(!cache.is_pending(&key));
        assert_eq!(cache.pending_len(), 0);
    }

    #[test]
    fn a_close_keeps_the_open_generation_id() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        cache.insert(&key, CachedStream::opened(7, Some(100), None));
        assert_eq!(cache.close(&key), Some(7));
        let stream = cache.get(&key).unwrap();
        assert_eq!(stream.id, 7);
        assert!(stream.closed);
        assert!(!stream.matches_syn(Direction::Inbound, 100));
        assert!(stream.may_be_replaced(Instant::now()));
    }

    #[test]
    fn promotion_leaves_the_pending_count() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        cache.on_syn(&key, Direction::Inbound, 100, 0, Instant::now());
        cache.insert(&key, CachedStream::opened(8, Some(100), None));
        assert_eq!(cache.pending_len(), 0);
        assert!(!cache.is_pending(&key));
    }

    #[test]
    fn expired_handshakes_leave_and_refreshed_ones_wait() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let t0 = Instant::now();
        cache.on_syn(&key, Direction::Inbound, 100, 0, t0);
        assert_eq!(cache.expire_pending(t0 + Duration::from_secs(9)), (0, None));
        cache.on_syn(
            &key,
            Direction::Inbound,
            101,
            1,
            t0 + Duration::from_secs(5),
        );
        assert_eq!(
            cache.expire_pending(t0 + Duration::from_secs(11)),
            (0, None)
        );
        assert_eq!(
            cache.expire_pending(t0 + Duration::from_secs(15)),
            (1, Some(key.clone()))
        );
        assert!(!cache.is_pending(&key));
        assert_eq!(cache.pending_len(), 0);
    }

    #[test]
    fn a_promoted_entry_is_skipped_by_the_drain() {
        let cache = StreamsCache::new(60);
        let key = key(41000);
        let now = Instant::now();
        cache.on_syn(&key, Direction::Inbound, 100, 0, now);
        cache.insert(&key, CachedStream::opened(8, Some(100), None));
        assert_eq!(
            cache.expire_pending(Instant::now() + Duration::from_secs(11)),
            (0, None)
        );
        assert_eq!(cache.get(&key).unwrap().id, 8);
    }

    #[test]
    fn a_discarded_handshake_leaves_no_key() {
        let cache = StreamsCache::with_pending_cap(60, 4);
        let (a, b) = (key(41000), key(41001));
        let t0 = Instant::now();
        for i in 0..10_000u32 {
            let now = t0 + Duration::from_millis(u64::from(i));
            cache.on_syn(&a, Direction::Inbound, i, 0, now);
            cache.on_syn(&b, Direction::Inbound, i, 0, now);
            cache.close(&a);
            cache.close(&b);
        }
        assert_eq!(cache.pending_slots(), 0);
        assert_eq!(cache.pending_len(), 0);
    }

    #[test]
    fn the_cap_evicts_the_oldest_live_handshake_after_many_discards() {
        let cache = StreamsCache::with_pending_cap(60, 2);
        let (a, b) = (key(41000), key(41001));
        let t0 = Instant::now();
        for i in 0..10_000u32 {
            let now = t0 + Duration::from_millis(u64::from(i));
            cache.on_syn(&a, Direction::Inbound, i, 0, now);
            cache.on_syn(&b, Direction::Inbound, i, 0, now);
            cache.close(&a);
            cache.close(&b);
        }
        let (p, q, r) = (key(41002), key(41003), key(41004));
        cache.on_syn(&p, Direction::Inbound, 100, 0, t0);
        cache.on_syn(&q, Direction::Inbound, 100, 0, t0 + Duration::from_secs(1));
        cache.on_syn(&r, Direction::Inbound, 100, 0, t0 + Duration::from_secs(2));
        assert_eq!(cache.pending_len(), 2);
        assert!(!cache.is_pending(&p));
        assert!(cache.is_pending(&q));
        assert!(cache.is_pending(&r));
    }

    #[test]
    fn the_count_matches_the_entries_under_concurrency() {
        use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

        let cache = Arc::new(StreamsCache::with_pending_cap(60, 1000));
        let tick = Arc::new(AtomicU64::new(0));
        std::thread::scope(|scope| {
            for id in 0..8u16 {
                let cache = cache.clone();
                scope.spawn(move || {
                    let key = key(42000 + id);
                    let t0 = Instant::now();
                    for round in 0..20_001u32 {
                        let now = t0 + Duration::from_millis(u64::from(round));
                        cache.on_syn(&key, Direction::Inbound, round, 0, now);
                        match round % 3 {
                            0 => cache.insert(
                                &key,
                                CachedStream::opened(round as usize, Some(round), None),
                            ),
                            1 => {
                                cache.close(&key);
                            }
                            _ => {}
                        }
                    }
                });
            }
            let cache = cache.clone();
            scope.spawn(move || {
                let t0 = Instant::now();
                for _ in 0..5000u64 {
                    let step = tick.fetch_add(1, AtomicOrdering::Relaxed);
                    cache.expire_pending(t0 + Duration::from_secs(step / 100));
                }
            });
        });
        assert!(cache.pending_len() > 0);
        assert_eq!(cache.pending_len(), cache.opening_entries());
    }

    #[test]
    fn a_refreshed_handshake_keeps_its_place_in_order() {
        let cache = StreamsCache::new(60);
        let (a, b, c) = (key(41000), key(41001), key(41002));
        let t0 = Instant::now();
        cache.on_syn(&a, Direction::Inbound, 100, 0, t0);
        cache.on_syn(&b, Direction::Inbound, 100, 0, t0 + Duration::from_secs(5));
        cache.on_syn(&c, Direction::Inbound, 100, 0, t0 + Duration::from_secs(3));
        cache.on_syn(&a, Direction::Inbound, 101, 0, t0 + Duration::from_secs(2));
        assert_eq!(
            cache.expire_pending(t0 + Duration::from_secs(10)),
            (0, None)
        );
        assert_eq!(
            cache.expire_pending(t0 + Duration::from_secs(12)),
            (1, Some(a.clone()))
        );
        assert!(!cache.is_pending(&a));
        assert!(cache.is_pending(&b));
        assert!(cache.is_pending(&c));
    }

    #[test]
    fn a_refresh_racing_the_drain_keeps_the_count() {
        use std::sync::Barrier;

        let cache = Arc::new(StreamsCache::with_pending_cap(60, 1000));
        let t0 = Instant::now();
        let barrier = Arc::new(Barrier::new(9));
        std::thread::scope(|scope| {
            for id in 0..8u16 {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    let key = key(43000 + id);
                    cache.on_syn(&key, Direction::Inbound, 100, 0, t0);
                    barrier.wait();
                    for round in 0..50_000u32 {
                        cache.on_syn(
                            &key,
                            Direction::Inbound,
                            101 + round,
                            0,
                            t0 + Duration::from_secs(2),
                        );
                    }
                });
            }
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            scope.spawn(move || {
                barrier.wait();
                for _ in 0..50_000u32 {
                    cache.expire_pending(t0 + Duration::from_secs(12));
                }
            });
        });
        for id in 0..8u16 {
            cache.on_syn(
                &key(43000 + id),
                Direction::Inbound,
                200_000 + u32::from(id),
                0,
                t0 + Duration::from_secs(2),
            );
        }
        assert_eq!(cache.pending_len(), 8);
        assert_eq!(cache.opening_entries(), 8);
    }

    #[test]
    fn the_cap_evicts_the_oldest_pending() {
        let cache = StreamsCache::with_pending_cap(60, 2);
        let (a, b, c) = (key(41000), key(41001), key(41002));
        let t0 = Instant::now();
        cache.on_syn(&a, Direction::Inbound, 100, 0, t0);
        cache.on_syn(&b, Direction::Inbound, 100, 0, t0 + Duration::from_secs(1));
        cache.on_syn(&c, Direction::Inbound, 100, 0, t0 + Duration::from_secs(2));
        assert_eq!(cache.pending_len(), 2);
        assert!(!cache.is_pending(&a));
        assert!(cache.is_pending(&b));
        assert!(cache.is_pending(&c));
    }

    #[test]
    fn the_cap_counts_a_promoted_entry_as_free() {
        let cache = StreamsCache::with_pending_cap(60, 2);
        let (a, b, c) = (key(41000), key(41001), key(41002));
        let t0 = Instant::now();
        cache.on_syn(&a, Direction::Inbound, 100, 0, t0);
        cache.on_syn(&b, Direction::Inbound, 100, 0, t0);
        cache.insert(&a, CachedStream::opened(8, Some(100), None));
        cache.on_syn(&c, Direction::Inbound, 100, 0, t0);
        assert!(cache.is_pending(&b));
        assert!(cache.is_pending(&c));
        assert_eq!(cache.pending_len(), 2);
    }

    #[test]
    fn the_drain_skips_a_closed_entry() {
        let cache = StreamsCache::new(60);
        let (a, b) = (key(41000), key(41001));
        let t0 = Instant::now();
        cache.on_syn(&a, Direction::Inbound, 100, 0, t0);
        cache.close(&a);
        cache.on_syn(&b, Direction::Inbound, 100, 0, t0 + Duration::from_secs(5));
        assert_eq!(
            cache.expire_pending(t0 + Duration::from_secs(11)),
            (0, None)
        );
        assert!(cache.is_pending(&b));
    }

    #[test]
    fn evict_expired_keeps_pending_entries() {
        let cache = StreamsCache::new(0);
        let key = key(41000);
        cache.on_syn(&key, Direction::Inbound, 100, 0, Instant::now());
        assert_eq!(cache.evict_expired(), 0);
        assert!(cache.is_pending(&key));
    }

    #[test]
    fn describe_names_agent_and_both_endpoints() {
        assert_eq!(
            key(41000).describe(),
            "agent a tcp 192.0.2.1:41000 <> 192.0.2.2:80"
        );
    }
}
