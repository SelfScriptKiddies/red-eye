use crate::ethernet::{PacketInfo, Protocol};
use crate::process_packet::Direction;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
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
}

#[derive(Clone, Copy)]
pub struct CachedStream {
    pub id: usize,
    pub inbound_syn: Option<u32>,
    pub outbound_syn: Option<u32>,
    /// Only a locally observed, unconfirmed opening can acquire a peer SYN.
    pub accepts_peer_syn: bool,
}

impl CachedStream {
    pub fn without_syn(id: usize) -> Self {
        Self {
            id,
            inbound_syn: None,
            outbound_syn: None,
            accepts_peer_syn: false,
        }
    }

    fn sequence(&self, direction: Direction) -> Option<u32> {
        match direction {
            Direction::Inbound => self.inbound_syn,
            Direction::Outbound => self.outbound_syn,
        }
    }

    pub fn matches_syn(&self, direction: Direction, sequence: u32) -> bool {
        self.sequence(direction) == Some(sequence)
    }

    pub fn missing_peer_syn(&self, direction: Direction) -> bool {
        self.accepts_peer_syn
            && self.sequence(direction).is_none()
            && (self.inbound_syn.is_some() || self.outbound_syn.is_some())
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
    pub direction: Direction,
    pub sequence: u32,
    pub lookup: SynLookup,
    pub closed: bool,
}

#[derive(Clone, Copy)]
pub enum FlowState {
    Open(CachedStream),
    Opening(PendingSyn),
}

pub struct StreamsCache {
    entries: DashMap<FlowKey, (FlowState, Instant)>,
    direct_locks: DashMap<FlowKey, Arc<Mutex<()>>>,
    ttl_secs: u64,
}

impl StreamsCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            entries: DashMap::new(),
            direct_locks: DashMap::new(),
            ttl_secs,
        }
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
        self.entries
            .insert(key.clone(), (FlowState::Open(stream), Instant::now()));
    }

    pub fn begin(&self, key: &FlowKey, syn: PendingSyn) {
        self.entries
            .insert(key.clone(), (FlowState::Opening(syn), Instant::now()));
    }

    pub fn observe_syn_ack(&self, key: &FlowKey, direction: Direction, acknowledgement: u32) {
        let Some(mut entry) = self.entries.get_mut(key) else {
            return;
        };
        let (FlowState::Open(stream), last_seen) = entry.value_mut() else {
            return;
        };
        let opener = match direction {
            Direction::Inbound => stream.outbound_syn,
            Direction::Outbound => stream.inbound_syn,
        };
        if opener.map(|seq| seq.wrapping_add(1)) == Some(acknowledgement) {
            stream.accepts_peer_syn = false;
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
        let mut entry = self.entries.get_mut(key)?;
        let (stream, last_seen) = entry.value_mut();
        *last_seen = Instant::now();
        match stream {
            FlowState::Open(stream) => {
                *stream = CachedStream::without_syn(stream.id);
                Some(stream.id)
            }
            FlowState::Opening(syn) => {
                syn.closed = true;
                None
            }
        }
    }

    pub fn evict_expired(&self) -> usize {
        let cutoff = Instant::now() - Duration::from_secs(self.ttl_secs);
        let mut removed = 0;
        self.entries.retain(|_, (_, last_seen)| {
            let expired = *last_seen < cutoff;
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
