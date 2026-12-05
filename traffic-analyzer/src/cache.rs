use crate::configuration::updater::dto;
use crate::proto_schema::ProtoSchema;
use dashmap::DashMap;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;
pub mod services;
pub mod streams;
pub use services::ServicesCache;
pub use streams::StreamsCache;

/// Per-agent state the packet consumer resolves service and direction with.
/// Wildcard machine IPs (0.0.0.0 / ::) are stored as-is for protocol+port matching.
#[derive(Debug, Clone)]
pub struct AgentRegistryEntry {
    pub machine_ip: Option<IpAddr>,
    pub revision: u64,
    /// None until a source names the agent's services; an empty set is a
    /// real value, an agent bound to no service matches none.
    pub service_ids: Option<Arc<HashSet<usize>>>,
}

pub struct Cache {
    /// Id-ordered so "first match" is the lowest id, not map order.
    pub services: Arc<RwLock<BTreeMap<usize, dto::Service>>>,
    pub streams: Arc<StreamsCache>,
    pub stream_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    pub proto_schemas: Arc<RwLock<HashMap<usize, ProtoSchema>>>,
    /// Registry entries by agent_id (warm from agent_config, updated by
    /// AgentConfigSnapshot updates).
    pub agent_registry: Arc<RwLock<HashMap<String, AgentRegistryEntry>>>,
    /// TCP lifecycle: tuple keys where a plain SYN opened a connection that
    /// has not carried data yet — a repeated plain SYN is a retransmission
    /// and must reuse the stream, not fork a new one. Cleared by the first
    /// payload-bearing packet on the tuple or by FIN/RST.
    syn_pending: Arc<DashMap<String, ()>>,
    /// TCP lifecycle: stream ids seen closing (FIN/RST) or retired by a new
    /// SYN on the same tuple, waiting for the batch flusher to run the
    /// deferred `UPDATE stream SET active = false`.
    closed_streams: Arc<DashMap<usize, ()>>,
    /// Per-stream data-packet position counter for the DSL's
    /// stream_packet_count; entries die with the stream's cache entry.
    stream_packet_counts: Arc<DashMap<usize, AtomicU64>>,
}

impl Cache {
    pub fn new(stream_ttl_secs: u64) -> Self {
        Cache {
            services: Arc::new(RwLock::new(BTreeMap::new())),
            streams: Arc::new(StreamsCache::new(stream_ttl_secs)),
            stream_locks: Arc::new(DashMap::new()),
            proto_schemas: Arc::new(RwLock::new(HashMap::new())),
            agent_registry: Arc::new(RwLock::new(HashMap::new())),
            syn_pending: Arc::new(DashMap::new()),
            closed_streams: Arc::new(DashMap::new()),
            stream_packet_counts: Arc::new(DashMap::new()),
        }
    }

    /// One revision gate for both fields: an agent must never pair one
    /// revision's address with another revision's services. None keeps the known value.
    pub fn apply_agent_state(
        &self,
        agent_id: &str,
        machine_ip: Option<IpAddr>,
        service_ids: Option<HashSet<usize>>,
        revision: u64,
    ) {
        let mut registry = self.agent_registry.write().unwrap();
        let entry = registry
            .entry(agent_id.to_string())
            .or_insert(AgentRegistryEntry {
                machine_ip,
                revision: 0,
                service_ids: None,
            });
        if revision >= entry.revision {
            if machine_ip.is_some() {
                entry.machine_ip = machine_ip;
            }
            if let Some(ids) = service_ids {
                entry.service_ids = Some(Arc::new(ids));
            }
            entry.revision = revision;
        }
    }

    pub fn agent_machine_ip(&self, agent_id: &str) -> Option<IpAddr> {
        self.agent_registry
            .read()
            .unwrap()
            .get(agent_id)
            .and_then(|e| e.machine_ip)
    }

    /// None means no source named the services yet: the matcher then
    /// keeps its fallback over every service.
    pub fn agent_service_ids(&self, agent_id: &str) -> Option<Arc<HashSet<usize>>> {
        self.agent_registry
            .read()
            .unwrap()
            .get(agent_id)
            .and_then(|e| e.service_ids.clone())
    }

    pub fn agent_registry_len(&self) -> usize {
        self.agent_registry.read().unwrap().len()
    }

    pub fn mark_syn_pending(&self, key: &str) {
        self.syn_pending.insert(key.to_string(), ());
    }

    pub fn clear_syn_pending(&self, key: &str) {
        self.syn_pending.remove(key);
    }

    pub fn syn_pending(&self, key: &str) -> bool {
        self.syn_pending.contains_key(key)
    }

    /// Queue a stream id for the deferred active=false flush. Idempotent;
    /// drained by the batch flusher (re-queued there on UPDATE failure so
    /// the next batch retries).
    pub fn mark_stream_closed(&self, stream_id: usize) {
        self.closed_streams.insert(stream_id, ());
    }

    /// Take all queued stream ids for the close flush (removed optimistically;
    /// a failed UPDATE re-queues them via `requeue_closed_streams`, and a
    /// concurrent FIN for an id already being flushed only re-marks the same
    /// idempotent active=false).
    pub fn drain_closed_streams(&self) -> Vec<usize> {
        let ids: Vec<usize> = self.closed_streams.iter().map(|e| *e.key()).collect();
        for id in &ids {
            self.closed_streams.remove(id);
        }
        ids
    }

    /// Re-queue ids whose close UPDATE failed (retry on next batch).
    pub fn requeue_closed_streams(&self, ids: &[usize]) {
        for id in ids {
            self.closed_streams.insert(*id, ());
        }
    }

    /// 1-based position of the current packet within its stream, for the
    /// DSL's stream_packet_count field.
    pub fn bump_stream_packets(&self, stream_id: usize) -> u64 {
        let counter = self
            .stream_packet_counts
            .entry(stream_id)
            .or_insert(AtomicU64::new(0));
        counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Drop a stream's counter with the stream's cache entry (a retired
    /// tuple never accumulates packets again).
    pub fn clear_stream_packets(&self, stream_id: usize) {
        self.stream_packet_counts.remove(&stream_id);
    }

    pub fn cleanup_unused_locks(&self) {
        let keys_to_remove: Vec<String> = self
            .stream_locks
            .iter()
            .filter_map(|entry| {
                if !self.streams.contains_key(entry.key()) {
                    Some(entry.key().clone())
                } else {
                    None
                }
            })
            .collect();
        for key in keys_to_remove {
            self.stream_locks.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_service() -> dto::Service {
        dto::Service {
            name: "team-site".into(),
            port: 8080,
            protocol: dto::TransportProto::Tcp,
            chunked_transfer_encoding: false,
            decrypt_tls: false,
            inflate_websockets: false,
            merge_adjacent_packets: false,
            urldecode: false,
            http_parse: false,
        }
    }

    fn set(ids: &[usize]) -> HashSet<usize> {
        ids.iter().copied().collect()
    }

    /// Sorted ids so an assertion does not depend on the set's order.
    fn stored(cache: &Cache, agent_id: &str) -> Option<Vec<usize>> {
        cache.agent_service_ids(agent_id).map(|ids| {
            let mut ids: Vec<usize> = ids.iter().copied().collect();
            ids.sort_unstable();
            ids
        })
    }

    fn addr(value: &str) -> Option<IpAddr> {
        Some(value.parse().unwrap())
    }

    #[test]
    fn services_iterate_in_id_order() {
        let cache = Cache::new(60);
        for id in [3usize, 1, 2] {
            cache.services.write().unwrap().insert(id, sample_service());
        }
        let ids: Vec<usize> = cache.services.read().unwrap().keys().copied().collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn agent_snapshot_stores_machine_ip_and_service_set() {
        let cache = Cache::new(60);
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[1, 4])), 5);
        assert_eq!(cache.agent_machine_ip("a1"), addr("10.0.0.5"));
        assert_eq!(stored(&cache, "a1"), Some(vec![1, 4]));
    }

    #[test]
    fn service_set_is_stored_without_a_machine_ip() {
        let cache = Cache::new(60);
        cache.apply_agent_state("a2", None, Some(set(&[3])), 1);
        assert_eq!(cache.agent_machine_ip("a2"), None);
        assert_eq!(stored(&cache, "a2"), Some(vec![3]));

        // An unparseable machine IP must not roll back a known one.
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[1])), 5);
        cache.apply_agent_state("a1", None, Some(set(&[2])), 6);
        assert_eq!(cache.agent_machine_ip("a1"), addr("10.0.0.5"));
        assert_eq!(stored(&cache, "a1"), Some(vec![2]));
    }

    #[test]
    fn older_revision_is_ignored_for_both_fields() {
        let cache = Cache::new(60);
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[1, 4])), 5);
        cache.apply_agent_state("a1", addr("10.9.9.9"), Some(set(&[2])), 4);
        assert_eq!(cache.agent_machine_ip("a1"), addr("10.0.0.5"));
        assert_eq!(stored(&cache, "a1"), Some(vec![1, 4]));

        // Newer revision applies; unknown agents resolve to None.
        cache.apply_agent_state("a1", addr("10.0.0.7"), Some(set(&[2])), 6);
        assert_eq!(cache.agent_machine_ip("a1"), addr("10.0.0.7"));
        assert_eq!(stored(&cache, "a1"), Some(vec![2]));
        assert_eq!(cache.agent_machine_ip("ghost"), None);
    }

    #[test]
    fn equal_revision_reapplies() {
        let cache = Cache::new(60);
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[1, 4])), 5);
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[2])), 5);
        assert_eq!(stored(&cache, "a1"), Some(vec![2]));
    }

    #[test]
    fn empty_service_set_is_a_known_value() {
        let cache = Cache::new(60);
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[1])), 5);
        cache.apply_agent_state("a1", addr("10.0.0.5"), Some(set(&[])), 6);
        assert_eq!(stored(&cache, "a1"), Some(vec![]));
    }

    #[test]
    fn agent_without_a_snapshot_has_no_service_set() {
        let cache = Cache::new(60);
        assert_eq!(cache.agent_service_ids("ghost"), None);

        // A source that names no services leaves the set unknown.
        cache.apply_agent_state("a1", addr("10.0.0.5"), None, 2);
        assert_eq!(cache.agent_machine_ip("a1"), addr("10.0.0.5"));
        assert_eq!(cache.agent_service_ids("a1"), None);

        // A later source without a set never erases a recorded one.
        cache.apply_agent_state("a2", addr("10.0.0.6"), Some(set(&[7])), 2);
        cache.apply_agent_state("a2", None, None, 3);
        assert_eq!(stored(&cache, "a2"), Some(vec![7]));
    }

    #[test]
    fn stream_packet_counter_increments_and_clears() {
        let cache = Cache::new(60);
        assert_eq!(cache.bump_stream_packets(7), 1);
        assert_eq!(cache.bump_stream_packets(7), 2);
        // Another stream counts independently.
        assert_eq!(cache.bump_stream_packets(8), 1);
        cache.clear_stream_packets(7);
        assert_eq!(
            cache.bump_stream_packets(7),
            1,
            "the counter starts over after the clear"
        );
    }
}
