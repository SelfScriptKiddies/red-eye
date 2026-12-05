use crate::cache;
use crate::configuration::ApplicationConfig;
use crate::message_broker::create_consumer;
use crate::wire::{self, SettingsEnvelope, WireAgentConfigSnapshot, WireConfigSync};
use anyhow::Result;
use async_nats::{
    jetstream::{
        self,
        consumer::{pull, AckPolicy},
        stream,
    },
    Client,
};
use futures::StreamExt;
use log::{debug, error, info, trace};
use prost::Message as _;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

// Wire v4: coordinated between-games upgrade; v3 producers/consumers are
// unsupported and rejected by the version gate below.
pub const SETTINGS_WIRE_VERSION: u32 = 4;

/// JetStream stream carrying settings updates. New name for v4: the v4
/// subject (updates_v4) differs from the v3 one, so history is not migrated.
pub const SETTINGS_STREAM_NAME: &str = "SETTINGS_UPDATES_V4";

/// Configuration history is bounded; snapshots are complete, so expired
/// history is recoverable via warm-up + reconciliation instead of
/// unbounded stream growth.
pub const SETTINGS_STREAM_MAX_AGE_SECS: u64 = 7 * 24 * 3600;

pub mod dto {
    // FilterDirection lives with the filter types (filters::filterDTO) so the
    // filters storage can use it without depending on the configuration module.
    pub use crate::filters::filterDTO::FilterDirection;
    use crate::filters::spec::{
        Action, FilterSpec, GroupBy, IpEndpointSel, MatcherSpec, Targets, ThresholdCfg,
    };
    use crate::wire::red_eye::wire::IpEndpoint;
    use crate::wire::{WireFilter, WireFilterDirection, WireProtocol, WireService};
    use log::warn;
    use std::net::IpAddr;

    /// Transport protocol of a service. Unknown wire values must never
    /// degrade into a guess (silently treating UDP as TCP would misroute
    /// traffic), so an unrecognized protocol makes the whole service
    /// mapping fail and the caller skips it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TransportProto {
        Tcp,
        Udp,
    }

    impl TransportProto {
        pub fn from_wire(value: i32) -> Option<Self> {
            WireProtocol::try_from(value).ok().map(|p| match p {
                WireProtocol::Tcp => TransportProto::Tcp,
                WireProtocol::Udp => TransportProto::Udp,
            })
        }

        /// DB-facing spelling (service.protocol)
        pub fn as_str(&self) -> &'static str {
            match self {
                TransportProto::Tcp => "TCP",
                TransportProto::Udp => "UDP",
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct Service {
        pub name: String,
        pub port: u16,
        pub protocol: TransportProto,
        pub chunked_transfer_encoding: bool,
        pub decrypt_tls: bool,
        pub inflate_websockets: bool,
        pub merge_adjacent_packets: bool,
        pub urldecode: bool,
        pub http_parse: bool,
    }

    /// None when the wire entry carries data this build cannot interpret
    /// faithfully (unknown protocol enum, port outside 1..=65535): the
    /// caller drops that service instead of reinterpreting it.
    pub fn service_from_wire(service: &WireService) -> Option<Service> {
        let protocol = TransportProto::from_wire(service.protocol)?;
        let port = u16::try_from(service.port).ok()?;
        if port == 0 {
            return None;
        }
        Some(Service {
            name: service.name.clone(),
            port,
            protocol,
            chunked_transfer_encoding: service.chunked_transfer_encoding,
            decrypt_tls: service.decrypt_tls,
            inflate_websockets: service.inflate_websockets,
            merge_adjacent_packets: service.merge_adjacent_packets,
            urldecode: service.urldecode,
            http_parse: service.http_parse,
        })
    }

    /// Map the unified wire filter (plus its op id) onto the analyzer
    /// FilterSpec. None when the entry cannot be interpreted faithfully
    /// (unknown action, invalid CIDR, invalid UTF-8): the caller drops it
    /// instead of guessing, and periodic reconciliation re-reads the DB.
    pub fn filter_spec_from_wire(id: u64, filter: &WireFilter) -> Option<FilterSpec> {
        let direction = match WireFilterDirection::try_from(filter.direction) {
            Ok(WireFilterDirection::Inbound) => FilterDirection::Inbound,
            Ok(WireFilterDirection::Outbound) => FilterDirection::Outbound,
            _ => FilterDirection::Both,
        };
        let action = match filter.action.as_str() {
            "" => Action::Tag,
            other => Action::from_wire_str(other)?,
        };

        let matcher = match filter.filter_type.as_str() {
            // A URL-sourced filter is a container; its pattern rows arrive
            // as filters of their own.
            "url" => return None,
            "ip_cidr" => {
                let (addr_text, prefix) = match filter.ip_network.rsplit_once('/') {
                    Some((a, p)) => (a, p.parse::<u8>().ok()?),
                    None => (filter.ip_network.as_str(), 0),
                };
                let addr: IpAddr = addr_text.parse().ok()?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                let prefix = if filter.ip_network.contains('/') {
                    prefix
                } else {
                    max
                };
                if prefix > max {
                    return None;
                }
                let endpoint = match IpEndpoint::try_from(filter.ip_endpoint) {
                    Ok(IpEndpoint::Dst) => IpEndpointSel::Dst,
                    _ => IpEndpointSel::Src,
                };
                MatcherSpec::IpCidr {
                    network: addr,
                    prefix,
                    endpoint,
                }
            }
            "expression" => MatcherSpec::Expression {
                source: String::from_utf8(filter.filter_payload.clone()).ok()?,
            },
            other => MatcherSpec::Payload {
                kind: other.to_string(),
                payload: filter.filter_payload.clone(),
            },
        };

        let threshold = filter.threshold.as_ref().and_then(|t| {
            let count = t.count;
            let window = t.window_seconds;
            if count == 0 || window == 0 {
                warn!(
                    "Filter {} carries an invalid threshold, ignoring it (immediate action)",
                    filter.pattern_name
                );
                return None;
            }
            let group_by = match t.group_by.as_str() {
                "stream" => GroupBy::Stream,
                "service" => GroupBy::Service,
                _ => GroupBy::RemoteIp,
            };
            Some(ThresholdCfg {
                count,
                window_secs: window,
                group_by,
                cooldown_secs: t.cooldown_seconds,
                block_secs: t.block_seconds.max(1),
            })
        });

        let targets = Targets {
            services_all: filter.services_all,
            service_ids: filter.service_ids.iter().copied().collect(),
            agents_all: filter.agents_all,
            agent_ids: filter.agent_ids.iter().cloned().collect(),
        };

        Some(FilterSpec {
            id,
            name: filter.pattern_name.clone(),
            direction,
            action,
            enabled: filter.enabled,
            revision: filter.revision,
            targets,
            threshold,
            expires_at_ms: filter.expires_at_ms,
            matcher,
        })
    }
}

/// Decode the versioned settings envelope.
/// Malformed payloads and version desync are clean errors
fn decode_settings_update(payload: &[u8]) -> Result<SettingsEnvelope, String> {
    let envelope =
        SettingsEnvelope::decode(payload).map_err(|e| format!("protobuf decode failed: {e}"))?;
    if envelope.version != SETTINGS_WIRE_VERSION {
        return Err(format!(
            "unknown settings wire version {} (expected {}) - backend/analyzer skew?",
            envelope.version, SETTINGS_WIRE_VERSION
        ));
    }
    Ok(envelope)
}

pub struct UpdateListener {
    client: Client,
    uuid: String,
}

impl UpdateListener {
    /// Construction failure is contained by the caller's supervised retry
    /// loop, never an unwrap: packet ingestion must survive NATS being down.
    pub async fn new(config: &ApplicationConfig) -> Result<Self> {
        let client = create_consumer(config).await?;

        Ok(UpdateListener {
            client,
            uuid: config.service_uuid.clone(),
        })
    }

    pub async fn listen_to_updates(self, subject: &str, cache: Arc<cache::Cache>) -> Result<()> {
        info!("Starting to consume packets from topic {}", subject);
        let js = jetstream::new(self.client.clone());
        let stream = js
            .create_stream(stream::Config {
                // Added version for loud errors
                name: SETTINGS_STREAM_NAME.to_string(),
                max_age: std::time::Duration::from_secs(SETTINGS_STREAM_MAX_AGE_SECS),
                subjects: vec![subject.to_string()],
                ..Default::default()
            })
            .await?;

        let consumer = stream
            .create_consumer(pull::Config {
                durable_name: Some(self.uuid),
                filter_subject: subject.to_string(),
                ack_policy: AckPolicy::Explicit,
                ..Default::default()
            })
            .await?;

        let mut messages = consumer.messages().await?;
        info!(
            "Starting to consume settings updates from topic {}",
            &subject
        );

        while let Some(message) = messages.next().await {
            match message {
                Ok(message) => {
                    let payload = message.payload.to_vec();

                    let envelope = match decode_settings_update(&payload) {
                        Ok(e) => e,
                        Err(e) => {
                            error!(
                                "Error decoding settings update ({} bytes): {}",
                                payload.len(),
                                e
                            );
                            // Ack anyway: a message this consumer cannot parse
                            // will never become parseable on retry
                            if let Err(ack_err) = message.ack().await {
                                error!("Error acknowledging undecodable update: {}", ack_err);
                            }
                            continue;
                        }
                    };

                    trace!("Received update: {:?}", envelope);

                    match envelope.update {
                        Some(wire::settings_envelope::Update::ServiceAdd(op)) => {
                            debug!(
                                "Received service add: (id={}, service={:?})",
                                op.id, op.service
                            );
                            if let Some((index, service)) = service_op(op) {
                                cache.services.write().unwrap().insert(index, service);
                            }
                        }
                        Some(wire::settings_envelope::Update::ServiceUpdate(op)) => {
                            debug!(
                                "Received service update: (id={}, service={:?})",
                                op.id, op.service
                            );
                            if let Some((index, service)) = service_op(op) {
                                cache.services.write().unwrap().insert(index, service);
                            }
                        }
                        Some(wire::settings_envelope::Update::ServiceRemove(index)) => {
                            debug!("Received service remove: (id={})", index);
                            cache.services.write().unwrap().remove(&(index as usize));
                        }
                        Some(wire::settings_envelope::Update::FilterAdd(op)) => {
                            debug!(
                                "Received filter add: (id={}, filter={:?})",
                                op.id, op.filter
                            );
                            if let Some(spec) = op
                                .filter
                                .as_ref()
                                .and_then(|f| dto::filter_spec_from_wire(op.id, f))
                            {
                                crate::filters::add_filter(spec);
                            }
                        }
                        Some(wire::settings_envelope::Update::FilterUpdate(op)) => {
                            debug!(
                                "Received filter update: (id={}, filter={:?})",
                                op.id, op.filter
                            );
                            if let Some(spec) = op
                                .filter
                                .as_ref()
                                .and_then(|f| dto::filter_spec_from_wire(op.id, f))
                            {
                                crate::filters::edit_filter(spec);
                            }
                        }
                        Some(wire::settings_envelope::Update::FilterRemove(index)) => {
                            debug!("Received filter remove: {}", index);
                            crate::filters::remove_filter(index);
                        }
                        Some(wire::settings_envelope::Update::ConfigSync(sync)) => {
                            apply_config_sync(sync, &cache);
                        }
                        // The analyzer needs the machine IP for direction and
                        // the service set to tell same-port services apart.
                        Some(wire::settings_envelope::Update::AgentSnapshot(snapshot)) => {
                            apply_agent_snapshot(snapshot, &cache);
                        }
                        None => {
                            error!("Settings update envelope carries no update variant");
                        }
                    }

                    // Commit message after cloning payload
                    match message.ack().await {
                        Ok(_) => (),
                        Err(e) => {
                            error!("Error acknowledging message: {}", e);
                        }
                    }
                }
                Err(e) => {
                    error!("Error receiving message: {}", e);
                }
            }
        }
        Ok(())
    }
}

fn apply_agent_snapshot(snapshot: WireAgentConfigSnapshot, cache: &cache::Cache) {
    let mut machine_ip = None;
    if let Some(network) = &snapshot.network {
        match network.machine_ip.parse::<IpAddr>() {
            Ok(parsed) => machine_ip = Some(parsed),
            Err(_) => debug!(
                "Snapshot for agent '{}' carries unparseable machine_ip, keeping the known one",
                snapshot.agent_id
            ),
        }
    }
    let service_ids: HashSet<usize> = snapshot
        .services
        .iter()
        .filter_map(|service| usize::try_from(service.id).ok())
        .collect();
    debug!(
        "Agent snapshot: agent '{}' machine_ip={:?} services={} revision={}",
        snapshot.agent_id,
        machine_ip,
        service_ids.len(),
        snapshot.revision
    );
    cache.apply_agent_state(
        &snapshot.agent_id,
        machine_ip,
        Some(service_ids),
        snapshot.revision,
    );
}

fn service_op(op: wire::WireServiceOp) -> Option<(usize, dto::Service)> {
    let id = usize::try_from(op.id).ok()?;
    let service = dto::service_from_wire(op.service.as_ref()?)?;
    Some((id, service))
}

fn apply_config_sync(sync: WireConfigSync, cache: &Arc<cache::Cache>) {
    info!(
        "Received config sync: {} services, {} filters",
        sync.services.len(),
        sync.filters.len()
    );

    // Sync services
    let mut incoming_ids: HashSet<usize> = HashSet::new();
    let mut missing: Vec<(usize, dto::Service)> = Vec::new();
    let to_remove: Vec<usize> = {
        let services_cache = cache.services.read().unwrap();
        for op in &sync.services {
            // Entries this build cannot interpret faithfully (unknown
            // protocol, id or port overflow) are skipped: the service
            // degrades to unknown-service drops instead of being
            // reinterpreted, and periodic reconciliation re-reads the DB.
            let Some((id, service)) = service_op(op.clone()) else {
                debug!(
                    "Skipping service entry id={} that cannot be mapped safely",
                    op.id
                );
                continue;
            };
            incoming_ids.insert(id);
            if !services_cache.contains_key(&id) {
                missing.push((id, service));
            }
        }
        let existing_ids: HashSet<usize> = services_cache.keys().cloned().collect();
        existing_ids.difference(&incoming_ids).cloned().collect()
    };

    if !missing.is_empty() || !to_remove.is_empty() {
        debug!(
            "Services sync: adding {} missing, removing {} stale",
            missing.len(),
            to_remove.len()
        );

        // The read guard above is scoped on purpose: std RwLock is not
        // reentrant, so a write taken while it lives deadlocks this thread.
        let mut services_cache = cache.services.write().unwrap();
        for id in to_remove {
            services_cache.remove(&id);
        }
        for (id, service) in missing {
            services_cache.insert(id, service);
        }
    } else {
        debug!("Services sync: no changes needed");
    }

    // Sync filters: a full replacement with per-id revision gates (a
    // spec older than the registered revision keeps the registered state).
    let specs: Vec<crate::filters::spec::FilterSpec> = sync
        .filters
        .iter()
        .filter_map(|op| dto::filter_spec_from_wire(op.id, op.filter.as_ref()?))
        .collect();
    crate::filters::sync_filters(specs);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    fn envelope(update: Option<wire::settings_envelope::Update>) -> Vec<u8> {
        SettingsEnvelope {
            version: SETTINGS_WIRE_VERSION,
            update,
        }
        .encode_to_vec()
    }

    fn sample_service_op(id: u64) -> wire::WireServiceOp {
        wire::WireServiceOp {
            id,
            service: Some(wire::WireService {
                name: "team-site".into(),
                port: 8080,
                chunked_transfer_encoding: true,
                decrypt_tls: false,
                inflate_websockets: true,
                merge_adjacent_packets: false,
                urldecode: true,
                http_parse: true,
                id,
                protocol: wire::WireProtocol::Tcp as i32,
                is_global: true,
            }),
        }
    }

    fn config_sync(service_ids: &[u64]) -> WireConfigSync {
        WireConfigSync {
            services: service_ids
                .iter()
                .map(|id| sample_service_op(*id))
                .collect(),
            filters: Vec::new(),
        }
    }

    fn seed_service(cache: &cache::Cache, id: u64) {
        let (id, service) = service_op(sample_service_op(id)).unwrap();
        cache.services.write().unwrap().insert(id, service);
    }

    fn agent_snapshot(
        revision: u64,
        machine_ip: Option<&str>,
        service_ids: &[u64],
    ) -> WireAgentConfigSnapshot {
        WireAgentConfigSnapshot {
            revision,
            agent_id: "a1".into(),
            network: machine_ip.map(|ip| wire::WireAgentNetworkSettings {
                interface: "eth0".into(),
                machine_ip: ip.into(),
            }),
            services: service_ids
                .iter()
                .map(|id| sample_service_op(*id).service.unwrap())
                .collect(),
            desired_proxies: Vec::new(),
            filters: Vec::new(),
            blocks: Vec::new(),
        }
    }

    /// Sorted ids so an assertion does not depend on the set's order.
    fn stored_service_ids(cache: &cache::Cache, agent_id: &str) -> Option<Vec<usize>> {
        cache.agent_service_ids(agent_id).map(|ids| {
            let mut ids: Vec<usize> = ids.iter().copied().collect();
            ids.sort_unstable();
            ids
        })
    }

    fn cached_service_ids(cache: &cache::Cache) -> Vec<usize> {
        let mut ids: Vec<usize> = cache.services.read().unwrap().keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Off-thread with a deadline: a regression here is a hang, and only
    /// the deadline turns a hang into a failure.
    fn apply_config_sync_off_thread(sync: WireConfigSync, cache: &Arc<cache::Cache>) {
        let (done, finished) = mpsc::channel();
        let cache = Arc::clone(cache);
        thread::spawn(move || {
            apply_config_sync(sync, &cache);
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("apply_config_sync did not return: it deadlocked on the services lock");
    }

    #[test]
    fn decode_roundtrips_what_the_backend_encodes() {
        let bytes = envelope(Some(wire::settings_envelope::Update::ServiceAdd(
            sample_service_op(7),
        )));
        let decoded = decode_settings_update(&bytes).unwrap();

        match decoded.update {
            Some(wire::settings_envelope::Update::ServiceAdd(op)) => {
                assert_eq!(op.id, 7);
                assert_eq!(op.service.unwrap().port, 8080);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn wrong_version_is_a_clean_error() {
        for wrong in [0u32, 1, 2, 3] {
            let bytes = SettingsEnvelope {
                version: wrong,
                update: None,
            }
            .encode_to_vec();
            assert!(
                decode_settings_update(&bytes).is_err(),
                "version {wrong} passed"
            );
        }
        assert!(decode_settings_update(&[]).is_err());
    }

    #[test]
    fn garbage_and_lying_lengths_error_instead_of_allocating() {
        // Random garbage (bincode-era bytes of the old settings format).
        assert!(decode_settings_update(&[0xfc, 0x28, 0x5c, 0x22, 0x06, 0x00]).is_err());

        // A lying field length: field 8 (config_sync, length-delimited) declares ~34 GB.
        let mut lie = envelope(None);
        lie.extend_from_slice(&[0x42, 0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert!(decode_settings_update(&lie).is_err());
    }

    #[test]
    fn config_sync_that_drops_a_service_returns() {
        // Held because the sync ends in sync_filters, replacing the global set.
        let _guard = crate::filters::FILTERS_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let cache = Arc::new(cache::Cache::new(60));
        seed_service(&cache, 1);
        seed_service(&cache, 2);

        apply_config_sync_off_thread(config_sync(&[1]), &cache);

        assert_eq!(cached_service_ids(&cache), vec![1]);
    }

    #[test]
    fn config_sync_that_adds_a_service_returns() {
        let _guard = crate::filters::FILTERS_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let cache = Arc::new(cache::Cache::new(60));
        seed_service(&cache, 1);

        apply_config_sync_off_thread(config_sync(&[1, 2]), &cache);

        assert_eq!(cached_service_ids(&cache), vec![1, 2]);
    }

    #[test]
    fn agent_snapshot_without_network_still_records_its_service_set() {
        let cache = cache::Cache::new(60);

        apply_agent_snapshot(agent_snapshot(7, None, &[3, 9]), &cache);

        assert_eq!(cache.agent_machine_ip("a1"), None);
        assert_eq!(stored_service_ids(&cache, "a1"), Some(vec![3, 9]));
    }

    #[test]
    fn agent_snapshot_updates_both_fields_under_one_revision_gate() {
        let cache = cache::Cache::new(60);

        apply_agent_snapshot(agent_snapshot(5, Some("10.0.0.5"), &[1]), &cache);
        assert_eq!(
            cache.agent_machine_ip("a1"),
            Some("10.0.0.5".parse().unwrap())
        );
        assert_eq!(stored_service_ids(&cache, "a1"), Some(vec![1]));

        // A stale snapshot changes neither field.
        apply_agent_snapshot(agent_snapshot(4, Some("10.9.9.9"), &[2]), &cache);
        assert_eq!(
            cache.agent_machine_ip("a1"),
            Some("10.0.0.5".parse().unwrap())
        );
        assert_eq!(stored_service_ids(&cache, "a1"), Some(vec![1]));

        // An unparseable machine IP keeps the known one; the set still moves.
        apply_agent_snapshot(agent_snapshot(6, Some("not-an-ip"), &[4]), &cache);
        assert_eq!(
            cache.agent_machine_ip("a1"),
            Some("10.0.0.5".parse().unwrap())
        );
        assert_eq!(stored_service_ids(&cache, "a1"), Some(vec![4]));

        // No services is a real value, not a missing one.
        apply_agent_snapshot(agent_snapshot(7, Some("10.0.0.5"), &[]), &cache);
        assert_eq!(stored_service_ids(&cache, "a1"), Some(vec![]));
    }
}
