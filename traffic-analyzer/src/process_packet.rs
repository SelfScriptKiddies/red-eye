use crate::batch_flusher::{
    GrpcMessageData, HttpMessageData, NatsEventData, ProcessedPacket, ShardedBatchSender,
};
use crate::cache::streams::{CachedStream, FlowKey, FlowState, SynOutcome, MIN_GENERATION_AGE};
use crate::cache::Cache;
use crate::configuration::updater::dto::TransportProto;
use crate::configuration::ApplicationConfig;
use crate::db::DB;
use crate::ethernet::{self, PacketInfo, Protocol};
use crate::grpc_parser;
use crate::http_parser;
use crate::metrics;
use crate::retention::RetentionTracker;
use log::debug;
use std::io::Error;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Per-packet resolution inputs: the capturing agent and its effective
/// machine IP. A wildcard machine IP (0.0.0.0 / ::) matches services by
/// protocol+port only; a concrete value matches IP+port.
pub struct PacketContext {
    pub agent_id: String,
    pub machine_ip: IpAddr,
}

/// Outcome of service matching.
#[derive(Debug, PartialEq)]
enum ServiceMatch {
    Found(usize, Direction),
    /// Both endpoints match the same service under wildcard mode.
    Ambiguous,
    /// No service covers this packet: drop immediately, never buffer.
    Unknown,
}

/// Pure service resolution: transport protocol + port identify the
/// service; a concrete machine IP also requires the IP to match the local
/// endpoint, a wildcard one matches protocol+port on either side and
/// reports ambiguity when both sides match. Extracted for unit tests.
fn resolve_service_match<'a, I>(
    services: I,
    packet: &PacketInfo,
    machine_ip: IpAddr,
) -> ServiceMatch
where
    I: Iterator<Item = (usize, &'a crate::configuration::updater::dto::Service)>,
{
    for (id, service) in services {
        let transport = match service.protocol {
            TransportProto::Tcp => Protocol::TCP,
            TransportProto::Udp => Protocol::UDP,
        };
        if transport != packet.protocol {
            continue;
        }

        if !machine_ip.is_unspecified() {
            let src_is_local = machine_ip == packet.src_ip && service.port == packet.src_port;
            let dst_is_local = machine_ip == packet.dst_ip && service.port == packet.dst_port;
            if src_is_local {
                return ServiceMatch::Found(id, Direction::Outbound);
            }
            if dst_is_local {
                return ServiceMatch::Found(id, Direction::Inbound);
            }
        } else {
            let src_matches = service.port == packet.src_port;
            let dst_matches = service.port == packet.dst_port;
            match (src_matches, dst_matches) {
                (true, true) => return ServiceMatch::Ambiguous,
                (true, false) => return ServiceMatch::Found(id, Direction::Outbound),
                (false, true) => return ServiceMatch::Found(id, Direction::Inbound),
                (false, false) => continue,
            }
        }
    }
    ServiceMatch::Unknown
}

/// ConfigSync carries every service, so protocol and port alone cannot
/// tell same-port services apart: only the agent's own services are candidates.
fn resolve_service_for_agent(
    cache: &Cache,
    packet: &PacketInfo,
    agent_id: &str,
    machine_ip: IpAddr,
) -> ServiceMatch {
    let agent_services = cache.agent_service_ids(agent_id);
    let services = cache.services.read().unwrap();
    resolve_service_match(
        services
            .iter()
            .filter(|(id, _)| match agent_services.as_deref() {
                Some(ids) => ids.contains(id),
                None => true,
            })
            .map(|(id, s)| (*id, s)),
        packet,
        machine_ip,
    )
}

#[derive(Debug)]
pub struct PacketEvent {
    pub packet_id: i64,
    pub stream_id: usize,
    pub timestamp_seconds: u64,
    pub timestamp_microseconds: u64,
    pub direction: String,
}

pub struct PacketProcessor {
    cache: Arc<Cache>,
    config: Arc<ApplicationConfig>,
    db: DB,
    batch_tx: Arc<ShardedBatchSender>,
    /// Starred-segment tracker for the segment rotation decision.
    retention: Arc<RetentionTracker>,
}

impl PacketProcessor {
    pub fn new(
        cache: Arc<Cache>,
        config: Arc<ApplicationConfig>,
        db: DB,
        batch_tx: Arc<ShardedBatchSender>,
        retention: Arc<RetentionTracker>,
    ) -> Self {
        Self {
            cache,
            config,
            db,
            batch_tx,
            retention,
        }
    }

    /// Direction-normalized 4-tuple: src is always the local machine's side,
    /// so both directions of one connection map onto the same tuple.
    fn normalized_tuple(packet: &PacketInfo, direction: &Direction) -> (String, u16, String, u16) {
        match direction {
            Direction::Outbound => (
                packet.src_ip.to_string(),
                packet.src_port,
                packet.dst_ip.to_string(),
                packet.dst_port,
            ),
            Direction::Inbound => (
                packet.dst_ip.to_string(),
                packet.dst_port,
                packet.src_ip.to_string(),
                packet.src_port,
            ),
        }
    }

    /// Would the incoming packet push this starred segment past its byte
    /// limit? Unstarred streams never rotate (tracker miss).
    fn rotation_needed(&self, stream_id: usize, incoming_bytes: usize) -> bool {
        self.retention.rotation_needed(stream_id, incoming_bytes)
    }

    /// Finalize the over-limit starred segment and assign this packet to a
    /// fresh unstarred continuation (same tuple, service, protocol, agent).
    /// The triggering packet is never dropped or split; on rotation failure
    /// the old segment keeps accepting packets (bounded over-limit growth).
    async fn rotate_segment(
        &self,
        key: &FlowKey,
        stream: CachedStream,
        packet: &PacketInfo,
        direction: &Direction,
        service_id: usize,
    ) -> Result<usize, Error> {
        let old_id = stream.id;
        let (src_ip, src_port, dst_ip, dst_port) = Self::normalized_tuple(packet, direction);
        let outcome = self
            .db
            .rotate_star_segment(
                old_id,
                &src_ip,
                src_port,
                &dst_ip,
                dst_port,
                &packet.protocol,
                service_id,
                packet.timestamp_seconds as i64,
                Some(&key.agent_id),
            )
            .await;
        match outcome {
            Ok(Some(new_id)) => {
                self.cache.streams.insert(
                    key,
                    CachedStream {
                        id: new_id,
                        accepts_peer_syn: false,
                        ..stream
                    },
                );
                let total = metrics::FAVORITE_ROTATIONS.fetch_add(1, Ordering::Relaxed) + 1;
                metrics::rate_limited_log("favorite-rotation", total, || {
                    format!(
                        "starred segment {} hit the byte limit; continuation segment {} opened",
                        old_id, new_id
                    )
                });
                Ok(new_id)
            }
            Ok(None) => {
                // Unstarred concurrently: the old segment stays the target.
                Ok(old_id)
            }
            Err(e) => {
                let total = metrics::FAVORITE_ROTATION_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
                metrics::rate_limited_log("favorite-rotation-failed", total, || {
                    format!(
                        "rotation of starred segment {} failed, keeping it active: {:?}",
                        old_id, e
                    )
                });
                Ok(old_id)
            }
        }
    }

    async fn find_stream_id(
        &self,
        key: &FlowKey,
        packet: &PacketInfo,
        direction: &Direction,
        service_id: usize,
    ) -> Result<usize, Error> {
        let state = self.cache.streams.state(key);
        let stream = if let Some(FlowState::Open(stream)) = state {
            stream
        } else {
            let tuple = Self::normalized_tuple(packet, direction);
            let (src_ip, src_port, dst_ip, dst_port) = &tuple;
            let stream = if let Some(FlowState::Opening(syn)) = state {
                let stream = self
                    .db
                    .open_generation(&tuple, &key.agent_id, &syn, service_id)
                    .await
                    .map_err(Error::other)?;
                if let Some(old) = syn.replaces {
                    if old != stream.id {
                        self.cache.mark_stream_closed(old);
                        self.cache.clear_stream_packets(old);
                    }
                }
                stream
            } else {
                match self
                    .db
                    .get_active_stream(
                        src_ip,
                        *src_port,
                        dst_ip,
                        *dst_port,
                        &packet.protocol,
                        &key.agent_id,
                    )
                    .await
                    .map_err(Error::other)?
                {
                    Some(stream) => stream,
                    None => CachedStream::without_syn(
                        self.db
                            .create_stream(
                                src_ip,
                                *src_port,
                                dst_ip,
                                *dst_port,
                                &packet.protocol,
                                &packet.ip_version,
                                service_id,
                                packet.timestamp_seconds as i64,
                                Some(&key.agent_id),
                                None,
                            )
                            .await
                            .map_err(Error::other)?,
                    ),
                }
            };
            self.cache.streams.insert(key, stream);
            stream
        };

        if self.rotation_needed(stream.id, packet.payload.len()) {
            return self
                .rotate_segment(key, stream, packet, direction, service_id)
                .await;
        }
        Ok(stream.id)
    }

    pub async fn process_packet(
        &self,
        packet: PacketInfo,
        context: &PacketContext,
    ) -> Result<(), Error> {
        let key = FlowKey::new(&packet, Arc::from(context.agent_id.as_str()));
        let _guard = self.cache.streams.lock_direct(&key).await;
        self.process_flow_packet(packet, &key, context.machine_ip)
            .await
    }

    /// The caller serializes packets for this key in arrival order.
    pub(crate) async fn process_flow_packet(
        &self,
        packet: PacketInfo,
        key: &FlowKey,
        machine_ip: IpAddr,
    ) -> Result<(), Error> {
        // Find service and direction. Unknown-service packets are dropped
        // immediately (never buffered): the loss is observable via the
        // aggregate counter and may trigger asynchronous reconciliation.
        let (service_id, direction) = match resolve_service_for_agent(
            &self.cache,
            &packet,
            &key.agent_id,
            machine_ip,
        ) {
            ServiceMatch::Found(service_id, direction) => (service_id, direction),
            ServiceMatch::Ambiguous => {
                let dropped =
                    metrics::AMBIGUOUS_DIRECTION_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                metrics::rate_limited_log("ambiguous-direction", dropped, || {
                    format!(
                        "agent '{}': both endpoints match the same service under wildcard machine IP",
                        key.agent_id
                    )
                });
                return Ok(());
            }
            ServiceMatch::Unknown => {
                let dropped = metrics::UNKNOWN_SERVICE_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                metrics::rate_limited_log("unknown-service", dropped, || {
                    format!(
                        "agent '{}': no service covers {} port {}",
                        key.agent_id, packet.dst_ip, packet.dst_port
                    )
                });
                return Ok(());
            }
        };

        debug!(
            "Processing packet: \nService ID: {:?}\nDirection: {:?}",
            service_id, direction
        );

        let is_tcp = matches!(packet.protocol, Protocol::TCP);
        let is_syn = is_tcp && ethernet::tcp_is_new_connection_syn(packet.tcp_flags);

        if is_tcp && ethernet::tcp_is_syn_ack(packet.tcp_flags) {
            self.cache
                .streams
                .observe_syn_ack(key, direction, packet.tcp_acknowledgement);
        }

        let target = if is_syn {
            let now = Instant::now();
            match self.cache.streams.on_syn(
                key,
                direction,
                packet.tcp_sequence,
                packet.timestamp_seconds as i64,
                now,
            ) {
                SynOutcome::Reuse(id) => Some(id),
                SynOutcome::Fold(id) => {
                    let total = metrics::TCP_GENERATION_FOLDS.load(Ordering::Relaxed);
                    metrics::rate_limited_log("tcp-generation-fold", total, || {
                        format!("{} folded into the young open generation", key.describe())
                    });
                    Some(id)
                }
                SynOutcome::Pending { .. } => {
                    if packet.payload.is_empty() {
                        None
                    } else {
                        Some(
                            self.find_stream_id(key, &packet, &direction, service_id)
                                .await?,
                        )
                    }
                }
            }
        } else if packet.payload.is_empty()
            && is_tcp
            && ethernet::tcp_is_ack_only(packet.tcp_flags)
            && matches!(
                self.cache.streams.state(key),
                Some(FlowState::Opening(handshake))
                    if handshake.is_completed_by(direction, packet.tcp_sequence)
                        && handshake
                            .previous_opened_at
                            .is_none_or(|at| at.elapsed() >= MIN_GENERATION_AGE)
            )
        {
            // The third handshake packet opens the stream row, storing no packet row.
            self.find_stream_id(key, &packet, &direction, service_id)
                .await?;
            None
        } else if packet.payload.is_empty() {
            None
        } else {
            Some(
                self.find_stream_id(key, &packet, &direction, service_id)
                    .await?,
            )
        };
        if is_tcp && ethernet::tcp_is_connection_close(packet.tcp_flags) {
            if let Some(id) = self.cache.streams.close(key) {
                self.cache.mark_stream_closed(id);
            }
            // A close on a flow without a row has nothing to retire.
        }

        // Control-only packets can open or close a stream without storing a packet row.
        let stream_id = match target {
            Some(id) if !packet.payload.is_empty() => id,
            _ => return Ok(()),
        };
        debug!("Stream ID: {:?}", stream_id);
        let stream_packet_count = self.cache.bump_stream_packets(stream_id);

        // Checking all filters (direction-aware, target-aware, OR
        // semantics: every matching filter emits its own tag) and running
        // the threshold gates for alert/block actions.
        let filter_ctx = crate::filters::FilterContext {
            payload: &packet.payload,
            direction,
            agent_id: &key.agent_id,
            service_id: service_id as u64,
            stream_id: stream_id as u64,
            src_ip: packet.src_ip,
            dst_ip: packet.dst_ip,
            src_port: packet.src_port,
            dst_port: packet.dst_port,
            machine_ip,
            protocol: match packet.protocol {
                Protocol::TCP => "TCP",
                Protocol::UDP => "UDP",
            },
            timestamp_secs: packet.timestamp_seconds,
            ttl: u64::from(packet.ttl),
            stream_packet_count,
            now_ms: now_epoch_ms(),
        };
        let matches = crate::filters::apply_filters(&filter_ctx);
        debug!("Filter matches: {}", matches.len());

        // Flatten payload offsets into (filter_id, start_index, end_index)
        // and process threshold-gated actions (alerts and temporary
        // blocks). Each persisted packet match counts ONCE per filter
        // (matches are already one entry per filter).
        let mut trigger_tuples: Vec<(usize, usize, usize)> = Vec::new();
        for m in &matches {
            for t in &m.offsets {
                if m.offset_tag {
                    trigger_tuples.push((m.filter_id as usize, t.start_index, t.end_index));
                }
            }
            if let Some(threshold) = &m.threshold {
                process_threshold_match(&self.db, m, threshold, &filter_ctx, stream_id).await;
            }
        }

        let direction_str = match direction {
            Direction::Inbound => "inbound".to_string(),
            Direction::Outbound => "outbound".to_string(),
        };

        // Try L7 HTTP parsing (only if service has http_parse enabled)
        let should_parse_http = {
            let services = self.cache.services.read().unwrap();
            services
                .get(&service_id)
                .map(|s| s.http_parse)
                .unwrap_or(false)
        };

        let mut http_message: Option<HttpMessageData> = None;

        if should_parse_http {
            if let Some(parsed) = http_parser::try_parse_http(&packet.payload) {
                let content_type = parsed
                    .headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.clone());
                let content_length = parsed
                    .headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.parse::<i32>().ok());
                let body_length = (packet.payload.len() as i32 - parsed.body_offset as i32).max(0);

                // Header dedup key + JSONB — resolved to a header_set id per
                // flush batch (no per-packet DB call, no stale id cache).
                let (header_hash, header_json) = if parsed.headers.is_empty() {
                    (None, None)
                } else {
                    let (h, j) = DB::hash_headers(&parsed.headers);
                    (Some(h), Some(j.to_string()))
                };

                // Detect gRPC
                let is_grpc = content_type
                    .as_deref()
                    .map(|ct| ct.starts_with("application/grpc"))
                    .unwrap_or(false);

                let mut grpc_data: Option<GrpcMessageData> = None;
                let l7_protocol;

                if is_grpc {
                    let body = &packet.payload[parsed.body_offset..];
                    let proto = {
                        let schemas = self.cache.proto_schemas.read().unwrap();
                        schemas.get(&service_id).cloned()
                    };
                    if let Some(grpc) = grpc_parser::try_parse_grpc_body(
                        body,
                        parsed.path.as_deref(),
                        parsed.is_request,
                        proto.as_ref(),
                    ) {
                        l7_protocol = "grpc".to_string();
                        grpc_data = Some(GrpcMessageData {
                            stream_id,
                            service_name: grpc.service_name,
                            method_name: grpc.method_name,
                            is_request: grpc.is_request,
                            decoded_json: grpc.decoded_json,
                            timestamp: packet.timestamp_seconds as i64,
                        });
                        debug!("gRPC parsed for batch");
                    } else {
                        l7_protocol = "http2".to_string();
                    }
                } else {
                    l7_protocol = "http1".to_string();
                }

                http_message = Some(HttpMessageData {
                    stream_id,
                    is_request: parsed.is_request,
                    method: parsed.method,
                    path: parsed.path,
                    status_code: parsed.status_code,
                    http_version: parsed.http_version,
                    content_type,
                    content_length,
                    body_offset: parsed.body_offset as i32,
                    body_length,
                    header_hash,
                    header_json,
                    timestamp: packet.timestamp_seconds as i64,
                    l7_protocol,
                    grpc: grpc_data,
                    user_agent: crate::user_agent::classify(&parsed.headers, parsed.is_request),
                });

                debug!(
                    "HTTP parsed for batch: {} headers (hash={:?})",
                    parsed.headers.len(),
                    header_hash
                );
            }
        } // should_parse_http

        // Build NATS event data
        let nats_event = Some(NatsEventData {
            stream_id,
            timestamp_seconds: packet.timestamp_seconds,
            timestamp_microseconds: packet.timestamp_microseconds,
            direction: direction_str.clone(),
        });

        // Build the ProcessedPacket and send to batch channel
        let processed = ProcessedPacket {
            timestamp_seconds: packet.timestamp_seconds,
            timestamp_microseconds: packet.timestamp_microseconds,
            direction: direction_str,
            stream_id,
            payload: packet.payload,
            ttl: packet.ttl,
            triggers: trigger_tuples,
            http_message,
            grpc_message: None, // gRPC is nested inside http_message
            nats_event,
        };

        // Route to this stream's flusher queue. Never blocks (a full queue
        // drops the packet with a counter inside) — blocking here would hold
        // one of the analyzer's concurrency permits and backpressure the
        // NATS consumer.
        self.batch_tx
            .send(processed)
            .map_err(|e| Error::other(format!("Batch channel send failed: {}", e)))?;

        Ok(())
    }
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Threshold gate for one (packet, filter) match. Tag rows are emitted
/// unconditionally by the caller; this only gates the alert or block
/// action, counting each persisted packet match once per filter.
async fn process_threshold_match(
    db: &DB,
    m: &crate::filters::FilterMatch,
    threshold: &crate::filters::spec::ThresholdCfg,
    ctx: &crate::filters::FilterContext<'_>,
    stream_id: usize,
) {
    use crate::filters::spec::{Action, GroupBy};
    use crate::thresholds::{record_hit, CounterKey, ThresholdOutcome};

    let now = now_epoch_secs();
    let remote_ip = crate::filters::remote_ip_of(ctx);
    let key = match threshold.group_by {
        GroupBy::RemoteIp => CounterKey::RemoteIp {
            filter_id: m.filter_id,
            agent_id: ctx.agent_id.to_string(),
            ip: remote_ip.to_string(),
        },
        GroupBy::Stream => CounterKey::Stream {
            filter_id: m.filter_id,
            agent_id: ctx.agent_id.to_string(),
            stream_id: ctx.stream_id,
        },
        GroupBy::Service => CounterKey::Service {
            filter_id: m.filter_id,
            agent_id: ctx.agent_id.to_string(),
            service_id: ctx.service_id,
        },
    };

    match record_hit(
        key,
        threshold.count,
        threshold.window_secs,
        threshold.cooldown_secs,
        now,
    ) {
        ThresholdOutcome::Below | ThresholdOutcome::Suppressed => return,
        ThresholdOutcome::Fire => {}
    }

    let (kind, block_until): (&str, Option<i64>) = match m.action {
        Action::Alert => ("alert", None),
        Action::Block => {
            // A threshold block NEVER blocks the local machine address.
            if remote_ip == ctx.machine_ip {
                metrics::THRESHOLD_BLOCK_REJECTS.fetch_add(1, Ordering::Relaxed);
                metrics::rate_limited_log(
                    "threshold-block-local",
                    metrics::THRESHOLD_BLOCK_REJECTS.load(Ordering::Relaxed),
                    || {
                        format!(
                            "filter {} threshold block rejected: {} is the agent's machine IP",
                            m.filter_id, remote_ip
                        )
                    },
                );
                return;
            }
            // Validate the filter is still registered with the same
            // revision (removed or updated filters must not mint blocks).
            if crate::filters::filter_revision(m.filter_id) != Some(m.revision) {
                metrics::THRESHOLD_BLOCK_REJECTS.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let until = (now + u64::from(threshold.block_secs)) as i64;
            // Bounded retry: one attempt after a short backoff, then drop
            // with a counter (degradation, never ingestion failure).
            let ip_str = remote_ip.to_string();
            let mut result = db
                .insert_active_block(m.filter_id as i64, ctx.agent_id, &ip_str, until)
                .await;
            if result.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(75)).await;
                result = db
                    .insert_active_block(m.filter_id as i64, ctx.agent_id, &ip_str, until)
                    .await;
            }
            if let Err(e) = result {
                metrics::THRESHOLD_BLOCK_REJECTS.fetch_add(1, Ordering::Relaxed);
                metrics::rate_limited_log(
                    "threshold-block-write",
                    metrics::THRESHOLD_BLOCK_REJECTS.load(Ordering::Relaxed),
                    || format!("filter {} active_block insert failed: {:?}", m.filter_id, e),
                );
                return;
            }
            debug!(
                "Filter {} threshold block: {} banned on agent {} for {}s",
                m.filter_id, remote_ip, ctx.agent_id, threshold.block_secs
            );
            ("block", Some(until))
        }
        // Tag and flag filters cannot carry thresholds (validated at the
        // backend); a mismatch here is inert.
        _ => return,
    };

    crate::filter_events::queue_event(crate::filter_events::FilterEventRow {
        filter_id: m.filter_id as i64,
        agent_id: ctx.agent_id.to_string(),
        service_id: Some(ctx.service_id as i64),
        stream_id: Some(stream_id as i64),
        remote_ip: Some(remote_ip.to_string()),
        kind: kind.to_string(),
        window_secs: Some(threshold.window_secs as i32),
        match_count: Some(threshold.count as i32),
    });
    // block_until is recorded in active_block; the event row keeps the
    // audit trail.
    let _ = block_until;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::updater::dto::{Service as DtoService, TransportProto};
    use std::net::IpAddr;

    fn service(id: usize, port: u16, protocol: TransportProto) -> (usize, DtoService) {
        (
            id,
            DtoService {
                name: format!("svc-{id}"),
                port,
                protocol,
                chunked_transfer_encoding: false,
                decrypt_tls: false,
                inflate_websockets: false,
                merge_adjacent_packets: false,
                urldecode: false,
                http_parse: false,
            },
        )
    }

    fn packet(
        src: &str,
        src_port: u16,
        dst: &str,
        dst_port: u16,
        protocol: Protocol,
    ) -> PacketInfo {
        PacketInfo {
            payload: vec![1, 2, 3],
            timestamp_seconds: 0,
            timestamp_microseconds: 0,
            src_ip: src.parse::<IpAddr>().unwrap(),
            src_port,
            dst_ip: dst.parse::<IpAddr>().unwrap(),
            dst_port,
            protocol,
            ip_version: crate::ethernet::IpVersion::IPv4,
            stream_id: None,
            tcp_flags: 0,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            ttl: 64,
        }
    }

    fn services() -> Vec<(usize, DtoService)> {
        vec![
            service(1, 80, TransportProto::Tcp),
            service(2, 53, TransportProto::Udp),
        ]
    }

    fn bind(cache: &Cache, agent_id: &str, machine_ip: &str, ids: &[usize], revision: u64) {
        cache.apply_agent_state(
            agent_id,
            Some(machine_ip.parse().unwrap()),
            Some(ids.iter().copied().collect()),
            revision,
        );
    }

    /// Services 1 and 2 share TCP 8080; agents A and B each hold one of them.
    fn shared_port_setup() -> Cache {
        let cache = Cache::new(60);
        for id in [1usize, 2] {
            let (_, service) = service(id, 8080, TransportProto::Tcp);
            cache.services.write().unwrap().insert(id, service);
        }
        bind(&cache, "A", "10.0.0.1", &[1], 1);
        bind(&cache, "B", "10.0.0.2", &[2], 1);
        cache
    }

    fn to_machine(dst: &str, port: u16) -> PacketInfo {
        packet("10.0.0.9", 40000, dst, port, Protocol::TCP)
    }

    #[test]
    fn tcp_and_udp_coexist_on_the_same_port() {
        let services = vec![
            service(1, 8080, TransportProto::Tcp),
            service(2, 8080, TransportProto::Udp),
        ];
        let tcp_packet = packet("10.0.0.1", 40000, "10.0.0.5", 8080, Protocol::TCP);
        let udp_packet = packet("10.0.0.1", 40000, "10.0.0.5", 8080, Protocol::UDP);

        let tcp_match = resolve_service_match(
            services.iter().map(|(id, s)| (*id, s)),
            &tcp_packet,
            "10.0.0.5".parse().unwrap(),
        );
        let udp_match = resolve_service_match(
            services.iter().map(|(id, s)| (*id, s)),
            &udp_packet,
            "10.0.0.5".parse().unwrap(),
        );
        assert_eq!(tcp_match, ServiceMatch::Found(1, Direction::Inbound));
        assert_eq!(udp_match, ServiceMatch::Found(2, Direction::Inbound));
    }

    #[test]
    fn protocol_mismatch_is_unknown_not_tcp_fallback() {
        // A UDP packet must never match a TCP-only service set: the loss
        // degrades to a counted unknown-service drop instead of a silent
        // reinterpretation.
        let services = vec![service(1, 53, TransportProto::Tcp)];
        let udp_packet = packet("10.0.0.1", 40000, "10.0.0.5", 53, Protocol::UDP);
        assert_eq!(
            resolve_service_match(
                services.iter().map(|(id, s)| (*id, s)),
                &udp_packet,
                "10.0.0.5".parse().unwrap(),
            ),
            ServiceMatch::Unknown
        );
    }

    #[test]
    fn concrete_machine_ip_requires_endpoint_match() {
        let local: IpAddr = "10.0.0.5".parse().unwrap();
        let response = packet("10.0.0.5", 80, "10.0.0.9", 40000, Protocol::TCP);
        let request = packet("10.0.0.9", 40000, "10.0.0.5", 80, Protocol::TCP);

        assert_eq!(
            resolve_service_match(services().iter().map(|(id, s)| (*id, s)), &response, local),
            ServiceMatch::Found(1, Direction::Outbound)
        );
        assert_eq!(
            resolve_service_match(services().iter().map(|(id, s)| (*id, s)), &request, local),
            ServiceMatch::Found(1, Direction::Inbound)
        );

        // Same ports, but neither endpoint is this machine.
        let other = packet("10.1.0.1", 80, "10.1.0.9", 40000, Protocol::TCP);
        assert_eq!(
            resolve_service_match(services().iter().map(|(id, s)| (*id, s)), &other, local),
            ServiceMatch::Unknown
        );
    }

    #[test]
    fn wildcard_machine_ip_matches_by_protocol_and_port() {
        let wildcard: IpAddr = "0.0.0.0".parse().unwrap();
        let pkt = packet("172.16.0.9", 40000, "172.16.0.5", 80, Protocol::TCP);
        assert_eq!(
            resolve_service_match(services().iter().map(|(id, s)| (*id, s)), &pkt, wildcard),
            ServiceMatch::Found(1, Direction::Inbound)
        );

        // Outbound under wildcard: service port on the source side.
        let out = packet("172.16.0.5", 80, "172.16.0.9", 40000, Protocol::TCP);
        assert_eq!(
            resolve_service_match(services().iter().map(|(id, s)| (*id, s)), &out, wildcard),
            ServiceMatch::Found(1, Direction::Outbound)
        );

        // IPv6 wildcard behaves the same.
        let pkt6 = packet("fd00::9", 40000, "fd00::5", 80, Protocol::TCP);
        assert_eq!(
            resolve_service_match(
                services().iter().map(|(id, s)| (*id, s)),
                &pkt6,
                "::".parse().unwrap()
            ),
            ServiceMatch::Found(1, Direction::Inbound)
        );
    }

    #[test]
    fn wildcard_both_endpoints_matching_is_ambiguous_and_dropped() {
        let wildcard: IpAddr = "0.0.0.0".parse().unwrap();
        // src port 80 and dst port 80: direction cannot be decided.
        let pkt = packet("10.0.0.9", 80, "10.0.0.10", 80, Protocol::TCP);
        assert_eq!(
            resolve_service_match(services().iter().map(|(id, s)| (*id, s)), &pkt, wildcard),
            ServiceMatch::Ambiguous
        );
    }

    #[test]
    fn packet_matches_only_the_services_of_its_agent() {
        let cache = shared_port_setup();
        let to_a = to_machine("10.0.0.1", 8080);
        let to_b = to_machine("10.0.0.2", 8080);
        assert_eq!(
            resolve_service_for_agent(&cache, &to_a, "A", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Found(1, Direction::Inbound)
        );
        assert_eq!(
            resolve_service_for_agent(&cache, &to_b, "B", "10.0.0.2".parse().unwrap()),
            ServiceMatch::Found(2, Direction::Inbound)
        );

        // Direction still comes from the agent's machine IP.
        let from_b = packet("10.0.0.2", 8080, "10.0.0.9", 40000, Protocol::TCP);
        assert_eq!(
            resolve_service_for_agent(&cache, &from_b, "B", "10.0.0.2".parse().unwrap()),
            ServiceMatch::Found(2, Direction::Outbound)
        );
    }

    #[test]
    fn service_of_another_agent_never_matches() {
        let cache = shared_port_setup();
        let (_, foreign) = service(3, 80, TransportProto::Tcp);
        cache.services.write().unwrap().insert(3, foreign);
        let to_a_on_80 = to_machine("10.0.0.1", 80);

        assert_eq!(
            resolve_service_for_agent(&cache, &to_a_on_80, "A", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Unknown
        );
        // Without a known set the service is still in scope.
        assert_eq!(
            resolve_service_for_agent(&cache, &to_a_on_80, "ghost", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Found(3, Direction::Inbound)
        );
    }

    #[test]
    fn agent_without_a_snapshot_matches_every_service_in_id_order() {
        let cache = shared_port_setup();
        let to_a = to_machine("10.0.0.1", 8080);
        assert_eq!(
            resolve_service_for_agent(&cache, &to_a, "ghost", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Found(1, Direction::Inbound)
        );
    }

    #[test]
    fn newer_snapshot_moves_the_agent_to_its_new_services() {
        let cache = shared_port_setup();
        let to_a = to_machine("10.0.0.1", 8080);
        assert_eq!(
            resolve_service_for_agent(&cache, &to_a, "A", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Found(1, Direction::Inbound)
        );

        bind(&cache, "A", "10.0.0.1", &[2], 2);
        assert_eq!(
            resolve_service_for_agent(&cache, &to_a, "A", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Found(2, Direction::Inbound)
        );

        // A stale snapshot must not move the agent back.
        bind(&cache, "A", "10.0.0.1", &[1], 1);
        assert_eq!(
            resolve_service_for_agent(&cache, &to_a, "A", "10.0.0.1".parse().unwrap()),
            ServiceMatch::Found(2, Direction::Inbound)
        );
    }

    #[test]
    fn agent_bound_to_no_service_matches_no_service() {
        let cache = shared_port_setup();
        bind(&cache, "A", "10.0.0.1", &[], 2);
        assert_eq!(
            resolve_service_for_agent(
                &cache,
                &to_machine("10.0.0.1", 8080),
                "A",
                "10.0.0.1".parse().unwrap()
            ),
            ServiceMatch::Unknown
        );
    }

    #[test]
    fn normalized_tuple_puts_local_machine_on_src_side_for_both_directions() {
        use std::net::Ipv4Addr;

        // The analyzed machine hosts the service on port 80 (that is what
        // find_service_and_direction matches on): client requests are
        // Inbound (dst = local:80), server responses are Outbound
        // (src = local:80).
        let local: std::net::IpAddr = Ipv4Addr::new(10, 0, 0, 5).into();
        let remote: std::net::IpAddr = Ipv4Addr::new(10, 0, 0, 9).into();

        let response_packet = PacketInfo {
            // local:80 -> remote:40000
            payload: vec![1, 2, 3],
            timestamp_seconds: 0,
            timestamp_microseconds: 0,
            src_ip: local,
            src_port: 80,
            dst_ip: remote,
            dst_port: 40000,
            protocol: Protocol::TCP,
            ip_version: crate::ethernet::IpVersion::IPv4,
            stream_id: None,
            tcp_flags: 0,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            ttl: 64,
        };

        let request_packet = PacketInfo {
            // remote:40000 -> local:80
            src_ip: remote,
            src_port: 40000,
            dst_ip: local,
            dst_port: 80,
            ..response_packet.clone()
        };

        let out = PacketProcessor::normalized_tuple(&response_packet, &Direction::Outbound);
        let inc = PacketProcessor::normalized_tuple(&request_packet, &Direction::Inbound);

        // Both directions of one connection share one tuple (and thus one
        // stream): src is the local machine's service side.
        assert_eq!(out, inc);
        assert_eq!(out.0, local.to_string());
        assert_eq!(out.1, 80);
        assert_eq!(out.2, remote.to_string());
        assert_eq!(out.3, 40000);

        // ...and therefore share one cache key — what a FIN from either
        // direction must invalidate.
        assert_eq!(
            FlowKey::new(&response_packet, Arc::from("agent-a")),
            FlowKey::new(&request_packet, Arc::from("agent-a")),
        );
    }
    #[test]
    fn flow_identity_includes_both_endpoints_the_agent_and_the_transport() {
        let request = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        let response = packet("192.0.2.2", 80, "192.0.2.1", 41000, Protocol::TCP);
        let key = FlowKey::new(&request, Arc::from("a"));
        assert_eq!(key, FlowKey::new(&response, Arc::from("a")));
        assert_ne!(key, FlowKey::new(&request, Arc::from("b")));
        let mut other = request.clone();
        other.protocol = Protocol::UDP;
        assert_ne!(key, FlowKey::new(&other, Arc::from("a")));
        other = request;
        other.src_port += 1;
        assert_ne!(key, FlowKey::new(&other, Arc::from("a")));
    }

    #[test]
    fn retransmission_matches_the_opening_syn_until_close() {
        let pkt = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        let key = FlowKey::new(&pkt, Arc::from("a"));
        let cache = crate::cache::StreamsCache::new(60);
        cache.insert(&key, CachedStream::opened(7, Some(42), None));
        let stream = cache.get(&key).unwrap();
        assert!(stream.matches_syn(Direction::Inbound, 42));
        assert!(!stream.matches_syn(Direction::Inbound, 43));
        assert!(!stream.matches_syn(Direction::Outbound, 42));
        assert_eq!(cache.close(&key), Some(7));
        let closed = cache.get(&key).unwrap();
        assert_eq!(closed.id, 7);
        assert!(!closed.matches_syn(Direction::Inbound, 42));
    }

    fn tcp_test_processor(db: &DB) -> PacketProcessor {
        use crate::batch_flusher::{spawn_flushers, FlusherOptions};
        use config_manager::{ClapSource, ConfigInit, ConfigOption, Source};

        let cache = Arc::new(Cache::new(60));
        let (service_id, http) = service(1, 80, TransportProto::Tcp);
        cache.services.write().unwrap().insert(service_id, http);
        let retention = Arc::new(RetentionTracker::new());
        let batch = spawn_flushers(
            1,
            32,
            db.clone(),
            FlusherOptions {
                batch_size: 8,
                flush_interval_ms: 100,
            },
            cache.clone(),
            crate::ws_aggregator::shared_aggregator(),
            retention.clone(),
        );
        let config = ApplicationConfig::parse_options(
            [ConfigOption::ExplicitSource(Source::Clap(ClapSource::None))].into(),
        )
        .unwrap();
        PacketProcessor::new(
            cache,
            Arc::new(config),
            db.clone(),
            Arc::new(batch),
            retention,
        )
    }

    fn unreachable_db() -> DB {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(500))
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        DB::new(pool)
    }

    fn local_context(agent_id: &str) -> PacketContext {
        PacketContext {
            agent_id: agent_id.to_string(),
            machine_ip: "192.0.2.2".parse().unwrap(),
        }
    }

    async fn cleanup_agent(db: &DB, agent_id: &str) -> u64 {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        sqlx::query(
            "DELETE FROM packets WHERE stream_id IN (SELECT id FROM stream WHERE agent_id = $1)",
        )
        .bind(agent_id)
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query("DELETE FROM stream WHERE agent_id = $1")
            .bind(agent_id)
            .execute(db.pool())
            .await
            .unwrap()
            .rows_affected()
    }

    #[tokio::test]
    async fn a_syn_opens_no_row_and_needs_no_database() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-syn");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));

        processor.process_packet(syn, &context).await.unwrap();

        assert!(processor.cache.streams.get(&key).is_none());
        assert!(processor.cache.streams.is_pending(&key));
    }

    #[tokio::test]
    async fn ten_thousand_syns_on_one_tuple_leave_one_pending_entry() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Instant;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-syn-flood");
        let start = Instant::now();
        for sequence in 0..10_000u32 {
            let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
            syn.tcp_flags = TcpFlags::SYN;
            syn.tcp_sequence = sequence;
            syn.payload.clear();
            processor.process_packet(syn, &context).await.unwrap();
        }
        let elapsed = start.elapsed();

        assert_eq!(processor.cache.streams.pending_len(), 1);
        assert!(elapsed.as_secs() < 2, "flood took {:?}", elapsed);
    }

    #[tokio::test]
    async fn a_rst_discards_a_pending_handshake() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-rst");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.payload.clear();
        let mut rst = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        rst.tcp_flags = TcpFlags::RST;
        rst.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));

        processor.process_packet(syn, &context).await.unwrap();
        assert!(processor.cache.streams.is_pending(&key));
        processor.process_packet(rst, &context).await.unwrap();

        assert!(!processor.cache.streams.is_pending(&key));
    }

    #[tokio::test]
    async fn a_pure_ack_of_a_known_flow_changes_nothing() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-ack");
        let mut ack = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        ack.tcp_flags = TcpFlags::ACK;
        ack.tcp_sequence = 500;
        ack.payload.clear();
        let key = FlowKey::new(&ack, Arc::from(context.agent_id.as_str()));
        processor
            .cache
            .streams
            .insert(&key, CachedStream::opened(7, Some(100), None));

        processor.process_packet(ack, &context).await.unwrap();

        assert_eq!(processor.cache.streams.get(&key).unwrap().id, 7);
    }

    #[tokio::test]
    async fn a_close_without_a_row_needs_no_database() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-close");
        let mut fin = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        fin.tcp_flags = TcpFlags::FIN | TcpFlags::ACK;
        fin.payload.clear();

        processor.process_packet(fin, &context).await.unwrap();
    }

    #[tokio::test]
    async fn a_completing_ack_opens_the_row() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-completing-ack");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let mut ack = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        ack.tcp_flags = TcpFlags::ACK;
        ack.tcp_sequence = 101;
        ack.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));

        processor.process_packet(syn, &context).await.unwrap();
        assert!(processor.process_packet(ack, &context).await.is_err());

        assert!(processor.cache.streams.is_pending(&key));
    }

    #[tokio::test]
    async fn an_ack_that_does_not_complete_changes_nothing() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-stray-ack");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let mut ack = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        ack.tcp_flags = TcpFlags::ACK;
        ack.tcp_sequence = 500;
        ack.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));

        processor.process_packet(syn, &context).await.unwrap();
        processor.process_packet(ack, &context).await.unwrap();

        assert!(processor.cache.streams.is_pending(&key));
    }

    #[tokio::test]
    async fn a_syn_with_payload_opens_the_row() {
        use pnet::packet::tcp::TcpFlags;

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-syn-payload");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));

        assert!(processor.process_packet(syn, &context).await.is_err());

        assert!(processor.cache.streams.is_pending(&key));
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn crossing_syns_and_cold_retransmission_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Duration;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let context = PacketContext {
            agent_id: format!("crossing-tcp-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut inbound = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        inbound.tcp_flags = TcpFlags::SYN;
        inbound.tcp_sequence = 4_000_000_001;
        inbound.payload.clear();
        let mut outbound = packet("192.0.2.2", 80, "192.0.2.1", 41000, Protocol::TCP);
        outbound.tcp_flags = TcpFlags::SYN;
        outbound.tcp_sequence = 22;
        outbound.payload.clear();
        let key = FlowKey::new(&inbound, Arc::from(context.agent_id.as_str()));
        let first = tcp_test_processor(&db);
        first
            .process_packet(inbound.clone(), &context)
            .await
            .unwrap();
        first
            .process_packet(outbound.clone(), &context)
            .await
            .unwrap();
        assert!(first.cache.streams.get(&key).is_none());
        assert!(first.cache.streams.is_pending(&key));

        let mut data = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        data.tcp_flags = TcpFlags::ACK;
        data.tcp_sequence = inbound.tcp_sequence.wrapping_add(1);
        first.process_packet(data.clone(), &context).await.unwrap();
        let id = first.cache.streams.get(&key).unwrap().id;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stored: (Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT tcp_syn_inbound, tcp_syn_outbound FROM stream WHERE id = $1")
                .bind(id as i64)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(stored, (Some(4_000_000_001), Some(22)));

        // A fresh cache must recover each peer's original sequence and row id.
        let cold = tcp_test_processor(&db);
        cold.process_packet(inbound.clone(), &context)
            .await
            .unwrap();
        cold.process_packet(data.clone(), &context).await.unwrap();
        let stream = cold.cache.streams.get(&key).unwrap();
        assert_eq!(stream.id, id);
        assert!(stream.matches_syn(Direction::Inbound, inbound.tcp_sequence));
        assert!(stream.matches_syn(Direction::Outbound, outbound.tcp_sequence));

        // A starred continuation carries both initial sequences for recovery.
        sqlx::query("UPDATE stream SET favorite = true WHERE id = $1")
            .bind(id as i64)
            .execute(db.pool())
            .await
            .unwrap();
        let rotated = db
            .rotate_star_segment(
                id,
                "192.0.2.2",
                80,
                "192.0.2.1",
                41000,
                &Protocol::TCP,
                1,
                200,
                Some(&context.agent_id),
            )
            .await
            .unwrap()
            .unwrap();
        let cold = tcp_test_processor(&db);
        cold.process_packet(inbound.clone(), &context)
            .await
            .unwrap();
        cold.process_packet(data.clone(), &context).await.unwrap();
        assert_eq!(cold.cache.streams.get(&key).unwrap().id, rotated);

        // A new sequence on the same side starts an independent generation.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        inbound.tcp_sequence += 1;
        let acknowledgement = inbound.tcp_sequence.wrapping_add(1);
        cold.process_packet(inbound.clone(), &context)
            .await
            .unwrap();
        let mut newest_data = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        newest_data.tcp_flags = TcpFlags::ACK;
        newest_data.tcp_sequence = acknowledgement;
        cold.process_packet(newest_data, &context).await.unwrap();
        let newest = cold.cache.streams.get(&key).unwrap().id;
        assert_ne!(newest, rotated);

        // A valid reply confirms an opening even with no application data.
        // A later reverse-direction SYN cannot cross that handshake.
        let mut reply = outbound.clone();
        reply.tcp_flags = TcpFlags::SYN | TcpFlags::ACK;
        reply.tcp_acknowledgement = acknowledgement;
        cold.process_packet(reply, &context).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        outbound.tcp_sequence += 1;
        cold.process_packet(outbound.clone(), &context)
            .await
            .unwrap();
        assert!(cold.cache.streams.is_pending(&key));
        let mut reverse_data = packet("192.0.2.2", 80, "192.0.2.1", 41000, Protocol::TCP);
        reverse_data.tcp_flags = TcpFlags::ACK;
        reverse_data.tcp_sequence = outbound.tcp_sequence.wrapping_add(1);
        cold.process_packet(reverse_data, &context).await.unwrap();
        let reverse = cold.cache.streams.get(&key).unwrap().id;
        assert_ne!(reverse, newest);
        tokio::time::sleep(Duration::from_millis(300)).await;
        sqlx::query(
            "DELETE FROM packets WHERE stream_id IN (SELECT id FROM stream WHERE agent_id = $1)",
        )
        .bind(&context.agent_id)
        .execute(db.pool())
        .await
        .unwrap();
        let segments: Vec<(i64, Option<i64>, i32)> = sqlx::query_as(
            "DELETE FROM stream WHERE agent_id = $1 RETURNING id, continuation_of, segment_index",
        )
        .bind(&context.agent_id)
        .fetch_all(db.pool())
        .await
        .unwrap();
        assert_eq!(segments.len(), 4);
        assert!(segments.contains(&(rotated as i64, Some(id as i64), 2)));
        assert!(segments.contains(&(newest as i64, None, 1)));
        assert!(segments.contains(&(reverse as i64, None, 1)));
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn cold_tcp_generation_and_close_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Duration;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("cold-tcp-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let other_agent = format!("{}-other", context.agent_id);
        let owners = [&context.agent_id[..], &other_agent[..]];
        let seed = async |agent: &str, protocol: Protocol| {
            db.create_stream(
                "192.0.2.2",
                80,
                "192.0.2.1",
                41000,
                &protocol,
                &ethernet::IpVersion::IPv4,
                1,
                100,
                Some(agent),
                None,
            )
            .await
            .unwrap() as i64
        };
        let stale = seed(owners[0], Protocol::TCP).await;
        let second = seed(owners[0], Protocol::TCP).await;
        let other_tcp = seed(owners[1], Protocol::TCP).await;
        let udp = seed(owners[0], Protocol::UDP).await;
        let active_ids = async || {
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM stream WHERE agent_id = ANY($1) AND active ORDER BY id",
            )
            .bind(&owners[..])
            .fetch_all(db.pool())
            .await
            .unwrap()
        };

        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(owners[0]));
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();
        assert!(processor.cache.streams.get(&key).is_none());
        assert_eq!(active_ids().await, [stale, second, other_tcp, udp]);

        let mut data = syn.clone();
        data.tcp_flags = TcpFlags::ACK;
        data.tcp_sequence = syn.tcp_sequence.wrapping_add(1);
        data.payload = vec![1];
        processor.process_packet(data, &context).await.unwrap();
        let new_id = processor.cache.streams.get(&key).unwrap().id;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(active_ids().await, [other_tcp, udp, new_id as i64]);

        let mut fin = syn;
        fin.tcp_flags = TcpFlags::FIN | TcpFlags::ACK;
        let cold = tcp_test_processor(&db);
        cold.process_packet(fin.clone(), &context).await.unwrap();
        assert!(cold.cache.streams.get(&key).is_none());
        assert_eq!(active_ids().await, [other_tcp, udp, new_id as i64]);

        processor
            .process_packet(fin.clone(), &context)
            .await
            .unwrap();
        assert_eq!(processor.cache.streams.get(&key).unwrap().id, new_id);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(active_ids().await, [other_tcp, udp]);

        // Historical rows can still carry an active flag after a newer
        // generation closed. Neither a cold lookup nor a cold FIN revives one.
        sqlx::query("UPDATE stream SET active = true WHERE id = $1")
            .bind(stale)
            .execute(db.pool())
            .await
            .unwrap();
        assert_eq!(
            db.get_stream_id(
                "192.0.2.2",
                80,
                "192.0.2.1",
                41000,
                &Protocol::TCP,
                owners[0]
            )
            .await,
            None
        );
        let cold = tcp_test_processor(&db);
        cold.process_packet(fin.clone(), &context).await.unwrap();
        assert!(cold.cache.streams.get(&key).is_none());
        // A cold close has no cache entry, so the revived row stays untouched.
        assert_eq!(active_ids().await, [stale, other_tcp, udp]);
        fin.src_port += 1;
        cold.process_packet(fin, &context).await.unwrap();
        let removed = cleanup_agent(&db, owners[0]).await + cleanup_agent(&db, owners[1]).await;
        assert_eq!(removed, 5, "a control-only close must not create a stream");
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn repeated_syn_and_reused_tuple_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Duration;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let cache = processor.cache.clone();
        let context = PacketContext {
            agent_id: format!("tcp-test-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));

        tokio::try_join!(
            processor.process_packet(syn.clone(), &context),
            processor.process_packet(syn.clone(), &context),
        )
        .unwrap();
        assert!(cache.streams.get(&key).is_none());
        let mut data = syn.clone();
        data.tcp_flags = TcpFlags::ACK;
        data.tcp_sequence = syn.tcp_sequence.wrapping_add(1);
        data.payload = b"data".to_vec();
        processor
            .process_packet(data.clone(), &context)
            .await
            .unwrap();
        let first = cache.streams.get(&key).unwrap().id;
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();
        assert_eq!(cache.streams.get(&key).unwrap().id, first);

        // A new handshake has its own ISN even when the first session
        // never sent data and the capture missed its close.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        syn.tcp_sequence += 1;
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();
        let mut second_data = syn.clone();
        second_data.tcp_flags = TcpFlags::ACK;
        second_data.tcp_sequence = syn.tcp_sequence.wrapping_add(1);
        second_data.payload = b"data".to_vec();
        processor
            .process_packet(second_data, &context)
            .await
            .unwrap();
        let second = cache.streams.get(&key).unwrap().id;
        assert_ne!(first, second);

        let mut fin = syn.clone();
        fin.tcp_flags = TcpFlags::FIN | TcpFlags::ACK;
        processor.process_packet(fin, &context).await.unwrap();
        assert_eq!(
            cache.streams.get(&key).unwrap().id,
            second,
            "half-close keeps the id"
        );
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();
        let mut third_data = syn.clone();
        third_data.tcp_flags = TcpFlags::ACK;
        third_data.tcp_sequence = syn.tcp_sequence.wrapping_add(1);
        third_data.payload = b"data".to_vec();
        processor
            .process_packet(third_data, &context)
            .await
            .unwrap();
        let third = cache.streams.get(&key).unwrap().id;
        assert_ne!(second, third, "a SYN after close opens a fresh connection");

        let rows: Vec<(i64, Option<i64>, i32)> = sqlx::query_as(
            "SELECT id, continuation_of, segment_index FROM stream WHERE agent_id = $1 ORDER BY id",
        )
        .bind(&context.agent_id)
        .fetch_all(db.pool())
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                (first as i64, None, 1),
                (second as i64, None, 1),
                (third as i64, None, 1)
            ]
        );
        // A cache miss restricts the database lookup to the same owner and transport.
        assert_eq!(
            db.get_stream_id(
                "192.0.2.2",
                80,
                "192.0.2.1",
                41000,
                &Protocol::TCP,
                &context.agent_id
            )
            .await,
            Some(third)
        );
        assert_eq!(
            db.get_stream_id(
                "192.0.2.2",
                80,
                "192.0.2.1",
                41000,
                &Protocol::UDP,
                &context.agent_id
            )
            .await,
            None
        );
        // A payload behind a pending handshake must not fall back
        // to the old row while that handshake waits.
        let offline_db = DB::new(sqlx::PgPool::connect_lazy(&url).unwrap());
        offline_db.pool().close().await;
        let offline = PacketProcessor::new(
            cache.clone(),
            processor.config.clone(),
            offline_db,
            processor.batch_tx.clone(),
            processor.retention.clone(),
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        syn.tcp_sequence += 1;
        offline.process_packet(syn.clone(), &context).await.unwrap();
        assert!(cache.streams.is_pending(&key));
        data.tcp_sequence = syn.tcp_sequence.wrapping_add(1);
        offline
            .process_packet(data.clone(), &context)
            .await
            .unwrap_err();
        let recovered = processor
            .find_stream_id(&key, &data, &Direction::Inbound, 1)
            .await
            .unwrap();
        assert_ne!(recovered, third);
        assert!(cache
            .streams
            .get(&key)
            .unwrap()
            .matches_syn(Direction::Inbound, syn.tcp_sequence));

        // A half-close can arrive while a SYN is pending. Recover its peer
        // data, then treat the next handshake as a separate connection.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        syn.tcp_sequence += 1;
        offline.process_packet(syn.clone(), &context).await.unwrap();
        assert!(cache.streams.is_pending(&key));
        let mut close = syn.clone();
        close.tcp_flags = TcpFlags::FIN | TcpFlags::ACK;
        processor.process_packet(close, &context).await.unwrap();
        assert!(cache.streams.get(&key).is_none());
        assert!(!cache.streams.is_pending(&key));
        let closed = processor
            .find_stream_id(&key, &data, &Direction::Inbound, 1)
            .await
            .unwrap();
        assert_eq!(closed, recovered);
        syn.tcp_sequence += 1;
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();
        let mut last_data = syn.clone();
        last_data.tcp_flags = TcpFlags::ACK;
        last_data.tcp_sequence = syn.tcp_sequence.wrapping_add(1);
        last_data.payload = b"data".to_vec();
        processor.process_packet(last_data, &context).await.unwrap();
        assert_ne!(cache.streams.get(&key).unwrap().id, closed);
        cleanup_agent(&db, &context.agent_id).await;
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn handshake_without_payload_opens_one_row_live() {
        use pnet::packet::tcp::TcpFlags;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("handshake-ack-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();

        let mut syn_ack = packet("192.0.2.2", 80, "192.0.2.1", 41000, Protocol::TCP);
        syn_ack.tcp_flags = TcpFlags::SYN | TcpFlags::ACK;
        syn_ack.tcp_sequence = 200;
        syn_ack.tcp_acknowledgement = 101;
        syn_ack.payload.clear();
        processor.process_packet(syn_ack, &context).await.unwrap();

        let mut stray = syn.clone();
        stray.tcp_flags = TcpFlags::ACK;
        stray.tcp_sequence = 500;
        processor.process_packet(stray, &context).await.unwrap();
        assert!(processor.cache.streams.get(&key).is_none());
        assert!(processor.cache.streams.is_pending(&key));

        let mut ack = syn.clone();
        ack.tcp_flags = TcpFlags::ACK;
        ack.tcp_sequence = 101;
        processor.process_packet(ack, &context).await.unwrap();
        assert!(processor.cache.streams.get(&key).is_some());

        let rows: Vec<(Option<i64>, bool)> =
            sqlx::query_as("SELECT tcp_syn_inbound, active FROM stream WHERE agent_id = $1")
                .bind(&context.agent_id)
                .fetch_all(db.pool())
                .await
                .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, Some(100));
        assert!(rows[0].1);
        sqlx::query("DELETE FROM stream WHERE agent_id = $1")
            .bind(&context.agent_id)
            .execute(db.pool())
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn a_bare_handshake_right_after_a_close_waits_a_second_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Duration;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("bare-ack-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();

        let mut ack = syn.clone();
        ack.tcp_flags = TcpFlags::ACK;
        ack.tcp_sequence = 101;
        processor.process_packet(ack, &context).await.unwrap();
        assert!(processor.cache.streams.get(&key).is_some());

        let mut rst = syn.clone();
        rst.tcp_flags = TcpFlags::RST;
        rst.tcp_sequence = 102;
        processor.process_packet(rst, &context).await.unwrap();

        let mut next = syn.clone();
        next.tcp_sequence = 200;
        processor
            .process_packet(next.clone(), &context)
            .await
            .unwrap();
        let mut next_ack = next.clone();
        next_ack.tcp_flags = TcpFlags::ACK;
        next_ack.tcp_sequence = 201;
        processor
            .process_packet(next_ack.clone(), &context)
            .await
            .unwrap();

        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stream WHERE agent_id = $1")
            .bind(&context.agent_id)
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(rows, 1);
        assert!(processor.cache.streams.is_pending(&key));

        tokio::time::sleep(Duration::from_millis(1100)).await;
        processor.process_packet(next_ack, &context).await.unwrap();

        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stream WHERE agent_id = $1")
            .bind(&context.agent_id)
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(rows, 2);
        cleanup_agent(&db, &context.agent_id).await;
    }

    #[tokio::test]
    async fn syn_flood_on_one_tuple_needs_no_database_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::{Duration, Instant};

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("lazy-syn-flood-live");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.payload.clear();
        let start = Instant::now();
        for sequence in 0..10_000u32 {
            syn.tcp_sequence = sequence;
            processor
                .process_packet(syn.clone(), &context)
                .await
                .unwrap();
        }
        let elapsed = start.elapsed();

        assert_eq!(processor.cache.streams.pending_len(), 1);
        assert!(elapsed < Duration::from_secs(2), "flood took {:?}", elapsed);
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn syn_and_payload_pairs_open_at_most_one_row_per_second_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::{Duration, Instant};

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("pair-rate-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.payload.clear();
        let mut payloads = 0u64;
        let mut sequence = 0u32;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(2200) {
            syn.tcp_sequence = sequence;
            processor
                .process_packet(syn.clone(), &context)
                .await
                .unwrap();
            let mut data = syn.clone();
            data.tcp_flags = TcpFlags::ACK;
            data.tcp_sequence = sequence.wrapping_add(1);
            data.payload = b"x".to_vec();
            processor.process_packet(data, &context).await.unwrap();
            payloads += 1;
            sequence += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stream WHERE agent_id = $1")
            .bind(&context.agent_id)
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert!(rows <= 3, "opened {} rows in 2.2 s", rows);
        let packets: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM packets p JOIN stream s ON s.id = p.stream_id WHERE s.agent_id = $1",
        )
        .bind(&context.agent_id)
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(packets, payloads as i64);
        cleanup_agent(&db, &context.agent_id).await;
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn a_syn_with_payload_opens_the_row_and_stores_it_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Duration;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("syn-payload-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));
        processor.process_packet(syn, &context).await.unwrap();
        let id = processor.cache.streams.get(&key).unwrap().id;
        tokio::time::sleep(Duration::from_millis(300)).await;

        let rows: Vec<(i64, Option<i64>)> =
            sqlx::query_as("SELECT id, tcp_syn_inbound FROM stream WHERE agent_id = $1")
                .bind(&context.agent_id)
                .fetch_all(db.pool())
                .await
                .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, Some(100));
        let packets: i64 = sqlx::query_scalar("SELECT count(*) FROM packets WHERE stream_id = $1")
            .bind(id as i64)
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(packets, 1);
        cleanup_agent(&db, &context.agent_id).await;
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn a_crossing_handshake_keeps_the_row_it_rejoins_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::Duration;

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("crossing-keep-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let seeded = db
            .create_stream(
                "192.0.2.2",
                80,
                "192.0.2.1",
                41000,
                &Protocol::TCP,
                &ethernet::IpVersion::IPv4,
                1,
                1,
                Some(&context.agent_id),
                None,
            )
            .await
            .unwrap();

        let mut inbound = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        inbound.tcp_flags = TcpFlags::SYN;
        inbound.tcp_sequence = 100;
        inbound.payload.clear();
        let mut outbound = packet("192.0.2.2", 80, "192.0.2.1", 41000, Protocol::TCP);
        outbound.tcp_flags = TcpFlags::SYN;
        outbound.tcp_sequence = 200;
        outbound.payload.clear();
        let key = FlowKey::new(&inbound, Arc::from(context.agent_id.as_str()));
        processor
            .process_packet(inbound.clone(), &context)
            .await
            .unwrap();
        processor.process_packet(outbound, &context).await.unwrap();
        let mut data = inbound;
        data.tcp_flags = TcpFlags::ACK;
        data.tcp_sequence = 101;
        data.payload = vec![1];
        processor.process_packet(data, &context).await.unwrap();
        let cached = processor.cache.streams.get(&key).unwrap().id;
        tokio::time::sleep(Duration::from_millis(300)).await;

        if cached == seeded {
            let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stream WHERE agent_id = $1")
                .bind(&context.agent_id)
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(rows, 1);
            let row: (bool, Option<i64>, Option<i64>) = sqlx::query_as(
                "SELECT active, tcp_syn_inbound, tcp_syn_outbound FROM stream WHERE id = $1",
            )
            .bind(seeded as i64)
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert!(row.0);
            assert_eq!(row.1, Some(100));
            assert_eq!(row.2, Some(200));
        } else {
            let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stream WHERE agent_id = $1")
                .bind(&context.agent_id)
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(rows, 2);
            let active: bool = sqlx::query_scalar("SELECT active FROM stream WHERE id = $1")
                .bind(seeded as i64)
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert!(!active);
        }
        cleanup_agent(&db, &context.agent_id).await;
    }

    #[tokio::test]
    #[ignore = "requires scratch PG (DATABASE_TEST_URL, Red Eye schema applied)"]
    async fn payload_after_an_expired_handshake_opens_a_row_live() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::{Duration, Instant};

        let url = std::env::var("DATABASE_TEST_URL").expect("scratch database URL");
        let db = DB::new(sqlx::PgPool::connect(&url).await.unwrap());
        let processor = tcp_test_processor(&db);
        let context = PacketContext {
            agent_id: format!("expired-syn-{}", uuid::Uuid::new_v4()),
            machine_ip: "192.0.2.2".parse().unwrap(),
        };
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 100;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));
        processor
            .process_packet(syn.clone(), &context)
            .await
            .unwrap();
        assert!(processor.cache.streams.is_pending(&key));

        let (removed, last) = processor
            .cache
            .streams
            .expire_pending(Instant::now() + Duration::from_secs(11));
        assert_eq!(removed, 1);
        assert_eq!(last.as_ref(), Some(&key));

        let mut data = syn;
        data.tcp_flags = TcpFlags::ACK;
        data.tcp_sequence = 101;
        data.payload = b"x".to_vec();
        processor.process_packet(data, &context).await.unwrap();
        let id = processor.cache.streams.get(&key).unwrap().id;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stream WHERE agent_id = $1")
            .bind(&context.agent_id)
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(rows, 1);
        let packets: i64 = sqlx::query_scalar("SELECT count(*) FROM packets WHERE stream_id = $1")
            .bind(id as i64)
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(packets, 1);
        cleanup_agent(&db, &context.agent_id).await;
    }

    #[tokio::test]
    #[ignore = "load probe, run with --nocapture"]
    async fn syn_flood_keeps_the_packet_rate_probe() {
        use pnet::packet::tcp::TcpFlags;
        use std::time::{Duration, Instant};

        let processor = tcp_test_processor(&unreachable_db());
        let context = local_context("syn-flood-rate");
        let mut syn = packet("192.0.2.1", 41000, "192.0.2.2", 80, Protocol::TCP);
        syn.tcp_flags = TcpFlags::SYN;
        syn.tcp_sequence = 0;
        syn.payload.clear();
        let key = FlowKey::new(&syn, Arc::from(context.agent_id.as_str()));
        let old = CachedStream {
            opened_at: Some(Instant::now() - Duration::from_secs(2)),
            ..CachedStream::opened(7, Some(0), None)
        };
        processor.cache.streams.insert(&key, old);

        let start = Instant::now();
        for _ in 0..300_000u32 {
            processor
                .process_packet(syn.clone(), &context)
                .await
                .unwrap();
        }
        let reuse = start.elapsed();

        let start = Instant::now();
        for sequence in 1..=300_000u32 {
            syn.tcp_sequence = sequence;
            processor
                .process_packet(syn.clone(), &context)
                .await
                .unwrap();
        }
        let pending = start.elapsed();
        let reuse_rate = 300_000.0 / reuse.as_secs_f64();
        let pending_rate = 300_000.0 / pending.as_secs_f64();
        println!(
            "reuse path: {:.0} SYN/s ({:?}); pending path: {:.0} SYN/s ({:?})",
            reuse_rate, reuse, pending_rate, pending
        );
        assert!(
            pending < Duration::from_secs(3),
            "pending path took {:?}",
            pending
        );
    }

    #[tokio::test]
    #[ignore = "load probe, run with --nocapture"]
    async fn distinct_tuple_flood_stops_at_the_cap_probe() {
        use crate::cache::streams::PENDING_CAP;
        use std::time::Instant;

        fn vm_rss_kb() -> u64 {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("VmRSS:"))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|kb| kb.parse().ok())
                .unwrap()
        }

        let cache = crate::cache::StreamsCache::new(60);
        let before = vm_rss_kb();
        let now = Instant::now();
        for i in 0..2_000_000u32 {
            let mut pkt = packet(
                "192.0.2.1",
                (i & 0xffff) as u16,
                "192.0.2.2",
                80,
                Protocol::TCP,
            );
            pkt.src_ip =
                std::net::Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8).into();
            let key = FlowKey::new(&pkt, Arc::from("syn-flood-cap"));
            cache.on_syn(&key, Direction::Inbound, i, 0, now);
        }
        let after = vm_rss_kb();
        let growth_kb = after.saturating_sub(before);
        println!(
            "pending_len: {}; VmRSS {} to {} KB (+{} KB)",
            cache.pending_len(),
            before,
            after,
            growth_kb
        );
        assert_eq!(cache.pending_len(), PENDING_CAP);
        assert!(growth_kb < 600_000, "grew {} KB", growth_kb);
    }
}
