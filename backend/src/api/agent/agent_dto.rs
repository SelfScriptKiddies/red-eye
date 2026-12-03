use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Agent status as reported by heartbeat
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentInfo {
    pub agent_id: String,
    pub uptime_secs: u64,
    pub sniffer_active: bool,
    /// Monitored (protocol, port) pairs as reported, e.g. "8080/tcp";
    /// empty when no services are assigned (sniffer_idle = healthy wait)
    #[serde(default)]
    pub sniffer_ports: Vec<String>,
    pub harpoon_rules: Vec<String>,
    #[serde(default)]
    pub active_filters: usize,
    #[serde(default)]
    pub nft_redirects: Vec<NftRedirectStatus>,
    #[serde(default)]
    pub tls_available: bool,
    /// nft binary present on the agent host (proxy redirects / IP bans
    /// depend on it; lets the UI explain a failed "Proxy" click).
    /// None = agent heartbeat didn't report it (older binary) — no verdict.
    #[serde(default)]
    pub nft_available: Option<bool>,
    /// Crate version + building commit reported by the agent heartbeat
    /// (e.g. "0.1.0+df78fe2"). None = older agent binary that didn't
    /// report it yet.
    #[serde(default)]
    pub version: Option<String>,
    /// Boot identifier: fresh UUID per agent process start. The backend
    /// publishes a full snapshot whenever it changes (agent restarted).
    /// None = older agent binary.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// Bootstrap capture interface (env/CLI value the agent runs with)
    #[serde(default)]
    pub interface: Option<String>,
    /// Bootstrap machine IP (env/CLI value)
    #[serde(default)]
    pub machine_ip: Option<String>,
    /// Configuration revision the agent last applied from a snapshot
    #[serde(default)]
    pub applied_revision: Option<u64>,
    /// Effective interface in use (override applied or bootstrap)
    #[serde(default)]
    pub effective_interface: Option<String>,
    /// Effective machine IP in use
    #[serde(default)]
    pub effective_machine_ip: Option<String>,
    /// Sanitized snapshot application error (no payload or credentials)
    #[serde(default)]
    pub last_sync_error: Option<String>,
    /// Filters/blocks this agent could not enforce (detection continues on
    /// the analyzer). None = older agent binary.
    #[serde(default)]
    pub enforcement_failures: Option<u64>,
    /// Sanitized last enforcement failure (absent = everything enforced)
    #[serde(default)]
    pub last_enforcement_error: Option<String>,
    /// True when capture is idle because no services are assigned
    /// (healthy, waiting for control-plane updates)
    #[serde(default)]
    pub sniffer_idle: Option<bool>,
    /// Per-proxy effective state reports (desired revision applied,
    /// capture phase). Diagnostics only: they never overwrite operator
    /// desired state. Absent = older agent binary.
    #[serde(default)]
    pub proxies: Vec<AgentProxyReport>,
    /// Frames captured by the sniffer for keys that are effectively
    /// proxied (capture-source conflict bug detector).
    #[serde(default)]
    pub capture_source_conflicts: Option<u64>,
    /// Packets dropped because the agent's capture -> NATS queue was full.
    /// None = older agent binary; growing values mean lost capture packets.
    #[serde(default)]
    pub sniffer_queue_drops: Option<u64>,
    /// Packets lost in the agent's NATS batcher (queue full or failed
    /// publish). None = older agent binary.
    #[serde(default)]
    pub batcher_queue_drops: Option<u64>,
    /// Packets the harpoon capture forwarder dropped (broadcast lag).
    #[serde(default)]
    pub forwarder_drops: Option<u64>,
    pub timestamp_ms: u64,
    /// Computed by the backend: is the agent currently reachable
    #[serde(default)]
    pub online: bool,
}

/// One proxy rule's effective state as reported by the agent heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentProxyReport {
    pub service_id: u64,
    pub rule_name: String,
    /// Desired revision the rule was issued at.
    pub desired_revision: u64,
    /// Desired revision the agent has actually applied (None = none yet).
    pub effective_revision: Option<u64>,
    /// "effective" | "transitioning" | "capture_unavailable" | "failed"
    pub state: String,
    /// "tcp" | "udp"
    pub protocol: String,
    /// Original service port (the passive key excluded while effective).
    pub original_port: u16,
    pub listen_port: u16,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NftRedirectStatus {
    pub protocol: String,
    pub from_port: u16,
    pub to_port: u16,
}

/// Docker containers reply from an agent, published on `agent_docker.{agent_id}`.
///
/// Field names MUST stay in sync with `DockerContainersStatus` /
/// `ContainerInfo` / `ContainerPort` in agent/src/docker.rs — the wire format
/// between the two crates is serde JSON (same as heartbeats).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentDockerStatus {
    pub agent_id: String,
    pub timestamp_ms: u64,
    /// Docker error reported by the agent (socket missing, daemon down,
    /// permission denied). When set, `containers` is empty.
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub containers: Vec<AgentContainerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentContainerInfo {
    pub name: String,
    pub image: String,
    /// Docker container state ("running", ...).
    pub state: String,
    pub ports: Vec<AgentContainerPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentContainerPort {
    /// The port to register: host-published when available, else exposed.
    pub port: u16,
    /// "tcp" | "udp" | "sctp".
    pub protocol: String,
    /// True when Docker publishes this port on the host.
    pub published: bool,
}

/// Response of `GET /api/agent/{id}/containers`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AgentContainersResponse {
    pub agent_id: String,
    /// "ok" — fresh successful listing; "error" — fresh reply where the
    /// agent reported a Docker error; "pending" — no reply yet, the
    /// DockerListContainers command was dispatched, re-poll in ~1s;
    /// "stale" — cached reply older than the freshness window, command
    /// re-dispatched, stale data still included for display.
    pub state: &'static str,
    pub containers: Vec<AgentContainerInfo>,
    /// Agent-reported Docker error message, when `state` is "error" (or
    /// "stale" with the previous reply being an error).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Age of the cached data in milliseconds, `None` when nothing cached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<u64>,
}

/// Command payload sent to an agent (forwarded as-is to NATS)
#[derive(Debug, Deserialize, ToSchema)]
pub struct AgentCommandPayload {
    /// The raw command JSON — must have a "type" field matching AgentCommand variants
    #[serde(flatten)]
    pub inner: serde_json::Value,
}

/// Request to send a command to multiple agents
#[derive(Debug, Deserialize, ToSchema)]
pub struct BroadcastCommandPayload {
    /// Agent IDs to target. If empty, sends to all known agents.
    #[serde(default)]
    pub agent_ids: Vec<String>,
    /// The command
    #[serde(flatten)]
    pub command: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    // The NATS listeners feed raw bytes straight into from_slice,
    // these pin that garbage on the subject is a clean Err (message dropped),
    // never a panic or a half-applied state change.
    const GARBAGE: [&[u8]; 6] = [
        b"",
        &[0xfc, 0x28, 0x5c, 0x22, 0x06, 0x00],
        b"{\"agent_id\": \"team-1\", \"uptime_secs\"",
        b"[1,2,3]",
        b"\"str\"",
        b"null",
    ];

    #[test]
    fn garbage_heartbeat_is_rejected_not_panicking() {
        for payload in GARBAGE {
            assert!(
                serde_json::from_slice::<AgentInfo>(payload).is_err(),
                "payload {:?} parsed",
                payload
            );
        }
    }

    #[test]
    fn heartbeat_with_unknown_fields_still_parses() {
        let json = serde_json::json!({
            "agent_id": "team-1",
            "uptime_secs": 60,
            "sniffer_active": true,
            "sniffer_ports": ["80/tcp", "8080/udp"],
            "harpoon_rules": ["web-mitm"],
            "timestamp_ms": 1_791_464_509_000u64,
            "future_field": 42,
        });

        let info: AgentInfo = serde_json::from_value(json).unwrap();
        assert_eq!(info.agent_id, "team-1");
        assert_eq!(info.sniffer_ports, vec!["80/tcp", "8080/udp"]);
    }

    /// The agent's drop counters must survive the round trip: parse from the
    /// heartbeat and serialize back out through /api/agent (missing fields
    /// on old agents stay absent, never a parse error).
    #[test]
    fn agent_drop_counters_round_trip_through_the_dto() {
        let json = serde_json::json!({
            "agent_id": "team-1",
            "uptime_secs": 60,
            "sniffer_active": true,
            "harpoon_rules": [],
            "sniffer_queue_drops": 41,
            "batcher_queue_drops": 32,
            "timestamp_ms": 1_791_464_509_000u64,
        });
        let info: AgentInfo = serde_json::from_value(json).unwrap();
        assert_eq!(info.sniffer_queue_drops, Some(41));
        assert_eq!(info.batcher_queue_drops, Some(32));

        let out = serde_json::to_value(&info).unwrap();
        assert_eq!(out["sniffer_queue_drops"], 41);
        assert_eq!(out["batcher_queue_drops"], 32);
    }

    #[test]
    fn heartbeat_without_drop_counters_parses_as_absent() {
        let json = serde_json::json!({
            "agent_id": "old-agent",
            "uptime_secs": 60,
            "sniffer_active": true,
            "harpoon_rules": [],
            "timestamp_ms": 1_791_464_509_000u64,
        });
        let info: AgentInfo = serde_json::from_value(json).unwrap();
        assert_eq!(info.sniffer_queue_drops, None);
        assert_eq!(info.batcher_queue_drops, None);
        let out = serde_json::to_value(&info).unwrap();
        assert!(
            out.get("sniffer_queue_drops").is_some(),
            "null, not dropped"
        );
        assert_eq!(out["batcher_queue_drops"], serde_json::Value::Null);
    }

    #[test]
    fn garbage_docker_listing_is_rejected_not_panicking() {
        for payload in GARBAGE {
            assert!(
                serde_json::from_slice::<AgentDockerStatus>(payload).is_err(),
                "payload {:?} parsed",
                payload
            );
        }
    }

    #[test]
    fn docker_listing_with_unknown_fields_still_parses() {
        let json = serde_json::json!({
            "agent_id": "team-1",
            "timestamp_ms": 123,
            "error": null,
            "containers": [{
                "name": "web",
                "image": "nginx:alpine",
                "state": "running",
                "ports": [{ "port": 80, "protocol": "tcp", "published": true }],
                "future_field": "x",
            }],
        });

        let status: AgentDockerStatus = serde_json::from_value(json).unwrap();
        assert_eq!(status.agent_id, "team-1");
        assert_eq!(status.containers[0].ports[0].port, 80);
    }
}
