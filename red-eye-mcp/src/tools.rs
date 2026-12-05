use serde_json::{Value, json};

use crate::backend::BackendClient;
use crate::state::{ConsumeError, DryRunStore};

// Tool catalog: names, descriptions, JSON schemas and class. Read-only
// tools are always listed; mutation tools exist only in a full_control
// process AND are listed only to full_control tokens. The dispatcher
// validates arguments against these bounds server-side.

pub const TOOL_LIST_LIMIT_MAX: u64 = 100;

/// Defaults of get_stream_messages, shared with get_selected_streams.
pub const MESSAGES_DEFAULT_LIMIT: u64 = 20;
pub const MESSAGES_DEFAULT_MAX_ENTRY_BYTES: u64 = 4096;

fn limit_schema_value() -> serde_json::Value {
    json!({"type": "integer", "minimum": 1, "maximum": TOOL_LIST_LIMIT_MAX, "default": 20})
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClass {
    /// Always listed: bounded backend reads, no process opt-in needed.
    ReadOnly,
    Mutation,
}

pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub class: ToolClass,
    pub schema: Value,
}

pub fn catalog() -> Vec<ToolDef> {
    let limit = limit_schema_value();
    let limit_schema = |dflt: i64| {
        let mut v = limit.clone();
        v["default"] = json!(dflt);
        v
    };
    vec![
        ToolDef {
            name: "list_services",
            description: "List monitored services grouped by name: name, ids (one per port row), ports, protocols. Pass an id as search_streams service_id.",
            class: ToolClass::ReadOnly,
            schema: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "list_agents",
            description: "List capture agents with online state and machine IP. sniffer_queue_drops and batcher_queue_drops are packet drops at the agent: when they grow, the capture lost packets.",
            class: ToolClass::ReadOnly,
            schema: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "search_streams",
            description: "Keyset-paginated stream search by metadata: tag, service, agent, address, favorite. from_secs and to_secs are RELATIVE seconds back from now (from_secs=7200 is the last two hours). For a window in the past page with cursor_time (absolute unix seconds) and cursor_id (stream id) copied from the last row of the previous page. limit is 1..100, default 20. Items are metadata only (service_name, ports, packet counts): no payload. Start from an event or a search hit; never page through every stream.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "service_id": {"type": "integer", "description": "one id from list_services; a name has one id per port"},
                    "service_name": {"type": "string", "maxLength": 255, "description": "exact service name; narrows to the streams of every port row of that name"},
                    "agent_id": {"type": "string", "maxLength": 255},
                    "tag_id": {"type": "integer"},
                    "tag_name": {"type": "string", "maxLength": 255, "description": "exact tag name from list_tags; only streams tagged with it are returned"},
                    "favorite": {"type": "boolean"},
                    "ip": {"type": "string", "maxLength": 45, "description": "address prefix to match src or dst"},
                    "protocol": {"type": "string", "enum": ["TCP", "UDP"]},
                    "from_secs": {"type": "integer"},
                    "to_secs": {"type": "integer"},
                    "limit": limit_schema(20),
                    "cursor_time": {"type": "integer"},
                    "cursor_id": {"type": "integer"}
                }
            }),
        },
        ToolDef {
            name: "search_text",
            description: "ASCII substring search over packet payloads, case-insensitive, 3 to 128 printable ascii characters. from_secs and to_secs are RELATIVE seconds back from now; without them the window is the last 60 seconds; the window is at most five minutes. limit 1..100, default 50. Every hit carries packet_id, stream_id, service_name, timestamp, a 60-character snippet and url: triage from the hits and open only the streams that matter. direction is orig (out: leaving our machine) or dest (in: arriving at our machine). A common needle over a wide window times out; the 503 answer says how to narrow it, and service_name or service_id comes first. Page hits with cursor_time/cursor_id copied from the last row; never page streams.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "q": {"type": "string", "minLength": 3, "maxLength": 128, "description": "printable ascii substring; % _ and backslash are literal"},
                    "service_id": {"type": "integer", "description": "one id from list_services"},
                    "service_name": {"type": "string", "maxLength": 255, "description": "exact service name"},
                    "from_secs": {"type": "integer", "description": "RELATIVE seconds back from now; the window is at most five minutes"},
                    "to_secs": {"type": "integer", "description": "RELATIVE seconds back from now"},
                    "limit": limit_schema(50),
                    "cursor_time": {"type": "integer", "description": "packet timestamp (ms) of the last row of the previous page"},
                    "cursor_id": {"type": "integer", "description": "packet id of the last row of the previous page"}
                },
                "required": ["q"]
            }),
        },
        ToolDef {
            name: "search_http",
            description: "Search parsed HTTP messages by a header name (the message must carry it; ascii case-insensitive), by a path substring (case-insensitive), by an exact status code or by a status class; at least one of header, path, status, status_class is required. from_secs and to_secs are RELATIVE seconds back from now; without them the window is the last 60 seconds; the window is at most five minutes. limit 1..100, default 50. Items carry message_id, stream_id, packet_id, method, path, status_code, url and an excerpt (the headers worth a first look and the body start): triage from the answer and call get_stream_messages only for the streams that matter. Start from an event or a search hit; never page streams.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "header": {"type": "string", "maxLength": 255, "description": "header name whose presence selects the message"},
                    "path": {"type": "string", "maxLength": 2048, "description": "path substring, case-insensitive"},
                    "status": {"type": "integer", "minimum": 100, "maximum": 599, "description": "exact HTTP status code, e.g. 200"},
                    "status_class": {"type": "string", "enum": ["1xx", "2xx", "3xx", "4xx", "5xx"], "description": "status class, e.g. 2xx selects 200-299"},
                    "service_name": {"type": "string", "maxLength": 255, "description": "exact service name"},
                    "from_secs": {"type": "integer", "description": "RELATIVE seconds back from now; the window is at most five minutes"},
                    "to_secs": {"type": "integer", "description": "RELATIVE seconds back from now"},
                    "limit": limit_schema(50)
                }
            }),
        },
        ToolDef {
            name: "search_grpc",
            description: "Search parsed gRPC messages by a method name substring or a substring over the decoded body JSON, case-insensitive; exactly one of method/message is required. from_secs and to_secs are RELATIVE seconds back from now; without them the window is the last 60 seconds; the window is at most five minutes. limit 1..100, default 50. Items carry message_id, stream_id, grpc_service, method, url and the decoded body start: call get_stream_messages only for the streams that matter. Start from an event or a search hit; never page streams.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "method": {"type": "string", "maxLength": 255, "description": "method name substring, case-insensitive"},
                    "message": {"type": "string", "maxLength": 4096, "description": "substring over the decoded body JSON"},
                    "service_name": {"type": "string", "maxLength": 255, "description": "exact monitored service name"},
                    "from_secs": {"type": "integer", "description": "RELATIVE seconds back from now; the window is at most five minutes"},
                    "to_secs": {"type": "integer", "description": "RELATIVE seconds back from now"},
                    "limit": limit_schema(50)
                }
            }),
        },
        ToolDef {
            name: "list_tags",
            description: "Tag definitions only, one entry per name: id, name, template_type and action; a url filter also shows patterns and source.status (ok, pending or stale with last_error). A name goes into search_streams tag_name. Definitions carry no hits: to see what a tag matched use search_streams or search_text, never one stream per call.",
            class: ToolClass::ReadOnly,
            schema: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "get_stream_summary",
            description: "Tuple, service, agent, counts, tags, favorite and segment metadata (segment_index, segment_count, next_segment_id, prev_segment_id) plus the latest JEV verdict and triage state for one stream. No payloads. A search hit already carries what a first look needs: call this for one stream when its segments or verdicts matter, and get_stream_messages directly otherwise.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {"stream_id": {"type": "integer"}},
                "required": ["stream_id"]
            }),
        },
        ToolDef {
            name: "get_stream_messages",
            description: "Bounded chronological packet and L7 message excerpts for one stream, with direction, ids, times and explicit truncation marks; parsed HTTP messages carry a structured http object (kind, method, path, status, headers, body). direction is orig (out: leaving our machine) or dest (in: arriving at our machine). A long exchange continues in next_segment_id; read segment_count first.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "stream_id": {"type": "integer"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                    "max_entry_bytes": {"type": "integer", "minimum": 128, "maximum": 262144, "default": 4096}
                },
                "required": ["stream_id"]
            }),
        },
        ToolDef {
            name: "get_packet",
            description: "One known packet with bounded text, hexadecimal and base64 representations. direction is orig (out: leaving our machine) or dest (in: arriving at our machine).",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "packet_id": {"type": "integer"},
                    "max_bytes": {"type": "integer", "minimum": 128, "maximum": 262144, "default": 8192}
                },
                "required": ["packet_id"]
            }),
        },
        ToolDef {
            name: "get_message_headers",
            description: "One known HTTP message's headers, byte-capped.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "message_id": {"type": "integer"},
                    "max_bytes": {"type": "integer", "minimum": 128, "maximum": 16384, "default": 4096}
                },
                "required": ["message_id"]
            }),
        },
        ToolDef {
            name: "get_stream_tags",
            description: "Tags attached to one stream.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {"stream_id": {"type": "integer"}},
                "required": ["stream_id"]
            }),
        },
        ToolDef {
            name: "get_jev_verdicts",
            description: "JEV analysis verdicts for one stream: typed answers and revisions, never provider credentials.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "stream_id": {"type": "integer"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}
                },
                "required": ["stream_id"]
            }),
        },
        ToolDef {
            name: "list_related_streams",
            description: "Streams sharing the same remote IP, service and agent within a required bounded window (max 3600s). Summaries only.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "stream_id": {"type": "integer"},
                    "window_secs": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 300},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 20}
                },
                "required": ["stream_id"]
            }),
        },
        ToolDef {
            name: "get_soc_result",
            description: "One validated LLM-SOC triage result by id. No hidden reasoning exists.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {"result_id": {"type": "integer"}},
                "required": ["result_id"]
            }),
        },
        ToolDef {
            name: "get_component_health",
            description: "Operator-safe backend component status without secrets.",
            class: ToolClass::ReadOnly,
            schema: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "get_selected_streams",
            description: "Extract all streams selected in the Red Eye UI from an operator-provided \
                          Red Eye link. The url must be an http(s) link on the configured \
                          MCP_PUBLIC_URL origin and carry a 'streams' (or single 'stream') query \
                          parameter with comma-separated stream ids; at most 25 ids are read per \
                          call. Returns per-stream summary plus bounded message evidence; \
                          unresolvable ids are reported in failed_ids instead of failing the call.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "maxLength": 2048, "description": "link copied from the Red Eye UI with a streams query parameter"}
                },
                "required": ["url"]
            }),
        },
        ToolDef {
            name: "parse_url",
            description: "Parse a Red Eye packets link into its parameters: service (id or name), streams (ids), tag (name or id), from and to (unix seconds) and packet id. The link must be http(s) on the configured MCP_PUBLIC_URL origin when one is configured; unknown query parameters are ignored.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "maxLength": 2048, "description": "link copied from the Red Eye UI"}
                },
                "required": ["url"]
            }),
        },
        ToolDef {
            name: "make_url",
            description: "Build a Red Eye packets link in the canonical parameter order (service, streams, tag, from, to, packet; absent ones omitted). At most 25 streams; packet needs exactly one stream. Requires MCP_PUBLIC_URL.",
            class: ToolClass::ReadOnly,
            schema: json!({
                "type": "object",
                "properties": {
                    "service": {"type": ["string", "integer"], "description": "service id or exact name"},
                    "streams": {"type": "array", "items": {"type": "integer"}, "maxItems": 25},
                    "tag": {"type": ["string", "integer"], "description": "tag name or id"},
                    "from": {"type": "integer", "description": "unix seconds"},
                    "to": {"type": "integer", "description": "unix seconds"},
                    "packet": {"type": "integer", "description": "packet id; needs exactly one stream"}
                }
            }),
        },
        // ----- Full-control mutations: listed only for full_control
        // tokens in a full_control process; the backend re-checks the
        // service credential scope independently. -----
        ToolDef {
            name: "create_service",
            description: "Create a monitored service. Requires expected_revision, confirm=true, reason. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string", "maxLength": 255},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "protocol": {"type": "string", "enum": ["TCP", "UDP"]},
                    "is_global": {"type": "boolean", "default": true},
                    "agent_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 100},
                    "http_parse": {"type": "boolean"},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500}
                },
                "required": ["name", "port", "protocol", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "update_service",
            description: "Update an existing service (options and agent assignment). Requires expected_revision, confirm=true, reason. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "service_id": {"type": "integer"},
                    "name": {"type": "string", "maxLength": 255},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "protocol": {"type": "string", "enum": ["TCP", "UDP"]},
                    "is_global": {"type": "boolean"},
                    "agent_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 100},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500}
                },
                "required": ["service_id", "name", "port", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "delete_service",
            description: "Delete a monitored service. Supports dry_run. Requires expected_revision, confirm=true, reason, dry_run_op_id for the mutation. full_control only.",
            class: ToolClass::Mutation,
            schema: mutation_dry_schema("service_id"),
        },
        ToolDef {
            name: "set_service_agents",
            description: "Replace the explicit agent set of a non-global service. Supports dry_run. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "service_id": {"type": "integer"},
                    "agent_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 100},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500},
                    "dry_run": {"type": "boolean"},
                    "dry_run_op_id": {"type": "string", "maxLength": 64}
                },
                "required": ["service_id", "agent_ids", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "set_agent_network_settings",
            description: "Set server-side interface/machine-ip overrides for one agent. Supports dry_run. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string", "maxLength": 255},
                    "interface": {"type": "string", "maxLength": 64},
                    "machine_ip": {"type": "string", "maxLength": 45},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500},
                    "dry_run": {"type": "boolean"},
                    "dry_run_op_id": {"type": "string", "maxLength": 64}
                },
                "required": ["agent_id", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "set_proxy_protection",
            description: "Enable or disable harpoon proxy protection (traffic redirect) for a service on an agent. Supports dry_run. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "service_id": {"type": "integer"},
                    "agent_id": {"type": "string", "maxLength": 255},
                    "enable": {"type": "boolean"},
                    "tls_mitm": {"type": "boolean", "default": false},
                    "proxy_port": {"type": "integer", "minimum": 1024, "maximum": 65535},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500},
                    "dry_run": {"type": "boolean"},
                    "dry_run_op_id": {"type": "string", "maxLength": 64}
                },
                "required": ["service_id", "agent_id", "enable", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "create_filter",
            description: "Create a match filter. Requires expected_revision, confirm=true, reason. full_control only. template_type url takes its patterns from a fetched document (source_url, source_interval_secs, optional basic auth); template is empty and the document is installed as new revisions of the same filter.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string", "maxLength": 255},
                    "color": {"type": "integer", "minimum": 0, "maximum": 360},
                    "template_type": {"type": "string", "enum": ["regex", "substr", "bsubstr", "expression", "url"]},
                    "template": {"type": "string", "maxLength": 255, "description": "payload pattern; empty for expression and url"},
                    "direction": {"type": "string", "enum": ["in", "out", "both"]},
                    "special_type": {"type": "string", "enum": ["flag", "alert", "block", "block_conn", "favorite"]},
                    "expression_source": {"type": "string", "maxLength": 4096},
                    "source_url": {"type": "string", "maxLength": 2048, "description": "url only: http(s) address of the filter document, no user:password in it"},
                    "source_interval_secs": {"type": "integer", "minimum": 10, "maximum": 86400, "description": "url only: seconds between fetches"},
                    "source_auth_user": {"type": "string", "maxLength": 255, "description": "url only: basic auth user"},
                    "source_auth_password": {"type": "string", "maxLength": 1024, "description": "url only: basic auth password; write-only, never returned or logged"},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500}
                },
                "required": ["name", "template_type", "template", "direction", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "update_filter",
            description: "Update a filter's name, template, direction, type or source. Requires expected_revision, confirm=true, reason. full_control only. source_auth_password omitted keeps the stored one, an empty string removes it.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "filter_id": {"type": "integer"},
                    "name": {"type": "string", "maxLength": 255},
                    "color": {"type": "integer", "minimum": 0, "maximum": 360},
                    "template_type": {"type": "string", "enum": ["regex", "substr", "bsubstr", "expression", "url"]},
                    "template": {"type": "string", "maxLength": 255, "description": "payload pattern; empty for expression and url"},
                    "direction": {"type": "string", "enum": ["in", "out", "both"]},
                    "special_type": {"type": "string", "enum": ["flag", "alert", "block", "block_conn", "favorite"]},
                    "expression_source": {"type": "string", "maxLength": 4096},
                    "source_url": {"type": "string", "maxLength": 2048, "description": "url only: http(s) address of the filter document, no user:password in it"},
                    "source_interval_secs": {"type": "integer", "minimum": 10, "maximum": 86400, "description": "url only: seconds between fetches"},
                    "source_auth_user": {"type": "string", "maxLength": 255, "description": "url only: basic auth user"},
                    "source_auth_password": {"type": "string", "maxLength": 1024, "description": "url only: basic auth password; omitted keeps it, empty string removes it; never returned or logged"},
                    "enabled": {"type": "boolean"},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500}
                },
                "required": ["filter_id", "name", "template_type", "template", "direction", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "delete_filter",
            description: "Delete a filter. Supports dry_run. full_control only.",
            class: ToolClass::Mutation,
            schema: mutation_dry_schema("filter_id"),
        },
        ToolDef {
            name: "set_filter_enabled",
            description: "Enable or disable a filter. Disabled filters stop being pushed to agents. Supports dry_run. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "filter_id": {"type": "integer"},
                    "enabled": {"type": "boolean"},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500},
                    "dry_run": {"type": "boolean"},
                    "dry_run_op_id": {"type": "string", "maxLength": 64}
                },
                "required": ["filter_id", "enabled", "expected_revision", "confirm", "reason"]
            }),
        },
        ToolDef {
            name: "remove_active_block",
            description: "Remove an active IP block (unban) on one agent or all agents. Supports dry_run. full_control only.",
            class: ToolClass::Mutation,
            schema: json!({
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string", "maxLength": 255, "description": "agent id or _all"},
                    "ip": {"type": "string", "maxLength": 45},
                    "expected_revision": {"type": "integer"},
                    "confirm": {"type": "boolean"},
                    "reason": {"type": "string", "maxLength": 500},
                    "dry_run": {"type": "boolean"},
                    "dry_run_op_id": {"type": "string", "maxLength": 64}
                },
                "required": ["agent_id", "ip", "expected_revision", "confirm", "reason"]
            }),
        },
    ]
}

fn mutation_dry_schema(id_field: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            id_field: {"type": "integer"},
            "expected_revision": {"type": "integer"},
            "confirm": {"type": "boolean"},
            "reason": {"type": "string", "maxLength": 500},
            "dry_run": {"type": "boolean"},
            "dry_run_op_id": {"type": "string", "maxLength": 64}
        },
        "required": [id_field, "expected_revision", "confirm", "reason"]
    })
}

/// The exact intended-change description a dry-run returns and a mutation
/// must reference. Pure function of the arguments so the two calls agree.
pub fn intended_change(tool: &str, args: &Value) -> String {
    format!("{} {}", tool, canonical_args(tool, args))
}

fn canonical_args(tool: &str, args: &Value) -> String {
    let s = |k: &str| {
        args.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let i = |k: &str| args.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
    let b = |k: &str| args.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    match tool {
        "delete_service" => format!(
            "service={} revision={}",
            i("service_id"),
            i("expected_revision")
        ),
        "delete_filter" => format!(
            "filter={} revision={}",
            i("filter_id"),
            i("expected_revision")
        ),
        "set_service_agents" => format!(
            "service={} agents={:?} revision={}",
            i("service_id"),
            args.get("agent_ids").cloned().unwrap_or(json!([])),
            i("expected_revision")
        ),
        "set_agent_network_settings" => format!(
            "agent={} interface={} machine_ip={} revision={}",
            s("agent_id"),
            s("interface"),
            s("machine_ip"),
            i("expected_revision")
        ),
        "set_proxy_protection" => format!(
            "service={} agent={} enable={} tls_mitm={} revision={}",
            i("service_id"),
            s("agent_id"),
            b("enable"),
            b("tls_mitm"),
            i("expected_revision")
        ),
        "set_filter_enabled" => format!(
            "filter={} enabled={} revision={}",
            i("filter_id"),
            b("enabled"),
            i("expected_revision")
        ),
        "remove_active_block" => format!(
            "agent={} ip={} revision={}",
            s("agent_id"),
            s("ip"),
            i("expected_revision")
        ),
        _ => String::new(),
    }
}

/// Dry-run registration: returns the operation payload the caller must
/// echo back on the mutation call.
pub fn dry_run(tool: &str, args: &Value, store: &DryRunStore) -> Result<Value, String> {
    let change = intended_change(tool, args);
    let op_id = store
        .register(change.clone())
        .ok_or_else(|| "dry-run operation store is full; retry shortly".to_string())?;
    Ok(json!({
        "dry_run": true,
        "operation_id": op_id,
        "intended_change": change,
        "note": "repeat the same call with confirm=true and dry_run_op_id set to execute; the operation expires shortly and must reference the same state",
    }))
}

/// Consume a dry-run op for a mutation; Err string on any mismatch.
pub fn require_dryrun_op(tool: &str, args: &Value, store: &DryRunStore) -> Result<(), String> {
    let op_id = args
        .get("dry_run_op_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or("this destructive operation requires dry_run=true first, then dry_run_op_id")?;
    let expected = intended_change(tool, args);
    match store.consume(op_id.trim(), &expected) {
        Some(Ok(_)) => Ok(()),
        Some(Err(ConsumeError::Unknown)) => {
            Err("unknown dry_run_op_id; run the dry-run again".to_string())
        }
        Some(Err(ConsumeError::Expired)) => {
            Err("dry_run_op_id expired; run the dry-run again".to_string())
        }
        Some(Err(ConsumeError::Drift)) => {
            Err("arguments changed since the dry-run; run the dry-run again".to_string())
        }
        None => Err("dry-run store unavailable".to_string()),
    }
}

/// Which destructive tools need the dry-run chain.
pub fn needs_dryrun(tool: &str) -> bool {
    matches!(
        tool,
        "delete_service"
            | "delete_filter"
            | "set_service_agents"
            | "set_agent_network_settings"
            | "set_proxy_protection"
            | "set_filter_enabled"
            | "remove_active_block"
    )
}

/// Health output names the process mode so the operator reading the tool
/// result can tell what the session allows.
pub fn with_health_mode(mut value: Value, mode_read_only: bool) -> Value {
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "mode".to_string(),
            json!(if mode_read_only {
                "read_only"
            } else {
                "full_control"
            }),
        );
    }
    value
}

pub async fn stream_summary(backend: &BackendClient, stream_id: i64) -> Result<Value, String> {
    wrap(backend.stream_summary(stream_id).await)
}

pub async fn stream_messages(
    backend: &BackendClient,
    stream_id: i64,
    limit: u64,
    max_entry_bytes: u64,
) -> Result<Value, String> {
    wrap(
        backend
            .stream_messages(stream_id, limit, max_entry_bytes)
            .await,
    )
}

/// Summary + bounded messages for one stream, the exact evidence
/// get_stream_summary/get_stream_messages return.
pub async fn stream_evidence(backend: &BackendClient, stream_id: i64) -> Result<Value, String> {
    let summary = stream_summary(backend, stream_id).await?;
    let messages = stream_messages(
        backend,
        stream_id,
        MESSAGES_DEFAULT_LIMIT,
        MESSAGES_DEFAULT_MAX_ENTRY_BYTES,
    )
    .await?;
    Ok(json!({"stream_id": stream_id, "summary": summary, "messages": messages}))
}

/// Argument sanity shared by the dispatcher: depth-bounded object, string
/// values within reason, total serialized size capped. The backend
/// applies the per-field bounds; this keeps untrusted input small before
/// it ever leaves the process.
pub fn validate_args(args: Option<&serde_json::Map<String, Value>>) -> Result<Value, String> {
    let value = Value::Object(args.cloned().unwrap_or_default());
    let serialized = value.to_string();
    if serialized.len() > 16 * 1024 {
        return Err("tool arguments exceed 16 KiB".to_string());
    }
    if json_depth(&value) > crate::config::MAX_JSON_DEPTH {
        return Err("tool arguments nesting too deep".to_string());
    }
    Ok(value)
}

pub fn json_depth(v: &Value) -> usize {
    match v {
        Value::Object(m) => 1 + m.values().map(json_depth).max().unwrap_or(0),
        Value::Array(a) => 1 + a.iter().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

pub async fn dispatch_read(
    backend: &BackendClient,
    tool: &str,
    args: &Value,
) -> Result<Value, String> {
    let int_arg = |k: &str| -> Result<i64, String> {
        args.get(k)
            .and_then(|v| v.as_i64())
            .ok_or_else(|| format!("missing integer argument '{}'", k))
    };
    match tool {
        "list_services" => wrap(backend.list_services().await),
        "list_agents" => wrap(backend.list_agents().await),
        "list_tags" => wrap(backend.list_tags().await),
        "search_streams" => wrap(backend.search_streams(args).await),
        "search_text" => {
            let query = crate::backend::text_search_query(args)?;
            wrap(backend.search_text(&query).await)
        }
        "search_http" => {
            let query = crate::backend::http_search_query(args)?;
            wrap(backend.http_search(&query).await)
        }
        "search_grpc" => {
            let query = crate::backend::grpc_search_query(args)?;
            wrap(backend.grpc_search(&query).await)
        }
        "get_stream_summary" => stream_summary(backend, int_arg("stream_id")?).await,
        "get_stream_messages" => {
            stream_messages(
                backend,
                int_arg("stream_id")?,
                args.get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(MESSAGES_DEFAULT_LIMIT),
                args.get("max_entry_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(MESSAGES_DEFAULT_MAX_ENTRY_BYTES),
            )
            .await
        }
        "get_packet" => wrap(
            backend
                .get_packet(
                    int_arg("packet_id")?,
                    args.get("max_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(8192),
                )
                .await,
        ),
        "get_message_headers" => wrap(
            backend
                .get_message_headers(
                    int_arg("message_id")?,
                    args.get("max_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(4096),
                )
                .await,
        ),
        "get_stream_tags" => wrap(backend.stream_tags(int_arg("stream_id")?).await),
        "get_jev_verdicts" => wrap(
            backend
                .stream_jev_verdicts(
                    int_arg("stream_id")?,
                    args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20),
                )
                .await,
        ),
        "list_related_streams" => wrap(
            backend
                .related_streams(
                    int_arg("stream_id")?,
                    args.get("window_secs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(300),
                    args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20),
                )
                .await,
        ),
        "get_soc_result" => wrap(backend.get_soc_result(int_arg("result_id")?).await),
        "get_component_health" => wrap(backend.component_health().await),
        _ => Err(format!("unknown tool '{}'", tool)),
    }
}

fn wrap(r: Result<Value, crate::backend::BackendError>) -> Result<Value, String> {
    match r {
        Ok(v) => Ok(v),
        Err(crate::backend::BackendError::NotFound) => Err("not found".to_string()),
        Err(crate::backend::BackendError::Rejected { status, message }) => {
            Err(format!("backend answered {}: {}", status, message))
        }
        Err(crate::backend::BackendError::TokenRejected) => Err("token rejected".to_string()),
        Err(e) => Err(format!(
            "backend unavailable: {}",
            match e {
                crate::backend::BackendError::Unavailable(m) => m,
                _ => "error".to_string(),
            }
        )),
    }
}

/// Common mutation body fields.
fn base_fields(args: &Value) -> Value {
    json!({
        "expected_revision": args.get("expected_revision").and_then(|v| v.as_i64()).unwrap_or(-1),
        "confirm": args.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false),
        "reason": args.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
    })
}

pub async fn dispatch_mutation(
    backend: &BackendClient,
    store: &DryRunStore,
    tool: &str,
    args: &Value,
) -> Result<Value, String> {
    let int_arg = |k: &str| -> Result<i64, String> {
        args.get(k)
            .and_then(|v| v.as_i64())
            .ok_or_else(|| format!("missing integer argument '{}'", k))
    };
    let str_arg = |k: &str| -> Result<String, String> {
        args.get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("missing string argument '{}'", k))
    };

    if args.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
        return Err("confirm=true is required for this mutation".to_string());
    }
    if args
        .get("reason")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
    {
        return Err("a non-empty reason is required for audit".to_string());
    }
    if needs_dryrun(tool) {
        if args.get("dry_run").and_then(|v| v.as_bool()) == Some(true) {
            return dry_run(tool, args, store);
        }
        require_dryrun_op(tool, args, store)?;
    }

    let result = match tool {
        "create_service" => {
            let mut body = base_fields(args);
            for k in [
                "name",
                "port",
                "protocol",
                "is_global",
                "agent_ids",
                "chunked_transfer_encoding",
                "urldecode",
                "merge_adjacent_packets",
                "inflate_websockets",
                "decrypt_tls",
                "http_parse",
                "http2_parse",
                "alert_flag_leak",
            ] {
                if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                    body[k] = v.clone();
                }
            }
            backend.create_service(body).await
        }
        "update_service" | "set_service_agents" => {
            let mut body = base_fields(args);
            for k in ["name", "port", "protocol", "is_global", "agent_ids"] {
                if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                    body[k] = v.clone();
                }
            }
            backend.update_service(int_arg("service_id")?, body).await
        }
        "delete_service" => {
            backend
                .delete_service(int_arg("service_id")?, base_fields(args))
                .await
        }
        "set_agent_network_settings" => {
            let mut body = base_fields(args);
            for k in ["interface", "machine_ip"] {
                if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                    body[k] = v.clone();
                }
            }
            backend
                .set_agent_network_settings(&str_arg("agent_id")?, body)
                .await
        }
        "set_proxy_protection" => {
            let mut body = base_fields(args);
            body["agent_id"] = args.get("agent_id").cloned().unwrap_or(json!(""));
            body["enable"] = args.get("enable").cloned().unwrap_or(json!(false));
            if let Some(v) = args.get("tls_mitm") {
                body["tls_mitm"] = v.clone();
            }
            if let Some(v) = args.get("proxy_port").filter(|v| !v.is_null()) {
                body["proxy_port"] = v.clone();
            }
            backend
                .set_proxy_protection(int_arg("service_id")?, body)
                .await
        }
        "create_filter" => {
            let mut body = base_fields(args);
            for k in [
                "name",
                "color",
                "template_type",
                "template",
                "direction",
                "special_type",
                "expression_source",
                "source_url",
                "source_interval_secs",
                "source_auth_user",
                "source_auth_password",
            ] {
                if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                    body[k] = v.clone();
                }
            }
            backend.create_filter(body).await
        }
        "update_filter" => {
            let mut body = base_fields(args);
            for k in [
                "name",
                "color",
                "template_type",
                "template",
                "direction",
                "special_type",
                "expression_source",
                "enabled",
                "source_url",
                "source_interval_secs",
                "source_auth_user",
                "source_auth_password",
            ] {
                if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                    body[k] = v.clone();
                }
            }
            backend.update_filter(int_arg("filter_id")?, body).await
        }
        "set_filter_enabled" => {
            let mut body = base_fields(args);
            body["enabled"] = args.get("enabled").cloned().unwrap_or(json!(false));
            backend
                .set_filter_enabled(int_arg("filter_id")?, body)
                .await
        }
        "delete_filter" => {
            backend
                .delete_filter(int_arg("filter_id")?, base_fields(args))
                .await
        }
        "remove_active_block" => {
            let mut body = base_fields(args);
            body["agent_id"] = args.get("agent_id").cloned().unwrap_or(json!(""));
            body["ip"] = args.get("ip").cloned().unwrap_or(json!(""));
            backend.remove_active_block(body).await
        }
        _ => return Err(format!("unknown tool '{}'", tool)),
    };
    wrap(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_bounds_stay_in_schema_sync() {
        assert_eq!(TOOL_LIST_LIMIT_MAX, 100);
        assert!(catalog().iter().all(|t| t.schema.to_string().len() < 4096));
    }

    /// The agent drop counters must be advertised where the MCP consumer
    /// reads tool contracts: the list_agents description.
    #[test]
    fn list_agents_description_warns_about_capture_drops() {
        let def = catalog()
            .into_iter()
            .find(|t| t.name == "list_agents")
            .expect("list_agents in catalog");
        assert!(
            def.description
                .contains("packet drops at the agent: when they grow, the capture lost packets"),
            "description must explain the drop counters, got: {}",
            def.description
        );
        assert!(def.description.contains("sniffer_queue_drops"));
        assert!(def.description.contains("batcher_queue_drops"));
    }

    #[test]
    fn catalog_contains_the_exact_read_only_nineteen() {
        let read: Vec<&str> = catalog()
            .iter()
            .filter(|t| t.class == ToolClass::ReadOnly)
            .map(|t| t.name)
            .collect();
        let expected = [
            "list_services",
            "list_agents",
            "search_streams",
            "search_text",
            "search_http",
            "search_grpc",
            "list_tags",
            "get_stream_summary",
            "get_stream_messages",
            "get_packet",
            "get_message_headers",
            "get_stream_tags",
            "get_jev_verdicts",
            "list_related_streams",
            "get_soc_result",
            "get_component_health",
            "get_selected_streams",
            "parse_url",
            "make_url",
        ];
        assert_eq!(read, expected);
        let def = catalog()
            .into_iter()
            .find(|t| t.name == "get_selected_streams")
            .unwrap();
        assert_eq!(def.class, ToolClass::ReadOnly);
        assert!(def.description.contains("MCP_PUBLIC_URL"));
        assert!(def.description.contains("25"));
    }

    #[test]
    fn search_text_rejects_short_and_wide() {
        let short = json!({"q": "ab"});
        assert_eq!(
            crate::backend::text_search_query(&short).unwrap_err(),
            "pattern must be 3 to 128 ascii characters"
        );
        let cyrillic = json!({"q": "\u{444}\u{43B}\u{430}\u{433}"});
        assert!(crate::backend::text_search_query(&cyrillic).is_err());

        let wide = json!({"q": "needle", "from_secs": 361, "to_secs": 0});
        assert_eq!(
            crate::backend::text_search_query(&wide).unwrap_err(),
            "window wider than five minutes"
        );

        let ok = json!({"q": "flag", "from_secs": 300, "to_secs": 0});
        let query = crate::backend::text_search_query(&ok).unwrap();
        assert!(query.starts_with("q=flag&"));
        assert!(query.contains("start_time="));
        assert!(query.contains("end_time="));
        assert!(query.contains("limit=50"));

        let no_window = json!({"q": "flag"});
        assert!(
            !crate::backend::text_search_query(&no_window)
                .unwrap()
                .contains("start_time"),
            "no window given, none is sent"
        );
    }

    #[test]
    fn search_http_requires_one_of_its_filters() {
        let err = crate::backend::http_search_query(&json!({"limit": 5})).unwrap_err();
        assert_eq!(
            err,
            "one of 'header', 'path', 'status' or 'status_class' is required"
        );
        let err = crate::backend::http_search_query(&json!({"header": " "})).unwrap_err();
        assert_eq!(
            err,
            "one of 'header', 'path', 'status' or 'status_class' is required"
        );

        let by_header =
            crate::backend::http_search_query(&json!({"header": "User-Agent"})).unwrap();
        assert_eq!(by_header, "header=User-Agent&limit=50");
        let by_path = crate::backend::http_search_query(&json!({"path": "/api/v1"})).unwrap();
        assert!(by_path.starts_with("path=%2Fapi%2Fv1&"));

        let by_status = crate::backend::http_search_query(&json!({"status": 200})).unwrap();
        assert_eq!(by_status, "status=200&limit=50");
        let by_class = crate::backend::http_search_query(&json!({"status_class": "2xx"})).unwrap();
        assert!(by_class.starts_with("status_class=2xx&"));
        let combined =
            crate::backend::http_search_query(&json!({"status": 404, "path": "/x"})).unwrap();
        assert!(combined.contains("status=404") && combined.contains("path=%2Fx"));

        let err = crate::backend::http_search_query(&json!({"status": 99})).unwrap_err();
        assert_eq!(err, "status must be between 100 and 599, got 99");
        let err = crate::backend::http_search_query(&json!({"status_class": "6xx"})).unwrap_err();
        assert_eq!(err, "status_class must be one of 1xx, 2xx, 3xx, 4xx, 5xx");
        let err = crate::backend::http_search_query(&json!({"status": "200"})).unwrap_err();
        assert_eq!(
            err, "one of 'header', 'path', 'status' or 'status_class' is required",
            "a string status is not a filter"
        );

        let grpc_err = crate::backend::grpc_search_query(&json!({})).unwrap_err();
        assert_eq!(grpc_err, "one of 'method' or 'message' is required");
        let by_method =
            crate::backend::grpc_search_query(&json!({"method": "/pkg.Svc/Get"})).unwrap();
        assert!(by_method.contains("method=%2Fpkg.Svc%2FGet"));
    }

    #[test]
    fn search_descriptions_carry_the_postmortem_rules() {
        for name in ["search_text", "search_http", "search_grpc"] {
            let def = catalog().into_iter().find(|t| t.name == name).unwrap();
            assert!(
                def.description.contains("RELATIVE"),
                "{}: relative seconds not described",
                name
            );
            assert!(
                def.description.contains("five minutes"),
                "{}: window bound not described",
                name
            );
            assert!(
                def.description.contains("never page streams"),
                "{}: paging rule not described",
                name
            );
        }
        let text = catalog()
            .into_iter()
            .find(|t| t.name == "search_text")
            .unwrap();
        assert!(
            text.description
                .contains("case-insensitive, 3 to 128 printable ascii"),
            "search_text: ascii substring contract not described"
        );
        let streams = catalog()
            .into_iter()
            .find(|t| t.name == "search_streams")
            .unwrap();
        assert!(
            streams.description.contains("never page"),
            "search_streams: paging rule not described"
        );
        assert!(streams.schema["properties"]["tag_name"].is_object());
    }

    #[test]
    fn catalog_contains_the_exact_eleven_mutations() {
        let mutation: Vec<&str> = catalog()
            .iter()
            .filter(|t| t.class == ToolClass::Mutation)
            .map(|t| t.name)
            .collect();
        let expected = [
            "create_service",
            "update_service",
            "delete_service",
            "set_service_agents",
            "set_agent_network_settings",
            "set_proxy_protection",
            "create_filter",
            "update_filter",
            "delete_filter",
            "set_filter_enabled",
            "remove_active_block",
        ];
        assert_eq!(mutation, expected);
    }

    #[test]
    fn intended_change_is_stable_across_calls() {
        let a = json!({"service_id": 3, "expected_revision": 12, "confirm": true, "reason": "r"});
        assert_eq!(
            intended_change("delete_service", &a),
            intended_change("delete_service", &a)
        );
        assert!(intended_change("delete_service", &a).contains("service=3"));
    }

    #[test]
    fn dryrun_chain_gates_mutations() {
        let store = DryRunStore::new();
        let args = json!({
            "filter_id": 7, "enabled": false, "expected_revision": 4,
            "confirm": true, "reason": "audit me",
        });
        // Mutation without a dry-run op is rejected.
        assert!(require_dryrun_op("set_filter_enabled", &args, &store).is_err());
        let dry = dry_run("set_filter_enabled", &args, &store).unwrap();
        let op = dry["operation_id"].as_str().unwrap().to_string();
        let mut args2 = args.clone();
        args2["dry_run_op_id"] = json!(op);
        assert!(require_dryrun_op("set_filter_enabled", &args2, &store).is_ok());
        // Drifted arguments are rejected.
        let dry2 = dry_run("set_filter_enabled", &args, &store).unwrap();
        let mut args3 = args.clone();
        args3["dry_run_op_id"] = json!(dry2["operation_id"].as_str().unwrap());
        args3["enabled"] = json!(true);
        assert!(require_dryrun_op("set_filter_enabled", &args3, &store).is_err());
    }

    #[test]
    fn args_depth_and_size_are_bounded() {
        let mut deep = json!([]);
        for _ in 0..20 {
            deep = json!({"n": deep});
        }
        let deep_map = deep.as_object().unwrap().clone();
        assert!(validate_args(Some(&deep_map)).is_err());
        let ok = json!({"stream_id": 1}).as_object().unwrap().clone();
        assert!(validate_args(Some(&ok)).is_ok());
    }

    #[test]
    fn catalog_describes_relative_time_and_limits() {
        let search = catalog()
            .into_iter()
            .find(|t| t.name == "search_streams")
            .unwrap();
        assert!(
            search.description.contains("RELATIVE"),
            "search_streams: {}",
            search.description
        );
        assert!(search.description.contains("cursor_time"));
        assert!(search.description.contains("1..100"));
        assert!(search.schema["properties"]["service_name"].is_object());
        let services = catalog()
            .into_iter()
            .find(|t| t.name == "list_services")
            .unwrap();
        assert!(
            services.description.contains("one per port"),
            "list_services: {}",
            services.description
        );
        let messages = catalog()
            .into_iter()
            .find(|t| t.name == "get_stream_messages")
            .unwrap();
        assert!(
            messages.description.contains("next_segment_id")
                && messages.description.contains("segment_count"),
            "get_stream_messages: segment walk not described"
        );
        assert_eq!(
            messages.schema["properties"]["max_entry_bytes"]["maximum"],
            json!(262144),
            "the byte cap covers a full 180 KiB response"
        );
        let packet = catalog()
            .into_iter()
            .find(|t| t.name == "get_packet")
            .unwrap();
        assert_eq!(
            packet.schema["properties"]["max_bytes"]["maximum"],
            json!(262144)
        );
        let summary = catalog()
            .into_iter()
            .find(|t| t.name == "get_stream_summary")
            .unwrap();
        for field in [
            "segment_index",
            "segment_count",
            "next_segment_id",
            "prev_segment_id",
        ] {
            assert!(
                summary.description.contains(field),
                "get_stream_summary: {} not described",
                field
            );
        }
    }

    /// Both tools carry the source fields to the backend; the password
    /// is never echoed by a schema.
    #[test]
    fn filter_schemas_carry_the_source_fields() {
        for name in ["create_filter", "update_filter"] {
            let def = catalog().into_iter().find(|t| t.name == name).unwrap();
            for field in [
                "source_url",
                "source_interval_secs",
                "source_auth_user",
                "source_auth_password",
            ] {
                assert!(
                    def.schema["properties"][field].is_object(),
                    "{name}: {field} missing"
                );
            }
            assert_eq!(
                def.schema["properties"]["source_interval_secs"]["minimum"],
                json!(10)
            );
            let text = def.schema.to_string();
            assert!(
                text.contains("never returned"),
                "{name}: password must be marked write-only"
            );
        }
    }

    #[test]
    fn health_result_names_the_mode() {
        let base = json!({"db": true});
        assert_eq!(with_health_mode(base.clone(), true)["mode"], "read_only");
        assert_eq!(with_health_mode(base, false)["mode"], "full_control");
    }

    #[test]
    fn create_filter_schema_accepts_expressions() {
        let def = catalog()
            .into_iter()
            .find(|t| t.name == "create_filter")
            .unwrap();
        assert_eq!(
            def.schema["properties"]["template_type"]["enum"],
            json!(["regex", "substr", "bsubstr", "expression", "url"])
        );
        assert_eq!(
            def.schema["properties"]["expression_source"]["maxLength"],
            json!(4096)
        );
        assert!(
            def.schema["properties"]["template"]["description"]
                .as_str()
                .unwrap()
                .contains("expression"),
            "template description must mention expression"
        );
    }
}
