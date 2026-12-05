use serde_json::{Value, json};

use crate::config::{Config, backend_timeout};

// The only way red-eye-mcp talks to Red Eye: bounded backend HTTP calls
// with its service credential. It holds NO database credentials and no
// other backend path exists from here. Backend failures fail closed and
// are reported to the caller without retry loops inside this service.

#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenIdentity {
    pub token_id: i64,
    pub capability: String,
    pub name: String,
}

pub enum BackendError {
    /// 401/403 from the backend (invalid service credential).
    Forbidden,
    /// Token not valid (authz 401).
    TokenRejected,
    /// 404 from a resource endpoint.
    NotFound,
    /// 409/422 typed rejection bodies from control endpoints.
    Rejected { status: u16, message: String },
    /// Timeouts, connection failures, 5xx: fail closed.
    Unavailable(String),
}

pub struct BackendClient {
    http: reqwest::Client,
    base_url: String,
    service_token: String,
}

impl BackendClient {
    pub fn new(config: &Config) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(backend_timeout())
            .build()
            .map_err(|e| format!("backend client build failed: {}", e))?;
        Ok(BackendClient {
            http,
            base_url: config.backend_url.clone(),
            service_token: config.service_token.clone(),
        })
    }

    /// No credential configured: the whole service is disabled. Authz
    /// fails closed for every presented token.
    pub fn is_disabled(&self) -> bool {
        self.service_token.trim().is_empty()
    }

    async fn get(&self, path: &str) -> Result<Value, BackendError> {
        let resp = self
            .http
            .get(format!("{}{}", self.base_url, path))
            .header("Authorization", format!("Bearer {}", self.service_token))
            .send()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))?;
        handle_status(resp)
            .await?
            .json::<Value>()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, BackendError> {
        let resp = self
            .http
            .post(format!("{}{}", self.base_url, path))
            .header("Authorization", format!("Bearer {}", self.service_token))
            .json(&body)
            .send()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))?;
        handle_status(resp)
            .await?
            .json::<Value>()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))
    }

    async fn put(&self, path: &str, body: Value) -> Result<Value, BackendError> {
        let resp = self
            .http
            .put(format!("{}{}", self.base_url, path))
            .header("Authorization", format!("Bearer {}", self.service_token))
            .json(&body)
            .send()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))?;
        handle_status(resp)
            .await?
            .json::<Value>()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))
    }

    async fn delete(&self, path: &str, body: Value) -> Result<Value, BackendError> {
        let resp = self
            .http
            .delete(format!("{}{}", self.base_url, path))
            .header("Authorization", format!("Bearer {}", self.service_token))
            .json(&body)
            .send()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))?;
        handle_status(resp)
            .await?
            .json::<Value>()
            .await
            .map_err(|e| BackendError::Unavailable(short_err(&e)))
    }

    /// Validate a presented MCP bearer token. Any backend failure fails
    /// closed: no identity, no fallback.
    pub async fn authorize(&self, presented_token: &str) -> Result<TokenIdentity, BackendError> {
        if self.is_disabled() {
            return Err(BackendError::Unavailable(
                "service credential not configured".into(),
            ));
        }
        match self
            .post(
                "/api/mcp/tokens/authz",
                json!({"token": presented_token.trim()}),
            )
            .await
        {
            Ok(v) => Ok(TokenIdentity {
                token_id: v["token_id"].as_i64().unwrap_or(0),
                capability: v["capability"].as_str().unwrap_or("").to_string(),
                name: v["name"].as_str().unwrap_or("").to_string(),
            }),
            Err(BackendError::NotFound) => Err(BackendError::TokenRejected),
            Err(BackendError::Forbidden) => Err(BackendError::TokenRejected),
            Err(e) => Err(e),
        }
    }

    pub async fn list_services(&self) -> Result<Value, BackendError> {
        self.get("/api/mcp/services").await
    }

    pub async fn list_agents(&self) -> Result<Value, BackendError> {
        self.get("/api/mcp/agents").await
    }

    pub async fn search_streams(&self, args: &Value) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/streams?{}", streams_query(args)))
            .await
    }

    pub async fn search_text(&self, query: &str) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/search?{}", query)).await
    }

    pub async fn http_search(&self, query: &str) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/http-search?{}", query)).await
    }

    pub async fn grpc_search(&self, query: &str) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/grpc-search?{}", query)).await
    }

    pub async fn list_tags(&self) -> Result<Value, BackendError> {
        self.get("/api/mcp/tags").await
    }

    pub async fn stream_summary(&self, stream_id: i64) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/stream/{}/summary", stream_id))
            .await
    }

    pub async fn stream_messages(
        &self,
        stream_id: i64,
        limit: u64,
        max_entry_bytes: u64,
    ) -> Result<Value, BackendError> {
        self.get(&format!(
            "/api/mcp/stream/{}/messages?limit={}&max_entry_bytes={}",
            stream_id,
            limit.clamp(1, 100),
            max_entry_bytes.clamp(128, 262144)
        ))
        .await
    }

    pub async fn get_packet(&self, packet_id: i64, max_bytes: u64) -> Result<Value, BackendError> {
        self.get(&format!(
            "/api/mcp/packet/{}?max_bytes={}",
            packet_id,
            max_bytes.clamp(128, 262144)
        ))
        .await
    }

    pub async fn get_message_headers(
        &self,
        message_id: i64,
        max_bytes: u64,
    ) -> Result<Value, BackendError> {
        self.get(&format!(
            "/api/mcp/message/{}/headers?max_bytes={}",
            message_id,
            max_bytes.clamp(128, 16384)
        ))
        .await
    }

    pub async fn stream_tags(&self, stream_id: i64) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/stream/{}/tags", stream_id))
            .await
    }

    pub async fn stream_jev_verdicts(
        &self,
        stream_id: i64,
        limit: u64,
    ) -> Result<Value, BackendError> {
        self.get(&format!(
            "/api/mcp/stream/{}/jev-verdicts?limit={}",
            stream_id,
            limit.clamp(1, 100)
        ))
        .await
    }

    pub async fn related_streams(
        &self,
        stream_id: i64,
        window_secs: u64,
        limit: u64,
    ) -> Result<Value, BackendError> {
        self.get(&format!(
            "/api/mcp/related-streams?stream_id={}&window_secs={}&limit={}",
            stream_id,
            window_secs.clamp(1, 3600),
            limit.clamp(1, 20)
        ))
        .await
    }

    pub async fn get_soc_result(&self, result_id: i64) -> Result<Value, BackendError> {
        self.get(&format!("/api/mcp/soc-result/{}", result_id))
            .await
    }

    pub async fn component_health(&self) -> Result<Value, BackendError> {
        self.get("/api/mcp/health").await
    }

    // ----- Full-control mutations (backend enforces capability, revision,
    // confirm and reason independently of this process). -----

    async fn mutate(&self, path: &str, body: Value) -> Result<Value, BackendError> {
        self.post(path, body).await
    }

    pub async fn create_service(&self, body: Value) -> Result<Value, BackendError> {
        self.mutate("/api/mcp/control/service", body).await
    }

    pub async fn update_service(&self, id: i64, body: Value) -> Result<Value, BackendError> {
        self.put(&format!("/api/mcp/control/service/{}", id), body)
            .await
    }

    pub async fn delete_service(&self, id: i64, base: Value) -> Result<Value, BackendError> {
        self.delete(&format!("/api/mcp/control/service/{}", id), base)
            .await
    }

    pub async fn set_agent_network_settings(
        &self,
        agent_id: &str,
        body: Value,
    ) -> Result<Value, BackendError> {
        self.put(
            &format!(
                "/api/mcp/control/agent/{}/network-settings",
                urlencode(agent_id)
            ),
            body,
        )
        .await
    }

    pub async fn set_proxy_protection(
        &self,
        service_id: i64,
        body: Value,
    ) -> Result<Value, BackendError> {
        self.mutate(
            &format!("/api/mcp/control/service/{}/proxy", service_id),
            body,
        )
        .await
    }

    pub async fn create_filter(&self, body: Value) -> Result<Value, BackendError> {
        self.mutate("/api/mcp/control/filter", body).await
    }

    pub async fn update_filter(&self, id: i64, body: Value) -> Result<Value, BackendError> {
        self.put(&format!("/api/mcp/control/filter/{}", id), body)
            .await
    }

    pub async fn set_filter_enabled(&self, id: i64, body: Value) -> Result<Value, BackendError> {
        self.put(&format!("/api/mcp/control/filter/{}/enabled", id), body)
            .await
    }

    pub async fn delete_filter(&self, id: i64, base: Value) -> Result<Value, BackendError> {
        self.delete(&format!("/api/mcp/control/filter/{}", id), base)
            .await
    }

    pub async fn remove_active_block(&self, body: Value) -> Result<Value, BackendError> {
        self.mutate("/api/mcp/control/blocks/remove", body).await
    }
}

/// Query string for /api/mcp/streams: strings urlencode the raw value,
/// numbers and booleans go through to_string (JSON quoting matches nothing).
pub fn streams_query(args: &Value) -> String {
    let mut q = Vec::new();
    for (arg, key) in [
        ("service_id", "service_id"),
        ("service_name", "service_name"),
        ("agent_id", "agent_id"),
        ("tag_id", "tag_id"),
        ("tag_name", "tag_name"),
        ("ip", "ip"),
        ("protocol", "protocol"),
        ("favorite", "favorite"),
        ("from_secs", "from_secs"),
        ("to_secs", "to_secs"),
        ("cursor_time", "cursor_time"),
        ("cursor_id", "cursor_id"),
    ] {
        if let Some(v) = args.get(arg).filter(|v| !v.is_null()) {
            let rendered = match v.as_str() {
                Some(s) => urlencode(s),
                None => v.to_string(),
            };
            q.push(format!("{}={}", key, rendered));
        }
    }
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20);
    q.push(format!("limit={}", limit.clamp(1, 100)));
    q.join("&")
}

// The bounded search contract shared by the search tools: the window is
// five minutes and the pattern is 3..128 printable ascii. The tool
// validates both before the call so the caller sees the backend's own
// error text instead of a transport round trip.
pub const SEARCH_WINDOW_MS: i64 = 5 * 60 * 1000;
pub const PATTERN_MIN: usize = 3;
pub const PATTERN_MAX: usize = 128;

pub fn pattern_is_valid(q: &str) -> bool {
    (PATTERN_MIN..=PATTERN_MAX).contains(&q.len()) && q.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Relative from_secs/to_secs -> absolute start_time/end_time in
/// milliseconds. A missing side is derived so only an explicitly wide
/// window is rejected.
pub fn window_bounds_ms(args: &Value) -> Result<Option<(i64, i64)>, String> {
    let from = args.get("from_secs").and_then(|v| v.as_i64());
    let to = args.get("to_secs").and_then(|v| v.as_i64());
    let (Some(from), Some(to)) = (from, to) else {
        if from.is_none() && to.is_none() {
            return Ok(None);
        }
        let now = now_ms();
        let end = to.map(|t| now - t * 1000).unwrap_or(now);
        let start = from
            .map(|f| now - f * 1000)
            .unwrap_or(end - SEARCH_WINDOW_MS);
        return finish_window(start, end);
    };
    let now = now_ms();
    finish_window(now - from * 1000, now - to * 1000)
}

fn finish_window(start: i64, end: i64) -> Result<Option<(i64, i64)>, String> {
    if end - start > SEARCH_WINDOW_MS {
        return Err("window wider than five minutes".to_string());
    }
    Ok(Some((start, end)))
}

fn push_window(q: &mut Vec<String>, bounds: Option<(i64, i64)>) {
    if let Some((start, end)) = bounds {
        q.push(format!("start_time={}", start));
        q.push(format!("end_time={}", end));
    }
}

fn push_optional(q: &mut Vec<String>, args: &Value, key: &str) {
    if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
        let rendered = match v.as_str() {
            Some(s) => urlencode(s),
            None => v.to_string(),
        };
        q.push(format!("{}={}", key, rendered));
    }
}

/// GET /api/mcp/search query from tool arguments.
pub fn text_search_query(args: &Value) -> Result<String, String> {
    let raw = args
        .get("q")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if !pattern_is_valid(raw) {
        return Err("pattern must be 3 to 128 ascii characters".to_string());
    }
    let mut q = vec![format!("q={}", urlencode(raw))];
    push_optional(&mut q, args, "service_id");
    push_optional(&mut q, args, "service_name");
    push_window(&mut q, window_bounds_ms(args)?);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50);
    q.push(format!("limit={}", limit.clamp(1, 100)));
    if let Some(v) = args.get("cursor_time").and_then(|v| v.as_i64()) {
        q.push(format!("cursor_time={}", v));
    }
    if let Some(v) = args.get("cursor_id").and_then(|v| v.as_i64()) {
        q.push(format!("cursor_id={}", v));
    }
    Ok(q.join("&"))
}

/// "2xx" selects status codes 200..299; only 1xx..5xx parse. Mirrors the
/// backend's parser so the tool answers with the backend's own error text.
fn parse_status_class(raw: &str) -> Option<i16> {
    let bytes = raw.as_bytes();
    if raw.len() == 3 && (b'1'..=b'5').contains(&bytes[0]) && &raw[1..] == "xx" {
        Some((bytes[0] - b'0') as i16)
    } else {
        None
    }
}

/// GET /api/mcp/http-search query: at least one of header/path/status/
/// status_class is needed.
pub fn http_search_query(args: &Value) -> Result<String, String> {
    let header = args.get("header").and_then(|v| v.as_str()).map(str::trim);
    let path = args.get("path").and_then(|v| v.as_str()).map(str::trim);
    let status = args.get("status").and_then(|v| v.as_i64());
    if let Some(code) = status.filter(|s| !(100..=599).contains(s)) {
        return Err(format!("status must be between 100 and 599, got {}", code));
    }
    let status_class_raw = args
        .get("status_class")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(raw) = status_class_raw
        && parse_status_class(raw).is_none()
    {
        return Err("status_class must be one of 1xx, 2xx, 3xx, 4xx, 5xx".to_string());
    }
    if header.map(str::is_empty).unwrap_or(true)
        && path.map(str::is_empty).unwrap_or(true)
        && status.is_none()
        && status_class_raw.is_none()
    {
        return Err("one of 'header', 'path', 'status' or 'status_class' is required".to_string());
    }
    let mut q = Vec::new();
    push_optional(&mut q, args, "header");
    push_optional(&mut q, args, "path");
    if let Some(v) = status {
        q.push(format!("status={}", v));
    }
    if let Some(raw) = status_class_raw {
        q.push(format!("status_class={}", raw));
    }
    push_optional(&mut q, args, "service_name");
    push_window(&mut q, window_bounds_ms(args)?);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50);
    q.push(format!("limit={}", limit.clamp(1, 100)));
    Ok(q.join("&"))
}

/// GET /api/mcp/grpc-search query: exactly one of method/message is needed.
pub fn grpc_search_query(args: &Value) -> Result<String, String> {
    let method = args.get("method").and_then(|v| v.as_str()).map(str::trim);
    let message = args.get("message").and_then(|v| v.as_str()).map(str::trim);
    if method.map(str::is_empty).unwrap_or(true) && message.map(str::is_empty).unwrap_or(true) {
        return Err("one of 'method' or 'message' is required".to_string());
    }
    let mut q = Vec::new();
    push_optional(&mut q, args, "method");
    push_optional(&mut q, args, "message");
    push_optional(&mut q, args, "service_name");
    push_window(&mut q, window_bounds_ms(args)?);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50);
    q.push(format!("limit={}", limit.clamp(1, 100)));
    Ok(q.join("&"))
}

async fn handle_status(resp: reqwest::Response) -> Result<reqwest::Response, BackendError> {
    let status = resp.status().as_u16();
    match status {
        200 | 201 => Ok(resp),
        204 => Ok(resp),
        401 | 403 => Err(BackendError::Forbidden),
        404 => Err(BackendError::NotFound),
        409 | 422 => {
            let body = resp.text().await.unwrap_or_default();
            let message = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| body.chars().take(200).collect());
            Err(BackendError::Rejected { status, message })
        }
        // A 503 from a bounded search names the way out; keep its words.
        other => {
            let body = resp.text().await.unwrap_or_default();
            let message = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| format!("backend status {}", other));
            Err(BackendError::Rejected {
                status: other,
                message,
            })
        }
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn short_err(e: &reqwest::Error) -> String {
    e.to_string().chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_escapes_specials() {
        assert_eq!(urlencode("10.0.0.1"), "10.0.0.1");
        assert_eq!(urlencode("a b/c"), "a%20b%2Fc");
        assert_eq!(urlencode("x&y=z"), "x%26y%3Dz");
    }

    #[test]
    fn streams_query_serializes_strings_unquoted() {
        let args =
            json!({"agent_id": "vulnbox1", "protocol": "TCP", "favorite": true, "limit": 500});
        assert_eq!(
            streams_query(&args),
            "agent_id=vulnbox1&protocol=TCP&favorite=true&limit=100"
        );
    }

    #[test]
    fn streams_query_passes_service_name() {
        let args = json!({"service_name": "web app", "limit": 500});
        assert_eq!(streams_query(&args), "service_name=web%20app&limit=100");
    }
}
