use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Semaphore;

// Transport middleware: every HTTP request to /mcp passes through the
// same chain BEFORE any MCP handling:
//   1. reject tokens in query strings (spec prohibition),
//   2. validate the bearer against the backend (checked on initialization
//      AND every call, so revocation bites immediately; backend outage
//      fails closed),
//   3. rate limit per token and per source address,
//   4. bound body size and JSON depth, reject bad JSON-RPC envelopes,
//   5. bound session count (after the bearer, so anonymous callers
//      cannot fill the table),
//   6. GET answers the event stream; other methods publish the identity
//      extension the handler reads (rmcp forwards request Parts into
//      the RequestContext).
// No failure path opens the door; errors are generic JSON, never echoes.

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub token_id: i64,
    pub capability: String,
    pub session_id: String,
}

pub struct AppState {
    pub backend: Arc<crate::backend::BackendClient>,
    pub rate_token: RateLimiter,
    pub rate_addr: RateLimiter,
    pub sessions: SessionTracker,
    pub permits: Arc<Semaphore>,
    pub shutdown: tokio_util::sync::CancellationToken,
}

use crate::state::{RateLimiter, SessionTracker, token_hash};

const REAL_IP_HEADER: &str = "x-real-ip";

fn deny(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(json!({"error": message}))).into_response()
}

fn deny_rate_limited(message: &str, retry_after_secs: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("retry-after", retry_after_secs.to_string())],
        axum::Json(json!({"error": message})),
    )
        .into_response()
}

// Bad envelopes never reach the MCP service: the JSON-RPC 2.0 transport
// is one object per POST with the exact version string.
pub fn envelope_error(body: &serde_json::Value) -> Option<serde_json::Value> {
    let why = match body {
        serde_json::Value::Array(_) => {
            "JSON-RPC batches are not supported; send one request per POST"
        }
        serde_json::Value::Object(map)
            if map.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") =>
        {
            "jsonrpc must be \"2.0\""
        }
        _ => return None,
    };
    let id = match body.get("id") {
        Some(v) if v.is_i64() || v.is_u64() || v.is_string() => v.clone(),
        _ => serde_json::Value::Null,
    };
    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": -32600, "message": format!("Invalid Request: {}", why)}
    }))
}

pub fn rpc_error_response(error: serde_json::Value) -> Response {
    axum::Json(error).into_response()
}

// nginx is the only loopback caller and it sets the header from the real
// client; any other loopback caller is trusted the same way.
fn client_ip(peer: Option<std::net::IpAddr>, real_ip: Option<&str>) -> std::net::IpAddr {
    let forwarded = real_ip.and_then(|v| v.parse::<std::net::IpAddr>().ok());
    match (peer, forwarded) {
        (Some(peer), Some(ip)) if peer.is_loopback() => ip,
        (Some(peer), _) => peer,
        _ => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    }
}

// Fixed strings only: backend free-form text never reaches a log.
fn denial_reason(err: &crate::backend::BackendError) -> &'static str {
    use crate::backend::BackendError;
    match err {
        BackendError::Unavailable(s) if s.starts_with("backend status") => {
            "backend answered with an unexpected status"
        }
        BackendError::Unavailable(s) if s == "service credential not configured" => {
            "service credential not configured"
        }
        BackendError::Unavailable(_) => "backend unreachable",
        BackendError::Forbidden => "backend rejected the service credential",
        BackendError::TokenRejected => "backend rejected the token",
        BackendError::NotFound => "backend endpoint not found",
        BackendError::Rejected { .. } => "backend rejected the request",
    }
}

pub async fn middleware(
    State(state): State<std::sync::Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // Concurrent-call budget: a burst of slow SSE streams cannot starve
    // validation or the backend.
    let Ok(_permit) = state.permits.clone().try_acquire_owned() else {
        return deny(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent MCP calls",
        );
    };

    // Tokens in query strings/URLs are prohibited outright.
    if let Some(q) = req.uri().query() {
        let lower = q.to_ascii_lowercase();
        if ["token=", "access_token=", "auth="]
            .iter()
            .any(|p| lower.contains(p))
        {
            return deny(
                StatusCode::BAD_REQUEST,
                "tokens in query strings are prohibited; use the Authorization header",
            );
        }
    }

    // Bearer validation (backend roundtrip, fail closed on outage).
    let Some(auth_header) = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return deny(
            StatusCode::UNAUTHORIZED,
            "missing Authorization bearer header",
        );
    };
    let Some(presented) = auth_header
        .strip_prefix("Bearer ")
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
    else {
        return deny(
            StatusCode::UNAUTHORIZED,
            "invalid Authorization header shape",
        );
    };

    let identity = match state.backend.authorize(presented).await {
        Ok(id) => id,
        Err(e) => {
            // Includes backend outages: fail closed, generic message, no
            // echo of whether the token exists.
            log::error!("MCP authorization failed: {}", denial_reason(&e));
            return deny(StatusCode::UNAUTHORIZED, "token validation failed");
        }
    };

    // Rate limits: per token id, then per source address.
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let real_ip = req
        .headers()
        .get(REAL_IP_HEADER)
        .and_then(|v| v.to_str().ok());
    let addr = client_ip(peer, real_ip).to_string();
    if let Some(crate::state::Verdict::Limited { retry_after_secs }) = state
        .rate_token
        .check(&token_hash(&identity.token_id.to_string()))
    {
        return deny_rate_limited("rate limit exceeded for token", retry_after_secs);
    }
    if let Some(crate::state::Verdict::Limited { retry_after_secs }) = state.rate_addr.check(&addr)
    {
        return deny_rate_limited("rate limit exceeded for address", retry_after_secs);
    }

    // Buffer the body once (DefaultBodyLimit caps size): JSON depth,
    // envelope sanity and session admission happen here so malformed
    // JSON-RPC dies at the gate without reaching the service.
    let (mut parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, crate::config::MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return deny(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let mut parsed = None;
    if !bytes.is_empty() {
        match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(v) => {
                if crate::tools::json_depth(&v) > crate::config::MAX_JSON_DEPTH {
                    return deny(StatusCode::BAD_REQUEST, "request body nesting too deep");
                }
                parsed = Some(v);
            }
            Err(_) => return deny(StatusCode::BAD_REQUEST, "malformed JSON-RPC request"),
        }
    }
    if parts.method == axum::http::Method::POST
        && let Some(err) = parsed.as_ref().and_then(envelope_error)
    {
        return rpc_error_response(err);
    }

    // Session admission: unknown sessions must pass initialize; known
    // ones refresh; a full tracker rejects new sessions with 429. It
    // runs after the bearer so an anonymous caller cannot fill the
    // table.
    let session_header = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|sid| {
            sid.len() <= 128 && sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if let Some(sid) = session_header
        && state.sessions.touch(sid) == Some(false)
    {
        return deny(StatusCode::TOO_MANY_REQUESTS, "session limit reached");
    }

    // GET answers the event stream directly; the rmcp service only
    // speaks POST.
    if parts.method == axum::http::Method::GET {
        return crate::sse::open(state.shutdown.clone());
    }

    let auth = AuthContext {
        token_id: identity.token_id,
        capability: identity.capability,
        session_id: parts
            .headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .take(64)
                    .collect()
            })
            .unwrap_or_else(|| format!("anon-{}", identity.token_id)),
    };
    parts.extensions.insert(auth);

    let is_delete = parts.method == axum::http::Method::DELETE;
    let session_id_for_close: Option<String> = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;

    // Session teardown on DELETE (MCP session close) frees the slot.
    if is_delete && let Some(sid) = session_id_for_close {
        state.sessions.forget(&sid);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendError;

    #[test]
    fn denial_reason_names_the_cause_without_secrets() {
        let secret = "super-secret-service-token";
        let cases: [(BackendError, &str); 5] = [
            (
                BackendError::Unavailable("error sending request".into()),
                "backend unreachable",
            ),
            (
                BackendError::Unavailable(format!("backend status {}", 502)),
                "backend answered with an unexpected status",
            ),
            (
                BackendError::Unavailable("service credential not configured".into()),
                "service credential not configured",
            ),
            (
                BackendError::Forbidden,
                "backend rejected the service credential",
            ),
            (BackendError::TokenRejected, "backend rejected the token"),
        ];
        for (err, expected) in cases {
            assert_eq!(denial_reason(&err), expected);
            assert!(!expected.contains(secret));
        }
        let body = BackendError::Rejected {
            status: 422,
            message: format!("bad {}", secret),
        };
        assert_eq!(denial_reason(&body), "backend rejected the request");
    }

    #[tokio::test]
    async fn deny_rate_limited_sets_retry_after() {
        let resp = deny_rate_limited("rate limit exceeded for token", 7);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("rate limit exceeded for token"));
    }

    #[test]
    fn envelope_error_rejects_wrong_version() {
        let err = envelope_error(&json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}))
            .expect("wrong version must be rejected");
        assert_eq!(err["error"]["code"], -32600);
        assert_eq!(err["id"], 1);
        assert!(
            err["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("2.0"))
        );
    }

    #[test]
    fn envelope_error_rejects_missing_version() {
        let err = envelope_error(&json!({})).expect("missing version must be rejected");
        assert_eq!(err["error"]["code"], -32600);
        assert!(err["id"].is_null());
    }

    #[test]
    fn envelope_error_rejects_batches() {
        let err = envelope_error(&json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]))
            .expect("batches must be rejected");
        assert_eq!(err["id"], serde_json::Value::Null);
        assert!(
            err["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("batches"))
        );
    }

    #[test]
    fn envelope_error_accepts_a_valid_envelope() {
        assert!(envelope_error(&json!({"jsonrpc": "2.0", "id": 7, "method": "ping"})).is_none());
        assert!(
            envelope_error(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .is_none()
        );
    }

    fn backend(url: &str) -> crate::backend::BackendClient {
        crate::backend::BackendClient::new(&crate::config::Config {
            backend_url: url.to_string(),
            service_token: "test-token".to_string(),
            mode: crate::config::Mode::ReadOnly,
            bind: String::new(),
            public_url: None,
            limits: crate::config::DEFAULT_LIMITS,
        })
        .unwrap()
    }

    // Canned backend: 200 on the authz endpoint, counted requests.
    async fn stub_backend(hits: Arc<std::sync::atomic::AtomicUsize>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = "{\"token_id\":1,\"capability\":\"read_only\",\"name\":\"t\"}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn middleware_rejects_query_token_before_the_stream() {
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt;

        let hits = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(AppState {
            backend: Arc::new(backend(&stub_backend(hits.clone()).await)),
            rate_token: RateLimiter::new(
                crate::config::DEFAULT_LIMITS.rate_per_token,
                crate::config::DEFAULT_LIMITS.rate_window_secs,
            ),
            rate_addr: RateLimiter::new(
                crate::config::DEFAULT_LIMITS.rate_per_addr,
                crate::config::DEFAULT_LIMITS.rate_window_secs,
            ),
            sessions: SessionTracker::new(
                crate::config::DEFAULT_LIMITS.session_idle_secs,
                crate::config::DEFAULT_LIMITS.max_sessions,
            ),
            permits: Arc::new(Semaphore::new(4)),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });

        // The stream handler answers 200; reaching it would mean the
        // query-string rejection never fired.
        let app = axum::Router::new()
            .route("/mcp", get(|| async { "next" }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                middleware,
            ))
            .with_state(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/mcp?token=x")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // The query check runs before bearer validation: the stub never
        // even sees the authz roundtrip.
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn loopback_peer_with_real_ip_uses_header() {
        let peer = Some("127.0.0.1".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(
            client_ip(peer, Some("203.0.113.7")),
            "203.0.113.7".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn loopback_peer_without_header_keeps_peer() {
        let peer = Some("127.0.0.1".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(
            client_ip(peer, None),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn remote_peer_ignores_header() {
        let peer = Some("198.51.100.4".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(
            client_ip(peer, Some("203.0.113.7")),
            "198.51.100.4".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn malformed_header_falls_back_to_peer() {
        let peer = Some("127.0.0.1".parse::<std::net::IpAddr>().unwrap());
        for bad in ["203.0.113.7, 10.0.0.2", "not-an-ip", " 203.0.113.7", ""] {
            assert_eq!(
                client_ip(peer, Some(bad)),
                "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
            );
        }
        assert_eq!(
            client_ip(None, None),
            "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
    }
}
