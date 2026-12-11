use crate::cache::streams::PENDING_CAP;
use crate::cache::StreamsCache;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// Aggregate ingestion drop counters. Never unbounded labels: the counts
/// are global aggregates; details live in rate-limited log lines only.
pub static UNKNOWN_SERVICE_DROPS: AtomicU64 = AtomicU64::new(0);
pub static UNKNOWN_AGENT_DROPS: AtomicU64 = AtomicU64::new(0);
pub static AMBIGUOUS_DIRECTION_DROPS: AtomicU64 = AtomicU64::new(0);
/// Starred segment rotations at the byte limit (+ failed rotations).
pub static FAVORITE_ROTATIONS: AtomicU64 = AtomicU64::new(0);
pub static FAVORITE_ROTATION_FAILURES: AtomicU64 = AtomicU64::new(0);
/// Expression evaluation failures (non-match for that filter only).
pub static EXPRESSION_EVAL_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Threshold block writes rejected (local machine address or validation).
pub static THRESHOLD_BLOCK_REJECTS: AtomicU64 = AtomicU64::new(0);
/// Pending handshakes dropped after PENDING_TTL without completing.
pub static TCP_HANDSHAKE_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
/// Pending handshakes evicted to stay under the pending cap.
pub static TCP_PENDING_CAP_EVICTIONS: AtomicU64 = AtomicU64::new(0);
/// SYNs folded into a young open generation instead of opening a new one.
pub static TCP_GENERATION_FOLDS: AtomicU64 = AtomicU64::new(0);
/// Packets dropped because their lane queue was full.
pub static TCP_LANE_OVERFLOW_DROPS: AtomicU64 = AtomicU64::new(0);

/// User-Agent aggregate counters (see user_agent.rs). Aggregates are
/// degradable: every skipped update is counted, none may stall ingestion.
pub static UA_MESSAGES_AGGREGATED: AtomicU64 = AtomicU64::new(0);
pub static UA_AGGREGATE_ROWS: AtomicU64 = AtomicU64::new(0);
pub static UA_AGGREGATE_LOSS: AtomicU64 = AtomicU64::new(0);
pub static UA_OVERSIZED_VALUES: AtomicU64 = AtomicU64::new(0);
pub static UA_CARDINALITY_OVERFLOW: AtomicU64 = AtomicU64::new(0);

/// Returned by value: a constant holding references to the counters does
/// not compile, they are interior-mutable statics.
fn counters() -> [(&'static str, &'static str, &'static AtomicU64); 16] {
    [
        (
            "red_eye_analyzer_unknown_service_drops_total",
            "Packets dropped for an unknown service.",
            &UNKNOWN_SERVICE_DROPS,
        ),
        (
            "red_eye_analyzer_unknown_agent_drops_total",
            "Packets dropped for an unknown agent.",
            &UNKNOWN_AGENT_DROPS,
        ),
        (
            "red_eye_analyzer_ambiguous_direction_drops_total",
            "Packets dropped because their direction was ambiguous.",
            &AMBIGUOUS_DIRECTION_DROPS,
        ),
        (
            "red_eye_analyzer_favorite_rotations_total",
            "Starred segment rotations at the byte limit.",
            &FAVORITE_ROTATIONS,
        ),
        (
            "red_eye_analyzer_favorite_rotation_failures_total",
            "Failed starred segment rotations.",
            &FAVORITE_ROTATION_FAILURES,
        ),
        (
            "red_eye_analyzer_expression_eval_errors_total",
            "Expression evaluation failures.",
            &EXPRESSION_EVAL_ERRORS,
        ),
        (
            "red_eye_analyzer_threshold_block_rejects_total",
            "Threshold block writes rejected.",
            &THRESHOLD_BLOCK_REJECTS,
        ),
        (
            "red_eye_analyzer_ua_messages_aggregated_total",
            "User-Agent messages folded into aggregates.",
            &UA_MESSAGES_AGGREGATED,
        ),
        (
            "red_eye_analyzer_ua_aggregate_rows_total",
            "User-Agent aggregate rows written.",
            &UA_AGGREGATE_ROWS,
        ),
        (
            "red_eye_analyzer_ua_aggregate_loss_total",
            "User-Agent aggregate updates skipped.",
            &UA_AGGREGATE_LOSS,
        ),
        (
            "red_eye_analyzer_ua_oversized_values_total",
            "User-Agent values dropped for size.",
            &UA_OVERSIZED_VALUES,
        ),
        (
            "red_eye_analyzer_ua_cardinality_overflow_total",
            "User-Agent aggregates dropped at the cardinality cap.",
            &UA_CARDINALITY_OVERFLOW,
        ),
        (
            "red_eye_analyzer_tcp_handshake_timeouts_total",
            "Pending handshakes dropped after the TTL.",
            &TCP_HANDSHAKE_TIMEOUTS,
        ),
        (
            "red_eye_analyzer_tcp_pending_handshake_evictions_total",
            "Pending handshakes evicted to stay under the cap.",
            &TCP_PENDING_CAP_EVICTIONS,
        ),
        (
            "red_eye_analyzer_tcp_generation_folds_total",
            "SYNs folded into a young open generation.",
            &TCP_GENERATION_FOLDS,
        ),
        (
            "red_eye_analyzer_tcp_lane_overflow_drops_total",
            "Packets dropped because their lane queue was full.",
            &TCP_LANE_OVERFLOW_DROPS,
        ),
    ]
}

pub fn render(pending: usize) -> String {
    let mut out = String::new();
    for (name, help, counter) in counters() {
        out.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}\n",
            counter.load(Ordering::Relaxed)
        ));
    }
    out.push_str(&format!(
        "# HELP red_eye_analyzer_tcp_pending_handshake_limit Pending handshake cap.\n\
         # TYPE red_eye_analyzer_tcp_pending_handshake_limit gauge\n\
         red_eye_analyzer_tcp_pending_handshake_limit {PENDING_CAP}\n\
         # HELP red_eye_analyzer_tcp_pending_handshakes Handshakes awaiting a reply.\n\
         # TYPE red_eye_analyzer_tcp_pending_handshakes gauge\n\
         red_eye_analyzer_tcp_pending_handshakes {pending}\n"
    ));
    out
}

/// The request line must name the bare /metrics path, not a prefix of it.
fn is_metrics_get(head: &str) -> bool {
    let first = head.lines().next().unwrap_or("");
    first == "GET /metrics" || first.starts_with("GET /metrics ")
}

pub async fn serve_one(mut socket: TcpStream, streams: Arc<StreamsCache>, permits: Arc<Semaphore>) {
    let Ok(Ok(_permit)) =
        tokio::time::timeout(Duration::from_secs(1), permits.acquire_owned()).await
    else {
        return;
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match socket.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 8192 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
    .await;

    let head = String::from_utf8_lossy(&buf);
    let is_get = is_metrics_get(&head);
    let body = if is_get {
        render(streams.pending_len())
    } else {
        String::new()
    };
    let status = if is_get { "200 OK" } else { "404 Not Found" };
    let reply = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = socket.write_all(reply.as_bytes()).await;
        let _ = socket.shutdown().await;
    })
    .await;
}

/// A failed bind must not take packet intake down with it.
pub fn spawn_metrics_listener(bind: String, streams: Arc<StreamsCache>) {
    tokio::spawn(async move {
        let listener = match TcpListener::bind(&bind).await {
            Ok(listener) => listener,
            Err(e) => {
                log::error!("metrics listener failed to bind {}: {}", bind, e);
                return;
            }
        };
        let permits = Arc::new(Semaphore::new(64));
        let mut errors = 0u64;
        loop {
            match listener.accept().await {
                Ok((socket, _)) => {
                    tokio::spawn(serve_one(socket, streams.clone(), permits.clone()));
                }
                Err(e) => {
                    // A sticky error (EMFILE, ENFILE) keeps the listener
                    // readable, so back off instead of spinning on accept.
                    errors += 1;
                    rate_limited_log("metrics-accept", errors, || {
                        format!("metrics accept failed: {}", e)
                    });
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
}

/// Minimum spacing between rate-limited log lines (one window per tag so a
/// burst of one kind cannot silence another).
const LOG_MIN_INTERVAL: Duration = Duration::from_secs(5);
static LAST_LOG: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn take_slot(last: &mut HashMap<String, Instant>, tag: &str, now: Instant) -> bool {
    match last.get(tag) {
        Some(t) if now.duration_since(*t) < LOG_MIN_INTERVAL => false,
        _ => {
            last.insert(tag.to_string(), now);
            true
        }
    }
}

/// Log only when the last line with this tag is older than the rate
/// window. `count` is the counter value to include (current total).
pub fn rate_limited_log(tag: &str, count: u64, message: impl FnOnce() -> String) {
    let mut last = LAST_LOG.lock().unwrap();
    if take_slot(&mut last, tag, Instant::now()) {
        drop(last);
        log::warn!("[{}] {} (total: {})", tag, message(), count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_tag_has_its_own_window() {
        let mut last = HashMap::new();
        let t0 = Instant::now();

        assert!(take_slot(&mut last, "a", t0));
        assert!(take_slot(&mut last, "b", t0));
        assert!(!take_slot(&mut last, "a", t0 + Duration::from_secs(1)));
        assert!(take_slot(&mut last, "a", t0 + Duration::from_secs(5)));
    }

    #[test]
    fn render_lists_every_counter_and_both_gauges() {
        let body = render(7);

        for (name, _, _) in counters() {
            assert!(body.contains(&format!("# TYPE {name} counter")));
            assert!(
                body.lines()
                    .any(|line| line.starts_with(&format!("{name} "))),
                "missing value line for {name}"
            );
        }
        assert!(body.contains("# TYPE red_eye_analyzer_tcp_handshake_timeouts_total counter"));
        assert!(body.contains("red_eye_analyzer_tcp_pending_handshake_limit 1000000"));
        assert!(body.contains("red_eye_analyzer_tcp_pending_handshakes 7"));
        assert!(body.ends_with('\n'));
        assert!(body.contains("red_eye_analyzer_tcp_lane_overflow_drops_total"));
    }

    #[test]
    fn is_metrics_get_accepts_only_the_exact_path() {
        assert!(is_metrics_get("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(is_metrics_get("GET /metrics\r\n\r\n"));
        assert!(!is_metrics_get("GET /metricsx HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_get("POST /metrics HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_get("GET / HTTP/1.1\r\n\r\n"));
    }

    #[tokio::test]
    async fn serve_one_answers_over_a_real_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let streams = Arc::new(StreamsCache::new(120));
        let permits = Arc::new(Semaphore::new(64));

        let server = tokio::spawn({
            let streams = streams.clone();
            let permits = permits.clone();
            async move {
                for _ in 0..2 {
                    let (socket, _) = listener.accept().await.unwrap();
                    serve_one(socket, streams.clone(), permits.clone()).await;
                }
            }
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();

        assert!(reply.starts_with("HTTP/1.1 200 OK"));
        assert!(reply.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        let last = reply.lines().last().unwrap();
        assert!(last.starts_with("red_eye_analyzer_tcp_pending_handshakes "));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /nope HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 404"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_one_caps_an_oversized_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let streams = Arc::new(StreamsCache::new(120));
        let permits = Arc::new(Semaphore::new(64));

        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            serve_one(socket, streams, permits).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[b'a'; 20_000]).await.unwrap();
        let mut reply = String::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();

        assert!(reply.starts_with("HTTP/1.1 404"));
        server.await.unwrap();
    }
}
