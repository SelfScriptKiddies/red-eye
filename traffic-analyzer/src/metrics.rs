use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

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
}
