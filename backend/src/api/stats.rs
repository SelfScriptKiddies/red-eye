use actix_identity::Identity;
use actix_web::{HttpResponse, Responder, get, web};
use serde::Serialize;
use sqlx::{PgPool, Row};

/// The smallest frame that can carry payload beyond the tcp/ip headers.
const PAYLOAD_PACKET_MIN_LEN: i64 = 60;

#[derive(Serialize)]
pub struct RateStats {
    pub packets_per_minute: i64,
    pub payload_packets_per_minute: i64,
}

/// GET /api/stats/rate — packets ingested in the last 60 seconds
#[get("/stats/rate")]
async fn get_rate(_identity: Identity, pool: web::Data<PgPool>) -> impl Responder {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let query = sqlx::query(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE length(packet_data) >= $1) \
         FROM packets WHERE timestamp >= $2",
    )
    .bind(PAYLOAD_PACKET_MIN_LEN)
    .bind(now_secs - 60);

    match query.fetch_one(pool.get_ref()).await {
        Ok(row) => HttpResponse::Ok().json(RateStats {
            packets_per_minute: row.get(0),
            payload_packets_per_minute: row.get(1),
        }),
        // Pool overload is a distinct, retryable condition — surface it as 503
        // instead of silently reporting 0 packets/min (frontend retries on Retry-After).
        Err(e) if crate::api::is_pool_timeout(&e) => crate::api::sqlx_error_response(&e),
        // Other DB errors keep the graceful degradation: report 0, never fail the poller.
        Err(_) => HttpResponse::Ok().json(RateStats {
            packets_per_minute: 0,
            payload_packets_per_minute: 0,
        }),
    }
}

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(get_rate);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_json_always_carries_both_counters() {
        let body = serde_json::to_value(RateStats {
            packets_per_minute: 120,
            payload_packets_per_minute: 45,
        })
        .unwrap();
        assert_eq!(
            body.as_object().unwrap().len(),
            2,
            "exactly the two documented counters: {body}"
        );
        assert_eq!(body["packets_per_minute"], 120);
        assert_eq!(body["payload_packets_per_minute"], 45);
    }
}
