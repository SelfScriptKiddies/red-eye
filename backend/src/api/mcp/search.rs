use actix_identity::Identity;
use actix_web::{HttpRequest, HttpResponse, Responder, get, web};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

use crate::api::soc::bearer;
use crate::api::soc::settings::MCP_SERVICE_TOKEN;

// ASCII substring search over payload_ascii(packet_data), served by the
// trigram expression index from the init twin. One handler for both
// callers: the MCP tool family and the packets-page search box. Every
// query is bounded server-side so a search can never wedge the pool:
// pattern 3..128 printable ASCII, limit <= 100, window <= 5 minutes,
// statement_timeout 2s on the search statement.

pub(crate) const SEARCH_DEFAULT_LIMIT: i64 = 50;
pub(crate) const MAX_LIMIT: i64 = 100;
pub(crate) const MAX_WINDOW_MS: i64 = 300_000;
/// Window of a search that names no bounds. Five minutes of checker and
/// exploit traffic made a common needle time out on the stand.
pub(crate) const DEFAULT_WINDOW_MS: i64 = 60_000;
const SNIPPET_CONTEXT: i64 = 60;
const STATEMENT_TIMEOUT_SQL: &str = "SET LOCAL statement_timeout = '2s'";
const TIMEOUT_HINT: &str = "search timed out: narrow the window to 60 seconds or less \
    (from_secs, to_secs), add service_name or service_id, or use a longer needle";

#[derive(Deserialize)]
pub struct SearchQuery {
    q: Option<String>,
    service_id: Option<i64>,
    service_name: Option<String>,
    start_time: Option<i64>,
    end_time: Option<i64>,
    limit: Option<i64>,
    cursor_time: Option<i64>,
    cursor_id: Option<i64>,
}

#[get("/mcp/search")]
async fn mcp_search(
    pool: web::Data<PgPool>,
    web::Query(q): web::Query<SearchQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    search(pool.get_ref(), q).await
}

/// The search box uses the browser session, like every other UI route.
#[get("/search/text")]
async fn web_search(
    _identity: Identity,
    pool: web::Data<PgPool>,
    web::Query(q): web::Query<SearchQuery>,
) -> impl Responder {
    search(pool.get_ref(), q).await
}

fn is_valid_pattern(p: &str) -> bool {
    (3..=128).contains(&p.len()) && p.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

// ILIKE treats % and _ as wildcards; the caller means them literally.
pub(crate) fn escape_like(p: &str) -> String {
    let mut out = String::with_capacity(p.len() + 2);
    out.push('%');
    for c in p.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// A missing bound is derived so the window never exceeds the cap; only
/// an explicitly wide window is rejected. Without any bound the window is
/// the last minute. Bounds are wire-unit milliseconds; callers divide
/// them by 1000 before binding.
pub(crate) fn resolve_window(
    start_time: Option<i64>,
    end_time: Option<i64>,
) -> Result<(i64, i64), HttpResponse> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    if start_time.is_none() && end_time.is_none() {
        return Ok((now - DEFAULT_WINDOW_MS, now));
    }
    let end = end_time.unwrap_or_else(|| start_time.map_or(now, |s| s + MAX_WINDOW_MS));
    let start = start_time.unwrap_or(end - MAX_WINDOW_MS);
    if end - start > MAX_WINDOW_MS {
        return Err(
            HttpResponse::BadRequest().json(json!({"error": "window wider than five minutes"}))
        );
    }
    Ok((start, end))
}

fn bad_pattern() -> HttpResponse {
    HttpResponse::BadRequest().json(json!({"error": "pattern must be 3 to 128 ascii characters"}))
}

fn is_statement_timeout(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.code().as_deref() == Some("57014"))
}

async fn search(pool: &PgPool, q: SearchQuery) -> HttpResponse {
    let started = std::time::Instant::now();

    let Some(pattern) = q.q.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
        return bad_pattern();
    };
    if !is_valid_pattern(pattern) {
        return bad_pattern();
    }
    let limit = q.limit.unwrap_or(SEARCH_DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let (start, end) = match resolve_window(q.start_time, q.end_time) {
        Ok(v) => v,
        Err(r) => return r,
    };

    // Stage one finds the newest limit + 1 matching packets by id: one
    // payload_ascii per candidate (the index recheck) and no count over
    // every match. Stage two cuts the snippet for the page alone.
    let mut sql = String::from(
        r#"
        WITH page AS (
            SELECT p.id, p.timestamp
            FROM packets p
            JOIN stream s ON s.id = p.stream_id
            JOIN service sv ON sv.id = s.service_id
            WHERE payload_ascii(p.packet_data) ILIKE $1 ESCAPE '\'
              AND (p.timestamp, p.id) < ($2, $3)
              AND p.timestamp >= $4
              AND p.timestamp < $5
        "#,
    );
    let mut n = 6;
    for (cond, present) in [
        (" AND s.service_id = {n}::bigint", q.service_id.is_some()),
        (" AND sv.name = {n}::text", q.service_name.is_some()),
    ] {
        if present {
            // "{n}" stays number-only: a "${n}" pattern would swallow the
            // parameter's $ into the match and put a literal in the SQL.
            sql.push_str(&cond.replace("{n}", &format!("${}", n)));
            n += 1;
        }
    }
    sql.push_str(&format!(
        r#"
            ORDER BY p.timestamp DESC, p.id DESC LIMIT ${n}
        ),
        matched AS (
            SELECT p.id, p.stream_id, page.timestamp * 1000 AS ts_ms, p.direction,
                   payload_ascii(p.packet_data) AS text,
                   GREATEST(position(lower(${pat}) IN lower(payload_ascii(p.packet_data))), 1) AS pos
            FROM page
            JOIN packets p ON p.id = page.id AND p.timestamp = page.timestamp
        )
        SELECT m.id, m.stream_id, sv.id AS service_id, sv.name AS service_name, m.ts_ms,
               substring(m.text FROM GREATEST(m.pos - {ctx}, 1)
                         FOR m.pos + char_length(${pat}) + {ctx}
                             - GREATEST(m.pos - {ctx}, 1)) AS snippet,
               m.direction
        FROM matched m
        JOIN stream s ON s.id = m.stream_id
        JOIN service sv ON sv.id = s.service_id
        ORDER BY m.ts_ms DESC, m.id DESC
        "#,
        n = n,
        pat = n + 1,
        ctx = SNIPPET_CONTEXT
    ));

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return crate::api::sqlx_error_response(&e),
    };
    if let Err(e) = sqlx::query(STATEMENT_TIMEOUT_SQL).execute(&mut *tx).await {
        return crate::api::sqlx_error_response(&e);
    }
    // The wire bounds and cursor are milliseconds; packets.timestamp is
    // epoch seconds, so they are divided before the keyset and window
    // compare in the column's unit.
    let mut query = sqlx::query_as::<_, (i64, i64, i64, String, i64, String, String)>(&sql)
        .bind(escape_like(pattern))
        .bind(q.cursor_time.map_or(i64::MAX, |t| t / 1000))
        .bind(q.cursor_id.unwrap_or(i64::MAX))
        .bind(start / 1000)
        .bind(end / 1000);
    if let Some(v) = q.service_id {
        query = query.bind(v);
    }
    if let Some(v) = &q.service_name {
        query = query.bind(v.clone());
    }
    // One row more than asked tells that the window holds more matches
    // without counting them all.
    match query
        .bind(limit + 1)
        .bind(pattern)
        .fetch_all(&mut *tx)
        .await
    {
        Ok(rows) => {
            let truncated = rows.len() as i64 > limit;
            let rows: Vec<_> = rows.into_iter().take(limit as usize).collect();
            let hits = rows.len() as i64 + i64::from(truncated);
            let items = rows
                .iter()
                .map(|r| {
                    let mut item = json!({
                        "packet_id": r.0, "stream_id": r.1, "service_id": r.2,
                        "service_name": r.3, "timestamp": r.4, "snippet": r.5,
                        "direction": r.6,
                    });
                    if let Some(label) = crate::api::mcp::resources::direction_label(&r.6) {
                        item["direction_label"] = json!(label);
                    }
                    item
                })
                .collect::<Vec<_>>();
            HttpResponse::Ok().json(json!({
                "hits": hits,
                "items": items,
                "truncated": truncated,
                "took_ms": started.elapsed().as_millis() as i64,
            }))
        }
        Err(e) if is_statement_timeout(&e) => {
            HttpResponse::ServiceUnavailable().json(json!({"error": TIMEOUT_HINT}))
        }
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// Service-credential guard, identical to the other resource endpoints.
async fn guard(pool: &PgPool, req: &HttpRequest) -> Result<(), HttpResponse> {
    bearer::require_service_token(pool, req, MCP_SERVICE_TOKEN, Some("mcp_service_last_seen")).await
}

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(mcp_search).service(web_search);
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::HttpMessage;

    fn enc(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    // The unit the analyzer stores: packets.timestamp is epoch seconds.
    fn now_secs() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    async fn scratch_pool() -> PgPool {
        let url = std::env::var("MCP_TEST_DATABASE_URL").expect("MCP_TEST_DATABASE_URL is not set");
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .expect("connect to the scratch database")
    }

    async fn seed_service_and_stream(pool: &PgPool, suffix: &str) -> (i64, i64) {
        let agent = format!("vulnbox-search-{}", suffix);
        let service = format!("search-svc-{}", suffix);
        // A re-run against the same scratch database starts with the
        // previous run's rows still present; packets carry no FK to
        // stream, so they go explicitly before the stream.
        sqlx::query(
            "DELETE FROM packets WHERE stream_id IN (SELECT id FROM stream WHERE agent_id = $1)",
        )
        .bind(&agent)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM stream WHERE agent_id = $1")
            .bind(&agent)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM service WHERE name = $1")
            .bind(&service)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO service (name, port, protocol) VALUES ($1, 8099, 'TCP')")
            .bind(&service)
            .execute(pool)
            .await
            .unwrap();
        let service_id: i64 = sqlx::query_scalar("SELECT id FROM service WHERE name = $1 LIMIT 1")
            .bind(&service)
            .fetch_one(pool)
            .await
            .unwrap();
        sqlx::query(
            r#"
            INSERT INTO stream (src_ip, src_port, dst_ip, dst_port, protocol, active, service_id, agent_id)
            VALUES ('10.10.9.1', 40100, '10.10.9.9', 8099, 'TCP', FALSE, $1, $2)
            "#,
        )
        .bind(service_id)
        .bind(&agent)
        .execute(pool)
        .await
        .unwrap();
        let stream_id: i64 = sqlx::query_scalar(
            "SELECT id FROM stream WHERE agent_id = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&agent)
        .fetch_one(pool)
        .await
        .unwrap();
        (service_id, stream_id)
    }

    async fn insert_packet(
        pool: &PgPool,
        stream_id: i64,
        ts: i64,
        direction: &str,
        data: &[u8],
    ) -> i64 {
        sqlx::query_scalar(
            r#"
            INSERT INTO packets (timestamp, timestamp_microseconds, direction, stream_id, packet_data)
            VALUES ($1, $1, $2, $3, $4) RETURNING id
            "#,
        )
        .bind(ts)
        .bind(direction)
        .bind(stream_id)
        .bind(data)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn store_service_token(pool: &PgPool) {
        sqlx::query(
            "INSERT INTO app_settings (key, value) VALUES ('mcp_service_token', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(bearer::token_hash("live-test-service-token"))
        .execute(pool)
        .await
        .unwrap();
    }

    // Macros, not functions: expanding init_service inline sidesteps naming
    // the concrete actix service types a helper would have to spell out.
    macro_rules! test_app {
        ($pool:expr) => {
            actix_web::test::init_service(
                actix_web::App::new()
                    .app_data(web::Data::new($pool.clone()))
                    .service(web::scope("/api").configure(config))
                    .service(web::resource("/__test_login").route(web::get().to(
                        |req: HttpRequest| async move {
                            actix_identity::Identity::login(
                                &req.extensions(),
                                "test-operator".into(),
                            )
                            .expect("identity login works");
                            HttpResponse::Ok().finish()
                        },
                    )))
                    .wrap(actix_identity::IdentityMiddleware::default())
                    .wrap(
                        actix_session::SessionMiddleware::builder(
                            actix_session::storage::CookieSessionStore::default(),
                            actix_web::cookie::Key::generate(),
                        )
                        .build(),
                    ),
            )
            .await
        };
    }

    macro_rules! login_cookie {
        ($app:expr) => {{
            let resp = actix_web::test::call_service(
                $app,
                actix_web::test::TestRequest::get()
                    .uri("/__test_login")
                    .to_request(),
            )
            .await;
            resp.response()
                .headers()
                .get_all("Set-Cookie")
                .filter_map(|v| v.to_str().ok())
                .map(|v| {
                    v.split(';')
                        .next()
                        .expect("cookie has a name=value part")
                        .to_string()
                })
                .collect::<Vec<_>>()
                .join("; ")
        }};
    }

    #[test]
    fn escape_like_quotes_wildcards_and_backslash() {
        assert_eq!(escape_like("a%b_c\\d"), "%a\\%b\\_c\\\\d%");
        assert_eq!(escape_like("plain"), "%plain%");
    }

    #[test]
    fn pattern_bounds_match_the_contract() {
        assert!(!is_valid_pattern("ab"));
        assert!(is_valid_pattern("abc"));
        assert!(is_valid_pattern(&"a".repeat(128)));
        assert!(!is_valid_pattern(&"a".repeat(129)));
        assert!(!is_valid_pattern("tab\there"));
        assert!(!is_valid_pattern("\u{44f}"));
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_finds_ascii_across_binary_bytes() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (service_id, stream_id) = seed_service_and_stream(&pool, "bin").await;
        // Seeded in seconds, as the analyzer writes packets.timestamp.
        let now = now_secs();
        let ascii_id = insert_packet(
            &pool,
            stream_id,
            now - 2,
            "orig",
            b"GET /index.html HTTP/1.1\r\nHost: search-svc-bin\r\n",
        )
        .await;
        let mut binary = vec![0xffu8, 0x00, 0x13];
        binary.extend_from_slice(b"FLAG_hidden_in_bin");
        binary.extend_from_slice(&[0xfe, 0x7f, 0x01]);
        let binary_id = insert_packet(&pool, stream_id, now - 1, "dest", &binary).await;

        let app = test_app!(&pool);
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/search?q={}", enc("FLAG_hidden_in_bin"))),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "binary search: {}", body["error"]);
        assert!(body["hits"].as_i64().unwrap_or(0) >= 1, "hits counted");
        assert_eq!(body["truncated"], json!(false), "one page holds all hits");
        assert!(body["took_ms"].as_i64().is_some(), "took_ms present");
        let item = body["items"]
            .as_array()
            .expect("items is an array")
            .iter()
            .find(|i| i["packet_id"] == binary_id)
            .expect("the binary packet is found")
            .clone();
        let snippet = item["snippet"].as_str().expect("snippet is a string");
        assert!(
            snippet.starts_with(' '),
            "bytes outside ascii became spaces: {:?}",
            snippet
        );
        assert!(snippet.contains("FLAG_hidden_in_bin"));
        assert_eq!(item["stream_id"], stream_id);
        assert_eq!(item["service_id"], service_id);
        assert_eq!(item["service_name"], "search-svc-bin");
        assert_eq!(item["timestamp"], (now - 1) * 1000);
        assert_eq!(item["direction"], "dest");
        assert_eq!(item["direction_label"], "in");

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/search?q={}", enc("index.html"))),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "ascii search: {}", body["error"]);
        let item = body["items"]
            .as_array()
            .expect("items is an array")
            .iter()
            .find(|i| i["packet_id"] == ascii_id)
            .expect("the ascii packet is found")
            .clone();
        assert_eq!(item["direction"], "orig");
        assert_eq!(item["direction_label"], "out");
        assert!(
            item["snippet"]
                .as_str()
                .expect("snippet is a string")
                .contains("GET /index.html HTTP/1.1 Host: search-svc-bin")
        );

        let bare = |uri: &str| actix_web::test::TestRequest::get().uri(uri).to_request();
        for uri in [
            "/api/search/text?q=index.html",
            "/api/mcp/search?q=index.html",
        ] {
            let resp = actix_web::test::call_service(&app, bare(uri)).await;
            assert_eq!(resp.status(), 401, "{} must reject a bare request", uri);
        }

        let cookie = login_cookie!(&app);
        assert!(
            !cookie.is_empty(),
            "the login route issues a session cookie"
        );
        let resp = actix_web::test::call_service(
            &app,
            actix_web::test::TestRequest::get()
                .uri(&format!("/api/search/text?q={}", enc("index.html")))
                .insert_header(("Cookie", cookie.as_str()))
                .to_request(),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "session search: {}", body["error"]);
        assert!(
            body["items"]
                .as_array()
                .expect("items is an array")
                .iter()
                .any(|i| i["packet_id"] == ascii_id),
            "the session route serves the same index"
        );
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_is_case_insensitive_and_literal() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (_, stream_id) = seed_service_and_stream(&pool, "case").await;
        let now = now_secs();
        let literal_id = insert_packet(
            &pool,
            stream_id,
            now - 2,
            "orig",
            b"prefix %SOME_50% suffix",
        )
        .await;
        let upper_id =
            insert_packet(&pool, stream_id, now - 1, "orig", b"keep this flag quiet").await;

        let app = test_app!(&pool);
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/search?q={}", enc("%SOME_50%"))),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "literal wildcards: {}", body["error"]);
        let item = body["items"]
            .as_array()
            .expect("items is an array")
            .iter()
            .find(|i| i["packet_id"] == literal_id)
            .expect("the wildcard pattern matched literally")
            .clone();
        assert!(
            item["snippet"]
                .as_str()
                .expect("snippet is a string")
                .contains("%SOME_50%")
        );

        let resp = actix_web::test::call_service(&app, get("/api/mcp/search?q=FLAG")).await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "case-insensitive: {}", body["error"]);
        assert!(
            body["items"]
                .as_array()
                .expect("items is an array")
                .iter()
                .any(|i| i["packet_id"] == upper_id),
            "FLAG finds flag"
        );
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_rejects_short_and_non_ascii_patterns() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let app = test_app!(&pool);
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        // Escapes keep the source ASCII; the bytes are the Cyrillic word.
        let cyrillic = "\u{444}\u{43B}\u{430}\u{433}";
        let too_long = "a".repeat(129);
        for q in ["ab", cyrillic, too_long.as_str()] {
            let resp =
                actix_web::test::call_service(&app, get(&format!("/api/mcp/search?q={}", enc(q))))
                    .await;
            let status = resp.status();
            let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
            assert_eq!(status, 400, "q={:?} must be rejected", q);
            assert_eq!(
                body["error"], "pattern must be 3 to 128 ascii characters",
                "q={:?}",
                q
            );
        }

        let resp = actix_web::test::call_service(&app, get("/api/mcp/search")).await;
        assert_eq!(resp.status(), 400, "a missing pattern must be rejected");

        let boundary = "a".repeat(128);
        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/search?q={}", enc(&boundary))),
        )
        .await;
        assert_eq!(resp.status(), 200, "the 128-character boundary is valid");
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_bounds_the_window() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (service_id, _) = seed_service_and_stream(&pool, "bounds").await;
        let app = test_app!(&pool);
        let now = now_ms();
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let six_minutes = format!(
            "/api/mcp/search?q=boundneedle&start_time={}&end_time={}",
            now - 360_000,
            now
        );
        let resp = actix_web::test::call_service(&app, get(&six_minutes)).await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(
            status, 400,
            "six minutes without a service: {}",
            body["error"]
        );
        assert_eq!(body["error"], "window wider than five minutes");

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("{}&service_id={}", six_minutes, service_id)),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 400, "six minutes with a service: {}", body["error"]);
        assert_eq!(body["error"], "window wider than five minutes");

        for uri in [
            format!(
                "/api/mcp/search?q=boundneedle&start_time={}&end_time={}",
                now - 300_000,
                now
            ),
            "/api/mcp/search?q=boundneedle".to_string(),
            format!("/api/mcp/search?q=boundneedle&start_time={}", now - 360_000),
        ] {
            let resp = actix_web::test::call_service(&app, get(&uri)).await;
            let status = resp.status();
            let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
            assert_eq!(status, 200, "{}: {}", uri, body["error"]);
            assert_eq!(body["hits"], json!(0));
            assert_eq!(body["items"], json!([]));
            assert_eq!(body["truncated"], json!(false));
            assert!(body["took_ms"].as_i64().is_some(), "took_ms present");
        }
    }

    // Production stores packets.timestamp in seconds; the default window
    // must catch a row a minute old and miss one ten minutes old.
    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_window_matches_production_seconds() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (_, stream_id) = seed_service_and_stream(&pool, "window").await;
        let now = now_secs();
        let recent = insert_packet(
            &pool,
            stream_id,
            now - 60,
            "orig",
            b"wind0wneedle fresh row",
        )
        .await;
        insert_packet(
            &pool,
            stream_id,
            now - 600,
            "orig",
            b"wind0wneedle stale row",
        )
        .await;

        let app = test_app!(&pool);
        let resp = actix_web::test::call_service(
            &app,
            actix_web::test::TestRequest::get()
                .uri(&format!("/api/mcp/search?q={}", enc("wind0wneedle")))
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request(),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "{}", body["error"]);
        assert_eq!(
            body["hits"],
            json!(1),
            "the default one-minute window holds only the fresh row: {}",
            body
        );
        let items = body["items"].as_array().expect("items is an array");
        assert_eq!(items.len(), 1, "only the fresh row is returned");
        assert_eq!(items[0]["packet_id"], recent);
        assert_eq!(items[0]["timestamp"], (now - 60) * 1000);
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_pages_by_cursor() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (_, stream_id) = seed_service_and_stream(&pool, "cursor").await;
        let now = now_secs();
        let mut inserted = Vec::new();
        for i in 0..6 {
            let id =
                insert_packet(&pool, stream_id, now + i, "orig", b"curs0rneedle page item").await;
            inserted.push(id);
        }

        let app = test_app!(&pool);
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };
        let base = format!(
            "/api/mcp/search?q=curs0rneedle&start_time={}&end_time={}",
            (now - 1) * 1000,
            (now + 6) * 1000
        );

        let mut seen = Vec::new();
        let mut cursor = String::new();
        for page in 0..4 {
            let uri = format!("{}{}&limit=2", base, cursor);
            let resp = actix_web::test::call_service(&app, get(&uri)).await;
            let status = resp.status();
            let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
            assert_eq!(status, 200, "page {}: {}", page, body["error"]);
            let items = body["items"].as_array().expect("items is an array");
            if page < 3 {
                assert_eq!(items.len(), 2, "page {} holds a full page", page);
            } else {
                assert!(items.is_empty(), "the pages after the last are empty");
                break;
            }
            // A page reports its own rows plus one when more follow; the
            // total is not counted.
            let more = page < 2;
            assert_eq!(
                body["hits"],
                json!(2 + i64::from(more)),
                "page {} reports its rows plus one when more follow: {}",
                page,
                body
            );
            assert_eq!(
                body["truncated"],
                json!(more),
                "page {} is truncated exactly when more follow",
                page
            );
            let mut page_ts = Vec::new();
            for item in items {
                let id = item["packet_id"].as_i64().expect("packet_id is an integer");
                assert!(
                    !seen.contains(&id),
                    "page {} repeats packet {} from an earlier page",
                    page,
                    id
                );
                seen.push(id);
                page_ts.push(item["timestamp"].as_i64().expect("timestamp is an integer"));
            }
            assert!(
                page_ts[0] > page_ts[1],
                "page {} is ordered by timestamp desc",
                page
            );
            let last = items.last().expect("page is not empty");
            cursor = format!(
                "&cursor_time={}&cursor_id={}",
                last["timestamp"].as_i64().expect("timestamp"),
                last["packet_id"].as_i64().expect("packet_id")
            );
        }
        seen.sort_unstable();
        assert_eq!(seen, inserted, "the pages cover exactly the inserted rows");
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn search_uses_the_index_with_seqscan_forced_off() {
        let pool = scratch_pool().await;
        let (_, stream_id) = seed_service_and_stream(&pool, "explain").await;
        let now = now_secs();
        sqlx::query(
            r#"
            INSERT INTO packets (timestamp, timestamp_microseconds, direction, stream_id, packet_data)
            SELECT $1 - (i % 1000), $1, 'orig', $2,
                   ('filler ' || md5(random()::text) || ' pad '
                    || CASE WHEN i = 12345 THEN ' zxexplainneedleqx ' ELSE ' filler' END
                    || ' tail')::bytea
            FROM generate_series(1, 20000) AS g(i)
            "#,
        )
        .bind(now)
        .bind(stream_id)
        .execute(&pool)
        .await
        .unwrap();

        // SET LOCAL scopes enable_seqscan off to this transaction, so
        // only the EXPLAIN runs without the seq-scan fallback.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL enable_seqscan = off")
            .execute(&mut *tx)
            .await
            .unwrap();
        let plan: Vec<(String,)> = sqlx::query_as(
            r#"
            EXPLAIN (ANALYZE, FORMAT TEXT)
            SELECT id, timestamp FROM packets
            WHERE payload_ascii(packet_data) ILIKE $1
            "#,
        )
        .bind("%zxexplainneedleqx%")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        let text = plan
            .iter()
            .map(|l| l.0.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let index_lines = text
            .lines()
            .filter(|l| l.contains("Bitmap Index Scan") && l.contains("payload_ascii"))
            .collect::<Vec<_>>();
        // The parent-level index lands on every partition under a
        // generated child name, so the plan never shows the parent name.
        assert!(
            !index_lines.is_empty(),
            "the plan uses a bitmap index scan over the trigram index:\n{}",
            text
        );
        for line in index_lines {
            println!("EXPLAIN: {}", line.trim());
        }
    }
}
