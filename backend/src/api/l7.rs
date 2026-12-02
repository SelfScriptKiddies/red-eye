pub mod l7_dto;
pub mod l7_repository;
pub mod l7_service;
pub mod user_agent_dto;
pub mod user_agent_repository;
pub mod user_agent_service;

use actix_identity::Identity;
use actix_web::{HttpRequest, HttpResponse, Responder, get, post, web};
use serde::Deserialize;
use serde_json::json;

use self::l7_dto::{HeaderMatchMode, HeaderSearchResult, HeaderSearchScope};
use self::l7_service::L7Service;
use self::user_agent_dto::UserAgentsQuery;
use self::user_agent_service::{UaError, UserAgentService};

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(get_http_messages)
        .service(get_http_message_full)
        .service(get_http_headers)
        .service(search_http)
        .service(mcp_search_http)
        .service(search_grpc)
        .service(mcp_search_grpc)
        .service(search_by_headers)
        .service(get_grpc_messages)
        .service(get_service_user_agents);
}

#[utoipa::path(
    get,
    path = "/api/http/stream/{stream_id}",
    responses(
        (status = 200, description = "HTTP messages for stream"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[get("/http/stream/{stream_id}")]
async fn get_http_messages(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    stream_id: web::Path<i64>,
) -> impl Responder {
    match l7_service
        .get_messages_by_stream(stream_id.into_inner())
        .await
    {
        Ok(messages) => HttpResponse::Ok().json(messages),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

#[utoipa::path(
    get,
    path = "/api/http/message/{id}",
    responses(
        (status = 200, description = "HTTP message with headers"),
        (status = 404, description = "Message not found"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[get("/http/message/{id}")]
async fn get_http_message_full(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    id: web::Path<i64>,
) -> impl Responder {
    match l7_service.get_message_full(id.into_inner()).await {
        Ok(msg) => HttpResponse::Ok().json(msg),
        Err(sqlx::Error::RowNotFound) => HttpResponse::NotFound().finish(),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

#[utoipa::path(
    get,
    path = "/api/http/headers/{message_id}",
    responses(
        (status = 200, description = "HTTP headers for message"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[get("/http/headers/{message_id}")]
async fn get_http_headers(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    message_id: web::Path<i64>,
) -> impl Responder {
    match l7_service.get_headers(message_id.into_inner()).await {
        Ok(headers) => HttpResponse::Ok().json(headers),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// One of header/path is required; the window and limit match the
/// bounded search contract of /api/mcp/search.
#[derive(Debug, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
pub struct HttpSearchQuery {
    /// Header name whose presence selects the message, ascii
    /// case-insensitive.
    #[serde(default)]
    pub header: Option<String>,
    /// Path substring, case-insensitive.
    #[serde(default)]
    pub path: Option<String>,
    /// Exact monitored service name.
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub start_time: Option<i64>,
    #[serde(default)]
    pub end_time: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
pub struct GrpcSearchQuery {
    /// Method name substring, case-insensitive.
    #[serde(default)]
    pub method: Option<String>,
    /// Substring over the decoded body JSON, case-insensitive.
    #[serde(default)]
    pub message: Option<String>,
    /// Exact monitored service name.
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub start_time: Option<i64>,
    #[serde(default)]
    pub end_time: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

fn trimmed(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn search_limit(limit: Option<i64>) -> i64 {
    use crate::api::mcp::search::{MAX_LIMIT, SEARCH_DEFAULT_LIMIT};
    limit.unwrap_or(SEARCH_DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

async fn http_search_answer(l7_service: &L7Service, q: HttpSearchQuery) -> HttpResponse {
    let started = std::time::Instant::now();
    let (header, path) = match (trimmed(&q.header), trimmed(&q.path)) {
        (None, None) => {
            return HttpResponse::BadRequest()
                .json(json!({"error": "one of 'header' or 'path' is required"}));
        }
        (header, path) => (header, path),
    };
    let (start, end) = match crate::api::mcp::search::resolve_window(q.start_time, q.end_time) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let escaped_path = path.map(crate::api::mcp::search::escape_like);
    match l7_service
        .search_http_messages(
            header,
            escaped_path.as_deref(),
            q.service_name.as_deref(),
            start,
            end,
            search_limit(q.limit),
        )
        .await
    {
        Ok((rows, hits)) => HttpResponse::Ok().json(json!({
            "hits": hits,
            "items": rows.iter().map(|r| json!({
                "message_id": r.message_id, "stream_id": r.stream_id,
                "packet_id": r.packet_id, "timestamp": r.timestamp,
                "is_request": r.is_request, "method": r.method,
                "path": r.path, "status_code": r.status_code,
            })).collect::<Vec<_>>(),
            "truncated": hits > rows.len() as i64,
            "took_ms": started.elapsed().as_millis() as i64,
        })),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

async fn grpc_search_answer(l7_service: &L7Service, q: GrpcSearchQuery) -> HttpResponse {
    let started = std::time::Instant::now();
    let (method, message) = match (trimmed(&q.method), trimmed(&q.message)) {
        (None, None) => {
            return HttpResponse::BadRequest()
                .json(json!({"error": "one of 'method' or 'message' is required"}));
        }
        (method, message) => (method, message),
    };
    let (start, end) = match crate::api::mcp::search::resolve_window(q.start_time, q.end_time) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let escaped_method = method.map(crate::api::mcp::search::escape_like);
    let escaped_message = message.map(crate::api::mcp::search::escape_like);
    match l7_service
        .search_grpc_messages(
            escaped_method.as_deref(),
            escaped_message.as_deref(),
            q.service_name.as_deref(),
            start,
            end,
            search_limit(q.limit),
        )
        .await
    {
        Ok((rows, hits)) => HttpResponse::Ok().json(json!({
            "hits": hits,
            "items": rows.iter().map(|r| json!({
                "message_id": r.message_id, "stream_id": r.stream_id,
                "http_message_id": r.http_message_id, "timestamp": r.timestamp,
                "is_request": r.is_request, "grpc_service": r.grpc_service,
                "method": r.method,
            })).collect::<Vec<_>>(),
            "truncated": hits > rows.len() as i64,
            "took_ms": started.elapsed().as_millis() as i64,
        })),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

async fn mcp_guard(pool: &sqlx::PgPool, req: &HttpRequest) -> Result<(), HttpResponse> {
    crate::api::soc::bearer::require_service_token(
        pool,
        req,
        crate::api::soc::settings::MCP_SERVICE_TOKEN,
        Some("mcp_service_last_seen"),
    )
    .await
}

#[utoipa::path(
    get,
    path = "/api/http/search",
    params(HttpSearchQuery),
    responses(
        (status = 200, description = "HTTP messages matching header or path"),
        (status = 400, description = "header or path missing, or the window is wider than five minutes"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[get("/http/search")]
async fn search_http(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    query: web::Query<HttpSearchQuery>,
) -> impl Responder {
    http_search_answer(l7_service.get_ref(), query.into_inner()).await
}

/// Service-credential twin of /http/search for red-eye-mcp.
#[get("/mcp/http-search")]
async fn mcp_search_http(
    pool: web::Data<sqlx::PgPool>,
    l7_service: web::Data<L7Service>,
    query: web::Query<HttpSearchQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = mcp_guard(pool.get_ref(), &req).await {
        return r;
    }
    http_search_answer(l7_service.get_ref(), query.into_inner()).await
}

#[utoipa::path(
    get,
    path = "/api/grpc/search",
    params(GrpcSearchQuery),
    responses(
        (status = 200, description = "gRPC messages matching method or body"),
        (status = 400, description = "method or message missing, or the window is wider than five minutes"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[get("/grpc/search")]
async fn search_grpc(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    query: web::Query<GrpcSearchQuery>,
) -> impl Responder {
    grpc_search_answer(l7_service.get_ref(), query.into_inner()).await
}

/// Service-credential twin of /grpc/search for red-eye-mcp.
#[get("/mcp/grpc-search")]
async fn mcp_search_grpc(
    pool: web::Data<sqlx::PgPool>,
    l7_service: web::Data<L7Service>,
    query: web::Query<GrpcSearchQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = mcp_guard(pool.get_ref(), &req).await {
        return r;
    }
    grpc_search_answer(l7_service.get_ref(), query.into_inner()).await
}

/// Search by multiple headers (AND logic)
/// Body: [{"name": "Host", "value": "example.com"}, {"name": "Cookie"}]
/// Query params: service_id, agent_id, match_mode (scope every header filter).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
struct MultiHeaderFilter {
    name: String,
    value: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/http/search/multi",
    params(HeaderSearchScope),
    responses(
        (status = 200, description = "Streams matching all header criteria (AND)"),
        (status = 400, description = "Invalid match_mode"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[post("/http/search/multi")]
async fn search_by_headers(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    body: web::Json<Vec<MultiHeaderFilter>>,
    scope: web::Query<HeaderSearchScope>,
) -> impl Responder {
    let match_mode = match HeaderMatchMode::parse(scope.match_mode.as_deref()) {
        Ok(mode) => mode,
        Err(msg) => return HttpResponse::BadRequest().json(serde_json::json!({"error": msg})),
    };
    let filters: Vec<(String, Option<String>)> = body
        .into_inner()
        .into_iter()
        .map(|f| (f.name, f.value))
        .collect();

    match l7_service
        .search_by_headers(
            &filters,
            100,
            scope.service_id,
            scope.agent_id.as_deref(),
            match_mode,
        )
        .await
    {
        Ok(stream_ids) => {
            let total = stream_ids.len() as i64;
            HttpResponse::Ok().json(HeaderSearchResult { stream_ids, total })
        }
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

#[utoipa::path(get, path = "/api/grpc/stream/{stream_id}", tag = "l7",
    responses((status = 200, description = "gRPC messages for stream")))]
#[get("/grpc/stream/{stream_id}")]
async fn get_grpc_messages(
    _identity: Identity,
    l7_service: web::Data<L7Service>,
    stream_id: web::Path<i64>,
) -> impl Responder {
    match l7_service.get_grpc_messages(stream_id.into_inner()).await {
        Ok(messages) => HttpResponse::Ok().json(messages),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// Distinct observed User-Agent values of one HTTP service, served from
/// the bounded aggregate buckets (never a scan of HTTP partitions).
#[utoipa::path(
    get,
    path = "/api/http/service/{service_id}/user-agents",
    params(UserAgentsQuery),
    responses(
        (status = 200, description = "User-Agent listing page"),
        (status = 400, description = "Invalid limit, sort, order or cursor"),
        (status = 404, description = "Unknown service"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "l7"
)]
#[get("/http/service/{service_id}/user-agents")]
async fn get_service_user_agents(
    _identity: Identity,
    ua_service: web::Data<UserAgentService>,
    service_id: web::Path<i64>,
    query: web::Query<UserAgentsQuery>,
) -> impl Responder {
    match ua_service
        .list(
            service_id.into_inner(),
            query.agent_id.as_deref(),
            query.limit,
            query.cursor.as_deref(),
            query.sort.as_deref(),
            query.order.as_deref(),
        )
        .await
    {
        Ok(response) => HttpResponse::Ok().json(response),
        Err(UaError::BadRequest(msg)) => {
            HttpResponse::BadRequest().json(serde_json::json!({"error": msg}))
        }
        Err(UaError::ServiceNotFound(id)) => HttpResponse::NotFound()
            .json(serde_json::json!({"error": format!("service {} not found", id)})),
        Err(UaError::Database(e)) => crate::api::sqlx_error_response(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::HttpMessage;
    use sqlx::PgPool;

    // The unit the analyzer stores for http_message and grpc_message.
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

    // FNV-1a over the suffix: a stable per-test hash, so parallel tests
    // never collide on header_set/hash and a re-run replaces its rows.
    fn dedup_hash(suffix: &str) -> i64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in suffix.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        (h & 0x7fff_ffff_ffff_ffff) as i64
    }

    async fn seed_service_and_stream(pool: &PgPool, suffix: &str) -> (i64, i64) {
        let agent = format!("vulnbox-l7-{}", suffix);
        let service = format!("l7-svc-{}", suffix);
        let hash = dedup_hash(suffix);
        // A re-run starts with the previous run's rows still present;
        // l7 rows carry no FK to stream, so they go explicitly.
        sqlx::query(
            "DELETE FROM grpc_message WHERE stream_id IN \
             (SELECT id FROM stream WHERE agent_id = $1)",
        )
        .bind(&agent)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "DELETE FROM http_message WHERE stream_id IN \
             (SELECT id FROM stream WHERE agent_id = $1)",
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
        sqlx::query("DELETE FROM header_set WHERE hash = $1")
            .bind(hash)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM grpc_body_set WHERE hash = $1")
            .bind(hash)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO service (name, port, protocol) VALUES ($1, 8443, 'TCP')")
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
            VALUES ('10.10.9.2', 40200, '10.10.9.9', 8443, 'TCP', FALSE, $1, $2)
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

    async fn insert_http_message(
        pool: &PgPool,
        stream_id: i64,
        ts: i64,
        path: &str,
        header_set_id: i64,
    ) -> i64 {
        sqlx::query_scalar(
            r#"
            INSERT INTO http_message (stream_id, packet_id, is_request, method, path, status_code,
                                      http_version, header_set_id, timestamp)
            VALUES ($1, $1, TRUE, 'GET', $2, 200, '1.1', $3, $4) RETURNING id
            "#,
        )
        .bind(stream_id)
        .bind(path)
        .bind(header_set_id)
        .bind(ts)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn insert_grpc_message(
        pool: &PgPool,
        stream_id: i64,
        http_message_id: i64,
        ts: i64,
        method: &str,
        body_set_id: i64,
    ) -> i64 {
        sqlx::query_scalar(
            r#"
            INSERT INTO grpc_message (stream_id, http_message_id, service_name, method_name,
                                      is_request, body_set_id, timestamp)
            VALUES ($1, $2, 'l7.svc.Needler', $3, TRUE, $4, $5) RETURNING id
            "#,
        )
        .bind(stream_id)
        .bind(http_message_id)
        .bind(method)
        .bind(body_set_id)
        .bind(ts)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn store_service_token(pool: &PgPool) {
        sqlx::query(
            "INSERT INTO app_settings (key, value) VALUES ('mcp_service_token', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(crate::api::soc::bearer::token_hash(
            "live-test-service-token",
        ))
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
                    .app_data(web::Data::new(L7Service::new_from_pgpool($pool.clone())))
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

    // Rows in seconds, as the analyzer writes http_message.timestamp; the
    // default five-minute window returns only the minute-old one.
    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn http_search_finds_rows_stored_in_seconds() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (_, stream_id) = seed_service_and_stream(&pool, "http").await;
        let service = "l7-svc-http";
        let now = now_secs();
        let header_set: i64 = sqlx::query_scalar(
            "INSERT INTO header_set (hash, headers) VALUES ($1, $2::jsonb) RETURNING id",
        )
        .bind(dedup_hash("http"))
        .bind(r#"{"X-Needle-Header": "present"}"#)
        .fetch_one(&pool)
        .await
        .unwrap();
        let fresh =
            insert_http_message(&pool, stream_id, now - 60, "/needle/fresh", header_set).await;
        insert_http_message(&pool, stream_id, now - 900, "/needle/stale", header_set).await;

        let app = test_app!(&pool);
        let cookie = login_cookie!(&app);
        let mcp_get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp = actix_web::test::call_service(
            &app,
            mcp_get(&format!(
                "/api/mcp/http-search?path=needle&service_name={}",
                service
            )),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp path search: {}", body["error"]);
        assert_eq!(
            body["hits"],
            json!(1),
            "the default window holds only the fresh row: {}",
            body
        );
        let items = body["items"].as_array().expect("items is an array");
        assert_eq!(items[0]["message_id"], fresh);
        assert_eq!(items[0]["timestamp"], (now - 60) * 1000);
        assert_eq!(items[0]["path"], "/needle/fresh");

        let resp = actix_web::test::call_service(
            &app,
            mcp_get(&format!(
                "/api/mcp/http-search?header=x-needle-header&service_name={}",
                service
            )),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp header search: {}", body["error"]);
        assert_eq!(body["hits"], json!(1), "the header matches in the window");

        let resp = actix_web::test::call_service(
            &app,
            actix_web::test::TestRequest::get()
                .uri(&format!(
                    "/api/http/search?path=needle&service_name={}",
                    service
                ))
                .insert_header(("Cookie", cookie.as_str()))
                .to_request(),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "session path search: {}", body["error"]);
        assert!(
            body["items"]
                .as_array()
                .expect("items is an array")
                .iter()
                .any(|i| i["message_id"] == fresh),
            "the session route serves the same rows"
        );
    }

    // grpc_message.timestamp is seconds too; method and body searches
    // must find the minute-old row under the default window.
    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn grpc_search_finds_rows_stored_in_seconds() {
        let pool = scratch_pool().await;
        store_service_token(&pool).await;
        let (_, stream_id) = seed_service_and_stream(&pool, "grpc").await;
        let service = "l7-svc-grpc";
        let now = now_secs();
        let header_set: i64 = sqlx::query_scalar(
            "INSERT INTO header_set (hash, headers) VALUES ($1, $2::jsonb) RETURNING id",
        )
        .bind(dedup_hash("grpc"))
        .bind(r#"{}"#)
        .fetch_one(&pool)
        .await
        .unwrap();
        let fresh_http =
            insert_http_message(&pool, stream_id, now - 60, "/needle", header_set).await;
        let body_set: i64 = sqlx::query_scalar(
            "INSERT INTO grpc_body_set (hash, decoded_json) VALUES ($1, $2) RETURNING id",
        )
        .bind(dedup_hash("grpc"))
        .bind(r#"{"needle_field": "needlevalue"}"#)
        .fetch_one(&pool)
        .await
        .unwrap();
        let fresh = insert_grpc_message(
            &pool,
            stream_id,
            fresh_http,
            now - 60,
            "/l7.svc.Needler/Get",
            body_set,
        )
        .await;
        insert_grpc_message(
            &pool,
            stream_id,
            fresh_http,
            now - 900,
            "/l7.svc.Needler/Get",
            body_set,
        )
        .await;

        let app = test_app!(&pool);
        let cookie = login_cookie!(&app);
        let mcp_get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp = actix_web::test::call_service(
            &app,
            mcp_get(&format!(
                "/api/mcp/grpc-search?method=Needler&service_name={}",
                service
            )),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp method search: {}", body["error"]);
        assert_eq!(
            body["hits"],
            json!(1),
            "the default window holds only the fresh row: {}",
            body
        );
        let items = body["items"].as_array().expect("items is an array");
        assert_eq!(items[0]["message_id"], fresh);
        assert_eq!(items[0]["timestamp"], (now - 60) * 1000);
        assert_eq!(items[0]["grpc_service"], "l7.svc.Needler");

        let resp = actix_web::test::call_service(
            &app,
            mcp_get(&format!(
                "/api/mcp/grpc-search?message=needlevalue&service_name={}",
                service
            )),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp body search: {}", body["error"]);
        assert_eq!(body["hits"], json!(1), "the body matches in the window");

        let resp = actix_web::test::call_service(
            &app,
            actix_web::test::TestRequest::get()
                .uri(&format!(
                    "/api/grpc/search?method=Needler&service_name={}",
                    service
                ))
                .insert_header(("Cookie", cookie.as_str()))
                .to_request(),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "session method search: {}", body["error"]);
        assert!(
            body["items"]
                .as_array()
                .expect("items is an array")
                .iter()
                .any(|i| i["message_id"] == fresh),
            "the session route serves the same rows"
        );
    }
}
