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

use self::l7_dto::{HeaderMatchMode, HeaderSearchResult, HeaderSearchScope, HttpExcerptRow};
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

/// One of header/path/status/status_class is required; the window and
/// limit match the bounded search contract of /api/mcp/search.
#[derive(Debug, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
pub struct HttpSearchQuery {
    /// Header name whose presence selects the message, ascii
    /// case-insensitive.
    #[serde(default)]
    pub header: Option<String>,
    /// Path substring, case-insensitive.
    #[serde(default)]
    pub path: Option<String>,
    /// Exact status code, 100..=599.
    #[serde(default)]
    pub status: Option<i16>,
    /// Status class 1xx..5xx (2xx selects 200..299).
    #[serde(default)]
    pub status_class: Option<String>,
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

/// "2xx" selects status codes 200..299; only 1xx..5xx parse.
fn parse_status_class(raw: &str) -> Option<i16> {
    let bytes = raw.as_bytes();
    if raw.len() == 3 && (b'1'..=b'5').contains(&bytes[0]) && &raw[1..] == "xx" {
        Some((bytes[0] - b'0') as i16)
    } else {
        None
    }
}

async fn http_search_answer(l7_service: &L7Service, q: HttpSearchQuery) -> HttpResponse {
    let started = std::time::Instant::now();
    let header = trimmed(&q.header);
    let path = trimmed(&q.path);
    if let Some(code) = q.status.filter(|s| !(100..=599).contains(s)) {
        return HttpResponse::BadRequest()
            .json(json!({"error": format!("status must be between 100 and 599, got {}", code)}));
    }
    let status_class = match q.status_class.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match parse_status_class(raw) {
            Some(digit) => Some(digit),
            None => {
                return HttpResponse::BadRequest()
                    .json(json!({"error": "status_class must be one of 1xx, 2xx, 3xx, 4xx, 5xx"}));
            }
        },
    };
    if header.is_none() && path.is_none() && q.status.is_none() && status_class.is_none() {
        return HttpResponse::BadRequest().json(
            json!({"error": "one of 'header', 'path', 'status' or 'status_class' is required"}),
        );
    }
    let (start, end) = match crate::api::mcp::search::resolve_window(q.start_time, q.end_time) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let escaped_path = path.map(crate::api::mcp::search::escape_like);
    match l7_service
        .search_http_messages(
            header,
            escaped_path.as_deref(),
            q.status,
            status_class,
            q.service_name.as_deref(),
            start,
            end,
            search_limit(q.limit),
        )
        .await
    {
        Ok((rows, hits)) => {
            let ids: Vec<i64> = rows.iter().map(|r| r.message_id).collect();
            let excerpts: std::collections::HashMap<i64, HttpExcerptRow> = l7_service
                .http_excerpts(&ids)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| (e.id, e))
                .collect();
            HttpResponse::Ok().json(json!({
                "hits": hits,
                "items": rows.iter().map(|r| {
                    let mut item = json!({
                        "message_id": r.message_id, "stream_id": r.stream_id,
                        "packet_id": r.packet_id, "timestamp": r.timestamp,
                        "is_request": r.is_request, "method": r.method,
                        "path": r.path, "status_code": r.status_code,
                        "direction": r.direction,
                    });
                    item["excerpt"] = http_excerpt(excerpts.get(&r.message_id));
                    if let Some(dir) = &r.direction
                        && let Some(label) = crate::api::mcp::resources::direction_label(dir)
                    {
                        item["direction_label"] = json!(label);
                    }
                    item
                }).collect::<Vec<_>>(),
                "truncated": hits > rows.len() as i64,
                "took_ms": started.elapsed().as_millis() as i64,
            }))
        }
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
        Ok((rows, hits)) => {
            let ids: Vec<i64> = rows.iter().map(|r| r.message_id).collect();
            let bodies: std::collections::HashMap<i64, Option<String>> = l7_service
                .grpc_bodies(&ids)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect();
            HttpResponse::Ok().json(json!({
            "hits": hits,
            "items": rows.iter().map(|r| {
                let mut item = json!({
                    "message_id": r.message_id, "stream_id": r.stream_id,
                    "http_message_id": r.http_message_id, "timestamp": r.timestamp,
                    "is_request": r.is_request, "grpc_service": r.grpc_service,
                    "method": r.method,
                });
                item["body"] = json!(bodies.get(&r.message_id).cloned().flatten().unwrap_or_default());
                item
            }).collect::<Vec<_>>(),
            "truncated": hits > rows.len() as i64,
            "took_ms": started.elapsed().as_millis() as i64,
        }))
        }
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// Upper bounds of an inline excerpt: what a first look needs, not the
/// whole message.
pub const EXCERPT_HEADER_CHARS: usize = 160;
pub(crate) const EXCERPT_BODY_CHARS: usize = 240;
const EXCERPT_HEADERS: [&str; 8] = [
    "host",
    "user-agent",
    "authorization",
    "cookie",
    "content-type",
    "content-length",
    "server",
    "location",
];

/// The headers worth a first look with every other header counted, and
/// the body start.
fn http_excerpt(row: Option<&HttpExcerptRow>) -> serde_json::Value {
    let Some(row) = row else {
        return json!({"note": "message no longer stored"});
    };
    let cut = |value: &str| -> String {
        let mut text: String = value
            .chars()
            .filter(|c| !c.is_control())
            .take(EXCERPT_HEADER_CHARS)
            .collect();
        if text.len() < value.len() {
            text.push_str("...");
        }
        text
    };
    let mut headers = serde_json::Map::new();
    let mut other_headers = 0usize;
    if let Some(map) = row.headers.as_ref().and_then(|h| h.as_object()) {
        for (name, value) in map {
            let shown = value
                .as_str()
                .map(cut)
                .unwrap_or_else(|| cut(&value.to_string()));
            let key = name.to_ascii_lowercase();
            if EXCERPT_HEADERS.contains(&key.as_str()) {
                headers.insert(key, json!(shown));
            } else {
                other_headers += 1;
            }
        }
    }
    json!({
        "headers": headers,
        "other_headers": other_headers,
        "body": crate::api::mcp::resources::body_excerpt(
            row.data.as_deref(),
            row.body_offset,
            row.body_length,
            EXCERPT_BODY_CHARS as i64,
        ),
    })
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
        (status = 200, description = "HTTP messages matching header, path, status or status class"),
        (status = 400, description = "no filter given, an invalid status filter, or the window is wider than five minutes"),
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

    #[test]
    fn status_class_parses_the_five_classes_only() {
        for (raw, digit) in [("1xx", 1), ("2xx", 2), ("3xx", 3), ("4xx", 4), ("5xx", 5)] {
            assert_eq!(parse_status_class(raw), Some(digit), "{}", raw);
        }
        for raw in ["", "2x", "200", "6xx", "0xx", "axx", "2XX"] {
            assert_eq!(parse_status_class(raw), None, "{}", raw);
        }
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
        // l7 rows and packets carry no FK to stream, so they go explicitly.
        sqlx::query(
            "DELETE FROM packets WHERE stream_id IN \
             (SELECT id FROM stream WHERE agent_id = $1)",
        )
        .bind(&agent)
        .execute(pool)
        .await
        .unwrap();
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
        // The helper writes packet_id = stream_id; a matching packets row
        // makes the wire direction resolvable through the PK join.
        sqlx::query(
            r#"
            INSERT INTO packets (id, timestamp, timestamp_microseconds, direction, stream_id, packet_data)
            VALUES ($1, $2, $2, 'dest', $3, 'HTTP/1.1 200 OK\015\012\015\012{"flag":"bodyneedle"}')
            "#,
        )
        .bind(stream_id)
        .bind(now - 60)
        .bind(stream_id)
        .execute(&pool)
        .await
        .unwrap();
        // The body starts after the status line and the blank line.
        sqlx::query("UPDATE http_message SET body_offset = 19, body_length = 21 WHERE id = $1")
            .bind(fresh)
            .execute(&pool)
            .await
            .unwrap();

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
        assert_eq!(
            items[0]["excerpt"]["body"],
            json!("{\"flag\":\"bodyneedle\"}"),
            "the body start rides on the item: no call per hit"
        );
        assert_eq!(
            items[0]["excerpt"]["other_headers"],
            json!(1),
            "a header outside the first-look set is counted"
        );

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

        // Status filters: the seeded rows carry status_code 200.
        let resp = actix_web::test::call_service(
            &app,
            mcp_get(&format!(
                "/api/mcp/http-search?path=needle&status=200&service_name={}",
                service
            )),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp status search: {}", body["error"]);
        assert_eq!(body["hits"], json!(1), "the exact status matches");
        assert_eq!(body["items"][0]["status_code"], json!(200));

        let resp = actix_web::test::call_service(
            &app,
            mcp_get(&format!(
                "/api/mcp/http-search?status_class=2xx&service_name={}",
                service
            )),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp status_class search: {}", body["error"]);
        assert_eq!(body["hits"], json!(1), "2xx matches the seeded rows");

        for (label, uri) in [
            (
                "status miss",
                format!("/api/mcp/http-search?status=404&service_name={}", service),
            ),
            (
                "class miss",
                format!(
                    "/api/mcp/http-search?status_class=5xx&service_name={}",
                    service
                ),
            ),
            (
                "no filter",
                format!("/api/mcp/http-search?service_name={}", service),
            ),
            (
                "bad class",
                format!(
                    "/api/mcp/http-search?status_class=6xx&service_name={}",
                    service
                ),
            ),
            (
                "bad status",
                format!("/api/mcp/http-search?status=42&service_name={}", service),
            ),
        ] {
            let resp = actix_web::test::call_service(&app, mcp_get(&uri)).await;
            let status = resp.status();
            let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
            if label == "status miss" || label == "class miss" {
                assert_eq!(status, 200, "{}: {}", label, body["error"]);
                assert_eq!(body["hits"], json!(0), "{} must match nothing", label);
            } else {
                assert_eq!(status, 400, "{} must be rejected: {}", label, body["error"]);
            }
        }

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
        assert_eq!(status, 200, "direction pass-through: {}", body["error"]);
        let fresh_item = body["items"]
            .as_array()
            .expect("items is an array")
            .iter()
            .find(|i| i["message_id"] == fresh)
            .expect("the fresh hit is listed");
        assert_eq!(
            fresh_item["direction"], "dest",
            "the wire direction rides on the packets join"
        );
        assert_eq!(fresh_item["direction_label"], "in");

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
        assert_eq!(
            items[0]["body"],
            json!(r#"{"needle_field": "needlevalue"}"#),
            "the decoded body rides on the item: no call per hit"
        );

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
