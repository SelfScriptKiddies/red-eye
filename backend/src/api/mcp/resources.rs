use actix_web::{HttpRequest, HttpResponse, Responder, get, web};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

use crate::api::soc::bearer;
use crate::api::soc::settings::MCP_SERVICE_TOKEN;
use crate::api::stream::stream_dto::{stream_direction, tag_direction};

// Bounded read-only resource endpoints for red-eye-mcp. The MCP service
// holds no database credentials: every tool it exposes translates into
// one of these calls. All limits clamp server-side, projections are
// explicit and payload-free where the tool contract says so.

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 100;
const DEFAULT_ENTRY_BYTES: i64 = 4096;
const MAX_ENTRY_BYTES: i64 = 16384;
const DEFAULT_PACKET_BYTES: i64 = 8192;
const MAX_PACKET_BYTES: i64 = 65536;
const RELATED_MAX_WINDOW_SECS: i64 = 3600;
const RELATED_MAX_LIMIT: i64 = 20;

#[get("/mcp/services")]
async fn list_services(pool: web::Data<PgPool>, req: HttpRequest) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    // A name holds one id per port row, so the caller can pass any of
    // them as search_streams service_id.
    match sqlx::query_as::<_, (String, Vec<i64>, Vec<i32>, Vec<String>)>(
        "SELECT name, array_agg(id ORDER BY id), array_agg(port ORDER BY id), \
         array_agg(protocol ORDER BY id) FROM service GROUP BY name ORDER BY name LIMIT 200",
    )
    .fetch_all(pool.get_ref())
    .await
    {
        Ok(rows) => HttpResponse::Ok().json(
            rows.into_iter()
                .map(|(name, ids, ports, protocols)| {
                    json!({"name": name, "ids": ids, "ports": ports, "protocols": protocols})
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

#[get("/mcp/agents")]
async fn list_agents(
    pool: web::Data<PgPool>,
    agent_service: web::Data<std::sync::Arc<crate::api::agent::agent_service::AgentService>>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let agents = agent_service.list_agents().await;
    HttpResponse::Ok().json(
        agents
            .iter()
            .map(|a| {
                json!({
                    "agent_id": a.agent_id,
                    "online": a.online,
                    "machine_ip": a.machine_ip,
                })
            })
            .collect::<Vec<_>>(),
    )
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct StreamsQuery {
    service_id: Option<i64>,
    service_name: Option<String>,
    agent_id: Option<String>,
    tag_id: Option<i64>,
    favorite: Option<bool>,
    /// Bare or CIDR-styled IP matched against src or dst.
    ip: Option<String>,
    protocol: Option<String>,
    from_secs: Option<i64>,
    to_secs: Option<i64>,
    limit: Option<i64>,
    cursor_time: Option<i64>,
    cursor_id: Option<i64>,
    /// Exact tag name (see GET /mcp/tags).
    tag_name: Option<String>,
}

/// GET /api/mcp/streams: keyset pagination over the same ordering the UI
/// list uses ((last_time, id) DESC). Bounded filters only; no full-text
/// or regex search over contents.
#[get("/mcp/streams")]
async fn list_streams(
    pool: web::Data<PgPool>,
    web::Query(q): web::Query<StreamsQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let cursor_time = q.cursor_time.unwrap_or(i64::MAX);
    let cursor_id = q.cursor_id.unwrap_or(i64::MAX);

    let mut sql = String::from(
        r#"
        SELECT s.id, s.src_ip::text, s.src_port, s.dst_ip::text, s.dst_port, s.protocol,
               s.active, s.favorite, s.packet_count::bigint AS packet_count,
               s.l7_protocol, s.agent_id, s.service_id, sv.name AS service_name,
               COALESCE(s.first_packet_time, 0) AS first_time,
               COALESCE(s.last_packet_time, 0) AS last_time,
               COALESCE(s.last_packet_id, 0) AS last_packet_id
        FROM stream s JOIN service sv ON sv.id = s.service_id
        WHERE (COALESCE(s.last_packet_time, 0), s.id) < ($1, $2)
        "#,
    );
    let mut n = 3;
    for (cond, present) in [
        (" AND s.service_id = {n}::bigint", q.service_id.is_some()),
        (" AND sv.name = {n}::text", q.service_name.is_some()),
        (" AND s.agent_id = {n}::text", q.agent_id.is_some()),
        (" AND s.favorite = {n}::boolean", q.favorite.is_some()),
        (
            " AND (s.src_ip::text LIKE {n}::text || '%' OR s.dst_ip::text LIKE {n}::text || '%')",
            q.ip.is_some(),
        ),
        (" AND s.protocol = {n}::text", q.protocol.is_some()),
        (
            " AND COALESCE(s.last_packet_time, 0) >= {n}::bigint",
            q.from_secs.is_some(),
        ),
        (
            " AND COALESCE(s.last_packet_time, 0) <= {n}::bigint",
            q.to_secs.is_some(),
        ),
        (
            " AND EXISTS (SELECT 1 FROM stream_tag st JOIN tag_name tn ON tn.name = st.tag_name \
             WHERE st.stream_id = s.id AND tn.id = {n}::bigint)",
            q.tag_id.is_some(),
        ),
        (
            " AND EXISTS (SELECT 1 FROM stream_tag st \
             WHERE st.stream_id = s.id AND st.tag_name = {n}::text)",
            q.tag_name.is_some(),
        ),
    ] {
        if present {
            // "{n}" stays number-only: a "${n}" pattern would swallow the
            // parameter's $ into the match and put a literal in the SQL.
            sql.push_str(&cond.replace("{n}", &format!("${}", n)));
            n += 1;
        }
    }
    sql.push_str(&format!(
        " ORDER BY COALESCE(s.last_packet_time, 0) DESC, s.id DESC LIMIT ${}",
        n
    ));

    let mut query = sqlx::query_as::<
        _,
        (
            i64,
            String,
            i32,
            String,
            i32,
            String,
            bool,
            bool,
            i64,
            String,
            Option<String>,
            i64,
            String,
            i64,
            i64,
            i64,
        ),
    >(&sql)
    .bind(cursor_time)
    .bind(cursor_id);
    if let Some(v) = q.service_id {
        query = query.bind(v);
    }
    if let Some(v) = &q.service_name {
        query = query.bind(v.clone());
    }
    if let Some(v) = &q.agent_id {
        query = query.bind(v.clone());
    }
    if let Some(v) = q.favorite {
        query = query.bind(v);
    }
    if let Some(v) = &q.ip {
        // Normalize "10.0.0.1/32" (UI-styled) and reject injection-shaped
        // input by keeping only prefix-searchable address text.
        let bare = v.trim().split('/').next().unwrap_or("").to_string();
        let bare: String = bare
            .chars()
            .filter(|c| c.is_ascii_hexdigit() || *c == '.' || *c == ':')
            .collect();
        query = query.bind(bare);
    }
    if let Some(v) = &q.protocol {
        query = query.bind(v.to_uppercase());
    }
    if let Some(v) = q.from_secs {
        query = query.bind(v);
    }
    if let Some(v) = q.to_secs {
        query = query.bind(v);
    }
    if let Some(v) = &q.tag_id {
        query = query.bind(v);
    }
    if let Some(v) = &q.tag_name {
        query = query.bind(v.clone());
    }
    match query.bind(limit).fetch_all(pool.get_ref()).await {
        Ok(rows) => HttpResponse::Ok().json(
            rows.iter()
                .map(|r| {
                    json!({
                        "id": r.0, "src_ip": r.1, "src_port": r.2, "dst_ip": r.3, "dst_port": r.4,
                        "protocol": r.5, "active": r.6, "favorite": r.7, "packet_count": r.8,
                        "l7_protocol": r.9, "agent_id": r.10, "service_id": r.11,
                        "service_name": r.12, "first_packet_time": r.13,
                        "last_packet_time": r.14, "last_packet_id": r.15,
                    })
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

const STREAM_PROJECTION: &str = r#"
    SELECT s.id, s.src_ip::text AS src_ip, s.src_port, s.dst_ip::text AS dst_ip, s.dst_port,
           s.protocol, s.active, s.favorite, s.packet_count::bigint AS packet_count,
           s.l7_protocol, s.agent_id, s.service_id, sv.name AS service_name,
           COALESCE(s.first_packet_time, 0) AS first_time,
           COALESCE(s.last_packet_time, 0) AS last_time,
           COALESCE(s.last_packet_id, 0) AS last_packet_id,
           COALESCE(fs.flag_in, 0) AS flag_in, COALESCE(fs.flag_out, 0) AS flag_out
    FROM stream s JOIN service sv ON sv.id = s.service_id
    LEFT JOIN LATERAL (
        SELECT COALESCE(SUM(stg.in_count) FILTER (WHERE tn.action = 'flag'), 0)::bigint AS flag_in,
               COALESCE(SUM(stg.out_count) FILTER (WHERE tn.action = 'flag'), 0)::bigint AS flag_out
        FROM stream_tag stg
        LEFT JOIN tag_name tn ON tn.name = stg.tag_name
        WHERE stg.stream_id = s.id
    ) fs ON true
    WHERE s.id = $1
"#;

// A struct, not a tuple: sqlx implements FromRow for tuples up to 16
// fields and the projection now carries 18.
#[derive(sqlx::FromRow)]
struct StreamRow {
    id: i64,
    src_ip: String,
    src_port: i32,
    dst_ip: String,
    dst_port: i32,
    protocol: String,
    active: bool,
    favorite: bool,
    packet_count: i64,
    l7_protocol: String,
    agent_id: Option<String>,
    service_id: i64,
    service_name: String,
    first_time: i64,
    last_time: i64,
    last_packet_id: i64,
    flag_in: i64,
    flag_out: i64,
}

fn stream_json(r: &StreamRow) -> serde_json::Value {
    json!({
        "id": r.id, "src_ip": r.src_ip, "src_port": r.src_port, "dst_ip": r.dst_ip,
        "dst_port": r.dst_port, "protocol": r.protocol, "active": r.active,
        "favorite": r.favorite, "packet_count": r.packet_count,
        "l7_protocol": r.l7_protocol, "agent_id": r.agent_id, "service_id": r.service_id,
        "service_name": r.service_name, "first_packet_time": r.first_time,
        "last_packet_time": r.last_time, "last_packet_id": r.last_packet_id,
        "direction": stream_direction(r.flag_in, r.flag_out),
    })
}

fn tag_count_json(
    (id, name, count, in_count, out_count, first_packet_id): (
        i64,
        String,
        i64,
        i64,
        i64,
        Option<i64>,
    ),
) -> serde_json::Value {
    json!({
        "id": id, "name": name, "count": count,
        "direction": tag_direction(in_count, out_count),
        "first_packet_id": first_packet_id,
    })
}

/// GET /api/mcp/stream/{id}/summary: tuple, service, agent, counts, tags,
/// favorite and segment metadata plus the latest JEV verdict and triage
/// verdict - WITHOUT payload material.
#[get("/mcp/stream/{id}/summary")]
async fn stream_summary(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let stream_id = path.into_inner();
    let row: Option<StreamRow> = sqlx::query_as(STREAM_PROJECTION)
        .bind(stream_id)
        .fetch_optional(pool.get_ref())
        .await
        .unwrap_or(None);
    let Some(r) = row else {
        return HttpResponse::NotFound().json(json!({"error": "stream not found"}));
    };

    let tags: Vec<serde_json::Value> =
        sqlx::query_as::<_, (i64, String, i64, i64, i64, Option<i64>)>(
            r#"
        SELECT tn.id, tn.name, st.count, st.in_count, st.out_count, st.first_packet_id
        FROM stream_tag st JOIN tag_name tn ON tn.name = st.tag_name
        WHERE st.stream_id = $1 ORDER BY tn.name LIMIT 50
        "#,
        )
        .bind(stream_id)
        .fetch_all(pool.get_ref())
        .await
        .unwrap_or_default()
        .into_iter()
        .map(tag_count_json)
        .collect();

    let jev: Option<(String, f64, bool, i64, i64)> = sqlx::query_as(
        r#"
        SELECT attack_class, severity::float8, is_attack, last_packet_id, id
        FROM ai_verdict WHERE stream_id = $1
        ORDER BY last_packet_id DESC, id DESC LIMIT 1
        "#,
    )
    .bind(stream_id)
    .fetch_optional(pool.get_ref())
    .await
    .unwrap_or(None);

    let triage: Option<(String, f64, i64, i64)> = sqlx::query_as(
        r#"
        SELECT verdict, confidence::float8, severity, stream_revision
        FROM soc_triage_result WHERE stream_id = $1
        ORDER BY stream_revision DESC, id DESC LIMIT 1
        "#,
    )
    .bind(stream_id)
    .fetch_optional(pool.get_ref())
    .await
    .unwrap_or(None);

    HttpResponse::Ok().json(json!({
        "stream": stream_json(&r),
        "tags": tags,
        "segment": {
            "segment_index": segment_index(pool.get_ref(), stream_id).await,
        },
        "latest_jev": jev.map(|(class, sev, attack, rev, id)| json!({
            "id": id, "attack_class": class, "severity": sev,
            "is_attack": attack, "last_packet_id": rev,
        })),
        "latest_triage": triage.map(|(verdict, conf, sev, rev)| json!({
            "verdict": verdict, "confidence": conf, "severity": sev,
            "stream_revision": rev,
        })),
    }))
}

async fn segment_index(pool: &PgPool, stream_id: i64) -> i32 {
    sqlx::query_scalar::<_, i32>("SELECT segment_index FROM stream WHERE id = $1")
        .bind(stream_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(1)
}

/// Unknown stream ids must 404 before any data query runs.
async fn stream_exists(pool: &PgPool, stream_id: i64) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM stream WHERE id = $1)")
        .bind(stream_id)
        .fetch_one(pool)
        .await
        .unwrap_or(false)
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MessagesQuery {
    limit: Option<i64>,
    max_entry_bytes: Option<i64>,
}

/// GET /api/mcp/stream/{id}/messages: bounded chronological excerpts,
/// two-direction, raw + L7 with explicit truncation marks. Never full
/// rows; every entry is byte-capped.
#[get("/mcp/stream/{id}/messages")]
async fn stream_messages(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    web::Query(q): web::Query<MessagesQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let stream_id = path.into_inner();
    if !stream_exists(pool.get_ref(), stream_id).await {
        return HttpResponse::NotFound().json(json!({"error": "stream not found"}));
    }
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let max_entry = q
        .max_entry_bytes
        .unwrap_or(DEFAULT_ENTRY_BYTES)
        .clamp(128, MAX_ENTRY_BYTES);

    // Raw excerpts: bounded byte slices ordered chronologically.
    let raw: Vec<serde_json::Value> = sqlx::query_as::<_, (i64, String, i64, Vec<u8>)>(
        r#"
        SELECT id, direction, timestamp, substring(packet_data from 1 for $3)
        FROM packets WHERE stream_id = $1
        ORDER BY timestamp ASC, id ASC LIMIT $2
        "#,
    )
    .bind(stream_id)
    .bind(limit)
    .bind(max_entry as i32 + 1)
    .fetch_all(pool.get_ref())
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(id, direction, ts, data)| {
        let full = data.len() as i64 > max_entry;
        let mut bytes = data;
        bytes.truncate(max_entry.max(0) as usize);
        json!({
            "kind": "packet",
            "id": id,
            "direction": direction,
            "timestamp": ts,
            "text_preview": text_preview(&bytes),
            "hex_preview": hex_preview(&bytes),
            "truncated": full,
        })
    })
    .collect();

    let l7: Vec<serde_json::Value> =
        sqlx::query_as::<_, (i64, bool, Option<String>, Option<String>, Option<i16>, i64)>(
            r#"
        SELECT id, is_request, method, path, status_code, timestamp
        FROM http_message WHERE stream_id = $1
        ORDER BY timestamp ASC, id ASC LIMIT $2
        "#,
        )
        .bind(stream_id)
        .bind(limit)
        .fetch_all(pool.get_ref())
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, is_request, method, path_, status, ts)| {
            json!({
                "kind": "http_message",
                "id": id,
                "is_request": is_request,
                "method": method,
                "path": path_,
                "status_code": status,
                "timestamp": ts,
                "body_omitted": true,
            })
        })
        .collect();

    HttpResponse::Ok().json(json!({
        "stream_id": stream_id,
        "limit": limit,
        "max_entry_bytes": max_entry,
        "packets": raw,
        "http_messages": l7,
    }))
}

fn text_preview(bytes: &[u8]) -> String {
    let s: String = bytes
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' || *b == b'\n' || *b == b'\t' || *b == b'\r' {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    s
}

fn hex_preview(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes.iter().take(1024) {
        s.push_str(&format!("{:02x}", b));
    }
    if bytes.len() > 1024 {
        s.push_str("...");
    }
    s
}

/// GET /api/mcp/packet/{id}: one known packet with bounded text, hex and
/// base64 representations.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct PacketQuery {
    max_bytes: Option<i64>,
}

#[get("/mcp/packet/{id}")]
async fn get_packet(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    web::Query(q): web::Query<PacketQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let id = path.into_inner();
    let max_bytes = q
        .max_bytes
        .unwrap_or(DEFAULT_PACKET_BYTES)
        .clamp(128, MAX_PACKET_BYTES);
    let row: Option<(i64, i64, String, i64, Vec<u8>)> = sqlx::query_as(
        r#"
        SELECT id, stream_id, direction, timestamp, substring(packet_data from 1 for $2)
        FROM packets WHERE id = $1 ORDER BY timestamp DESC LIMIT 1
        "#,
    )
    .bind(id)
    .bind(max_bytes as i32 + 1)
    .fetch_optional(pool.get_ref())
    .await
    .unwrap_or(None);
    let Some((pid, stream_id, direction, ts, data)) = row else {
        return HttpResponse::NotFound().json(json!({"error": "packet not found"}));
    };
    let truncated = data.len() as i64 > max_bytes;
    let mut bytes = data;
    bytes.truncate(max_bytes.max(0) as usize);
    use base64::Engine;
    HttpResponse::Ok().json(json!({
        "id": pid,
        "stream_id": stream_id,
        "direction": direction,
        "timestamp": ts,
        "size_capped": bytes.len(),
        "truncated": truncated,
        "text": text_preview(&bytes),
        "hex": hex_preview(&bytes),
        "base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
    }))
}

/// GET /api/mcp/message/{id}/headers: one known HTTP message's headers,
/// byte-capped. Header sets are JSONB in header_set.
#[get("/mcp/message/{id}/headers")]
async fn get_message_headers(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    web::Query(q): web::Query<PacketQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let id = path.into_inner();
    let max_bytes = q
        .max_bytes
        .unwrap_or(DEFAULT_ENTRY_BYTES)
        .clamp(128, MAX_ENTRY_BYTES);
    let row: Option<(i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT id, stream_id, header_set_id FROM http_message WHERE id = $1 ORDER BY timestamp DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool.get_ref())
    .await
    .unwrap_or(None);
    let Some((mid, stream_id, header_set_id)) = row else {
        return HttpResponse::NotFound().json(json!({"error": "message not found"}));
    };
    let Some(hs_id) = header_set_id else {
        return HttpResponse::Ok().json(json!({
            "id": mid, "stream_id": stream_id, "headers": {}, "note": "no headers recorded",
        }));
    };
    let headers: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT headers FROM header_set WHERE id = $1")
            .bind(hs_id)
            .fetch_optional(pool.get_ref())
            .await
            .unwrap_or(None);
    let serialized = headers.clone().map(|h| h.to_string()).unwrap_or_default();
    let truncated = serialized.len() > max_bytes as usize;
    HttpResponse::Ok().json(json!({
        "id": mid,
        "stream_id": stream_id,
        "headers": if truncated { serde_json::Value::Null } else { headers.unwrap_or(serde_json::Value::Null) },
        "truncated": truncated,
        "max_bytes": max_bytes,
    }))
}

/// GET /api/mcp/stream/{id}/tags
#[get("/mcp/stream/{id}/tags")]
async fn stream_tags(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let stream_id = path.into_inner();
    if !stream_exists(pool.get_ref(), stream_id).await {
        return HttpResponse::NotFound().json(json!({"error": "stream not found"}));
    }
    match sqlx::query_as::<_, (i64, String, i64, i64, i64, Option<i64>)>(
        r#"
        SELECT tn.id, tn.name, st.count, st.in_count, st.out_count, st.first_packet_id
        FROM stream_tag st JOIN tag_name tn ON tn.name = st.tag_name
        WHERE st.stream_id = $1 ORDER BY tn.name LIMIT 50
        "#,
    )
    .bind(stream_id)
    .fetch_all(pool.get_ref())
    .await
    {
        Ok(rows) => {
            HttpResponse::Ok().json(rows.into_iter().map(tag_count_json).collect::<Vec<_>>())
        }
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// GET /api/mcp/stream/{id}/jev-verdicts?limit=: typed answers and
/// revisions, never provider credentials.
#[get("/mcp/stream/{id}/jev-verdicts")]
async fn stream_jev_verdicts(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    web::Query(q): web::Query<MessagesQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let stream_id = path.into_inner();
    if !stream_exists(pool.get_ref(), stream_id).await {
        return HttpResponse::NotFound().json(json!({"error": "stream not found"}));
    }
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    match sqlx::query_as::<_, (i64, i64, i64, String, f64, f64, bool, serde_json::Value)>(
        r#"
        SELECT id, first_packet_id, last_packet_id, attack_class, severity::float8,
               confidence::float8, is_attack, answers
        FROM ai_verdict WHERE stream_id = $1
        ORDER BY last_packet_id DESC, id DESC LIMIT $2
        "#,
    )
    .bind(stream_id)
    .bind(limit)
    .fetch_all(pool.get_ref())
    .await
    {
        Ok(rows) => HttpResponse::Ok().json(
            rows.into_iter()
                .map(|(id, first, last, class, sev, conf, attack, answers)| {
                    json!({
                        "id": id, "first_packet_id": first, "last_packet_id": last,
                        "attack_class": class, "severity": sev, "confidence": conf,
                        "is_attack": attack, "answers": answers,
                    })
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct RelatedQuery {
    stream_id: i64,
    window_secs: Option<i64>,
    limit: Option<i64>,
}

/// GET /api/mcp/related-streams: same remote IP + service + agent within
/// a REQUIRED bounded window. Summaries only, never payloads.
#[get("/mcp/related-streams")]
async fn related_streams(
    pool: web::Data<PgPool>,
    web::Query(q): web::Query<RelatedQuery>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let window = q
        .window_secs
        .unwrap_or(300)
        .clamp(1, RELATED_MAX_WINDOW_SECS);
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, RELATED_MAX_LIMIT);
    let base: Option<StreamRow> = sqlx::query_as(STREAM_PROJECTION)
        .bind(q.stream_id)
        .fetch_optional(pool.get_ref())
        .await
        .unwrap_or(None);
    let Some(base) = base else {
        return HttpResponse::NotFound().json(json!({"error": "stream not found"}));
    };
    // The "remote" side is the initiating endpoint (src).
    // b.src_ip is text (the CTE projects src_ip::text); inet = text has
    // no operator and 500s every call.
    let sql = format!(
        r#"
        WITH base AS ({})
        SELECT s.id, s.src_ip::text AS src_ip, s.src_port, s.dst_ip::text AS dst_ip, s.dst_port,
               s.protocol, s.active, s.favorite, s.packet_count::bigint AS packet_count,
               s.l7_protocol, s.agent_id, s.service_id, sv.name AS service_name,
               COALESCE(s.first_packet_time, 0) AS first_time,
               COALESCE(s.last_packet_time, 0) AS last_time,
               COALESCE(s.last_packet_id, 0) AS last_packet_id,
               COALESCE(fs.flag_in, 0) AS flag_in, COALESCE(fs.flag_out, 0) AS flag_out
        FROM stream s
        JOIN service sv ON sv.id = s.service_id
        JOIN base b ON true
        LEFT JOIN LATERAL (
            SELECT COALESCE(SUM(stg.in_count) FILTER (WHERE tn.action = 'flag'), 0)::bigint AS flag_in,
                   COALESCE(SUM(stg.out_count) FILTER (WHERE tn.action = 'flag'), 0)::bigint AS flag_out
            FROM stream_tag stg
            LEFT JOIN tag_name tn ON tn.name = stg.tag_name
            WHERE stg.stream_id = s.id
        ) fs ON true
        WHERE s.id <> b.id
          AND s.src_ip::text = b.src_ip AND s.service_id = b.service_id
          AND COALESCE(s.agent_id, '') = COALESCE(b.agent_id, '')
          AND ABS(COALESCE(s.last_packet_time, 0) - COALESCE(b.last_time, 0)) <= $2
        ORDER BY ABS(COALESCE(s.last_packet_time, 0) - COALESCE(b.last_time, 0)) ASC, s.id ASC
        LIMIT $3
        "#,
        STREAM_PROJECTION
    );
    match sqlx::query_as::<_, StreamRow>(&sql)
        .bind(base.id)
        .bind(window)
        .bind(limit)
        .fetch_all(pool.get_ref())
        .await
    {
        Ok(rows) => HttpResponse::Ok().json(json!({
            "base_stream_id": base.id,
            "window_secs": window,
            "streams": rows.iter().map(stream_json).collect::<Vec<_>>(),
        })),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// GET /api/mcp/soc-result/{id}: validated triage output; no hidden
/// reasoning exists to expose.
#[get("/mcp/soc-result/{id}")]
async fn soc_result(
    pool: web::Data<PgPool>,
    path: web::Path<i64>,
    req: HttpRequest,
) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    let repo = crate::api::soc::repository::SocRepository::new(pool.get_ref().clone());
    match repo.get_result(path.into_inner()).await {
        Ok(Some(row)) => HttpResponse::Ok().json(row),
        Ok(None) => HttpResponse::NotFound().json(json!({"error": "result not found"})),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// GET /api/mcp/tags: the tag definitions an operator can filter by,
/// projected to the fields a tool caller needs.
#[get("/mcp/tags")]
async fn list_tags(pool: web::Data<PgPool>, req: HttpRequest) -> impl Responder {
    if let Err(r) = guard(pool.get_ref(), &req).await {
        return r;
    }
    match sqlx::query_as::<_, (i64, String, String, String)>(
        "SELECT id, name, template_type, action FROM tag_name ORDER BY name LIMIT 200",
    )
    .fetch_all(pool.get_ref())
    .await
    {
        Ok(rows) => HttpResponse::Ok().json(
            rows.into_iter()
                .map(|(id, name, template_type, action)| {
                    json!({"id": id, "name": name, "template_type": template_type, "action": action})
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) => crate::api::sqlx_error_response(&e),
    }
}

/// GET /api/mcp/health: operator-safe status without secrets.
#[get("/mcp/health")]
async fn component_health(
    pool: web::Data<PgPool>,
    health: web::Data<std::sync::Arc<crate::health::HealthMonitor>>,
) -> impl Responder {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool.get_ref())
        .await
        .is_ok();
    HttpResponse::Ok().json(json!({
        "db": db_ok,
        "health_state": health.state(),
        "p95_ms": health.p95_ms(),
    }))
}

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(list_services)
        .service(list_agents)
        .service(list_streams)
        .service(list_tags)
        .service(stream_summary)
        .service(stream_messages)
        .service(get_packet)
        .service(get_message_headers)
        .service(stream_tags)
        .service(stream_jev_verdicts)
        .service(related_streams)
        .service(soc_result)
        .service(component_health);
}

/// Service-credential guard shared by every resource endpoint. Failures
/// fail closed; a store outage surfaces as 5xx, never as open access.
async fn guard(pool: &PgPool, req: &HttpRequest) -> Result<(), HttpResponse> {
    bearer::require_service_token(pool, req, MCP_SERVICE_TOKEN, Some("mcp_service_last_seen")).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::HttpMessage;

    #[test]
    fn text_preview_replaces_control_bytes() {
        let s = text_preview(b"GET /x\x00\x01 HTTP");
        assert!(s.contains("GET /x.. HTTP"));
        assert!(!s.contains('\u{0}'));
    }

    #[test]
    fn hex_preview_is_capped_and_marks_tail() {
        let s = hex_preview(&vec![0xab_u8; 2000]);
        assert!(s.ends_with("..."));
        assert!(s.len() < 2100);
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn mcp_resources_filters_and_unknown_ids() {
        let url = std::env::var("MCP_TEST_DATABASE_URL").expect("MCP_TEST_DATABASE_URL is not set");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .expect("connect to the scratch database");

        sqlx::query(
            "INSERT INTO app_settings (key, value) VALUES ('mcp_service_token', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(crate::api::soc::bearer::token_hash(
            "live-test-service-token",
        ))
        .execute(&pool)
        .await
        .unwrap();

        // A re-run against the same scratch database starts with the
        // previous run's rows still present; remove them first.
        sqlx::query("DELETE FROM stream WHERE agent_id = 'vulnbox1'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM service WHERE name = 'live-svc'")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("INSERT INTO service (name, port, protocol) VALUES ('live-svc', 8080, 'TCP')")
            .execute(&pool)
            .await
            .unwrap();
        let service_id: i64 =
            sqlx::query_scalar("SELECT id FROM service WHERE name = 'live-svc' LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        sqlx::query(
            r#"
            INSERT INTO stream (src_ip, src_port, dst_ip, dst_port, protocol, active, service_id, agent_id)
            VALUES ('10.10.0.5', 40000, '10.10.0.9', 8080, 'TCP', FALSE, $1, 'vulnbox1')
            "#,
        )
        .bind(service_id)
        .execute(&pool)
        .await
        .unwrap();
        let stream_id: i64 = sqlx::query_scalar(
            "SELECT id FROM stream WHERE agent_id = 'vulnbox1' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(web::scope("/api").configure(config)),
        )
        .await;
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp =
            actix_web::test::call_service(&app, get("/api/mcp/streams?agent_id=vulnbox1&limit=20"))
                .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "agent_id filter: {}", body["error"]);
        let rows = body.as_array().expect("streams is an array");
        assert_eq!(rows.len(), 1, "agent_id=vulnbox1 matches exactly one row");
        assert_eq!(rows[0]["service_name"], "live-svc");

        let resp = actix_web::test::call_service(&app, get("/api/mcp/streams?protocol=TCP")).await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "protocol filter: {}", body["error"]);

        let resp = actix_web::test::call_service(&app, get("/api/mcp/streams?favorite=true")).await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "favorite filter: {}", body["error"]);
        assert_eq!(
            body.as_array().expect("streams is an array").len(),
            0,
            "no favorite rows exist"
        );

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/related-streams?stream_id={}", stream_id)),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "related-streams: {}", body["error"]);
        assert_eq!(body["streams"], json!([]), "no related streams exist");

        for path in [
            "/api/mcp/stream/999999999/messages",
            "/api/mcp/stream/999999999/tags",
            "/api/mcp/stream/999999999/jev-verdicts",
        ] {
            let resp = actix_web::test::call_service(&app, get(path)).await;
            assert_eq!(
                resp.status(),
                404,
                "{} must 404 for an unknown stream",
                path
            );
        }
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn mcp_services_group_ids_by_name() {
        let url = std::env::var("MCP_TEST_DATABASE_URL").expect("MCP_TEST_DATABASE_URL is not set");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .expect("connect to the scratch database");

        sqlx::query(
            "INSERT INTO app_settings (key, value) VALUES ('mcp_service_token', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(crate::api::soc::bearer::token_hash(
            "live-test-service-token",
        ))
        .execute(&pool)
        .await
        .unwrap();

        // A re-run against the same scratch database starts with the
        // previous run's rows still present; remove them first.
        sqlx::query(
            "DELETE FROM stream WHERE service_id IN \
             (SELECT id FROM service WHERE name IN ('dup', 'solo'))",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM service WHERE name IN ('dup', 'solo')")
            .execute(&pool)
            .await
            .unwrap();

        for (name, port) in [("dup", 80), ("dup", 443), ("solo", 8080)] {
            sqlx::query("INSERT INTO service (name, port, protocol) VALUES ($1, $2, 'TCP')")
                .bind(name)
                .bind(port)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            r#"
            INSERT INTO stream (src_ip, src_port, dst_ip, dst_port, protocol, active, service_id, agent_id)
            SELECT '10.10.0.6', 40001, '10.10.0.9', s.port, 'TCP', FALSE, s.id, 'vulnbox2'
            FROM service s WHERE s.name IN ('dup', 'solo')
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(web::scope("/api").configure(config)),
        )
        .await;
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp = actix_web::test::call_service(&app, get("/api/mcp/services")).await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "services list: {}", body["error"]);
        let rows = body.as_array().expect("services is an array");
        assert_eq!(rows[0]["name"], "dup", "grouped rows are ordered by name");
        let ids: Vec<i64> = rows[0]["ids"]
            .as_array()
            .expect("ids is an array")
            .iter()
            .map(|v| v.as_i64().expect("id is an integer"))
            .collect();
        assert_eq!(ids.len(), 2, "dup has one id per port row");
        assert!(ids[0] < ids[1], "ids are in ascending order");
        let ports: Vec<i64> = rows[0]["ports"]
            .as_array()
            .expect("ports is an array")
            .iter()
            .map(|v| v.as_i64().expect("port is an integer"))
            .collect();
        assert_eq!(ports, vec![80, 443], "ports follow the id order");
        let solo = rows
            .iter()
            .find(|r| r["name"] == "solo")
            .expect("solo is listed");
        assert_eq!(solo["ports"], json!([8080]));

        let resp =
            actix_web::test::call_service(&app, get("/api/mcp/streams?service_name=solo")).await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "service_name filter: {}", body["error"]);
        let rows = body.as_array().expect("streams is an array");
        assert_eq!(rows.len(), 1, "service_name=solo matches one stream");
        assert_eq!(rows[0]["service_name"], "solo");
    }

    #[actix_web::test]
    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    async fn mcp_stream_tags_return_count_and_first_packet() {
        let url = std::env::var("MCP_TEST_DATABASE_URL").expect("MCP_TEST_DATABASE_URL is not set");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .expect("connect to the scratch database");

        sqlx::query(
            "INSERT INTO app_settings (key, value) VALUES ('mcp_service_token', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(crate::api::soc::bearer::token_hash(
            "live-test-service-token",
        ))
        .execute(&pool)
        .await
        .unwrap();

        // A re-run against the same scratch database starts with the
        // previous run's rows still present; remove them first.
        sqlx::query("DELETE FROM stream_tag WHERE tag_name = 'flag_a'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM stream WHERE agent_id = 'vulnbox3'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM tag_name WHERE name = 'flag_a'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM service WHERE name = 'live-flag-svc'")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query(
            "INSERT INTO service (name, port, protocol) VALUES ('live-flag-svc', 8080, 'TCP')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let service_id: i64 =
            sqlx::query_scalar("SELECT id FROM service WHERE name = 'live-flag-svc' LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        sqlx::query(
            r#"
            INSERT INTO stream (src_ip, src_port, dst_ip, dst_port, protocol, active, service_id, agent_id)
            VALUES ('10.10.0.7', 40002, '10.10.0.9', 8080, 'TCP', FALSE, $1, 'vulnbox3')
            "#,
        )
        .bind(service_id)
        .execute(&pool)
        .await
        .unwrap();
        let stream_id: i64 = sqlx::query_scalar(
            "SELECT id FROM stream WHERE agent_id = 'vulnbox3' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            INSERT INTO tag_name (name, template_type, template, direction, action)
            VALUES ('flag_a', 'substr', 'flag_a', 'in', 'flag')
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            INSERT INTO stream_tag (stream_id, tag_name, count, first_packet_id, last_seen, in_count, out_count)
            VALUES ($1, 'flag_a', 7, 42, 0, 7, 0)
            "#,
        )
        .bind(stream_id)
        .execute(&pool)
        .await
        .unwrap();

        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(
                    crate::api::packet::packet_service::PacketService::new_from_pgpool(
                        pool.clone(),
                    ),
                ))
                .app_data(web::Data::new(
                    crate::api::stream::stream_service::StreamService::new_from_pgpool(
                        pool.clone(),
                    ),
                ))
                .app_data(web::Data::new(std::sync::Arc::new(
                    crate::health::HealthMonitor::new(1000, 5000),
                )))
                .service(
                    web::scope("/api")
                        .configure(config)
                        .configure(crate::api::stream::stream_config),
                )
                .service(web::resource("/__test_login").route(web::get().to(
                    |req: HttpRequest| async move {
                        actix_identity::Identity::login(&req.extensions(), "test-operator".into())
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
        .await;
        let get = |uri: &str| {
            actix_web::test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", "Bearer live-test-service-token"))
                .to_request()
        };

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/stream/{}/tags", stream_id)),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "mcp tags: {}", body["error"]);
        let tag = body
            .as_array()
            .expect("tags is an array")
            .iter()
            .find(|t| t["name"] == "flag_a")
            .expect("flag_a is listed")
            .clone();
        assert_eq!(tag["count"], 7, "count comes from stream_tag.count");
        assert_eq!(tag["direction"], "in");
        assert_eq!(tag["first_packet_id"], 42);

        let resp = actix_web::test::call_service(
            &app,
            get(&format!("/api/mcp/stream/{}/summary", stream_id)),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "summary: {}", body["error"]);
        let tag = body["tags"]
            .as_array()
            .expect("tags is an array")
            .iter()
            .find(|t| t["name"] == "flag_a")
            .expect("flag_a is listed")
            .clone();
        assert_eq!(tag["count"], 7, "the summary carries the same counts");
        assert_eq!(tag["direction"], "in");
        assert_eq!(tag["first_packet_id"], 42);
        assert_eq!(body["stream"]["direction"], "in");

        let resp = actix_web::test::call_service(
            &app,
            actix_web::test::TestRequest::get()
                .uri("/__test_login")
                .to_request(),
        )
        .await;
        let cookie = resp
            .response()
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
            .join("; ");
        assert!(
            !cookie.is_empty(),
            "the login route issues a session cookie"
        );

        let resp = actix_web::test::call_service(
            &app,
            actix_web::test::TestRequest::get()
                .uri("/api/stream?limit=10")
                .insert_header(("Cookie", cookie.as_str()))
                .to_request(),
        )
        .await;
        let status = resp.status();
        let body: serde_json::Value = actix_web::test::read_body_json(resp).await;
        assert_eq!(status, 200, "streams list: {}", body["error"]);
        let row = body
            .as_array()
            .expect("streams is an array")
            .iter()
            .find(|r| r["id"] == stream_id)
            .expect("the test stream is listed")
            .clone();
        let stat = row["tag_stats"]
            .as_array()
            .expect("tag_stats is an array")
            .iter()
            .find(|t| t["name"] == "flag_a")
            .expect("flag_a has a tag_stat")
            .clone();
        assert_eq!(stat["count"], 7);
        assert_eq!(stat["direction"], "in");
        assert_eq!(stat["first_packet_id"], 42);
        assert_eq!(row["direction"], "in");
    }
}
