use sqlx::{Error, PgPool};

use super::l7_dto::{GrpcMessageHit, HeaderMatchMode, HttpMessage, HttpMessageHit};

pub struct L7Repository {
    pgpool: PgPool,
}

impl L7Repository {
    pub fn new(pgpool: PgPool) -> Self {
        Self { pgpool }
    }

    /// HTTP messages of a stream from live AND saved storage, deduplicated
    /// by original id, preserving the (timestamp, id) ordering.
    pub async fn get_messages_by_stream(&self, stream_id: i64) -> Result<Vec<HttpMessage>, Error> {
        sqlx::query_as::<_, HttpMessage>(
            r#"
            SELECT id, stream_id, packet_id, is_request, method, path, status_code,
                    http_version, content_type, content_length, body_offset, body_length,
                    header_set_id, timestamp
            FROM (
                SELECT DISTINCT ON (id) id, stream_id, packet_id, is_request, method, path,
                       status_code, http_version, content_type, content_length, body_offset,
                       body_length, header_set_id, timestamp
                FROM (
                    SELECT id, stream_id, packet_id, is_request, method, path, status_code,
                           http_version, content_type, content_length, body_offset, body_length,
                           header_set_id, timestamp, 0 AS src
                    FROM http_message WHERE stream_id = $1
                    UNION ALL
                    SELECT id, stream_id, packet_id, is_request, method, path, status_code,
                           http_version, content_type, content_length, body_offset, body_length,
                           header_set_id, timestamp, 1 AS src
                    FROM saved_http_message WHERE stream_id = $1
                ) u
                ORDER BY id, src
            ) d
            ORDER BY timestamp ASC, id ASC
            "#,
        )
        .bind(stream_id)
        .fetch_all(&self.pgpool)
        .await
    }

    pub async fn get_message_by_id(&self, id: i64) -> Result<HttpMessage, Error> {
        sqlx::query_as::<_, HttpMessage>(
            r#"
            SELECT id, stream_id, packet_id, is_request, method, path, status_code,
                    http_version, content_type, content_length, body_offset, body_length,
                    header_set_id, timestamp
            FROM (
                SELECT DISTINCT ON (id) id, stream_id, packet_id, is_request, method, path,
                       status_code, http_version, content_type, content_length, body_offset,
                       body_length, header_set_id, timestamp
                FROM (
                    SELECT id, stream_id, packet_id, is_request, method, path, status_code,
                           http_version, content_type, content_length, body_offset, body_length,
                           header_set_id, timestamp, 0 AS src
                    FROM http_message WHERE id = $1
                    UNION ALL
                    SELECT id, stream_id, packet_id, is_request, method, path, status_code,
                           http_version, content_type, content_length, body_offset, body_length,
                           header_set_id, timestamp, 1 AS src
                    FROM saved_http_message WHERE id = $1
                ) u
                ORDER BY id, src
            ) d
            "#,
        )
        .bind(id)
        .fetch_one(&self.pgpool)
        .await
    }

    /// Get headers JSONB from header_set by message's header_set_id
    /// (message looked up across live and saved storage).
    pub async fn get_headers_by_message(
        &self,
        message_id: i64,
    ) -> Result<serde_json::Value, Error> {
        let result = sqlx::query_scalar::<_, serde_json::Value>(
            r#"
            SELECT hs.headers
            FROM (
                SELECT header_set_id FROM http_message WHERE id = $1
                UNION ALL
                SELECT header_set_id FROM saved_http_message WHERE id = $1
            ) m
            JOIN header_set hs ON hs.id = m.header_set_id
            LIMIT 1
            "#,
        )
        .bind(message_id)
        .fetch_optional(&self.pgpool)
        .await?;

        Ok(result.unwrap_or(serde_json::json!({})))
    }

    /// Search streams by header name/value using JSONB.
    ///
    /// Header-name matching is ASCII case-INSENSITIVE for every caller
    /// (behavior fix: stored keys keep the original casing from the wire,
    /// so an exact-key lookup silently missed requests whose header came
    /// in as `user-agent`). Value comparison is exact and case-sensitive
    /// except in the legacy `Auto` mode, which keeps the Cookie-style
    /// partial matching (substring LIKE) that existing callers rely on.
    ///
    /// Reads live AND saved storage (starred messages survive cleanup and
    /// must stay searchable), deduplicated via UNION, and can be scoped to
    /// one service and/or one capturing agent. Bounded: LIMIT applies to
    /// distinct stream ids ordered by recency (id DESC); no unbounded
    /// fallback exists.
    pub async fn search_streams_by_header(
        &self,
        name: &str,
        value: Option<&str>,
        limit: i64,
        service_id: Option<i64>,
        agent_id: Option<&str>,
        match_mode: HeaderMatchMode,
    ) -> Result<Vec<i64>, Error> {
        // Param order: $1 name, $2 value/pattern (when set), then scope,
        // then limit; the same predicate text repeats on both branches.
        let mut param_idx: usize = 1;
        let name_param = param_idx;
        param_idx += 1;

        let use_like = match_mode == HeaderMatchMode::Auto
            && value
                .map(|val| name.eq_ignore_ascii_case("Cookie") || val.contains('='))
                .unwrap_or(false);

        let header_predicate = match value {
            Some(_) if use_like => {
                let p = param_idx;
                param_idx += 1;
                format!(
                    "EXISTS (SELECT 1 FROM jsonb_each_text(hs.headers) e \
                     WHERE lower(e.key) = lower(${name_param}) AND e.value LIKE ${p})"
                )
            }
            Some(_) => {
                let p = param_idx;
                param_idx += 1;
                format!(
                    "EXISTS (SELECT 1 FROM jsonb_each_text(hs.headers) e \
                     WHERE lower(e.key) = lower(${name_param}) AND e.value = ${p})"
                )
            }
            None => format!(
                "EXISTS (SELECT 1 FROM jsonb_each_text(hs.headers) e \
                 WHERE lower(e.key) = lower(${name_param}))"
            ),
        };

        let service_param = param_idx;
        param_idx += 1;
        let agent_param = param_idx;
        param_idx += 1;
        let limit_param = param_idx;

        // Scope filters are nullable: absent filters are no-ops, never an
        // empty result.
        let scope_predicate = format!(
            " AND (${service_param}::bigint IS NULL OR s.service_id = ${service_param}::bigint) \
             AND (${agent_param}::varchar IS NULL OR s.agent_id = ${agent_param}::varchar)"
        );

        let branch = |table: &str| -> String {
            format!(
                "SELECT m.stream_id \
                 FROM {table} m \
                 JOIN header_set hs ON hs.id = m.header_set_id \
                 JOIN stream s ON s.id = m.stream_id \
                 WHERE {header_predicate} {scope_predicate}"
            )
        };

        let mut sql = String::from("SELECT stream_id FROM ( ");
        sql.push_str(&branch("http_message"));
        sql.push_str(" UNION ");
        sql.push_str(&branch("saved_http_message"));
        sql.push_str(&format!(
            " ) u ORDER BY u.stream_id DESC LIMIT ${limit_param}"
        ));

        let mut query = sqlx::query_scalar::<_, i64>(&sql).bind(name);
        if let Some(val) = value {
            if use_like {
                query = query.bind(format!("%{}%", val));
            } else {
                query = query.bind(val);
            }
        }
        query = query.bind(service_id).bind(agent_id).bind(limit);
        query.fetch_all(&self.pgpool).await
    }

    /// Message-level HTTP search for the bounded route family: header
    /// presence (ascii case-insensitive), path substring, exact status
    /// code or status class, one monitored service by name, a bounded
    /// window, newest first. Parameters bind in the fixed order window,
    /// header, path, status, status_class, service, limit. The window
    /// is wire-unit milliseconds, bound in the column's epoch seconds;
    /// the answer's timestamp is milliseconds again. The analyzer writes
    /// http_message.timestamp from the packet's capture second, so the
    /// packets join on (id, timestamp) is a PK probe and yields the
    /// wire direction.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_http_messages(
        &self,
        header: Option<&str>,
        path: Option<&str>,
        status: Option<i16>,
        status_class: Option<i16>,
        service_name: Option<&str>,
        start: i64,
        end: i64,
        limit: i64,
    ) -> Result<(Vec<HttpMessageHit>, i64), Error> {
        let mut sql = String::from(
            r#"
            SELECT m.id AS message_id, m.stream_id, m.packet_id, m.timestamp * 1000 AS timestamp,
                   m.is_request, m.method, m.path, m.status_code, p.direction,
                   COUNT(*) OVER() AS hits
            FROM http_message m
            JOIN stream s ON s.id = m.stream_id
            JOIN service sv ON sv.id = s.service_id
            LEFT JOIN packets p ON p.id = m.packet_id AND p.timestamp = m.timestamp
            WHERE m.timestamp >= $1 AND m.timestamp < $2
            "#,
        );
        let mut n = 3;
        for (cond, present) in [
            (
                " AND EXISTS (SELECT 1 FROM header_set hs \
                 WHERE hs.id = m.header_set_id AND EXISTS (\
                 SELECT 1 FROM jsonb_each_text(hs.headers) e \
                 WHERE lower(e.key) = lower({n})))",
                header.is_some(),
            ),
            (" AND m.path ILIKE {n}", path.is_some()),
            (" AND m.status_code = {n}::smallint", status.is_some()),
            (
                " AND m.status_code BETWEEN {n}::smallint * 100 AND {n}::smallint * 100 + 99",
                status_class.is_some(),
            ),
            (" AND sv.name = {n}::text", service_name.is_some()),
        ] {
            if present {
                sql.push_str(&cond.replace("{n}", &format!("${}", n)));
                n += 1;
            }
        }
        sql.push_str(&format!(
            " ORDER BY m.timestamp DESC, m.id DESC LIMIT ${}",
            n
        ));

        let mut query = sqlx::query_as::<_, HttpMessageHit>(&sql)
            .bind(start / 1000)
            .bind(end / 1000);
        if let Some(v) = header {
            query = query.bind(v);
        }
        if let Some(v) = path {
            query = query.bind(v);
        }
        if let Some(v) = status {
            query = query.bind(v);
        }
        if let Some(v) = status_class {
            query = query.bind(v);
        }
        if let Some(v) = service_name {
            query = query.bind(v);
        }
        let rows = query.bind(limit).fetch_all(&self.pgpool).await?;
        let hits = rows.first().map(|r| r.hits).unwrap_or(0);
        Ok((rows, hits))
    }

    /// Headers and a bounded payload prefix for known HTTP messages, so a
    /// search answer can carry an excerpt without a call per hit.
    pub async fn http_excerpts(
        &self,
        ids: &[i64],
    ) -> Result<Vec<crate::api::l7::l7_dto::HttpExcerptRow>, Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        sqlx::query_as::<_, crate::api::l7::l7_dto::HttpExcerptRow>(
            r#"
            SELECT m.id, hs.headers, m.body_offset, m.body_length,
                   substring(p.packet_data from 1 for 8192) AS data
            FROM http_message m
            LEFT JOIN header_set hs ON hs.id = m.header_set_id
            LEFT JOIN packets p ON p.id = m.packet_id AND p.timestamp = m.timestamp
            WHERE m.id = ANY($1)
            "#,
        )
        .bind(ids)
        .fetch_all(&self.pgpool)
        .await
    }

    /// Decoded body start for known gRPC messages.
    pub async fn grpc_bodies(&self, ids: &[i64]) -> Result<Vec<(i64, Option<String>)>, Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        sqlx::query_as::<_, (i64, Option<String>)>(
            r#"
            SELECT g.id, left(b.decoded_json, $2)
            FROM grpc_message g
            LEFT JOIN grpc_body_set b ON b.id = g.body_set_id
            WHERE g.id = ANY($1)
            "#,
        )
        .bind(ids)
        .bind(crate::api::l7::EXCERPT_BODY_CHARS as i32)
        .fetch_all(&self.pgpool)
        .await
    }

    /// The gRPC twin: method-name substring or a substring over the
    /// decoded body JSON, same window and service scoping, same units
    /// as the HTTP search.
    pub async fn search_grpc_messages(
        &self,
        method: Option<&str>,
        message: Option<&str>,
        service_name: Option<&str>,
        start: i64,
        end: i64,
        limit: i64,
    ) -> Result<(Vec<GrpcMessageHit>, i64), Error> {
        let mut sql = String::from(
            r#"
            SELECT g.id AS message_id, g.stream_id, g.http_message_id,
                   g.timestamp * 1000 AS timestamp,
                   g.is_request, g.service_name AS grpc_service, g.method_name AS method,
                   COUNT(*) OVER() AS hits
            FROM grpc_message g
            JOIN stream s ON s.id = g.stream_id
            JOIN service sv ON sv.id = s.service_id
            WHERE g.timestamp >= $1 AND g.timestamp < $2
            "#,
        );
        let mut n = 3;
        for (cond, present) in [
            (" AND g.method_name ILIKE {n}", method.is_some()),
            (
                " AND EXISTS (SELECT 1 FROM grpc_body_set b \
                 WHERE b.id = g.body_set_id AND b.decoded_json ILIKE {n})",
                message.is_some(),
            ),
            (" AND sv.name = {n}::text", service_name.is_some()),
        ] {
            if present {
                sql.push_str(&cond.replace("{n}", &format!("${}", n)));
                n += 1;
            }
        }
        sql.push_str(&format!(
            " ORDER BY g.timestamp DESC, g.id DESC LIMIT ${}",
            n
        ));

        let mut query = sqlx::query_as::<_, GrpcMessageHit>(&sql)
            .bind(start / 1000)
            .bind(end / 1000);
        if let Some(v) = method {
            query = query.bind(v);
        }
        if let Some(v) = message {
            query = query.bind(v);
        }
        if let Some(v) = service_name {
            query = query.bind(v);
        }
        let rows = query.bind(limit).fetch_all(&self.pgpool).await?;
        let hits = rows.first().map(|r| r.hits).unwrap_or(0);
        Ok((rows, hits))
    }

    /// Search streams by IP address
    pub async fn search_streams_by_ip(&self, ip: &str, limit: i64) -> Result<Vec<i64>, Error> {
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM stream
             WHERE src_ip::text = $1 OR dst_ip::text = $1
             ORDER BY id DESC
             LIMIT $2",
        )
        .bind(ip)
        .bind(limit)
        .fetch_all(&self.pgpool)
        .await
    }

    /// Search streams by HTTP path (supports prefix match with LIKE)
    pub async fn search_streams_by_path(&self, path: &str, limit: i64) -> Result<Vec<i64>, Error> {
        // Use LIKE if path contains %, otherwise exact or prefix match
        let pattern = if path.contains('%') {
            path.to_string()
        } else {
            format!("{}%", path) // prefix match by default
        };
        sqlx::query_scalar::<_, i64>(
            "SELECT DISTINCT stream_id
             FROM http_message
             WHERE path LIKE $1
             ORDER BY stream_id DESC
             LIMIT $2",
        )
        .bind(&pattern)
        .bind(limit)
        .fetch_all(&self.pgpool)
        .await
    }

    /// AND-intersect several header filters. `_path` and `_ip` are
    /// pseudo-filters and ignore the service/agent scope; real header
    /// filters honor it.
    pub async fn search_streams_by_headers(
        &self,
        filters: &[(String, Option<String>)],
        limit: i64,
        service_id: Option<i64>,
        agent_id: Option<&str>,
        match_mode: HeaderMatchMode,
    ) -> Result<Vec<i64>, Error> {
        if filters.is_empty() {
            return Ok(vec![]);
        }

        let mut result: Option<Vec<i64>> = None;

        for (name, value) in filters {
            let ids = if name == "_path" {
                self.search_streams_by_path(value.as_deref().unwrap_or(""), limit)
                    .await?
            } else if name == "_ip" {
                self.search_streams_by_ip(value.as_deref().unwrap_or(""), limit)
                    .await?
            } else {
                self.search_streams_by_header(
                    name,
                    value.as_deref(),
                    limit,
                    service_id,
                    agent_id,
                    match_mode,
                )
                .await?
            };

            result = Some(match result {
                None => ids,
                Some(prev) => {
                    let ids_set: std::collections::HashSet<i64> = ids.into_iter().collect();
                    prev.into_iter().filter(|id| ids_set.contains(id)).collect()
                }
            });
        }

        Ok(result.unwrap_or_default())
    }

    // gRPC

    /// gRPC messages of a stream from live AND saved storage, deduplicated
    /// by original id, preserving the (timestamp, id) ordering. Body sets
    /// stay shared; packet_id comes from the http_message parent (live or
    /// saved twin of it).
    pub async fn get_grpc_messages_by_stream(
        &self,
        stream_id: i64,
    ) -> Result<Vec<super::l7_dto::GrpcMessage>, Error> {
        sqlx::query_as::<_, super::l7_dto::GrpcMessage>(
            r#"
            SELECT id, stream_id, http_message_id, service_name, method_name,
                    is_request, body_set_id, timestamp,
                    COALESCE(decoded_json, '{}') as decoded_json,
                    packet_id
            FROM (
                SELECT DISTINCT ON (id) id, stream_id, http_message_id, service_name,
                       method_name, is_request, body_set_id, timestamp,
                       decoded_json, packet_id
                FROM (
                    SELECT g.id, g.stream_id, g.http_message_id, g.service_name, g.method_name,
                           g.is_request, g.body_set_id, g.timestamp,
                           COALESCE(b.decoded_json, '{}') as decoded_json,
                           hm.packet_id, 0 AS src
                    FROM grpc_message g
                    LEFT JOIN grpc_body_set b ON b.id = g.body_set_id
                    LEFT JOIN http_message hm ON hm.id = g.http_message_id
                        AND hm.timestamp = g.timestamp
                    WHERE g.stream_id = $1
                    UNION ALL
                    SELECT g.id, g.stream_id, g.http_message_id, g.service_name, g.method_name,
                           g.is_request, g.body_set_id, g.timestamp,
                           COALESCE(b.decoded_json, '{}') as decoded_json,
                           shm.packet_id, 1 AS src
                    FROM saved_grpc_message g
                    LEFT JOIN grpc_body_set b ON b.id = g.body_set_id
                    LEFT JOIN saved_http_message shm ON shm.id = g.http_message_id
                        AND shm.timestamp = g.timestamp
                    WHERE g.stream_id = $1
                ) u
                ORDER BY id, src
            ) d
            ORDER BY timestamp ASC, id ASC
            "#,
        )
        .bind(stream_id)
        .fetch_all(&self.pgpool)
        .await
    }
}
