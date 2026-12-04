use crate::api::tag::tag_dto::{
    FilterSource, FilterSourceState, SOURCE_STATUS_PENDING, SourcePattern, Tag, TagName,
    TagNameCreate,
};
use ipnetwork::IpNetwork;
use sqlx::PgPool;

/// Row shape of tag_name. The password column is projected to a boolean:
/// its value never leaves the database through a read path.
#[derive(sqlx::FromRow)]
struct TagNameRow {
    id: i64,
    name: String,
    color: i16,
    template_type: String,
    template: String,
    direction: String,
    special_type: Option<String>,
    action: String,
    enabled: bool,
    ip_network: Option<IpNetwork>,
    ip_endpoint: Option<String>,
    expression_source: Option<String>,
    service_targets_global: bool,
    agent_targets_global: bool,
    threshold_count: Option<i32>,
    threshold_window_secs: Option<i32>,
    threshold_group_by: Option<String>,
    threshold_cooldown_secs: Option<i32>,
    threshold_block_secs: Option<i32>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    revision: i64,
    source_url: Option<String>,
    source_interval_secs: Option<i32>,
    source_auth_user: Option<String>,
    source_auth_password_set: Option<bool>,
    source_status: Option<String>,
    source_version: Option<i64>,
    source_generated_at: Option<chrono::DateTime<chrono::Utc>>,
    source_last_ok_at: Option<chrono::DateTime<chrono::Utc>>,
    source_last_attempt_at: Option<chrono::DateTime<chrono::Utc>>,
    source_last_error: Option<String>,
    source_pattern_count: Option<i32>,
    source_parent_id: Option<i64>,
}

impl TagNameRow {
    fn into_dto(self, service_ids: Vec<i64>, agent_ids: Vec<String>) -> TagName {
        let source = if self.template_type == "url" {
            self.source_url.as_ref().map(|url| FilterSourceState {
                source: FilterSource {
                    url: url.clone(),
                    interval_secs: self.source_interval_secs.unwrap_or_default(),
                    auth_user: self.source_auth_user.clone(),
                    auth_password_set: self.source_auth_password_set.unwrap_or(false),
                },
                status: self
                    .source_status
                    .clone()
                    .unwrap_or_else(|| SOURCE_STATUS_PENDING.to_string()),
                version: self.source_version,
                generated_at: self.source_generated_at,
                last_ok_at: self.source_last_ok_at,
                last_attempt_at: self.source_last_attempt_at,
                last_error: self.source_last_error,
                pattern_count: self.source_pattern_count.unwrap_or_default(),
            })
        } else {
            None
        };
        TagName {
            id: self.id,
            name: self.name,
            color: self.color,
            template_type: self.template_type,
            template: self.template,
            direction: self.direction,
            special_type: self.special_type,
            action: self.action,
            enabled: self.enabled,
            ip_network: self.ip_network.map(|n| n.to_string()),
            ip_endpoint: self.ip_endpoint,
            expression_source: self.expression_source,
            service_targets_global: self.service_targets_global,
            agent_targets_global: self.agent_targets_global,
            service_ids,
            agent_ids,
            threshold_count: self.threshold_count,
            threshold_window_secs: self.threshold_window_secs,
            threshold_group_by: self.threshold_group_by,
            threshold_cooldown_secs: self.threshold_cooldown_secs,
            threshold_block_secs: self.threshold_block_secs,
            expires_at: self.expires_at,
            revision: self.revision,
            source,
            source_parent_id: self.source_parent_id,
            source_patterns: Vec::new(),
        }
    }
}

/// Result of an update: the filter, the pattern rows whose definition
/// followed it and the pattern rows that were removed.
pub struct TagUpdate {
    pub tag: TagName,
    pub children: Vec<TagName>,
    pub removed_children: Vec<i64>,
}

/// What an update does to the stored password of a URL-sourced filter.
pub enum PasswordChange {
    Keep,
    Remove,
    Set(String),
}

pub struct TagRepository {
    pool: PgPool,
}

// color is nullable in the schema; a row written by hand must not take
// the whole filter list down.
const ROW_COLUMNS: &str = "id, name, COALESCE(color, 0::smallint) AS color, template_type, template, direction, \
     special_type, action, enabled, ip_network, ip_endpoint, expression_source, service_targets_global, agent_targets_global, \
     threshold_count, threshold_window_secs, threshold_group_by, threshold_cooldown_secs, \
     threshold_block_secs, expires_at, revision, \
     source_url, source_interval_secs, source_auth_user, \
     (source_auth_password IS NOT NULL AND source_auth_password <> '') AS source_auth_password_set, \
     source_status, source_version, source_generated_at, source_last_ok_at, source_last_attempt_at, \
     source_last_error, source_pattern_count, source_parent_id";

const INSERT_COLUMNS: &str = "(name, color, template_type, template, direction, action, \
     enabled, ip_network, ip_endpoint, expression_source, service_targets_global, \
     agent_targets_global, threshold_count, threshold_window_secs, threshold_group_by, \
     threshold_cooldown_secs, threshold_block_secs, expires_at, revision, \
     source_url, source_interval_secs, source_auth_user, source_auth_password, source_status, \
     source_pattern_count)";

impl TagRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn targets_for(
        pool: &PgPool,
        ids: &[i64],
    ) -> Result<(Vec<(i64, i64)>, Vec<(i64, String)>), sqlx::Error> {
        if ids.is_empty() {
            return Ok((vec![], vec![]));
        }
        let services = sqlx::query_as::<_, (i64, i64)>(
            "SELECT filter_id, service_id FROM filter_service_target WHERE filter_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(pool)
        .await?;
        let agents = sqlx::query_as::<_, (i64, String)>(
            "SELECT filter_id, agent_id FROM filter_agent_target WHERE filter_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(pool)
        .await?;
        Ok((services, agents))
    }

    fn assemble(
        rows: Vec<TagNameRow>,
        service_pairs: Vec<(i64, i64)>,
        agent_pairs: Vec<(i64, String)>,
    ) -> Vec<TagName> {
        rows.into_iter()
            .map(|row| {
                let id = row.id;
                let service_ids = service_pairs
                    .iter()
                    .filter(|(f, _)| *f == id)
                    .map(|(_, s)| *s)
                    .collect();
                let agent_ids = agent_pairs
                    .iter()
                    .filter(|(f, _)| *f == id)
                    .map(|(_, a)| a.clone())
                    .collect();
                row.into_dto(service_ids, agent_ids)
            })
            .collect()
    }

    pub async fn fetch_by_ids(&self, ids: &[i64]) -> Result<Vec<TagName>, sqlx::Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as::<_, TagNameRow>(&format!(
            "SELECT {} FROM tag_name WHERE id = ANY($1) ORDER BY id",
            ROW_COLUMNS
        ))
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        let (services, agents) = Self::targets_for(&self.pool, ids).await?;
        Ok(Self::assemble(rows, services, agents))
    }

    /// Insert the tag_name row and its explicit targets in one transaction
    /// with the control-plane revision bump, returning the stored filter.
    /// Commit happens here; publication is the caller's job.
    pub async fn create_tag_name(
        &self,
        tag_name: TagNameCreate,
        action: String,
        ip_network: Option<IpNetwork>,
        password: Option<String>,
    ) -> Result<TagName, sqlx::Error> {
        let is_url = tag_name.template_type == "url";
        let mut tx = self.pool.begin().await?;
        let revision =
            crate::api::agent::agent_config::ControlPlane::bump_revision(&mut tx).await?;
        let row = sqlx::query_as::<_, TagNameRow>(&format!(
            "INSERT INTO tag_name {} VALUES \
             ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, \
              $19, $20, $21, $22, $23, $24, $25) RETURNING {}",
            INSERT_COLUMNS, ROW_COLUMNS
        ))
        .bind(&tag_name.name)
        .bind(tag_name.color)
        .bind(&tag_name.template_type)
        .bind(&tag_name.template)
        .bind(&tag_name.direction)
        .bind(&action)
        .bind(tag_name.enabled)
        .bind(ip_network)
        .bind(tag_name.ip_endpoint.clone())
        .bind(tag_name.expression_source.clone())
        .bind(tag_name.service_targets_global)
        .bind(tag_name.agent_targets_global)
        .bind(tag_name.threshold_count)
        .bind(tag_name.threshold_window_secs)
        .bind(tag_name.threshold_group_by.clone())
        .bind(tag_name.threshold_cooldown_secs)
        .bind(tag_name.threshold_block_secs)
        .bind(tag_name.expires_at)
        .bind(revision)
        .bind(tag_name.source_url.clone())
        .bind(tag_name.source_interval_secs)
        .bind(tag_name.source_auth_user.clone())
        .bind(password)
        .bind(if is_url {
            Some(SOURCE_STATUS_PENDING.to_string())
        } else {
            None
        })
        .bind(if is_url { Some(0i32) } else { None })
        .fetch_one(tx.as_mut())
        .await?;
        let id = row.id;
        insert_targets(
            tx.as_mut(),
            id,
            tag_name.service_targets_global,
            &tag_name.service_ids,
            tag_name.agent_targets_global,
            &tag_name.agent_ids,
        )
        .await?;
        tx.commit().await?;

        let (services, agents) = Self::targets_for(&self.pool, &[id]).await?;
        Ok(Self::assemble(vec![row], services, agents).remove(0))
    }

    pub async fn get_tags_by_packet_id(&self, packet_id: i64) -> Result<Vec<Tag>, sqlx::Error> {
        sqlx::query_as::<_, Tag>(
            "SELECT id, packet_id, tag_id, start_index, end_index
             FROM tag
             WHERE packet_id = $1",
        )
        .bind(packet_id)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn get_tag_name_by_id(&self, id: i64) -> Result<TagName, sqlx::Error> {
        let row = sqlx::query_as::<_, TagNameRow>(&format!(
            "SELECT {} FROM tag_name WHERE id = $1",
            ROW_COLUMNS
        ))
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        let is_url = row.template_type == "url";
        let (services, agents) = Self::targets_for(&self.pool, &[id]).await?;
        let mut tag = Self::assemble(vec![row], services, agents).remove(0);
        if is_url {
            tag.source_patterns = self.list_source_patterns(id).await?;
        }
        Ok(tag)
    }

    /// Pattern rows of a URL-sourced filter, in id order.
    pub async fn list_source_patterns(
        &self,
        parent_id: i64,
    ) -> Result<Vec<SourcePattern>, sqlx::Error> {
        Ok(sqlx::query_as::<_, (i64, String, String, bool, i64)>(
            "SELECT id, template_type, template, enabled, revision FROM tag_name \
             WHERE source_parent_id = $1 ORDER BY id",
        )
        .bind(parent_id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(
            |(id, template_type, template, enabled, revision)| SourcePattern {
                id,
                template_type,
                template,
                enabled,
                revision,
            },
        )
        .collect())
    }

    /// Full replacement of the definition. The pattern rows of a
    /// URL-sourced filter follow it; a plain filter loses its pattern rows.
    pub async fn update_tag_name(
        &self,
        id: i64,
        tag_name: TagNameCreate,
        action: String,
        ip_network: Option<IpNetwork>,
        password: PasswordChange,
    ) -> Result<TagUpdate, sqlx::Error> {
        let was_url: bool =
            sqlx::query_scalar("SELECT template_type = 'url' FROM tag_name WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;

        let is_url = tag_name.template_type == "url";
        let mut tx = self.pool.begin().await?;
        let revision =
            crate::api::agent::agent_config::ControlPlane::bump_revision(&mut tx).await?;

        // The password and the source values are bound only when the
        // definition uses them, so later placeholders shift with them.
        let (password_set, bound_password): (String, Option<&str>) = match (&password, is_url) {
            (PasswordChange::Set(secret), true) => (
                ", source_auth_password = $20".to_string(),
                Some(secret.as_str()),
            ),
            (PasswordChange::Keep, true) => (String::new(), None),
            _ => (", source_auth_password = NULL".to_string(), None),
        };
        let offset = usize::from(bound_password.is_some());
        let source_set = if is_url {
            format!(
                ", source_url = {u}, source_interval_secs = {i}, source_auth_user = {a}, \
                 source_status = COALESCE(source_status, {s}), \
                 source_pattern_count = COALESCE(source_pattern_count, 0)",
                u = placeholder(20, offset),
                i = placeholder(21, offset),
                a = placeholder(22, offset),
                s = placeholder(23, offset),
            )
        } else {
            ", source_url = NULL, source_interval_secs = NULL, source_auth_user = NULL, \
             source_status = NULL, source_version = NULL, source_generated_at = NULL, \
             source_last_ok_at = NULL, source_last_attempt_at = NULL, source_last_error = NULL, \
             source_pattern_count = NULL"
                .to_string()
        };
        let sql = format!(
            "UPDATE tag_name SET name = $1, color = $2, template_type = $3, template = $4, \
             direction = $5, action = $6, enabled = $7, ip_network = $8, ip_endpoint = $9, \
             expression_source = $10, service_targets_global = $11, agent_targets_global = $12, \
             threshold_count = $13, threshold_window_secs = $14, threshold_group_by = $15, \
             threshold_cooldown_secs = $16, threshold_block_secs = $17, expires_at = $18, \
             revision = $19{}{} WHERE id = {} RETURNING {}",
            password_set,
            source_set,
            placeholder(20 + if is_url { 4 } else { 0 }, offset),
            ROW_COLUMNS
        );
        let mut query = sqlx::query_as::<_, TagNameRow>(&sql);
        query = query.bind(&tag_name.name);
        query = query.bind(tag_name.color);
        query = query.bind(&tag_name.template_type);
        query = query.bind(&tag_name.template);
        query = query.bind(&tag_name.direction);
        query = query.bind(&action);
        query = query.bind(tag_name.enabled);
        query = query.bind(ip_network);
        query = query.bind(tag_name.ip_endpoint.clone());
        query = query.bind(tag_name.expression_source.clone());
        query = query.bind(tag_name.service_targets_global);
        query = query.bind(tag_name.agent_targets_global);
        query = query.bind(tag_name.threshold_count);
        query = query.bind(tag_name.threshold_window_secs);
        query = query.bind(tag_name.threshold_group_by.clone());
        query = query.bind(tag_name.threshold_cooldown_secs);
        query = query.bind(tag_name.threshold_block_secs);
        query = query.bind(tag_name.expires_at);
        query = query.bind(revision);
        if let Some(secret) = bound_password {
            query = query.bind(secret);
        }
        if is_url {
            query = query
                .bind(tag_name.source_url.clone())
                .bind(tag_name.source_interval_secs)
                .bind(tag_name.source_auth_user.clone())
                .bind(SOURCE_STATUS_PENDING);
        }
        let row = query.bind(id).fetch_one(tx.as_mut()).await?;

        // Explicit targets are a complete replacement set: rewrite them.
        sqlx::query("DELETE FROM filter_service_target WHERE filter_id = $1")
            .bind(id)
            .execute(tx.as_mut())
            .await?;
        sqlx::query("DELETE FROM filter_agent_target WHERE filter_id = $1")
            .bind(id)
            .execute(tx.as_mut())
            .await?;
        insert_targets(
            tx.as_mut(),
            id,
            tag_name.service_targets_global,
            &tag_name.service_ids,
            tag_name.agent_targets_global,
            &tag_name.agent_ids,
        )
        .await?;

        let mut child_ids: Vec<i64> = Vec::new();
        let mut removed_children: Vec<i64> = Vec::new();
        if is_url {
            child_ids = rewrite_children(tx.as_mut(), id, &tag_name, &action, revision).await?;
        } else if was_url {
            removed_children =
                sqlx::query_scalar("DELETE FROM tag_name WHERE source_parent_id = $1 RETURNING id")
                    .bind(id)
                    .fetch_all(tx.as_mut())
                    .await?;
        }
        tx.commit().await?;

        let (services, agents) = Self::targets_for(&self.pool, &[id]).await?;
        let mut tag = Self::assemble(vec![row], services, agents).remove(0);
        let children = self.fetch_by_ids(&child_ids).await?;
        if is_url {
            tag.source_patterns = patterns_of(&children);
        }
        Ok(TagUpdate {
            tag,
            children,
            removed_children,
        })
    }

    pub async fn delete_tag(&self, id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM tag WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_tag_name(&self, id: i64) -> Result<i64, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        // Deleting a filter must also drop its unexpired active blocks (FK
        // cascade) and advance the revision so agents unban promptly via
        // the next snapshot; the pattern rows follow through the cascade.
        let revision =
            crate::api::agent::agent_config::ControlPlane::bump_revision(&mut tx).await?;
        sqlx::query("DELETE FROM tag_name WHERE id = $1")
            .bind(id)
            .execute(tx.as_mut())
            .await?;
        tx.commit().await?;
        Ok(revision)
    }

    /// Enable/disable toggle without rewriting the rest of the definition;
    /// bumps the revision so consumers converge. A URL-sourced filter
    /// carries its pattern rows along; they are returned for publication.
    pub async fn set_tag_name_enabled(
        &self,
        id: i64,
        enabled: bool,
    ) -> Result<(i64, Vec<TagName>), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let revision =
            crate::api::agent::agent_config::ControlPlane::bump_revision(&mut tx).await?;
        let updated: Vec<i64> = sqlx::query_scalar(
            "WITH moved AS (\
             UPDATE tag_name SET enabled = $2, revision = $3 WHERE id = $1 OR source_parent_id = $1 \
             RETURNING id) SELECT id FROM moved ORDER BY id",
        )
        .bind(id)
        .bind(enabled)
        .bind(revision)
        .fetch_all(tx.as_mut())
        .await?;
        tx.commit().await?;
        let children: Vec<i64> = updated.into_iter().filter(|&c| c != id).collect();
        let children = self.fetch_by_ids(&children).await?;
        Ok((revision, children))
    }

    pub async fn get_tags_by_stream_id(&self, stream_id: i64) -> Result<Vec<Tag>, sqlx::Error> {
        // Live + saved union deduplicated by original tag id (saved copies
        // exist while a starred stream is being archived or after its live
        // partition dropped).
        sqlx::query_as::<_, Tag>(
            r#"
            SELECT id, name, color, packet_id, tag_id, start_index, end_index
            FROM (
                SELECT DISTINCT ON (id) id, name, color, packet_id, tag_id, start_index, end_index
                FROM (
                    SELECT t.id, tn.name, tn.color, t.packet_id, t.tag_id, t.start_index, t.end_index, 0 AS src
                    FROM tag t
                    JOIN packets p ON t.packet_id = p.id
                    JOIN tag_name tn ON t.tag_id = tn.id
                    WHERE p.stream_id = $1
                    UNION ALL
                    SELECT st.id, tn.name, tn.color, st.packet_id, st.tag_id, st.start_index, st.end_index, 1 AS src
                    FROM saved_tag st
                    JOIN tag_name tn ON st.tag_id = tn.id
                    WHERE st.stream_id = $1
                ) u
                ORDER BY id, src
            ) d
            ORDER BY packet_id, id
            "#,
        )
        .bind(stream_id)
        .fetch_all(&self.pool)
        .await
    }

    /// Every filter. Pattern rows of a URL-sourced filter are folded into
    /// their parent, so a caller sees one entity per filter.
    pub async fn get_all_tag_names(&self) -> Result<Vec<TagName>, sqlx::Error> {
        let rows = sqlx::query_as::<_, TagNameRow>(&format!(
            "SELECT {} FROM tag_name WHERE source_parent_id IS NULL ORDER BY name, id",
            ROW_COLUMNS
        ))
        .fetch_all(&self.pool)
        .await?;
        let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
        let (services, agents) = Self::targets_for(&self.pool, &ids).await?;
        let patterns = sqlx::query_as::<_, (i64, i64, String, String, bool, i64)>(
            "SELECT source_parent_id, id, template_type, template, enabled, revision \
             FROM tag_name WHERE source_parent_id = ANY($1) ORDER BY source_parent_id, id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        let mut result = Self::assemble(rows, services, agents);
        for (parent, id, template_type, template, enabled, revision) in patterns {
            if let Some(tag) = result.iter_mut().find(|t| t.id == parent) {
                tag.source_patterns.push(SourcePattern {
                    id,
                    template_type,
                    template,
                    enabled,
                    revision,
                });
            }
        }
        Ok(result)
    }

    /// Every row the analyzers and agents evaluate. The url containers
    /// are left out: they match nothing.
    pub async fn get_all_tag_rows(&self) -> Result<Vec<TagName>, sqlx::Error> {
        let rows = sqlx::query_as::<_, TagNameRow>(&format!(
            "SELECT {} FROM tag_name WHERE template_type <> 'url' ORDER BY id",
            ROW_COLUMNS
        ))
        .fetch_all(&self.pool)
        .await?;
        let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
        let (services, agents) = Self::targets_for(&self.pool, &ids).await?;
        Ok(Self::assemble(rows, services, agents))
    }

    /// Get flag incoming/outgoing counts per service for the last N minutes
    pub async fn get_flag_balance(
        &self,
        minutes: i32,
    ) -> Result<Vec<(i64, String, i64, i64)>, sqlx::Error> {
        sqlx::query_as::<_, (i64, String, i64, i64)>(
            "SELECT s.id as service_id, s.name as service_name,
                    COUNT(*) FILTER (WHERE p.direction = 'dest') as incoming,
                    COUNT(*) FILTER (WHERE p.direction = 'orig') as outgoing
             FROM tag t
             JOIN tag_name tn ON tn.id = t.tag_id
             JOIN packets p ON p.id = t.packet_id AND p.timestamp = t.timestamp
             JOIN stream str ON str.id = p.stream_id
             JOIN service s ON s.id = str.service_id
             WHERE tn.action = 'flag'
               AND t.timestamp >= (EXTRACT(EPOCH FROM NOW())::BIGINT - ($1 * 60))
             GROUP BY s.id, s.name
             ORDER BY s.name ASC",
        )
        .bind(minutes)
        .fetch_all(&self.pool)
        .await
    }

    /// Get tag trigger counts aggregated by minute for the last N minutes
    pub async fn get_tag_metrics(
        &self,
        minutes: i32,
    ) -> Result<Vec<(i64, String, i64, i64)>, sqlx::Error> {
        // Counted per name: the pattern rows of a URL-sourced filter share
        // one name and report under the smallest id, the one the UI lists.
        sqlx::query_as::<_, (i64, String, i64, i64)>(
            "SELECT MIN(tn.id), tn.name,
                    (t.timestamp / 60) * 60 as minute_ts,
                    COUNT(*) as trigger_count
             FROM tag t
             JOIN tag_name tn ON tn.id = t.tag_id
             WHERE t.timestamp >= (EXTRACT(EPOCH FROM NOW())::BIGINT - ($1 * 60))
             GROUP BY tn.name, minute_ts
             ORDER BY minute_ts ASC",
        )
        .bind(minutes)
        .fetch_all(&self.pool)
        .await
    }
}

fn placeholder(number: usize, offset: usize) -> String {
    format!("${}", number + offset)
}

fn patterns_of(children: &[TagName]) -> Vec<SourcePattern> {
    children
        .iter()
        .map(|c| SourcePattern {
            id: c.id,
            template_type: c.template_type.clone(),
            template: c.template.clone(),
            enabled: c.enabled,
            revision: c.revision,
        })
        .collect()
}

/// Make the pattern rows inherit name, direction, action, targets, state
/// and expiry; returns the ids it touched.
async fn rewrite_children(
    tx: &mut sqlx::PgConnection,
    parent_id: i64,
    tag_name: &TagNameCreate,
    action: &str,
    revision: i64,
) -> Result<Vec<i64>, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "UPDATE tag_name SET name = $2, color = $3, direction = $4, action = $5, \
         enabled = $6, expires_at = $7, revision = $8, service_targets_global = $9, \
         agent_targets_global = $10 \
         WHERE source_parent_id = $1 RETURNING id",
    )
    .bind(parent_id)
    .bind(&tag_name.name)
    .bind(tag_name.color)
    .bind(&tag_name.direction)
    .bind(action)
    .bind(tag_name.enabled)
    .bind(tag_name.expires_at)
    .bind(revision)
    .bind(tag_name.service_targets_global)
    .bind(tag_name.agent_targets_global)
    .fetch_all(&mut *tx)
    .await?;
    if ids.is_empty() {
        return Ok(ids);
    }

    sqlx::query("DELETE FROM filter_service_target WHERE filter_id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM filter_agent_target WHERE filter_id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    for id in &ids {
        insert_targets(
            &mut *tx,
            *id,
            tag_name.service_targets_global,
            &tag_name.service_ids,
            tag_name.agent_targets_global,
            &tag_name.agent_ids,
        )
        .await?;
    }
    Ok(ids)
}

#[allow(clippy::too_many_arguments)]
async fn insert_targets(
    tx: &mut sqlx::PgConnection,
    filter_id: i64,
    services_global: bool,
    service_ids: &[i64],
    agents_global: bool,
    agent_ids: &[String],
) -> Result<(), sqlx::Error> {
    // Target sets are small (tens at most): plain per-row inserts beat
    // unnest plumbing here.
    if !services_global {
        for service_id in service_ids {
            sqlx::query(
                "INSERT INTO filter_service_target (filter_id, service_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(filter_id)
            .bind(service_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    if !agents_global {
        for agent_id in agent_ids {
            sqlx::query(
                "INSERT INTO filter_agent_target (filter_id, agent_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(filter_id)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    Ok(())
}
