//! URL-sourced filters: the backend fetches the document and installs its
//! patterns under the filter's name, so every revision shows as one tag.

use crate::api::tag::tag_dto::{
    ACTIONS, MAX_PATTERN_LEN, MAX_REGEX_COMPILED_SIZE, SOURCE_STATUS_OK, SOURCE_STATUS_STALE,
};
use crate::api::tag::tag_repository::TagRepository;
use crate::api::updater::UpdateAgent;
use chrono::{DateTime, Utc};
use log::{error, info, warn};
use sqlx::PgPool;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_DOCUMENT_BYTES: usize = 1_048_576;
pub const MAX_PATTERNS: usize = 1000;
/// PEM file with a private certificate authority that signs the feed, for
/// a portal behind a stand CA. Public issuers need nothing here.
pub const CA_FILE_ENV: &str = "FILTER_SOURCE_CA_FILE";
const TICK_SECS: u64 = 5;
const FETCH_TIMEOUT_SECS: u64 = 20;
const ERROR_TEXT_MAX_CHARS: usize = 300;
const CERTIFICATE_MARKER: &[u8] = b"-----BEGIN CERTIFICATE";

#[derive(serde::Deserialize)]
struct FeedDocument {
    version: i64,
    #[serde(default)]
    generated_at: Option<String>,
    patterns: Vec<FeedPattern>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(serde::Deserialize)]
struct FeedPattern {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

/// A document that passed the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feed {
    pub version: i64,
    pub generated_at: Option<DateTime<Utc>>,
    /// (regex | substr, pattern), without duplicates, in document order.
    pub patterns: Vec<(String, String)>,
}

fn usable_pattern(kind: &str, value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_PATTERN_LEN || value.contains('\0') {
        return false;
    }
    match kind {
        "substr" => true,
        "regex" => regex::RegexBuilder::new(value)
            .size_limit(MAX_REGEX_COMPILED_SIZE)
            .build()
            .is_ok(),
        _ => false,
    }
}

/// Unknown fields are ignored, an unusable pattern is skipped, a document
/// with none left or an older version is rejected.
pub fn parse_document(body: &[u8], installed_version: Option<i64>) -> Result<Feed, String> {
    let invalid = |reason: String| format!("invalid document: {reason}");
    let doc: FeedDocument = serde_json::from_slice(body)
        .map_err(|e| invalid(format!("not the contract shape: {e}")))?;
    if let Some(installed) = installed_version
        && doc.version < installed
    {
        return Err(format!(
            "document version {} is older than the installed {}",
            doc.version, installed
        ));
    }
    match doc.action.as_deref() {
        None | Some("") => {}
        Some(action) if ACTIONS.contains(&action) => {}
        Some(action) => return Err(invalid(format!("unknown action {action}"))),
    }
    if doc.patterns.is_empty() {
        return Err(invalid("patterns is empty".to_string()));
    }
    if doc.patterns.len() > MAX_PATTERNS {
        return Err(invalid(format!(
            "{} patterns exceed the limit of {MAX_PATTERNS}",
            doc.patterns.len()
        )));
    }

    let total = doc.patterns.len();
    let mut patterns: Vec<(String, String)> = Vec::new();
    let mut skipped = 0usize;
    for pattern in doc.patterns {
        let FeedPattern { kind, value } = pattern;
        if usable_pattern(&kind, &value) {
            if !patterns.iter().any(|(k, v)| *k == kind && *v == value) {
                patterns.push((kind, value));
            }
        } else {
            skipped += 1;
        }
    }
    if patterns.is_empty() {
        return Err(invalid(format!("no usable pattern ({skipped} rejected)")));
    }
    if skipped > 0 {
        warn!(
            "Filter document version {}: {skipped} of {total} patterns rejected",
            doc.version
        );
    }
    let generated_at =
        doc.generated_at
            .and_then(|text| match DateTime::parse_from_rfc3339(&text) {
                Ok(at) => Some(at.with_timezone(&Utc)),
                Err(_) => {
                    warn!(
                        "Filter document version {}: generated_at is not RFC3339",
                        doc.version
                    );
                    None
                }
            });
    Ok(Feed {
        version: doc.version,
        generated_at,
        patterns,
    })
}

/// One pattern row of a URL-sourced filter as it stands in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildPattern {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub enabled: bool,
}

/// What a new document changes on the pattern rows.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RevisionPlan {
    /// (row to reuse, None inserts a new row, kind, pattern).
    pub upserts: Vec<(Option<i64>, String, String)>,
    /// Rows whose pattern fell out of the document. They are disabled,
    /// never deleted: their hit rows of older revisions stay visible.
    pub disable: Vec<i64>,
}

/// None when the installed rows already are the document. A changed
/// pattern reuses a row that fell out: the row count stays bounded.
pub fn plan_revision(
    children: &[ChildPattern],
    patterns: &[(String, String)],
) -> Option<RevisionPlan> {
    let key = |kind: &str, value: &str| (kind.to_string(), value.to_string());
    let incoming: HashSet<(String, String)> = patterns
        .iter()
        .map(|(kind, value)| key(kind, value))
        .collect();
    let enabled: HashSet<(String, String)> = children
        .iter()
        .filter(|child| child.enabled)
        .map(|child| key(&child.kind, &child.value))
        .collect();
    if incoming == enabled {
        return None;
    }

    let fell_out =
        |child: &ChildPattern| child.enabled && !incoming.contains(&key(&child.kind, &child.value));
    let mut spare: VecDeque<i64> = children
        .iter()
        .filter(|child| !child.enabled)
        .chain(children.iter().filter(|child| fell_out(child)))
        .map(|child| child.id)
        .collect();

    let mut upserts = Vec::new();
    for (kind, value) in patterns {
        if children
            .iter()
            .any(|child| child.enabled && &child.kind == kind && &child.value == value)
        {
            continue;
        }
        upserts.push((spare.pop_front(), kind.clone(), value.clone()));
    }
    let reused: HashSet<i64> = upserts.iter().filter_map(|(id, _, _)| *id).collect();
    let disable = children
        .iter()
        .filter(|child| fell_out(child) && !reused.contains(&child.id))
        .map(|child| child.id)
        .collect();
    Some(RevisionPlan { upserts, disable })
}

/// Status columns of a URL-sourced filter after an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceState {
    /// ok | stale
    pub status: String,
    /// Version of the document that is installed.
    pub version: Option<i64>,
    pub last_error: Option<String>,
}

/// State after one attempt. A failure keeps the installed version and
/// marks the filter stale; the next good document clears it.
pub fn state_after(installed_version: Option<i64>, outcome: Result<&Feed, &str>) -> SourceState {
    match outcome {
        Ok(feed) => SourceState {
            status: SOURCE_STATUS_OK.to_string(),
            version: Some(feed.version),
            last_error: None,
        },
        Err(reason) => SourceState {
            status: SOURCE_STATUS_STALE.to_string(),
            version: installed_version,
            last_error: Some(reason.chars().take(ERROR_TEXT_MAX_CHARS).collect()),
        },
    }
}

/// A URL-sourced filter due for a fetch. The password is selected for the
/// request only: this type is never logged or returned.
#[derive(sqlx::FromRow)]
pub struct FeedRow {
    pub id: i64,
    pub name: String,
    #[sqlx(rename = "source_url")]
    pub url: String,
    #[sqlx(rename = "source_interval_secs")]
    pub interval_secs: i32,
    #[sqlx(rename = "source_auth_user")]
    pub auth_user: Option<String>,
    #[sqlx(rename = "source_auth_password")]
    pub auth_password: Option<String>,
    #[sqlx(rename = "source_version")]
    pub version: Option<i64>,
    #[sqlx(rename = "source_last_attempt_at")]
    pub last_attempt_at: Option<DateTime<Utc>>,
}

/// Due at once without an attempt; afterwards one interval must have
/// passed since the last attempt, successful or not.
pub fn due(feed: &FeedRow, now: DateTime<Utc>) -> bool {
    match feed.last_attempt_at {
        None => true,
        Some(last) => now - last >= chrono::Duration::seconds(i64::from(feed.interval_secs.max(1))),
    }
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(ERROR_TEXT_MAX_CHARS)
        .collect()
}

/// Bounded timeout and no redirects: the address is configured, a
/// redirect is a misconfiguration that must surface as stale.
pub fn build_client() -> Result<reqwest::Client, String> {
    let ca_file = std::env::var(CA_FILE_ENV)
        .ok()
        .filter(|path| !path.trim().is_empty());
    client_with_ca(ca_file.as_deref())
}

fn client_with_ca(ca_file: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).map_err(|e| format!("{CA_FILE_ENV} {path}: {e}"))?;
        // The TLS stack takes a file without a certificate as "no root
        // added"; name the file instead of a later certificate error.
        if !pem
            .windows(CERTIFICATE_MARKER.len())
            .any(|window| window == CERTIFICATE_MARKER)
        {
            return Err(format!("{CA_FILE_ENV} {path}: no certificate in the file"));
        }
        let certificate = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| format!("{CA_FILE_ENV} {path}: {e}"))?;
        builder = builder.add_root_certificate(certificate);
    }
    builder.build().map_err(|e| format!("feed client: {e}"))
}

async fn fetch(client: &reqwest::Client, feed: &FeedRow) -> Result<Feed, String> {
    let mut request = client.get(&feed.url);
    if let Some(user) = feed.auth_user.as_deref() {
        request = request.basic_auth(user, feed.auth_password.as_deref());
    }
    let response = request.send().await.map_err(|e| sanitize(&e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("http status {}", status.as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|len| len as usize > MAX_DOCUMENT_BYTES)
    {
        return Err(format!("document exceeds {MAX_DOCUMENT_BYTES} bytes"));
    }
    let body = response
        .bytes()
        .await
        .map_err(|e| sanitize(&e.to_string()))?;
    if body.len() > MAX_DOCUMENT_BYTES {
        return Err(format!("document exceeds {MAX_DOCUMENT_BYTES} bytes"));
    }
    parse_document(&body, feed.version)
}

async fn list_feeds(pool: &PgPool) -> Result<Vec<FeedRow>, sqlx::Error> {
    sqlx::query_as::<_, FeedRow>(
        "SELECT id, name, source_url, source_interval_secs, source_auth_user, \
         source_auth_password, source_version, source_last_attempt_at \
         FROM tag_name \
         WHERE template_type = 'url' AND enabled AND source_url IS NOT NULL \
         ORDER BY id",
    )
    .fetch_all(pool)
    .await
}

async fn child_patterns(pool: &PgPool, parent_id: i64) -> Result<Vec<ChildPattern>, sqlx::Error> {
    Ok(sqlx::query_as::<_, (i64, String, String, bool)>(
        "SELECT id, template_type, template, enabled FROM tag_name \
         WHERE source_parent_id = $1 ORDER BY id",
    )
    .bind(parent_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|(id, kind, value, enabled)| ChildPattern {
        id,
        kind,
        value,
        enabled,
    })
    .collect())
}

/// The pattern rows a new revision touched.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Installed {
    pub revision: Option<i64>,
    pub changed: Vec<i64>,
    pub disabled: usize,
}

/// Patterns that differ from the installed rows become one control-plane
/// revision; an unchanged document only moves the bookkeeping.
async fn install(
    pool: &PgPool,
    feed: &FeedRow,
    document: &Feed,
    now: DateTime<Utc>,
) -> Result<Installed, sqlx::Error> {
    let children = child_patterns(pool, feed.id).await?;
    let Some(plan) = plan_revision(&children, &document.patterns) else {
        sqlx::query(
            "UPDATE tag_name SET source_status = $2, source_version = $3, source_generated_at = $4, \
             source_last_ok_at = $5, source_last_attempt_at = $5, source_last_error = NULL, \
             source_pattern_count = $6 WHERE id = $1",
        )
        .bind(feed.id)
        .bind(SOURCE_STATUS_OK)
        .bind(document.version)
        .bind(document.generated_at)
        .bind(now)
        .bind(document.patterns.len() as i32)
        .execute(pool)
        .await?;
        return Ok(Installed::default());
    };

    let mut tx = pool.begin().await?;
    let revision = crate::api::agent::agent_config::ControlPlane::bump_revision(&mut tx).await?;
    let mut upserted: Vec<i64> = Vec::new();
    for (reuse, kind, value) in &plan.upserts {
        match reuse {
            Some(child) => {
                sqlx::query(
                    "UPDATE tag_name c SET template_type = $3, template = $4, enabled = p.enabled, \
                     revision = $5, name = p.name, color = p.color, direction = p.direction, \
                     action = p.action, expires_at = p.expires_at, \
                     service_targets_global = p.service_targets_global, \
                     agent_targets_global = p.agent_targets_global \
                     FROM tag_name p \
                     WHERE p.id = $1 AND p.template_type = 'url' \
                       AND c.source_parent_id = p.id AND c.id = $2",
                )
                .bind(feed.id)
                .bind(child)
                .bind(kind)
                .bind(value)
                .bind(revision)
                .execute(tx.as_mut())
                .await?;
                upserted.push(*child);
            }
            None => {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO tag_name (name, color, template_type, template, direction, action, \
                     enabled, service_targets_global, agent_targets_global, expires_at, revision, \
                     source_parent_id) \
                     SELECT name, color, $2, $3, direction, action, enabled, service_targets_global, \
                     agent_targets_global, expires_at, $4, id FROM tag_name \
                     WHERE id = $1 AND template_type = 'url' RETURNING id",
                )
                .bind(feed.id)
                .bind(kind)
                .bind(value)
                .bind(revision)
                .fetch_one(tx.as_mut())
                .await?;
                upserted.push(id);
            }
        }
    }

    // A new or rewritten row takes the targets of its parent.
    sqlx::query("DELETE FROM filter_service_target WHERE filter_id = ANY($1)")
        .bind(&upserted)
        .execute(tx.as_mut())
        .await?;
    sqlx::query("DELETE FROM filter_agent_target WHERE filter_id = ANY($1)")
        .bind(&upserted)
        .execute(tx.as_mut())
        .await?;
    sqlx::query(
        "INSERT INTO filter_service_target (filter_id, service_id) \
         SELECT c.id, t.service_id FROM tag_name c \
         JOIN filter_service_target t ON t.filter_id = c.source_parent_id \
         WHERE c.source_parent_id = $1 AND c.id = ANY($2)",
    )
    .bind(feed.id)
    .bind(&upserted)
    .execute(tx.as_mut())
    .await?;
    sqlx::query(
        "INSERT INTO filter_agent_target (filter_id, agent_id) \
         SELECT c.id, t.agent_id FROM tag_name c \
         JOIN filter_agent_target t ON t.filter_id = c.source_parent_id \
         WHERE c.source_parent_id = $1 AND c.id = ANY($2)",
    )
    .bind(feed.id)
    .bind(&upserted)
    .execute(tx.as_mut())
    .await?;

    if !plan.disable.is_empty() {
        sqlx::query(
            "UPDATE tag_name SET enabled = FALSE, revision = $2 \
             WHERE source_parent_id = $1 AND id = ANY($3)",
        )
        .bind(feed.id)
        .bind(revision)
        .bind(&plan.disable)
        .execute(tx.as_mut())
        .await?;
    }

    sqlx::query(
        "UPDATE tag_name SET source_status = $2, source_version = $3, source_generated_at = $4, \
         source_last_ok_at = $5, source_last_attempt_at = $5, source_last_error = NULL, \
         source_pattern_count = $6, revision = $7 WHERE id = $1",
    )
    .bind(feed.id)
    .bind(SOURCE_STATUS_OK)
    .bind(document.version)
    .bind(document.generated_at)
    .bind(now)
    .bind(document.patterns.len() as i32)
    .bind(revision)
    .execute(tx.as_mut())
    .await?;
    tx.commit().await?;

    let disabled = plan.disable.len();
    let mut changed = upserted;
    changed.extend(plan.disable.iter().copied());
    Ok(Installed {
        revision: Some(revision),
        changed,
        disabled,
    })
}

async fn record_failure(
    pool: &PgPool,
    feed_id: i64,
    state: &SourceState,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE tag_name SET source_status = $2, source_last_attempt_at = $3, \
         source_last_error = $4 WHERE id = $1",
    )
    .bind(feed_id)
    .bind(&state.status)
    .bind(now)
    .bind(&state.last_error)
    .execute(pool)
    .await?;
    Ok(())
}

/// One attempt: fetch, validate, install. Changed pattern rows are
/// published at once; the periodic ConfigSync carries them otherwise.
pub async fn refresh(
    pool: &PgPool,
    client: Option<&reqwest::Client>,
    updater: Option<&UpdateAgent>,
    feed: &FeedRow,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE tag_name SET source_last_attempt_at = $2 WHERE id = $1")
        .bind(feed.id)
        .bind(now)
        .execute(pool)
        .await?;

    let outcome: Result<Feed, String> = match client {
        Some(client) => fetch(client, feed).await,
        None => Err("feed client is not configured".to_string()),
    };
    let state = state_after(feed.version, outcome.as_ref().map_err(|e| e.as_str()));

    match &outcome {
        Ok(document) => {
            let installed = install(pool, feed, document, now).await?;
            if let Some(revision) = installed.revision {
                info!(
                    "Filter source '{}' (id {}) installed version {}: {} patterns, \
                     {} rows written, {} disabled, revision {}",
                    feed.name,
                    feed.id,
                    document.version,
                    document.patterns.len(),
                    installed.changed.len() - installed.disabled,
                    installed.disabled,
                    revision
                );
                publish(pool, updater, &installed.changed).await;
            }
        }
        Err(reason) => {
            warn!(
                "Filter source '{}' (id {}) is stale: {}",
                feed.name, feed.id, reason
            );
            record_failure(pool, feed.id, &state, now).await?;
        }
    }
    Ok(())
}

async fn publish(pool: &PgPool, updater: Option<&UpdateAgent>, ids: &[i64]) {
    let Some(updater) = updater else {
        return;
    };
    let repository = TagRepository::new(pool.clone());
    for id in ids {
        match repository.get_tag_name_by_id(*id).await {
            Ok(tag) => {
                if let Err(e) = updater
                    .update_filter(u64::try_from(*id).unwrap_or_default(), tag.into())
                    .await
                {
                    error!("Filter source: publishing pattern row {id} failed: {e}");
                }
            }
            Err(e) => error!("Filter source: pattern row {id} vanished before publishing: {e}"),
        }
    }
}

/// Every enabled URL-sourced filter whose interval has passed.
pub async fn tick(
    pool: &PgPool,
    client: Option<&reqwest::Client>,
    updater: Option<&UpdateAgent>,
    now: DateTime<Utc>,
) {
    let feeds = match list_feeds(pool).await {
        Ok(feeds) => feeds,
        Err(e) => {
            error!("Filter sources: listing feeds failed: {e}");
            return;
        }
    };
    for feed in &feeds {
        if !due(feed, now) {
            continue;
        }
        if let Err(e) = refresh(pool, client, updater, feed, now).await {
            error!(
                "Filter source '{}' (id {}): refresh failed: {e}",
                feed.name, feed.id
            );
        }
    }
}

/// Counts and the filters that are not healthy, for the health endpoint.
pub async fn health(pool: &PgPool) -> serde_json::Value {
    type SourceHealthRow = (
        i64,
        String,
        String,
        Option<i64>,
        Option<DateTime<Utc>>,
        Option<String>,
    );
    let rows: Vec<SourceHealthRow> = match sqlx::query_as(
        "SELECT id, name, COALESCE(source_status, 'pending'), source_version, \
             source_last_ok_at, source_last_error FROM tag_name \
             WHERE template_type = 'url' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return serde_json::json!({"error": "source state unavailable"}),
    };
    let unhealthy: Vec<serde_json::Value> = rows
        .iter()
        .filter(|row| row.2 != SOURCE_STATUS_OK)
        .map(|row| {
            serde_json::json!({
                "id": row.0,
                "name": row.1,
                "status": row.2,
                "version": row.3,
                "last_ok_at": row.4.map(|t| t.timestamp()),
                "last_error": row.5,
            })
        })
        .collect();
    serde_json::json!({
        "total": rows.len(),
        "ok": rows.len() - unhealthy.len(),
        "unhealthy": unhealthy,
    })
}

/// One fetch in flight at a time, so a slow portal never stacks requests.
pub fn spawn(pool: PgPool, updater: Arc<UpdateAgent>) {
    tokio::spawn(async move {
        let client = match build_client() {
            Ok(client) => Some(client),
            Err(e) => {
                error!("Filter sources: {e}; every URL-sourced filter will turn stale");
                None
            }
        };
        let mut ticker = tokio::time::interval(Duration::from_secs(TICK_SECS));
        loop {
            ticker.tick().await;
            tick(&pool, client.as_ref(), Some(&updater), Utc::now()).await;
        }
    });
}

#[cfg(test)]
#[path = "filter_source_tests.rs"]
mod tests;
