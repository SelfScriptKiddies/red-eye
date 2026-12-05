use super::*;

const DAY: i64 = 1_700_000_000;

fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap()
}

fn feed(interval_secs: i32, last_attempt: Option<DateTime<Utc>>) -> FeedRow {
    FeedRow {
        id: 7,
        name: "attack-data".into(),
        url: "https://portal.example/api/v1/attack_data/red-eye-filter".into(),
        interval_secs,
        auth_user: Some("redeye".into()),
        auth_password: Some("secret".into()),
        version: None,
        last_attempt_at: last_attempt,
    }
}

fn child(id: i64, kind: &str, value: &str, enabled: bool) -> ChildPattern {
    ChildPattern {
        id,
        kind: kind.into(),
        value: value.into(),
        enabled,
    }
}

fn patterns(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(kind, value)| (kind.to_string(), value.to_string()))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Weather {
    Up(i64),
    Down,
}

/// Step a virtual clock five seconds at a time and run every attempt the
/// interval demands, the way the background refresher does.
fn run_clock(
    interval_secs: i64,
    seconds: i64,
    weather: impl Fn(i64) -> Weather,
) -> Vec<(i64, SourceState)> {
    let mut feed = feed(i32::try_from(interval_secs).unwrap(), None);
    let mut installed: Option<i64> = None;
    let mut attempts = Vec::new();
    for step in (0..=seconds).step_by(5) {
        let now = ts(DAY + step);
        if !due(&feed, now) {
            continue;
        }
        feed.last_attempt_at = Some(now);
        let document = Feed {
            version: step,
            generated_at: None,
            patterns: patterns(&[("substr", "TEAM001_")]),
        };
        let state = match weather(step) {
            Weather::Up(_) => state_after(installed, Ok(&document)),
            Weather::Down => state_after(installed, Err("http status 503")),
        };
        installed = state.version;
        feed.version = state.version;
        attempts.push((step, state));
    }
    attempts
}

/// One attempt per interval, the first one without waiting.
#[test]
fn the_clock_triggers_one_attempt_per_interval() {
    assert!(due(&feed(60, None), ts(DAY)));
    assert!(!due(&feed(60, Some(ts(DAY))), ts(DAY + 59)));
    assert!(due(&feed(60, Some(ts(DAY))), ts(DAY + 60)));
    assert!(due(&feed(60, Some(ts(DAY))), ts(DAY + 3_600)));

    let attempts = run_clock(60, 600, |_| Weather::Up(1));
    let times: Vec<i64> = attempts.iter().map(|(t, _)| *t).collect();
    assert_eq!(
        times,
        vec![0, 60, 120, 180, 240, 300, 360, 420, 480, 540, 600]
    );
    assert!(attempts.iter().all(|(_, s)| s.status == "ok"));
}

/// An outage between two good fetches: stale from the first failed attempt
/// on, the installed version kept, clear again at the next good one.
#[test]
fn an_outage_goes_stale_keeps_the_version_and_recovers() {
    let attempts = run_clock(60, 600, |t| {
        if (120..300).contains(&t) {
            Weather::Down
        } else {
            Weather::Up(t)
        }
    });
    let view: Vec<(i64, &str, Option<i64>)> = attempts
        .iter()
        .map(|(t, s)| (*t, s.status.as_str(), s.version))
        .collect();
    assert_eq!(
        view,
        vec![
            (0, "ok", Some(0)),
            (60, "ok", Some(60)),
            (120, "stale", Some(60)),
            (180, "stale", Some(60)),
            (240, "stale", Some(60)),
            (300, "ok", Some(300)),
            (360, "ok", Some(360)),
            (420, "ok", Some(420)),
            (480, "ok", Some(480)),
            (540, "ok", Some(540)),
            (600, "ok", Some(600)),
        ]
    );
    assert!(attempts[0].1.last_error.is_none());
    assert_eq!(attempts[2].1.last_error.as_deref(), Some("http status 503"));
    assert!(
        attempts[5].1.last_error.is_none(),
        "a good fetch clears the error"
    );
}

/// A feed that never answered has no version to keep.
#[test]
fn a_feed_that_never_answered_stays_stale_without_a_version() {
    let attempts = run_clock(10, 60, |_| Weather::Down);
    assert_eq!(attempts.len(), 7);
    assert!(
        attempts
            .iter()
            .all(|(_, s)| s.status == "stale" && s.version.is_none())
    );
}

#[test]
fn the_failure_reason_is_bounded() {
    let long = "x".repeat(5_000);
    let state = state_after(None, Err(&long));
    assert_eq!(
        state.last_error.as_deref().map(|e| e.len()),
        Some(ERROR_TEXT_MAX_CHARS)
    );
}

#[test]
fn a_document_of_the_contract_parses() {
    let body = br#"{"version": 1796417235471, "generated_at": "2026-12-04T20:55:14Z",
        "patterns": [{"type": "regex", "value": "TEAM001_[A-Z0-9]{32}", "comment": "our flag leaving"},
                     {"type": "substr", "value": "ef4553b75360f51a975a9b1a", "comment": "veladora id"}],
        "action": "tag", "future_field": {"nested": [1, 2]}}"#;
    let feed = parse_document(body, None).unwrap();
    assert_eq!(feed.version, 1_796_417_235_471);
    let generated = chrono::DateTime::parse_from_rfc3339("2026-12-04T20:55:14Z").unwrap();
    assert_eq!(feed.generated_at, Some(generated.with_timezone(&Utc)));
    assert_eq!(feed.patterns.len(), 2);
    assert_eq!(feed.patterns[0].0, "regex");
    assert_eq!(feed.patterns[1].1, "ef4553b75360f51a975a9b1a");
}

#[test]
fn a_document_out_of_the_contract_is_rejected() {
    let no_patterns = parse_document(br#"{"version": 1}"#, None).unwrap_err();
    assert!(
        no_patterns
            .starts_with("invalid document: not the contract shape: missing field `patterns`"),
        "{no_patterns}"
    );
    let no_version = parse_document(br#"{"patterns": []}"#, None).unwrap_err();
    assert!(
        no_version.starts_with("invalid document: not the contract shape: missing field `version`")
    );
    assert_eq!(
        parse_document(br#"{"version": 2, "patterns": []}"#, None).unwrap_err(),
        "invalid document: patterns is empty"
    );
    assert_eq!(
        parse_document(
            br#"{"version": 2, "patterns": [{"type": "substr", "value": "a"}], "action": "drop"}"#,
            None
        )
        .unwrap_err(),
        "invalid document: unknown action drop"
    );
    for body in [
        &b"not json"[..],
        &b"[]"[..],
        &br#"{"version": 1.5, "patterns": []}"#[..],
    ] {
        let reason = parse_document(body, None).unwrap_err();
        assert!(
            reason.starts_with("invalid document: not the contract shape:"),
            "{body:?}: {reason}"
        );
    }
}

/// The version is monotonic: an older document never rolls the filter back.
#[test]
fn an_older_document_never_rolls_back() {
    let body = br#"{"version": 5, "patterns": [{"type": "substr", "value": "abc"}]}"#;
    assert!(parse_document(body, Some(6)).is_err());
    assert!(parse_document(body, Some(5)).is_ok());
    assert!(parse_document(body, Some(4)).is_ok());
}

/// A pattern this build cannot run is skipped; a document left with
/// nothing usable is rejected so the installed revision stays.
#[test]
fn unusable_patterns_are_skipped_and_an_empty_rest_is_rejected() {
    let body = br#"{"version": 3, "patterns": [
        {"type": "substr", "value": "ok"},
        {"type": "regex", "value": "(unclosed"},
        {"type": "substr", "value": ""},
        {"type": "ip_cidr", "value": "10.0.0.0/8"},
        {"type": "substr", "value": "ok"},
        {"type": "substr", "value": "has\u0000nul"}]}"#;
    let feed = parse_document(body, None).unwrap();
    assert_eq!(feed.patterns, patterns(&[("substr", "ok")]));

    let none = br#"{"version": 3, "patterns": [{"type": "regex", "value": "(unclosed"}]}"#;
    assert_eq!(
        parse_document(none, None).unwrap_err(),
        "invalid document: no usable pattern (1 rejected)"
    );
}

/// generated_at is displayed only: one that does not parse is dropped,
/// the patterns still install.
#[test]
fn an_unparseable_generated_at_is_dropped() {
    let body = br#"{"version": 1, "generated_at": "yesterday", "patterns": [{"type": "substr", "value": "abc"}]}"#;
    let feed = parse_document(body, None).unwrap();
    assert_eq!(feed.generated_at, None);
    assert_eq!(feed.patterns.len(), 1);
}

#[test]
fn a_changed_document_reuses_rows_and_disables_the_rest() {
    let installed = vec![
        child(10, "substr", "aaa", true),
        child(11, "substr", "bbb", true),
        child(12, "substr", "ccc", true),
        child(13, "substr", "old", false),
    ];
    let plan = plan_revision(
        &installed,
        &patterns(&[("substr", "aaa"), ("regex", "TEAM\\d+"), ("substr", "ddd")]),
    )
    .expect("the document differs");

    // "old" (disabled) is the first spare, then "bbb" and "ccc" that fell out.
    assert_eq!(
        plan.upserts,
        vec![
            (Some(13), "regex".to_string(), "TEAM\\d+".to_string()),
            (Some(11), "substr".to_string(), "ddd".to_string()),
        ]
    );
    assert_eq!(plan.disable, vec![12]);
}

#[test]
fn an_unchanged_document_plans_nothing() {
    let installed = vec![
        child(10, "substr", "aaa", true),
        child(11, "regex", "b+", true),
        child(12, "substr", "old", false),
    ];
    let same = patterns(&[("regex", "b+"), ("substr", "aaa")]);
    assert_eq!(plan_revision(&installed, &same), None);

    let mut no_rows = Vec::new();
    assert_eq!(plan_revision(&no_rows, &[]), None);
    no_rows.push(child(1, "substr", "x", true));
    assert_eq!(plan_revision(&no_rows, &patterns(&[("substr", "x")])), None);
}

#[test]
fn the_first_document_inserts_every_pattern() {
    let plan = plan_revision(&[], &patterns(&[("substr", "aaa"), ("substr", "bbb")])).unwrap();
    assert_eq!(plan.disable, Vec::<i64>::new());
    assert_eq!(
        plan.upserts,
        vec![
            (None, "substr".to_string(), "aaa".to_string()),
            (None, "substr".to_string(), "bbb".to_string())
        ]
    );
}

/// A missing or malformed issuer file is an error, never a client that
/// silently trusts nobody or everybody.
#[test]
fn a_broken_ca_file_is_an_error() {
    let missing = client_with_ca(Some("/nonexistent/red-eye-ca.pem")).unwrap_err();
    assert!(missing.starts_with("FILTER_SOURCE_CA_FILE"), "{missing}");

    let dir = std::env::temp_dir().join(format!("red-eye-ca-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("not-a-cert.pem");
    std::fs::write(&path, b"garbage").unwrap();
    let garbage = client_with_ca(path.to_str()).unwrap_err();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(garbage.starts_with("FILTER_SOURCE_CA_FILE"), "{garbage}");

    assert!(client_with_ca(None).is_ok(), "public issuers need no file");
}

/// Against a scratch database and a stand-in portal: no read and no log
/// line may carry the password.
mod round_trip {
    use super::super::{install, list_feeds, refresh};
    use super::*;
    use crate::api::tag::tag_dto::TagNameCreate;
    use crate::api::tag::tag_dto::{FilterSourceState, SOURCE_STATUS_PENDING};
    use crate::api::tag::tag_service::{TagService, TagServiceError};
    use base64::Engine as _;
    use std::io::{Read, Write};

    const USER: &str = "redeye";
    const PASSWORD: &str = "hunter2-secret";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Serving {
        Ok,
        Invalid,
        Down,
    }

    type Portal = std::sync::Arc<std::sync::Mutex<(Serving, Vec<u8>, usize)>>;

    fn set(portal: &Portal, serving: Serving, version: u64, patterns: &[(&str, &str)]) {
        let document = serde_json::json!({
            "version": version,
            "generated_at": "2026-12-04T20:55:14Z",
            "patterns": patterns
                .iter()
                .map(|(kind, value)| serde_json::json!({"type": kind, "value": value, "comment": "x"}))
                .collect::<Vec<_>>(),
            "action": "tag",
        });
        *portal.lock().unwrap() = (serving, document.to_string().into_bytes(), 0);
    }

    fn hits(portal: &Portal) -> usize {
        portal.lock().unwrap().2
    }

    fn expected_authorization() -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASSWORD}"))
        )
    }

    fn serve(mut stream: std::net::TcpStream, portal: &Portal) -> std::io::Result<()> {
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
        }
        let request = String::from_utf8_lossy(&request);
        let (serving, body, hits) = portal.lock().unwrap().clone();
        portal.lock().unwrap().2 = hits + 1;
        let (status, body) = match serving {
            Serving::Down => ("503 Service Unavailable", Vec::new()),
            _ if !request.contains(&expected_authorization()) => ("401 Unauthorized", Vec::new()),
            Serving::Invalid => ("200 OK", br#"{"version": 99, "patterns": []}"#.to_vec()),
            _ => ("200 OK", body),
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(&body)
    }

    /// A stand-in portal on a background thread: one document behind
    /// basic auth, switchable to an invalid document or an outage.
    fn start_portal(portal: Portal) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let portal = portal.clone();
                std::thread::spawn(move || {
                    let _ = serve(stream, &portal);
                });
            }
        });
        format!("http://127.0.0.1:{port}/api/v1/attack_data/red-eye-filter")
    }

    async fn scratch_pool() -> PgPool {
        let url = std::env::var("MCP_TEST_DATABASE_URL").expect("MCP_TEST_DATABASE_URL is not set");
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .expect("connect to the scratch database")
    }

    fn create(name: &str, url: String, password: Option<&str>) -> TagNameCreate {
        TagNameCreate {
            name: name.to_string(),
            color: 120,
            template_type: "url".to_string(),
            template: String::new(),
            direction: "both".to_string(),
            special_type: None,
            action: Some("flag".to_string()),
            enabled: true,
            ip_network: None,
            ip_endpoint: None,
            expression_source: None,
            service_targets_global: false,
            service_ids: vec![],
            agent_targets_global: true,
            agent_ids: vec![],
            threshold_count: None,
            threshold_window_secs: None,
            threshold_group_by: None,
            threshold_cooldown_secs: None,
            threshold_block_secs: None,
            expires_at: None,
            source_url: Some(url),
            source_interval_secs: Some(60),
            source_auth_user: Some(USER.to_string()),
            source_auth_password: password.map(str::to_string),
        }
    }

    fn rows(pool: &PgPool) -> TagRepository {
        TagRepository::new(pool.clone())
    }

    async fn control_revision(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT revision FROM control_plane_revision WHERE id = 1")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn current_feed(pool: &PgPool, id: i64) -> FeedRow {
        list_feeds(pool)
            .await
            .unwrap()
            .into_iter()
            .find(|f| f.id == id)
            .unwrap()
    }

    async fn one_refresh(pool: &PgPool, client: &reqwest::Client, id: i64, now: DateTime<Utc>) {
        let feed = current_feed(pool, id).await;
        refresh(pool, Some(client), None, &feed, now).await.unwrap();
    }

    #[ignore = "needs a scratch Postgres initialized from database/init (MCP_TEST_DATABASE_URL)"]
    #[tokio::test]
    async fn a_url_filter_installs_revisions_under_one_tag_and_survives_an_outage() {
        let pool = scratch_pool().await;
        let name = format!("src-{}", chrono::Utc::now().timestamp_nanos_opt().unwrap());
        let portal: Portal =
            std::sync::Arc::new(std::sync::Mutex::new((Serving::Down, Vec::new(), 0)));
        let url = start_portal(portal.clone());
        set(
            &portal,
            Serving::Ok,
            5,
            &[("substr", "aaa"), ("substr", "bbb"), ("substr", "ccc")],
        );
        let client = build_client().unwrap();
        let service = TagService::new_from_pgpool(pool.clone());
        let repository = rows(&pool);
        sqlx::query("DELETE FROM tag_name WHERE name = $1")
            .bind(&name)
            .execute(&pool)
            .await
            .unwrap();

        // Created pending, the password stored but never part of a read.
        let tag = service
            .create_tag_name(create(&name, url.clone(), Some(PASSWORD)))
            .await
            .unwrap();
        let id = tag.id;
        let expected_source = FilterSourceState {
            source: crate::api::tag::tag_dto::FilterSource {
                url: url.clone(),
                interval_secs: 60,
                auth_user: Some(USER.to_string()),
                auth_password_set: true,
            },
            status: SOURCE_STATUS_PENDING.to_string(),
            version: None,
            generated_at: None,
            last_ok_at: None,
            last_attempt_at: None,
            last_error: None,
            pattern_count: 0,
        };
        assert_eq!(tag.source, Some(expected_source));
        assert!(tag.source_patterns.is_empty());
        assert!(
            !serde_json::to_string(&tag).unwrap().contains(PASSWORD),
            "a read DTO carries the password"
        );

        let listed = service.get_all_tag_names().await.unwrap();
        let listed = listed.iter().find(|t| t.id == id).unwrap();
        assert_eq!(listed.source.as_ref().unwrap().status, "pending");

        // The first document inserts one row per pattern.
        let t0 = ts(DAY);
        one_refresh(&pool, &client, id, t0).await;
        let tag = service.get_tag_name_by_id(id).await.unwrap();
        let source = tag.source.clone().unwrap();
        assert_eq!(source.status, "ok", "first fetch: {:?}", source.last_error);
        assert_eq!(source.version, Some(5));
        assert_eq!(source.pattern_count, 3);
        assert_eq!(source.last_ok_at, Some(t0));
        assert_eq!(source.last_error, None);
        let generated = chrono::DateTime::parse_from_rfc3339("2026-12-04T20:55:14Z").unwrap();
        assert_eq!(source.generated_at, Some(generated.with_timezone(&Utc)));
        assert!(source.last_attempt_at.is_some());
        let first: Vec<(i64, String)> = tag
            .source_patterns
            .iter()
            .map(|p| (p.id, p.template.clone()))
            .collect();
        assert_eq!(
            first.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            vec!["aaa", "bbb", "ccc"]
        );
        for pattern in &tag.source_patterns {
            assert!(pattern.enabled);
            assert_eq!(pattern.revision, tag.revision);
        }
        let children = repository
            .fetch_by_ids(&first.iter().map(|(id, _)| *id).collect::<Vec<_>>())
            .await
            .unwrap();
        for child in children {
            assert_eq!(
                child.name, name,
                "every pattern row carries the filter's name"
            );
            assert_eq!(child.action, "flag");
            assert_eq!(child.source_parent_id, Some(id));
            assert!(child.source.is_none());
        }
        assert_eq!(hits(&portal), 1);

        // A changed document: one row rewritten, one disabled, one kept.
        let before = control_revision(&pool).await;
        set(
            &portal,
            Serving::Ok,
            6,
            &[("substr", "aaa"), ("substr", "ddd")],
        );
        let installed = {
            let feed = current_feed(&pool, id).await;
            let document = super::super::fetch(&client, &feed).await.unwrap();
            install(&pool, &feed, &document, t0).await.unwrap()
        };
        assert_eq!(installed.revision, Some(before + 1));
        assert_eq!(installed.disabled, 1);
        let tag = service.get_tag_name_by_id(id).await.unwrap();
        let view: Vec<(i64, String, bool)> = tag
            .source_patterns
            .iter()
            .map(|p| (p.id, p.template.clone(), p.enabled))
            .collect();
        assert_eq!(
            view,
            vec![
                (first[0].0, "aaa".to_string(), true),
                (first[1].0, "ddd".to_string(), true),
                (first[2].0, "ccc".to_string(), false),
            ]
        );
        assert_eq!(tag.source.as_ref().unwrap().version, Some(6));

        // The same document again changes no row and no revision.
        let before = control_revision(&pool).await;
        one_refresh(&pool, &client, id, t0).await;
        assert_eq!(control_revision(&pool).await, before);

        // An invalid document: stale, the installed revision stays.
        set(&portal, Serving::Invalid, 0, &[]);
        one_refresh(&pool, &client, id, t0).await;
        let tag = service.get_tag_name_by_id(id).await.unwrap();
        let source = tag.source.unwrap();
        assert_eq!(source.status, "stale");
        assert_eq!(source.version, Some(6));
        assert_eq!(source.last_ok_at, Some(t0));
        assert!(source.last_error.unwrap().starts_with("invalid document"));
        assert_eq!(
            service
                .get_tag_name_by_id(id)
                .await
                .unwrap()
                .source_patterns
                .len(),
            3
        );

        // The portal down, then a wrong password on our side.
        set(&portal, Serving::Down, 0, &[]);
        one_refresh(&pool, &client, id, t0).await;
        assert!(
            service
                .get_tag_name_by_id(id)
                .await
                .unwrap()
                .source
                .unwrap()
                .source
                .auth_password_set,
            "an update without the password keeps it"
        );

        sqlx::query("UPDATE tag_name SET source_auth_password = 'wrong' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        set(&portal, Serving::Ok, 7, &[("substr", "aaa")]);
        one_refresh(&pool, &client, id, t0).await;
        assert_eq!(
            service
                .get_tag_name_by_id(id)
                .await
                .unwrap()
                .source
                .unwrap()
                .last_error
                .as_deref(),
            Some("http status 401")
        );

        // Recovery: the password is put back by an update that sends it,
        // the next good document installs and reuses the disabled row.
        sqlx::query("UPDATE tag_name SET source_auth_password = $2 WHERE id = $1")
            .bind(id)
            .bind(PASSWORD)
            .execute(&pool)
            .await
            .unwrap();
        set(
            &portal,
            Serving::Ok,
            7,
            &[("substr", "aaa"), ("substr", "eee"), ("substr", "fff")],
        );
        one_refresh(&pool, &client, id, t0).await;
        let tag = service.get_tag_name_by_id(id).await.unwrap();
        assert_eq!(tag.source.as_ref().unwrap().status, "ok");
        assert!(tag.source.as_ref().unwrap().last_error.is_none());
        let view: Vec<(i64, String, bool)> = tag
            .source_patterns
            .iter()
            .map(|p| (p.id, p.template.clone(), p.enabled))
            .collect();
        assert_eq!(
            view,
            vec![
                (first[0].0, "aaa".to_string(), true),
                (first[1].0, "fff".to_string(), true),
                (first[2].0, "eee".to_string(), true),
            ],
            "the disabled row is the first spare, so the row count stays at 3"
        );

        // A version behind the installed one is a broken contract.
        set(&portal, Serving::Ok, 4, &[("substr", "zzz")]);
        one_refresh(&pool, &client, id, t0).await;
        let source = service
            .get_tag_name_by_id(id)
            .await
            .unwrap()
            .source
            .unwrap();
        assert_eq!(source.status, "stale");
        assert!(
            source
                .last_error
                .unwrap()
                .contains("older than the installed 7")
        );
        assert_eq!(source.version, Some(7));

        // The interval gates the next attempt.
        let feed = current_feed(&pool, id).await;
        assert!(!due(&feed, t0));
        assert!(due(&feed, ts(DAY + 60)));

        // Renaming the filter moves its pattern rows and keeps the password.
        let renamed = format!("{name}-renamed");
        service
            .update_tag_name(id, create(&renamed, url.clone(), None))
            .await
            .unwrap();
        assert_eq!(
            service
                .get_tag_name_by_id(id)
                .await
                .unwrap()
                .source
                .unwrap()
                .source
                .auth_password_set,
            true,
            "an update without the password keeps it"
        );
        service
            .update_tag_name(id, create(&renamed, url.clone(), Some("")))
            .await
            .unwrap();
        let stored: Option<String> =
            sqlx::query_scalar("SELECT source_auth_password FROM tag_name WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, None, "an empty string removes the password");
        set(&portal, Serving::Ok, 8, &[("substr", "aaa")]);
        one_refresh(&pool, &client, id, ts(DAY + 60)).await;
        assert_eq!(
            service
                .get_tag_name_by_id(id)
                .await
                .unwrap()
                .source
                .unwrap()
                .last_error
                .as_deref(),
            Some("http status 401"),
            "without a password the portal refuses"
        );

        let names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM tag_name WHERE source_parent_id = $1 ORDER BY id")
                .bind(id)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(names.iter().all(|n| n == &format!("{name}-renamed")));

        // Disabling the filter disables its rows; converting it to a plain
        // matcher removes them; deleting it removes the filter.
        service
            .update_tag_name(id, create(&renamed, url.clone(), Some(PASSWORD)))
            .await
            .unwrap();
        let (_, rows) = service.set_tag_name_enabled(id, false).await.unwrap();
        assert_eq!(rows.len(), 3, "the pattern rows follow their parent");
        assert!(rows.iter().all(|row| !row.enabled));
        assert!(
            service
                .get_tag_name_by_id(id)
                .await
                .unwrap()
                .source_patterns
                .iter()
                .all(|p| !p.enabled)
        );

        let plain = TagNameCreate {
            name: format!("{name}-plain"),
            template_type: "substr".to_string(),
            template: "manual".to_string(),
            source_url: None,
            source_interval_secs: None,
            source_auth_user: None,
            source_auth_password: None,
            ..create(&renamed, url.clone(), Some(PASSWORD))
        };
        let update = service.update_tag_name(id, plain).await.unwrap();
        assert_eq!(update.removed_children.len(), 3);
        assert!(update.tag.source.is_none());
        let left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM tag_name WHERE source_parent_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(left, 0);

        let validation = service.create_tag_name(create("", url.clone(), None)).await;
        assert!(matches!(validation, Err(TagServiceError::Validation(_))));

        sqlx::query("DELETE FROM tag_name WHERE name LIKE $1")
            .bind(format!("{name}%"))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }
}
