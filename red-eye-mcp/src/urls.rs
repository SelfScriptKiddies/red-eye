use serde_json::{Value, json};
use url::Url;

use crate::config::MAX_STREAM_IDS;

// One link form for the frontend router and every tool result; the
// canonical parameter order is the contract the UI parses back.

pub const MAX_NAME_LEN: usize = 255;

#[derive(Debug, Default, PartialEq)]
pub struct ParsedUrl {
    pub service: Option<String>,
    pub streams: Vec<i64>,
    pub tag: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub packet: Option<i64>,
}

/// Normalized "scheme://host[:port]" comparison key; default ports are
/// dropped so :443 and bare https compare equal.
pub(crate) fn origin_of(raw: &str) -> Result<String, &'static str> {
    let u = Url::parse(raw).map_err(|_| "malformed url")?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err("only http and https are accepted");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("embedded credentials are not allowed");
    }
    let host = u
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("missing host")?
        .to_ascii_lowercase();
    let scheme_default = if u.scheme() == "https" { 443 } else { 80 };
    match u.port() {
        Some(p) if p != scheme_default => Ok(format!("{}://{}:{}", u.scheme(), host, p)),
        _ => Ok(format!("{}://{}", u.scheme(), host)),
    }
}

fn base_of(public_url: Option<&str>) -> Option<String> {
    Some(
        public_url
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .trim_end_matches('/')
            .to_string(),
    )
}

pub fn stream_url(public_url: Option<&str>, stream_id: i64) -> Option<String> {
    base_of(public_url).map(|base| format!("{}/packets?streams={}", base, stream_id))
}

pub fn packet_url(public_url: Option<&str>, stream_id: i64, packet_id: i64) -> Option<String> {
    base_of(public_url).map(|base| {
        format!(
            "{}/packets?streams={}&packet={}",
            base, stream_id, packet_id
        )
    })
}

pub fn make_url(public_url: &str, p: &ParsedUrl) -> Result<String, String> {
    if p.streams.len() > MAX_STREAM_IDS {
        return Err(format!(
            "at most {} streams fit in one link, got {}; split the selection",
            MAX_STREAM_IDS,
            p.streams.len()
        ));
    }
    if p.packet.is_some() && p.streams.len() != 1 {
        return Err("packet needs exactly one stream in the link".to_string());
    }
    for name in [&p.service, &p.tag].into_iter().flatten() {
        if name.chars().count() > MAX_NAME_LEN {
            return Err("service and tag names are limited to 255 characters".to_string());
        }
    }
    let mut q: Vec<String> = Vec::new();
    if let Some(v) = &p.service {
        q.push(format!("service={}", encode_query(v)));
    }
    if !p.streams.is_empty() {
        let list = p
            .streams
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        q.push(format!("streams={}", list));
    }
    if let Some(v) = &p.tag {
        q.push(format!("tag={}", encode_query(v)));
    }
    if let Some(v) = p.from {
        q.push(format!("from={}", v));
    }
    if let Some(v) = p.to {
        q.push(format!("to={}", v));
    }
    if let Some(v) = p.packet {
        q.push(format!("packet={}", v));
    }
    let base = public_url.trim().trim_end_matches('/');
    if q.is_empty() {
        return Ok(format!("{}/packets", base));
    }
    Ok(format!("{}/packets?{}", base, q.join("&")))
}

pub fn parse_url(raw: &str, public_url: Option<&str>) -> Result<ParsedUrl, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("invalid url: the url argument is missing or empty".to_string());
    }
    let u = Url::parse(raw).map_err(|_| "invalid url: malformed url".to_string())?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err("invalid url: only http and https links are accepted".to_string());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("invalid url: embedded credentials are not allowed".to_string());
    }
    if let Some(cfg) = public_url.map(str::trim).filter(|s| !s.is_empty()) {
        let expected = origin_of(cfg)
            .map_err(|why| format!("configuration error: MCP_PUBLIC_URL is invalid ({})", why))?;
        let actual = origin_of(raw).map_err(|why| format!("invalid url: {}", why))?;
        if actual != expected {
            return Err(format!(
                "rejected url: origin '{}' is not the configured Red Eye origin ({}); \
                 only links copied from the Red Eye UI are accepted",
                actual, expected
            ));
        }
    }
    if !u.path().starts_with("/packets") {
        return Err("invalid url: only /packets links are accepted".to_string());
    }

    let mut p = ParsedUrl::default();
    let mut multi: Option<String> = None;
    let mut single: Option<String> = None;
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "service" if p.service.is_none() => p.service = Some(v.into_owned()),
            "tag" if p.tag.is_none() => p.tag = Some(v.into_owned()),
            "streams" if multi.is_none() => multi = Some(v.into_owned()),
            "stream" if single.is_none() => single = Some(v.into_owned()),
            "from" => p.from = v.parse().ok(),
            "to" => p.to = v.parse().ok(),
            "packet" => p.packet = v.parse().ok(),
            _ => {}
        }
    }
    if let Some(v) = multi.or(single) {
        p.streams = parse_stream_ids(&v)?;
    }
    Ok(p)
}

fn parse_stream_ids(value: &str) -> Result<Vec<i64>, String> {
    if value.trim().is_empty() {
        return Err("invalid streams param: no stream ids given".to_string());
    }
    let mut ids = Vec::new();
    for tok in value.split(',') {
        let t = tok.trim();
        let id: i64 = t.parse().map_err(|_| {
            format!(
                "invalid streams param: '{}' is not a stream id",
                t.chars().take(40).collect::<String>()
            )
        })?;
        if id <= 0 {
            return Err(format!(
                "invalid streams param: stream ids must be positive, got {}",
                id
            ));
        }
        ids.push(id);
    }
    if ids.len() > MAX_STREAM_IDS {
        return Err(format!(
            "rejected url: the link lists {} streams but this tool reads at most {} per \
             call; split the selection",
            ids.len(),
            MAX_STREAM_IDS
        ));
    }
    Ok(ids)
}

/// The link is added only when the result carries an id and a public
/// url is configured, so decoration never fabricates a wrong link.
pub fn decorate(tool: &str, value: &mut Value, public_url: Option<&str>) {
    match tool {
        "search_streams" => {
            if let Some(rows) = value.as_array_mut() {
                for row in rows.iter_mut() {
                    let id = row.get("id").and_then(|v| v.as_i64());
                    put_stream_url(row, id, public_url);
                }
            }
        }
        // Search hits point at the packet when the row carries one, so
        // the operator lands on the payload, not the stream list.
        "search_text" | "search_http" => {
            if let Some(rows) = value.get_mut("items").and_then(|v| v.as_array_mut()) {
                for row in rows.iter_mut() {
                    let stream_id = row.get("stream_id").and_then(|v| v.as_i64());
                    let packet_id = row.get("packet_id").and_then(|v| v.as_i64());
                    let link = match (stream_id, packet_id) {
                        (Some(s), Some(p)) => packet_url(public_url, s, p),
                        (Some(s), None) => stream_url(public_url, s),
                        _ => None,
                    };
                    insert_url(row, link);
                }
            }
        }
        "search_grpc" => {
            if let Some(rows) = value.get_mut("items").and_then(|v| v.as_array_mut()) {
                for row in rows.iter_mut() {
                    let id = row.get("stream_id").and_then(|v| v.as_i64());
                    put_stream_url(row, id, public_url);
                }
            }
        }
        "list_related_streams" | "get_selected_streams" => {
            if let Some(rows) = value.get_mut("streams").and_then(|v| v.as_array_mut()) {
                for row in rows.iter_mut() {
                    let id = row
                        .get("stream_id")
                        .and_then(|v| v.as_i64())
                        .or_else(|| {
                            row.get("summary")
                                .and_then(|s| s.get("id"))
                                .and_then(|v| v.as_i64())
                        })
                        .or_else(|| row.get("id").and_then(|v| v.as_i64()));
                    put_stream_url(row, id, public_url);
                }
            }
        }
        "get_stream_summary" => {
            let link = value
                .get("stream")
                .and_then(|s| s.get("id"))
                .and_then(|v| v.as_i64())
                .and_then(|id| stream_url(public_url, id));
            insert_url(value, link.clone());
            if let (Some(u), Some(s)) = (
                link,
                value.get_mut("stream").and_then(|v| v.as_object_mut()),
            ) {
                s.insert("url".to_string(), json!(u));
            }
        }
        "get_stream_messages" | "get_stream_tags" => {
            let link = value
                .get("stream_id")
                .and_then(|v| v.as_i64())
                .and_then(|id| stream_url(public_url, id));
            insert_url(value, link);
        }
        "get_packet" => {
            let link = match (
                value.get("id").and_then(|v| v.as_i64()),
                value.get("stream_id").and_then(|v| v.as_i64()),
            ) {
                (Some(id), Some(sid)) => packet_url(public_url, sid, id),
                _ => None,
            };
            insert_url(value, link);
        }
        _ => {}
    }
}

fn insert_url(value: &mut Value, link: Option<String>) {
    if let (Some(u), Some(obj)) = (link, value.as_object_mut()) {
        obj.insert("url".to_string(), json!(u));
    }
}

fn put_stream_url(row: &mut Value, id: Option<i64>, public_url: Option<&str>) {
    insert_url(row, id.and_then(|id| stream_url(public_url, id)));
}

pub async fn run_tool(tool: &str, args: &Value, public_url: Option<&str>) -> Result<Value, String> {
    match tool {
        "parse_url" => {
            let raw = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or("missing string argument 'url'")?;
            let p = parse_url(raw, public_url)?;
            Ok(present_params(&p))
        }
        "make_url" => {
            let name = |k: &str| -> Option<String> {
                args.get(k)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| args.get(k).and_then(|v| v.as_i64()).map(|i| i.to_string()))
            };
            let p = ParsedUrl {
                service: name("service"),
                streams: args
                    .get("streams")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_i64()).collect())
                    .unwrap_or_default(),
                tag: name("tag"),
                from: args.get("from").and_then(|v| v.as_i64()),
                to: args.get("to").and_then(|v| v.as_i64()),
                packet: args.get("packet").and_then(|v| v.as_i64()),
            };
            let base = public_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("configuration error: MCP_PUBLIC_URL is not set")?;
            Ok(json!({"url": make_url(base, &p)?}))
        }
        _ => Err(format!("unknown tool '{}'", tool)),
    }
}

fn present_params(p: &ParsedUrl) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(v) = &p.service {
        obj.insert("service".to_string(), json!(v));
    }
    if !p.streams.is_empty() {
        obj.insert("streams".to_string(), json!(p.streams));
    }
    if let Some(v) = &p.tag {
        obj.insert("tag".to_string(), json!(v));
    }
    if let Some(v) = p.from {
        obj.insert("from".to_string(), json!(v));
    }
    if let Some(v) = p.to {
        obj.insert("to".to_string(), json!(v));
    }
    if let Some(v) = p.packet {
        obj.insert("packet".to_string(), json!(v));
    }
    Value::Object(obj)
}

fn encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://red-eye.example.com";

    fn parsed(
        service: Option<&str>,
        streams: Vec<i64>,
        tag: Option<&str>,
        from: Option<i64>,
        to: Option<i64>,
        packet: Option<i64>,
    ) -> ParsedUrl {
        ParsedUrl {
            service: service.map(|s| s.to_string()),
            streams,
            tag: tag.map(|s| s.to_string()),
            from,
            to,
            packet,
        }
    }

    #[test]
    fn parse_url_round_trips_make_url() {
        let p = parsed(
            Some("web"),
            vec![7],
            Some("flag"),
            Some(10),
            Some(20),
            Some(99),
        );
        let url = make_url(ORIGIN, &p).unwrap();
        assert_eq!(
            url,
            "https://red-eye.example.com/packets?service=web&streams=7&tag=flag&from=10&to=20&packet=99"
        );
        assert_eq!(parse_url(&url, Some(ORIGIN)).unwrap(), p);

        let multi = parsed(None, vec![7, 8], None, None, None, None);
        let url = make_url(ORIGIN, &multi).unwrap();
        assert_eq!(url, "https://red-eye.example.com/packets?streams=7,8");
        assert_eq!(parse_url(&url, Some(ORIGIN)).unwrap(), multi);

        let named = parsed(Some("web app"), vec![3], None, None, None, None);
        let url = make_url(ORIGIN, &named).unwrap();
        assert_eq!(parse_url(&url, Some(ORIGIN)).unwrap(), named);

        let single = parse_url(
            "https://red-eye.example.com/packets?stream=42&tag=alert",
            Some(ORIGIN),
        )
        .unwrap();
        assert_eq!(single.streams, vec![42]);
        assert_eq!(single.tag.as_deref(), Some("alert"));

        assert!(
            parse_url("https://red-eye.example.com/other?streams=1", Some(ORIGIN)).is_err(),
            "only /packets paths are accepted"
        );
        assert!(
            parse_url(
                "https://red-eye.example.com/packets?streams=1,,2",
                Some(ORIGIN)
            )
            .is_err(),
            "no empty token between commas"
        );
    }

    #[test]
    fn parse_url_rejects_foreign_origin_when_configured() {
        assert!(
            parse_url("https://evil.example.com/packets?streams=1", Some(ORIGIN)).is_err(),
            "foreign origin"
        );
        assert!(
            parse_url("http://red-eye.example.com/packets?streams=1", Some(ORIGIN)).is_err(),
            "scheme is part of the origin"
        );
        assert!(
            parse_url(
                "https://red-eye.example.com:8443/packets?streams=1",
                Some(ORIGIN)
            )
            .is_err(),
            "port is part of the origin"
        );
        // Without a configured origin there is nothing to compare against.
        assert!(parse_url("https://other.example.com/packets?streams=1", None).is_ok());
    }

    #[test]
    fn parse_url_rejects_non_http_and_credentials() {
        assert!(parse_url("ftp://red-eye.example.com/packets?streams=1", None).is_err());
        assert!(parse_url("file:///packets?streams=1", None).is_err());
        assert!(parse_url("https://user@red-eye.example.com/packets?streams=1", None).is_err());
        assert!(
            parse_url(
                "https://user:pw@red-eye.example.com/packets?streams=1",
                None
            )
            .is_err(),
            "embedded credentials"
        );
    }

    #[test]
    fn make_url_rejects_more_than_25_streams() {
        let over = ParsedUrl {
            streams: (1..=26).collect(),
            ..Default::default()
        };
        let err = make_url(ORIGIN, &over).unwrap_err();
        assert!(err.contains("25"), "err: {}", err);
        let at_cap = ParsedUrl {
            streams: (1..=25).collect(),
            ..Default::default()
        };
        assert!(make_url(ORIGIN, &at_cap).is_ok());
    }

    #[test]
    fn make_url_requires_one_stream_for_a_packet() {
        let none = ParsedUrl {
            packet: Some(9),
            ..Default::default()
        };
        assert!(make_url(ORIGIN, &none).is_err());
        let two = ParsedUrl {
            streams: vec![1, 2],
            packet: Some(9),
            ..Default::default()
        };
        assert!(make_url(ORIGIN, &two).is_err());
        let one = ParsedUrl {
            streams: vec![5],
            packet: Some(9),
            ..Default::default()
        };
        assert_eq!(
            make_url(ORIGIN, &one).unwrap(),
            "https://red-eye.example.com/packets?streams=5&packet=9"
        );
        let long = ParsedUrl {
            service: Some("n".repeat(256)),
            ..Default::default()
        };
        assert!(make_url(ORIGIN, &long).is_err(), "names stay under 255");
    }

    #[test]
    fn decorate_adds_urls_to_streams_and_packets() {
        let mut search = json!([{"id": 7, "service_name": "web"}, {"id": 8}]);
        decorate("search_streams", &mut search, Some(ORIGIN));
        assert_eq!(
            search[0]["url"],
            json!("https://red-eye.example.com/packets?streams=7")
        );
        assert_eq!(
            search[1]["url"],
            json!("https://red-eye.example.com/packets?streams=8")
        );

        let mut related = json!({"base_stream_id": 1, "streams": [{"id": 3}]});
        decorate("list_related_streams", &mut related, Some(ORIGIN));
        assert_eq!(
            related["streams"][0]["url"],
            json!("https://red-eye.example.com/packets?streams=3")
        );

        let mut selected = json!({
            "streams": [{"stream_id": 5, "summary": {"id": 5}, "messages": {}}],
            "failed_ids": []
        });
        decorate("get_selected_streams", &mut selected, Some(ORIGIN));
        assert_eq!(
            selected["streams"][0]["url"],
            json!("https://red-eye.example.com/packets?streams=5")
        );

        let mut summary = json!({"stream": {"id": 7}, "tags": []});
        decorate("get_stream_summary", &mut summary, Some(ORIGIN));
        assert_eq!(
            summary["url"],
            json!("https://red-eye.example.com/packets?streams=7")
        );
        assert_eq!(
            summary["stream"]["url"],
            json!("https://red-eye.example.com/packets?streams=7")
        );

        let mut messages = json!({"stream_id": 7, "packets": []});
        decorate("get_stream_messages", &mut messages, Some(ORIGIN));
        assert_eq!(
            messages["url"],
            json!("https://red-eye.example.com/packets?streams=7")
        );

        let mut packet = json!({"id": 99, "stream_id": 7});
        decorate("get_packet", &mut packet, Some(ORIGIN));
        assert_eq!(
            packet["url"],
            json!("https://red-eye.example.com/packets?streams=7&packet=99")
        );

        let mut bare = json!([{"id": 7}]);
        decorate("search_streams", &mut bare, None);
        assert!(bare[0].get("url").is_none(), "no public url, no link");
    }

    #[test]
    fn decorate_links_search_hits_to_their_packet() {
        let mut text = json!({"hits": 1, "items": [
            {"packet_id": 99, "stream_id": 7, "snippet": "flag"},
            {"packet_id": 100, "stream_id": 8, "snippet": "x"}
        ]});
        decorate("search_text", &mut text, Some(ORIGIN));
        assert_eq!(
            text["items"][0]["url"],
            json!("https://red-eye.example.com/packets?streams=7&packet=99")
        );
        assert_eq!(
            text["items"][1]["url"],
            json!("https://red-eye.example.com/packets?streams=8&packet=100")
        );

        let mut http = json!({"hits": 1, "items": [
            {"message_id": 5, "stream_id": 7, "packet_id": 99}
        ]});
        decorate("search_http", &mut http, Some(ORIGIN));
        assert_eq!(
            http["items"][0]["url"],
            json!("https://red-eye.example.com/packets?streams=7&packet=99")
        );

        let mut grpc = json!({"hits": 1, "items": [
            {"message_id": 6, "stream_id": 9}
        ]});
        decorate("search_grpc", &mut grpc, Some(ORIGIN));
        assert_eq!(
            grpc["items"][0]["url"],
            json!("https://red-eye.example.com/packets?streams=9")
        );

        let mut no_url = json!({"hits": 0, "items": [{"packet_id": 1, "stream_id": 2}]});
        decorate("search_text", &mut no_url, None);
        assert!(
            no_url["items"][0].get("url").is_none(),
            "no public url, no link"
        );
    }

    #[tokio::test]
    async fn run_tool_answers_parse_and_make() {
        let out = run_tool(
            "parse_url",
            &json!({"url": "https://a.test/packets?service=web&streams=1,2&from=5"}),
            None,
        )
        .await
        .unwrap();
        assert_eq!(out, json!({"service": "web", "streams": [1, 2], "from": 5}));

        let err = run_tool("make_url", &json!({"streams": [1]}), None)
            .await
            .unwrap_err();
        assert_eq!(err, "configuration error: MCP_PUBLIC_URL is not set");

        let out = run_tool("make_url", &json!({"streams": [1]}), Some(ORIGIN))
            .await
            .unwrap();
        assert_eq!(
            out,
            json!({"url": "https://red-eye.example.com/packets?streams=1"})
        );
    }
}
