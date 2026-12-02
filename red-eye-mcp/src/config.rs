use std::time::Duration;

pub const DEFAULT_BACKEND_URL: &str = "http://backend:8000";
pub const DEFAULT_BIND: &str = "0.0.0.0:8081";

/// Bounded defaults; not operator-tunable per request.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
pub const MAX_JSON_DEPTH: usize = 12;
pub const DRYRUN_TTL_SECS: u64 = 300;
pub const DRYRUN_MAX_OPS: usize = 32;
pub const BACKEND_TIMEOUT_SECS: u64 = 5;

/// Stream ids accepted per get_selected_streams call.
pub const MAX_STREAM_IDS: usize = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub rate_per_token: u32,
    pub rate_per_addr: u32,
    pub rate_window_secs: u64,
    pub max_concurrent: usize,
    pub session_idle_secs: u64,
    pub max_sessions: usize,
}

// Sessions are released only by a client DELETE, so max_sessions covers
// the whole idle horizon instead of the old 64-slot hard cap.
pub const DEFAULT_LIMITS: Limits = Limits {
    rate_per_token: 300,
    rate_per_addr: 600,
    rate_window_secs: 60,
    max_concurrent: 8,
    session_idle_secs: 28800,
    max_sessions: 256,
};

fn parse_limit<T: std::str::FromStr + Default + PartialEq>(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: T,
) -> Result<T, String> {
    let Some(raw) = get(name) else {
        return Ok(default);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(default);
    }
    match raw.parse::<T>() {
        // Integer default is 0, so T::default() is the rejected zero value.
        Ok(v) if v == T::default() => Err(format!("{} must be greater than zero", name)),
        Ok(v) => Ok(v),
        Err(_) => Err(format!("invalid {}: '{}'", name, raw)),
    }
}

impl Limits {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Limits, String> {
        let d = DEFAULT_LIMITS;
        Ok(Limits {
            rate_per_token: parse_limit(&get, "MCP_RATE_LIMIT_TOKEN", d.rate_per_token)?,
            rate_per_addr: parse_limit(&get, "MCP_RATE_LIMIT_ADDR", d.rate_per_addr)?,
            rate_window_secs: parse_limit(&get, "MCP_RATE_WINDOW_SECS", d.rate_window_secs)?,
            max_concurrent: parse_limit(&get, "MCP_MAX_CONCURRENT", d.max_concurrent)?,
            session_idle_secs: parse_limit(&get, "MCP_SESSION_IDLE_SECS", d.session_idle_secs)?,
            max_sessions: parse_limit(&get, "MCP_MAX_SESSIONS", d.max_sessions)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    ReadOnly,
    FullControl,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub backend_url: String,
    pub service_token: String,
    pub mode: Mode,
    pub bind: String,
    /// Public origin of the Red Eye UI; get_selected_streams accepts only
    /// links on it. Absent/invalid -> the tool fails closed per call.
    pub public_url: Option<String>,
    pub limits: Limits,
}

impl Config {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Config, String> {
        let limits = Limits::from_lookup(&get)?;
        let backend_url = get("RED_EYE_BACKEND_URL")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BACKEND_URL.to_string());
        // Empty token boots fail-closed: requests are rejected until an
        // operator generates the credential in Settings.
        let service_token = get("MCP_SERVICE_TOKEN")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let mode = match get("MCP_MODE").unwrap_or_default().trim() {
            "" | "read_only" => Mode::ReadOnly,
            "full_control" => Mode::FullControl,
            other => {
                return Err(format!(
                    "unknown MCP_MODE '{}', use read_only or full_control",
                    other
                ));
            }
        };
        let allow = get("MCP_ALLOW_FULL_CONTROL")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if mode == Mode::FullControl && !allow {
            return Err(
                "MCP_MODE=full_control also requires MCP_ALLOW_FULL_CONTROL=true: \
                 full control is a deliberate redeployment, never a default"
                    .to_string(),
            );
        }
        let bind = get("MCP_BIND")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BIND.to_string());
        let public_url = get("MCP_PUBLIC_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Ok(Config {
            backend_url: backend_url.trim_end_matches('/').to_string(),
            service_token,
            mode,
            bind,
            public_url,
            limits,
        })
    }

    pub fn from_env() -> Result<Config, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }
}

pub fn backend_timeout() -> Duration {
    Duration::from_secs(BACKEND_TIMEOUT_SECS)
}

// Host check stays meaningful: wildcard bind names are never accepted,
// otherwise any Host header would pass while nothing is pinned down.
pub fn allowed_hosts(public_url: Option<&str>, bind: &str) -> Vec<String> {
    let mut hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(host) = public_url
        .and_then(|u| url::Url::parse(u).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .filter(|h| !h.is_empty())
    {
        hosts.push(host);
    }
    let bind_host = bind.rsplit_once(':').map(|(h, _)| h).unwrap_or(bind);
    if !bind_host.is_empty() && bind_host != "0.0.0.0" && bind_host != "::" {
        hosts.push(bind_host.to_string());
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + use<'a> {
        move |name: &str| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn limits_default_to_the_spec_values() {
        let l = Limits::from_lookup(|_| None).unwrap();
        assert_eq!(l, DEFAULT_LIMITS);
        assert_eq!(l.rate_per_token, 300);
        assert_eq!(l.rate_per_addr, 600);
        assert_eq!(l.rate_window_secs, 60);
        assert_eq!(l.max_concurrent, 8);
        assert_eq!(l.session_idle_secs, 28800);
        assert_eq!(l.max_sessions, 256);
    }

    #[test]
    fn limits_read_environment_overrides() {
        let get = lookup(&[
            ("MCP_RATE_LIMIT_TOKEN", "1000"),
            ("MCP_SESSION_IDLE_SECS", "60"),
        ]);
        let l = Limits::from_lookup(get).unwrap();
        assert_eq!(l.rate_per_token, 1000);
        assert_eq!(l.session_idle_secs, 60);
        assert_eq!(l.rate_per_addr, DEFAULT_LIMITS.rate_per_addr);
        assert_eq!(l.rate_window_secs, DEFAULT_LIMITS.rate_window_secs);
        assert_eq!(l.max_concurrent, DEFAULT_LIMITS.max_concurrent);
        assert_eq!(l.max_sessions, DEFAULT_LIMITS.max_sessions);
    }

    #[test]
    fn limits_reject_zero_and_garbage() {
        for value in ["0", "abc"] {
            let vars = [("MCP_RATE_LIMIT_ADDR", value)];
            let get = lookup(&vars);
            let err = Limits::from_lookup(get).unwrap_err();
            assert!(err.contains("MCP_RATE_LIMIT_ADDR"), "err: {}", err);
        }
    }

    #[test]
    fn allowed_hosts_include_public_origin_and_bind() {
        let hosts = allowed_hosts(Some("https://analyzer.example.test/ui"), "0.0.0.0:8081");
        assert!(hosts.contains(&"analyzer.example.test".to_string()));
        assert!(hosts.contains(&"localhost".to_string()));
        assert!(hosts.contains(&"127.0.0.1".to_string()));
        assert!(hosts.contains(&"::1".to_string()));
        assert!(!hosts.contains(&"0.0.0.0".to_string()));
    }

    #[test]
    fn allowed_hosts_keep_a_specific_bind_host() {
        let hosts = allowed_hosts(None, "10.0.0.5:8081");
        assert!(hosts.contains(&"10.0.0.5".to_string()));
    }
}
