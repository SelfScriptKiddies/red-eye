use std::process::Command;

use anyhow::{bail, Result};
use log::{debug, info, warn};
use serde::Deserialize;

const TABLE_NAME: &str = "red-eye-agent";
const CHAIN_NAME: &str = "prerouting";

/// Accepts both a bare address and a CIDR-styled one ("10.0.0.1/32") —
/// stream IPs are stored CIDR-style and older frontends sent them verbatim;
/// the /prefix is simply ignored (a ban is always /32-equivalent).
fn validate_ip(ip: &str) -> Result<()> {
    use std::net::IpAddr;
    let bare = ip.trim().split('/').next().unwrap_or(ip.trim());
    bare.parse::<IpAddr>()
        .map_err(|_| anyhow::anyhow!("Invalid IP address: {}", ip))?;
    Ok(())
}

/// Match expression of a ban. An `inet` table needs the family prefix:
/// `ip saddr` never matches an IPv6 packet.
fn ban_match(ip: &str) -> Result<String> {
    use std::net::IpAddr;
    let bare = ip.trim().split('/').next().unwrap_or(ip.trim());
    let family = match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "ip",
        Ok(IpAddr::V6(_)) => "ip6",
        Err(_) => bail!("Invalid IP address: {}", ip),
    };
    Ok(format!("{} saddr {}", family, ip.trim()))
}

/// Delete the table a killed predecessor left behind: its redirect sends
/// service traffic to a dead port until protection is installed again.
pub fn purge_stale_table() {
    match run_nft(&format!("delete table inet {}", TABLE_NAME)) {
        Ok(_) => warn!(
            "Deleted nftables table '{}' left behind by a previous run",
            TABLE_NAME
        ),
        Err(e) => debug!("No nftables table to purge: {}", e),
    }
}

/// True when the `nft` binary exists and runs (probed once, cached). The
/// heartbeat reports it so the UI can explain why proxy/ban buttons fail
/// on hosts without nftables instead of failing silently.
pub fn nft_binary_available() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let ok = Command::new("nft")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            CACHE.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
            ok
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedirectRule {
    pub protocol: String,
    pub original_port: u16,
    pub redirect_port: u16,
}

pub struct NftablesManager {
    initialized: bool,
    rules: Vec<RedirectRule>,
    banned_ips: Vec<String>,
}

impl NftablesManager {
    pub fn new() -> Self {
        Self {
            initialized: false,
            rules: Vec::new(),
            banned_ips: Vec::new(),
        }
    }

    /// Replace all redirect rules with a new set.
    pub fn apply_rules(&mut self, rules: Vec<RedirectRule>) -> Result<()> {
        let previous = self.rules.clone();
        self.rules = rules;
        if let Err(e) = self.ensure_table().and_then(|()| self.rewrite_chain()) {
            self.rules = previous;
            return Err(e);
        }
        info!("Applied {} nftables redirect rules", self.rules.len());
        Ok(())
    }

    /// Add a single redirect rule (for auto-management by harpoon proxy).
    /// Identity is (protocol, original_port): TCP and UDP redirects on the
    /// same numeric port are independent rules.
    pub fn add_redirect(&mut self, rule: RedirectRule) -> Result<()> {
        // Deduplicate: if the same rule exists, skip; a different target
        // for the same (protocol, port) replaces it.
        if let Some(existing) = self
            .rules
            .iter()
            .position(|r| r.original_port == rule.original_port && r.protocol == rule.protocol)
        {
            if self.rules[existing].redirect_port == rule.redirect_port {
                debug!(
                    "nftables redirect {} {} -> {} already exists, skipping",
                    rule.protocol, rule.original_port, rule.redirect_port
                );
                return Ok(());
            }
            self.rules.remove(existing);
            self.rules.push(rule);
            return self.rewrite_chain();
        }

        self.ensure_table()?;
        self.add_redirect_rule(&rule)?;
        info!(
            "Added nftables redirect: {} {} -> {}",
            rule.protocol, rule.original_port, rule.redirect_port
        );
        self.rules.push(rule);
        Ok(())
    }

    /// Remove redirect rules for a specific (protocol, original port)
    /// pair. A TCP removal must never drop a UDP rule on the same port.
    pub fn remove_redirect(&mut self, protocol: &str, original_port: u16) -> Result<()> {
        let had_rules = self.rules.len();
        self.rules
            .retain(|r| !(r.original_port == original_port && r.protocol == protocol));
        // Rewritten even when the bookkeeping did not change: a rule that
        // reached the kernel by another path goes away too.
        self.rewrite_chain()?;
        if self.rules.len() < had_rules {
            info!(
                "Removed nftables redirect for {} port {}",
                protocol, original_port
            );
        }
        Ok(())
    }

    /// Ban an IP address (drop all traffic from it).
    pub fn ban_ip(&mut self, ip: &str) -> Result<()> {
        validate_ip(ip)?;
        if self.banned_ips.iter().any(|b| b == ip) {
            return Ok(());
        }
        self.ensure_table()?;
        // Prepend: a redirect is a terminal verdict, so a ban appended
        // behind one never sees traffic to a protected service.
        run_nft(&format!(
            "insert rule inet {} {} {} drop",
            TABLE_NAME,
            CHAIN_NAME,
            ban_match(ip)?
        ))?;
        self.banned_ips.push(ip.to_string());
        info!("Banned IP: {}", ip);
        Ok(())
    }

    /// Unban an IP address.
    pub fn unban_ip(&mut self, ip: &str) -> Result<()> {
        validate_ip(ip)?;
        self.banned_ips.retain(|i| i != ip);
        if self.initialized {
            self.rewrite_chain()?;
        }
        info!("Unbanned IP: {}", ip);
        Ok(())
    }

    /// List currently banned IPs.
    pub fn banned_ips(&self) -> &[String] {
        &self.banned_ips
    }

    /// Flush the chain and rebuild it from the bookkeeping, bans first: a
    /// redirect is a terminal verdict and would hide the bans behind it.
    fn rewrite_chain(&mut self) -> Result<()> {
        if !self.initialized {
            return Ok(());
        }
        self.flush_chain()?;
        for ip in &self.banned_ips {
            run_nft(&format!(
                "add rule inet {} {} {} drop",
                TABLE_NAME,
                CHAIN_NAME,
                ban_match(ip)?
            ))?;
        }
        for rule in &self.rules {
            self.add_redirect_rule(rule)?;
        }
        Ok(())
    }

    /// Delete the entire nftables table.
    pub fn clear(&mut self) -> Result<()> {
        if self.initialized {
            match run_nft(&format!("delete table inet {}", TABLE_NAME)) {
                Ok(_) => info!("Cleared all nftables rules"),
                Err(e) => warn!("Failed to clear nftables table: {}", e),
            }
            self.initialized = false;
        }
        self.rules.clear();
        Ok(())
    }

    /// Current active rules (for status reporting).
    pub fn active_rules(&self) -> &[RedirectRule] {
        &self.rules
    }

    fn ensure_table(&mut self) -> Result<()> {
        if self.initialized {
            return Ok(());
        }

        // A table found here was not built by this process: replace it
        // instead of layering rules over redirects of unknown targets.
        let _ = run_nft(&format!("delete table inet {}", TABLE_NAME));
        run_nft(&format!("add table inet {}", TABLE_NAME))?;
        run_nft(&format!(
            "add chain inet {} {} {{ type nat hook prerouting priority dstnat \\; }}",
            TABLE_NAME, CHAIN_NAME
        ))?;

        self.initialized = true;
        debug!("nftables table '{}' initialized", TABLE_NAME);
        Ok(())
    }

    fn flush_chain(&self) -> Result<()> {
        run_nft(&format!("flush chain inet {} {}", TABLE_NAME, CHAIN_NAME))
    }

    fn add_redirect_rule(&self, rule: &RedirectRule) -> Result<()> {
        if rule.protocol != "tcp" && rule.protocol != "udp" {
            bail!("Invalid protocol: {}", rule.protocol);
        }
        run_nft(&format!(
            "add rule inet {} {} {} dport {} redirect to :{}",
            TABLE_NAME, CHAIN_NAME, rule.protocol, rule.original_port, rule.redirect_port
        ))
    }
}

impl Drop for NftablesManager {
    fn drop(&mut self) {
        if self.initialized {
            let _ = self.clear();
        }
    }
}

fn run_nft(cmd: &str) -> Result<()> {
    let full_cmd = format!("nft {}", cmd);
    debug!("Running: {}", full_cmd);

    let output = Command::new("sh").arg("-c").arg(&full_cmd).output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nft command failed: {}", stderr.trim());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bans_carry_the_address_family() {
        assert_eq!(ban_match("10.0.0.1").unwrap(), "ip saddr 10.0.0.1");
        assert_eq!(ban_match("10.0.0.1/32").unwrap(), "ip saddr 10.0.0.1/32");
        assert_eq!(ban_match("fd00::1").unwrap(), "ip6 saddr fd00::1");
        assert!(ban_match("bogus").is_err());
    }

    #[test]
    fn remove_keeps_the_other_transport_and_the_bans() {
        let mut nft = NftablesManager::new();
        nft.banned_ips = vec!["10.0.0.1".into()];
        nft.rules = vec![
            RedirectRule {
                protocol: "tcp".into(),
                original_port: 17001,
                redirect_port: 27001,
            },
            RedirectRule {
                protocol: "tcp".into(),
                original_port: 17002,
                redirect_port: 27002,
            },
            RedirectRule {
                protocol: "udp".into(),
                original_port: 17001,
                redirect_port: 37001,
            },
        ];
        // Without a table in the kernel nothing is rewritten: the test
        // host must stay untouched, only the bookkeeping changes.
        nft.remove_redirect("tcp", 17001).unwrap();
        let ports: Vec<(String, u16)> = nft
            .rules
            .iter()
            .map(|r| (r.protocol.clone(), r.original_port))
            .collect();
        assert_eq!(ports, vec![("tcp".into(), 17002), ("udp".into(), 17001)]);
        assert_eq!(nft.banned_ips, vec!["10.0.0.1".to_string()]);
    }
}
