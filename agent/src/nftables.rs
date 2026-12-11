use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use anyhow::{bail, Result};
use log::{debug, info, warn};
use serde::Deserialize;

const TABLE_NAME: &str = "red-eye-agent";
const CHAIN_NAME: &str = "prerouting";
const PROTOCOLS: [&str; 2] = ["tcp", "udp"];

type Nft = Arc<dyn Fn(&[&str], Option<&str>) -> Result<()> + Send + Sync>;

/// Accepts a bare address and a CIDR-styled one ("10.0.0.1/32"); the
/// prefix is ignored, a ban always applies to the full address.
fn parse_ban(ip: &str) -> Result<IpAddr> {
    if ip.chars().any(char::is_control) {
        bail!("Invalid IP address: {:?}", ip);
    }
    let trimmed = ip.trim();
    let (address, prefix) = match trimmed.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (trimmed, None),
    };
    let address: IpAddr = address
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid IP address: {:?}", ip))?;
    if let Some(prefix) = prefix {
        let max = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        match prefix.parse::<u8>() {
            Ok(prefix) if prefix <= max => {}
            _ => bail!("Invalid IP address: {:?}", ip),
        }
    }
    Ok(address)
}

/// Match expression of a ban. An `inet` table needs the family prefix:
/// `ip saddr` never matches an IPv6 packet.
fn ban_match(ip: IpAddr) -> String {
    let family = if ip.is_ipv4() { "ip" } else { "ip6" };
    format!("{} saddr {}", family, ip)
}

fn chain_script(banned_ips: &[IpAddr], rules: &[RedirectRule]) -> Result<String> {
    for rule in rules {
        if !PROTOCOLS.contains(&rule.protocol.as_str()) {
            bail!("Invalid protocol: {}", rule.protocol);
        }
    }
    let mut script = String::new();
    // `add table` and `add chain` accept objects that already exist, so the
    // same script recreates a table removed from the outside.
    script.push_str(&format!("add table inet {}\n", TABLE_NAME));
    script.push_str(&format!(
        "add chain inet {} {} {{ type nat hook prerouting priority dstnat; }}\n",
        TABLE_NAME, CHAIN_NAME
    ));
    script.push_str(&format!("flush chain inet {} {}\n", TABLE_NAME, CHAIN_NAME));
    // Bans come first: a redirect is a terminal verdict and would hide
    // the bans behind it.
    for ip in banned_ips {
        script.push_str(&format!(
            "add rule inet {} {} {} drop\n",
            TABLE_NAME,
            CHAIN_NAME,
            ban_match(*ip)
        ));
    }
    for rule in rules {
        script.push_str(&format!(
            "add rule inet {} {} {} dport {} redirect to :{}\n",
            TABLE_NAME, CHAIN_NAME, rule.protocol, rule.original_port, rule.redirect_port
        ));
    }
    Ok(script)
}

/// Delete the table a killed predecessor left behind: its redirect sends
/// service traffic to a dead port until protection is installed again.
pub fn purge_stale_table() {
    purge_stale_table_with(Path::new("nft"));
}

fn purge_stale_table_with(binary: &Path) {
    match run_nft_with(binary, &["delete", "table", "inet", TABLE_NAME], None) {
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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RedirectRule {
    pub protocol: String,
    pub original_port: u16,
    pub redirect_port: u16,
}

pub struct NftablesManager {
    initialized: bool,
    rules: Vec<RedirectRule>,
    banned_ips: Vec<IpAddr>,
    nft: Nft,
}

impl NftablesManager {
    pub fn new() -> Self {
        Self::with_runner(Arc::new(|args: &[&str], script: Option<&str>| {
            run_nft(args, script)
        }))
    }

    pub fn with_runner(nft: Nft) -> Self {
        Self {
            initialized: false,
            rules: Vec::new(),
            banned_ips: Vec::new(),
            nft,
        }
    }

    /// Replace all redirect rules with a new set.
    pub fn apply_rules(&mut self, rules: Vec<RedirectRule>) -> Result<()> {
        let previous = self.rules.clone();
        let was_initialized = self.initialized;
        self.rules = rules;
        if let Err(e) = self.install() {
            self.rules = previous;
            self.initialized = was_initialized;
            return Err(e);
        }
        info!("Applied {} nftables redirect rules", self.rules.len());
        Ok(())
    }

    /// Add a single redirect rule (for auto-management by harpoon proxy).
    /// Identity is (protocol, original_port): TCP and UDP redirects on the
    /// same numeric port are independent rules.
    pub fn add_redirect(&mut self, rule: RedirectRule) -> Result<()> {
        let existing = self
            .rules
            .iter()
            .position(|r| r.original_port == rule.original_port && r.protocol == rule.protocol);
        if let Some(existing) = existing {
            if self.rules[existing].redirect_port == rule.redirect_port {
                debug!(
                    "nftables redirect {} {} -> {} already exists, skipping",
                    rule.protocol, rule.original_port, rule.redirect_port
                );
                return Ok(());
            }
        }

        let previous = self.rules.clone();
        let was_initialized = self.initialized;
        match existing {
            Some(existing) => self.rules[existing] = rule.clone(),
            None => self.rules.push(rule.clone()),
        }
        if let Err(e) = self.install() {
            self.rules = previous;
            self.initialized = was_initialized;
            return Err(e);
        }
        info!(
            "Added nftables redirect: {} {} -> {}",
            rule.protocol, rule.original_port, rule.redirect_port
        );
        Ok(())
    }

    /// Remove redirect rules for a specific (protocol, original port)
    /// pair. A TCP removal must never drop a UDP rule on the same port.
    pub fn remove_redirect(&mut self, protocol: &str, original_port: u16) -> Result<()> {
        let previous = self.rules.clone();
        let had_rules = self.rules.len();
        self.rules
            .retain(|r| !(r.original_port == original_port && r.protocol == protocol));
        if let Err(e) = self.rebuild() {
            self.rules = previous;
            return Err(e);
        }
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
        let ip = parse_ban(ip)?;
        if self.banned_ips.contains(&ip) {
            return Ok(());
        }
        let was_initialized = self.initialized;
        self.banned_ips.push(ip);
        let applied = if was_initialized {
            let script = format!(
                "insert rule inet {} {} {} drop\n",
                TABLE_NAME,
                CHAIN_NAME,
                ban_match(ip)
            );
            // A rejected insert means the table is gone; install() rebuilds it.
            match (self.nft)(&["-f", "-"], Some(&script)) {
                Ok(()) => Ok(()),
                Err(_) => self.install(),
            }
        } else {
            self.install()
        };
        if let Err(e) = applied {
            self.banned_ips.pop();
            self.initialized = was_initialized;
            return Err(e);
        }
        info!("Banned IP: {}", ip);
        Ok(())
    }

    /// Unban an IP address.
    pub fn unban_ip(&mut self, ip: &str) -> Result<()> {
        let ip = parse_ban(ip)?;
        let previous = self.banned_ips.clone();
        self.banned_ips.retain(|b| *b != ip);
        if self.initialized {
            if let Err(e) = self.rebuild() {
                self.banned_ips = previous;
                return Err(e);
            }
        }
        info!("Unbanned IP: {}", ip);
        Ok(())
    }

    /// List currently banned IPs.
    pub fn banned_ips(&self) -> Vec<String> {
        self.banned_ips.iter().map(ToString::to_string).collect()
    }

    /// Delete the entire nftables table. Bans survive: the next install
    /// puts them back in front of the redirects.
    pub fn clear(&mut self) -> Result<()> {
        if self.initialized {
            match (self.nft)(&["delete", "table", "inet", TABLE_NAME], None) {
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

    fn install(&mut self) -> Result<()> {
        if self.initialized {
            return self.rebuild();
        }
        let script = chain_script(&self.banned_ips, &self.rules)?;
        // A table found here was not built by this process: replace it
        // instead of layering rules over redirects of unknown targets.
        let _ = (self.nft)(&["delete", "table", "inet", TABLE_NAME], None);
        (self.nft)(&["-f", "-"], Some(&script))?;
        self.initialized = true;
        debug!("nftables table '{}' initialized", TABLE_NAME);
        Ok(())
    }

    fn rebuild(&self) -> Result<()> {
        if !self.initialized {
            return Ok(());
        }
        let script = chain_script(&self.banned_ips, &self.rules)?;
        (self.nft)(&["-f", "-"], Some(&script))
    }
}

impl Drop for NftablesManager {
    fn drop(&mut self) {
        if self.initialized {
            let _ = self.clear();
        }
    }
}

fn run_nft(args: &[&str], script: Option<&str>) -> Result<()> {
    run_nft_with(Path::new("nft"), args, script)
}

fn run_nft_with(binary: &Path, args: &[&str], script: Option<&str>) -> Result<()> {
    debug!("Running nft {:?}", args);
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match script {
        Some(_) => {
            command.stdin(Stdio::piped());
            command.spawn()?
        }
        None => {
            command.stdin(Stdio::null());
            command.spawn()?
        }
    };
    // The writer runs beside wait_with_output: a child that exits without
    // reading stdin cannot block the caller, and the child is always reaped.
    let writer = script.map(|script| {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let script = script.to_string();
        thread::spawn(move || stdin.write_all(script.as_bytes()))
    });
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nft command failed: {}", stderr.trim());
    }
    if let Some(writer) = writer {
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("nft script writer panicked"))??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct Call {
        args: Vec<String>,
        script: Option<String>,
    }

    struct FakeNft {
        calls: Mutex<Vec<Call>>,
        fail_at: Option<usize>,
    }

    impl FakeNft {
        fn new(fail_at: Option<usize>) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                fail_at,
            })
        }

        fn runner(self: &Arc<Self>) -> Nft {
            let fake = Arc::clone(self);
            Arc::new(move |args: &[&str], script: Option<&str>| {
                let mut calls = fake.calls.lock().unwrap();
                calls.push(Call {
                    args: args.iter().map(|a| a.to_string()).collect(),
                    script: script.map(str::to_string),
                });
                if fake.fail_at == Some(calls.len()) {
                    bail!("fake nft failure");
                }
                Ok(())
            })
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[derive(Clone, Default)]
    struct KernelState {
        table: bool,
        chain: bool,
        rules: Vec<String>,
    }

    struct KernelNft {
        state: Mutex<KernelState>,
        scripts: Mutex<usize>,
        script_texts: Mutex<Vec<String>>,
        fail_at: Mutex<Option<usize>>,
    }

    impl KernelNft {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(KernelState::default()),
                scripts: Mutex::new(0),
                script_texts: Mutex::new(Vec::new()),
                fail_at: Mutex::new(None),
            })
        }

        fn runner(self: &Arc<Self>) -> Nft {
            let fake = Arc::clone(self);
            Arc::new(move |args: &[&str], script: Option<&str>| match script {
                Some(script) => {
                    fake.script_texts.lock().unwrap().push(script.to_string());
                    let mut count = fake.scripts.lock().unwrap();
                    *count += 1;
                    if *fake.fail_at.lock().unwrap() == Some(*count) {
                        bail!("fake nft rejected script {}", *count);
                    }
                    let mut state = fake.state.lock().unwrap();
                    apply_script(&mut state, script)
                }
                None => {
                    if args == ["delete", "table", "inet", TABLE_NAME] {
                        let mut state = fake.state.lock().unwrap();
                        if !state.table {
                            bail!("no such table");
                        }
                        state.table = false;
                        state.chain = false;
                        state.rules.clear();
                        Ok(())
                    } else {
                        bail!("unexpected nft arguments: {:?}", args)
                    }
                }
            })
        }

        fn fail_next_script(&self) {
            let next = *self.scripts.lock().unwrap() + 1;
            *self.fail_at.lock().unwrap() = Some(next);
        }

        fn drop_table(&self) {
            let mut state = self.state.lock().unwrap();
            state.table = false;
            state.chain = false;
            state.rules.clear();
        }

        fn state(&self) -> KernelState {
            self.state.lock().unwrap().clone()
        }

        fn script_texts(&self) -> Vec<String> {
            self.script_texts.lock().unwrap().clone()
        }
    }

    fn apply_script(state: &mut KernelState, script: &str) -> Result<()> {
        for line in script.lines() {
            if line == format!("add table inet {}", TABLE_NAME) {
                state.table = true;
            } else if line.starts_with(&format!("add chain inet {}", TABLE_NAME)) {
                if !state.table {
                    bail!("missing table");
                }
                state.chain = true;
            } else if line == format!("flush chain inet {} {}", TABLE_NAME, CHAIN_NAME) {
                if !state.table || !state.chain {
                    bail!("missing chain");
                }
                state.rules.clear();
            } else if line.starts_with("add rule inet ") {
                if !state.table || !state.chain {
                    bail!("missing chain");
                }
                state.rules.push(line.to_string());
            } else if line.starts_with("insert rule inet ") {
                if !state.table || !state.chain {
                    bail!("missing chain");
                }
                state.rules.insert(0, line.to_string());
            } else {
                bail!("unknown script line: {}", line);
            }
        }
        Ok(())
    }

    fn assert_agrees(nft: &NftablesManager, fake: &KernelNft) {
        let state = fake.state();
        assert_eq!(state.table, nft.initialized, "table presence");
        assert_eq!(state.chain, nft.initialized, "chain presence");
        let expected = chain_script(&nft.banned_ips, &nft.rules).unwrap();
        let expected_rules: Vec<String> = expected
            .lines()
            .filter(|line| line.starts_with("add rule inet "))
            .map(str::to_string)
            .collect();
        let mut actual: Vec<String> = state
            .rules
            .iter()
            .map(|line| line.replacen("insert rule inet ", "add rule inet ", 1))
            .collect();
        let mut expected_rules = expected_rules;
        // An insert prepends, so bans end up in the reverse order; the set
        // matters, not the order among bans.
        actual.sort();
        expected_rules.sort();
        assert_eq!(actual, expected_rules, "kernel rules vs bookkeeping");
    }

    fn rule(protocol: &str, original_port: u16, redirect_port: u16) -> RedirectRule {
        RedirectRule {
            protocol: protocol.into(),
            original_port,
            redirect_port,
        }
    }

    fn script_calls(fake: &FakeNft) -> Vec<Call> {
        fake.calls()
            .into_iter()
            .filter(|c| c.script.is_some())
            .collect()
    }

    fn last_script(fake: &FakeNft) -> String {
        script_calls(fake)
            .last()
            .and_then(|c| c.script.clone())
            .expect("last script call")
    }

    #[test]
    fn chain_script_orders_bans_and_uses_the_address_family() {
        let script = chain_script(
            &["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
            &[rule("tcp", 80, 8080)],
        )
        .unwrap();
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(lines[0], "add table inet red-eye-agent");
        assert_eq!(
            lines[1],
            "add chain inet red-eye-agent prerouting { type nat hook prerouting priority dstnat; }"
        );
        assert_eq!(lines[2], "flush chain inet red-eye-agent prerouting");
        assert_eq!(
            lines[3],
            "add rule inet red-eye-agent prerouting ip saddr 10.0.0.1 drop"
        );
        assert_eq!(
            lines[4],
            "add rule inet red-eye-agent prerouting ip6 saddr fd00::1 drop"
        );
        assert_eq!(
            lines[5],
            "add rule inet red-eye-agent prerouting tcp dport 80 redirect to :8080"
        );
        assert_eq!(lines.len(), 6);

        let update = chain_script(&[], &[rule("udp", 53, 5353)]).unwrap();
        assert!(update.starts_with("add table inet red-eye-agent\n"));
        assert!(update.contains("add chain inet red-eye-agent prerouting"));
        assert!(update.contains("udp dport 53 redirect to :5353"));
    }

    #[test]
    fn chain_script_rejects_an_unknown_protocol() {
        assert!(chain_script(&[], &[rule("sctp", 1, 2)]).is_err());
    }

    #[test]
    fn apply_rules_installs_with_a_single_script_call() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        let calls = script_calls(&fake);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args, vec!["-f", "-"]);
        assert!(calls[0]
            .script
            .as_deref()
            .unwrap()
            .contains("tcp dport 80 redirect to :8080"));
    }

    #[test]
    fn apply_rules_restores_the_previous_rules_on_failure() {
        let fake = FakeNft::new(Some(3));
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        assert!(nft.apply_rules(vec![rule("udp", 53, 5353)]).is_err());
        assert_eq!(nft.active_rules(), &[rule("tcp", 80, 8080)]);
        assert!(nft.initialized);
    }

    #[test]
    fn a_failed_first_install_leaves_the_manager_uninitialized() {
        let fake = FakeNft::new(Some(2));
        let mut nft = NftablesManager::with_runner(fake.runner());
        assert!(nft.apply_rules(vec![rule("tcp", 80, 8080)]).is_err());
        assert!(!nft.initialized);
        assert!(nft.active_rules().is_empty());
    }

    #[test]
    fn remove_redirect_keeps_the_other_transport_and_the_bans() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![
            rule("tcp", 17001, 27001),
            rule("udp", 17001, 37001),
            rule("tcp", 17002, 27002),
        ])
        .unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        let before = fake.calls().len();
        nft.remove_redirect("tcp", 17001).unwrap();
        assert_eq!(fake.calls().len(), before + 1);
        let script = last_script(&fake);
        assert!(script.contains("ip saddr 10.0.0.1 drop"));
        assert!(script.contains("udp dport 17001 redirect to :37001"));
        assert!(script.contains("tcp dport 17002 redirect to :27002"));
        assert!(!script.contains("tcp dport 17001 "));
    }

    #[test]
    fn remove_redirect_touches_nothing_without_a_table() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.rules = vec![rule("tcp", 17001, 27001), rule("udp", 17001, 37001)];
        nft.remove_redirect("tcp", 17001).unwrap();
        assert!(fake.calls().is_empty());
        assert_eq!(nft.active_rules(), &[rule("udp", 17001, 37001)]);
    }

    #[test]
    fn a_new_ban_is_one_insert_in_front_of_the_redirects() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        let before = fake.script_texts().len();
        nft.ban_ip("10.0.0.1").unwrap();
        let scripts = fake.script_texts();
        assert_eq!(scripts.len(), before + 1);
        assert_eq!(
            scripts.last().unwrap(),
            "insert rule inet red-eye-agent prerouting ip saddr 10.0.0.1 drop\n"
        );
        let state = fake.state();
        assert!(state.rules[0].contains("10.0.0.1 drop"));
        assert!(state.rules[1].contains("tcp dport 80 redirect"));
        assert_agrees(&nft, &fake);
        assert_eq!(nft.banned_ips(), vec!["10.0.0.1".to_string()]);

        let before = fake.script_texts().len();
        nft.ban_ip("10.0.0.1/32").unwrap();
        nft.ban_ip("10.0.0.1 ").unwrap();
        assert_eq!(fake.script_texts().len(), before);
        assert_eq!(nft.banned_ips(), vec!["10.0.0.1".to_string()]);
    }

    #[test]
    fn a_rejected_insert_recreates_the_whole_table() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        fake.drop_table();
        nft.ban_ip("10.0.0.1").unwrap();
        let state = fake.state();
        assert!(state.table && state.chain);
        assert!(state.rules.iter().any(|r| r.contains("10.0.0.1 drop")));
        assert!(state
            .rules
            .iter()
            .any(|r| r.contains("tcp dport 80 redirect")));
        assert_eq!(nft.banned_ips(), vec!["10.0.0.1".to_string()]);
        assert_agrees(&nft, &fake);
        assert!(fake
            .script_texts()
            .last()
            .unwrap()
            .contains("add table inet red-eye-agent"));
    }

    #[test]
    fn a_first_ban_installs_the_whole_script() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.ban_ip("10.0.0.1").unwrap();
        let scripts = fake.script_texts();
        assert_eq!(scripts.len(), 1);
        let script = &scripts[0];
        assert!(script.contains("add table inet red-eye-agent"));
        assert!(script.contains("add chain inet red-eye-agent prerouting"));
        assert!(script.contains("flush chain inet red-eye-agent prerouting"));
        assert!(script.contains("ip saddr 10.0.0.1 drop"));
        assert_agrees(&nft, &fake);
    }

    #[test]
    fn two_hundred_bans_never_rewrite_the_chain() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        let before = fake.script_texts().len();
        for i in 1..=200 {
            nft.ban_ip(&format!("10.0.1.{}", i)).unwrap();
        }
        let scripts = fake.script_texts();
        assert_eq!(scripts.len(), before + 200);
        for script in &scripts[before..] {
            assert!(
                !script.contains("flush chain"),
                "unexpected rewrite: {script}"
            );
        }
        assert_agrees(&nft, &fake);
    }

    #[test]
    fn parse_ban_accepts_both_spellings_and_rejects_shell_input() {
        assert_eq!(
            parse_ban("10.0.0.1").unwrap(),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_ban("10.0.0.1/32").unwrap(),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_ban("10.0.0.1 ").unwrap(),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(ban_match("fd00::1".parse().unwrap()), "ip6 saddr fd00::1");
        assert!(parse_ban("bogus").is_err());
    }

    #[test]
    fn unban_ip_removes_the_ban_under_any_spelling() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.ban_ip("10.0.0.1").unwrap();
        let before = fake.calls().len();
        nft.unban_ip("10.0.0.1/32").unwrap();
        assert_eq!(fake.calls().len(), before + 1);
        assert!(!last_script(&fake).contains("drop"));
        assert!(nft.banned_ips().is_empty());
    }

    #[test]
    fn unban_still_rewrites_the_whole_chain() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        let before = fake.script_texts().len();
        nft.unban_ip("10.0.0.1").unwrap();
        let scripts = fake.script_texts();
        assert_eq!(scripts.len(), before + 1);
        let script = scripts.last().unwrap();
        assert!(script.contains("flush chain inet red-eye-agent prerouting"));
        assert!(!script.contains("drop"));
        assert_agrees(&nft, &fake);
    }

    #[test]
    fn a_ban_with_shell_characters_never_reaches_the_runner() {
        for bad in [
            "10.0.0.1/32; touch /tmp/MARKER",
            "$(id)",
            "10.0.0.1\ntouch /tmp/MARKER",
        ] {
            let fake = FakeNft::new(None);
            let mut nft = NftablesManager::with_runner(fake.runner());
            assert!(nft.ban_ip(bad).is_err(), "{} must be rejected", bad);
            assert!(fake.calls().is_empty(), "{} reached nft", bad);
            assert!(nft.banned_ips().is_empty());
        }
    }

    #[test]
    fn after_clear_a_new_redirect_carries_the_bans() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        nft.clear().unwrap();
        nft.add_redirect(rule("udp", 53, 5353)).unwrap();
        let script = last_script(&fake);
        assert!(script.contains("add table inet red-eye-agent"));
        assert!(script.contains("ip saddr 10.0.0.1 drop"));
        assert!(script.contains("udp dport 53 redirect to :5353"));
        assert!(!script.contains("tcp dport 80 "));
    }

    #[test]
    fn the_runner_is_never_given_a_shell() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        nft.add_redirect(rule("udp", 53, 5353)).unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        nft.unban_ip("10.0.0.1").unwrap();
        nft.remove_redirect("tcp", 80).unwrap();
        nft.clear().unwrap();
        for call in fake.calls() {
            assert!(!call.args.iter().any(|a| a == "sh" || a == "-c"));
        }
    }

    #[test]
    fn clear_deletes_the_table_only_when_initialized() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.clear().unwrap();
        assert!(fake.calls().is_empty());

        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        let before = fake.calls().len();
        nft.clear().unwrap();
        let calls = fake.calls();
        assert_eq!(calls.len(), before + 1);
        assert_eq!(
            calls.last().unwrap().args,
            ["delete", "table", "inet", TABLE_NAME]
        );
        assert!(calls.last().unwrap().script.is_none());
    }

    #[test]
    fn a_failed_first_ban_leaves_no_ban_behind() {
        let fake = FakeNft::new(Some(2));
        let mut nft = NftablesManager::with_runner(fake.runner());
        assert!(nft.ban_ip("10.0.0.1").is_err());
        assert!(nft.banned_ips().is_empty());
        assert!(!nft.initialized);
    }

    #[test]
    fn add_redirect_restores_the_previous_rules_on_failure() {
        let fake = FakeNft::new(Some(3));
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.add_redirect(rule("tcp", 80, 8080)).unwrap();
        assert!(nft.add_redirect(rule("udp", 53, 5353)).is_err());
        assert_eq!(nft.active_rules(), &[rule("tcp", 80, 8080)]);
        assert!(nft.initialized);
    }

    #[test]
    fn an_invalid_protocol_never_reaches_the_runner() {
        let fake = FakeNft::new(None);
        let mut nft = NftablesManager::with_runner(fake.runner());
        assert!(nft.add_redirect(rule("sctp", 1, 2)).is_err());
        assert!(fake.calls().is_empty());
        assert!(nft.apply_rules(vec![rule("sctp", 1, 2)]).is_err());
        assert!(fake.calls().is_empty());

        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        let before = fake.calls().len();
        assert!(nft.add_redirect(rule("sctp", 1, 2)).is_err());
        assert_eq!(fake.calls().len(), before);
        assert_eq!(nft.active_rules(), &[rule("tcp", 80, 8080)]);
    }

    #[test]
    fn parse_ban_escapes_control_characters() {
        let err = parse_ban("10.0.0.1\ntouch /tmp/MARKER\x1b[31m")
            .unwrap_err()
            .to_string();
        assert!(
            !err.chars().any(char::is_control),
            "raw control in {:?}",
            err
        );
        assert!(!err.contains('\x1b'));
    }

    #[test]
    fn remove_redirect_restores_the_rule_when_the_rebuild_is_rejected() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 17001, 27001), rule("udp", 17001, 37001)])
            .unwrap();
        assert_agrees(&nft, &fake);
        fake.fail_next_script();
        assert!(nft.remove_redirect("tcp", 17001).is_err());
        assert_eq!(
            nft.active_rules(),
            &[rule("tcp", 17001, 27001), rule("udp", 17001, 37001)]
        );
        assert_agrees(&nft, &fake);
    }

    #[test]
    fn unban_ip_restores_the_ban_when_the_rebuild_is_rejected() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        assert_agrees(&nft, &fake);
        fake.fail_next_script();
        assert!(nft.unban_ip("10.0.0.1").is_err());
        assert_eq!(nft.banned_ips(), vec!["10.0.0.1".to_string()]);
        assert_agrees(&nft, &fake);
    }

    #[test]
    fn remove_redirect_keeps_the_kernel_and_the_bookkeeping_in_step() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 17001, 27001), rule("udp", 17001, 37001)])
            .unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        nft.remove_redirect("tcp", 17001).unwrap();
        assert_agrees(&nft, &fake);
    }

    #[test]
    fn a_vanished_table_is_recreated_by_the_next_ban() {
        let fake = KernelNft::new();
        let mut nft = NftablesManager::with_runner(fake.runner());
        nft.apply_rules(vec![rule("tcp", 80, 8080)]).unwrap();
        nft.ban_ip("10.0.0.1").unwrap();
        fake.drop_table();
        assert!(!fake.state().table);
        nft.ban_ip("10.0.0.2").unwrap();
        assert_eq!(
            nft.banned_ips(),
            vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()]
        );
        let state = fake.state();
        assert!(state.table && state.chain);
        assert!(state
            .rules
            .iter()
            .any(|line| line.contains("10.0.0.1 drop")));
        assert!(state
            .rules
            .iter()
            .any(|line| line.contains("10.0.0.2 drop")));
        assert!(state
            .rules
            .iter()
            .any(|line| line.contains("tcp dport 80 redirect")));
        assert_agrees(&nft, &fake);
    }

    #[test]
    #[ignore]
    fn real_nftables_roundtrip() {
        if std::env::var("REDEYE_NFT_REAL").as_deref() != Ok("1") {
            return;
        }
        let mut nft = NftablesManager::new();
        nft.apply_rules(vec![rule("tcp", 17001, 27001)]).unwrap();
        nft.ban_ip("10.0.0.1").unwrap();

        let out = Command::new("nft")
            .args(["-j", "list", "table", "inet", TABLE_NAME])
            .output()
            .unwrap();
        assert!(out.status.success());
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let rules: Vec<String> = json["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e.get("rule").is_some())
            .map(|e| e.to_string())
            .collect();
        let ban = rules.iter().position(|r| r.contains("drop")).unwrap();
        let redirect = rules.iter().position(|r| r.contains("redirect")).unwrap();
        assert!(ban < redirect);

        let _ = Command::new("nft")
            .args(["delete", "table", "inet", TABLE_NAME])
            .status();
    }

    #[cfg(unix)]
    mod runner_tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;
        use std::sync::Mutex;
        use std::time::Duration;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        static SEQ: AtomicU64 = AtomicU64::new(0);

        struct Scratch {
            dir: PathBuf,
        }

        impl Scratch {
            fn new() -> Self {
                let dir = std::env::temp_dir().join(format!(
                    "red-eye-nft-runner-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&dir).unwrap();
                Self { dir }
            }

            fn file(&self, name: &str) -> PathBuf {
                self.dir.join(name)
            }

            fn fake(&self, body: &str) -> PathBuf {
                let path = self.file("nft");
                fs::write(&path, format!("#!/bin/sh\n{}\n", body)).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
                path
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.dir);
            }
        }

        fn within<F>(call: F) -> Result<()>
        where
            F: FnOnce() -> Result<()> + Send + 'static,
        {
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let _ = tx.send(call());
            });
            rx.recv_timeout(Duration::from_secs(10))
                .expect("the nft call must return")
        }

        #[test]
        fn arguments_and_script_reach_the_binary_as_they_are() {
            let _guard = ENV_LOCK.lock().unwrap();
            let scratch = Scratch::new();
            let args = scratch.file("args");
            let stdin = scratch.file("stdin");
            std::env::set_var("RED_EYE_NFT_ARGS", &args);
            std::env::set_var("RED_EYE_NFT_STDIN", &stdin);
            let fake = scratch.fake(
                "printf '%s\\n' \"$@\" > \"$RED_EYE_NFT_ARGS\"\n\
                 cat > \"$RED_EYE_NFT_STDIN\"",
            );
            let script = "add table inet red-eye-agent\nadd chain inet red-eye-agent prerouting\n";
            run_nft_with(&fake, &["-f", "-"], Some(script)).unwrap();
            assert_eq!(fs::read_to_string(args).unwrap(), "-f\n-\n");
            assert_eq!(fs::read_to_string(stdin).unwrap(), script);
            std::env::remove_var("RED_EYE_NFT_ARGS");
            std::env::remove_var("RED_EYE_NFT_STDIN");
        }

        #[test]
        fn a_failing_binary_reports_its_stderr() {
            let _guard = ENV_LOCK.lock().unwrap();
            let scratch = Scratch::new();
            std::env::set_var("RED_EYE_NFT_EXIT", "7");
            let fake = scratch.fake("echo 'fake nft exploded' >&2\nexit \"$RED_EYE_NFT_EXIT\"");
            let err = run_nft_with(&fake, &["--version"], None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("fake nft exploded"), "got {:?}", err);
            std::env::remove_var("RED_EYE_NFT_EXIT");
        }

        #[test]
        fn purge_passes_the_delete_as_four_words() {
            let _guard = ENV_LOCK.lock().unwrap();
            let scratch = Scratch::new();
            let args = scratch.file("args");
            std::env::set_var("RED_EYE_NFT_ARGS", &args);
            let fake = scratch.fake("printf '%s\\n' \"$@\" > \"$RED_EYE_NFT_ARGS\"");
            purge_stale_table_with(&fake);
            let recorded = fs::read_to_string(args).unwrap();
            assert_eq!(
                recorded.lines().collect::<Vec<_>>(),
                ["delete", "table", "inet", TABLE_NAME]
            );
            std::env::remove_var("RED_EYE_NFT_ARGS");
        }

        #[test]
        fn a_child_that_ignores_a_large_script_returns_an_error() {
            let scratch = Scratch::new();
            let fake = scratch.fake("exit 0");
            let script = "x".repeat(100 * 1024);
            let result = within(move || run_nft_with(&fake, &["-f", "-"], Some(&script)));
            assert!(
                result.is_err(),
                "an unread script must report the lost write"
            );
        }

        #[test]
        fn a_child_that_floods_stderr_does_not_hang() {
            let scratch = Scratch::new();
            let fake = scratch.fake(
                "head -c 204800 /dev/zero | tr '\\0' 'x' >&2\n\
                 cat > /dev/null\n\
                 exit 0",
            );
            let script = "add table inet red-eye-agent\n";
            let result = within(move || run_nft_with(&fake, &["-f", "-"], Some(script)));
            result.unwrap();
        }
    }
}
