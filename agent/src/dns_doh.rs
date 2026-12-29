//! Local DNS + Remote DNS (DoH/DoT/DoQ) orchestration backed by a pinned static SmartDNS
//! binary and pure runtime `OUDNS_*` netfilter chains.
//!
//! Safety invariants:
//! - Never writes UCI `dhcp`, never edits `/etc/resolv.conf`, never restarts stock `dnsmasq`.
//! - Local DoH is fail-open: host/LAN redirection attaches only after the system clock is
//!   plausible and a live probe succeeds, and is automatically withdrawn on crash or probe
//!   failure so the router always falls back cleanly to stock DNS.
//! - WireGuard Remote DoH runs in an isolated SmartDNS instance whose bootstrap and upstream
//!   sockets carry `SO_MARK = 0x40000000` (table 10420 with `unreachable default` kill-switch).
//! - Automatically yields to Tailscale Exit Node (`100.100.100.100`) and Wi-Fi relay captive
//!   portal login mode (`logging_in`).

use crate::{clash, clock_sync, egress, storage, tailscale, wifi_uplink, wireguard};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
        Condvar, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) const SMARTDNS: &str = "/data/bin/smartdns";
/// Non-mDNS high ports (6053/6054/6055/6056) avoid collisions with standard mDNS (5353/udp).
pub(crate) const LOCAL_PORT: u16 = 6053;
/// Loopback-only uncached listener used for live Local DoH health probes (`-no-cache`), so
/// `serve-expired yes` on `LOCAL_PORT` never masks an upstream DoH outage from fail-open detection.
const LOCAL_PROBE_PORT: u16 = 6055;
pub(crate) const WG_REMOTE_PORT: u16 = 6054;
/// Loopback-only uncached listener used for live WireGuard Remote DoH health probes (`-no-cache`),
/// so `serve-expired yes` on `WG_REMOTE_PORT` never masks wedged upstream DoH inside `ou-wg0`.
const WG_REMOTE_PROBE_PORT: u16 = 6056;
/// Distinct fwmark bit (bit 28) outside WireGuard (0x40000000), Clash (0x20000000), and
/// Tailscale (0x00ff0000). Marks Local SmartDNS outbound/bootstrap packets to prevent loops.
pub(crate) const BYPASS_MARK: &str = "0x10000000";
const WG_MARK: &str = "0x40000000";
/// SmartDNS parses `-set-mark` in base-10 decimal (`atoi`), so `0x...` silently becomes `0`!
/// Always pass decimal mark values to SmartDNS (`268435456 == 0x10000000`, `1073741824 == 0x40000000`).
const BYPASS_MARK_DEC: u32 = 0x1000_0000;
const WG_MARK_DEC: u32 = 0x4000_0000;
const TUNNEL_MARKS: &str = "0x60000000";
const TS_MARK: &str = "0x80000/0xff0000";
const PREFIX: &str = "OUDNS";

const DIR: &str = "/data/local/tmp/openui-dns";
const CONFIG: &str = "/data/local/tmp/openui-dns/config.json";
const RUN: &str = "/tmp/openui-dns";
const LOCAL_CONF: &str = "/tmp/openui-dns/local.conf";
const LOCAL_PID: &str = "/tmp/openui-dns/local.pid";
const WG_CONF: &str = "/tmp/openui-dns/wg.conf";
const WG_PID: &str = "/tmp/openui-dns/wg.pid";
const CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";
const HOSTS_FILE: &str = "/etc/hosts";
const DHCP_LEASES: &str = "/tmp/dhcp.leases";

const MAX_SERVERS: usize = 6;
const MAX_BOOTSTRAP: usize = 4;
const MAX_EXTRA_FILTER: usize = 64;
const LOOP_TICK: Duration = Duration::from_secs(5);
/// Steady-state external DoH probe interval while healthy (30 s keeps worst-case 2-strike
/// fail-open at ~46 s — strictly inside stock `zte_cutoff_protect`'s 60 s reboot budget —
/// while still letting the cellular baseband sleep between probes).
const HEALTHY_PROBE_EVERY: Duration = Duration::from_secs(30);
const EGRESS_CHECK_EVERY: Duration = Duration::from_secs(5);
const HOOKS_EVERY: Duration = Duration::from_secs(15);
const PROBE_DOMAINS: [&str; 2] = ["cloud.tencent.com", "example.com"];
const WG_REMOTE_PROBE_DOMAINS: [&str; 2] = ["example.com", "dns.google"];
const REMOTE_PROBE_DOMAIN: &str = "example.com";
/// Single-query Local DoH probe timeout (4 s accommodates cellular roaming RTT + RRC wake).
const LOCAL_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// Single-query WireGuard Remote DoH probe timeout (5 s accommodates roaming + VPN + DoH RTT).
const WG_REMOTE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Rate-limit forced SmartDNS restarts after fail-open so wedged HTTP/2 sockets heal quickly
/// without churning processes when upstream DoH is genuinely blocked.
const FORCE_RESTART_COOLDOWN_INITIAL: Duration = Duration::from_secs(60);
const FORCE_RESTART_COOLDOWN_MAX: Duration = Duration::from_secs(300);
const MIN_UPTIME_BEFORE_FORCE_RESTART_SECS: u64 = 10;
/// SmartDNS Release48.5 resolves domain-only DoH upstreams via `-bootstrap-dns` quickly,
/// but waits ~4 s before promoting `pending_server` into the `local` group (returning
/// immediate `RCODE 2` meanwhile). Retry `RCODE 2` during this cold-start grace window.
const DOMAIN_COLD_START_GRACE: Duration = Duration::from_secs(8);
const DOMAIN_COLD_START_POLL: Duration = Duration::from_millis(500);

/// Region-neutral IP-based DoH defaults (2 CN + 2 global): SmartDNS queries all upstreams
/// concurrently and uses the fastest responder (~20 ms CN on domestic links, ~40 ms global
/// on overseas eSIMs) with TLS verification immune to plaintext UDP/53 spoofing.
pub(crate) const DEFAULT_LOCAL_SERVERS: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
];
pub(crate) const DEFAULT_REMOTE_SERVERS: &[&str] =
    &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
pub(crate) const DEFAULT_BOOTSTRAP_SERVERS: &[&str] =
    &["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"];

/// Serializes settings mutations (`PUT /api/dns/doh`). Never held while calling into
/// Clash, WireGuard, or Wi-Fi uplink to avoid lock-order inversions.
static SETTINGS_LOCK: Mutex<()> = Mutex::new(());
/// Dedicated lock for the WireGuard Remote SmartDNS child process (port 6054).
/// Safe to acquire from `wireguard.rs` while holding `transition::lock()` + `wireguard::lock()`.
static WG_PROC_LOCK: Mutex<Option<Proc>> = Mutex::new(None);
/// Local SmartDNS child process (port 6053), owned by the supervisor thread.
static LOCAL_PROC: Mutex<Option<Proc>> = Mutex::new(None);
/// Lock-free active flag (used internally for 2-strike fail-open decisions).
static LOCAL_ACTIVE: AtomicBool = AtomicBool::new(false);
/// True ONLY when WireGuard Remote SmartDNS (`:6054`) has passed a live uncached `:6056`
/// probe with a plausible clock. `wireguard::apply_with_endpoint` and firewall repairs read
/// this so `OUWG_DNS` stays failed-open on tunnel plaintext `t.dns` until verified healthy.
static WG_REMOTE_READY: AtomicBool = AtomicBool::new(false);
/// Exact runtime DNS interception scope shared with `wifi_uplink.rs`, so `OUUP_DNS` /
/// `OUUP_OUT` yield ONLY for traffic that `OUDNS_*` actually intercepts.
static UPLINK_COVERAGE: Mutex<UplinkCoverage> = Mutex::new(UplinkCoverage::none());
static RUNTIME_STATUS: Mutex<RuntimeStatus> = Mutex::new(RuntimeStatus::new());
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
/// Monotonic counter bumped ONLY when `PUT /api/dns/doh` persists a new settings revision,
/// so non-config wakes (`clock_sync`, `wireguard`, `wifi_uplink`, `test`) never abort in-flight
/// health probes or starve 2-strike fail-open.
static SETTINGS_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Monotonic counters bumped on large system clock steps (`|delta| >= 60 s`), WireGuard
/// endpoint/tunnel refreshes, and `:6054` SmartDNS process starts/restarts/stops so stale
/// probe state from an earlier process or tunnel can never arm `OUWG_DNS` on a new `:6054`.
static CLOCK_STEP_EPOCH: AtomicU64 = AtomicU64::new(0);
static WG_REFRESH_EPOCH: AtomicU64 = AtomicU64::new(0);
static WG_PROC_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Single-flight guard for background `:6054` domain warmup probes (non-blocking).
static WG_WARMING: AtomicBool = AtomicBool::new(false);
/// Single-flight guard for `POST /api/dns/doh/test` so repeated clicks cannot spawn unbounded threads.
static TESTING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UplinkCoverage {
    /// `OUDNS_LAN` intercepts all non-tunnel LAN port-53 queries (`intercept_all_lan_dns`).
    pub lan_all: bool,
    /// `OUDNS_LAN` intercepts only queries destined for this router LAN IPv4 address.
    pub lan_router_ip: Option<String>,
    /// `OUDNS_OUT` intercepts unmarked router host port-53 queries (`intercept_host_dns`).
    pub host: bool,
    /// Tailscale Exit Node is active (`CorpDNS=true`), so `OUUP_DNS` must yield to MagicDNS.
    pub ts_exit_node: bool,
}
impl UplinkCoverage {
    pub(crate) const fn none() -> Self {
        Self {
            lan_all: false,
            lan_router_ip: None,
            host: false,
            ts_exit_node: false,
        }
    }
}

struct Proc {
    child: Child,
    conf_text: String,
    started: Instant,
}

#[derive(Clone, Debug)]
struct RuntimeStatus {
    local_healthy: bool,
    local_active: bool,
    host_active: bool,
    ipv6_blocked: bool,
    suppressed_reason: Option<String>,
    wg_remote_healthy: bool,
    wg_remote_error: Option<String>,
    error: Option<String>,
}
impl RuntimeStatus {
    const fn new() -> Self {
        Self {
            local_healthy: false,
            local_active: false,
            host_active: false,
            ipv6_blocked: false,
            suppressed_reason: None,
            wg_remote_healthy: false,
            wg_remote_error: None,
            error: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub revision: u64,
    pub enabled: bool,
    pub local_servers: Vec<String>,
    pub remote_servers: Vec<String>,
    pub bootstrap_servers: Vec<String>,
    /// `"managed"` (OpenUI composes Local + Remote DoH per proxy_mode) or `"profile"`.
    pub clash_dns_policy: String,
    pub intercept_all_lan_dns: bool,
    pub intercept_host_dns: bool,
    pub block_lan_ipv6_dns: bool,
    pub wireguard_remote_doh: bool,
    pub extra_fake_ip_filter: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            revision: 0,
            enabled: false,
            local_servers: DEFAULT_LOCAL_SERVERS.iter().map(|s| (*s).into()).collect(),
            remote_servers: DEFAULT_REMOTE_SERVERS.iter().map(|s| (*s).into()).collect(),
            bootstrap_servers: DEFAULT_BOOTSTRAP_SERVERS
                .iter()
                .map(|s| (*s).into())
                .collect(),
            clash_dns_policy: "profile".into(),
            intercept_all_lan_dns: true,
            intercept_host_dns: true,
            block_lan_ipv6_dns: true,
            wireguard_remote_doh: false,
            extra_fake_ip_filter: vec![],
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    expected_revision: u64,
    enabled: Option<bool>,
    local_servers: Option<Vec<String>>,
    remote_servers: Option<Vec<String>>,
    bootstrap_servers: Option<Vec<String>>,
    clash_dns_policy: Option<String>,
    intercept_all_lan_dns: Option<bool>,
    intercept_host_dns: Option<bool>,
    block_lan_ipv6_dns: Option<bool>,
    wireguard_remote_doh: Option<bool>,
    extra_fake_ip_filter: Option<Vec<String>>,
}

/// Owned snapshot handed to `clash_config::compose` when `clash_dns_policy == "managed"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ManagedClashDns {
    pub local_servers: Vec<String>,
    pub remote_servers: Vec<String>,
    pub bootstrap_servers: Vec<String>,
    pub extra_fake_ip_filter: Vec<String>,
}

// ---------- Strict validation ----------

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_link_local()
        || a == 0
        || a >= 240
        || (a == 198 && (18..=19).contains(&b))
}

fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_disallowed_ipv4(mapped);
    }
    #[allow(deprecated)]
    if let Some(compat) = v6.to_ipv4() {
        if !(v6.is_loopback() || v6.is_unspecified()) {
            return is_disallowed_ipv4(compat);
        }
    }
    let s = v6.segments();
    v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (s[0] & 0xffc0) == 0xfe80
}

fn is_numeric_ip_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

fn validate_authority(authority: &str) -> Result<(), String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('/')
    {
        return Err("Invalid DNS server host".into());
    }
    if let Some(v6_rest) = authority.strip_prefix('[') {
        let Some((raw_v6, tail)) = v6_rest.split_once(']') else {
            return Err("Invalid IPv6 DNS server address".into());
        };
        if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || !port.parse::<u16>().is_ok_and(|p| p > 0) {
                return Err("Invalid DNS server port".into());
            }
        } else if !tail.is_empty() {
            return Err("Invalid IPv6 DNS server address".into());
        }
        let v6 = raw_v6
            .parse::<Ipv6Addr>()
            .map_err(|_| "Invalid IPv6 DNS server address")?;
        if is_disallowed_ipv6(v6) {
            return Err("Loopback or reserved DNS server address is not allowed".into());
        }
        return Ok(());
    }
    let raw_host = match authority.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || !port.parse::<u16>().is_ok_and(|p| p > 0) {
                return Err("Invalid DNS server port".into());
            }
            h
        }
        None => authority,
    };
    let host = raw_host.trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err("Invalid DNS server host".into());
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err("Loopback DNS server host is not allowed".into());
    }
    if let Ok(v4) = lower.parse::<Ipv4Addr>() {
        if is_disallowed_ipv4(v4) {
            return Err("Loopback or reserved DNS server address is not allowed".into());
        }
        return Ok(());
    }
    if lower.split('.').all(is_numeric_ip_label) {
        return Err("Invalid numeric DNS server host".into());
    }
    if !lower.contains('.') {
        return Err("DNS server hostname must be a fully qualified domain or IP".into());
    }
    Ok(())
}

/// Validates an encrypted upstream URL (`https://`, `h3://`, `tls://`, `quic://`).
/// Rejects whitespace, `#` fragments, shell/config metacharacters, and loopback targets.
pub(crate) fn validate_encrypted_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.len() < 8 || url.len() > 256 {
        return Err("Encrypted DNS URL must be 8–256 characters".into());
    }
    if url.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'#' | b'"' | b'\'' | b'\\' | b';' | b'`' | b'$' | b'?' | b'&'
            )
    }) {
        return Err("Encrypted DNS URL contains disallowed characters".into());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(
            "Encrypted DNS server must start with https://, h3://, tls://, or quic://".into(),
        );
    };
    match scheme {
        "https" | "h3" => {
            let (authority, path) = match rest.split_once('/') {
                Some((a, p)) => (a, Some(p)),
                None => (rest, None),
            };
            validate_authority(authority)?;
            if let Some(p) = path {
                if !p.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'~')
                }) {
                    return Err("Encrypted DNS URL path contains disallowed characters".into());
                }
            }
        }
        "tls" | "quic" => {
            if rest.contains('/') {
                return Err("DoT/DoQ servers must not contain a URL path".into());
            }
            validate_authority(rest)?;
        }
        _ => {
            return Err(
                "Encrypted DNS server must start with https://, h3://, tls://, or quic://".into(),
            );
        }
    }
    Ok(url.to_string())
}

pub(crate) fn validate_bootstrap_ip(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let v4 = trimmed
        .parse::<Ipv4Addr>()
        .map_err(|_| "Bootstrap DNS must be a valid IPv4 address")?;
    if is_disallowed_ipv4(v4) {
        return Err("Bootstrap DNS cannot be a loopback or reserved IPv4 address".into());
    }
    Ok(v4.to_string())
}

fn validate_filter_pattern(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'*' | b'+' | b'-' | b'_'))
    {
        return Err("Invalid Fake-IP filter domain pattern".into());
    }
    Ok(s.to_string())
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn validate(s: &Settings) -> Result<(), String> {
    if s.local_servers.is_empty() || s.local_servers.len() > MAX_SERVERS {
        return Err("Local DNS requires 1–6 encrypted server URLs".into());
    }
    for u in &s.local_servers {
        validate_encrypted_url(u)?;
    }
    if s.remote_servers.is_empty() || s.remote_servers.len() > MAX_SERVERS {
        return Err("Remote DNS requires 1–6 encrypted server URLs".into());
    }
    for u in &s.remote_servers {
        validate_encrypted_url(u)?;
    }
    if s.wireguard_remote_doh
        && !s.remote_servers.iter().any(|u| {
            u.split_once("://")
                .map(|(_, r)| r.split(['/', '?', '#']).next().unwrap_or(""))
                .is_some_and(|auth| !auth.starts_with('['))
        })
    {
        return Err(
            "WireGuard Remote DoH requires at least one IPv4 or domain encrypted DNS server".into(),
        );
    }
    if s.bootstrap_servers.is_empty() || s.bootstrap_servers.len() > MAX_BOOTSTRAP {
        return Err("Bootstrap DNS requires 1–4 IPv4 addresses".into());
    }
    for ip in &s.bootstrap_servers {
        validate_bootstrap_ip(ip)?;
    }
    if !matches!(s.clash_dns_policy.as_str(), "profile" | "managed") {
        return Err("Clash DNS policy must be 'profile' or 'managed'".into());
    }
    if s.extra_fake_ip_filter.len() > MAX_EXTRA_FILTER {
        return Err("Too many custom Fake-IP filter entries (maximum 64)".into());
    }
    for f in &s.extra_fake_ip_filter {
        validate_filter_pattern(f)?;
    }
    Ok(())
}

fn edited(old: &Settings, u: Update) -> Result<Settings, String> {
    if u.expected_revision != old.revision {
        return Err("Configuration changed; refresh before saving".into());
    }
    let mut next = old.clone();
    next.revision = old
        .revision
        .checked_add(1)
        .ok_or("Configuration revision exhausted")?;
    if let Some(v) = u.enabled {
        next.enabled = v;
    }
    if let Some(list) = u.local_servers {
        let mut clean = Vec::with_capacity(list.len());
        for raw in list {
            clean.push(validate_encrypted_url(&raw)?);
        }
        next.local_servers = dedup_preserve_order(clean);
    }
    if let Some(list) = u.remote_servers {
        let mut clean = Vec::with_capacity(list.len());
        for raw in list {
            clean.push(validate_encrypted_url(&raw)?);
        }
        next.remote_servers = dedup_preserve_order(clean);
    }
    if let Some(list) = u.bootstrap_servers {
        let mut clean = Vec::with_capacity(list.len());
        for raw in list {
            clean.push(validate_bootstrap_ip(&raw)?);
        }
        next.bootstrap_servers = dedup_preserve_order(clean);
    }
    if let Some(v) = u.clash_dns_policy {
        next.clash_dns_policy = v;
    }
    if let Some(v) = u.intercept_all_lan_dns {
        next.intercept_all_lan_dns = v;
    }
    if let Some(v) = u.intercept_host_dns {
        next.intercept_host_dns = v;
    }
    if let Some(v) = u.block_lan_ipv6_dns {
        next.block_lan_ipv6_dns = v;
    }
    if let Some(v) = u.wireguard_remote_doh {
        next.wireguard_remote_doh = v;
    }
    if let Some(list) = u.extra_fake_ip_filter {
        let mut clean = Vec::with_capacity(list.len());
        for raw in list {
            if raw.trim().is_empty() {
                continue;
            }
            clean.push(validate_filter_pattern(&raw)?);
        }
        next.extra_fake_ip_filter = dedup_preserve_order(clean);
    }
    validate(&next)?;
    Ok(next)
}

// ---------- Persistence & lock-free accessors ----------

pub(crate) fn load() -> Result<Settings, String> {
    match fs::read(CONFIG) {
        Ok(bytes) => {
            let s: Settings = serde_json::from_slice(&bytes)
                .map_err(|_| "Saved DNS DoH configuration is invalid")?;
            validate(&s)?;
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(_) => Err("Cannot read saved DNS DoH configuration".into()),
    }
}

fn persist(s: &Settings) -> Result<(), String> {
    fs::create_dir_all(DIR).map_err(|_| "Cannot create DNS state directory")?;
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o700))
        .map_err(|_| "Cannot protect DNS state directory")?;
    storage::atomic_write(Path::new(CONFIG), &serde_json::to_vec(s).unwrap())
        .map_err(|_| "Cannot save DNS DoH configuration".into())
}

/// Returns the managed Clash DNS bundle when `clash_dns_policy == "managed"`.
/// Lock-free atomic file read, safe to call from `clash.rs`.
pub(crate) fn managed_clash_dns() -> Option<ManagedClashDns> {
    let s = load().ok()?;
    if s.clash_dns_policy != "managed" {
        return None;
    }
    Some(ManagedClashDns {
        local_servers: s.local_servers,
        remote_servers: s.remote_servers,
        bootstrap_servers: s.bootstrap_servers,
        extra_fake_ip_filter: s.extra_fake_ip_filter,
    })
}

pub(crate) fn clash_managed() -> bool {
    load().is_ok_and(|s| s.clash_dns_policy == "managed")
}

/// Exact traffic scope currently intercepted by `OUDNS_LAN` / `OUDNS_OUT`.
/// Read by `wifi_uplink.rs` so `OUUP_DNS`/`OUUP_OUT` yield only where Local DoH covers them.
pub(crate) fn uplink_coverage() -> UplinkCoverage {
    UPLINK_COVERAGE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

pub(crate) fn wg_remote_redirect_ready() -> bool {
    WG_REMOTE_READY.load(Ordering::Acquire) && clock_sync::clock_plausible()
}

pub(crate) fn wake() {
    *WAKE.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    WAKE.1.notify_all();
}

pub(crate) fn notify_clock_step() {
    CLOCK_STEP_EPOCH.fetch_add(1, Ordering::AcqRel);
    wake();
}

pub(crate) fn notify_wg_refresh() {
    WG_REFRESH_EPOCH.fetch_add(1, Ordering::AcqRel);
    wake();
}

fn settings_changed_since(epoch: u64) -> bool {
    SETTINGS_EPOCH.load(Ordering::Acquire) != epoch
}

/// Sleeps up to `dur`, returning `true` immediately when `SETTINGS_EPOCH` advances.
fn wait_for_settings_change(dur: Duration, seen_epoch: u64) -> bool {
    let deadline = Instant::now() + dur;
    loop {
        if settings_changed_since(seen_epoch) {
            return true;
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if rem.is_zero() {
            return false;
        }
        let (lock, cvar) = &WAKE;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = cvar
            .wait_timeout(guard, rem.min(Duration::from_millis(100)))
            .unwrap_or_else(|e| e.into_inner());
    }
}

// ---------- SmartDNS config rendering ----------

fn smartdns_server_line(url: &str, group: &str, mark: u32) -> Result<String, String> {
    let url = validate_encrypted_url(url)?;
    let (scheme, rest) = url.split_once("://").ok_or("Invalid encrypted DNS URL")?;
    Ok(match scheme {
        "https" => {
            format!("server-https {url} -group {group} -exclude-default-group -set-mark {mark}")
        }
        "h3" => format!(
            "server-http3 https://{rest} -group {group} -exclude-default-group -set-mark {mark}"
        ),
        "tls" => {
            format!("server-tls {rest} -group {group} -exclude-default-group -set-mark {mark}")
        }
        "quic" => {
            format!("server-quic {rest} -group {group} -exclude-default-group -set-mark {mark}")
        }
        _ => return Err("Unsupported encrypted DNS scheme".into()),
    })
}

pub(crate) fn render_local_conf(
    s: &Settings,
    port: u16,
    ca_file: Option<&str>,
    hosts_file: Option<&str>,
    leases_file: Option<&str>,
) -> Result<String, String> {
    validate(s)?;
    let mut out = format!(
        "server-name openui-local-dns\n\
         bind 0.0.0.0:{port} -group local\n\
         bind-tcp 0.0.0.0:{port} -group local\n\
         bind 127.0.0.1:{LOCAL_PROBE_PORT} -group local -no-cache\n\
         cache-size 4096\n\
         cache-persist no\n\
         prefetch-domain yes\n\
         serve-expired yes\n\
         serve-expired-ttl 86400\n\
         speed-check-mode none\n\
         log-level warn\n\
         log-file /dev/null\n\
         log-console yes\n\
         local-domain lan\n"
    );
    if let Some(ca) = ca_file {
        out.push_str(&format!("ca-file {ca}\n"));
    }
    if let Some(hosts) = hosts_file {
        out.push_str(&format!("hosts-file {hosts}\n"));
    }
    if let Some(leases) = leases_file {
        out.push_str(&format!("dnsmasq-lease-file {leases}\n"));
    }
    for ip in &s.bootstrap_servers {
        out.push_str(&format!(
            "server {ip} -bootstrap-dns -set-mark {BYPASS_MARK_DEC}\n"
        ));
    }
    for url in &s.local_servers {
        out.push_str(&smartdns_server_line(url, "local", BYPASS_MARK_DEC)?);
        out.push('\n');
    }
    Ok(out)
}

pub(crate) fn render_wg_conf(
    s: &Settings,
    wg_bootstrap_dns: &str,
    port: u16,
    ca_file: Option<&str>,
    hosts_file: Option<&str>,
) -> Result<String, String> {
    validate(s)?;
    let boot = validate_bootstrap_ip(wg_bootstrap_dns)?;
    let mut out = format!(
        "server-name openui-wg-dns\n\
         bind 0.0.0.0:{port} -group wg-remote\n\
         bind-tcp 0.0.0.0:{port} -group wg-remote\n\
         bind 127.0.0.1:{WG_REMOTE_PROBE_PORT} -group wg-remote -no-cache\n\
         cache-size 2048\n\
         cache-persist no\n\
         prefetch-domain yes\n\
         serve-expired yes\n\
         serve-expired-ttl 3600\n\
         speed-check-mode none\n\
         log-level warn\n\
         log-file /dev/null\n\
         log-console yes\n"
    );
    if let Some(ca) = ca_file {
        out.push_str(&format!("ca-file {ca}\n"));
    }
    if let Some(hosts) = hosts_file {
        out.push_str(&format!("hosts-file {hosts}\n"));
    }
    // Bootstrap strictly inside ou-wg0 (table 10420) so domain-based Remote DoH URLs
    // never leak to the local ISP or WAN.
    out.push_str(&format!(
        "server {boot} -bootstrap-dns -set-mark {WG_MARK_DEC}\n"
    ));
    let mut added_remote = 0usize;
    for url in &s.remote_servers {
        // WireGuard (`ou-wg0`) is IPv4-only and `OUWG_V6OUT` blocks marked IPv6; omit
        // IPv6-literal upstreams here so they cannot fail or probe IPv6.
        let is_v6_literal = url
            .split_once("://")
            .map(|(_, rest)| rest.starts_with('['))
            .unwrap_or(false);
        if is_v6_literal {
            continue;
        }
        out.push_str(&smartdns_server_line(url, "wg-remote", WG_MARK_DEC)?);
        out.push('\n');
        added_remote += 1;
    }
    if added_remote == 0 {
        return Err(
            "WireGuard Remote DoH requires at least one IPv4 or domain remote DNS server".into(),
        );
    }
    Ok(out)
}

// ---------- Runtime OUDNS_* firewall scripts ----------

const HOOKS: [(&str, &str, &str, &str); 5] = [
    ("iptables", "filter", "INPUT", "IN"),
    ("iptables", "nat", "PREROUTING", "LAN"),
    ("iptables", "nat", "OUTPUT", "OUT"),
    ("ip6tables", "filter", "INPUT", "DNS6"),
    ("ip6tables", "filter", "FORWARD", "V6DNS"),
];

pub(crate) fn firewall_cleanup_script() -> String {
    let p = PREFIX;
    let mut out = String::new();
    for (bin, table, hook, chain) in HOOKS {
        let c = format!("{p}_{chain}");
        out.push_str(&format!(
            "while {bin} -w 2 -t {table} -C {hook} -j {c} 2>/dev/null; do {bin} -w 2 -t {table} -D {hook} -j {c} || break; done\n\
             {bin} -w 2 -t {table} -F {c} 2>/dev/null || true\n\
             {bin} -w 2 -t {table} -X {c} 2>/dev/null || true\n"
        ));
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FirewallPlan<'a> {
    pub local_port_open: bool,
    pub wg_port_open: bool,
    pub lan_active: bool,
    pub host_active: bool,
    pub ipv6_block: bool,
    pub intercept_all_lan: bool,
    pub lan_ip: Option<&'a str>,
    pub tailscale_magicdns: bool,
}

/// Builds a pure runtime iptables/ip6tables script that only touches `OUDNS_*` chains.
/// Never modifies stock chains, main routes, UCI, or `/etc/resolv.conf`.
pub(crate) fn firewall_apply_script(plan: FirewallPlan<'_>) -> String {
    let p = PREFIX;
    let mut out = String::from("set -eu\n");
    for (bin, table, _, chain) in HOOKS {
        out.push_str(&format!(
            "{bin} -w 2 -t {table} -N {p}_{chain} 2>/dev/null || {bin} -w 2 -t {table} -F {p}_{chain}\n"
        ));
    }
    if plan.local_port_open {
        for proto in ["udp", "tcp"] {
            out.push_str(&format!(
                "iptables -w 2 -A {p}_IN -i lo -p {proto} --dport {LOCAL_PORT} -j ACCEPT\n\
                 iptables -w 2 -A {p}_IN -i br-lan -p {proto} --dport {LOCAL_PORT} -j ACCEPT\n\
                 iptables -w 2 -A {p}_IN ! -i br-lan -p {proto} --dport {LOCAL_PORT} -j DROP\n"
            ));
        }
    }
    if plan.wg_port_open {
        for proto in ["udp", "tcp"] {
            out.push_str(&format!(
                "iptables -w 2 -A {p}_IN -i lo -p {proto} --dport {WG_REMOTE_PORT} -j ACCEPT\n\
                 iptables -w 2 -A {p}_IN -i br-lan -m mark --mark {WG_MARK}/{WG_MARK} -p {proto} --dport {WG_REMOTE_PORT} -j ACCEPT\n\
                 iptables -w 2 -A {p}_IN -p {proto} --dport {WG_REMOTE_PORT} -j DROP\n"
            ));
        }
    }
    let lan_rule_active = plan.lan_active && (plan.intercept_all_lan || plan.lan_ip.is_some());
    if lan_rule_active {
        let dst = if plan.intercept_all_lan {
            String::new()
        } else {
            format!(" -d {}/32", plan.lan_ip.unwrap())
        };
        for proto in ["udp", "tcp"] {
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_LAN -i br-lan -m mark --mark 0/{TUNNEL_MARKS}{dst} -p {proto} --dport 53 -j REDIRECT --to-ports {LOCAL_PORT}\n"
            ));
        }
    }
    if plan.host_active {
        out.push_str(&format!(
            "iptables -w 2 -t nat -A {p}_OUT -m mark --mark {BYPASS_MARK}/{BYPASS_MARK} -j RETURN\n\
             iptables -w 2 -t nat -A {p}_OUT -m mark --mark {WG_MARK}/{WG_MARK} -j RETURN\n\
             iptables -w 2 -t nat -A {p}_OUT -m mark --mark {TS_MARK} -j RETURN\n"
        ));
        // Only exempt Tailscale MagicDNS (100.100.100.100) when the kernel actually routes
        // it into `tailscale0`; otherwise 100.64/10 falls into carrier CGNAT WAN unencrypted.
        if plan.tailscale_magicdns {
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_OUT -d 100.100.100.100/32 -j RETURN\n"
            ));
        }
        // Let router-originated queries aimed explicitly at the router's `br-lan` dnsmasq
        // listener (e.g. Clash managed private domains `<lan_ip>#DIRECT`) reach stock dnsmasq;
        // any upstream WAN query dnsmasq forwards still hits `OUDNS_OUT` and is encrypted.
        if let Some(ip) = plan.lan_ip {
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_OUT -d {ip}/32 -j RETURN\n"
            ));
        }
        for proto in ["udp", "tcp"] {
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_OUT -p {proto} --dport 53 -j REDIRECT --to-ports {LOCAL_PORT}\n"
            ));
        }
    }
    if plan.ipv6_block {
        for proto in ["udp", "tcp"] {
            out.push_str(&format!(
                "ip6tables -w 2 -A {p}_DNS6 -i br-lan -p {proto} --dport 53 -j REJECT\n\
                 ip6tables -w 2 -A {p}_V6DNS -i br-lan ! -o br-lan -p {proto} --dport 53 -j REJECT\n"
            ));
        }
    }
    // Attach jumps only for chains that are needed; detach idle hooks cleanly.
    let active_flags = [
        plan.local_port_open || plan.wg_port_open,
        lan_rule_active,
        plan.host_active,
        plan.ipv6_block,
        plan.ipv6_block,
    ];
    for ((bin, table, hook, chain), active) in HOOKS.iter().zip(active_flags) {
        let c = format!("{p}_{chain}");
        if active {
            if *bin == "iptables" && *table == "filter" && *hook == "INPUT" && *chain == "IN" {
                // Keep `OUDNS_IN` AFTER any active tunnel DNS guard (`OUWG_DNS4`/`OUCL_DNS4`
                // and `_HD`) so tunnel-protected clients cannot bypass fail-closed DNS via
                // `:6053` before `{p}_DNS4` rejects them, while remaining ahead of stock DROP.
                out.push_str(&format!(
                    "while iptables -w 2 -t filter -C INPUT -j {c} 2>/dev/null; do iptables -w 2 -t filter -D INPUT -j {c} || break; done\n\
                     pos=$(iptables -w 2 -t filter -S INPUT | awk '$1 == \"-A\" && $2 == \"INPUT\" {{ n++; if ($0 ~ /-j OU(WG|CL)_(DNS4|HD)($| )/) last = n }} END {{ print last + 1 }}')\n\
                     iptables -w 2 -t filter -I INPUT \"$pos\" -j {c} 2>/dev/null || iptables -w 2 -t filter -A INPUT -j {c}\n"
                ));
            } else {
                out.push_str(&format!(
                    "{bin} -w 2 -t {table} -C {hook} -j {c} 2>/dev/null || {bin} -w 2 -t {table} -I {hook} 1 -j {c}\n"
                ));
            }
        } else {
            out.push_str(&format!(
                "while {bin} -w 2 -t {table} -C {hook} -j {c} 2>/dev/null; do {bin} -w 2 -t {table} -D {hook} -j {c} || break; done\n"
            ));
        }
    }
    out
}

fn firewall_hooks_check(plan: FirewallPlan<'_>) -> String {
    let p = PREFIX;
    let lan_rule_active = plan.lan_active && (plan.intercept_all_lan || plan.lan_ip.is_some());
    let active_flags = [
        plan.local_port_open || plan.wg_port_open,
        lan_rule_active,
        plan.host_active,
        plan.ipv6_block,
        plan.ipv6_block,
    ];
    let mut out = String::from("set -e\n");
    for ((bin, table, hook, chain), active) in HOOKS.iter().zip(active_flags) {
        if active {
            out.push_str(&format!(
                "{bin} -w 2 -t {table} -C {hook} -j {p}_{chain} 2>/dev/null\n"
            ));
        }
    }
    if plan.local_port_open || plan.wg_port_open {
        out.push_str(&format!(
            "iptables -w 2 -t filter -S INPUT | awk -v c=\"{p}_IN\" '$1 == \"-A\" && $2 == \"INPUT\" {{ if ($0 == \"-A INPUT -j \" c) seen = 1; else if (seen && $0 ~ /-j OU(WG|CL)_(DNS4|HD)($| )/) {{ bad = 1; exit }} }} END {{ exit (bad || !seen) }}'\n"
        ));
    }
    out
}

// ---------- Pure-Rust RFC 1035 UDP DNS probe ----------

fn build_dns_query(id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("Invalid probe domain".into());
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Result<usize, String> {
    let mut steps = 0;
    loop {
        if offset >= pkt.len() || steps > 64 {
            return Err("Malformed DNS response name".into());
        }
        let b = pkt[offset];
        if b == 0 {
            return Ok(offset + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return Err("Truncated DNS compression pointer".into());
            }
            return Ok(offset + 2);
        }
        if (b & 0xC0) != 0 {
            return Err("Invalid DNS label prefix".into());
        }
        offset += 1 + usize::from(b);
        steps += 1;
    }
}

fn parse_dns_response(pkt: &[u8], expected_id: u16) -> Result<Vec<Ipv4Addr>, String> {
    if pkt.len() < 12 {
        return Err("Truncated DNS response".into());
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_id {
        return Err("DNS transaction ID mismatch".into());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response".into());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS returned RCODE {rcode}"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(pkt, offset)?;
        if offset + 4 > pkt.len() {
            return Err("Truncated DNS question".into());
        }
        offset += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(pkt, offset)?;
        if offset + 10 > pkt.len() {
            return Err("Truncated DNS answer header".into());
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]));
        offset += 10;
        if offset + rdlen > pkt.len() {
            return Err("Truncated DNS answer data".into());
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                pkt[offset],
                pkt[offset + 1],
                pkt[offset + 2],
                pkt[offset + 3],
            ));
        }
        offset += rdlen;
    }
    Ok(ips)
}

static PROBE_SEQ: AtomicU16 = AtomicU16::new(1);

fn udp_probe(port: u16, domain: &str, timeout: Duration) -> Result<(u64, Vec<Ipv4Addr>), String> {
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|_| "Cannot open local UDP probe socket")?;
    sock.set_read_timeout(Some(timeout))
        .and_then(|_| sock.set_write_timeout(Some(timeout)))
        .map_err(|_| "Cannot configure DNS probe timeout")?;
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = seq ^ ((nanos ^ u32::from(port) ^ std::process::id()) & 0xffff) as u16;
    let query = build_dns_query(id, domain)?;
    let started = Instant::now();
    sock.send_to(&query, target)
        .map_err(|_| "Cannot reach local SmartDNS listener")?;
    let mut buf = [0u8; 1024];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|_| "DNS probe timed out")?;
    let ips = parse_dns_response(&buf[..n], id)?;
    if ips.is_empty() {
        return Err("DNS probe returned no IPv4 records".into());
    }
    Ok((started.elapsed().as_millis() as u64, ips))
}

fn probe_domains_parallel<F, W>(
    domains: &'static [&'static str],
    should_abort: W,
    probe: F,
) -> Result<(u64, Vec<Ipv4Addr>), String>
where
    F: Fn(&'static str) -> Result<(u64, Vec<Ipv4Addr>), String> + Send + Sync + 'static,
    W: Fn() -> bool,
{
    if should_abort() {
        return Err("Probe interrupted by configuration update".into());
    }
    let probe = std::sync::Arc::new(probe);
    let (tx, rx) = std::sync::mpsc::channel();
    for &domain in domains {
        let tx = tx.clone();
        let probe = std::sync::Arc::clone(&probe);
        std::thread::spawn(move || {
            let _ = tx.send(probe(domain));
        });
    }
    drop(tx);
    let mut last_err = String::from("Local DoH probe failed");
    let mut rcode2_err: Option<String> = None;
    loop {
        if should_abort() {
            return Err("Probe interrupted by configuration update".into());
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Ok(res)) => return Ok(res),
            Ok(Err(e)) => {
                if e.contains("RCODE 2") && rcode2_err.is_none() {
                    rcode2_err = Some(e.clone());
                }
                last_err = e;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err(rcode2_err.unwrap_or(last_err))
}

fn probe_local_port(
    timeout: Duration,
    abort_settings_epoch: Option<u64>,
) -> Result<(u64, Vec<Ipv4Addr>), String> {
    probe_domains_parallel(
        &PROBE_DOMAINS,
        || abort_settings_epoch.is_some_and(settings_changed_since),
        move |domain| udp_probe(LOCAL_PROBE_PORT, domain, timeout),
    )
}

fn probe_wg_remote_port(
    timeout: Duration,
    abort_settings_epoch: Option<u64>,
) -> Result<(u64, Vec<Ipv4Addr>), String> {
    probe_domains_parallel(
        &WG_REMOTE_PROBE_DOMAINS,
        || abort_settings_epoch.is_some_and(settings_changed_since),
        move |domain| udp_probe(WG_REMOTE_PROBE_PORT, domain, timeout),
    )
}

fn url_host_is_ip(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if let Some(v6_rest) = authority.strip_prefix('[') {
        return v6_rest
            .split_once(']')
            .is_some_and(|(h, _)| h.parse::<Ipv6Addr>().is_ok());
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(h, _)| h)
        .trim_end_matches('.');
    host.parse::<Ipv4Addr>().is_ok()
}

fn has_domain_upstream(servers: &[String]) -> bool {
    servers.iter().any(|u| !url_host_is_ip(u))
}

fn probe_local_with_warmup(
    timeout: Duration,
    enable_warmup: bool,
    abort_settings_epoch: Option<u64>,
) -> Result<(u64, Vec<Ipv4Addr>), String> {
    if !enable_warmup {
        return probe_local_port(timeout, abort_settings_epoch);
    }
    let deadline = Instant::now() + DOMAIN_COLD_START_GRACE;
    loop {
        let now = Instant::now();
        if abort_settings_epoch.is_some_and(settings_changed_since) {
            return Err("Probe interrupted by configuration update".into());
        }
        let step_timeout = deadline
            .saturating_duration_since(now)
            .min(timeout)
            .max(Duration::from_millis(500));
        match probe_local_port(step_timeout, abort_settings_epoch) {
            Ok(res) => return Ok(res),
            Err(e) if e.contains("RCODE 2") && Instant::now() < deadline => {
                if let Some(epoch) = abort_settings_epoch {
                    if wait_for_settings_change(DOMAIN_COLD_START_POLL, epoch) {
                        return Err("Probe interrupted by configuration update".into());
                    }
                } else {
                    std::thread::sleep(DOMAIN_COLD_START_POLL);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Installs a minimal 10-instruction seccomp-BPF filter on the SmartDNS child process that
/// rejects `setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, ...)` with `ENOPROTOOPT`.
///
/// SmartDNS Release48.5 unconditionally enables client-side TCP Fast Open on every
/// TCP/TLS/HTTPS upstream socket, and ZTE B31 ships with `tcp_fastopen=1` and
/// `tcp_fastopen_blackhole_timeout_sec=0`. Roaming cellular middleboxes silently drop
/// TFO SYN packets for ~6 s, colliding with SmartDNS's 6 s connect timeout and causing
/// intermittent `RCODE 2` failures. Rejecting `TCP_FASTOPEN_CONNECT` per-process makes
/// SmartDNS fall back cleanly to standard TCP handshakes without mutating global sysctl.
/// Only the low 32 bits of `args[1]` (`level`) and `args[2]` (`optname`) are checked to
/// match the Linux kernel's `SYSCALL_DEFINE5(setsockopt, int, int, int, ...)` truncation.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
fn install_disable_tfo_seccomp() -> Result<(), i32> {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
    // Linux `<linux/tcp.h>` constant (identical across architectures).
    const TCP_FASTOPEN_CONNECT: u32 = 30;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7; // EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E; // EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE

    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    // `struct seccomp_data`: low 32 bits of `args[1]` (level) at +24, `args[2]` (optname) at +32.
    const OFF_ARG1_LO: u32 = 24;
    const OFF_ARG2_LO: u32 = 32;

    let nr_setsockopt = libc::SYS_setsockopt as u32;
    let sol_tcp = libc::IPPROTO_TCP as u32;
    let ret_enoprotoopt = SECCOMP_RET_ERRNO | ((libc::ENOPROTOOPT as u32) & 0xffff);

    let filter = [
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 7,
            k: AUDIT_ARCH,
        },
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 5,
            k: nr_setsockopt,
        },
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG1_LO,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: sol_tcp,
        },
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG2_LO,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: TCP_FASTOPEN_CONNECT,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: ret_enoprotoopt,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    unsafe {
        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1));
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&prog as *const SockFprog) as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1));
        }
    }
    Ok(())
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
)))]
fn install_disable_tfo_seccomp() -> Result<(), i32> {
    Err(libc::ENOSYS)
}

// ---------- Process management ----------

fn ensure_run_dir() -> Result<(), String> {
    fs::create_dir_all(RUN).map_err(|_| "Cannot create DNS runtime directory")?;
    fs::set_permissions(RUN, fs::Permissions::from_mode(0o700))
        .map_err(|_| "Cannot protect DNS runtime directory".to_string())
}

fn kill_pidfile(pidfile: &str) {
    let Some(pid) = fs::read_to_string(pidfile)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|p| *p > 1)
    else {
        let _ = fs::remove_file(pidfile);
        return;
    };
    let exe = format!("/proc/{pid}/exe");
    let ours = || fs::read_link(&exe).is_ok_and(|p| p.to_string_lossy().starts_with(SMARTDNS));
    if ours() {
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..30 {
            if !ours() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if ours() {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    let _ = fs::remove_file(pidfile);
}

fn stop_proc(slot: &mut Option<Proc>, pidfile: &str) {
    if let Some(mut proc) = slot.take() {
        let pid = proc.child.id() as i32;
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..30 {
            if !matches!(proc.child.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if matches!(proc.child.try_wait(), Ok(None)) {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        let _ = proc.child.wait();
    }
    kill_pidfile(pidfile);
}

fn proc_alive(slot: &mut Option<Proc>) -> Option<(u32, u64)> {
    match slot.as_mut().map(|p| p.child.try_wait()) {
        Some(Ok(None)) => slot
            .as_ref()
            .map(|p| (p.child.id(), p.started.elapsed().as_secs())),
        Some(_) => {
            if let Some(mut p) = slot.take() {
                let _ = p.child.wait();
            }
            None
        }
        None => None,
    }
}

fn parse_proc_net_line(line: &str) -> Option<(u16, &str, u64)> {
    let mut cols = line.split_ascii_whitespace();
    let local = cols.nth(1)?;
    let state = cols.nth(1)?;
    let inode = cols.nth(5)?.parse::<u64>().ok()?;
    let port_hex = local.rsplit_once(':')?.1;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((port, state, inode))
}

fn proc_socket_inodes(pid: u32) -> HashSet<u64> {
    let mut inodes = HashSet::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return inodes;
    };
    for entry in entries.flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            let s = target.to_string_lossy();
            if let Some(id) = s
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|n| n.parse::<u64>().ok())
            {
                inodes.insert(id);
            }
        }
    }
    inodes
}

fn net_table_has_socket(
    pid: u32,
    table: &str,
    port: u16,
    required_state: Option<&str>,
    inodes: &HashSet<u64>,
) -> bool {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
        return false;
    };
    text.lines().skip(1).any(|line| {
        parse_proc_net_line(line).is_some_and(|(p, st, inode)| {
            p == port
                && required_state.is_none_or(|req| st.eq_ignore_ascii_case(req))
                && inodes.contains(&inode)
        })
    })
}

fn pid_owns_listeners(pid: u32, port: u16, extra_udp_port: Option<u16>) -> bool {
    let inodes = proc_socket_inodes(pid);
    if inodes.is_empty() {
        return false;
    }
    let has_tcp = net_table_has_socket(pid, "tcp", port, Some("0A"), &inodes)
        || net_table_has_socket(pid, "tcp6", port, Some("0A"), &inodes);
    let has_udp = net_table_has_socket(pid, "udp", port, None, &inodes)
        || net_table_has_socket(pid, "udp6", port, None, &inodes);
    let has_extra = extra_udp_port.is_none_or(|ep| {
        net_table_has_socket(pid, "udp", ep, None, &inodes)
            || net_table_has_socket(pid, "udp6", ep, None, &inodes)
    });
    has_tcp && has_udp && has_extra
}

fn probe_wg_remote_with_warmup(
    timeout: Duration,
    enable_warmup: bool,
    abort_settings_epoch: Option<u64>,
) -> Result<(u64, Vec<Ipv4Addr>), String> {
    if !enable_warmup {
        return probe_wg_remote_port(timeout, abort_settings_epoch);
    }
    let deadline = Instant::now() + DOMAIN_COLD_START_GRACE;
    loop {
        let now = Instant::now();
        if abort_settings_epoch.is_some_and(settings_changed_since) {
            return Err("Probe interrupted by configuration update".into());
        }
        let step_timeout = deadline
            .saturating_duration_since(now)
            .min(timeout)
            .max(Duration::from_millis(500));
        match probe_wg_remote_port(step_timeout, abort_settings_epoch) {
            Ok(res) => return Ok(res),
            Err(e) if e.contains("RCODE 2") && Instant::now() < deadline => {
                if let Some(epoch) = abort_settings_epoch {
                    if wait_for_settings_change(DOMAIN_COLD_START_POLL, epoch) {
                        return Err("Probe interrupted by configuration update".into());
                    }
                } else {
                    std::thread::sleep(DOMAIN_COLD_START_POLL);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn start_smartdns(
    slot: &mut Option<Proc>,
    conf_path: &str,
    pidfile: &str,
    conf_text: String,
    port: u16,
    extra_udp_port: Option<u16>,
) -> Result<bool, String> {
    start_smartdns_inner(
        slot,
        conf_path,
        pidfile,
        conf_text,
        port,
        extra_udp_port,
        false,
    )
}

fn restart_smartdns(
    slot: &mut Option<Proc>,
    conf_path: &str,
    pidfile: &str,
    conf_text: String,
    port: u16,
    extra_udp_port: Option<u16>,
) -> Result<bool, String> {
    start_smartdns_inner(
        slot,
        conf_path,
        pidfile,
        conf_text,
        port,
        extra_udp_port,
        true,
    )
}

fn start_smartdns_inner(
    slot: &mut Option<Proc>,
    conf_path: &str,
    pidfile: &str,
    conf_text: String,
    port: u16,
    extra_udp_port: Option<u16>,
    force_restart: bool,
) -> Result<bool, String> {
    if !Path::new(SMARTDNS).is_file() {
        return Err("SmartDNS binary missing: install /data/bin/smartdns".into());
    }
    ensure_run_dir()?;
    if !force_restart
        && proc_alive(slot).is_some()
        && slot.as_ref().is_some_and(|p| p.conf_text == conf_text)
    {
        return Ok(false);
    }
    stop_proc(slot, pidfile);
    storage::atomic_write(Path::new(conf_path), conf_text.as_bytes())
        .map_err(|_| "Cannot write SmartDNS configuration")?;
    let mut cmd = Command::new(SMARTDNS);
    cmd.args(["-f", "-c", conf_path, "-p", "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: `install_disable_tfo_seccomp` only invokes async-signal-safe `prctl` syscalls
    // with stack-allocated structs before `execve`.
    unsafe {
        cmd.pre_exec(|| {
            let _ = install_disable_tfo_seccomp();
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|_| "Cannot start SmartDNS")?;
    let pid = child.id();
    if !fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| {
        s.lines()
            .any(|l| l.starts_with("Seccomp:") && l.trim_end().ends_with('2'))
    }) {
        eprintln!("[dns_doh] warning: SmartDNS (pid {pid}) started without seccomp TFO filter");
    }
    let _ = storage::atomic_write(Path::new(pidfile), pid.to_string().as_bytes());
    *slot = Some(Proc {
        child,
        conf_text,
        started: Instant::now(),
    });
    // Wait up to 3s for THIS SmartDNS process to bind its TCP and UDP listener sockets.
    // Checking `/proc/{pid}/fd` + `/proc/{pid}/net/{tcp,udp}` avoids false positives when an
    // unrelated process already occupies `port`.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if proc_alive(slot).is_none() {
            return Err("SmartDNS exited immediately after startup".into());
        }
        if pid_owns_listeners(pid, port, extra_udp_port) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if proc_alive(slot).is_none() {
        return Err("SmartDNS exited immediately after startup".into());
    }
    stop_proc(slot, pidfile);
    Err(format!(
        "SmartDNS did not bind listener port {port} within startup timeout"
    ))
}

fn rss_kib(pid: u32) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn smartdns_version() -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    type CacheEntry = ((i64, u64), Option<String>);
    static CACHE: Mutex<Option<CacheEntry>> = Mutex::new(None);
    let Ok(meta) = fs::metadata(SMARTDNS) else {
        return None;
    };
    if !meta.is_file() {
        return None;
    }
    let stamp = (meta.mtime(), meta.len());
    if let Some((cached_stamp, ref cached_ver)) = *CACHE.lock().unwrap_or_else(|e| e.into_inner()) {
        if cached_stamp == stamp {
            return cached_ver.clone();
        }
    }
    let ver = egress::run(SMARTDNS, &["-v"]).ok().and_then(|s| {
        s.lines()
            .next()
            .map(|l| l.trim().chars().take(64).collect())
    });
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((stamp, ver.clone()));
    ver
}

pub(crate) fn lan_ip() -> Option<String> {
    egress::run(
        "ip",
        &[
            "-o", "-4", "addr", "show", "dev", "br-lan", "scope", "global",
        ],
    )
    .ok()
    .and_then(|text| {
        text.split_ascii_whitespace()
            .skip_while(|f| *f != "inet")
            .nth(1)
            .and_then(|a| a.split('/').next())
            .and_then(|a| a.parse::<Ipv4Addr>().ok())
            .map(|a| a.to_string())
    })
}

/// True only when the kernel actually routes Tailscale MagicDNS (`100.100.100.100`) into
/// `tailscale0` (not merely when an idle `tailscale0` interface exists with empty table 52).
pub(crate) fn tailscale_magicdns_routed() -> bool {
    egress::run("ip", &["-4", "route", "get", "100.100.100.100"])
        .is_ok_and(|out| out.contains("dev tailscale0"))
}

/// Synchronizes the isolated WireGuard Remote DoH SmartDNS instance (port 6054) without
/// waking the DNS supervisor or stalling under `OUWG_HOLD`. Callers release `OUWG_HOLD`,
/// then call `wake()` and `warm_wg_remote_async()`.
pub(crate) fn sync_wg_remote_quiet(wg_tunnel_dns: Option<&str>) -> Result<bool, String> {
    sync_wg_remote_inner(wg_tunnel_dns, false, false)
}

/// Force-restarts WireGuard Remote DoH SmartDNS (`:6054`) to clear wedged HTTP/2/TLS sockets.
/// Caller MUST have already failed `OUWG_DNS` open to tunnel plaintext DNS (`t.dns`) first.
pub(crate) fn restart_wg_remote_quiet(wg_tunnel_dns: &str) -> Result<bool, String> {
    sync_wg_remote_inner(Some(wg_tunnel_dns), false, true)
}

/// Non-blocking single-flight warmup for domain-based WireGuard Remote DoH upstreams.
/// Runs AFTER `OUWG_NAT` (`MASQUERADE`) is armed and `OUWG_HOLD` is released so domain
/// upstreams promote immediately without blackholing LAN traffic for 6 s.
pub(crate) fn warm_wg_remote_async() {
    let Ok(s) = load() else {
        return;
    };
    if !s.wireguard_remote_doh || !has_domain_upstream(&s.remote_servers) || !wg_remote_running() {
        return;
    }
    if WG_WARMING.swap(true, Ordering::AcqRel) {
        return;
    }
    std::thread::spawn(|| {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                WG_WARMING.store(false, Ordering::Release);
            }
        }
        let _reset = Reset;
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline && wg_remote_running() {
            match udp_probe(
                WG_REMOTE_PROBE_PORT,
                REMOTE_PROBE_DOMAIN,
                Duration::from_millis(300),
            ) {
                Err(e) if e.contains("RCODE 2") => {
                    std::thread::sleep(Duration::from_millis(300));
                }
                _ => break,
            }
        }
    });
}

fn sync_wg_remote_inner(
    wg_tunnel_dns: Option<&str>,
    notify_supervisor: bool,
    force_restart: bool,
) -> Result<bool, String> {
    {
        let mut slot = WG_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tunnel_dns) = wg_tunnel_dns else {
            let had_proc = slot.is_some();
            stop_proc(&mut slot, WG_PID);
            let was_ready = WG_REMOTE_READY.swap(false, Ordering::AcqRel);
            if had_proc || was_ready {
                WG_PROC_EPOCH.fetch_add(1, Ordering::AcqRel);
            }
            RUNTIME_STATUS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .wg_remote_error = None;
            drop(slot);
            if notify_supervisor {
                wake();
            }
            return Ok(false);
        };
        let s = load()?;
        if !s.wireguard_remote_doh {
            let had_proc = slot.is_some();
            stop_proc(&mut slot, WG_PID);
            let was_ready = WG_REMOTE_READY.swap(false, Ordering::AcqRel);
            if had_proc || was_ready {
                WG_PROC_EPOCH.fetch_add(1, Ordering::AcqRel);
            }
            RUNTIME_STATUS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .wg_remote_error = None;
            drop(slot);
            if notify_supervisor {
                wake();
            }
            return Ok(false);
        }
        let ca = Path::new(CA_FILE).is_file().then_some(CA_FILE);
        let hosts = Path::new(HOSTS_FILE).is_file().then_some(HOSTS_FILE);
        let conf = render_wg_conf(&s, tunnel_dns, WG_REMOTE_PORT, ca, hosts)?;
        match start_smartdns_inner(
            &mut slot,
            WG_CONF,
            WG_PID,
            conf,
            WG_REMOTE_PORT,
            Some(WG_REMOTE_PROBE_PORT),
            force_restart,
        ) {
            Ok(restarted) => {
                if restarted {
                    WG_REMOTE_READY.store(false, Ordering::Release);
                    WG_PROC_EPOCH.fetch_add(1, Ordering::AcqRel);
                }
            }
            Err(e) => {
                stop_proc(&mut slot, WG_PID);
                WG_REMOTE_READY.store(false, Ordering::Release);
                WG_PROC_EPOCH.fetch_add(1, Ordering::AcqRel);
                RUNTIME_STATUS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .wg_remote_error = Some(e.clone());
                drop(slot);
                if notify_supervisor {
                    wake();
                }
                return Err(e);
            }
        }
    }
    RUNTIME_STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .wg_remote_error = None;
    if notify_supervisor {
        wake();
    }
    Ok(true)
}

pub(crate) fn wg_remote_running() -> bool {
    let mut slot = WG_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    proc_alive(&mut slot).is_some()
}

// ---------- Supervisor loop ----------

#[derive(PartialEq, Eq)]
struct PlanKey {
    local_up: bool,
    wg_up: bool,
    lan_active: bool,
    host_active: bool,
    ipv6_block: bool,
    intercept_all_lan: bool,
    lan_ip: Option<String>,
    tailscale_magicdns: bool,
}

struct SupervisorState {
    last_plan: Option<PlanKey>,
    last_hooks: Option<Instant>,
    last_probe: Option<Instant>,
    last_healthy: bool,
    consecutive_fails: u32,
    wan_down: bool,
    local_last_force_restart: Option<Instant>,
    local_restart_cooldown: Duration,
    local_probe_after_restart: bool,
    config_error_cleaned: bool,
    wg_retry_at: Instant,
    wg_backoff: Duration,
    wg_last_probe: Option<Instant>,
    wg_healthy: bool,
    wg_consecutive_fails: u32,
    wg_wan_down: bool,
    wg_last_force_restart: Option<Instant>,
    wg_restart_cooldown: Duration,
    wg_probe_after_restart: bool,
    egress_tracker: egress::EgressChangeTracker,
    last_egress_check: Option<Instant>,
    seen_clock_step: u64,
    seen_wg_refresh: u64,
    seen_wg_proc_epoch: u64,
}

impl SupervisorState {
    fn new() -> Self {
        Self {
            last_plan: None,
            last_hooks: None,
            last_probe: None,
            last_healthy: false,
            consecutive_fails: 0,
            wan_down: false,
            local_last_force_restart: None,
            local_restart_cooldown: FORCE_RESTART_COOLDOWN_INITIAL,
            local_probe_after_restart: false,
            config_error_cleaned: false,
            wg_retry_at: Instant::now(),
            wg_backoff: LOOP_TICK,
            wg_last_probe: None,
            wg_healthy: false,
            wg_consecutive_fails: 0,
            wg_wan_down: false,
            wg_last_force_restart: None,
            wg_restart_cooldown: FORCE_RESTART_COOLDOWN_INITIAL,
            wg_probe_after_restart: false,
            egress_tracker: egress::EgressChangeTracker::default(),
            last_egress_check: None,
            seen_clock_step: CLOCK_STEP_EPOCH.load(Ordering::Acquire),
            seen_wg_refresh: WG_REFRESH_EPOCH.load(Ordering::Acquire),
            seen_wg_proc_epoch: WG_PROC_EPOCH.load(Ordering::Acquire),
        }
    }

    fn reset_wg_probe_state(&mut self) {
        self.wg_last_probe = None;
        self.wg_healthy = false;
        self.wg_consecutive_fails = 0;
        self.wg_wan_down = false;
        self.wg_restart_cooldown = FORCE_RESTART_COOLDOWN_INITIAL;
        self.wg_probe_after_restart = false;
        WG_REMOTE_READY.store(false, Ordering::Release);
    }
}

/// Computes the next supervisor sleep duration so probe timeouts never pad an extra full
/// `LOOP_TICK` onto strike-2 fail-open or post-restart recovery checks.
fn next_loop_sleep(
    elapsed: Duration,
    local_fails: u32,
    wg_fails: u32,
    pending_fast_probe: bool,
) -> Duration {
    let strike_pending =
        (1..=2).contains(&local_fails) || (1..=2).contains(&wg_fails) || pending_fast_probe;
    if strike_pending {
        LOOP_TICK
            .saturating_sub(elapsed)
            .max(Duration::from_secs(1))
    } else {
        LOOP_TICK
    }
}

/// Decides whether an alive-but-failing SmartDNS instance should be force-restarted
/// (strictly AFTER fail-open detaches client traffic from it) to clear wedged HTTP/2 or
/// TLS sockets after a WAN IP change, roaming CGNAT drop, or large wall-clock step.
#[allow(clippy::too_many_arguments)]
fn should_force_restart_wedged(
    proc_up: bool,
    detached: bool,
    has_default_route: bool,
    consecutive_fails: u32,
    uptime_secs: u64,
    last_restart: Option<Instant>,
    restart_cooldown: Duration,
    now: Instant,
) -> bool {
    proc_up
        && detached
        && has_default_route
        && consecutive_fails >= 2
        && uptime_secs >= MIN_UPTIME_BEFORE_FORCE_RESTART_SECS
        && last_restart.is_none_or(|t| now.saturating_duration_since(t) >= restart_cooldown)
}

/// Adaptive probe cadence:
/// - Healthy steady-state: `healthy_interval` (30 s) to let the cellular baseband sleep
///   while staying strictly below stock `zte_cutoff_protect`'s 60 s reboot threshold.
/// - First failure while active / initial startup: `LOOP_TICK` (5 s) for rapid fail-open (~5–10 s).
/// - Sustained outage (`!last_healthy`, `consecutive_fails >= 3`): progressive backoff
///   15 s -> 30 s -> 60 s so offline devices do not wake the modem every 10 s.
fn probe_interval(
    last_healthy: bool,
    consecutive_fails: u32,
    wan_down: bool,
    healthy_interval: Duration,
) -> Duration {
    if last_healthy && consecutive_fails == 0 {
        if wan_down {
            Duration::from_secs(15)
        } else {
            healthy_interval
        }
    } else if consecutive_fails <= 2 {
        LOOP_TICK
    } else if consecutive_fails == 3 {
        Duration::from_secs(15)
    } else if consecutive_fails == 4 {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(60)
    }
}

fn should_run_probe(
    force: bool,
    last_healthy: bool,
    consecutive_fails: u32,
    wan_down: bool,
    last_probe: Option<Instant>,
    now: Instant,
    healthy_interval: Duration,
) -> bool {
    if force {
        return true;
    }
    let Some(prev) = last_probe else {
        return true;
    };
    now.saturating_duration_since(prev)
        >= probe_interval(last_healthy, consecutive_fails, wan_down, healthy_interval)
}

/// Evaluates whether Local DoH should remain attached after a probe failure.
/// While already active and the router has no IPv4 default route at all (e.g. cellular
/// blackspot), pause fail-open strike accumulation so SmartDNS keeps serving warm
/// `serve-expired yes` cache and local LAN hosts without churning `OUUP_DNS`/`OUDNS_*`.
/// When a WAN route exists, preserve strict 2-strike fail-open; never attach initially
/// without a passing live probe.
fn local_health_after_probe_failure(
    consecutive_fails: &mut u32,
    wan_down: &mut bool,
    currently_active: bool,
    has_default_route: bool,
) -> bool {
    if currently_active && !has_default_route {
        *wan_down = true;
        return true;
    }
    *wan_down = false;
    *consecutive_fails = consecutive_fails.saturating_add(1);
    *consecutive_fails < 2 && currently_active
}

/// Computes the user-facing WireGuard Remote DoH fallback status message.
/// Always clears (`None`) when WireGuard is disabled, `:6054` is stopped, or redirect is healthy,
/// so a race during WG shutdown can never leave a stuck red banner in the UI.
fn wg_remote_status_message(
    wg_enabled: bool,
    wg_running: bool,
    want_redirect: bool,
    clock_ok: bool,
) -> Option<String> {
    if !wg_enabled || !wg_running || want_redirect {
        None
    } else if !clock_ok {
        Some("Waiting for system clock sync; using tunnel DNS".into())
    } else {
        Some("Remote DoH probe failed; fell back to tunnel DNS".into())
    }
}

fn should_reload_clash(old: &Settings, next: &Settings) -> bool {
    old.clash_dns_policy != next.clash_dns_policy
        || (next.clash_dns_policy == "managed"
            && (old.local_servers != next.local_servers
                || old.remote_servers != next.remote_servers
                || old.bootstrap_servers != next.bootstrap_servers
                || old.extra_fake_ip_filter != next.extra_fake_ip_filter))
}

fn set_uplink_coverage(cov: UplinkCoverage) {
    let changed = {
        let mut guard = UPLINK_COVERAGE.lock().unwrap_or_else(|e| e.into_inner());
        if *guard != cov {
            *guard = cov;
            true
        } else {
            false
        }
    };
    if changed {
        wifi_uplink::wake_from_dns();
    }
}

fn reconcile_once(sup: &mut SupervisorState, woken: bool, pass_started: Instant) {
    let s = match load() {
        Ok(s) => {
            sup.config_error_cleaned = false;
            s
        }
        Err(e) => {
            // Fail-open on corrupt persisted config: withdraw interception rules FIRST, then
            // stop Local SmartDNS once so DNS never blackholes against a dead `:6053`.
            if !sup.config_error_cleaned || sup.last_plan.is_some() {
                let _ = egress::script("DNS DoH", &firewall_cleanup_script());
                {
                    let mut slot = LOCAL_PROC.lock().unwrap_or_else(|e| e.into_inner());
                    stop_proc(&mut slot, LOCAL_PID);
                }
                sup.config_error_cleaned = true;
            }
            sup.last_plan = None;
            sup.last_probe = None;
            sup.last_healthy = false;
            sup.consecutive_fails = 0;
            sup.wan_down = false;
            sup.local_probe_after_restart = false;
            sup.local_restart_cooldown = FORCE_RESTART_COOLDOWN_INITIAL;
            sup.reset_wg_probe_state();
            sup.egress_tracker = egress::EgressChangeTracker::default();
            sup.last_egress_check = None;
            LOCAL_ACTIVE.store(false, Ordering::SeqCst);
            set_uplink_coverage(UplinkCoverage::none());
            let mut st = RUNTIME_STATUS.lock().unwrap_or_else(|e| e.into_inner());
            st.local_healthy = false;
            st.local_active = false;
            st.host_active = false;
            st.ipv6_blocked = false;
            st.suppressed_reason = None;
            st.wg_remote_healthy = false;
            st.error = Some(e);
            return;
        }
    };
    let seen_settings_epoch = SETTINGS_EPOCH.load(Ordering::Acquire);
    let installed = Path::new(SMARTDNS).is_file();
    let cur_clock_step = CLOCK_STEP_EPOCH.load(Ordering::Acquire);
    let clock_stepped = cur_clock_step != sup.seen_clock_step;
    if clock_stepped {
        sup.seen_clock_step = cur_clock_step;
    }
    let cur_wg_refresh = WG_REFRESH_EPOCH.load(Ordering::Acquire);
    let wg_refreshed = cur_wg_refresh != sup.seen_wg_refresh;
    if wg_refreshed {
        sup.seen_wg_refresh = cur_wg_refresh;
    }
    let cur_wg_proc_epoch = WG_PROC_EPOCH.load(Ordering::Acquire);
    let wg_proc_changed = cur_wg_proc_epoch != sup.seen_wg_proc_epoch;
    if wg_proc_changed {
        sup.seen_wg_proc_epoch = cur_wg_proc_epoch;
    }
    let mut egress_changed = false;
    if (s.enabled || s.wireguard_remote_doh) && installed {
        let now_eg = Instant::now();
        let due = woken
            || clock_stepped
            || wg_refreshed
            || !sup.last_healthy
            || sup.wan_down
            || !sup.wg_healthy
            || sup.wg_wan_down
            || sup
                .last_egress_check
                .is_none_or(|t| now_eg.saturating_duration_since(t) >= EGRESS_CHECK_EVERY);
        if due {
            sup.last_egress_check = Some(now_eg);
            let route = egress::default_ipv4_route();
            egress_changed = sup.egress_tracker.observe(
                route,
                egress::uplink_epoch(),
                now_eg,
                Duration::from_secs(5),
            );
        }
    } else {
        sup.egress_tracker = egress::EgressChangeTracker::default();
        sup.last_egress_check = None;
    }

    let mut local_up = false;
    let mut local_restarted = false;
    let mut local_uptime: u64 = 0;
    let mut local_error: Option<String> = None;

    if s.enabled && installed {
        let ca = Path::new(CA_FILE).is_file().then_some(CA_FILE);
        let hosts = Path::new(HOSTS_FILE).is_file().then_some(HOSTS_FILE);
        let leases = Path::new(DHCP_LEASES).is_file().then_some(DHCP_LEASES);
        match render_local_conf(&s, LOCAL_PORT, ca, hosts, leases) {
            Ok(conf) => {
                let mut slot = LOCAL_PROC.lock().unwrap_or_else(|e| e.into_inner());
                match start_smartdns(
                    &mut slot,
                    LOCAL_CONF,
                    LOCAL_PID,
                    conf,
                    LOCAL_PORT,
                    Some(LOCAL_PROBE_PORT),
                ) {
                    Ok(restarted) => {
                        local_up = true;
                        local_restarted = restarted;
                        local_uptime = proc_alive(&mut slot).map_or(0, |(_, up)| up);
                    }
                    Err(e) => local_error = Some(e),
                }
            }
            Err(e) => local_error = Some(e),
        }
    } else {
        // Detach Local DoH interception hooks BEFORE killing SmartDNS `:6053` so host/LAN
        // DNS never blackholes against a dead port during disable or recovery.
        if sup
            .last_plan
            .as_ref()
            .is_some_and(|p| p.lan_active || p.host_active || p.ipv6_block)
        {
            let wg_still_up = wg_remote_running();
            let withdraw = if wg_still_up {
                firewall_apply_script(FirewallPlan {
                    local_port_open: false,
                    wg_port_open: true,
                    lan_active: false,
                    host_active: false,
                    ipv6_block: false,
                    intercept_all_lan: s.intercept_all_lan_dns,
                    lan_ip: None,
                    tailscale_magicdns: false,
                })
            } else {
                firewall_cleanup_script()
            };
            let _ = egress::script("DNS DoH", &withdraw);
            sup.last_plan = None;
        }
        let mut slot = LOCAL_PROC.lock().unwrap_or_else(|e| e.into_inner());
        stop_proc(&mut slot, LOCAL_PID);
        sup.local_probe_after_restart = false;
        sup.local_restart_cooldown = FORCE_RESTART_COOLDOWN_INITIAL;
        if s.enabled && !installed {
            local_error = Some("SmartDNS binary missing: install /data/bin/smartdns".into());
        }
    }

    // Ensure WG Remote SmartDNS (:6054) process state before probing, and immediately detach
    // `OUWG_DNS` if it is still redirecting to an unhealthy/unverified `:6054` (e.g. after a
    // prior `RemoteDohOutcome::Busy` skip).
    let want_wg_remote = s.wireguard_remote_doh && installed;
    let allow_respawn = Instant::now() >= sup.wg_retry_at;
    let clock_ok_pre = clock_sync::clock_plausible();
    let mut wg_remote_status_msg: Option<Option<String>> = None;
    let mut wg_just_started = false;
    let mut wg_up_pre = false;
    let mut wg_uptime: u64 = 0;
    if !want_wg_remote {
        let _ = wireguard::reconcile_remote_doh(false, false, false, false);
        sup.seen_wg_proc_epoch = WG_PROC_EPOCH.load(Ordering::Acquire);
        sup.reset_wg_probe_state();
        sup.wg_backoff = LOOP_TICK;
        sup.wg_retry_at = Instant::now();
        wg_remote_status_msg = Some(None);
    } else {
        // Any external `:6054` crash, respawn/stop (e.g. WireGuard profile switch or
        // `PUT /api/dns/doh` `remote_servers` edit), or cleared `WG_REMOTE_READY` invalidates
        // cached probe health so Strike 1 on a dead/fresh/unverified `:6054` can never attach
        // or keep `OUWG_DNS` pointed at `:6054`.
        let was_wg_running = wg_remote_running();
        if !was_wg_running
            || wg_proc_changed
            || (sup.wg_healthy && !WG_REMOTE_READY.load(Ordering::Acquire))
        {
            sup.reset_wg_probe_state();
            if was_wg_running {
                wg_just_started = true;
            }
        }
        let wg_enabled_pre = wireguard::stored_enabled();
        let need_detach_now =
            (!sup.wg_healthy || !clock_ok_pre) && wireguard::remote_doh_redirect_active();
        if !was_wg_running || !wg_enabled_pre || need_detach_now {
            match wireguard::reconcile_remote_doh(
                true,
                sup.wg_healthy && clock_ok_pre,
                allow_respawn,
                false,
            ) {
                Ok(wireguard::RemoteDohOutcome::Applied { .. }) => {
                    if wg_remote_running() {
                        sup.wg_backoff = LOOP_TICK;
                    }
                }
                Ok(wireguard::RemoteDohOutcome::Busy) => {}
                Err(_) => {
                    sup.wg_retry_at = Instant::now() + sup.wg_backoff;
                    sup.wg_backoff = (sup.wg_backoff * 2).min(Duration::from_secs(60));
                }
            }
            let post_pre_wg_proc = WG_PROC_EPOCH.load(Ordering::Acquire);
            if post_pre_wg_proc != sup.seen_wg_proc_epoch {
                sup.seen_wg_proc_epoch = post_pre_wg_proc;
                sup.reset_wg_probe_state();
                wg_just_started = true;
            }
        }
        let (up_now, uptime_now) = {
            let mut slot = WG_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            match proc_alive(&mut slot) {
                Some((_, up)) => (true, up),
                None => (false, 0),
            }
        };
        wg_up_pre = up_now;
        wg_uptime = uptime_now;
        if !wg_up_pre {
            sup.reset_wg_probe_state();
            wg_just_started = false;
            if !wireguard::stored_enabled() {
                wg_remote_status_msg = Some(None);
            }
        } else if !was_wg_running {
            wg_just_started = true;
        }
    }

    // Check dynamic suppression gates BEFORE spending time on external DoH probes so
    // entering Wi-Fi captive-portal login or Tailscale Exit Node detaches OUDNS_* immediately.
    let pre_gated = !clock_ok_pre || tailscale::exit_node_active() || wifi_uplink::portal_active();

    let now = Instant::now();
    let wan_returned = sup.wan_down && egress::has_default_ipv4_route();
    let run_local_probe = local_up
        && !pre_gated
        && should_run_probe(
            woken
                || local_restarted
                || wan_returned
                || egress_changed
                || clock_stepped
                || sup.local_probe_after_restart,
            sup.last_healthy,
            sup.consecutive_fails,
            sup.wan_down,
            sup.last_probe,
            now,
            HEALTHY_PROBE_EVERY,
        );
    let wg_wan_returned = sup.wg_wan_down && egress::has_default_ipv4_route();
    let run_wg_probe = want_wg_remote
        && wg_up_pre
        && clock_ok_pre
        && should_run_probe(
            woken
                || wg_just_started
                || wg_refreshed
                || egress_changed
                || clock_stepped
                || wg_wan_returned
                || sup.wg_probe_after_restart,
            sup.wg_healthy,
            sup.wg_consecutive_fails,
            sup.wg_wan_down,
            sup.wg_last_probe,
            now,
            HEALTHY_PROBE_EVERY,
        );

    let local_warmup = (local_restarted || local_uptime < DOMAIN_COLD_START_GRACE.as_secs())
        && has_domain_upstream(&s.local_servers);
    let wg_warmup = (wg_just_started || wg_uptime < DOMAIN_COLD_START_GRACE.as_secs())
        && has_domain_upstream(&s.remote_servers);
    let wg_proc_epoch_before_probe = WG_PROC_EPOCH.load(Ordering::Acquire);

    // Run Local (:6055) and WG Remote (:6056) probes CONCURRENTLY so a stalled VPN tunnel
    // can never double Local DoH's fail-open latency or push `OUDNS_OUT` past stock
    // `zte_cutoff_protect`'s 60 s reboot budget. Only abort probes on real `SETTINGS_EPOCH`
    // changes (never on `clock_sync` / `wireguard` / `test` wakes).
    let (local_probe_res, wg_probe_res) = std::thread::scope(|scope| {
        let local_handle = run_local_probe.then(|| {
            scope.spawn(move || {
                probe_local_with_warmup(
                    LOCAL_PROBE_TIMEOUT,
                    local_warmup,
                    Some(seen_settings_epoch),
                )
            })
        });
        let wg_handle = run_wg_probe.then(|| {
            scope.spawn(move || {
                probe_wg_remote_with_warmup(
                    WG_REMOTE_PROBE_TIMEOUT,
                    wg_warmup,
                    Some(seen_settings_epoch),
                )
            })
        });
        (
            local_handle.map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("Local DoH probe thread panicked".into()))
            }),
            wg_handle.map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("WireGuard Remote DoH probe thread panicked".into()))
            }),
        )
    });

    // Abort ONLY if `PUT /api/dns/doh` persisted newer settings while probes were in flight.
    if settings_changed_since(seen_settings_epoch)
        || load().is_ok_and(|cur| cur.revision != s.revision)
    {
        return;
    }

    // 1) Process Local DoH probe result and apply `OUDNS_*` FIRST so host DNS (`OUDNS_OUT`)
    // fails open immediately without waiting on WireGuard firewall swaps or `:6054` restarts.
    // Stamp `last_probe = Some(pass_started)` (matching `next_loop_sleep`'s `pass_started.elapsed()`)
    // so fast-failing probes (< 4 s, e.g. RCODE 2) can never wake a few milliseconds early and
    // skip Strike 2 for an extra 5 s tick.
    let local_healthy = if local_up && !pre_gated {
        if let Some(res) = local_probe_res {
            sup.last_probe = Some(pass_started);
            sup.local_probe_after_restart = false;
            if res.is_ok() {
                sup.consecutive_fails = 0;
                sup.wan_down = false;
                sup.local_restart_cooldown = FORCE_RESTART_COOLDOWN_INITIAL;
                true
            } else {
                // Fail open immediately if a freshly-restarted `:6053` (empty cache) fails its
                // warmup probe; keep 2-strike grace for a warm steady-state process.
                local_health_after_probe_failure(
                    &mut sup.consecutive_fails,
                    &mut sup.wan_down,
                    !local_restarted && LOCAL_ACTIVE.load(Ordering::SeqCst),
                    egress::has_default_ipv4_route(),
                )
            }
        } else {
            sup.last_healthy
        }
    } else {
        sup.consecutive_fails = 0;
        sup.wan_down = false;
        sup.last_probe = None;
        false
    };
    sup.last_healthy = local_healthy;

    // Re-sample dynamic gates after the probe so transitions during warmup take effect immediately.
    let clock_ok = clock_sync::clock_plausible();
    let ts_exit = tailscale::exit_node_active();
    let portal = wifi_uplink::portal_active();

    // Update WG Remote health from concurrent probe result before computing `wg_up` / `OUDNS_IN`.
    // Discard any probe result if `:6054` was restarted/stopped mid-probe (`WG_PROC_EPOCH` moved).
    let wg_proc_epoch_after_probe = WG_PROC_EPOCH.load(Ordering::Acquire);
    let wg_proc_changed_during_probe = wg_proc_epoch_after_probe != wg_proc_epoch_before_probe;
    if wg_proc_changed_during_probe {
        sup.seen_wg_proc_epoch = wg_proc_epoch_after_probe;
        sup.reset_wg_probe_state();
        sup.wg_probe_after_restart = want_wg_remote && wg_remote_running();
    } else if want_wg_remote && wg_up_pre {
        if let Some(res) = wg_probe_res {
            sup.wg_last_probe = Some(pass_started);
            sup.wg_probe_after_restart = false;
            if res.is_ok() {
                sup.wg_consecutive_fails = 0;
                sup.wg_wan_down = false;
                sup.wg_healthy = true;
                sup.wg_restart_cooldown = FORCE_RESTART_COOLDOWN_INITIAL;
            } else {
                let wg_currently_active =
                    sup.wg_healthy && !wg_just_started && wireguard::remote_doh_redirect_active();
                sup.wg_healthy = local_health_after_probe_failure(
                    &mut sup.wg_consecutive_fails,
                    &mut sup.wg_wan_down,
                    wg_currently_active,
                    egress::has_default_ipv4_route(),
                );
            }
        }
        WG_REMOTE_READY.store(sup.wg_healthy && clock_ok, Ordering::Release);
    } else {
        WG_REMOTE_READY.store(false, Ordering::Release);
    }

    let suppressed_reason = if !s.enabled {
        None
    } else if !installed {
        Some("binary_missing".to_string())
    } else if ts_exit {
        Some("tailscale_exit_node".to_string())
    } else if portal {
        Some("wifi_portal_login".to_string())
    } else if !clock_ok {
        Some("clock_not_synced".to_string())
    } else if !local_healthy {
        Some("probe_failed".to_string())
    } else {
        None
    };

    let base_active = s.enabled && local_up && local_healthy && !ts_exit && !portal && clock_ok;
    // Discover `br-lan` IP whenever router-only LAN mode OR host interception needs it
    // (host `OUDNS_OUT` exempts `-d <lan_ip>/32` so Clash managed private DNS reaches dnsmasq).
    let current_lan_ip = if base_active && (!s.intercept_all_lan_dns || s.intercept_host_dns) {
        lan_ip()
    } else {
        None
    };
    // Never silently widen router-only mode into full-LAN interception if LAN IP is unavailable.
    let lan_active = if base_active && !s.intercept_all_lan_dns && current_lan_ip.is_none() {
        if local_error.is_none() {
            local_error = Some("Cannot determine router LAN IPv4 address".into());
        }
        false
    } else {
        base_active
    };
    let host_active = base_active && s.intercept_host_dns;
    let ipv6_block = lan_active && s.block_lan_ipv6_dns;
    let tailscale_magicdns = host_active && tailscale_magicdns_routed();

    let wg_up = wg_remote_running();
    let key = PlanKey {
        local_up,
        wg_up,
        lan_active,
        host_active,
        ipv6_block,
        intercept_all_lan: s.intercept_all_lan_dns,
        lan_ip: current_lan_ip.clone(),
        tailscale_magicdns,
    };
    let plan = FirewallPlan {
        local_port_open: local_up,
        wg_port_open: wg_up,
        lan_active,
        host_active,
        ipv6_block,
        intercept_all_lan: s.intercept_all_lan_dns,
        lan_ip: current_lan_ip.as_deref(),
        tailscale_magicdns,
    };

    let mut need_apply = sup.last_plan.as_ref() != Some(&key);
    if !need_apply
        && (local_up || wg_up)
        && sup.last_hooks.is_none_or(|t| t.elapsed() >= HOOKS_EVERY)
    {
        // Always refresh `last_hooks` when running the periodic check so healthy hooks do not
        // re-spawn a shell check on every 5 s tick.
        sup.last_hooks = Some(Instant::now());
        if egress::run("sh", &["-c", &firewall_hooks_check(plan)]).is_err() {
            need_apply = true;
        }
    }

    let mut fw_error = None;
    if need_apply {
        let script = if !local_up && !wg_up {
            firewall_cleanup_script()
        } else {
            firewall_apply_script(plan)
        };
        if let Err(e) = egress::script("DNS DoH", &script) {
            fw_error = Some(e);
        } else {
            sup.last_plan = Some(key);
            sup.last_hooks = Some(Instant::now());
        }
    }

    let fw_ok = fw_error.is_none();
    let effective_lan = lan_active && fw_ok;
    let effective_host = host_active && fw_ok;
    LOCAL_ACTIVE.store(effective_lan || effective_host, Ordering::SeqCst);
    set_uplink_coverage(UplinkCoverage {
        lan_all: effective_lan && s.intercept_all_lan_dns,
        lan_router_ip: if effective_lan && !s.intercept_all_lan_dns {
            current_lan_ip
        } else {
            None
        },
        host: effective_host,
        ts_exit_node: ts_exit,
    });

    // Once `OUDNS_LAN` / `OUDNS_OUT` are safely detached on probe failure while a WAN route
    // exists, force-restart wedged Local SmartDNS (rate-limited) so stale HTTP/2 sockets heal
    // cleanly without any client blackhole window.
    if s.enabled
        && installed
        && local_up
        && !pre_gated
        && !effective_lan
        && !effective_host
        && !settings_changed_since(seen_settings_epoch)
        && should_force_restart_wedged(
            local_up,
            true,
            egress::has_default_ipv4_route(),
            sup.consecutive_fails,
            local_uptime,
            sup.local_last_force_restart,
            sup.local_restart_cooldown,
            Instant::now(),
        )
    {
        let ca = Path::new(CA_FILE).is_file().then_some(CA_FILE);
        let hosts = Path::new(HOSTS_FILE).is_file().then_some(HOSTS_FILE);
        let leases = Path::new(DHCP_LEASES).is_file().then_some(DHCP_LEASES);
        if let Ok(conf) = render_local_conf(&s, LOCAL_PORT, ca, hosts, leases) {
            let mut slot = LOCAL_PROC.lock().unwrap_or_else(|e| e.into_inner());
            match restart_smartdns(
                &mut slot,
                LOCAL_CONF,
                LOCAL_PID,
                conf,
                LOCAL_PORT,
                Some(LOCAL_PROBE_PORT),
            ) {
                Ok(_) => {
                    sup.local_last_force_restart = Some(Instant::now());
                    sup.local_restart_cooldown =
                        (sup.local_restart_cooldown * 2).min(FORCE_RESTART_COOLDOWN_MAX);
                    sup.local_probe_after_restart = true;
                    eprintln!(
                        "[dns_doh] restarted Local SmartDNS (:6053) after probe failures (OUDNS_* failed open)"
                    );
                }
                Err(e) => local_error = Some(e),
            }
        }
    }

    // 2) Reconcile WireGuard Remote DoH (`OUWG_DNS` redirect vs fail-open `t.dns`, plus
    // rate-limited `:6054` restart strictly AFTER failing open) now that Local DoH is settled.
    if want_wg_remote
        && wg_up_pre
        && !wg_proc_changed_during_probe
        && WG_PROC_EPOCH.load(Ordering::Acquire) == wg_proc_epoch_before_probe
        && !settings_changed_since(seen_settings_epoch)
    {
        let clock_ok_wg = clock_sync::clock_plausible();
        let want_redirect = sup.wg_healthy && clock_ok_wg;
        WG_REMOTE_READY.store(want_redirect, Ordering::Release);
        let has_route_wg = !want_redirect && egress::has_default_ipv4_route();
        let force_restart_wg = clock_ok_wg
            && should_force_restart_wedged(
                true,
                !want_redirect,
                has_route_wg,
                sup.wg_consecutive_fails,
                wg_uptime,
                sup.wg_last_force_restart,
                sup.wg_restart_cooldown,
                Instant::now(),
            );
        match wireguard::reconcile_remote_doh(true, want_redirect, allow_respawn, force_restart_wg)
        {
            Ok(wireguard::RemoteDohOutcome::Applied { restarted }) => {
                sup.wg_backoff = LOOP_TICK;
                if restarted {
                    // Sync epoch for our own force-restart so the next tick does not reset
                    // `wg_restart_cooldown` exponential backoff.
                    sup.seen_wg_proc_epoch = WG_PROC_EPOCH.load(Ordering::Acquire);
                    sup.wg_last_force_restart = Some(Instant::now());
                    sup.wg_restart_cooldown =
                        (sup.wg_restart_cooldown * 2).min(FORCE_RESTART_COOLDOWN_MAX);
                    sup.wg_probe_after_restart = true;
                    sup.wg_healthy = false;
                    eprintln!(
                        "[dns_doh] restarted WireGuard Remote SmartDNS (:6054) after probe failures (OUWG_DNS failed open to tunnel DNS)"
                    );
                }
                wg_remote_status_msg = Some(wg_remote_status_message(
                    wireguard::stored_enabled(),
                    wg_remote_running(),
                    want_redirect,
                    clock_ok_wg,
                ));
            }
            Ok(wireguard::RemoteDohOutcome::Busy) => {
                let wg_enabled_now = wireguard::stored_enabled();
                if !wg_enabled_now || !want_redirect {
                    wg_remote_status_msg = Some(wg_remote_status_message(
                        wg_enabled_now,
                        wg_remote_running(),
                        want_redirect,
                        clock_ok_wg,
                    ));
                }
            }
            Err(_) => {
                sup.wg_retry_at = Instant::now() + sup.wg_backoff;
                sup.wg_backoff = (sup.wg_backoff * 2).min(Duration::from_secs(60));
            }
        }
    }

    if !want_wg_remote || !wireguard::stored_enabled() {
        wg_remote_status_msg = Some(None);
    }

    let wg_up_final = wg_remote_running();
    let mut st = RUNTIME_STATUS.lock().unwrap_or_else(|e| e.into_inner());
    st.local_healthy = local_healthy;
    st.local_active = effective_lan;
    st.host_active = effective_host;
    st.ipv6_blocked = ipv6_block && fw_ok;
    st.suppressed_reason = suppressed_reason;
    st.wg_remote_healthy =
        wg_up_final && sup.wg_healthy && clock_ok && WG_REMOTE_READY.load(Ordering::Acquire);
    if let Some(msg) = wg_remote_status_msg {
        st.wg_remote_error = msg;
    }
    st.error = local_error.or(fw_error);
}

/// Synchronously cleans up any stale SmartDNS process and `OUDNS_*` chains left by a
/// previous agent run BEFORE `wireguard::start()` or `clash::start()` spawns.
pub fn cleanup_on_start() {
    kill_pidfile(LOCAL_PID);
    kill_pidfile(WG_PID);
    let _ = egress::script("DNS DoH", &firewall_cleanup_script());
}

pub fn start() {
    std::thread::spawn(|| {
        let mut sup = SupervisorState::new();
        let mut woken = true;
        loop {
            let pass_started = Instant::now();
            reconcile_once(&mut sup, woken, pass_started);
            let wait_dur = next_loop_sleep(
                pass_started.elapsed(),
                sup.consecutive_fails,
                sup.wg_consecutive_fails,
                sup.local_probe_after_restart || sup.wg_probe_after_restart,
            );
            let (lock, cvar) = &WAKE;
            let mut flag = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !*flag {
                let (next_flag, _) = cvar
                    .wait_timeout(flag, wait_dur)
                    .unwrap_or_else(|e| e.into_inner());
                flag = next_flag;
            }
            woken = *flag;
            *flag = false;
        }
    });
}

// ---------- HTTP API ----------

fn active_backend_name() -> &'static str {
    if tailscale::exit_node_active() {
        "tailscale"
    } else if wireguard::stored_enabled() {
        "wireguard"
    } else if clash::stored_enabled() {
        "clash"
    } else {
        "off"
    }
}

fn response(s: &Settings) -> Value {
    let (local_running, local_pid, local_uptime, local_mem) = {
        let mut slot = LOCAL_PROC.lock().unwrap_or_else(|e| e.into_inner());
        match proc_alive(&mut slot) {
            Some((pid, up)) => (true, Some(pid), up, rss_kib(pid)),
            None => (false, None, 0, 0),
        }
    };
    let (wg_running, wg_pid, wg_mem) = {
        let mut slot = WG_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        match proc_alive(&mut slot) {
            Some((pid, _)) => (true, Some(pid), rss_kib(pid)),
            None => (false, None, 0),
        }
    };
    let rt = RUNTIME_STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let clash_on = clash::stored_enabled() && clash::core_running();
    let clash_mode = clash::stored_proxy_mode();
    json!({
        "revision": s.revision,
        "enabled": s.enabled,
        "local_servers": s.local_servers,
        "remote_servers": s.remote_servers,
        "bootstrap_servers": s.bootstrap_servers,
        "clash_dns_policy": s.clash_dns_policy,
        "intercept_all_lan_dns": s.intercept_all_lan_dns,
        "intercept_host_dns": s.intercept_host_dns,
        "block_lan_ipv6_dns": s.block_lan_ipv6_dns,
        "wireguard_remote_doh": s.wireguard_remote_doh,
        "extra_fake_ip_filter": s.extra_fake_ip_filter,
        "installed": Path::new(SMARTDNS).is_file(),
        "version": smartdns_version(),
        "local_port": LOCAL_PORT,
        "wg_remote_port": WG_REMOTE_PORT,
        "local_running": local_running,
        "local_pid": local_pid,
        "local_uptime": local_uptime,
        "local_memory_kib": local_mem,
        "local_healthy": rt.local_healthy,
        "local_active": rt.local_active,
        "host_active": rt.host_active,
        "ipv6_blocked": rt.ipv6_blocked,
        "suppressed_reason": rt.suppressed_reason,
        "wg_remote_running": wg_running,
        "wg_remote_pid": wg_pid,
        "wg_remote_memory_kib": wg_mem,
        "wg_remote_healthy": wg_running && rt.wg_remote_healthy,
        "wg_remote_active": wg_running
            && wireguard::stored_enabled()
            && wireguard::remote_doh_redirect_active(),
        "wg_remote_error": rt.wg_remote_error,
        "clash_managed_active": s.clash_dns_policy == "managed" && clash_on,
        "clash_proxy_mode": clash_mode,
        "active_backend": active_backend_name(),
        "clock_plausible": clock_sync::clock_plausible(),
        "error": rt.error,
    })
}

pub fn get() -> (u16, Value) {
    match load() {
        Ok(s) => (200, json!({"ok": true, "data": response(&s)})),
        Err(e) => (500, json!({"ok": false, "error": e})),
    }
}

pub fn update(body: &[u8]) -> (u16, Value) {
    let parsed: Update = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "Invalid DNS DoH request"}),
            )
        }
    };
    let (old, next) = {
        let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old = match load() {
            Ok(s) => s,
            Err(e) => return (500, json!({"ok": false, "error": e})),
        };
        let next = match edited(&old, parsed) {
            Ok(s) => s,
            Err(e) => {
                let code = if e.starts_with("Configuration changed;") {
                    409
                } else {
                    400
                };
                return (code, json!({"ok": false, "error": e}));
            }
        };
        if (next.enabled || next.wireguard_remote_doh) && !Path::new(SMARTDNS).is_file() {
            return (
                400,
                json!({"ok": false, "error": "SmartDNS binary missing: install /data/bin/smartdns"}),
            );
        }
        if let Err(e) = persist(&next) {
            return (500, json!({"ok": false, "error": e}));
        }
        SETTINGS_EPOCH.fetch_add(1, Ordering::AcqRel);
        (old, next)
    };

    let wg_dns_changed = old.wireguard_remote_doh != next.wireguard_remote_doh
        || (next.wireguard_remote_doh && old.remote_servers != next.remote_servers);
    if wg_dns_changed {
        // Require a fresh `:6056` probe after Remote DoH upstream/toggle edits before
        // attaching `OUWG_DNS` to `:6054` (zero SERVFAIL on domain preset changes).
        WG_REMOTE_READY.store(false, Ordering::Release);
    }

    // Propagate WireGuard Remote DoH config changes BEFORE waking the supervisor so `:6054`
    // restarts with the new `wg.conf` (and `OUWG_DNS` fails open to `t.dns`) before `:6056`
    // is probed. Never hold SETTINGS_LOCK across cross-module calls.
    let mut warnings: Vec<String> = Vec::new();
    if wg_dns_changed {
        if let Err(e) = wireguard::reapply_dns_policy() {
            warnings.push(format!("WireGuard DNS update: {e}"));
        }
    }

    // Wake supervisor immediately to apply SmartDNS + OUDNS_* changes and probe fresh `:6054`.
    wake();

    if should_reload_clash(&old, &next) {
        if let Err(e) = clash::reload_profile_if_running() {
            warnings.push(format!("Clash reload: {e}"));
        }
    }

    let mut data = response(&next);
    if !warnings.is_empty() {
        data["warning"] = json!(warnings.join("; "));
    }
    (200, json!({"ok": true, "data": data}))
}

pub fn test() -> (u16, Value) {
    if TESTING.swap(true, Ordering::AcqRel) {
        return (
            429,
            json!({"ok": false, "error": "A DNS test is already in progress"}),
        );
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TESTING.store(false, Ordering::Release);
        }
    }
    let _reset = Reset;
    let s = match load() {
        Ok(s) => s,
        Err(e) => return (500, json!({"ok": false, "error": e})),
    };
    let local = {
        let running_uptime = {
            let mut slot = LOCAL_PROC.lock().unwrap_or_else(|e| e.into_inner());
            proc_alive(&mut slot).map(|(_, up)| up)
        };
        if let Some(uptime) = running_uptime {
            let warmup =
                uptime < DOMAIN_COLD_START_GRACE.as_secs() && has_domain_upstream(&s.local_servers);
            match probe_local_with_warmup(LOCAL_PROBE_TIMEOUT, warmup, None) {
                Ok((ms, ips)) => json!({
                    "ok": true,
                    "via": "smartdns-local",
                    "latency_ms": ms,
                    "ips": ips.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "error": null,
                }),
                Err(e) => {
                    // Prompt the supervisor to run an immediate health probe instead of waiting
                    // for the steady-state 30 s interval.
                    wake();
                    json!({
                        "ok": false,
                        "via": "smartdns-local",
                        "latency_ms": null,
                        "ips": [],
                        "error": e,
                    })
                }
            }
        } else if clash::core_running() {
            let started = Instant::now();
            let (tx, rx) = std::sync::mpsc::channel();
            for &domain in &PROBE_DOMAINS {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let path = format!("/dns/query?name={domain}&type=A");
                    let _ = tx.send(clash::ctl("GET", &path, None, 6));
                });
            }
            drop(tx);
            let mut last_err: Option<String> = None;
            let mut resolved: Option<Vec<String>> = None;
            for res in rx {
                match res {
                    Ok(v) if v["Status"].as_u64() == Some(0) => {
                        let ips: Vec<String> = v["Answer"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|a| a["type"].as_u64() == Some(1))
                            .filter_map(|a| a["data"].as_str().map(str::to_string))
                            .collect();
                        if !ips.is_empty() {
                            resolved = Some(ips);
                            break;
                        }
                        last_err = Some("No A records returned".into());
                    }
                    Ok(_) => {
                        last_err = Some("Clash DNS returned non-zero status".into());
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
            if let Some(ips) = resolved {
                json!({
                    "ok": true,
                    "via": "clash-core",
                    "latency_ms": started.elapsed().as_millis() as u64,
                    "ips": ips,
                    "error": Value::Null,
                })
            } else {
                json!({
                    "ok": false,
                    "via": "clash-core",
                    "latency_ms": null,
                    "ips": [],
                    "error": last_err.unwrap_or_else(|| "Clash DNS probe failed".into()),
                })
            }
        } else {
            json!({
                "ok": false,
                "via": "none",
                "latency_ms": null,
                "ips": [],
                "error": "Local DoH is not running",
            })
        }
    };

    let wg_uptime = {
        let mut slot = WG_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        proc_alive(&mut slot).map(|(_, up)| up)
    };
    let remote = if let Some(uptime) = wg_uptime {
        let warmup =
            uptime < DOMAIN_COLD_START_GRACE.as_secs() && has_domain_upstream(&s.remote_servers);
        match probe_wg_remote_with_warmup(WG_REMOTE_PROBE_TIMEOUT, warmup, None) {
            Ok((ms, ips)) => json!({
                "ok": true,
                "via": "smartdns-wireguard",
                "latency_ms": ms,
                "ips": ips.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                "error": null,
            }),
            Err(e) => {
                wake();
                json!({
                    "ok": false,
                    "via": "smartdns-wireguard",
                    "latency_ms": null,
                    "ips": [],
                    "error": e,
                })
            }
        }
    } else if clash::core_running() {
        let started = Instant::now();
        match clash::ctl(
            "GET",
            &format!("/dns/query?name={REMOTE_PROBE_DOMAIN}&type=A"),
            None,
            6,
        ) {
            Ok(v) if v["Status"].as_u64() == Some(0) => {
                let ips: Vec<String> = v["Answer"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|a| a["type"].as_u64() == Some(1))
                    .filter_map(|a| a["data"].as_str().map(str::to_string))
                    .collect();
                json!({
                    "ok": !ips.is_empty(),
                    "via": if s.clash_dns_policy == "managed" { "clash-managed" } else { "clash-profile" },
                    "latency_ms": started.elapsed().as_millis() as u64,
                    "ips": ips,
                    "error": if ips.is_empty() { Value::String("No A records returned".into()) } else { Value::Null },
                })
            }
            Ok(_) => {
                json!({"ok": false, "via": "clash-core", "latency_ms": null, "ips": [], "error": "Clash DNS returned non-zero status"})
            }
            Err(e) => {
                json!({"ok": false, "via": "clash-core", "latency_ms": null, "ips": [], "error": e})
            }
        }
    } else {
        json!({
            "ok": false,
            "via": "none",
            "latency_ms": null,
            "ips": [],
            "error": "No active proxy backend for Remote DoH",
        })
    };

    (
        200,
        json!({
            "ok": true,
            "data": {
                "local": local,
                "remote": remote,
                "clock_plausible": clock_sync::clock_plausible(),
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_encrypted_dns_urls_and_rejects_injection_or_loopback() {
        for good in [
            "https://223.5.5.5/dns-query",
            "https://dns.alidns.com/dns-query",
            "https://1.1.1.1:443/dns-query",
            "https://[2606:4700:4700::1111]/dns-query",
            "h3://dns.google/dns-query",
            "tls://dns.quad9.net:853",
            "quic://dns.adguard-dns.com:853",
        ] {
            assert!(validate_encrypted_url(good).is_ok(), "should accept {good}");
        }
        for bad in [
            "http://223.5.5.5/dns-query",
            "udp://223.5.5.5:53",
            "https://127.0.0.1/dns-query",
            "https://localhost/dns-query",
            "https://198.18.0.1/dns-query",
            "https://[::1]/dns-query",
            "https://2130706433/dns-query",
            "https://0177.0.0.1/dns-query",
            "https://dns.google/dns-query#DIRECT",
            "https://dns.google/dns-query\nserver 1.1.1.1",
            "https://dns.google/dns-query -set-mark 0",
            "https://user:pw@dns.google/dns-query",
            "tls://dns.google/path",
            "https://singlelabel/dns-query",
        ] {
            assert!(validate_encrypted_url(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn validates_bootstrap_ipv4_addresses() {
        assert!(validate_bootstrap_ip("223.5.5.5").is_ok());
        assert!(validate_bootstrap_ip("192.168.1.1").is_ok());
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "198.18.0.53",
            "224.0.0.1",
            "255.255.255.255",
            "dns.alidns.com",
        ] {
            assert!(validate_bootstrap_ip(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn renders_local_and_wg_smartdns_configs_with_marks_and_hosts() {
        let s = Settings {
            local_servers: vec![
                "https://dns.alidns.com/dns-query".into(),
                "tls://1.12.12.12:853".into(),
            ],
            remote_servers: vec![
                "https://1.1.1.1/dns-query".into(),
                "h3://dns.google/dns-query".into(),
                "quic://dns.adguard-dns.com:853".into(),
            ],
            ..Default::default()
        };
        let local = render_local_conf(
            &s,
            LOCAL_PORT,
            Some(CA_FILE),
            Some(HOSTS_FILE),
            Some(DHCP_LEASES),
        )
        .unwrap();
        assert!(local.contains("bind 0.0.0.0:6053 -group local"));
        assert!(local.contains("bind-tcp 0.0.0.0:6053 -group local"));
        assert!(local.contains("bind 127.0.0.1:6055 -group local -no-cache"));
        assert!(local.contains("hosts-file /etc/hosts"));
        assert!(local.contains("dnsmasq-lease-file /tmp/dhcp.leases"));
        assert!(local.contains("local-domain lan"));
        assert!(local.contains("log-level warn"));
        assert!(!local.contains("log-level warning"));
        assert!(!local.contains("-set-mark 0x"));
        assert!(local.contains("server 223.5.5.5 -bootstrap-dns -set-mark 268435456"));
        assert!(local.contains(
            "server-https https://dns.alidns.com/dns-query -group local -exclude-default-group -set-mark 268435456"
        ));
        assert!(local.contains(
            "server-tls 1.12.12.12:853 -group local -exclude-default-group -set-mark 268435456"
        ));

        let wg = render_wg_conf(
            &s,
            "10.64.0.1",
            WG_REMOTE_PORT,
            Some(CA_FILE),
            Some(HOSTS_FILE),
        )
        .unwrap();
        assert!(wg.contains("bind 0.0.0.0:6054 -group wg-remote"));
        assert!(wg.contains("bind 127.0.0.1:6056 -group wg-remote -no-cache"));
        assert!(wg.contains("serve-expired yes"));
        assert!(wg.contains("serve-expired-ttl 3600"));
        assert!(!wg.contains("-set-mark 0x"));
        assert!(wg.contains("server 10.64.0.1 -bootstrap-dns -set-mark 1073741824"));
        assert!(wg.contains(
            "server-https https://1.1.1.1/dns-query -group wg-remote -exclude-default-group -set-mark 1073741824"
        ));
        assert!(wg.contains(
            "server-http3 https://dns.google/dns-query -group wg-remote -exclude-default-group -set-mark 1073741824"
        ));
        assert!(wg.contains(
            "server-quic dns.adguard-dns.com:853 -group wg-remote -exclude-default-group -set-mark 1073741824"
        ));
        assert!(!wg.contains("223.5.5.5"));
    }

    #[test]
    fn firewall_scripts_protect_marks_tailscale_magicdns_and_external_input() {
        let script = firewall_apply_script(FirewallPlan {
            local_port_open: true,
            wg_port_open: true,
            lan_active: true,
            host_active: true,
            ipv6_block: true,
            intercept_all_lan: true,
            lan_ip: Some("192.168.0.1"),
            tailscale_magicdns: true,
        });
        assert!(script.contains("OUDNS_IN ! -i br-lan -p udp --dport 6053 -j DROP"));
        assert!(script.contains(
            "OUDNS_IN -i br-lan -m mark --mark 0x40000000/0x40000000 -p udp --dport 6054 -j ACCEPT"
        ));
        assert!(script.contains("OUDNS_LAN -i br-lan -m mark --mark 0/0x60000000 -p udp --dport 53 -j REDIRECT --to-ports 6053"));
        assert!(script.contains("OUDNS_OUT -m mark --mark 0x10000000/0x10000000 -j RETURN"));
        assert!(script.contains("OUDNS_OUT -m mark --mark 0x40000000/0x40000000 -j RETURN"));
        assert!(script.contains("OUDNS_OUT -m mark --mark 0x80000/0xff0000 -j RETURN"));
        assert!(script.contains("OUDNS_OUT -d 100.100.100.100/32 -j RETURN"));
        assert!(script.contains("OUDNS_OUT -d 192.168.0.1/32 -j RETURN"));
        assert!(script.contains("OUDNS_DNS6 -i br-lan -p udp --dport 53 -j REJECT"));
        assert!(script.contains("OUDNS_V6DNS -i br-lan ! -o br-lan -p tcp --dport 53 -j REJECT"));

        // When Tailscale MagicDNS is NOT routed into tailscale0, 100.100.100.100 must NOT
        // be exempted from OUDNS_OUT (avoids plaintext carrier CGNAT leaks).
        let no_ts = firewall_apply_script(FirewallPlan {
            local_port_open: true,
            wg_port_open: false,
            lan_active: true,
            host_active: true,
            ipv6_block: false,
            intercept_all_lan: true,
            lan_ip: Some("192.168.0.1"),
            tailscale_magicdns: false,
        });
        assert!(!no_ts.contains("100.100.100.100"));
        assert!(no_ts.contains("OUDNS_OUT -d 192.168.0.1/32 -j RETURN"));

        // Router-only LAN interception mode restricts destination to LAN IP.
        let router_only = firewall_apply_script(FirewallPlan {
            local_port_open: true,
            wg_port_open: false,
            lan_active: true,
            host_active: false,
            ipv6_block: false,
            intercept_all_lan: false,
            lan_ip: Some("192.168.0.1"),
            tailscale_magicdns: false,
        });
        assert!(
            router_only.contains("-d 192.168.0.1/32 -p udp --dport 53 -j REDIRECT --to-ports 6053")
        );
        assert!(!router_only.contains("OUDNS_OUT -p udp"));

        // Router-only mode without a discovered LAN IP must never silently widen to full LAN.
        let missing_ip = firewall_apply_script(FirewallPlan {
            local_port_open: true,
            wg_port_open: false,
            lan_active: true,
            host_active: false,
            ipv6_block: false,
            intercept_all_lan: false,
            lan_ip: None,
            tailscale_magicdns: false,
        });
        assert!(!missing_ip.contains("OUDNS_LAN -i br-lan"));
        assert!(!missing_ip.contains("-I PREROUTING 1 -j OUDNS_LAN"));
    }

    #[test]
    fn adaptive_probe_cadence_and_clash_reload_scope() {
        let now = Instant::now();
        let interval = Duration::from_secs(90);
        // Healthy and recently probed -> skip external probe to preserve battery/baseband sleep.
        assert!(!should_run_probe(
            false,
            true,
            0,
            false,
            Some(now),
            now + Duration::from_secs(5),
            interval
        ));
        // Healthy after steady-state interval elapses -> run probe.
        assert!(should_run_probe(
            false,
            true,
            0,
            false,
            Some(now),
            now + Duration::from_secs(90),
            interval
        ));
        // WAN temporarily had no default route -> re-check every 15 s instead of waiting 90 s.
        assert!(!should_run_probe(
            false,
            true,
            0,
            true,
            Some(now),
            now + Duration::from_secs(10),
            interval
        ));
        assert!(should_run_probe(
            false,
            true,
            0,
            true,
            Some(now),
            now + Duration::from_secs(15),
            interval
        ));
        // First failure while still attached -> rapid 5 s re-probe for 2-strike fail-open.
        assert!(!should_run_probe(
            false,
            true,
            1,
            false,
            Some(now),
            now + Duration::from_secs(2),
            interval
        ));
        assert!(should_run_probe(
            false,
            true,
            1,
            false,
            Some(now),
            now + Duration::from_secs(5),
            interval
        ));
        // Sustained outage backs off progressively: 15 s -> 30 s -> 60 s (capped).
        assert!(!should_run_probe(
            false,
            false,
            3,
            false,
            Some(now),
            now + Duration::from_secs(10),
            interval
        ));
        assert!(should_run_probe(
            false,
            false,
            3,
            false,
            Some(now),
            now + Duration::from_secs(15),
            interval
        ));
        assert!(!should_run_probe(
            false,
            false,
            4,
            false,
            Some(now),
            now + Duration::from_secs(20),
            interval
        ));
        assert!(should_run_probe(
            false,
            false,
            4,
            false,
            Some(now),
            now + Duration::from_secs(30),
            interval
        ));
        assert!(!should_run_probe(
            false,
            false,
            8,
            false,
            Some(now),
            now + Duration::from_secs(45),
            interval
        ));
        assert!(should_run_probe(
            false,
            false,
            8,
            false,
            Some(now),
            now + Duration::from_secs(60),
            interval
        ));
        // Never probed yet or explicit wake -> probe immediately even during backoff.
        assert!(should_run_probe(
            false, false, 0, false, None, now, interval
        ));
        assert!(should_run_probe(
            true,
            false,
            8,
            false,
            Some(now),
            now + Duration::from_secs(1),
            interval
        ));

        // Fail-open pauses strike accumulation while active with no default WAN route,
        // never attaches initially without a passing probe, and strictly fails open on 2
        // failures when a default WAN route exists.
        let (mut fails, mut wan_down) = (0, false);
        assert!(local_health_after_probe_failure(
            &mut fails,
            &mut wan_down,
            true,
            false
        ));
        assert_eq!(fails, 0);
        assert!(wan_down);
        assert!(!local_health_after_probe_failure(
            &mut fails,
            &mut wan_down,
            false,
            false
        ));
        assert_eq!(fails, 1);
        assert!(!wan_down);
        fails = 0;
        assert!(local_health_after_probe_failure(
            &mut fails,
            &mut wan_down,
            true,
            true
        ));
        assert_eq!(fails, 1);
        assert!(!local_health_after_probe_failure(
            &mut fails,
            &mut wan_down,
            true,
            true
        ));
        assert_eq!(fails, 2);

        // Changing DoH upstreams while Clash stays on `profile` must not reload Clash.
        let old_profile = Settings::default();
        let mut next_profile = old_profile.clone();
        next_profile.local_servers = vec!["https://dns.alidns.com/dns-query".into()];
        assert!(!should_reload_clash(&old_profile, &next_profile));

        // Switching policy or editing upstreams under `managed` reloads Clash.
        let mut next_managed = old_profile.clone();
        next_managed.clash_dns_policy = "managed".into();
        assert!(should_reload_clash(&old_profile, &next_managed));
        let mut next_managed_servers = next_managed.clone();
        next_managed_servers.remote_servers = vec!["https://8.8.8.8/dns-query".into()];
        assert!(should_reload_clash(&next_managed, &next_managed_servers));
    }

    #[test]
    fn rfc1035_query_and_response_parser_roundtrips_and_rejects_bad_packets() {
        let q = build_dns_query(0x1234, "example.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        // Construct a synthetic valid A response with compressed name pointer 0xC00C.
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 1; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xc0, 0x0c, // pointer to QNAME
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3c, // TTL 60
            0x00, 0x04, // RDLENGTH 4
            93, 184, 216, 34,
        ]);
        let ips = parse_dns_response(&resp, 0x1234).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
        assert!(parse_dns_response(&resp, 0x9999).is_err());
        let mut nx = resp.clone();
        nx[3] = 0x83; // NXDOMAIN
        assert!(parse_dns_response(&nx, 0x1234).is_err());
    }

    #[test]
    fn optimistic_revision_and_dedup_on_update() {
        let s = Settings::default();
        let next = edited(
            &s,
            serde_json::from_value(json!({
                "expected_revision": 0,
                "enabled": true,
                "local_servers": ["https://223.5.5.5/dns-query", "https://223.5.5.5/dns-query"],
                "clash_dns_policy": "managed",
                "wireguard_remote_doh": true,
                "extra_fake_ip_filter": ["+.corp.internal", ""]
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(next.revision, 1);
        assert!(next.enabled);
        assert_eq!(next.local_servers.len(), 1);
        assert_eq!(next.clash_dns_policy, "managed");
        assert!(next.wireguard_remote_doh);
        assert_eq!(next.extra_fake_ip_filter, vec!["+.corp.internal"]);
        assert!(edited(
            &next,
            serde_json::from_value(json!({"expected_revision": 0, "enabled": false})).unwrap()
        )
        .unwrap_err()
        .starts_with("Configuration changed;"));
    }

    #[test]
    fn detects_ip_vs_domain_upstreams_for_cold_start_warmup() {
        assert!(url_host_is_ip("https://1.1.1.1/dns-query"));
        assert!(url_host_is_ip("https://223.5.5.5:443/dns-query"));
        assert!(url_host_is_ip("tls://1.12.12.12:853"));
        assert!(url_host_is_ip("https://[2606:4700:4700::1111]/dns-query"));
        assert!(!url_host_is_ip("https://cloudflare-dns.com/dns-query"));
        assert!(!url_host_is_ip("tls://dns.quad9.net:853"));
        assert!(!has_domain_upstream(&[
            "https://1.1.1.1/dns-query".into(),
            "https://223.5.5.5/dns-query".into(),
        ]));
        assert!(has_domain_upstream(&[
            "https://cloudflare-dns.com/dns-query".into(),
            "https://dns.alidns.com/dns-query".into(),
        ]));
        // Mixed IP + domain list still enables warmup so a failing IP upstream doesn't break startup.
        assert!(has_domain_upstream(&[
            "https://cloudflare-dns.com/dns-query".into(),
            "https://1.1.1.1/dns-query".into(),
        ]));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    #[test]
    fn seccomp_child_probe() {
        if std::env::var_os("OPENUI_SECCOMP_TEST_CHILD").is_none() {
            return;
        }
        const TCP_FASTOPEN_CONNECT: libc::c_int = 30;
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0, "socket failed");
            let one: libc::c_int = 1;
            let sz = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // Standard call must fail with ENOPROTOOPT.
            let r_tfo = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_FASTOPEN_CONNECT,
                (&one as *const libc::c_int).cast(),
                sz,
            );
            assert_eq!(r_tfo, -1, "TCP_FASTOPEN_CONNECT should be rejected");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOPROTOOPT)
            );
            // Dirty upper 32 bits in level/optname must ALSO be rejected (matches kernel int truncation).
            let dirty_level: libc::c_ulong = (1u64 << 32) | (libc::IPPROTO_TCP as u64);
            let dirty_opt: libc::c_ulong = (1u64 << 32) | (TCP_FASTOPEN_CONNECT as u64);
            let r_dirty = libc::syscall(
                libc::SYS_setsockopt,
                fd as libc::c_ulong,
                dirty_level,
                dirty_opt,
                (&one as *const libc::c_int) as libc::c_ulong,
                sz as libc::c_ulong,
            );
            assert_eq!(
                r_dirty, -1,
                "dirty-upper-32-bit TFO should also be rejected"
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOPROTOOPT)
            );
            // Unrelated TCP and socket options must continue succeeding.
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    (&one as *const libc::c_int).cast(),
                    sz,
                ),
                0
            );
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast(),
                    sz,
                ),
                0
            );
            libc::close(fd);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    #[test]
    fn seccomp_filter_blocks_only_tcp_fastopen_connect() {
        // Only skip if this kernel has no CONFIG_SECCOMP at all (PR_GET_SECCOMP == -1/EINVAL).
        let seccomp_supported = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } >= 0;
        if !seccomp_supported {
            return;
        }
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "dns_doh::tests::seccomp_child_probe",
            "--nocapture",
        ])
        .env("OPENUI_SECCOMP_TEST_CHILD", "1");
        // Exercise the exact `Command::pre_exec` path used by `start_smartdns()` without raw fork()
        // or heap allocation in the child. Fails loudly on EINVAL/EFAULT from a broken BPF filter;
        // only EACCES/EPERM is treated as container sandbox refusal.
        unsafe {
            cmd.pre_exec(|| {
                install_disable_tfo_seccomp().map_err(std::io::Error::from_raw_os_error)
            });
        }
        match cmd.output() {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "seccomp child probe failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(code) if code == libc::EACCES || code == libc::EPERM
                ) =>
            {
                // Container policy disallows nested seccomp; do not mask BPF EINVAL errors.
            }
            Err(e) => panic!("seccomp filter installation failed: {e}"),
        }
    }

    #[test]
    fn parse_proc_net_line_matches_tcp_listen_and_udp_bound() {
        let tcp_line = "   0: 00000000:17A6 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 663308 1 0000000000000000 100 0 0 10 1";
        let udp_line = "  71: 00000000:17A6 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 663307 2 0000000000000000 0";
        assert_eq!(parse_proc_net_line(tcp_line), Some((6054, "0A", 663308)));
        assert_eq!(parse_proc_net_line(udp_line), Some((6054, "07", 663307)));
        assert_eq!(parse_proc_net_line("malformed"), None);
    }

    #[test]
    fn pid_owns_listeners_matches_self_and_rejects_foreign_pid() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        let extra = UdpSocket::bind("127.0.0.1:0").unwrap();
        let extra_port = extra.local_addr().unwrap().port();
        let me = std::process::id();
        assert!(pid_owns_listeners(me, port, Some(extra_port)));
        assert!(!pid_owns_listeners(1, port, Some(extra_port)));
        drop((tcp, udp, extra));
    }

    #[test]
    fn parallel_probe_returns_fastest_domain_preserves_rcode2_and_honors_abort() {
        static DOMAINS: [&str; 2] = ["slow.example", "fast.example"];
        let started = Instant::now();
        let res = probe_domains_parallel(
            &DOMAINS,
            || false,
            |d| {
                if d == "slow.example" {
                    std::thread::sleep(Duration::from_secs(2));
                    Err("DNS probe timed out".into())
                } else {
                    Ok((12, vec![Ipv4Addr::new(93, 184, 216, 34)]))
                }
            },
        );
        assert_eq!(res, Ok((12, vec![Ipv4Addr::new(93, 184, 216, 34)])));
        assert!(started.elapsed() < Duration::from_millis(800));

        // Preserves RCODE 2 even if the other domain fails with a different error.
        let err = probe_domains_parallel(
            &DOMAINS,
            || false,
            |d| {
                if d == "slow.example" {
                    Err("DNS probe returned RCODE 2".into())
                } else {
                    Err("DNS probe timed out".into())
                }
            },
        )
        .unwrap_err();
        assert!(err.contains("RCODE 2"), "got {err}");

        // Aborts promptly when wake is pending.
        let err = probe_domains_parallel(
            &DOMAINS,
            || true,
            |_| {
                std::thread::sleep(Duration::from_secs(2));
                Ok((1, vec![Ipv4Addr::new(1, 1, 1, 1)]))
            },
        )
        .unwrap_err();
        assert!(err.contains("interrupted"), "got {err}");
    }

    #[test]
    fn force_restart_wedged_requires_fail_open_route_strikes_uptime_and_cooldown() {
        let now = Instant::now();
        let cd = FORCE_RESTART_COOLDOWN_INITIAL;
        // Eligible once detached (failed-open), WAN route exists, >= 2 strikes, uptime >= 10 s.
        assert!(should_force_restart_wedged(
            true, true, true, 2, 10, None, cd, now
        ));
        // Never restart while client traffic is still attached (prevents blackhole window).
        assert!(!should_force_restart_wedged(
            true, false, true, 2, 30, None, cd, now
        ));
        // Never restart without a WAN route, before 2 strikes, or on a freshly spawned process.
        assert!(!should_force_restart_wedged(
            true, true, false, 2, 30, None, cd, now
        ));
        assert!(!should_force_restart_wedged(
            true, true, true, 1, 30, None, cd, now
        ));
        assert!(!should_force_restart_wedged(
            true, true, true, 2, 9, None, cd, now
        ));
        assert!(!should_force_restart_wedged(
            false, true, true, 2, 30, None, cd, now
        ));
        // Respects cooldown after a prior restart.
        assert!(!should_force_restart_wedged(
            true,
            true,
            true,
            3,
            60,
            Some(now),
            cd,
            now + Duration::from_secs(30)
        ));
        assert!(should_force_restart_wedged(
            true,
            true,
            true,
            3,
            60,
            Some(now),
            cd,
            now + Duration::from_secs(60)
        ));

        // Non-config `wake()` must never advance `SETTINGS_EPOCH` or starve probe strikes,
        // and worst-case steady-state fail-open latency must stay strictly below stock
        // `zte_cutoff_protect`'s 60 s reboot threshold.
        let epoch_before = SETTINGS_EPOCH.load(Ordering::Acquire);
        wake();
        notify_clock_step();
        notify_wg_refresh();
        assert!(!settings_changed_since(epoch_before));
        assert_eq!(
            next_loop_sleep(Duration::from_secs(5), 1, 0, false),
            Duration::from_secs(1)
        );
        assert_eq!(
            next_loop_sleep(Duration::from_secs(0), 0, 0, false),
            LOOP_TICK
        );
        let worst_case_fail_open_secs = HEALTHY_PROBE_EVERY.as_secs()
            + LOOP_TICK.as_secs()
            + WG_REMOTE_PROBE_TIMEOUT.as_secs()
            + next_loop_sleep(WG_REMOTE_PROBE_TIMEOUT, 1, 1, false).as_secs()
            + WG_REMOTE_PROBE_TIMEOUT.as_secs()
            + 1; // OUDNS_* withdraw budget
        assert!(
            worst_case_fail_open_secs < 60,
            "worst-case fail-open {worst_case_fail_open_secs}s must stay < 60s zte_cutoff_protect window"
        );

        // Freshly restarted / detached SmartDNS must fail open on Strike 1 (never attach on error).
        let mut fails = 0;
        let mut wan_down = false;
        assert!(!local_health_after_probe_failure(
            &mut fails,
            &mut wan_down,
            false,
            true
        ));
        assert_eq!(fails, 1);

        // WG Remote DoH error banner clears whenever WG turns OFF or `:6054` is not running.
        assert_eq!(wg_remote_status_message(false, false, false, true), None);
        assert_eq!(wg_remote_status_message(false, true, false, true), None);
        assert_eq!(wg_remote_status_message(true, false, false, true), None);
        assert_eq!(wg_remote_status_message(true, true, true, true), None);
        assert!(wg_remote_status_message(true, true, false, true)
            .is_some_and(|m| m.contains("fell back to tunnel DNS")));
        assert!(wg_remote_status_message(true, true, false, false)
            .is_some_and(|m| m.contains("clock sync")));

        // Fast-failing probe (e.g. RCODE 2 in 20 ms after 80 ms pre-work): stamping
        // `last_probe = Some(pass_started)` guarantees the very next wake satisfies `LOOP_TICK`
        // instead of missing by a few ms and doubling Strike 1 -> Strike 2 from 5 s to 10 s.
        let t_pass1 = Instant::now();
        let elapsed1 = Duration::from_millis(100);
        let sleep1 = next_loop_sleep(elapsed1, 1, 0, false);
        let t_pass2_now = t_pass1 + elapsed1 + sleep1 + Duration::from_millis(10);
        assert!(should_run_probe(
            false,
            true,
            1,
            false,
            Some(t_pass1),
            t_pass2_now,
            HEALTHY_PROBE_EVERY,
        ));
    }

    #[test]
    fn export_doh_netns_scripts() {
        if let Ok(dir) = std::env::var("OPENUI_DOH_TEST_SCRIPTS") {
            let p = Path::new(&dir);
            fs::create_dir_all(p).unwrap();
            let apply_full = firewall_apply_script(FirewallPlan {
                local_port_open: true,
                wg_port_open: true,
                lan_active: true,
                host_active: true,
                ipv6_block: true,
                intercept_all_lan: true,
                lan_ip: Some("192.0.2.1"),
                tailscale_magicdns: true,
            });
            let apply_router_only = firewall_apply_script(FirewallPlan {
                local_port_open: true,
                wg_port_open: false,
                lan_active: true,
                host_active: true,
                ipv6_block: true,
                intercept_all_lan: false,
                lan_ip: Some("192.0.2.1"),
                tailscale_magicdns: true,
            });
            fs::write(p.join("apply-full.sh"), apply_full).unwrap();
            fs::write(p.join("apply-router-only.sh"), apply_router_only).unwrap();
            fs::write(p.join("cleanup.sh"), firewall_cleanup_script()).unwrap();
            fs::write(
                p.join("hooks-full.sh"),
                firewall_hooks_check(FirewallPlan {
                    local_port_open: true,
                    wg_port_open: true,
                    lan_active: true,
                    host_active: true,
                    ipv6_block: true,
                    intercept_all_lan: true,
                    lan_ip: Some("192.0.2.1"),
                    tailscale_magicdns: true,
                }),
            )
            .unwrap();
            fs::write(
                p.join("wg-doh.sh"),
                wireguard::EGRESS.policy_with_dns_mtu(
                    "all",
                    &[],
                    egress::DnsTarget::RedirectPort(WG_REMOTE_PORT),
                    Some(1220),
                ),
            )
            .unwrap();
            fs::write(p.join("wg-cleanup.sh"), wireguard::EGRESS.cleanup()).unwrap();
        }
    }
}
