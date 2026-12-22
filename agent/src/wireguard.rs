//! One managed kernel tunnel, with MAC-based LAN policy. Never changes main routes,
//! stock firewall chains, init.d, or UCI. Private keys are never returned by the API.
use crate::{
    clash, dns_doh,
    egress::{run, DnsTarget, Egress},
    storage,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc, Mutex, MutexGuard,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DIR: &str = "/data/local/tmp/openui-wireguard";
const CONFIG: &str = "/data/local/tmp/openui-wireguard/config.json";
const WG: &str = "/data/bin/wg";
const IFACE: &str = "ou-wg0";
pub(crate) const EGRESS: Egress = Egress {
    label: "WireGuard",
    prefix: "OUWG",
    mark: "0x40000000",
    table: "10420",
    iface: IFACE,
    dir: DIR,
    owner: "openui-wireguard-v1",
    masquerade: true,
    accept_input: false,
};
static LOCK: Mutex<()> = Mutex::new(());
static ERROR: Mutex<Option<String>> = Mutex::new(None);
/// Short-lived cache of `EGRESS.healthy()` so rapid UI polls do not fork repeated shells.
static HEALTH: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
/// Bounded concurrency guard for lock-free hostname resolution (allows up to 2 in-flight
/// lookups so one stalled libc `getaddrinfo` call cannot wedge all subsequent switches).
static RESOLVING_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Monotonic counter bumped when `clock_sync` performs a large wall-clock step.
static CLOCK_STEP_EPOCH: AtomicU64 = AtomicU64::new(0);

pub(crate) fn notify_clock_step() {
    CLOCK_STEP_EPOCH.fetch_add(1, Ordering::AcqRel);
}

fn egress_script(text: &str) -> Result<(), String> {
    *HEALTH.lock().unwrap_or_else(|e| e.into_inner()) = None;
    EGRESS.script(text)
}

/// True only when `ou-wg0` exists AND has `IFF_UP` (`0x1`) set in kernel netdev flags.
/// A half-created `DOWN` interface left after a failed `wg setconf` returns `false`.
fn iface_is_up() -> bool {
    fs::read_to_string(format!("/sys/class/net/{IFACE}/flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| (flags & 1) != 0)
}

/// Reads the live peer IPv4 `ip:port` currently configured on `ou-wg0`, if any.
/// Used to preserve a known-good literal endpoint for rollback if DNS breaks mid-switch.
fn current_wg_endpoint() -> Option<String> {
    if !iface_is_up() {
        return None;
    }
    let out = run(WG, &["show", IFACE, "endpoints"]).ok()?;
    for line in out.lines() {
        let ep = line.split_whitespace().nth(1)?;
        if ep != "(none)" {
            if let Ok(SocketAddr::V4(v4)) = ep.parse::<SocketAddr>() {
                return Some(v4.to_string());
            }
        }
    }
    None
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    revision: u64,
    enabled: bool,
    mode: String,
    macs: Vec<String>,
    tunnel: Option<Tunnel>,
    profiles: Vec<Profile>,
    active_profile: Option<u64>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            revision: 0,
            enabled: false,
            mode: "all".into(),
            macs: vec![],
            tunnel: None,
            profiles: vec![],
            active_profile: None,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Tunnel {
    private_key: String,
    public_key: String,
    preshared_key: String,
    address: String,
    endpoint: String,
    dns: String,
    mtu: u16,
    keepalive: u16,
}
const MAX_PROFILES: usize = 5;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    id: u64,
    name: String,
    tunnel: Tunnel,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ProfileAction {
    Save { name: String, config_text: String },
    Activate { id: u64 },
    Rename { id: u64, name: String },
    Delete { id: u64 },
}
// Legacy single-tunnel files gain a profile without changing revision or network state.
fn migrate(s: &mut Settings) {
    if s.profiles.is_empty() && s.active_profile.is_none() {
        if let Some(tunnel) = &s.tunnel {
            s.profiles.push(Profile {
                id: 1,
                name: "Current configuration".into(),
                tunnel: tunnel.clone(),
            });
            s.active_profile = Some(1);
        }
    }
}
fn profile_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 48 || name.chars().any(char::is_control) {
        return Err("Profile name must contain 1–48 characters without control characters".into());
    }
    Ok(name.into())
}
fn profile_edit(s: &mut Settings, action: ProfileAction) -> Result<(), String> {
    match action {
        ProfileAction::Save { name, config_text } => {
            if s.profiles.len() >= MAX_PROFILES {
                return Err("A maximum of 5 profiles can be saved; delete one first".into());
            }
            let name = profile_name(&name)?;
            if s.profiles
                .iter()
                .any(|p| p.name.to_lowercase() == name.to_lowercase())
            {
                return Err("A profile with this name already exists".into());
            }
            let tunnel = parse(&config_text)?;
            let id = s
                .profiles
                .iter()
                .map(|p| p.id)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("Profile IDs exhausted")?;
            if s.active_profile.is_none() {
                s.active_profile = Some(id);
                s.tunnel = Some(tunnel.clone());
            }
            s.profiles.push(Profile { id, name, tunnel });
        }
        ProfileAction::Activate { id } => {
            let p = s
                .profiles
                .iter()
                .find(|p| p.id == id)
                .ok_or("Profile not found")?;
            s.tunnel = Some(p.tunnel.clone());
            s.active_profile = Some(id);
        }
        ProfileAction::Rename { id, name } => {
            let name = profile_name(&name)?;
            if s.profiles
                .iter()
                .any(|p| p.id != id && p.name.to_lowercase() == name.to_lowercase())
            {
                return Err("A profile with this name already exists".into());
            }
            s.profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or("Profile not found")?
                .name = name;
        }
        ProfileAction::Delete { id } => {
            if !s.profiles.iter().any(|p| p.id == id) {
                return Err("Profile not found".into());
            }
            if s.active_profile == Some(id) {
                if s.enabled {
                    return Err(
                        "Switch profiles or turn WireGuard off before deleting the active profile"
                            .into(),
                    );
                }
                s.active_profile = None;
                s.tunnel = None;
            }
            s.profiles.retain(|p| p.id != id);
        }
    }
    Ok(())
}
fn same_network(a: &Settings, b: &Settings) -> bool {
    a.enabled == b.enabled && a.mode == b.mode && a.macs == b.macs && a.tunnel == b.tunnel
}
fn profile_status(s: &Settings) -> Value {
    json!(s.profiles.iter().map(|p| json!({"id":p.id,"name":p.name,"endpoint":p.tunnel.endpoint,"address":p.tunnel.address})).collect::<Vec<_>>())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    enabled: Option<bool>,
    mode: Option<String>,
    macs: Option<Vec<String>>,
    config_text: Option<String>,
    expected_revision: Option<u64>,
    devices: Option<Vec<DeviceChoice>>,
    profile: Option<ProfileAction>,
    /// Turn Clash off in the same transaction when enabling WireGuard.
    takeover: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceChoice {
    mac: String,
    selected: bool,
}

fn edited(old: &Settings, u: Update) -> Result<Settings, String> {
    if u.expected_revision.is_some_and(|r| r != old.revision) {
        return Err("Configuration changed; refresh before saving".into());
    }
    if u.expected_revision.is_none()
        && (u.enabled.is_none() || u.mode.is_none() || u.macs.is_none())
    {
        return Err("Partial updates require expected_revision".into());
    }
    if u.devices.is_some() && (u.mode.is_some() || u.macs.is_some()) {
        return Err("Cannot combine device changes with a routing mode change".into());
    }
    if u.profile.is_some()
        && (u.expected_revision.is_none()
            || u.enabled.is_some()
            || u.mode.is_some()
            || u.macs.is_some()
            || u.devices.is_some()
            || u.config_text.is_some())
    {
        return Err(
            "Profile actions require expected_revision and cannot be combined with routing changes"
                .into(),
        );
    }
    let mut next = old.clone();
    migrate(&mut next);
    next.revision = old
        .revision
        .checked_add(1)
        .ok_or("Configuration revision exhausted")?;
    if let Some(v) = u.enabled {
        next.enabled = v;
    }
    if let Some(v) = u.mode {
        next.mode = v;
    }
    if let Some(v) = u.macs {
        next.macs = v.into_iter().map(|m| m.to_lowercase()).collect();
    }
    if let Some(choices) = u.devices {
        if choices.len() > 128 {
            return Err("Too many device changes".into());
        }
        for c in choices {
            let m = c.mac.to_lowercase();
            if !mac(&m) {
                return Err("Invalid device MAC".into());
            }
            next.macs.retain(|v| v != &m);
            if c.selected == (next.mode == "selected") {
                next.macs.push(m);
            }
        }
    }
    if let Some(text) = u.config_text.filter(|s| !s.trim().is_empty()) {
        let tunnel = parse(&text)?;
        if let Some(id) = next.active_profile {
            next.profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or("Active profile not found")?
                .tunnel = tunnel.clone();
            next.tunnel = Some(tunnel);
        } else {
            profile_edit(
                &mut next,
                ProfileAction::Save {
                    name: format!("Configuration {}", old.revision + 1),
                    config_text: text,
                },
            )?;
        }
    }
    if let Some(action) = u.profile {
        profile_edit(&mut next, action)?;
    }
    next.macs.sort();
    next.macs.dedup();
    validate(&next)?;
    Ok(next)
}

fn key(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && s.bytes().any(|b| b != b'A' && b != b'=')
}
fn address(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    ip.parse::<Ipv4Addr>()
        .is_ok_and(|i| !i.is_unspecified() && !i.is_loopback() && !i.is_multicast())
        && prefix.parse::<u8>().is_ok_and(|p| (1..=32).contains(&p))
}
fn endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}
pub(crate) fn mac(s: &str) -> bool {
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        && u8::from_str_radix(&s[..2], 16).is_ok_and(|b| b & 1 == 0)
        && s != "00:00:00:00:00:00"
}
fn parse(text: &str) -> Result<Tunnel, String> {
    if text.len() > 16384 {
        return Err("Configuration exceeds 16 KiB".into());
    }
    let mut t = Tunnel {
        private_key: String::new(),
        public_key: String::new(),
        preshared_key: String::new(),
        address: String::new(),
        endpoint: String::new(),
        dns: "1.1.1.1".into(),
        mtu: 1280,
        keepalive: 25,
    };
    let mut section = "";
    let mut peers = 0;
    let mut allowed = false;
    let mut seen = std::collections::HashSet::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[Interface]" {
            section = "Interface";
            continue;
        }
        if line == "[Peer]" {
            peers += 1;
            section = "Peer";
            continue;
        }
        let (name, value) = line.split_once('=').ok_or("Invalid configuration line")?;
        let (name, value) = (name.trim(), value.trim());
        if !seen.insert((section, name)) {
            return Err(format!("Duplicate {name}"));
        }
        match (section, name) {
            ("Interface", "PrivateKey") => t.private_key = value.into(),
            ("Interface", "Address") => t.address = value.split(',').map(str::trim).find(|s| address(s)).ok_or("An IPv4 tunnel address with prefix is required")?.into(),
            ("Interface", "DNS") => t.dns = value.split(',').map(str::trim).find(|s| s.parse::<Ipv4Addr>().is_ok()).ok_or("An IPv4 DNS server is required")?.into(),
            ("Interface", "MTU") => t.mtu = value.parse().map_err(|_| "Invalid MTU")?,
            ("Peer", "PublicKey") => t.public_key = value.into(),
            ("Peer", "PresharedKey") => t.preshared_key = value.into(),
            ("Peer", "Endpoint") => t.endpoint = value.into(),
            ("Peer", "PersistentKeepalive") => t.keepalive = value.parse().map_err(|_| "Invalid keepalive")?,
            ("Peer", "AllowedIPs") => allowed = value.split(',').any(|v| v.trim() == "0.0.0.0/0"),
            _ => return Err(format!("Unsupported field: {name}. Use a standard single-peer client configuration without hooks.")),
        }
    }
    if peers != 1 || !allowed {
        return Err("Exactly one peer with AllowedIPs including 0.0.0.0/0 is required".into());
    }
    validate_tunnel(&t)?;
    Ok(t)
}
fn validate_tunnel(t: &Tunnel) -> Result<(), String> {
    if !key(&t.private_key)
        || !key(&t.public_key)
        || (!t.preshared_key.is_empty() && !key(&t.preshared_key))
    {
        return Err("Invalid WireGuard key (expected 32-byte base64 key)".into());
    }
    if !address(&t.address) || !endpoint(&t.endpoint) {
        return Err("Invalid IPv4 tunnel address or hostname:port endpoint".into());
    }
    let dns = t
        .dns
        .parse::<Ipv4Addr>()
        .map_err(|_| "Invalid IPv4 DNS server")?;
    if dns.is_unspecified() || dns.is_loopback() || dns.is_multicast() {
        return Err("Invalid IPv4 DNS server".into());
    }
    if !(1280..=1420).contains(&t.mtu) {
        return Err("MTU must be 1280–1420; 1280 is recommended for cellular WAN".into());
    }
    Ok(())
}
fn validate(s: &Settings) -> Result<(), String> {
    if s.profiles.len() > MAX_PROFILES {
        return Err("Too many saved WireGuard profiles".into());
    }
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    for p in &s.profiles {
        if p.id == 0
            || !ids.insert(p.id)
            || profile_name(&p.name)? != p.name
            || !names.insert(p.name.to_lowercase())
        {
            return Err("Invalid or duplicate saved profile".into());
        }
        validate_tunnel(&p.tunnel)?;
    }
    if let Some(id) = s.active_profile {
        if !s
            .profiles
            .iter()
            .any(|p| p.id == id && Some(&p.tunnel) == s.tunnel.as_ref())
        {
            return Err("Active profile does not match the saved tunnel".into());
        }
    } else if !s.profiles.is_empty() && s.tunnel.is_some() {
        return Err("Saved tunnel is missing its active profile".into());
    }
    if s.mode != "all" && s.mode != "selected" {
        return Err("Invalid routing mode".into());
    }
    if s.macs.len() > 128 || s.macs.iter().any(|s| !mac(s)) {
        return Err("Invalid device MAC selection (maximum 128)".into());
    }
    if s.enabled && s.tunnel.is_none() {
        return Err("Import a WireGuard client configuration first".into());
    }
    if let Some(t) = &s.tunnel {
        validate_tunnel(t)?;
    }
    Ok(())
}
fn load() -> Result<Settings, String> {
    match fs::read(CONFIG) {
        Ok(b) => {
            let mut s: Settings = serde_json::from_slice(&b)
                .map_err(|_| "Saved WireGuard configuration is invalid")?;
            migrate(&mut s);
            validate(&s)?;
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(_) => Err("Cannot read saved WireGuard configuration".into()),
    }
}
fn split_endpoint(ep: &str) -> Option<(&str, u16)> {
    let (host, port) = ep.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|p| *p > 0)?;
    (!host.is_empty()).then_some((host, port))
}
fn endpoint_is_domain(ep: &str) -> bool {
    split_endpoint(ep).is_some_and(|(host, _)| host.parse::<Ipv4Addr>().is_err())
}
/// Resolves an endpoint to an IPv4 `ip:port` without holding any backend lock.
/// IPv4 literals return immediately; hostnames run on a bounded lookup (up to 2 concurrent
/// threads so a single stalled libc resolver cannot permanently block profile switching).
fn resolve_endpoint_ipv4(ep: &str, timeout: Duration) -> Result<String, String> {
    let (host, port) = split_endpoint(ep).ok_or("Invalid WireGuard endpoint")?;
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(format!("{ip}:{port}"));
    }
    const MAX_CONCURRENT_RESOLVES: usize = 2;
    loop {
        let cur = RESOLVING_COUNT.load(Ordering::Acquire);
        if cur >= MAX_CONCURRENT_RESOLVES {
            return Err("WireGuard endpoint DNS resolution is already in progress".into());
        }
        if RESOLVING_COUNT
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
    }
    let target = format!("{host}:{port}");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                RESOLVING_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _reset = Reset;
        let res = target
            .to_socket_addrs()
            .ok()
            .and_then(|addrs| {
                addrs.into_iter().find_map(|a| match a {
                    SocketAddr::V4(v4) => Some(v4.to_string()),
                    SocketAddr::V6(_) => None,
                })
            })
            .ok_or_else(|| "Cannot resolve WireGuard endpoint hostname".to_string());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(_) => Err("WireGuard endpoint DNS resolution timed out".into()),
    }
}
fn config_text_with_endpoint(t: &Tunnel, endpoint_override: Option<&str>) -> String {
    let ep = endpoint_override.unwrap_or(&t.endpoint);
    let mut s = format!("[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n", t.private_key, t.public_key, ep, t.keepalive);
    if !t.preshared_key.is_empty() {
        s.push_str(&format!("PresharedKey = {}\n", t.preshared_key));
    }
    s
}
fn policy_for(s: &Settings, use_remote_doh: bool) -> String {
    let target = if use_remote_doh {
        DnsTarget::RedirectPort(dns_doh::WG_REMOTE_PORT)
    } else {
        DnsTarget::Dnat(&s.tunnel.as_ref().unwrap().dns)
    };
    EGRESS.policy_with_dns(&s.mode, &s.macs, target)
}
#[cfg(test)]
fn policy(s: &Settings) -> String {
    policy_for(s, false)
}
fn apply(s: &Settings) -> Result<(), String> {
    apply_with_endpoint(s, None)
}
fn apply_with_endpoint(s: &Settings, resolved_endpoint: Option<&str>) -> Result<(), String> {
    if !s.enabled {
        // Stop :6054 quietly BEFORE tearing down table 10420 so the DNS supervisor is not
        // woken mid-teardown while persisted `s.enabled` may still be `true`.
        REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
        let _ = dns_doh::sync_wg_remote_quiet(None);
        if EGRESS.owned() || Path::new(&format!("/sys/class/net/{IFACE}")).exists() {
            egress_script(&EGRESS.cleanup())?;
        }
        return Ok(());
    }
    crate::tailscale::require_native_allowed()?;
    validate(s)?;
    if !Path::new("/sys/module/wireguard").exists() {
        return Err("Kernel WireGuard support is unavailable".into());
    }
    if !Path::new(WG).exists() {
        return Err("WireGuard tools missing: install /data/bin/wg".into());
    }
    let t = s.tunnel.as_ref().unwrap();
    // Always pass an IPv4 literal endpoint when available so `wg setconf` never picks an
    // unreachable IPv6 AAAA record on dual-stack cellular WANs.
    let owned_resolved = if resolved_endpoint.is_none() && endpoint_is_domain(&t.endpoint) {
        Some(resolve_endpoint_ipv4(
            &t.endpoint,
            ENDPOINT_RESOLVE_TIMEOUT,
        )?)
    } else {
        None
    };
    let effective_endpoint = resolved_endpoint.or(owned_resolved.as_deref());
    // Config file is root-only, and no key ever enters argv or error output.
    storage::atomic_write(
        Path::new(&format!("{DIR}/peer.conf")),
        config_text_with_endpoint(t, effective_endpoint).as_bytes(),
    )
    .map_err(|_| "Cannot write private tunnel configuration")?;
    EGRESS.claim()?;
    // Stop any previously running :6054 SmartDNS quietly before tearing down table 10420 so
    // background prefetch/bootstrap queries or a woken DNS supervisor can never leak into WAN.
    REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
    let _ = dns_doh::sync_wg_remote_quiet(None);
    egress_script(&EGRESS.cleanup())?;
    let setup = (|| -> Result<(), String> {
        run("ip", &["link", "add", IFACE, "type", "wireguard"])?;
        run(WG, &["setconf", IFACE, &format!("{DIR}/peer.conf")])?;
        run(
            "ip",
            &["address", "add", &t.address, "dev", IFACE, "noprefixroute"],
        )?;
        run(
            "ip",
            &["link", "set", "dev", IFACE, "mtu", &t.mtu.to_string(), "up"],
        )?;
        // Loose reverse-path checking only on our new interface (main route still uses WAN).
        fs::write(format!("/proc/sys/net/ipv4/conf/{IFACE}/rp_filter"), "2\n")
            .map_err(|_| "Cannot set tunnel reverse-path check")?;
        // Arm table 10420 + IPv6 output block + OUWG_NAT MASQUERADE BEFORE spawning
        // SmartDNS :6054 (`SO_MARK=0x40000000`) so even its earliest bootstrap packet uses
        // the tunnel source IP and is strictly confined to IPv4 inside `ou-wg0`.
        egress_script(&EGRESS.arm_table_killswitch())?;
        // Start :6054 quietly (non-blocking, without waking `dns_doh` before `policy_for()`).
        let use_remote_doh = dns_doh::sync_wg_remote_quiet(Some(&t.dns)).unwrap_or(false);
        let res = egress_script(&policy_for(s, use_remote_doh));
        if res.is_ok() {
            set_remote_dns_state(use_remote_doh);
        } else {
            REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
            if use_remote_doh {
                let _ = dns_doh::sync_wg_remote_quiet(None);
            }
        }
        res
    })();
    if setup.is_err() {
        REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
        // Never leave a zombie DOWN `ou-wg0` or partial rules behind on failure.
        let _ = dns_doh::sync_wg_remote_quiet(None);
        let _ = egress_script(&EGRESS.cleanup());
    }
    setup
}
fn response_inner(s: &Settings, in_transition: bool) -> Value {
    let interface = iface_is_up();
    let handshake = if interface {
        run(WG, &["show", IFACE, "latest-handshakes"])
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0)
    } else {
        0
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let traffic = if interface {
        run(WG, &["show", IFACE, "transfer"]).unwrap_or_default()
    } else {
        String::new()
    };
    let fields: Vec<&str> = traffic.split_whitespace().collect();
    let healthy = if in_transition {
        true
    } else {
        !s.enabled || policy_healthy_cached(Duration::from_secs(2))
    };
    let error = ERROR.lock().unwrap().clone().or_else(|| {
        if healthy {
            None
        } else {
            Some("Tunnel policy is incomplete; automatic recovery is pending".into())
        }
    });
    let connected = s.enabled
        && healthy
        && interface
        && handshake > 0
        && now >= handshake
        && (now - handshake) < STALE_HANDSHAKE_SECS;
    json!({"profiles":profile_status(s),"active_profile":s.active_profile,"max_profiles":MAX_PROFILES,"revision":s.revision,"enabled":s.enabled,"mode":s.mode,"macs":s.macs,"has_config":s.tunnel.is_some(),
        "kernel_supported":Path::new("/sys/module/wireguard").exists(),"tools_installed":Path::new(WG).exists(),
        "interface_up":interface,"connected":connected,
        "latest_handshake":handshake,"rx_bytes":fields.get(1).and_then(|v|v.parse::<u64>().ok()).unwrap_or(0),
        "tx_bytes":fields.get(2).and_then(|v|v.parse::<u64>().ok()).unwrap_or(0),"error":error,
        "endpoint":s.tunnel.as_ref().map(|t|t.endpoint.as_str()),"address":s.tunnel.as_ref().map(|t|t.address.as_str()),
        "dns":s.tunnel.as_ref().map(|t|t.dns.as_str()),"mtu":s.tunnel.as_ref().map(|t|t.mtu),"ipv6_policy":"blocked_for_tunnel_devices",
        "clash_enabled":clash::stored_enabled()})
}
fn response(s: &Settings) -> Value {
    response_inner(s, false)
}
pub fn get() -> (u16, Value) {
    // Non-blocking status read: never stall HTTP workers while a WireGuard switch holds LOCK.
    let guard = LOCK.try_lock();
    let in_transition = guard.is_err();
    match load() {
        Ok(s) => (
            200,
            json!({"ok":true,"data":response_inner(&s, in_transition)}),
        ),
        Err(e) => (500, json!({"ok":false,"error":e})),
    }
}
// Persist the selected profile only after applying it. Keep the transition guard
// in place when the previous policy cannot be restored.
fn commit_change(
    old: &Settings,
    next: &Settings,
    mut apply: impl FnMut(&Settings) -> Result<(), String>,
    mut persist: impl FnMut(&Settings) -> Result<(), String>,
    mut release: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let failure = apply(next).err().or_else(|| persist(next).err());
    if let Some(error) = failure {
        if apply(old).is_err() {
            return Err(format!("{error}; previous policy could not be restored"));
        }
        release().map_err(|e| {
            format!(
                "{error}; previous policy restored but transition guard could not be released: {e}"
            )
        })?;
        return Err(error);
    }
    release()
}
pub fn update(body: &[u8]) -> (u16, Value) {
    let _transition = crate::transition::lock();
    update_locked(body)
}
/// Caller holds the global transition lock, never the WireGuard lock.
pub(crate) fn update_locked(body: &[u8]) -> (u16, Value) {
    let result = (|| -> Result<Value, String> {
        let u: Update = serde_json::from_slice(body).map_err(|_| "Invalid WireGuard request")?;
        let takeover = u.takeover == Some(true);
        let _guard = LOCK.lock().unwrap();
        let old = load()?;
        let next = edited(&old, u)?;
        if next.enabled {
            crate::tailscale::make_room()?;
        }
        let clash_on = next.enabled && clash::stored_enabled();
        if clash_on && !takeover {
            return Err("Clash is on; turn it off or confirm switching to WireGuard".into());
        }
        fs::create_dir_all(DIR).map_err(|_| "Cannot create WireGuard state directory")?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(DIR, fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot protect WireGuard state directory")?;
        // Saving/renaming/deleting an inactive profile must not restart a live tunnel.
        if same_network(&old, &next) {
            storage::atomic_write(Path::new(CONFIG), &serde_json::to_vec(&next).unwrap())
                .map_err(|_| "Cannot persist WireGuard profiles")?;
            return Ok(response(&next));
        }
        // Validate prerequisites AND pre-resolve the target IPv4 endpoint BEFORE
        // installing `OUWG_HOLD` or disturbing an active tunnel, so a DNS failure during
        // profile switching never blackholes the LAN or breaks the current connection.
        let resolved_next: Option<String> = if next.enabled {
            if !Path::new(WG).exists() || !Path::new("/sys/module/wireguard").exists() {
                return Err("Kernel WireGuard or /data/bin/wg is unavailable".into());
            }
            EGRESS.claim()?;
            let ep = &next.tunnel.as_ref().unwrap().endpoint;
            Some(resolve_endpoint_ipv4(ep, ENDPOINT_RESOLVE_TIMEOUT)?)
        } else {
            None
        };
        // Snapshot the currently active peer IPv4 endpoint BEFORE teardown so rollback
        // to `old` never depends on DNS if the switch fails mid-way.
        let old_live_endpoint = if old.enabled {
            current_wg_endpoint()
        } else {
            None
        };
        let changing_network = old.enabled || next.enabled || EGRESS.owned();
        if changing_network {
            // A guard already in place was left by a failed switch on purpose; one this
            // call only half-installed must not keep blocking the LAN.
            let held = EGRESS.held();
            if let Err(e) = egress_script(&EGRESS.hold()) {
                if !held {
                    let _ = egress_script(&EGRESS.release());
                }
                return Err(e);
            }
        }
        // Clash goes down under our guard; it comes back before the guard lifts if
        // the switch fails.
        let suspended = std::cell::RefCell::new(None);
        if clash_on {
            match clash::suspend() {
                Ok(s) => *suspended.borrow_mut() = s,
                Err(e) => {
                    let _ = egress_script(&EGRESS.release());
                    *ERROR.lock().unwrap() = Some(e.clone());
                    return Err(e);
                }
            }
        }
        let committed = std::cell::Cell::new(false);
        let resume_error = std::cell::RefCell::new(None);
        let apply_res = commit_change(
            &old,
            &next,
            |s| {
                if std::ptr::eq(s, &next) {
                    apply_with_endpoint(s, resolved_next.as_deref())
                } else {
                    apply_with_endpoint(s, old_live_endpoint.as_deref())
                }
            },
            |s| {
                persist(s)?;
                committed.set(true);
                Ok(())
            },
            || {
                if !committed.get() {
                    if let Some(s) = suspended.borrow_mut().take() {
                        // Both are saved as off if Clash cannot come back; the guard must still go.
                        *resume_error.borrow_mut() = clash::resume(s).err();
                    }
                }
                if changing_network {
                    egress_script(&EGRESS.release())
                } else {
                    Ok(())
                }
            },
        );
        // Notify `dns_doh` ONLY after `policy_for()` and `release()` have completed so it
        // never races with `OUWG_DNS4` / `OUWG_HOLD` mid-transaction.
        dns_doh::wake();
        if let Err(e) = apply_res {
            let e = match resume_error.take() {
                Some(r) => format!("{e}; Clash could not be restored: {r}"),
                None => e,
            };
            *ERROR.lock().unwrap() = Some(e.clone());
            return Err(e);
        }
        if next.enabled {
            dns_doh::warm_wg_remote_async();
        }
        *ERROR.lock().unwrap() = None;
        Ok(response(&next))
    })();
    match result {
        Ok(v) => (200, json!({"ok":true,"data":v})),
        Err(e) => (
            if e.starts_with("Configuration changed;") {
                409
            } else {
                400
            },
            json!({"ok":false,"error":e}),
        ),
    }
}
fn policy_healthy() -> bool {
    let ok = EGRESS.healthy();
    *HEALTH.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), ok));
    ok
}
fn policy_healthy_cached(max_age: Duration) -> bool {
    if let Some((at, ok)) = *HEALTH.lock().unwrap_or_else(|e| e.into_inner()) {
        if at.elapsed() < max_age {
            return ok;
        }
    }
    policy_healthy()
}
/// The WireGuard configuration lock. Lock order: this before Clash's lock.
pub(crate) fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap()
}
/// Whether WireGuard is saved as on. Read without the lock (atomic file replacement).
pub(crate) fn stored_enabled() -> bool {
    load().is_ok_and(|s| s.enabled)
}
/// Cached `OUWG_DNS` redirect state so the 5 s DoH reconciler avoids forking `ip`/`iptables`
/// on every steady-state tick: 0 = unknown (probe once), 1 = direct DNAT, 2 = remote `:6054`.
const REMOTE_DNS_UNKNOWN: u8 = 0;
const REMOTE_DNS_DIRECT: u8 = 1;
const REMOTE_DNS_REDIRECT: u8 = 2;
static REMOTE_DNS_STATE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(REMOTE_DNS_UNKNOWN);

fn set_remote_dns_state(use_remote_doh: bool) {
    REMOTE_DNS_STATE.store(
        if use_remote_doh {
            REMOTE_DNS_REDIRECT
        } else {
            REMOTE_DNS_DIRECT
        },
        Ordering::Release,
    );
}

fn rule_10420_armed() -> bool {
    run("ip", &["-4", "rule", "show"]).is_ok_and(|out| {
        out.lines().any(|l| {
            l.starts_with(&format!("{}:", EGRESS.table))
                && l.contains(&format!("fwmark {0}/{0}", EGRESS.mark))
                && l.contains(&format!("lookup {}", EGRESS.table))
        })
    })
}
fn ouwg_dns_has_remote_redirect() -> bool {
    let port = dns_doh::WG_REMOTE_PORT.to_string();
    let has = crate::egress::with_iptables_lock(|| {
        run("iptables", &["-w", "2", "-t", "nat", "-S", "OUWG_DNS"])
            .ok()
            .is_some_and(|s| s.contains("--to-ports") && s.contains(&port))
    });
    set_remote_dns_state(has);
    has
}
/// Atomically reconciles WireGuard Remote SmartDNS (`:6054`) and `OUWG_DNS` while holding
/// `transition::try_lock()` -> `LOCK`, eliminating the TOCTOU window between arming inspection
/// and `:6054` respawn, and always wrapping firewall swaps in `OUWG_HOLD`/`release`.
pub(crate) fn reconcile_remote_doh(want_remote: bool, allow_respawn: bool) -> Result<(), String> {
    let Some(_transition) = crate::transition::try_lock() else {
        return Ok(());
    };
    let Ok(_guard) = LOCK.try_lock() else {
        return Ok(());
    };
    let Ok(s) = load() else {
        REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
        let _ = dns_doh::sync_wg_remote_quiet(None);
        return Ok(());
    };
    let live = s.enabled && iface_is_up() && s.tunnel.is_some();
    if !live {
        REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
        if dns_doh::wg_remote_running() {
            let _ = dns_doh::sync_wg_remote_quiet(None);
        }
        return Ok(());
    }
    let running = dns_doh::wg_remote_running();
    let cached_state = REMOTE_DNS_STATE.load(Ordering::Acquire);
    // Steady-state zero-fork fast paths (WG's own 5 s health loop monitors rule 10420/chains).
    if !want_remote && !running && cached_state == REMOTE_DNS_DIRECT {
        return Ok(());
    }
    if want_remote && running && cached_state == REMOTE_DNS_REDIRECT {
        return Ok(());
    }
    let armed = rule_10420_armed();
    if !want_remote || !armed {
        if running || ouwg_dns_has_remote_redirect() {
            let _ = dns_doh::sync_wg_remote_quiet(None);
            let _ = reapply_policy_locked_dns(&s, false);
        }
        return Ok(());
    }
    if running {
        // `:6054` is running; ensure `OUWG_DNS` actually redirects to `:6054`.
        if !ouwg_dns_has_remote_redirect() {
            let _ = reapply_policy_locked_dns(&s, true);
        }
        return Ok(());
    }
    if !allow_respawn {
        // `:6054` is down while waiting on backoff: only touch firewall chains if `OUWG_DNS`
        // still points at `:6054` (zero-mutation no-op on subsequent backoff ticks).
        if cached_state != REMOTE_DNS_DIRECT && ouwg_dns_has_remote_redirect() {
            let _ = reapply_policy_locked_dns(&s, false);
        }
        return Ok(());
    }
    reapply_policy_locked(&s)
}
/// Replaces LAN-facing WireGuard firewall chains under `OUWG_HOLD`/`release` for an explicit
/// `use_remote_doh` target without respawning `:6054`. Caller holds `transition::lock()` -> `LOCK`.
fn reapply_policy_locked_dns(s: &Settings, use_remote_doh: bool) -> Result<(), String> {
    crate::tailscale::require_native_allowed()?;
    if !s.enabled || !iface_is_up() || s.tunnel.is_none() {
        return Ok(());
    }
    egress_script(&EGRESS.arm_table_killswitch())?;
    let held = EGRESS.held();
    if let Err(e) = egress_script(&EGRESS.hold()) {
        if !held {
            let _ = egress_script(&EGRESS.release());
        }
        return Err(e);
    }
    match egress_script(&(EGRESS.cleanup_firewall_only() + &policy_for(s, use_remote_doh))) {
        Ok(()) => {
            set_remote_dns_state(use_remote_doh);
            egress_script(&EGRESS.release())?;
            dns_doh::wake();
            Ok(())
        }
        Err(err) => {
            REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
            if use_remote_doh {
                let _ = dns_doh::sync_wg_remote_quiet(None);
                if egress_script(&(EGRESS.cleanup_firewall_only() + &policy_for(s, false))).is_ok()
                {
                    set_remote_dns_state(false);
                    let _ = egress_script(&EGRESS.release());
                    dns_doh::wake();
                    return Err(err);
                }
            }
            if !held && policy_healthy() {
                let _ = egress_script(&EGRESS.release());
            }
            Err(err)
        }
    }
}
/// Re-applies WireGuard's firewall chains, `table 10420` kill-switch, and `:6054` Remote
/// DoH target in place without tearing down `ou-wg0` or invoking `wg setconf`.
/// Caller holds `transition::lock()` then `LOCK`.
fn reapply_policy_locked(s: &Settings) -> Result<(), String> {
    crate::tailscale::require_native_allowed()?;
    if !s.enabled || !iface_is_up() {
        let _ = dns_doh::sync_wg_remote_quiet(None);
        return Ok(());
    }
    let Some(t) = s.tunnel.as_ref() else {
        return Ok(());
    };
    // Ensure table 10420 + IPv6 block + OUWG_NAT stay armed BEFORE spawning/updating :6054,
    // and only replace LAN firewall chains (never deleting ip rule 10420 or OUWG_NAT mid-reload).
    egress_script(&EGRESS.arm_table_killswitch())?;
    let (use_remote_doh, sync_err) = match dns_doh::sync_wg_remote_quiet(Some(&t.dns)) {
        Ok(on) => (on, None),
        Err(e) => (false, Some(e)),
    };
    let held = EGRESS.held();
    if let Err(e) = egress_script(&EGRESS.hold()) {
        if !held {
            let _ = egress_script(&EGRESS.release());
        }
        return Err(e);
    }
    let res = egress_script(&(EGRESS.cleanup_firewall_only() + &policy_for(s, use_remote_doh)));
    match res {
        Ok(()) => {
            set_remote_dns_state(use_remote_doh);
            egress_script(&EGRESS.release())?;
            dns_doh::wake();
            if use_remote_doh {
                dns_doh::warm_wg_remote_async();
            }
            match sync_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        Err(err) => {
            REMOTE_DNS_STATE.store(REMOTE_DNS_UNKNOWN, Ordering::Release);
            // Fail-closed: restore plaintext tunnel DNS if Remote DoH rules failed, and only
            // release the transition guard once a valid tunnel policy is back in place.
            if use_remote_doh {
                let _ = dns_doh::sync_wg_remote_quiet(None);
                if egress_script(&(EGRESS.cleanup_firewall_only() + &policy_for(s, false))).is_ok()
                {
                    set_remote_dns_state(false);
                    let _ = egress_script(&EGRESS.release());
                }
            }
            dns_doh::wake();
            Err(err)
        }
    }
}
/// Re-applies WireGuard's `OUWG_DNS` rule (switching between tunnel DNAT and `:6054`
/// Remote DoH REDIRECT) under the standard transition + WireGuard lock order.
pub(crate) fn reapply_dns_policy() -> Result<(), String> {
    let _transition = crate::transition::lock();
    let _guard = LOCK.lock().unwrap();
    let s = load()?;
    reapply_policy_locked(&s)
}
/// Saved state and readiness for the backend selector, read like `stored_enabled`: a
/// running Clash switch holds the lock for minutes.
pub(crate) fn summary() -> Result<Value, String> {
    let s = load()?;
    let reason = if !Path::new("/sys/module/wireguard").exists() {
        Some("Kernel WireGuard or /data/bin/wg is unavailable")
    } else if !Path::new(WG).exists() {
        Some("WireGuard tools missing: install /data/bin/wg")
    } else if s.tunnel.is_none() {
        Some("Import a WireGuard client configuration first")
    } else {
        None
    };
    Ok(
        json!({"enabled": s.enabled, "revision": s.revision, "ready": reason.is_none(),
        "reason": reason, "error": ERROR.lock().unwrap().clone()}),
    )
}
/// Caller holds transition then WireGuard lock. No lock reentry.
pub(crate) fn disable_for_tailscale() -> Result<(), String> {
    let mut s = load()?;
    let changed = s.enabled;
    s.enabled = false;
    apply(&s)?;
    egress_script(&EGRESS.release())?;
    dns_doh::wake();
    if changed {
        s.revision = s
            .revision
            .checked_add(1)
            .ok_or("Configuration revision exhausted")?;
        persist(&s)?;
    }
    Ok(())
}
pub(crate) struct Suspended(Settings);
/// Turns WireGuard off for a switch to Clash. The caller holds `lock()` and its own
/// transition guard; `resume` restores WireGuard if that switch fails.
pub(crate) fn suspend() -> Result<Option<Suspended>, String> {
    let old = load()?;
    if !old.enabled {
        return Ok(None);
    }
    let mut next = old.clone();
    next.enabled = false;
    next.revision = old.revision.saturating_add(1);
    apply(&next)?;
    if let Err(e) = persist(&next) {
        let _ = EGRESS.claim().and_then(|_| apply(&old));
        return Err(e);
    }
    Ok(Some(Suspended(old)))
}
pub(crate) fn resume(saved: Suspended) -> Result<(), String> {
    let mut s = saved.0;
    let current = load()?;
    s.revision = current.revision.saturating_add(1);
    if let Err(e) = EGRESS
        .claim()
        .and_then(|_| apply(&s))
        .and_then(|_| persist(&s))
    {
        // Leave nothing half-applied: the saved state stays off.
        let _ = apply(&current);
        return Err(e);
    }
    Ok(())
}
fn persist(s: &Settings) -> Result<(), String> {
    storage::atomic_write(Path::new(CONFIG), &serde_json::to_vec(s).unwrap())
        .map_err(|_| "Cannot persist WireGuard configuration".into())
}
const CONFLICT: &str = "Clash is also on; WireGuard stays as is until one is turned off";
const SUPERVISOR_TICK: Duration = Duration::from_secs(10);
const ENDPOINT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);
const STALE_HANDSHAKE_SECS: u64 = 180;
const STALE_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshReason {
    EgressChanged,
    StaleHandshake,
}

/// Decides whether the supervisor should re-apply the peer endpoint via `wg set` to
/// re-resolve DDNS hostnames and reset Linux WireGuard's cached egress route.
fn should_refresh_endpoint(
    keepalive: u16,
    handshake_secs: u64,
    now_secs: u64,
    has_route: bool,
    egress_changed: bool,
    stale_cooldown_ok: bool,
    never_handshaked_stale: bool,
) -> Option<RefreshReason> {
    if !has_route {
        return None;
    }
    if egress_changed {
        return Some(RefreshReason::EgressChanged);
    }
    if stale_cooldown_ok && keepalive > 0 {
        // Trigger refresh on: (1) normal >180 s stale handshake, (2) backward clock jump
        // where `handshake_secs` lies >60 s in the future relative to `now_secs`, or
        // (3) tunnel up >= 45 s with `handshake == 0` (never handshaked).
        let stale = if handshake_secs == 0 {
            never_handshaked_stale
        } else if handshake_secs > now_secs.saturating_add(60) {
            true
        } else {
            now_secs.saturating_sub(handshake_secs) > STALE_HANDSHAKE_SECS
        };
        if stale {
            return Some(RefreshReason::StaleHandshake);
        }
    }
    None
}

fn latest_handshake_secs() -> u64 {
    run(WG, &["show", IFACE, "latest-handshakes"])
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn start() {
    std::thread::spawn(|| {
        let mut first = true;
        let mut egress_tracker = crate::egress::EgressChangeTracker::default();
        let mut pending_egress_refresh = false;
        let mut last_stale_refresh: Option<Instant> = None;
        let mut iface_up_since: Option<Instant> = None;
        let mut seen_clock_step = CLOCK_STEP_EPOCH.load(Ordering::Acquire);
        loop {
            // Pre-resolve hostname endpoints unlocked BEFORE taking `transition::lock()` or
            // installing `OUWG_HOLD`, so a transient DNS outage when `ou-wg0` is absent or
            // stuck DOWN never locks out the entire LAN or freezes network transitions.
            let pre_resolved: Option<(String, Result<String, String>)> =
                if crate::tailscale::native_allowed() {
                    load()
                        .ok()
                        .filter(|s| s.enabled && !clash::stored_enabled() && !iface_is_up())
                        .and_then(|s| s.tunnel)
                        .map(|t| {
                            let res = resolve_endpoint_ipv4(&t.endpoint, ENDPOINT_RESOLVE_TIMEOUT);
                            (t.endpoint, res)
                        })
                } else {
                    None
                };

            let mut active_tunnel: Option<Tunnel> = None;
            {
                let _transition = crate::transition::lock();
                let _guard = LOCK.lock().unwrap();
                if !crate::tailscale::native_allowed() {
                    // Tailscale reconciler owns cleanup; never resurrect a tunnel here.
                } else if let Ok(s) = load() {
                    let conflict = s.enabled && clash::stored_enabled();
                    {
                        let mut error = ERROR.lock().unwrap();
                        if conflict {
                            *error = Some(CONFLICT.into());
                        } else if error.as_deref() == Some(CONFLICT) {
                            *error = None;
                        }
                    }
                    if conflict {
                        // Clash's supervisor stops its core; WireGuard stays as is.
                    } else if !s.enabled && !first && EGRESS.held() {
                        // A guard seen under the lock was left by a failed switch; with
                        // WireGuard saved as off, it would otherwise block the LAN for good.
                        if let Err(e) = apply(&s).and_then(|_| egress_script(&EGRESS.release())) {
                            *ERROR.lock().unwrap() = Some(e);
                        }
                        dns_doh::wake();
                    } else if s.enabled {
                        let iface_up = iface_is_up();
                        if iface_up {
                            // Interface is already live and UP: repair drifted firewall hooks/tables
                            // in place without tearing down `ou-wg0` or running `wg setconf`.
                            if first || !policy_healthy() {
                                match reapply_policy_locked(&s) {
                                    Ok(()) => *ERROR.lock().unwrap() = None,
                                    Err(e) => *ERROR.lock().unwrap() = Some(e),
                                }
                            }
                            active_tunnel = s.tunnel.clone();
                        } else if let Some(t) = s.tunnel.as_ref() {
                            let matched_resolve = pre_resolved
                                .as_ref()
                                .filter(|(ep, _)| ep == &t.endpoint)
                                .map(|(_, res)| res);
                            match matched_resolve {
                                Some(Err(e)) => {
                                    // Hostname did not resolve yet; clean up any stale DOWN
                                    // `ou-wg0` and record error without installing `OUWG_HOLD`.
                                    if Path::new(&format!("/sys/class/net/{IFACE}")).exists() {
                                        let _ = egress_script(&EGRESS.cleanup());
                                    }
                                    *ERROR.lock().unwrap() = Some(e.clone());
                                }
                                Some(Ok(ip_port)) => {
                                    let res = EGRESS.claim().and_then(|_| {
                                        let held = EGRESS.held();
                                        if let Err(e) = egress_script(&EGRESS.hold()) {
                                            if !held {
                                                let _ = egress_script(&EGRESS.release());
                                            }
                                            return Err(e);
                                        }
                                        apply_with_endpoint(&s, Some(ip_port))
                                            .and_then(|_| egress_script(&EGRESS.release()))
                                    });
                                    dns_doh::wake();
                                    match res {
                                        Ok(()) => {
                                            *ERROR.lock().unwrap() = None;
                                            dns_doh::warm_wg_remote_async();
                                            active_tunnel = s.tunnel.clone();
                                        }
                                        Err(e) => *ERROR.lock().unwrap() = Some(e),
                                    }
                                }
                                None if !endpoint_is_domain(&t.endpoint) => {
                                    let res = EGRESS.claim().and_then(|_| {
                                        let held = EGRESS.held();
                                        if let Err(e) = egress_script(&EGRESS.hold()) {
                                            if !held {
                                                let _ = egress_script(&EGRESS.release());
                                            }
                                            return Err(e);
                                        }
                                        apply(&s).and_then(|_| egress_script(&EGRESS.release()))
                                    });
                                    dns_doh::wake();
                                    match res {
                                        Ok(()) => {
                                            *ERROR.lock().unwrap() = None;
                                            dns_doh::warm_wg_remote_async();
                                            active_tunnel = s.tunnel.clone();
                                        }
                                        Err(e) => *ERROR.lock().unwrap() = Some(e),
                                    }
                                }
                                None => {
                                    // Interface vanished between unlocked pre-check and lock;
                                    // resolve lock-free on the next 10 s tick.
                                }
                            }
                        }
                    }
                }
                if first {
                    if let Ok(s) = load() {
                        if !s.enabled && EGRESS.owned() {
                            if let Err(e) = apply(&s).and_then(|_| egress_script(&EGRESS.release()))
                            {
                                *ERROR.lock().unwrap() = Some(e);
                            }
                            dns_doh::wake();
                        }
                    }
                }
                first = false;
            }

            // Unlocked: refresh peer endpoint on WAN/Wi-Fi egress transitions, clock steps,
            // never-handshaked tunnels, or stale handshakes (`> 180 s` with keepalive).
            if let Some(t) = active_tunnel {
                let up_since = *iface_up_since.get_or_insert_with(Instant::now);
                let cur_clock_step = CLOCK_STEP_EPOCH.load(Ordering::Acquire);
                if cur_clock_step != seen_clock_step {
                    seen_clock_step = cur_clock_step;
                    pending_egress_refresh = true;
                }
                let route = crate::egress::default_ipv4_route();
                let epoch = crate::egress::uplink_epoch();
                let egress_changed = egress_tracker.observe(
                    route.clone(),
                    epoch,
                    Instant::now(),
                    Duration::from_secs(5),
                );
                if egress_changed {
                    pending_egress_refresh = true;
                }
                let has_route = route.is_some();
                if has_route {
                    let handshake = latest_handshake_secs();
                    let now_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let stale_cooldown_ok =
                        last_stale_refresh.is_none_or(|at| at.elapsed() >= STALE_REFRESH_COOLDOWN);
                    let never_handshaked_stale =
                        handshake == 0 && up_since.elapsed() >= Duration::from_secs(45);
                    if let Some(reason) = should_refresh_endpoint(
                        t.keepalive,
                        handshake,
                        now_secs,
                        true,
                        pending_egress_refresh,
                        stale_cooldown_ok,
                        never_handshaked_stale,
                    ) {
                        if let Ok(ip_port) =
                            resolve_endpoint_ipv4(&t.endpoint, ENDPOINT_RESOLVE_TIMEOUT)
                        {
                            let _transition = crate::transition::lock();
                            let _guard = LOCK.lock().unwrap();
                            let still_matches = load().ok().is_some_and(|cur| {
                                cur.enabled
                                    && cur.tunnel.as_ref().is_some_and(|ct| {
                                        ct.public_key == t.public_key && ct.endpoint == t.endpoint
                                    })
                            }) && iface_is_up();
                            if still_matches
                                && run(
                                    WG,
                                    &["set", IFACE, "peer", &t.public_key, "endpoint", &ip_port],
                                )
                                .is_ok()
                            {
                                pending_egress_refresh = false;
                                if reason == RefreshReason::StaleHandshake {
                                    last_stale_refresh = Some(Instant::now());
                                }
                            }
                        } else if reason == RefreshReason::StaleHandshake {
                            last_stale_refresh = Some(Instant::now());
                        }
                    }
                }
            } else {
                egress_tracker = crate::egress::EgressChangeTracker::default();
                pending_egress_refresh = false;
                last_stale_refresh = None;
                iface_up_since = None;
            }
            std::thread::sleep(SUPERVISOR_TICK);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> String {
        format!("[Interface]\nPrivateKey={}\nAddress=10.7.0.2/32, fd00::2/128\nDNS=1.1.1.1\n[Peer]\nPublicKey={}\nEndpoint=vpn.example.com:51820\nAllowedIPs=0.0.0.0/0, ::/0\n", "a".repeat(43)+"=", "b".repeat(43)+"=")
    }
    fn profile_change(s: &Settings, action: Value) -> Result<Settings, String> {
        edited(
            s,
            serde_json::from_value(json!({"expected_revision":s.revision,"profile":action}))
                .unwrap(),
        )
    }
    fn saved(s: &Settings, name: &str, endpoint: &str) -> Settings {
        profile_change(s, json!({"action":"save","name":name,"config_text":sample().replace("vpn.example.com:51820",endpoint)})).unwrap()
    }
    #[test]
    fn legacy_configuration_migrates_without_network_changes() {
        let mut s: Settings = serde_json::from_value(json!({"revision":7,"enabled":true,"mode":"selected","macs":["02:11:22:33:44:55"],"tunnel":parse(&sample()).unwrap()})).unwrap();
        let old = s.clone();
        migrate(&mut s);
        migrate(&mut s);
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.active_profile, Some(1));
        assert_eq!(s.revision, 7);
        assert!(same_network(&old, &s));
        validate(&s).unwrap();
        let restored: Settings = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        validate(&restored).unwrap();
        assert_eq!(restored.active_profile, s.active_profile);
    }
    #[test]
    fn five_profile_limit_and_atomic_validation() {
        let mut s = Settings::default();
        for i in 1..=5 {
            s = saved(&s, &format!("VPN {i}"), "vpn.example.com:51820");
        }
        let before = serde_json::to_vec(&s).unwrap();
        assert!(profile_change(
            &s,
            json!({"action":"save","name":"six","config_text":sample()})
        )
        .err()
        .unwrap()
        .contains("maximum of 5"));
        assert_eq!(before, serde_json::to_vec(&s).unwrap());
        assert!(profile_change(&s, json!({"action":"rename","id":2,"name":" vpn 1 "})).is_err());
        assert!(profile_change(&s, json!({"action":"rename","id":2,"name":"x\ny"})).is_err());
        assert!(
            profile_change(&s, json!({"action":"rename","id":2,"name":"x".repeat(49)})).is_err()
        );
        let s = profile_change(&s, json!({"action":"delete","id":5})).unwrap();
        assert_eq!(
            saved(&s, "Replacement", "two.example.com:51820")
                .profiles
                .len(),
            5
        );
    }
    #[test]
    fn switch_preserves_device_policy_and_enabled_state() {
        let mut s = saved(&Settings::default(), "Home", "one.example.com:51820");
        s.enabled = true;
        s.mode = "selected".into();
        s.macs = vec!["02:11:22:33:44:55".into()];
        let backup = saved(&s, "Travel", "two.example.com:51820");
        assert!(same_network(&s, &backup));
        let next = profile_change(&backup, json!({"action":"activate","id":2})).unwrap();
        assert!(next.enabled);
        assert_eq!(next.mode, s.mode);
        assert_eq!(next.macs, s.macs);
        assert_eq!(
            next.tunnel.as_ref().unwrap().endpoint,
            "two.example.com:51820"
        );
        assert!(!same_network(&backup, &next));
        let renamed =
            profile_change(&next, json!({"action":"rename","id":2,"name":"Office"})).unwrap();
        assert!(same_network(&next, &renamed));
        let deleted = profile_change(&renamed, json!({"action":"delete","id":1})).unwrap();
        assert!(same_network(&renamed, &deleted));
    }
    #[test]
    fn active_deletion_requires_off_and_never_chooses_another_profile() {
        let mut s = saved(&Settings::default(), "One", "one.example.com:51820");
        s.enabled = true;
        assert!(profile_change(&s, json!({"action":"delete","id":1})).is_err());
        s.enabled = false;
        let s = profile_change(&s, json!({"action":"delete","id":1})).unwrap();
        assert!(s.profiles.is_empty() && s.tunnel.is_none() && s.active_profile.is_none());
        let s = saved(&s, "New", "new.example.com:51820");
        assert!(!s.enabled);
        assert_eq!(s.profiles.len(), 1);
    }
    #[test]
    fn profile_actions_reject_stale_unknown_and_mixed_updates() {
        let s = saved(&Settings::default(), "Home", "one.example.com:51820");
        for v in [
            json!({"expected_revision":0,"profile":{"action":"activate","id":1}}),
            json!({"profile":{"action":"activate","id":1}}),
            json!({"expected_revision":1,"enabled":false,"profile":{"action":"activate","id":1}}),
        ] {
            assert!(edited(&s, serde_json::from_value(v).unwrap()).is_err());
        }
        assert!(profile_change(&s, json!({"action":"activate","id":99})).is_err());
        assert!(profile_change(
            &s,
            json!({"action":"save","name":"Bad","config_text":"invalid"})
        )
        .is_err());
        let next=edited(&s,serde_json::from_value(json!({"expected_revision":s.revision,"config_text":sample().replace("vpn.example.com:51820","changed.example.com:123")})).unwrap()).unwrap();
        assert_eq!(next.profiles.len(), 1);
        assert_eq!(next.profiles[0].tunnel.endpoint, "changed.example.com:123");
        validate(&next).unwrap();
    }
    #[test]
    fn every_profile_is_redacted_and_invalid_persisted_state_is_rejected() {
        let mut s = saved(&Settings::default(), "Home", "one.example.com:51820");
        s = saved(&s, "Travel", "two.example.com:51820");
        s.profiles[1].tunnel.preshared_key = "c".repeat(43) + "=";
        let public = response(&s).to_string();
        for p in &s.profiles {
            assert!(!public.contains(&p.tunnel.private_key));
            assert!(!public.contains(&p.tunnel.public_key));
        }
        assert!(!public.contains(&s.profiles[1].tunnel.preshared_key));
        assert!(public.contains("Travel"));
        s.active_profile = Some(99);
        assert!(validate(&s).is_err());
        s.active_profile = Some(1);
        s.profiles[1].id = 1;
        assert!(validate(&s).is_err());
    }
    #[test]
    fn failed_switch_restores_previous_tunnel_and_saved_selection() {
        use std::cell::RefCell;
        let old = saved(
            &saved(&Settings::default(), "One", "one.example.com:51820"),
            "Two",
            "two.example.com:51820",
        );
        let next = profile_change(&old, json!({"action":"activate","id":2})).unwrap();
        for fail_apply in [true, false] {
            let attempts = RefCell::new(vec![]);
            let released = RefCell::new(false);
            let result = commit_change(
                &old,
                &next,
                |s| {
                    attempts.borrow_mut().push(s.active_profile);
                    if fail_apply && s.active_profile == Some(2) {
                        Err("Apply failed".into())
                    } else {
                        Ok(())
                    }
                },
                |s| {
                    assert!(!fail_apply, "A failed apply must never reach persistence");
                    assert_eq!(s.active_profile, Some(2));
                    Err("Disk full".into())
                },
                || {
                    *released.borrow_mut() = true;
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(*attempts.borrow(), vec![Some(2), Some(1)]);
            assert!(*released.borrow());
        }
        let mut released = false;
        let error = commit_change(
            &old,
            &next,
            |_| Err("Apply failed".into()),
            |_| panic!("must not persist"),
            || {
                released = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("previous policy could not be restored"));
        assert!(!released);
    }
    #[test]
    fn import_and_reject_hooks() {
        let t = parse(&sample()).unwrap();
        assert_eq!(t.address, "10.7.0.2/32");
        assert_eq!(t.mtu, 1280);
        assert!(parse(&(sample() + "PostUp=touch /tmp/pwn\n")).is_err());
        assert!(parse(&sample().replace("vpn.example.com:51820", "$(id):51820")).is_err());
        assert!(parse(&sample().replace("0.0.0.0/0", "10.0.0.0/8")).is_err());
        assert!(parse(&(sample() + "[Peer]\n")).is_err());
    }
    #[test]
    fn screen_edits_preserve_mode_and_reject_stale_revisions() {
        let old = Settings {
            revision: 8,
            macs: vec!["02:11:22:33:44:55".into()],
            ..Default::default()
        };
        let update = |v: Value| serde_json::from_value::<Update>(v).unwrap();
        let next = edited(&old,update(json!({"expected_revision":8,"devices":[{"mac":"02:11:22:33:44:55","selected":true},{"mac":"02:11:22:33:44:56","selected":false}]}))).unwrap();
        assert_eq!(next.mode, "all");
        assert_eq!(next.macs, vec!["02:11:22:33:44:56"]);
        assert_eq!(next.revision, 9);
        assert!(edited(
            &next,
            update(json!({"expected_revision":8,"enabled":false}))
        )
        .is_err());
        assert!(edited(&old, update(json!({"enabled":false}))).is_err());
        let selected = Settings {
            mode: "selected".into(),
            ..old.clone()
        };
        let next=edited(&selected,update(json!({"expected_revision":8,"devices":[{"mac":"02:11:22:33:44:56","selected":true}]}))).unwrap();
        assert_eq!(next.macs.len(), 2);
        assert_eq!(next.mode, "selected");
        assert!(edited(
            &old,
            update(json!({"expected_revision":8,"devices":[{"mac":"bad","selected":true}]}))
        )
        .is_err());
    }
    #[test]
    fn mac_rules_and_kill_switch() {
        let mut s = Settings {
            enabled: true,
            tunnel: Some(parse(&sample()).unwrap()),
            macs: vec!["02:11:22:33:44:55".into()],
            ..Default::default()
        };
        let all = policy(&s);
        assert!(all.contains("--mac-source 02:11:22:33:44:55 -j RETURN"));
        assert!(all.contains("unreachable default"));
        assert!(!all.contains("route replace default dev ou-wg0 table main"));
        s.mode = "selected".into();
        let selected = policy(&s);
        assert!(selected.contains("--mac-source 02:11:22:33:44:55 -j MARK"));
        assert!(selected.contains("--mac-source 02:11:22:33:44:55 -j REJECT"));
        assert!(selected.find("OUWG_DNS -i br-lan").unwrap() < selected.find("-I \"$3\"").unwrap());
    }
    #[test]
    fn export_integration_policies() {
        if let Ok(dir) = std::env::var("OPENUI_WG_TEST_POLICIES") {
            let p = Path::new(&dir);
            fs::create_dir_all(p).unwrap();
            let mut s = Settings {
                enabled: true,
                tunnel: Some(parse(&sample()).unwrap()),
                ..Default::default()
            };
            fs::write(p.join("all.sh"), policy(&s)).unwrap();
            s.mode = "selected".into();
            s.macs = vec!["02:11:22:33:44:55".into()];
            fs::write(p.join("selected.sh"), policy(&s)).unwrap();
            s.mode = "all".into();
            fs::write(p.join("excluded.sh"), policy(&s)).unwrap();
            fs::write(p.join("cleanup.sh"), EGRESS.cleanup()).unwrap();
            fs::write(
                p.join("repair.sh"),
                EGRESS.cleanup_firewall_only() + &policy(&s),
            )
            .unwrap();
            fs::write(
                p.join("repair-doh.sh"),
                EGRESS.arm_table_killswitch()
                    + &EGRESS.cleanup_firewall_only()
                    + &policy_for(&s, true),
            )
            .unwrap();
            fs::write(p.join("hold.sh"), EGRESS.hold()).unwrap();
            fs::write(p.join("release.sh"), EGRESS.release()).unwrap();
            fs::write(p.join("health.sh"), EGRESS.health_check()).unwrap();
        }
    }
    #[test]
    fn status_does_not_return_secrets() {
        let t = parse(&sample()).unwrap();
        let private = t.private_key.clone();
        let s = Settings {
            tunnel: Some(t),
            ..Default::default()
        };
        let v = response(&s);
        assert!(!v.to_string().contains(&private));
        assert!(v.get("private_key").is_none());
        assert!(v.get("preshared_key").is_none());
        assert_eq!(v["has_config"], true);
    }
    #[test]
    fn untrusted_identifiers_rejected() {
        assert!(!mac("02:11:22:33:44:55;id"));
        assert!(!mac("ff:ff:ff:ff:ff:ff"));
        assert!(!endpoint("--help:80"));
        assert!(!endpoint("a\n:80"));
        assert!(!address("0.0.0.0/0"));
        assert!(!key(&("A".repeat(43) + "=")));
    }
    #[test]
    fn remote_doh_switches_tunnel_dns_to_local_redirect_port() {
        let s = Settings {
            enabled: true,
            tunnel: Some(parse(&sample()).unwrap()),
            ..Default::default()
        };
        let plain = policy_for(&s, false);
        assert!(plain.contains("DNAT --to-destination 1.1.1.1"));
        assert!(!plain.contains("REDIRECT --to-ports 6054"));

        let doh = policy_for(&s, true);
        assert!(doh.contains("REDIRECT --to-ports 6054"));
        assert!(!doh.contains("DNAT --to-destination 1.1.1.1"));
        assert!(doh.contains("--dport 6054 -j ACCEPT"));
    }
    #[test]
    fn endpoint_helpers_and_refresh_decisions_handle_flaky_links() {
        assert_eq!(
            split_endpoint("vpn.example.com:51820"),
            Some(("vpn.example.com", 51820))
        );
        assert!(endpoint_is_domain("vpn.example.com:51820"));
        assert!(!endpoint_is_domain("203.0.113.10:51820"));
        assert_eq!(
            resolve_endpoint_ipv4("203.0.113.10:51820", Duration::from_secs(1)).unwrap(),
            "203.0.113.10:51820"
        );

        let t = parse(&sample()).unwrap();
        let overridden = config_text_with_endpoint(&t, Some("203.0.113.10:51820"));
        assert!(overridden.contains("Endpoint = 203.0.113.10:51820\n"));
        assert!(!overridden.contains("vpn.example.com"));

        // No default route -> never refresh.
        assert_eq!(
            should_refresh_endpoint(25, 100, 500, false, true, true, false),
            None
        );
        // Egress switch with route -> refresh immediately even when handshake is fresh.
        assert_eq!(
            should_refresh_endpoint(25, 490, 500, true, true, false, false),
            Some(RefreshReason::EgressChanged)
        );
        // Stale handshake (> 180 s) with keepalive enabled & cooldown elapsed -> refresh.
        assert_eq!(
            should_refresh_endpoint(25, 100, 500, true, false, true, false),
            Some(RefreshReason::StaleHandshake)
        );
        // Respects cooldown, idle keepalive == 0, and fresh handshakes.
        assert_eq!(
            should_refresh_endpoint(25, 100, 500, true, false, false, false),
            None
        );
        assert_eq!(
            should_refresh_endpoint(0, 100, 500, true, false, true, false),
            None
        );
        assert_eq!(
            should_refresh_endpoint(25, 400, 500, true, false, true, false),
            None
        );
        // Initial `handshake == 0` stays quiet before grace period, refreshes once stale.
        assert_eq!(
            should_refresh_endpoint(25, 0, 500, true, false, true, false),
            None
        );
        assert_eq!(
            should_refresh_endpoint(25, 0, 500, true, false, true, true),
            Some(RefreshReason::StaleHandshake)
        );
        // Backward clock jump (`handshake` far in the future) triggers stale refresh.
        assert_eq!(
            should_refresh_endpoint(25, 29300, 500, true, false, true, false),
            Some(RefreshReason::StaleHandshake)
        );
    }
}
