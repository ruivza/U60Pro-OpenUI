//! Clash (mihomo) proxy backend: subscriptions, a supervised core with a TUN device,
//! and the shared MAC-based egress policy. Mutually exclusive with WireGuard. Never
//! changes main routes, stock firewall chains, init.d, or UCI; the core listens only
//! on loopback and a Unix socket inside the root-only state directory.
use crate::{
    clash_cfopt,
    clash_config::{self, ManagedDns, Options},
    clash_ctl,
    clash_sub::{self, Usage},
    dns_doh,
    egress::Egress,
    storage, wireguard,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use serde_norway::Mapping;
use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DIR: &str = "/data/local/tmp/openui-clash";
const CONFIG: &str = "/data/local/tmp/openui-clash/config.json";
const SUBS: &str = "/data/local/tmp/openui-clash/subscriptions";
const PIDFILE: &str = "/data/local/tmp/openui-clash/mihomo.pid";
/// mihomo home: generated profile, cache.db, providers and bundled geo data.
pub(crate) const HOME: &str = "/data/local/tmp/openui-clash/home";
pub(crate) const PROFILE: &str = "/data/local/tmp/openui-clash/home/config.yaml";
const SOCKET: &str = "/data/local/tmp/openui-clash/home/mihomo.sock";
pub(crate) const MIHOMO: &str = "/data/bin/mihomo";
/// Geo data deployed beside the core; linked into HOME so the core never downloads it.
pub(crate) const GEODATA: &str = "/data/share/mihomo";
pub(crate) const GEO_FILES: &[&str] = &["geoip.metadb", "GeoSite.dat", "ASN.mmdb"];
pub(crate) const IFACE: &str = "ou-clash0";
/// Marked clients' DNS is redirected here; it routes into the TUN and is hijacked.
/// Outside the TUN /30 (whose second address the system stack uses for NAT).
pub(crate) const DNS: &str = "198.19.0.53";
pub(crate) const PROXY: &str = "http://127.0.0.1:7890";
pub(crate) const EGRESS: Egress = Egress {
    label: "Clash",
    prefix: "OUCL",
    mark: "0x20000000",
    table: "10421",
    iface: IFACE,
    dir: DIR,
    owner: "openui-clash-v1",
    masquerade: false,
    accept_input: true,
};
const MAX_SUBSCRIPTIONS: usize = 5;
const LOG_LINES: usize = 300;
pub(crate) const DELAY_URL: &str = "https://www.gstatic.com/generate_204";
static LOCK: Mutex<()> = Mutex::new(());
static ERROR: Mutex<Option<String>> = Mutex::new(None);
static CORE: Mutex<Option<Core>> = Mutex::new(None);
static LOGS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
/// Last policy check, so status polls do not fork iptables every few seconds.
static HEALTH: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
/// Numbers the scratch files of downloads, which run without the lock and may overlap.
static SCRATCH: AtomicU64 = AtomicU64::new(0);
/// Monotonic counter bumped when `clock_sync` performs a large wall-clock step so the
/// supervisor reloads Mihomo's NTP offset promptly instead of double-correcting for 5 min.
static CLOCK_STEP_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Single-flight guard for asynchronous scheduled subscription refreshes.
static AUTO_REFRESHING: AtomicBool = AtomicBool::new(false);

pub(crate) fn notify_clock_step() {
    CLOCK_STEP_EPOCH.fetch_add(1, Ordering::AcqRel);
}

/// True only when `ou-clash0` exists AND has `IFF_UP` (bit 0) set in sysfs flags.
fn iface_is_up() -> bool {
    fs::read_to_string(format!("/sys/class/net/{IFACE}/flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| (flags & 1) != 0)
}

fn ensure_tun_ready_and_rp_filter() -> Result<(), String> {
    for _ in 0..50 {
        if iface_is_up() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !iface_is_up() {
        return Err("Clash TUN interface is not up".into());
    }
    fs::write(format!("/proc/sys/net/ipv4/conf/{IFACE}/rp_filter"), "2\n")
        .map_err(|_| "Cannot set TUN reverse-path check".into())
}

fn rp_filter_loose() -> bool {
    fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{IFACE}/rp_filter"))
        .is_ok_and(|s| s.trim() == "2")
}

struct Core {
    child: Child,
    started: Instant,
    version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    revision: u64,
    enabled: bool,
    mode: String,
    macs: Vec<String>,
    subscriptions: Vec<Subscription>,
    active_subscription: Option<u64>,
    proxy_mode: String,
    log_level: String,
    stack: String,
    dns_mode: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            revision: 0,
            enabled: false,
            mode: "all".into(),
            macs: vec![],
            subscriptions: vec![],
            active_subscription: None,
            proxy_mode: "rule".into(),
            log_level: "warning".into(),
            stack: "system".into(),
            dns_mode: "fake-ip".into(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Subscription {
    id: u64,
    name: String,
    url: String,
    user_agent: String,
    /// Automatic refresh period; 0 refreshes only on request.
    interval_hours: u32,
    /// Download through the running core instead of the carrier connection.
    via_proxy: bool,
}
/// Download results kept beside the profile; not part of the revisioned settings.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Meta {
    updated_at: u64,
    /// Last failed attempt; automatic refresh waits an hour after one.
    attempted_at: u64,
    usage: Option<Usage>,
    proxies: usize,
    groups: usize,
    rules: usize,
    providers: usize,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum SubscriptionAction {
    Add {
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        interval_hours: Option<u32>,
        via_proxy: Option<bool>,
    },
    Edit {
        id: u64,
        name: Option<String>,
        url: Option<String>,
        user_agent: Option<String>,
        interval_hours: Option<u32>,
        via_proxy: Option<bool>,
    },
    Activate {
        id: u64,
    },
    Delete {
        id: u64,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    expected_revision: u64,
    enabled: Option<bool>,
    /// Turn WireGuard off in the same transaction when enabling Clash.
    takeover: Option<bool>,
    mode: Option<String>,
    macs: Option<Vec<String>>,
    devices: Option<Vec<DeviceChoice>>,
    proxy_mode: Option<String>,
    log_level: Option<String>,
    stack: Option<String>,
    dns_mode: Option<String>,
    subscription: Option<SubscriptionAction>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceChoice {
    mac: String,
    selected: bool,
}

/// A downloaded profile that parsed and passed `check_download`, waiting to be stored
/// for a subscription. Outside tests, only `download` makes one.
struct Fetched {
    body: String,
    name: Option<String>,
    interval_hours: Option<u32>,
    meta: Meta,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn sub_path(id: u64, ext: &str) -> PathBuf {
    Path::new(SUBS).join(format!("{id}.{ext}"))
}
fn name_ok(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 48 || name.chars().any(char::is_control) {
        return Err(
            "Subscription name must contain 1–48 characters without control characters".into(),
        );
    }
    Ok(name.into())
}
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!("Invalid {what}"))
    }
}

fn subscription_edit(
    s: &mut Settings,
    action: SubscriptionAction,
    fetched: Option<&Fetched>,
) -> Result<Option<u64>, String> {
    let unique = |s: &Settings, id: u64, name: &str| {
        if s.subscriptions
            .iter()
            .any(|p| p.id != id && p.name.to_lowercase() == name.to_lowercase())
        {
            Err("A subscription with this name already exists".to_string())
        } else {
            Ok(())
        }
    };
    match action {
        SubscriptionAction::Add {
            name,
            url,
            user_agent,
            interval_hours,
            via_proxy,
        } => {
            if s.subscriptions.len() >= MAX_SUBSCRIPTIONS {
                return Err("A maximum of 5 subscriptions can be saved; delete one first".into());
            }
            let f = fetched.ok_or("Subscription was not downloaded")?;
            let id = s
                .subscriptions
                .iter()
                .map(|p| p.id)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("Subscription IDs exhausted")?;
            let name = match name.filter(|n| !n.trim().is_empty()) {
                Some(n) => name_ok(&n)?,
                None => {
                    let base = f
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("Subscription {id}"));
                    // A provider-supplied name must not collide with an existing one.
                    if unique(s, id, &base).is_ok() {
                        base
                    } else {
                        format!("{base} ({id})")
                    }
                }
            };
            unique(s, id, &name)?;
            s.subscriptions.push(Subscription {
                id,
                name,
                url,
                user_agent: user_agent.unwrap_or_else(|| clash_sub::DEFAULT_USER_AGENT.into()),
                interval_hours: interval_hours.or(f.interval_hours).unwrap_or(24),
                via_proxy: via_proxy.unwrap_or(false),
            });
            if s.active_subscription.is_none() {
                s.active_subscription = Some(id);
            }
            Ok(Some(id))
        }
        SubscriptionAction::Edit {
            id,
            name,
            url,
            user_agent,
            interval_hours,
            via_proxy,
        } => {
            let name = name.map(|n| name_ok(&n)).transpose()?;
            if let Some(n) = &name {
                unique(s, id, n)?;
            }
            let p = s
                .subscriptions
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or("Subscription not found")?;
            if let Some(n) = name {
                p.name = n;
            }
            if let Some(v) = user_agent {
                p.user_agent = v;
            }
            if let Some(v) = interval_hours {
                p.interval_hours = v;
            }
            if let Some(v) = via_proxy {
                p.via_proxy = v;
            }
            match url {
                Some(u) if u != p.url => {
                    fetched.ok_or("Subscription was not downloaded")?;
                    p.url = u;
                    Ok(Some(id))
                }
                _ => Ok(None),
            }
        }
        SubscriptionAction::Activate { id } => {
            if !s.subscriptions.iter().any(|p| p.id == id) {
                return Err("Subscription not found".into());
            }
            s.active_subscription = Some(id);
            Ok(None)
        }
        SubscriptionAction::Delete { id } => {
            if !s.subscriptions.iter().any(|p| p.id == id) {
                return Err("Subscription not found".into());
            }
            if s.active_subscription == Some(id) {
                if s.enabled {
                    return Err(
                        "Switch subscriptions or turn Clash off before deleting the active one"
                            .into(),
                    );
                }
                s.active_subscription = None;
            }
            s.subscriptions.retain(|p| p.id != id);
            Ok(None)
        }
    }
}

/// Returns the next settings and the subscription whose profile `fetched` belongs to.
fn edited(
    old: &Settings,
    u: Update,
    fetched: Option<&Fetched>,
) -> Result<(Settings, Option<u64>), String> {
    if u.expected_revision != old.revision {
        return Err("Configuration changed; refresh before saving".into());
    }
    if u.devices.is_some() && (u.mode.is_some() || u.macs.is_some()) {
        return Err("Cannot combine device changes with a routing mode change".into());
    }
    let mut next = old.clone();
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
            if !wireguard::mac(&m) {
                return Err("Invalid device MAC".into());
            }
            next.macs.retain(|v| v != &m);
            if c.selected == (next.mode == "selected") {
                next.macs.push(m);
            }
        }
    }
    for (field, value) in [
        (&mut next.proxy_mode, u.proxy_mode),
        (&mut next.log_level, u.log_level),
        (&mut next.stack, u.stack),
        (&mut next.dns_mode, u.dns_mode),
    ] {
        if let Some(v) = value {
            *field = v;
        }
    }
    let written = match u.subscription {
        Some(action) => subscription_edit(&mut next, action, fetched)?,
        None => None,
    };
    next.macs.sort();
    next.macs.dedup();
    validate(&next)?;
    Ok((next, written))
}

/// Rejections that do not need the download, so a doomed request does not pull a
/// profile over the cellular link first. `edited` repeats them under the lock.
fn precheck(current: &Settings, u: &Update) -> Result<(), String> {
    if u.expected_revision != current.revision {
        return Err("Configuration changed; refresh before saving".into());
    }
    if matches!(u.subscription, Some(SubscriptionAction::Add { .. }))
        && current.subscriptions.len() >= MAX_SUBSCRIPTIONS
    {
        return Err("A maximum of 5 subscriptions can be saved; delete one first".into());
    }
    let named = match &u.subscription {
        Some(SubscriptionAction::Add { name, .. }) => name.as_deref().map(|n| (0, n)),
        Some(SubscriptionAction::Edit { id, name, .. }) => name.as_deref().map(|n| (*id, n)),
        _ => None,
    };
    if let Some((id, name)) = named {
        let name = name.trim().to_lowercase();
        if !name.is_empty()
            && current
                .subscriptions
                .iter()
                .any(|p| p.id != id && p.name.to_lowercase() == name)
        {
            return Err("A subscription with this name already exists".into());
        }
    }
    Ok(())
}

fn validate(s: &Settings) -> Result<(), String> {
    one_of(&s.mode, &["all", "selected"], "routing mode")?;
    one_of(&s.proxy_mode, &["rule", "global", "direct"], "proxy mode")?;
    one_of(
        &s.log_level,
        &["silent", "error", "warning", "info", "debug"],
        "log level",
    )?;
    one_of(&s.stack, &["system", "gvisor", "mixed"], "TUN stack")?;
    one_of(&s.dns_mode, &["fake-ip", "redir-host"], "DNS mode")?;
    if s.macs.len() > 128 || s.macs.iter().any(|m| !wireguard::mac(m)) {
        return Err("Invalid device MAC selection (maximum 128)".into());
    }
    if s.subscriptions.len() > MAX_SUBSCRIPTIONS {
        return Err("Too many saved subscriptions".into());
    }
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    for p in &s.subscriptions {
        if p.id == 0
            || !ids.insert(p.id)
            || name_ok(&p.name)? != p.name
            || !names.insert(p.name.to_lowercase())
        {
            return Err("Invalid or duplicate saved subscription".into());
        }
        if !clash_sub::valid_url(&p.url) {
            return Err("Subscription URL must be an http(s) address without spaces".into());
        }
        if !clash_sub::valid_user_agent(&p.user_agent) {
            return Err("Invalid subscription user agent".into());
        }
        if p.interval_hours > 24 * 30 {
            return Err("Update interval must be 0–720 hours".into());
        }
    }
    if s.active_subscription
        .is_some_and(|id| !s.subscriptions.iter().any(|p| p.id == id))
    {
        return Err("Active subscription not found".into());
    }
    if s.enabled && s.active_subscription.is_none() {
        return Err("Add a subscription first".into());
    }
    Ok(())
}
fn load() -> Result<Settings, String> {
    match fs::read(CONFIG) {
        Ok(b) => {
            let s: Settings =
                serde_json::from_slice(&b).map_err(|_| "Saved Clash configuration is invalid")?;
            validate(&s)?;
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(_) => Err("Cannot read saved Clash configuration".into()),
    }
}
fn persist(s: &Settings) -> Result<(), String> {
    storage::atomic_write(Path::new(CONFIG), &serde_json::to_vec(s).unwrap())
        .map_err(|_| "Cannot persist Clash configuration".into())
}
fn meta(id: u64) -> Meta {
    fs::read(sub_path(id, "json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
fn save_meta(id: u64, m: &Meta) {
    let _ = storage::atomic_write(&sub_path(id, "json"), &serde_json::to_vec(m).unwrap());
}
fn ensure_dirs() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for d in [DIR, SUBS, HOME] {
        fs::create_dir_all(d).map_err(|_| "Cannot create Clash state directory")?;
    }
    link_geodata(Path::new(GEODATA), Path::new(HOME));
    // The controller socket has no authentication; this directory is its only guard.
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o700))
        .map_err(|_| "Cannot protect Clash state directory".into())
}
/// Points the core's geo files at the deployed copies, replacing any it downloaded.
/// Files that were not deployed are left alone.
fn link_geodata(share: &Path, home: &Path) {
    for name in GEO_FILES {
        let source = share.join(name);
        let target = home.join(name);
        if !source.is_file() || fs::read_link(&target).is_ok_and(|p| p == source) {
            continue;
        }
        let staged = home.join(format!(".{name}.link"));
        let _ = fs::remove_file(&staged);
        if std::os::unix::fs::symlink(&source, &staged).is_err()
            || fs::rename(&staged, &target).is_err()
        {
            let _ = fs::remove_file(&staged);
        }
    }
}
fn geodata_installed() -> Vec<&'static str> {
    GEO_FILES
        .iter()
        .copied()
        .filter(|n| Path::new(GEODATA).join(n).is_file())
        .collect()
}

// ---------- Core process ----------

pub(crate) fn log_line(line: &str) {
    let mut logs = LOGS.lock().unwrap();
    if logs.len() >= LOG_LINES {
        logs.pop_front();
    }
    logs.push_back(line.trim_end().chars().take(400).collect());
}
fn capture(reader: impl Read + Send + 'static) {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        let mut line = Vec::new();
        // Lossy per line: invalid UTF-8 must never stop draining the pipe.
        while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            log_line(&String::from_utf8_lossy(&line));
            line.clear();
        }
    });
}
fn last_log_message() -> String {
    let logs = LOGS.lock().unwrap();
    let line = logs
        .iter()
        .rev()
        .find(|l| l.contains("level=error") || l.contains("level=fatal") || l.contains("panic"))
        .or(logs.back())
        .cloned()
        .unwrap_or_default();
    log_message(&line).chars().take(300).collect()
}
/// The message of a core log line (`time="…" level=error msg="…"`), or the whole line.
fn log_message(line: &str) -> &str {
    line.split_once("msg=\"")
        .map_or(line, |(_, m)| m.trim_end_matches('"'))
}
fn signal_and_wait(pid: i32, alive: impl Fn() -> bool) {
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..50 {
        if !alive() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
}
/// A core left by a previous agent keeps the TUN name; it must go before a new start.
fn kill_stale() {
    let Some(pid) = fs::read_to_string(PIDFILE)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|p| *p > 1)
    else {
        return;
    };
    let exe = format!("/proc/{pid}/exe");
    let ours = || fs::read_link(&exe).is_ok_and(|p| p.to_string_lossy().starts_with(MIHOMO));
    if ours() {
        signal_and_wait(pid, ours);
    }
    let _ = fs::remove_file(PIDFILE);
}
pub(crate) fn stop_core() {
    let core = CORE.lock().unwrap().take();
    if let Some(mut core) = core {
        let pid = core.child.id() as i32;
        let child = Mutex::new(&mut core.child);
        signal_and_wait(pid, || matches!(child.lock().unwrap().try_wait(), Ok(None)));
        let _ = core.child.wait();
    }
    kill_stale();
}
/// True while the supervised core process is alive.
pub(crate) fn core_running() -> bool {
    let mut core = CORE.lock().unwrap();
    match core.as_mut().map(|c| c.child.try_wait()) {
        Some(Ok(None)) => true,
        Some(_) => {
            if let Some(mut c) = core.take() {
                let _ = c.child.wait();
            }
            false
        }
        None => false,
    }
}
pub(crate) fn ctl(
    method: &str,
    path: &str,
    body: Option<&Value>,
    secs: u64,
) -> Result<Value, String> {
    clash_ctl::call(
        Path::new(SOCKET),
        method,
        path,
        body,
        Duration::from_secs(secs),
    )
}
fn start_core() -> Result<(), String> {
    stop_core();
    let _ = fs::remove_file(SOCKET);
    let mut child = Command::new(MIHOMO)
        .args(["-d", HOME, "-f", PROFILE])
        .env("GOMEMLIMIT", "128MiB")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Cannot start the Clash core")?;
    let _ = storage::atomic_write(Path::new(PIDFILE), child.id().to_string().as_bytes());
    capture(child.stdout.take().unwrap());
    capture(child.stderr.take().unwrap());
    *CORE.lock().unwrap() = Some(Core {
        child,
        started: Instant::now(),
        version: String::new(),
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if !core_running() {
            return Err(format!("Clash core exited: {}", last_log_message()));
        }
        if iface_is_up() {
            if let Ok(v) = ctl("GET", "/version", None, 2) {
                if let Some(c) = CORE.lock().unwrap().as_mut() {
                    c.version = v["version"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .take(64)
                        .collect();
                }
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    stop_core();
    Err("Clash core did not become ready within 30 s".into())
}

// ---------- Profile and policy ----------

fn options<'a>(
    s: &'a Settings,
    managed: Option<&'a dns_doh::ManagedClashDns>,
    has_geosite: bool,
    lan_dns: Option<&'a str>,
    tailscale_dns: Option<&'a str>,
    tun_mtu: u16,
) -> Options<'a> {
    Options {
        proxy_mode: &s.proxy_mode,
        log_level: &s.log_level,
        stack: &s.stack,
        dns_mode: &s.dns_mode,
        iface: IFACE,
        controller: SOCKET,
        tun_mtu,
        managed_dns: managed.map(|m| ManagedDns {
            local_servers: &m.local_servers,
            remote_servers: &m.remote_servers,
            bootstrap_servers: &m.bootstrap_servers,
            extra_fake_ip_filter: &m.extra_fake_ip_filter,
            has_geosite,
            lan_dns,
            tailscale_dns,
        }),
    }
}
/// `<binary> -d <home> -t` against a candidate profile; the error is the core's own
/// message. The core updater checks a new binary or a new geo data set the same way.
pub(crate) fn test_profile(binary: &Path, home: &Path, path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", home)
        .env("GOMEMLIMIT", "128MiB")
        .arg("-d")
        .arg(home)
        .arg("-t")
        .arg("-f")
        .arg(path);
    let out = process_runner::output(&mut cmd, None, Duration::from_secs(90), 256 * 1024)
        .map_err(|_| "Clash profile check timed out")?;
    if out.status.success() {
        return Ok(());
    }
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    Err(format!("Clash profile rejected: {}", rejection(&text)))
}
/// Why `-t` failed: the last error the core logged (`log.Errorln`: `level=error msg="…"`)
/// or a Go panic. The "configuration file … test failed" line the core always prints
/// after the error names only the file; it, or else the last line, serves only when
/// there is neither.
fn rejection(output: &str) -> String {
    let lines = || output.lines().rev();
    let line = lines()
        .find(|l| l.contains("level=error") || l.contains("level=fatal") || l.starts_with("panic:"))
        .or_else(|| lines().find(|l| l.contains("test failed")))
        .or_else(|| lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("");
    log_message(line).chars().take(300).collect()
}
/// Last `(lan_ip, tailscale_magicdns_routed)` snapshot written into `PROFILE` while managed
/// Clash DNS is active, so the supervisor recomposes automatically on `br-lan` IP or
/// Tailscale MagicDNS route changes.
static COMPOSED_PRIVATE_DNS: Mutex<Option<(Option<String>, bool)>> = Mutex::new(None);
/// Last TUN MTU written into `PROFILE`, so the supervisor hot-reloads when switching between
/// standard 1500-MTU links and low-MTU roaming cellular links (e.g. `rmnet_data0` MTU 1280).
static COMPOSED_TUN_MTU: AtomicU16 = AtomicU16::new(clash_config::DEFAULT_TUN_MTU);

fn current_private_dns_env() -> (Option<String>, bool) {
    (dns_doh::lan_ip(), dns_doh::tailscale_magicdns_routed())
}

fn current_tun_mtu() -> u16 {
    clash_config::effective_tun_mtu(crate::egress::default_ipv4_wan_mtu())
}

struct ComposedEnv {
    private_dns: Option<(Option<String>, bool)>,
    tun_mtu: u16,
}

/// Composes `map` with the settings' options into `candidate` and checks it with
/// `<core> -t`; a rejected candidate is removed.
fn test_composed(
    core: &Path,
    home: &Path,
    candidate: &Path,
    map: &Mapping,
    s: &Settings,
) -> Result<(), String> {
    let env = dns_doh::clash_managed().then(current_private_dns_env);
    test_composed_with_env(
        core,
        home,
        candidate,
        map,
        s,
        env.as_ref(),
        current_tun_mtu(),
    )
}

fn test_composed_with_env(
    core: &Path,
    home: &Path,
    candidate: &Path,
    map: &Mapping,
    s: &Settings,
    env: Option<&(Option<String>, bool)>,
    tun_mtu: u16,
) -> Result<(), String> {
    let managed = dns_doh::managed_clash_dns();
    let has_geosite =
        Path::new(GEODATA).join("GeoSite.dat").is_file() || home.join("GeoSite.dat").is_file();
    let lan_dns = managed
        .as_ref()
        .and_then(|_| env.and_then(|(ip, _)| ip.as_deref()));
    let tailscale_dns = managed
        .as_ref()
        .and_then(|_| env.and_then(|(_, ts)| ts.then_some("100.100.100.100")));
    storage::atomic_write(
        candidate,
        clash_config::compose(
            map,
            &options(
                s,
                managed.as_ref(),
                has_geosite,
                lan_dns,
                tailscale_dns,
                tun_mtu,
            ),
        )
        .as_bytes(),
    )
    .map_err(|_| "Cannot write Clash profile")?;
    test_profile(core, home, candidate).inspect_err(|_| {
        let _ = fs::remove_file(candidate);
    })
}
fn active_text(s: &Settings) -> Result<String, String> {
    let id = s.active_subscription.ok_or("Add a subscription first")?;
    fs::read_to_string(sub_path(id, "yaml"))
        .map_err(|_| "Active subscription has not been downloaded; refresh it".into())
}
/// The active subscription's profile as downloaded, before any rewriting.
pub(crate) fn active_source() -> Result<Mapping, String> {
    clash_config::parse(&active_text(&load()?)?)
}
fn commit_composed_private_dns(env: ComposedEnv) {
    *COMPOSED_PRIVATE_DNS
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = env.private_dns;
    COMPOSED_TUN_MTU.store(env.tun_mtu, Ordering::Release);
}

/// Composes the running profile from the active subscription and checks it. With a
/// Cloudflare address picked, its rewrite goes in first; a profile the core refuses with
/// it is written without it, so the optimization can never keep Clash down.
/// Returns the managed private-DNS + TUN MTU snapshot written into `PROFILE` so callers
/// record it ONLY after `mihomo` has actually started or reloaded the new file.
fn write_profile(s: &Settings) -> Result<ComposedEnv, String> {
    let text = active_text(s)?;
    let mut map = clash_config::parse(&text)?;
    let candidate = Path::new(HOME).join(".config.candidate.yaml");
    let private_dns = dns_doh::clash_managed().then(current_private_dns_env);
    let tun_mtu = current_tun_mtu();
    if clash_cfopt::rewrite(&mut map) {
        match test_composed_with_env(
            Path::new(MIHOMO),
            Path::new(HOME),
            &candidate,
            &map,
            s,
            private_dns.as_ref(),
            tun_mtu,
        ) {
            Ok(()) => {
                fs::rename(&candidate, PROFILE)
                    .map_err(|_| "Cannot install Clash profile".to_string())?;
                return Ok(ComposedEnv {
                    private_dns,
                    tun_mtu,
                });
            }
            Err(e) => {
                clash_cfopt::rejected(&e);
                map = clash_config::parse(&text)?;
            }
        }
    }
    test_composed_with_env(
        Path::new(MIHOMO),
        Path::new(HOME),
        &candidate,
        &map,
        s,
        private_dns.as_ref(),
        tun_mtu,
    )?;
    fs::rename(&candidate, PROFILE).map_err(|_| "Cannot install Clash profile".to_string())?;
    Ok(ComposedEnv {
        private_dns,
        tun_mtu,
    })
}
fn ensure_tun_mtu(expected_mtu: u16) {
    if crate::egress::iface_mtu(IFACE) != Some(expected_mtu) {
        if let Err(e) = crate::egress::run(
            "ip",
            &[
                "link",
                "set",
                "dev",
                IFACE,
                "mtu",
                &expected_mtu.to_string(),
            ],
        ) {
            log_line(&format!(
                "openui: failed to enforce {IFACE} MTU {expected_mtu}: {e}"
            ));
        }
    }
    if EGRESS.owned() {
        let _ = egress_script(&EGRESS.mss_update_script(expected_mtu));
    }
}

fn reload_profile_locked(s: &Settings) -> Result<(), String> {
    let env = write_profile(s)?;
    let tun_mtu = env.tun_mtu;
    ctl(
        "PUT",
        "/configs?force=true",
        Some(&json!({"path":"","payload":""})),
        60,
    )?;
    commit_composed_private_dns(env);
    // If a TUN stack change or non-FlClash core recreated `ou-clash0`, restore loose
    // rp_filter and table 10421's device route immediately instead of waiting for supervisor.
    ensure_tun_ready_and_rp_filter()?;
    ensure_tun_mtu(tun_mtu);
    egress_script(&EGRESS.arm_table_killswitch())?;
    Ok(())
}
/// Rewrites the running profile from saved settings and reloads the core, as a refresh
/// of the active subscription does; for the Cloudflare optimizer.
pub(crate) fn reload_profile() -> Result<(), String> {
    let _transition = crate::transition::lock();
    let _guard = LOCK.lock().unwrap();
    let s = load()?;
    if !s.enabled || !core_running() {
        return Err("Clash is not running".into());
    }
    reload_profile_locked(&s)
}
/// Like `reload_profile`, but a no-op when Clash is off or not running (used by `dns_doh`).
pub(crate) fn reload_profile_if_running() -> Result<(), String> {
    let _transition = crate::transition::lock();
    let _guard = LOCK.lock().unwrap();
    let s = load()?;
    if !s.enabled || !core_running() {
        return Ok(());
    }
    reload_profile_locked(&s)
}
/// Checks a downloaded profile before it may replace a stored one, whether or not Clash
/// is on and the subscription active: composed with `s`'s options like `write_profile`
/// does, in a candidate of its own (downloads run without the lock). With no core
/// installed there is nothing to check with; turning Clash on needs one and checks the
/// active profile then.
fn check_download(core: &Path, home: &Path, map: &Mapping, s: &Settings) -> Result<(), String> {
    if !core.exists() {
        return Ok(());
    }
    let n = SCRATCH.fetch_add(1, Ordering::Relaxed);
    let candidate = home.join(format!(".download-{n}.yaml"));
    test_composed(core, home, &candidate, map, s)?;
    let _ = fs::remove_file(&candidate);
    Ok(())
}
fn prerequisites() -> Result<(), String> {
    if !Path::new(MIHOMO).exists() {
        return Err("Clash core missing: install /data/bin/mihomo".into());
    }
    if !Path::new("/dev/net/tun").exists() {
        return Err("Kernel TUN support is unavailable".into());
    }
    Ok(())
}
/// Brings the core up on the settings' profile without touching the LAN policy.
fn prepare(s: &Settings) -> Result<(), String> {
    validate(s)?;
    prerequisites()?;
    ensure_dirs()?;
    let env = write_profile(s)?;
    let tun_mtu = env.tun_mtu;
    EGRESS.claim()?;
    if core_running() {
        ctl(
            "PUT",
            "/configs?force=true",
            Some(&json!({"path":"","payload":""})),
            60,
        )?;
    } else {
        start_core()?;
    }
    commit_composed_private_dns(env);
    // A stack change recreates the device; wait for it before routing to it.
    ensure_tun_ready_and_rp_filter()?;
    ensure_tun_mtu(tun_mtu);
    Ok(())
}
fn egress_script(text: &str) -> Result<(), String> {
    *HEALTH.lock().unwrap() = None;
    EGRESS.script(text)
}
fn policy_healthy(max_age: Duration) -> bool {
    if let Some((at, ok)) = *HEALTH.lock().unwrap() {
        if at.elapsed() < max_age {
            return ok;
        }
    }
    let ok = EGRESS.healthy() && rp_filter_loose();
    *HEALTH.lock().unwrap() = Some((Instant::now(), ok));
    ok
}
fn policy(s: &Settings) -> String {
    let mtu =
        crate::egress::iface_mtu(IFACE).unwrap_or_else(|| COMPOSED_TUN_MTU.load(Ordering::Acquire));
    EGRESS.cleanup_policy()
        + &EGRESS.policy_with_dns_mtu(
            &s.mode,
            &s.macs,
            crate::egress::DnsTarget::Dnat(DNS),
            Some(mtu),
        )
}
/// Firewall-only repair script: keeps `table 10421` and `ip rule 10421` armed while
/// replacing hooks/chains and idempotently ensuring table routes stay in place.
fn repair_policy_script(s: &Settings) -> String {
    let mtu =
        crate::egress::iface_mtu(IFACE).unwrap_or_else(|| COMPOSED_TUN_MTU.load(Ordering::Acquire));
    EGRESS.cleanup_firewall_only()
        + &EGRESS.policy_with_dns_mtu(
            &s.mode,
            &s.macs,
            crate::egress::DnsTarget::Dnat(DNS),
            Some(mtu),
        )
}
fn apply(s: &Settings) -> Result<(), String> {
    if !s.enabled {
        stop_core();
        if EGRESS.owned() {
            egress_script(&EGRESS.cleanup())?;
        }
        return Ok(());
    }
    crate::tailscale::require_native_allowed()?;
    prepare(s)?;
    egress_script(&policy(s))
}
/// prepare → hold → policy → release: brings the core up on `s` (a running one reloads
/// its profile) and reinstalls the policy, recording the outcome for the status. The
/// supervisor's recovery; the core updater stops the core first so a replaced binary or
/// geo data takes effect. The caller holds the lock.
pub(crate) fn restart_locked(s: &Settings) -> Result<(), String> {
    crate::tailscale::require_native_allowed()?;
    let result = prepare(s).and_then(|_| {
        let held = EGRESS.held();
        if let Err(e) = egress_script(&EGRESS.hold()) {
            if !held {
                let _ = egress_script(&EGRESS.release());
            }
            return Err(e);
        }
        egress_script(&policy(s)).and_then(|_| egress_script(&EGRESS.release()))
    });
    *ERROR.lock().unwrap() = result.as_ref().err().cloned();
    result
}
/// Repairs drifted firewall chains/routes in place without running `mihomo -t`, touching
/// the live core, or resetting active connections. Preserves fail-closed `OUCL_HOLD` if
/// re-applying policy fails mid-way after cleanup. The caller holds the lock.
fn repair_policy_locked(s: &Settings) -> Result<(), String> {
    crate::tailscale::require_native_allowed()?;
    ensure_tun_ready_and_rp_filter()?;
    let held = EGRESS.held();
    if let Err(e) = egress_script(&EGRESS.hold()) {
        if !held {
            let _ = egress_script(&EGRESS.release());
        }
        *ERROR.lock().unwrap() = Some(e.clone());
        return Err(e);
    }
    let result =
        egress_script(&repair_policy_script(s)).and_then(|_| egress_script(&EGRESS.release()));
    *ERROR.lock().unwrap() = result.as_ref().err().cloned();
    result
}
/// The Clash lock, for the core updater. Lock order: WireGuard before Clash.
pub(crate) fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap()
}
/// Saved settings when Clash is on, also while its core is down between a crash and the
/// supervisor's retry: what a replaced core or geo data set must be started on. The
/// caller holds the lock.
pub(crate) fn enabled_settings() -> Option<Settings> {
    load().ok().filter(|s| s.enabled)
}
fn active_changed(old: &Settings, next: &Settings) -> bool {
    old.enabled != next.enabled
        || old.mode != next.mode
        || old.macs != next.macs
        || old.active_subscription != next.active_subscription
        || old.stack != next.stack
        || old.dns_mode != next.dns_mode
}

// ---------- WireGuard exclusivity ----------

/// Caller holds transition then WireGuard lock. Persist off only after cleanup.
pub(crate) fn disable_for_tailscale() -> Result<(), String> {
    let _guard = LOCK.lock().unwrap();
    let mut s = load()?;
    let changed = s.enabled;
    s.enabled = false;
    apply(&s)?;
    egress_script(&EGRESS.release())?;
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
/// Whether Clash is saved as on. Read without the lock (atomic file replacement).
pub(crate) fn stored_enabled() -> bool {
    load().is_ok_and(|s| s.enabled)
}
/// Saved proxy mode (`rule`, `global`, `direct`). Read without the lock.
pub(crate) fn stored_proxy_mode() -> String {
    load()
        .map(|s| s.proxy_mode)
        .unwrap_or_else(|_| "rule".into())
}
/// Saved state and readiness for the backend selector, read like `stored_enabled`.
pub(crate) fn summary() -> Result<Value, String> {
    let s = load()?;
    let active = s
        .active_subscription
        .and_then(|id| s.subscriptions.iter().find(|p| p.id == id));
    let reason = if !Path::new(MIHOMO).exists() {
        Some("Clash core missing: install /data/bin/mihomo")
    } else if !Path::new("/dev/net/tun").exists() {
        Some("Kernel TUN support is unavailable")
    } else if active.is_none() {
        Some("Add a subscription first")
    } else if active.is_some_and(|p| !sub_path(p.id, "yaml").exists()) {
        Some("Active subscription has not been downloaded; refresh it")
    } else {
        None
    };
    Ok(
        json!({"enabled": s.enabled, "revision": s.revision, "ready": reason.is_none(),
        "reason": reason, "running": core_running(), "error": ERROR.lock().unwrap().clone()}),
    )
}
/// Saved on/off, routing mode and device list, read like `stored_enabled`.
pub(crate) fn stored_routing() -> Option<(bool, String, Vec<String>)> {
    load().ok().map(|s| (s.enabled, s.mode, s.macs))
}
/// Turns Clash off for a switch to WireGuard. The caller holds the WireGuard lock and
/// its transition guard; `resume` restores Clash if that switch fails.
pub(crate) fn suspend() -> Result<Option<Suspended>, String> {
    let _guard = LOCK.lock().unwrap();
    let old = load()?;
    if !old.enabled {
        return Ok(None);
    }
    let mut next = old.clone();
    next.enabled = false;
    next.revision = old.revision.saturating_add(1);
    apply(&next)?;
    if let Err(e) = persist(&next) {
        let _ = apply(&old);
        return Err(e);
    }
    Ok(Some(Suspended(old)))
}
pub(crate) fn resume(saved: Suspended) -> Result<(), String> {
    let _guard = LOCK.lock().unwrap();
    let mut s = saved.0;
    let current = load()?;
    s.revision = current.revision.saturating_add(1);
    if let Err(e) = apply(&s).and_then(|_| persist(&s)) {
        // Leave nothing half-started: the saved state stays off.
        let _ = apply(&current);
        return Err(e);
    }
    Ok(())
}

// ---------- API ----------

fn subscription_status(s: &Settings) -> Value {
    json!(s
        .subscriptions
        .iter()
        .map(|p| {
            let m = meta(p.id);
            json!({"id":p.id,"name":p.name,"url":clash_sub::mask(&p.url),"user_agent":p.user_agent,
                "interval_hours":p.interval_hours,"via_proxy":p.via_proxy,"updated_at":m.updated_at,
                "usage":m.usage,"proxies":m.proxies,"groups":m.groups,"rules":m.rules,"providers":m.providers,
                "error":m.error,"downloaded":sub_path(p.id, "yaml").exists()})
        })
        .collect::<Vec<_>>())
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
fn response(s: &Settings) -> Value {
    let running = core_running();
    let (pid, uptime, version) = CORE
        .lock()
        .unwrap()
        .as_ref()
        .map(|c| {
            (
                c.child.id(),
                c.started.elapsed().as_secs(),
                c.version.clone(),
            )
        })
        .unwrap_or_default();
    let interface = iface_is_up();
    let healthy = !s.enabled || (running && policy_healthy(Duration::from_secs(10)));
    let error = ERROR.lock().unwrap().clone().or_else(|| {
        (!healthy).then(|| "Clash policy is incomplete; automatic recovery is pending".into())
    });
    json!({"revision":s.revision,"enabled":s.enabled,"mode":s.mode,"macs":s.macs,
        "proxy_mode":s.proxy_mode,"log_level":s.log_level,"stack":s.stack,"dns_mode":s.dns_mode,
        "subscriptions":subscription_status(s),"active_subscription":s.active_subscription,
        "max_subscriptions":MAX_SUBSCRIPTIONS,"core_installed":Path::new(MIHOMO).exists(),"geodata":geodata_installed(),
        "tun_supported":Path::new("/dev/net/tun").exists(),"running":running,"pid":running.then_some(pid),
        "uptime":uptime,"version":version,"memory_kib":if running { rss_kib(pid) } else { 0 },
        "interface_up":interface,"connected":s.enabled && healthy && interface,"error":error,
        "wireguard_enabled":wireguard::stored_enabled(),"ipv6_policy":"blocked_for_proxy_devices"})
}
fn reply(result: Result<Value, String>) -> (u16, Value) {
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
pub fn get() -> (u16, Value) {
    match load() {
        Ok(s) => (200, json!({"ok":true,"data":response(&s)})),
        Err(e) => (500, json!({"ok":false,"error":e})),
    }
}

/// Downloads a profile and checks it with the core, composed with `s`'s options; stores
/// nothing. Adding a subscription, a URL change and manual and automatic refreshes all
/// get their profile here, before taking any lock: both steps can take a while.
fn download(url: &str, user_agent: &str, via_proxy: bool, s: &Settings) -> Result<Fetched, String> {
    ensure_dirs()?;
    let proxy = (via_proxy && core_running()).then_some(PROXY);
    let scratch = Path::new(DIR).join(format!(
        ".headers-{}",
        SCRATCH.fetch_add(1, Ordering::Relaxed)
    ));
    let d = clash_sub::fetch(url, user_agent, proxy, &scratch)?;
    let map = clash_config::parse(&d.body)?;
    check_download(Path::new(MIHOMO), Path::new(HOME), &map, s)?;
    let summary = clash_config::summary(&map);
    Ok(Fetched {
        body: d.body,
        name: d.name,
        interval_hours: d.interval_hours,
        meta: Meta {
            updated_at: now(),
            attempted_at: 0,
            usage: d.usage,
            proxies: summary.proxies,
            groups: summary.groups,
            rules: summary.rules,
            providers: summary.providers,
            error: None,
        },
    })
}
fn store(id: u64, f: &Fetched) -> Result<(), String> {
    storage::atomic_write(&sub_path(id, "yaml"), f.body.as_bytes())
        .map_err(|_| "Cannot save subscription profile")?;
    save_meta(id, &f.meta);
    Ok(())
}

/// Hold → [WireGuard off] → apply → persist → release; rolls back on any failure and
/// keeps the guard when the previous state cannot be restored (the supervisor clears
/// it later). `undo` puts back subscription files the change wrote, before the rollback
/// rebuilds the previous profile from them.
fn transact(
    old: &Settings,
    next: &Settings,
    takeover: bool,
    undo: &dyn Fn(),
) -> Result<(), String> {
    // Before the hold: the hold's own chains carry our prefix and would fail the claim.
    if next.enabled {
        EGRESS.claim()?;
    }
    // A hold that fails partway is lifted again (nothing else has changed yet) instead of
    // blocking the LAN until the supervisor's next check; a guard that was already in
    // place is not ours to lift: a failed switch kept it for the supervisor.
    let held = EGRESS.held();
    if let Err(e) = egress_script(&EGRESS.hold()) {
        if !held {
            let _ = egress_script(&EGRESS.release());
        }
        return Err(e);
    }
    let mut suspended = None;
    let result = (|| {
        if takeover {
            suspended = wireguard::suspend()?;
        }
        apply(next)?;
        persist(next)
    })();
    if let Err(error) = result {
        undo();
        if apply(old).is_err() {
            return Err(format!("{error}; previous policy could not be restored"));
        }
        // If WireGuard cannot come back, both are saved as off; the guard must still go.
        let resumed = suspended.take().map_or(Ok(()), wireguard::resume);
        egress_script(&EGRESS.release()).map_err(|e| {
            format!(
                "{error}; previous policy restored but transition guard could not be released: {e}"
            )
        })?;
        return Err(match resumed {
            Ok(()) => error,
            Err(e) => format!("{error}; WireGuard could not be restored: {e}"),
        });
    }
    egress_script(&EGRESS.release())
}

pub fn update(body: &[u8]) -> (u16, Value) {
    let _transition = crate::transition::lock();
    update_locked(body)
}
/// Caller holds the global transition lock, never either backend lock.
pub(crate) fn update_locked(body: &[u8]) -> (u16, Value) {
    reply((|| -> Result<Value, String> {
        let u: Update = serde_json::from_slice(body).map_err(|_| "Invalid Clash request")?;
        let current = load()?;
        precheck(&current, &u)?;
        // The download (up to 30 s) and the core's check of the profile, composed with the
        // saved options, run before any lock is taken.
        let fetched = match &u.subscription {
            Some(SubscriptionAction::Add {
                url,
                user_agent,
                via_proxy,
                ..
            }) => {
                let ua = user_agent
                    .as_deref()
                    .unwrap_or(clash_sub::DEFAULT_USER_AGENT);
                Some(download(url, ua, via_proxy.unwrap_or(false), &current)?)
            }
            Some(SubscriptionAction::Edit {
                id,
                url: Some(url),
                user_agent,
                via_proxy,
                ..
            }) => {
                let p = current
                    .subscriptions
                    .iter()
                    .find(|p| p.id == *id)
                    .ok_or("Subscription not found")?;
                if &p.url == url {
                    None
                } else {
                    let ua = user_agent.as_deref().unwrap_or(&p.user_agent);
                    Some(download(
                        url,
                        ua,
                        via_proxy.unwrap_or(p.via_proxy),
                        &current,
                    )?)
                }
            }
            _ => None,
        };
        let takeover = u.takeover == Some(true);
        // Lock order: WireGuard before Clash, everywhere both are needed.
        let _wg = wireguard::lock();
        let _guard = LOCK.lock().unwrap();
        let old = load()?;
        let (next, written) = edited(&old, u, fetched.as_ref())?;
        if next.enabled {
            crate::tailscale::make_room()?;
        }
        let wg_on = next.enabled && wireguard::stored_enabled();
        if wg_on && !takeover {
            return Err("WireGuard is on; turn it off or confirm switching to Clash".into());
        }
        ensure_dirs()?;
        let previous = written.map(|id| (fs::read(sub_path(id, "yaml")).ok(), meta(id)));
        if let (Some(id), Some(f)) = (written, &fetched) {
            store(id, f)?;
        }
        let undo = || {
            if let (Some(id), Some((bytes, m))) = (written, &previous) {
                match bytes {
                    Some(bytes) => {
                        let _ = storage::atomic_write(&sub_path(id, "yaml"), bytes);
                        save_meta(id, m);
                    }
                    None => {
                        let _ = fs::remove_file(sub_path(id, "yaml"));
                        let _ = fs::remove_file(sub_path(id, "json"));
                    }
                }
            }
        };
        let profile_changed = written.is_some() && written == next.active_subscription;
        let result = if !next.enabled && !old.enabled {
            persist(&next)
        } else if active_changed(&old, &next) || profile_changed {
            transact(&old, &next, wg_on, &undo)
        } else if old.proxy_mode != next.proxy_mode && dns_doh::clash_managed() {
            // Managed DoH changes the generated `dns:` block per mode (Rule / Global / Direct),
            // so hot-reload the full composed profile instead of a mode-only PATCH.
            match reload_profile_locked(&next) {
                Ok(()) => persist(&next),
                Err(e) => {
                    let _ = write_profile(&old);
                    Err(e)
                }
            }
        } else if old.proxy_mode != next.proxy_mode || old.log_level != next.log_level {
            // Runtime-only: patch the live core, then keep the profile consistent for restarts.
            // Roll back the live PATCH and on-disk profile if writing or persisting fails.
            ctl(
                "PATCH",
                "/configs",
                Some(&json!({"mode":next.proxy_mode,"log-level":next.log_level})),
                10,
            )
            .and_then(|_| {
                let res = write_profile(&next).and_then(|_| persist(&next));
                if res.is_err() {
                    let _ = ctl(
                        "PATCH",
                        "/configs",
                        Some(&json!({"mode":old.proxy_mode,"log-level":old.log_level})),
                        10,
                    );
                    let _ = write_profile(&old);
                }
                res
            })
        } else {
            persist(&next)
        };
        if let Err(e) = result {
            undo();
            *ERROR.lock().unwrap() = Some(e.clone());
            return Err(e);
        }
        for p in &old.subscriptions {
            if !next.subscriptions.iter().any(|n| n.id == p.id) {
                let _ = fs::remove_file(sub_path(p.id, "yaml"));
                let _ = fs::remove_file(sub_path(p.id, "json"));
            }
        }
        *ERROR.lock().unwrap() = None;
        Ok(response(&next))
    })())
}

/// Downloads a subscription again; reloads the core when it is the active profile. A
/// download that fails or that the core rejects leaves the stored profile and its details
/// as they were and records the error.
fn refresh_subscription(id: u64) -> Result<(), String> {
    let s = load()?;
    let p = s
        .subscriptions
        .iter()
        .find(|p| p.id == id)
        .ok_or("Subscription not found")?
        .clone();
    let fetched = match download(&p.url, &p.user_agent, p.via_proxy, &s) {
        Ok(f) => f,
        Err(e) => {
            let mut m = meta(id);
            m.error = Some(e.clone());
            m.attempted_at = now();
            save_meta(id, &m);
            return Err(e);
        }
    };
    let _transition = crate::transition::lock();
    let _guard = LOCK.lock().unwrap();
    let s = load()?;
    if !s.subscriptions.iter().any(|q| q.id == id && q.url == p.url) {
        return Err("Subscription changed during the download; try again".into());
    }
    let previous = fs::read(sub_path(id, "yaml")).ok();
    let previous_meta = meta(id);
    store(id, &fetched)?;
    if s.enabled && s.active_subscription == Some(id) && core_running() {
        if let Err(e) = reload_profile_locked(&s) {
            // The core keeps its running config; put the files it restarts from back too.
            if let Some(bytes) = previous {
                let _ = storage::atomic_write(&sub_path(id, "yaml"), &bytes);
                let _ = write_profile(&s);
            }
            let mut m = previous_meta;
            m.error = Some(e.clone());
            m.attempted_at = now();
            save_meta(id, &m);
            return Err(e);
        }
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdRequest {
    id: u64,
}
pub fn refresh(body: &[u8]) -> (u16, Value) {
    reply((|| {
        let r: IdRequest = serde_json::from_slice(body).map_err(|_| "Invalid request")?;
        refresh_subscription(r.id)?;
        Ok(response(&load()?))
    })())
}

fn running_or_err() -> Result<(), String> {
    if core_running() {
        Ok(())
    } else {
        Err("Clash is not running".into())
    }
}
/// Groups in profile order (the GLOBAL group lists them first), with each member's
/// type and latest delay.
fn proxies_view(raw: &Value) -> Value {
    let Some(all) = raw["proxies"].as_object() else {
        return json!({"groups":[],"nodes":{}});
    };
    let order: Vec<&str> = all
        .get("GLOBAL")
        .and_then(|g| g["all"].as_array())
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut groups: Vec<(&String, &Value)> =
        all.iter().filter(|(_, v)| v["all"].is_array()).collect();
    groups.sort_by_key(|(name, _)| order.iter().position(|o| o == name).unwrap_or(usize::MAX));
    let delay = |v: &Value| {
        v["history"]
            .as_array()
            .and_then(|h| h.last())
            .and_then(|h| h["delay"].as_u64())
    };
    let nodes: serde_json::Map<String, Value> = all
        .iter()
        .map(|(name, v)| {
            (
                name.clone(),
                json!({"type":v["type"],"delay":delay(v),"udp":v["udp"],"alive":v["alive"]}),
            )
        })
        .collect();
    json!({
        "groups": groups.iter().map(|(name, v)| json!({"name":name,"type":v["type"],"now":v["now"],
            "all":v["all"],"hidden":v["hidden"].as_bool().unwrap_or(false),
            "selectable":v["type"]=="Selector"})).collect::<Vec<_>>(),
        "nodes": nodes,
    })
}
pub fn proxies() -> (u16, Value) {
    reply(running_or_err().and_then(|_| Ok(proxies_view(&ctl("GET", "/proxies", None, 10)?))))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Select {
    group: String,
    name: String,
}
pub fn select(body: &[u8]) -> (u16, Value) {
    reply((|| {
        let r: Select = serde_json::from_slice(body).map_err(|_| "Invalid request")?;
        running_or_err()?;
        ctl(
            "PUT",
            &format!("/proxies/{}", clash_ctl::segment(&r.group)),
            Some(&json!({"name":r.name})),
            10,
        )?;
        Ok(proxies_view(&ctl("GET", "/proxies", None, 10)?))
    })())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DelayRequest {
    name: String,
    /// Test every member of a group instead of one node.
    group: Option<bool>,
    timeout_ms: Option<u32>,
}
pub fn delay(body: &[u8]) -> (u16, Value) {
    reply((|| {
        let r: DelayRequest = serde_json::from_slice(body).map_err(|_| "Invalid request")?;
        running_or_err()?;
        let timeout = r.timeout_ms.unwrap_or(5000).clamp(1000, 10000);
        let kind = if r.group == Some(true) {
            "group"
        } else {
            "proxies"
        };
        let url: String = DELAY_URL
            .bytes()
            .map(|b| match b {
                b':' => "%3A".into(),
                b'/' => "%2F".into(),
                _ => (b as char).to_string(),
            })
            .collect();
        ctl(
            "GET",
            &format!(
                "/{kind}/{}/delay?url={url}&timeout={timeout}",
                clash_ctl::segment(&r.name)
            ),
            None,
            u64::from(timeout / 1000) + 10,
        )
    })())
}
pub fn connections() -> (u16, Value) {
    reply(running_or_err().and_then(|_| {
        let raw = ctl("GET", "/connections", None, 10)?;
        let list: Vec<Value> = raw["connections"]
            .as_array()
            .map(|a| {
                a.iter()
                    .take(500)
                    .map(|c| {
                        let m = &c["metadata"];
                        json!({"id":c["id"],"network":m["network"],"source":m["sourceIP"],
                        "host":m["host"],"destination":m["destinationIP"],"port":m["destinationPort"],
                        "sniff_host":m["sniffHost"],"rule":c["rule"],"rule_payload":c["rulePayload"],
                        "chains":c["chains"],"upload":c["upload"],"download":c["download"],"start":c["start"]})
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(json!({"upload_total":raw["uploadTotal"],"download_total":raw["downloadTotal"],
            "memory":raw["memory"],"connections":list}))
    }))
}
pub fn close_connections() -> (u16, Value) {
    reply(running_or_err().and_then(|_| {
        ctl("DELETE", "/connections", None, 10)?;
        Ok(json!({}))
    }))
}
pub fn logs() -> (u16, Value) {
    let lines: Vec<String> = LOGS.lock().unwrap().iter().cloned().collect();
    (200, json!({"ok":true,"data":{"lines":lines}}))
}

// ---------- Supervision ----------

/// Consecutive 5 s supervisor ticks a managed private-DNS env drift (e.g. Tailscale
/// MagicDNS route flap) must persist before triggering a full Clash profile reload.
const PRIVATE_DNS_DEBOUNCE_TICKS: u32 = 3;

#[derive(Default)]
struct PrivateDnsDebounce {
    pending: Option<Option<(Option<String>, bool)>>,
    streak: u32,
}

impl PrivateDnsDebounce {
    fn reset(&mut self) {
        self.pending = None;
        self.streak = 0;
    }

    /// Returns `true` when `desired != applied` should trigger a profile reload.
    /// Mode toggles (`None <-> Some`) fire immediately; steady-state env changes
    /// (`Some(a) -> Some(b)`, such as a Tailscale route flap) require `min_ticks`
    /// consecutive matching observations so transient blips never kick live connections.
    fn should_reload(
        &mut self,
        desired: &Option<(Option<String>, bool)>,
        applied: &Option<(Option<String>, bool)>,
        min_ticks: u32,
    ) -> bool {
        if desired == applied {
            self.reset();
            return false;
        }
        if desired.is_none() || applied.is_none() {
            self.reset();
            return true;
        }
        if self.pending.as_ref() == Some(desired) {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.pending = Some(desired.clone());
            self.streak = 1;
        }
        if self.streak >= min_ticks.max(1) {
            self.reset();
            true
        } else {
            false
        }
    }
}

/// Keeps an enabled core and its policy alive, retries with backoff, and refreshes
/// subscriptions on their intervals. Never takes the WireGuard lock.
pub fn start() {
    std::thread::spawn(|| {
        let mut tick: u64 = 0;
        let mut retry_at = Instant::now();
        let mut policy_retry_at = Instant::now();
        let mut dns_retry_at = Instant::now();
        let mut mtu_retry_at = Instant::now();
        let mut backoff = Duration::from_secs(5);
        let mut private_dns_debounce = PrivateDnsDebounce::default();
        let mut egress_tracker = crate::egress::EgressChangeTracker::default();
        let mut seen_clock_step = CLOCK_STEP_EPOCH.load(Ordering::Acquire);
        loop {
            let first = tick == 0;
            let mut active_running = false;
            {
                let _transition = crate::transition::lock();
                let _guard = LOCK.lock().unwrap();
                if let Ok(s) = load() {
                    if !crate::tailscale::native_allowed() {
                        stop_core();
                        private_dns_debounce.reset();
                    } else if s.enabled && wireguard::stored_enabled() {
                        stop_core();
                        private_dns_debounce.reset();
                        *ERROR.lock().unwrap() = Some(
                            "WireGuard is also on; Clash stays off until one is turned off".into(),
                        );
                    } else if s.enabled {
                        let running = core_running();
                        let iface_up = iface_is_up();
                        if (first || !running || !iface_up) && Instant::now() >= retry_at {
                            if !first && !running {
                                log_line(&format!(
                                    "openui: core stopped ({}); restarting",
                                    last_log_message()
                                ));
                            }
                            if restart_locked(&s).is_ok() {
                                backoff = Duration::from_secs(5);
                                policy_retry_at = Instant::now();
                                active_running = true;
                            } else {
                                retry_at = Instant::now() + backoff;
                                backoff = (backoff * 2).min(Duration::from_secs(300));
                            }
                        } else if running && iface_up {
                            active_running = true;
                            // Check firewall/routing policy every 10 s; repair chains in place
                            // without invoking `mihomo -t` or dropping live connections.
                            if tick.is_multiple_of(2)
                                && Instant::now() >= policy_retry_at
                                && !policy_healthy(Duration::ZERO)
                            {
                                match repair_policy_locked(&s) {
                                    Ok(()) => {
                                        log_line(
                                            "openui: firewall policy drifted; repaired in place",
                                        );
                                        policy_retry_at = Instant::now();
                                    }
                                    Err(e) => {
                                        log_line(&format!("openui: policy repair failed: {e}"));
                                        policy_retry_at = Instant::now() + Duration::from_secs(5);
                                    }
                                }
                            } else {
                                // Automatically recompose & hot-reload when managed Clash DNS env
                                // (`br-lan` IP or Tailscale MagicDNS route) drifts OR when a prior
                                // `managed <-> profile` reload failed transiently. Debounce env
                                // drift for 15 s so brief Tailscale route flaps do not reset flows.
                                let desired =
                                    dns_doh::clash_managed().then(current_private_dns_env);
                                let applied = COMPOSED_PRIVATE_DNS
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clone();
                                if Instant::now() >= dns_retry_at
                                    && private_dns_debounce.should_reload(
                                        &desired,
                                        &applied,
                                        PRIVATE_DNS_DEBOUNCE_TICKS,
                                    )
                                {
                                    if let Err(e) = reload_profile_locked(&s) {
                                        log_line(&format!(
                                            "openui: managed DNS env reload failed: {e}"
                                        ));
                                        dns_retry_at = Instant::now() + Duration::from_secs(15);
                                    }
                                }
                            }
                        }
                    } else {
                        private_dns_debounce.reset();
                        if (first && EGRESS.owned()) || (tick.is_multiple_of(6) && EGRESS.held()) {
                            // A guard seen under the lock was left by a failed switch; with
                            // Clash saved as off, it would otherwise block the LAN for good.
                            if let Err(e) = apply(&s).and_then(|_| egress_script(&EGRESS.release()))
                            {
                                *ERROR.lock().unwrap() = Some(e);
                            }
                        }
                    }
                }
            }
            // Unlocked: detect WAN IP / default-route / Wi-Fi-relay transitions or large
            // system clock steps without ever blocking `transition::lock()`.
            if active_running {
                let cur_clock_step = CLOCK_STEP_EPOCH.load(Ordering::Acquire);
                if cur_clock_step != seen_clock_step {
                    seen_clock_step = cur_clock_step;
                    let _ = reload_profile_if_running();
                    let _ = ctl("DELETE", "/connections", None, 4);
                    log_line("openui: system clock stepped; reloaded Clash NTP offset");
                }
                let route = crate::egress::default_ipv4_route();
                let wan_mtu = route
                    .as_ref()
                    .and_then(|r| crate::egress::iface_mtu(&r.dev));
                let epoch = crate::egress::uplink_epoch();
                if egress_tracker.observe(route, epoch, Instant::now(), Duration::from_secs(5)) {
                    match ctl("DELETE", "/connections", None, 4) {
                        Ok(_) => {
                            log_line("openui: egress changed; cleared stale Clash connections")
                        }
                        Err(e) => log_line(&format!(
                            "openui: egress changed; failed to clear stale connections: {e}"
                        )),
                    }
                }
                if let Some(wm) = wan_mtu {
                    let desired_mtu = clash_config::effective_tun_mtu(Some(wm));
                    if desired_mtu != COMPOSED_TUN_MTU.load(Ordering::Acquire)
                        && Instant::now() >= mtu_retry_at
                    {
                        match reload_profile_if_running() {
                            Ok(()) => log_line(&format!(
                                "openui: WAN MTU {wm}; updated Clash TUN MTU to {desired_mtu}"
                            )),
                            Err(e) => {
                                log_line(&format!("openui: TUN MTU reload failed: {e}"));
                                mtu_retry_at = Instant::now() + Duration::from_secs(30);
                            }
                        }
                    }
                }
            } else {
                egress_tracker = crate::egress::EgressChangeTracker::default();
            }
            // Every 5 minutes, refresh subscriptions that are due in a single-flight background
            // thread so slow downloads never stall the 5 s Clash health/egress supervisor.
            if tick % 60 == 30 && !AUTO_REFRESHING.swap(true, Ordering::AcqRel) {
                std::thread::spawn(|| {
                    struct Reset;
                    impl Drop for Reset {
                        fn drop(&mut self) {
                            AUTO_REFRESHING.store(false, Ordering::Release);
                        }
                    }
                    let _reset = Reset;
                    if let Ok(s) = load() {
                        for p in s.subscriptions.iter().filter(|p| p.interval_hours > 0) {
                            let m = meta(p.id);
                            let due = m.updated_at + u64::from(p.interval_hours) * 3600;
                            // After a failure, wait an hour instead of retrying every pass.
                            let retry = m.error.is_some() && now() < m.attempted_at + 3600;
                            if now() >= due && !retry {
                                if let Err(e) = refresh_subscription(p.id) {
                                    log_line(&format!(
                                        "openui: subscription {} refresh failed: {e}",
                                        p.id
                                    ));
                                }
                            }
                        }
                    }
                });
            }
            tick = tick.wrapping_add(1);
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fetched() -> Fetched {
        Fetched {
            body: "proxies: [{name: A, type: socks5, server: 192.0.2.1, port: 1080}]".into(),
            name: Some("Provider".into()),
            interval_hours: Some(12),
            meta: Meta::default(),
        }
    }
    fn change(
        s: &Settings,
        v: Value,
        f: Option<&Fetched>,
    ) -> Result<(Settings, Option<u64>), String> {
        let mut v = v;
        v["expected_revision"] = json!(s.revision);
        edited(s, serde_json::from_value(v).unwrap(), f)
    }
    fn with_subscription() -> Settings {
        change(
            &Settings::default(),
            json!({"subscription":{"action":"add","url":"https://sub.example.com/api?token=SECRET"}}),
            Some(&fetched()),
        )
        .unwrap()
        .0
    }
    #[test]
    fn precheck_rejects_doomed_downloads_before_they_start() {
        let s = with_subscription();
        let u = |v: Value| serde_json::from_value::<Update>(v).unwrap();
        let add = |name: &str| json!({"expected_revision":s.revision,"subscription":{"action":"add","url":"https://b.example/x","name":name}});
        assert!(precheck(&s, &u(json!({"expected_revision":0,"subscription":{"action":"add","url":"https://b.example/x"}}))).unwrap_err().starts_with("Configuration changed;"));
        assert!(precheck(&s, &u(add(" provider ")))
            .unwrap_err()
            .contains("already exists"));
        assert!(precheck(&s, &u(add("Other"))).is_ok());
        let id = s.subscriptions[0].id;
        let rename = json!({"expected_revision":s.revision,"subscription":{"action":"edit","id":id,"name":"Provider"}});
        assert!(precheck(&s, &u(rename)).is_ok());
        let mut full = s.clone();
        for i in 2..=MAX_SUBSCRIPTIONS as u64 {
            let mut p = full.subscriptions[0].clone();
            p.id = i;
            p.name = format!("S{i}");
            full.subscriptions.push(p);
        }
        let v = json!({"expected_revision":full.revision,"subscription":{"action":"add","url":"https://b.example/x"}});
        assert!(precheck(&full, &u(v)).unwrap_err().contains("maximum of 5"));
    }
    #[test]
    fn policy_cleanup_keeps_the_core_device() {
        assert!(EGRESS.cleanup().contains(&format!("ip link del {IFACE}")));
        assert!(!EGRESS.cleanup_policy().contains("ip link del"));
        assert!(policy(&with_subscription()).contains("ip -4 route flush table 10421"));
    }
    #[test]
    fn add_uses_provider_name_interval_and_becomes_active() {
        let s = with_subscription();
        assert_eq!(s.revision, 1);
        assert_eq!(s.active_subscription, Some(1));
        let p = &s.subscriptions[0];
        assert_eq!(
            (p.name.as_str(), p.interval_hours, p.user_agent.as_str()),
            ("Provider", 12, "clash.meta")
        );
        // Same provider name again gets a distinct name; the first stays active.
        let (s2, written) = change(
            &s,
            json!({"subscription":{"action":"add","url":"https://b.example.com/x"}}),
            Some(&fetched()),
        )
        .unwrap();
        assert_eq!(written, Some(2));
        assert_eq!(s2.subscriptions[1].name, "Provider (2)");
        assert_eq!(s2.active_subscription, Some(1));
    }
    #[test]
    fn limits_and_validation() {
        assert!(change(&Settings::default(), json!({"enabled":true}), None)
            .unwrap_err()
            .contains("subscription first"));
        assert!(change(
            &Settings::default(),
            json!({"subscription":{"action":"add","url":"https://x/"}}),
            None
        )
        .is_err());
        let mut s = with_subscription();
        for i in 0..4 {
            s = change(&s, json!({"subscription":{"action":"add","name":format!("n{i}"),"url":"https://x.example/"}}), Some(&fetched())).unwrap().0;
        }
        assert!(change(
            &s,
            json!({"subscription":{"action":"add","url":"https://x.example/"}}),
            Some(&fetched())
        )
        .unwrap_err()
        .contains("maximum of 5"));
        for bad in [
            json!({"proxy_mode":"script"}),
            json!({"stack":"lwip"}),
            json!({"dns_mode":"normal"}),
            json!({"mode":"none"}),
            json!({"macs":["01:00:5e:00:00:01"]}),
            json!({"subscription":{"action":"edit","id":1,"interval_hours":721}}),
            json!({"subscription":{"action":"edit","id":1,"name":"n0"}}),
        ] {
            assert!(change(&s, bad.clone(), None).is_err(), "{bad}");
        }
        let stale = json!({"expected_revision": s.revision + 1, "enabled": false});
        assert!(edited(&s, serde_json::from_value(stale).unwrap(), None)
            .unwrap_err()
            .starts_with("Configuration changed;"));
    }
    #[test]
    fn active_subscription_cannot_be_deleted_while_on() {
        let (on, _) = change(&with_subscription(), json!({"enabled":true}), None).unwrap();
        assert!(change(
            &on,
            json!({"subscription":{"action":"delete","id":1}}),
            None
        )
        .is_err());
        let (off, _) = change(&on, json!({"enabled":false}), None).unwrap();
        let (gone, _) = change(
            &off,
            json!({"subscription":{"action":"delete","id":1}}),
            None,
        )
        .unwrap();
        assert_eq!(gone.active_subscription, None);
        assert!(gone.subscriptions.is_empty());
    }
    #[test]
    fn url_edit_requires_download_and_marks_profile() {
        let s = with_subscription();
        let same = json!({"subscription":{"action":"edit","id":1,"url":"https://sub.example.com/api?token=SECRET","name":"Mine"}});
        let (renamed, written) = change(&s, same, None).unwrap();
        assert_eq!(
            (renamed.subscriptions[0].name.as_str(), written),
            ("Mine", None)
        );
        let moved =
            json!({"subscription":{"action":"edit","id":1,"url":"https://new.example.com/"}});
        assert!(change(&s, moved.clone(), None).is_err());
        assert_eq!(change(&s, moved, Some(&fetched())).unwrap().1, Some(1));
    }
    #[test]
    fn device_choices_follow_mode() {
        let s = with_subscription();
        let (s, _) = change(&s, json!({"mode":"selected"}), None).unwrap();
        let (s, _) = change(
            &s,
            json!({"devices":[{"mac":"02:AA:BB:CC:DD:EE","selected":true}]}),
            None,
        )
        .unwrap();
        assert_eq!(s.macs, vec!["02:aa:bb:cc:dd:ee"]);
        assert!(!active_changed(
            &s,
            &change(&s, json!({"proxy_mode":"global"}), None).unwrap().0
        ));
        assert!(active_changed(
            &s,
            &change(&s, json!({"stack":"gvisor"}), None).unwrap().0
        ));
    }
    #[test]
    fn status_masks_subscription_urls() {
        let text = response(&with_subscription()).to_string();
        assert!(!text.contains("SECRET") && !text.contains("/api"), "{text}");
        assert!(text.contains("https://sub.example.com/…"));
    }
    #[test]
    fn clash_policy_keeps_sources_and_redirects_dns_into_tun() {
        let p = policy(
            &change(
                &with_subscription(),
                json!({"mode":"selected","macs":["02:11:22:33:44:55"]}),
                None,
            )
            .unwrap()
            .0,
        );
        assert!(!p.contains("MASQUERADE"));
        assert!(!p.contains("ip link del"));
        assert!(
            p.contains("--mac-source 02:11:22:33:44:55 -j MARK --set-xmark 0x20000100/0x20000100")
        );
        assert!(p.contains("DNAT --to-destination 198.19.0.53"));
        assert!(p.contains("ip -4 route replace default dev ou-clash0 metric 10 table 10421"));
        assert!(p.contains("iptables -w 2 -A OUCL_DNS4 -i ou-clash0 -j ACCEPT"));
        assert!(!p.contains("OUWG") && !p.contains("0x40000000"));
        // A routed device still reaches the tailnet: accepted before the WAN reject.
        let tailnet = p
            .find("-A OUCL_FWD -i br-lan -o tailscale0 -m mark --mark 0x20000000/0x20000000 -j ACCEPT")
            .expect("tailnet accept");
        assert!(tailnet < p.find("! -o br-lan -j REJECT").unwrap());
    }
    #[test]
    fn proxies_are_ordered_like_the_profile() {
        let raw = json!({"proxies":{
            "B":{"type":"Shadowsocks","history":[{"delay":80},{"delay":120}],"udp":true},
            "A":{"type":"Vmess","history":[]},
            "Auto":{"type":"URLTest","now":"B","all":["A","B"]},
            "PROXY":{"type":"Selector","now":"Auto","all":["Auto","A","B"]},
            "GLOBAL":{"type":"Selector","now":"PROXY","all":["PROXY","Auto","A","B"]}}});
        let v = proxies_view(&raw);
        let names: Vec<&str> = v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["PROXY", "Auto", "GLOBAL"]);
        assert_eq!(v["groups"][0]["selectable"], json!(true));
        assert_eq!(v["groups"][1]["selectable"], json!(false));
        assert_eq!(v["nodes"]["B"]["delay"], json!(120));
        assert_eq!(v["nodes"]["A"]["delay"], Value::Null);
    }
    #[test]
    fn geodata_links_replace_downloads_and_skip_missing_files() {
        let root = std::env::temp_dir().join(format!("openui-geo-{}", std::process::id()));
        let (share, home) = (root.join("share"), root.join("home"));
        fs::create_dir_all(&share).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(share.join("geoip.metadb"), "bundled").unwrap();
        fs::write(home.join("geoip.metadb"), "downloaded").unwrap();
        fs::write(home.join("GeoSite.dat"), "downloaded").unwrap();
        link_geodata(&share, &home);
        link_geodata(&share, &home);
        assert_eq!(
            fs::read_link(home.join("geoip.metadb")).unwrap(),
            share.join("geoip.metadb")
        );
        assert_eq!(
            fs::read_to_string(home.join("geoip.metadb")).unwrap(),
            "bundled"
        );
        assert_eq!(
            fs::read_to_string(home.join("GeoSite.dat")).unwrap(),
            "downloaded"
        );
        assert!(!home.join("ASN.mmdb").exists());
        assert!(!home.join(".geoip.metadb.link").exists());
        fs::remove_dir_all(&root).unwrap();
    }
    const REJECTED: &str =
        "proxy 0: ss 192.0.2.1:8388 cipher: bogus-cipher initialize error: unknown method: bogus-cipher";
    #[test]
    fn a_rejected_profile_names_the_core_error_not_the_failed_test() {
        // `mihomo -t` logs the error, then always prints the line naming the file.
        let failed =
            "configuration file /data/local/tmp/openui-clash/home/.download-3.yaml test failed";
        let output = format!(
            "time=\"2026-10-10T08:15:02.481277371+08:00\" level=error msg=\"{REJECTED}\"\n{failed}\n"
        );
        assert_eq!(rejection(&output), REJECTED);
        assert_eq!(rejection(&format!("{failed}\n")), failed);
        let noisy = format!(
            "time=\"…\" level=info msg=\"Start initial configuration in progress\"\n\
             time=\"…\" level=error msg=\"first\"\ntime=\"…\" level=fatal msg=\"last\"\n{failed}\n"
        );
        assert_eq!(rejection(&noisy), "last");
        let panic = "panic: runtime error: invalid memory address or nil pointer dereference\n\
                     \ngoroutine 1 [running]:\nmain.main()\n";
        assert_eq!(
            rejection(panic),
            "panic: runtime error: invalid memory address or nil pointer dereference"
        );
        assert_eq!(rejection("unexpected\nexit\n\n"), "exit");
    }
    #[test]
    fn downloads_are_checked_by_the_core_before_they_are_stored() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("openui-clash-check-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        // Stands in for `mihomo -d <home> -t -f <file>`: keeps the call and the candidate
        // beside `home`, and fails on an unknown cipher with the core's own output.
        let core = root.join("mihomo");
        let script = format!(
            r#"#!/bin/sh
[ "$1" = -d ] || exit 0
echo "$*" >> "$2/../calls"
cp "$5" "$2/../tested.yaml"
if grep -q bogus-cipher "$5"; then
  echo 'time="2026-10-10T08:15:02.481277371+08:00" level=error msg="{REJECTED}"'
  echo "configuration file $5 test failed"
  exit 1
fi
echo "configuration file $5 test is successful"
"#
        );
        fs::write(&core, script).unwrap();
        fs::set_permissions(&core, fs::Permissions::from_mode(0o755)).unwrap();
        // A process another test forks meanwhile holds the new file open for writing
        // until it execs; running the file before then fails with ETXTBSY.
        for _ in 0..500 {
            match Command::new(&core).status() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => break,
            }
        }
        let mut s = with_subscription();
        s.proxy_mode = "global".into();
        s.stack = "gvisor".into();
        let profile = |cipher: &str| {
            clash_config::parse(&format!(
                "proxies: [{{name: A, type: ss, server: 192.0.2.1, port: 8388, cipher: {cipher}, password: pw}}]"
            ))
            .unwrap()
        };
        let calls = || fs::read_to_string(root.join("calls")).unwrap_or_default();
        let left_in_home = || fs::read_dir(&home).unwrap().count();

        // The core tests the profile as it would run: composed with the saved options.
        check_download(&core, &home, &profile("aes-128-gcm"), &s).unwrap();
        let call = format!("-d {0} -t -f {0}/.download-", home.display());
        assert!(calls().starts_with(&call), "{}", calls());
        let tested = fs::read_to_string(root.join("tested.yaml")).unwrap();
        assert_eq!(
            tested,
            clash_config::compose(
                &profile("aes-128-gcm"),
                &options(&s, None, false, None, None, current_tun_mtu()),
            )
        );
        assert!(tested.contains("stack: gvisor") && tested.contains("mode: global"));
        assert_eq!(left_in_home(), 0);

        // A rejection is an error naming the core's reason; callers then store nothing.
        assert_eq!(
            check_download(&core, &home, &profile("bogus-cipher"), &s).unwrap_err(),
            format!("Clash profile rejected: {REJECTED}")
        );
        assert_eq!(left_in_home(), 0);

        // Without an installed core there is nothing to check with.
        check_download(&root.join("missing"), &home, &profile("bogus-cipher"), &s).unwrap();
        assert_eq!(calls().lines().count(), 2);
        fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn export_integration_policies() {
        // `OPENUI_CLASH_TEST_POLICIES=dir cargo test` writes the scripts tests/clash-netns.sh runs.
        if let Ok(dir) = std::env::var("OPENUI_CLASH_TEST_POLICIES") {
            let p = Path::new(&dir);
            fs::create_dir_all(p).unwrap();
            let mut s = with_subscription();
            s.enabled = true;
            fs::write(p.join("all.sh"), policy(&s)).unwrap();
            s.mode = "selected".into();
            s.macs = vec!["02:11:22:33:44:55".into()];
            fs::write(p.join("selected.sh"), policy(&s)).unwrap();
            s.mode = "all".into();
            fs::write(p.join("excluded.sh"), policy(&s)).unwrap();
            fs::write(p.join("cleanup.sh"), EGRESS.cleanup()).unwrap();
            fs::write(p.join("repair.sh"), repair_policy_script(&s)).unwrap();
            fs::write(p.join("mss-1200.sh"), EGRESS.mss_update_script(1200)).unwrap();
            fs::write(p.join("hold.sh"), EGRESS.hold()).unwrap();
            fs::write(p.join("release.sh"), EGRESS.release()).unwrap();
            fs::write(p.join("health.sh"), EGRESS.health_check()).unwrap();
            let profile = "proxies: [{name: unused, type: socks5, server: 203.0.113.9, port: 1080}]\nhosts: {test.example: 203.0.113.1}\nrules: [\"MATCH,DIRECT\"]\n";
            let socket = p.join("mihomo.sock");
            let o = Options {
                log_level: "info",
                controller: socket.to_str().unwrap(),
                ..options(&s, None, false, None, None, clash_config::DEFAULT_TUN_MTU)
            };
            let text = clash_config::compose(&clash_config::parse(profile).unwrap(), &o);
            fs::write(p.join("config.yaml"), text).unwrap();
        }
    }
    #[test]
    fn live_controller() {
        // `OPENUI_CLASH_TEST_SOCKET=path cargo test live_controller` drives a running core
        // started from the exported smoke configuration (group PROXY: A, B).
        let Ok(sock) = std::env::var("OPENUI_CLASH_TEST_SOCKET") else {
            return;
        };
        let call = |m: &str, p: &str, b: Option<&Value>| {
            clash_ctl::call(Path::new(&sock), m, p, b, Duration::from_secs(20))
        };
        assert!(call("GET", "/version", None).unwrap()["version"].is_string());
        let view = proxies_view(&call("GET", "/proxies", None).unwrap());
        let group = &view["groups"][0];
        assert_eq!(group["name"], "PROXY", "{view}");
        assert_eq!(group["selectable"], true);
        call("PUT", "/proxies/PROXY", Some(&json!({"name":"B"}))).unwrap();
        assert!(
            call("PUT", "/proxies/PROXY", Some(&json!({"name":"missing"})))
                .unwrap_err()
                .starts_with("Clash core: ")
        );
        call(
            "PATCH",
            "/configs",
            Some(&json!({"mode":"global","log-level":"info"})),
        )
        .unwrap();
        assert_eq!(call("GET", "/configs", None).unwrap()["mode"], "global");
        // Reload from the -f file resets the runtime mode but keeps the stored selection.
        call(
            "PUT",
            "/configs?force=true",
            Some(&json!({"path":"","payload":""})),
        )
        .unwrap();
        assert_eq!(call("GET", "/configs", None).unwrap()["mode"], "rule");
        let view = proxies_view(&call("GET", "/proxies", None).unwrap());
        assert_eq!(view["groups"][0]["now"], "B", "{view}");
        let delay = call(
            "GET",
            "/proxies/A/delay?url=http%3A%2F%2F203.0.113.9%2F&timeout=1000",
            None,
        );
        assert!(delay.unwrap_err().starts_with("Clash core: "));
        // An empty list is `null` (Go nil slice); `connections()` maps it to [].
        let conns = call("GET", "/connections", None).unwrap();
        assert!(conns["connections"].is_array() || conns["connections"].is_null());
        call("DELETE", "/connections", None).unwrap();
    }
    #[test]
    fn repair_policy_script_preserves_routing_table_killswitch_and_debounces_tailscale_flaps() {
        let s = Settings {
            enabled: true,
            mode: "all".into(),
            ..Settings::default()
        };
        let repair = repair_policy_script(&s);
        assert!(!repair.contains("ip -4 rule del"));
        assert!(!repair.contains("ip -4 route flush"));
        assert!(repair.contains("ip -4 route replace unreachable default metric 32760 table 10421"));
        assert!(repair.contains("ip -4 route replace default dev ou-clash0 metric 10 table 10421"));
        assert!(repair.contains("iptables -w 2 -t mangle -A PREROUTING -j OUCL_MARK"));

        let mut db = PrivateDnsDebounce::default();
        let applied = Some((Some("192.168.0.1".into()), true));
        let flapped = Some((Some("192.168.0.1".into()), false));

        // Brief 2-tick Tailscale route flap resets without triggering reload.
        assert!(!db.should_reload(&flapped, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));
        assert!(!db.should_reload(&flapped, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));
        assert!(!db.should_reload(&applied, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));

        // Sustained 3-tick (15 s) change triggers reload cleanly.
        assert!(!db.should_reload(&flapped, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));
        assert!(!db.should_reload(&flapped, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));
        assert!(db.should_reload(&flapped, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));

        // Explicit managed <-> profile toggle fires immediately without waiting.
        assert!(db.should_reload(&None, &applied, PRIVATE_DNS_DEBOUNCE_TICKS));
        assert!(db.should_reload(&applied, &None, PRIVATE_DNS_DEBOUNCE_TICKS));
    }
}
