//! Wi-Fi uplink (relay): the device joins an upstream Wi-Fi network through an extra
//! client interface on the hotspot's radio and sends all IPv4 traffic through it while
//! that network reaches the internet; otherwise traffic stays on the cellular link.
//!
//! Runtime state only, owned by the agent: a `managed` vdev, a wpa_supplicant and a
//! udhcpc on it, owned firewall chains and policy rules after the tunnel backends'. Main
//! routes, stock firewall chains, init.d and UCI are never changed, so a reboot without
//! the agent leaves nothing behind. The hotspot keeps running; the radio may move it to
//! the upstream channel.
use crate::{egress, storage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpStream},
    os::unix::{fs::PermissionsExt, io::FromRawFd, net::UnixDatagram},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Condvar, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DIR: &str = "/data/local/tmp/openui-uplink";
const CONFIG: &str = "/data/local/tmp/openui-uplink/config.json";
/// Volatile files: supplicant configuration, DHCP hook and lease, control sockets.
const RUN: &str = "/tmp/openui-uplink";
const IFACE: &str = "ou-sta0";
/// Routing table for the uplink. Its rules sit after WireGuard (10420) and Clash (10421),
/// so devices those backends route keep their tunnels and only the cores' own traffic,
/// which leaves the device unmarked, follows the uplink.
const TABLE: &str = "10431";
/// `from <uplink address>`: replies and the connectivity check, whenever there is a lease.
const PRIO_SOURCE: &str = "10429";
/// Main without its default route, then the uplink table: only while online.
const PRIO_MAIN: &str = "10430";
const PRIO_ALL: &str = "10431";
/// Tailscale marks its own packets (0x80000) and lets them see only main and default before
/// an unreachable rule (5210-5250). While online they get the same pair as everything else,
/// just ahead of those; without a SIM, main has no default route at all.
const TS_MARK: &str = "0x80000/0xff0000";
const PRIO_TS_MAIN: &str = "5207";
const PRIO_TS: &str = "5208";
/// The router's own resolver list. The firmware fills it from the cellular link only, so
/// without a SIM it stays empty and the router's own lookups (Clash, NTP, Tailscale) fail.
/// While online an empty one gets the uplink's resolver, tagged so going offline removes
/// only that; one the firmware filled is left alone.
const RESOLV: &str = "/tmp/resolv.conf.d/resolv.conf.auto";
const RESOLV_TAG: &str = "# openui-uplink";
const PREFIX: &str = "OUUP";
/// Fwmark bits of the WireGuard (0x40000000) and Clash (0x20000000) policies. Their
/// devices keep their own DNS redirect.
const TUNNEL_MARKS: &str = "0x60000000";
pub const MAX_NETWORKS: usize = 8;
const LOOP: Duration = Duration::from_secs(3);
/// The connectivity check while online, and while associated but offline.
const CHECK_EVERY: Duration = Duration::from_secs(10);
/// How often the chains' hooks are checked. Only a firmware firewall reload drops them,
/// and the check costs eight processes, so it does not run on every pass. Until the
/// next check LAN devices are without the uplink; the stock INPUT and FORWARD policies
/// still keep the upstream network out meanwhile.
const HOOKS_EVERY: Duration = Duration::from_secs(15);
const FAILS_TO_DROP: u32 = 3;
const PASSES_TO_JOIN: u32 = 3;
/// How long a lost association may last before the lease is given up.
const RELEASE_AFTER: Duration = Duration::from_secs(15);
/// The interface vanishing this often (firmware Wi-Fi reloads) pauses the relay until
/// it is saved again, so the hotspot is never caught in a reload loop.
const LOSSES_TO_PAUSE: usize = 3;
const LOSS_WINDOW: Duration = Duration::from_secs(600);
const PAUSED: &str = "The firmware kept removing the Wi-Fi client interface; the relay is paused. Turn it off and on to try again";
const BOOTING: &str = "Waiting for the device to finish starting";
const NEEDS_LOGIN: &str =
    "This network needs a web login; start login mode, then sign in from a phone or computer";
const NO_INTERNET: &str = "Connected, but the upstream network does not reach the internet";
/// How long login mode routes traffic over a network that has not passed the check.
const LOGIN_WINDOW: Duration = Duration::from_secs(600);
const PLACEHOLDER: &str = "••••••••";

/// Serialises configuration changes; the supervisor only reads the saved file.
static LOCK: Mutex<()> = Mutex::new(());
/// What the supervisor last saw, for the API and the screen.
static SNAPSHOT: Mutex<Snapshot> = Mutex::new(Snapshot::new());
/// Set by a save so the supervisor acts on it at once.
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
static LOGS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static NEXT_SOCKET: AtomicU64 = AtomicU64::new(0);
/// Until when login mode is on: traffic goes over the uplink before it passes the check,
/// so a phone or computer can reach the network's login page.
static LOGIN: Mutex<Option<Instant>> = Mutex::new(None);
/// Bumped for every supplicant started; its event monitor stops when this moves on.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Explicit reconnect requests are consumed by the supervisor, even when the saved
/// supplicant text is unchanged. Incremented only after a successful revisioned save.
static RECONNECT: AtomicU64 = AtomicU64::new(0);
const SCAN_ROWS: usize = 60;
const SCAN_TTL: Duration = Duration::from_secs(120);
static RELAY_SCAN: Mutex<RelayScan> = Mutex::new(RelayScan::new());

/// Never expose typed or saved passwords through Debug, error strings or projections.
#[derive(PartialEq)]
pub struct RelayPassword(pub Option<String>);
impl std::fmt::Debug for RelayPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}
#[derive(Debug, PartialEq)]
pub enum RelayAction {
    Scan,
    Save {
        revision: u64,
        id: u64,
        ssid: String,
        security: Security,
        hidden: bool,
        password: RelayPassword,
    },
    SaveScan {
        revision: u64,
        generation: u64,
        index: usize,
        id: u64,
        password: RelayPassword,
    },
    Connect {
        revision: u64,
        id: u64,
    },
    Reconnect {
        revision: u64,
    },
    Disconnect {
        revision: u64,
    },
    Delete {
        revision: u64,
        id: u64,
    },
}
struct RelayScan {
    generation: u64,
    state: &'static str,
    stamp: u64,
    finished: Option<Instant>,
    rows: Vec<Seen>,
}
impl RelayScan {
    const fn new() -> Self {
        Self {
            generation: 0,
            state: "idle",
            stamp: 0,
            finished: None,
            rows: Vec::new(),
        }
    }
    fn begin(&mut self) {
        self.generation = self.generation.saturating_add(1);
        self.state = "running";
        self.stamp = 0;
        self.finished = None;
        self.rows.clear();
    }
    fn finish(
        &mut self,
        result: Result<Vec<Seen>, String>,
        at: Instant,
        stamp: u64,
    ) -> Result<(), String> {
        self.stamp = stamp;
        self.finished = Some(at);
        match result {
            Ok(rows) => {
                self.rows = dedup(rows);
                self.state = "ready";
                Ok(())
            }
            Err(_) => {
                self.rows.clear();
                self.state = "failed";
                Err("Wi-Fi scan failed; try again".into())
            }
        }
    }
    fn choice(&self, generation: u64, index: usize, at: Instant) -> Result<&Seen, String> {
        if self.state != "ready"
            || self.generation != generation
            || self
                .finished
                .is_none_or(|t| at.saturating_duration_since(t) > SCAN_TTL)
        {
            return Err("Configuration changed; scan again".into());
        }
        self.rows
            .get(index)
            .ok_or_else(|| "Configuration changed; scan again".into())
    }
}

// ---------- Settings ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Open,
    Wpa2,
    Wpa3,
    /// WPA2/WPA3 transition networks; joined with WPA2-PSK, which every build supports.
    Wpa2Wpa3,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    id: u64,
    ssid: String,
    security: Security,
    #[serde(default)]
    password: String,
    #[serde(default)]
    hidden: bool,
    /// Join only access points on channels without radar detection (off by default).
    /// A same-name access point on a DFS channel is then never chosen. Left out of the
    /// saved file while off, so an older agent still reads it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    avoid_dfs: bool,
}

impl std::fmt::Debug for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Network")
            .field("id", &self.id)
            .field("ssid", &self.ssid)
            .field("security", &self.security)
            .field("hidden", &self.hidden)
            .field("avoid_dfs", &self.avoid_dfs)
            .field("password", &"[redacted]")
            .finish()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    revision: u64,
    enabled: bool,
    /// In preference order: the first one in range is joined.
    networks: Vec<Network>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkEdit {
    #[serde(default)]
    id: Option<u64>,
    ssid: String,
    security: Security,
    /// Omitted or the placeholder keeps the saved password of the same network.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    hidden: bool,
    /// Omitted keeps the saved choice of the same network (off for a new one).
    #[serde(default)]
    avoid_dfs: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    expected_revision: u64,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    networks: Option<Vec<NetworkEdit>>,
}

fn validate_ssid(ssid: &str) -> Result<(), String> {
    if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
        return Err("Network name must be 1–32 bytes without control characters".into());
    }
    Ok(())
}

fn validate_password(security: Security, password: &str) -> Result<(), String> {
    let hex = password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit());
    match security {
        Security::Open if password.is_empty() => Ok(()),
        Security::Open => Err("An open network has no password".into()),
        Security::Wpa3 if hex => Err("A WPA3 password cannot be a 64-digit key".into()),
        _ if hex => Ok(()),
        _ if (8..=63).contains(&password.len())
            && password.bytes().all(|b| (0x20..=0x7e).contains(&b)) =>
        {
            Ok(())
        }
        _ => Err("Wi-Fi password must be 8–63 printable ASCII characters".into()),
    }
}

fn validate(s: &Settings) -> Result<(), String> {
    if s.networks.len() > MAX_NETWORKS {
        return Err(format!("At most {MAX_NETWORKS} networks can be saved"));
    }
    for (i, n) in s.networks.iter().enumerate() {
        validate_ssid(&n.ssid)?;
        validate_password(n.security, &n.password)?;
        if s.networks[..i].iter().any(|o| o.ssid == n.ssid) {
            return Err("This network is already saved".into());
        }
        if s.networks[..i].iter().any(|o| o.id == n.id) {
            return Err("Duplicate network ID".into());
        }
    }
    if s.enabled && s.networks.is_empty() {
        return Err("Add an upstream Wi-Fi network first".into());
    }
    Ok(())
}

fn edited(old: &Settings, u: Update) -> Result<Settings, String> {
    if u.expected_revision != old.revision {
        return Err("Configuration changed; reload and try again".into());
    }
    let mut next = old.clone();
    if let Some(edits) = u.networks {
        let mut ids = old.networks.iter().map(|n| n.id).max().unwrap_or(0);
        let mut networks = Vec::with_capacity(edits.len());
        for e in edits {
            let saved = e.id.and_then(|id| old.networks.iter().find(|n| n.id == id));
            if e.id.is_some() && saved.is_none() {
                return Err("Network not found; reload and try again".into());
            }
            let password = match (e.security, e.password.as_deref()) {
                (Security::Open, _) => String::new(),
                (_, None | Some(PLACEHOLDER)) => {
                    saved.map(|n| n.password.clone()).unwrap_or_default()
                }
                (_, Some(p)) => p.to_string(),
            };
            let id = match saved {
                Some(n) => n.id,
                None => {
                    ids = ids.checked_add(1).ok_or("Network IDs exhausted")?;
                    ids
                }
            };
            networks.push(Network {
                id,
                ssid: e.ssid,
                security: e.security,
                password,
                hidden: e.hidden,
                avoid_dfs: e
                    .avoid_dfs
                    .unwrap_or_else(|| saved.is_some_and(|n| n.avoid_dfs)),
            });
        }
        next.networks = networks;
    }
    if let Some(enabled) = u.enabled {
        next.enabled = enabled;
    }
    validate(&next)?;
    next.revision = old
        .revision
        .checked_add(1)
        .ok_or("Configuration revision exhausted")?;
    Ok(next)
}

fn load() -> Result<Settings, String> {
    match fs::read(CONFIG) {
        Ok(b) => {
            let s: Settings = serde_json::from_slice(&b)
                .map_err(|_| "Saved Wi-Fi uplink configuration is invalid")?;
            validate(&s)?;
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(_) => Err("Cannot read saved Wi-Fi uplink configuration".into()),
    }
}

fn persist(s: &Settings) -> Result<(), String> {
    fs::create_dir_all(DIR).map_err(|_| "Cannot create Wi-Fi uplink state directory")?;
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o700))
        .map_err(|_| "Cannot protect Wi-Fi uplink state directory")?;
    storage::atomic_write(Path::new(CONFIG), &serde_json::to_vec(s).unwrap())
        .map_err(|_| "Cannot save Wi-Fi uplink configuration".into())
}

// ---------- Supplicant configuration ----------

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..20].copy_from_slice(&sha1(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&sha1(&inner));
    sha1(&outer)
}

/// The WPA2 pre-shared key (IEEE 802.11i: PBKDF2-HMAC-SHA1, 4096 rounds, 32 bytes).
/// Writing the key instead of the passphrase keeps quotes and `#` in passwords away from
/// the supplicant's configuration parser.
fn wpa_psk(passphrase: &str, ssid: &[u8]) -> String {
    let mut out = Vec::with_capacity(40);
    for block in 1u32..=2 {
        let mut salt = ssid.to_vec();
        salt.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha1(passphrase.as_bytes(), &salt);
        let mut t = u;
        for _ in 1..4096 {
            u = hmac_sha1(passphrase.as_bytes(), &u);
            for (x, y) in t.iter_mut().zip(u) {
                *x ^= y;
            }
        }
        out.extend_from_slice(&t);
    }
    hex(&out[..32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Names and SAE passwords are written as hex, which the supplicant reads for any
/// string field, so no user text is ever quoted into the file.
/// The 2.4 GHz channels and the 5 GHz channels that need no radar detection (36–48 and
/// 149–177), as a supplicant `freq_list`. On a DFS channel the driver cannot move the
/// same-band hotspot along with the uplink, and radar makes the upstream change channel.
fn non_dfs_frequencies() -> String {
    (1..=13)
        .map(|c| 2407 + 5 * c)
        .chain([2484])
        .chain([36, 40, 44, 48].map(|c| 5000 + 5 * c))
        .chain((149..=177).step_by(4).map(|c| 5000 + 5 * c))
        .map(|f: u32| f.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn supplicant_config(s: &Settings) -> String {
    let mut out = format!("ctrl_interface={RUN}/ctrl\nupdate_config=0\nap_scan=1\n");
    let count = s.networks.len();
    for (i, n) in s.networks.iter().enumerate() {
        out.push_str(&format!(
            "network={{\n\tssid={}\n\tid_str=\"ou{}\"\n\tpriority={}\n",
            hex(n.ssid.as_bytes()),
            n.id,
            count - i
        ));
        if n.hidden {
            out.push_str("\tscan_ssid=1\n");
        }
        if n.avoid_dfs {
            out.push_str(&format!("\tfreq_list={}\n", non_dfs_frequencies()));
        }
        match n.security {
            Security::Open => out.push_str("\tkey_mgmt=NONE\n"),
            Security::Wpa2 | Security::Wpa2Wpa3 => {
                let psk = if n.password.len() == 64 {
                    n.password.to_ascii_lowercase()
                } else {
                    wpa_psk(&n.password, n.ssid.as_bytes())
                };
                out.push_str(&format!("\tkey_mgmt=WPA-PSK\n\tpsk={psk}\n"));
            }
            Security::Wpa3 => out.push_str(&format!(
                "\tkey_mgmt=SAE\n\tieee80211w=2\n\tsae_password={}\n",
                hex(n.password.as_bytes())
            )),
        }
        out.push_str("}\n");
    }
    out
}

/// udhcpc hook: puts the address on the interface without a prefix route (the subnet is
/// routed only in the uplink table) and leaves the lease for the agent. Refuses to bind
/// an address overlapping br-lan so a hostile or misconfigured upstream DHCP server
/// cannot hijack LAN routing before the agent inspects the lease.
const DHCP_SCRIPT: &str = r#"#!/bin/sh
L=/tmp/openui-uplink/lease
overlaps_lan() {
 awk -v ip="$1" -v mask="$2" '
 function to_u32(s, a) {
  if (split(s, a, ".") != 4) return -1
  if (a[1]<0||a[1]>255||a[2]<0||a[2]>255||a[3]<0||a[3]>255||a[4]<0||a[4]>255) return -1
  return ((a[1]*256+a[2])*256+a[3])*256+a[4]
 }
 function mask_to_pfx(m, u, p, bit) {
  if (m ~ /^[0-9]+$/) return m + 0
  u = to_u32(m)
  if (u < 0) return -1
  p = 0; bit = 2147483648
  while (bit >= 1 && int(u / bit) % 2 == 1) { p++; bit = int(bit / 2) }
  return p
 }
 function net_of(u, p, d, i) {
  if (p <= 0) return 0
  if (p >= 32) return u
  d = 1
  for (i = 0; i < 32 - p; i++) d *= 2
  return int(u / d) * d
 }
 BEGIN {
  u1 = to_u32(ip); p1 = mask_to_pfx(mask)
  found = 0
  if (u1 < 0 || p1 < 0 || p1 > 32) exit 1
 }
 {
  split($4, c, "/")
  u2 = to_u32(c[1]); p2 = c[2] + 0
  if (u2 < 0 || p2 < 0 || p2 > 32) next
  p = (p1 < p2) ? p1 : p2
  if (net_of(u1, p) == net_of(u2, p)) { found = 1; exit 0 }
 }
 END { exit (found ? 0 : 1) }
 '
}
case "$1" in
deconfig)
 ip -4 addr flush dev "$interface"
 rm -f "$L"
 ;;
bound|renew)
 m=${mask:-$subnet}
 if ip -4 -o addr show dev br-lan 2>/dev/null | overlaps_lan "$ip" "$m"; then
  ip -4 addr flush dev "$interface"
 else
  cur=$(ip -4 -o addr show dev "$interface" | awk '{print $4}' | cut -d/ -f1)
  if [ "$cur" != "$ip" ]; then
   ip -4 addr flush dev "$interface"
   ip -4 addr add "$ip/$m" dev "$interface" noprefixroute
  fi
 fi
 printf 'ip=%s\nmask=%s\nrouter=%s\ndns=%s\n' "$ip" "$m" "${router%% *}" "$dns" > "$L.tmp" && mv "$L.tmp" "$L"
 ;;
esac
exit 0
"#;

// ---------- Lease ----------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Lease {
    ip: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    dns: Vec<Ipv4Addr>,
}

impl Lease {
    fn network(&self) -> (Ipv4Addr, u8) {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        };
        (Ipv4Addr::from(u32::from(self.ip) & mask), self.prefix)
    }
    fn subnet(&self) -> String {
        let (net, prefix) = self.network();
        format!("{net}/{prefix}")
    }
    /// The resolver DNS is sent to while online: the network's own, else a public one.
    fn resolver(&self) -> Ipv4Addr {
        self.dns
            .first()
            .copied()
            .unwrap_or(Ipv4Addr::new(223, 5, 5, 5))
    }
}

fn prefix_of(mask: &str) -> Option<u8> {
    if let Ok(p) = mask.parse::<u8>() {
        return (p <= 32).then_some(p);
    }
    let m = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    (m.leading_ones() + m.trailing_zeros() == 32).then_some(m.leading_ones() as u8)
}

fn parse_lease(text: &str) -> Option<Lease> {
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::trim)
    };
    let lease = Lease {
        ip: field("ip")?.parse().ok()?,
        prefix: prefix_of(field("mask")?)?,
        gateway: field("router")?.parse().ok()?,
        dns: field("dns")
            .unwrap_or("")
            .split_whitespace()
            .filter_map(|d| d.parse().ok())
            .take(3)
            .collect(),
    };
    (lease.prefix >= 8 && lease.prefix <= 30 && !lease.ip.is_unspecified()).then_some(lease)
}

fn overlaps(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let prefix = a.1.min(b.1);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    u32::from(a.0) & mask == u32::from(b.0) & mask
}

fn lan_networks() -> Vec<(Ipv4Addr, u8)> {
    egress::run(
        "ip",
        &[
            "-o", "-4", "route", "show", "dev", "br-lan", "scope", "link",
        ],
    )
    .unwrap_or_default()
    .lines()
    .filter_map(|l| {
        let (net, prefix) = l.split_whitespace().next()?.split_once('/')?;
        Some((net.parse().ok()?, prefix.parse().ok()?))
    })
    .collect()
}

// ---------- Radio ----------

#[derive(Debug, Default, PartialEq, Eq)]
struct Radio {
    /// `phy2` for `phy#2`: the wiphy carrying the hotspot. Its index changes on every
    /// firmware Wi-Fi reload, so it is read again on each use.
    phy: Option<String>,
    aps: Vec<(String, Option<u16>)>,
    station: bool,
}

/// `iw dev`: interfaces grouped under `phy#N` headers.
fn parse_iw_dev(text: &str) -> Radio {
    let mut radio = Radio::default();
    let (mut phy, mut iface, mut kind) = (String::new(), String::new(), String::new());
    let mut channel = None;
    let mut first_phy = None;
    let flush = |radio: &mut Radio, phy: &str, iface: &str, kind: &str, ch: Option<u16>| {
        if iface == IFACE {
            radio.station = true;
        } else if kind == "AP" && !iface.is_empty() {
            radio.aps.push((iface.to_string(), ch));
            radio.phy.get_or_insert_with(|| phy.to_string());
        }
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(n) = line.strip_prefix("phy#") {
            flush(&mut radio, &phy, &iface, &kind, channel);
            phy = format!("phy{}", n.trim());
            first_phy.get_or_insert_with(|| phy.clone());
            (iface, kind, channel) = (String::new(), String::new(), None);
        } else if let Some(name) = t.strip_prefix("Interface ") {
            flush(&mut radio, &phy, &iface, &kind, channel);
            (iface, kind, channel) = (name.to_string(), String::new(), None);
        } else if let Some(k) = t.strip_prefix("type ") {
            kind = k.to_string();
        } else if let Some(c) = t.strip_prefix("channel ") {
            channel = c.split_whitespace().next().and_then(|c| c.parse().ok());
        }
    }
    flush(&mut radio, &phy, &iface, &kind, channel);
    if radio.phy.is_none() {
        radio.phy = first_phy;
    }
    radio
}

fn radio() -> Radio {
    parse_iw_dev(&egress::run("iw", &["dev"]).unwrap_or_default())
}

fn iface_exists() -> bool {
    Path::new(&format!("/sys/class/net/{IFACE}")).exists()
}

fn create_iface(radio: &Radio) -> Result<(), String> {
    let phy = radio
        .phy
        .as_deref()
        .ok_or("The Wi-Fi radio is off; turn the hotspot on first")?;
    egress::run(
        "iw",
        &["phy", phy, "interface", "add", IFACE, "type", "managed"],
    )
    .map_err(|_| "The Wi-Fi radio refused a client interface".to_string())?;
    // An address shared with a hotspot would confuse the upstream network.
    let addr = |i: &str| fs::read_to_string(format!("/sys/class/net/{i}/address")).ok();
    if let Some(own) = addr(IFACE) {
        if radio
            .aps
            .iter()
            .any(|(ap, _)| addr(ap).as_deref() == Some(&own))
        {
            let mut bytes: Vec<u8> = own
                .trim()
                .split(':')
                .filter_map(|b| u8::from_str_radix(b, 16).ok())
                .collect();
            if bytes.len() == 6 {
                bytes[0] |= 0x02;
                bytes[5] ^= 0x5a;
                let mac = bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
                let _ = egress::run("ip", &["link", "set", IFACE, "address", &mac]);
            }
        }
    }
    for (key, value) in [("ipv6/conf", "disable_ipv6"), ("ipv4/conf", "rp_filter")] {
        let path = format!("/proc/sys/net/{key}/{IFACE}/{value}");
        let _ = fs::write(path, if value == "rp_filter" { "2\n" } else { "1\n" });
    }
    egress::run("ip", &["link", "set", IFACE, "up"])
        .map(|_| ())
        .map_err(|_| "Cannot bring the Wi-Fi client interface up".into())
}

fn delete_iface() {
    if iface_exists() {
        let _ = egress::run("iw", &["dev", IFACE, "del"]);
    }
}

// ---------- Supplicant control ----------

fn ctrl_dir() -> PathBuf {
    PathBuf::from(format!("{RUN}/ctrl"))
}

/// One request on the supplicant's control socket.
fn wpa(cmd: &str, timeout: Duration) -> Result<String, String> {
    let local = PathBuf::from(format!(
        "{RUN}/agent-{}-{}",
        std::process::id(),
        NEXT_SOCKET.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&local);
    let result = (|| {
        let sock = UnixDatagram::bind(&local).map_err(|_| "control socket")?;
        sock.set_read_timeout(Some(timeout))
            .map_err(|_| "control socket")?;
        sock.connect(ctrl_dir().join(IFACE))
            .map_err(|_| "supplicant not running")?;
        sock.send(cmd.as_bytes()).map_err(|_| "control socket")?;
        let mut buf = vec![0u8; 16384];
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("supplicant did not answer");
            }
            sock.set_read_timeout(Some(remaining))
                .map_err(|_| "control socket")?;
            let n = sock
                .recv(&mut buf)
                .map_err(|_| "supplicant did not answer")?;
            // A truncated or lossy-decoded final SSID must never become a new identity.
            if n == buf.len() {
                return Err("supplicant reply too large");
            }
            let text = std::str::from_utf8(&buf[..n])
                .map_err(|_| "supplicant reply is not UTF-8")?
                .to_owned();
            // Unsolicited events arrive only on attached sockets; skip any anyway.
            if !text.starts_with('<') {
                return Ok(text);
            }
        }
    })();
    let _ = fs::remove_file(&local);
    result.map_err(|e: &str| e.to_string())
}

fn kv(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim().to_string())
}

/// Decode the supplicant's and iw's printf-style escapes (`\xNN`, `\\`, `\"`).
fn unescape(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let next = *b.get(i + 1)?;
            if next == b'x' {
                let hi = (*b.get(i + 2)? as char).to_digit(16)?;
                let lo = (*b.get(i + 3)? as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 4;
                continue;
            }
            out.push(match next {
                b'n' => b'\n',
                b't' => b'\t',
                b'r' => b'\r',
                b'e' => 0x1b,
                b'\\' => b'\\',
                b'"' => b'"',
                _ => return None,
            });
            i += 2;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

// ---------- Scanning ----------

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Seen {
    pub ssid: String,
    pub bssid: String,
    pub frequency: u32,
    pub signal: i32,
    /// None for WEP, enterprise and other networks the uplink cannot join.
    pub security: Option<Security>,
}

fn security_of(psk: bool, sae: bool, encrypted: bool) -> Option<Security> {
    match (psk, sae) {
        (true, true) => Some(Security::Wpa2Wpa3),
        (true, false) => Some(Security::Wpa2),
        (false, true) => Some(Security::Wpa3),
        _ if !encrypted => Some(Security::Open),
        _ => None,
    }
}

/// One entry per name, strongest first; hidden networks are dropped.
fn dedup(mut seen: Vec<Seen>) -> Vec<Seen> {
    seen.retain(|s| validate_ssid(&s.ssid).is_ok());
    seen.sort_by_key(|s| std::cmp::Reverse(s.signal));
    let mut out: Vec<Seen> = Vec::new();
    for s in seen {
        if !out.iter().any(|o| o.ssid == s.ssid) {
            out.push(s);
        }
    }
    out.truncate(60);
    out
}

/// `SCAN_RESULTS`: `bssid\tfrequency\tsignal\tflags\tssid` after a header line.
fn parse_scan_results(text: &str) -> Vec<Seen> {
    let seen = text
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.splitn(5, '\t').collect();
            if f.len() < 5 {
                return None;
            }
            let flags = f[3];
            let psk = flags.contains("-PSK");
            let sae = flags.contains("SAE");
            let encrypted = flags.contains("WPA") || flags.contains("WEP") || flags.contains("RSN");
            Some(Seen {
                ssid: unescape(f[4])?,
                bssid: f[0].to_ascii_lowercase(),
                frequency: f[1].parse().ok()?,
                signal: f[2].parse().ok()?,
                security: if flags.contains("EAP") {
                    None
                } else {
                    security_of(psk, sae, encrypted)
                },
            })
        })
        .collect();
    dedup(seen)
}

/// `iw dev <ap> scan`: a `BSS <mac>(on …)` header, then indented fields.
fn parse_iw_scan(text: &str) -> Vec<Seen> {
    struct Cur {
        bssid: String,
        freq: u32,
        signal: i32,
        ssid: Option<String>,
        privacy: bool,
        psk: bool,
        sae: bool,
        eap: bool,
        wpa: bool,
    }
    let finish = |c: Cur| -> Option<Seen> {
        Some(Seen {
            ssid: c.ssid?,
            bssid: c.bssid,
            frequency: c.freq,
            signal: c.signal,
            security: if c.eap {
                None
            } else {
                security_of(c.psk, c.sae, c.privacy || c.wpa)
            },
        })
    };
    let mut seen = Vec::new();
    let mut cur: Option<Cur> = None;
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(rest) = line.strip_prefix("BSS ") {
            if let Some(c) = cur.take() {
                seen.extend(finish(c));
            }
            cur = Some(Cur {
                bssid: rest
                    .split(['(', ' '])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase(),
                freq: 0,
                signal: -100,
                ssid: None,
                privacy: false,
                psk: false,
                sae: false,
                eap: false,
                wpa: false,
            });
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        if let Some(v) = t.strip_prefix("freq:") {
            c.freq = v
                .trim()
                .split('.')
                .next()
                .unwrap_or("")
                .parse()
                .unwrap_or(0);
        } else if let Some(v) = t.strip_prefix("signal:") {
            c.signal = v
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<f64>().ok())
                .map_or(-100, |n| n as i32);
        } else if let Some(v) = t.strip_prefix("SSID:") {
            // iw inserts one separator space; all remaining SSID spaces are identity.
            c.ssid = unescape(v.strip_prefix(' ').unwrap_or(v));
        } else if t.starts_with("capability:") && t.contains("Privacy") {
            c.privacy = true;
        } else if t.starts_with("RSN:") || t.starts_with("WPA:") {
            c.wpa = true;
        } else if let Some(v) = t.strip_prefix("* Authentication suites:") {
            c.psk |= v
                .split_whitespace()
                .any(|s| s == "PSK" || s == "PSK/SHA-256");
            c.sae |= v.split_whitespace().any(|s| s == "SAE");
            c.eap |= v.split_whitespace().any(|s| s.starts_with("IEEE"));
        }
    }
    if let Some(c) = cur.take() {
        seen.extend(finish(c));
    }
    dedup(seen)
}

/// Nearby networks. Uses the running supplicant when there is one, otherwise an
/// off-channel scan on a hotspot interface, which keeps the hotspot up.
pub fn scan() -> (u16, Value) {
    match scan_networks() {
        Ok(seen) => (
            200,
            json!({"ok": true, "data": {"networks": seen.iter().map(seen_json).collect::<Vec<_>>()}}),
        ),
        Err(e) => (503, json!({"ok": false, "error": e})),
    }
}

/// Wait for completion of an accepted scan on the same attached control socket. A
/// rejection/timeout can never fall through to cached SCAN_RESULTS success.
fn scan_event(accepted: &mut bool, text: &str) -> Result<bool, String> {
    let text = text.trim();
    if text == "OK" {
        *accepted = true;
        return Ok(false);
    }
    if text.starts_with("FAIL") || text.contains("CTRL-EVENT-SCAN-FAILED") {
        return Err("Wi-Fi scan rejected; try again".into());
    }
    Ok(*accepted && text.contains("CTRL-EVENT-SCAN-RESULTS"))
}
fn supplicant_scan() -> Result<Vec<Seen>, String> {
    let local = PathBuf::from(format!(
        "{RUN}/scan-{}-{}",
        std::process::id(),
        NEXT_SOCKET.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<Vec<Seen>, String> {
        let sock = UnixDatagram::bind(&local).map_err(|_| "Cannot start Wi-Fi scan")?;
        sock.connect(ctrl_dir().join(IFACE))
            .map_err(|_| "Wi-Fi scan unavailable")?;
        sock.set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| "Wi-Fi scan unavailable")?;
        sock.send(b"ATTACH").map_err(|_| "Wi-Fi scan unavailable")?;
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).map_err(|_| "Wi-Fi scan unavailable")?;
        if &buf[..n] != b"OK\n" && &buf[..n] != b"OK" {
            return Err("Wi-Fi scan unavailable".into());
        }
        sock.send(b"SCAN").map_err(|_| "Wi-Fi scan unavailable")?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut accepted = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("Wi-Fi scan timed out; try again".into());
            }
            sock.set_read_timeout(Some(remaining))
                .map_err(|_| "Wi-Fi scan unavailable")?;
            let n = sock
                .recv(&mut buf)
                .map_err(|_| "Wi-Fi scan timed out; try again")?;
            if scan_event(&mut accepted, &String::from_utf8_lossy(&buf[..n]))? {
                break;
            }
        }
        let results = wpa("SCAN_RESULTS", Duration::from_secs(2))?;
        if !results.starts_with("bssid") {
            return Err("Wi-Fi scan results unavailable".into());
        }
        Ok(parse_scan_results(&results))
    })();
    let _ = fs::remove_file(&local);
    result
}

fn scan_networks() -> Result<Vec<Seen>, String> {
    if wpa("PING", Duration::from_secs(1)).is_ok_and(|r| r.starts_with("PONG")) {
        return supplicant_scan();
    }
    let radio = radio();
    let iface = radio
        .aps
        .first()
        .map(|(name, _)| name.clone())
        .ok_or("The Wi-Fi radio is off; turn the hotspot on first")?;
    let mut last = String::from("Wi-Fi scan failed");
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(1500));
        }
        let mut cmd = Command::new("iw");
        cmd.args(["dev", &iface, "scan"]);
        match process_runner::output(&mut cmd, None, Duration::from_secs(20), 1 << 20) {
            Ok(o) if o.status.success() => {
                let text = std::str::from_utf8(&o.stdout)
                    .map_err(|_| "Wi-Fi scan returned unsupported SSIDs")?;
                let seen = parse_iw_scan(text);
                if !seen.is_empty() {
                    return Ok(seen);
                }
                last = "No Wi-Fi networks found".into();
            }
            _ => last = "Wi-Fi scan failed; the radio may be busy, try again".into(),
        }
    }
    Err(last)
}

fn band(freq: u32) -> &'static str {
    match freq {
        2400..=2500 => "2.4",
        4900..=5900 => "5",
        5925..=7125 => "6",
        _ => "",
    }
}

fn channel(freq: u32) -> Option<u32> {
    match freq {
        2484 => Some(14),
        2412..=2472 => Some((freq - 2407) / 5),
        5000..=5900 => Some((freq - 5000) / 5),
        5955..=7115 => Some((freq - 5950) / 5),
        _ => None,
    }
}

fn seen_json(s: &Seen) -> Value {
    json!({"ssid": s.ssid, "bssid": s.bssid, "frequency": s.frequency, "band": band(s.frequency),
        "channel": channel(s.frequency), "signal": s.signal, "security": s.security,
        "supported": s.security.is_some()})
}

// ---------- Processes ----------

fn log_line(line: &str) {
    let mut logs = LOGS.lock().unwrap();
    if logs.len() >= 80 {
        logs.pop_front();
    }
    logs.push_back(line.trim_end().chars().take(300).collect());
}

fn capture(reader: impl Read + Send + 'static) {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            log_line(&String::from_utf8_lossy(&line));
            line.clear();
        }
    });
}

/// Why joining fails, from the supplicant's latest events.
fn join_problem() -> Option<&'static str> {
    let logs = LOGS.lock().unwrap();
    let recent = logs.iter().rev().take(20);
    for l in recent {
        if l.contains("reason=WRONG_KEY") || l.contains("4-Way Handshake failed") {
            return Some("Wrong Wi-Fi password");
        }
        if l.contains("CTRL-EVENT-CONNECTED") {
            return None;
        }
        if l.contains("CTRL-EVENT-ASSOC-REJECT") {
            return Some("The upstream network rejected the connection");
        }
        if l.contains("CTRL-EVENT-NETWORK-NOT-FOUND") {
            return Some("No saved network is in range");
        }
    }
    None
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path
        .split(':')
        .chain(["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/data/bin"])
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file());
    found
}

fn spawn(program: &Path, args: &[&str]) -> Result<Child, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| format!("Cannot start {}", program.display()))?;
    capture(child.stdout.take().unwrap());
    capture(child.stderr.take().unwrap());
    Ok(child)
}

fn alive(child: &mut Option<Child>) -> bool {
    match child.as_mut().map(|c| c.try_wait()) {
        Some(Ok(None)) => true,
        Some(_) => {
            if let Some(mut c) = child.take() {
                let _ = c.wait();
            }
            false
        }
        None => false,
    }
}

fn stop(child: &mut Option<Child>) {
    if let Some(mut c) = child.take() {
        let pid = c.id() as i32;
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..30 {
            if matches!(c.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// Processes for our interface left by a previous agent.
fn kill_stale() {
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    let me = std::process::id().to_string();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
            continue;
        }
        let Ok(cmdline) = fs::read(e.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        let ours = args.iter().any(|a| *a == IFACE.as_bytes())
            && args
                .iter()
                .any(|a| a.starts_with(RUN.as_bytes()) && a.len() > RUN.len());
        if ours {
            if let Ok(pid) = name.parse::<i32>() {
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
    }
}

// ---------- Network policy ----------

fn sh(text: &str) -> Result<(), String> {
    egress::script("Wi-Fi uplink", text)
}

/// Hooks in insertion order. Each chain only ever matches the uplink interface, LAN
/// DNS while online, or LAN IPv6 forwarding while online.
const HOOKS: [(&str, &str, &str, &str); 7] = [
    ("iptables", "filter", "INPUT", "IN"),
    ("iptables", "filter", "FORWARD", "FWD"),
    ("iptables", "nat", "POSTROUTING", "NAT"),
    ("iptables", "mangle", "FORWARD", "MSS"),
    ("iptables", "nat", "PREROUTING", "DNS"),
    ("iptables", "nat", "OUTPUT", "OUT"),
    ("ip6tables", "filter", "FORWARD", "V6"),
];

/// Chains and hooks, with the interface guards that hold whether or not it is online:
/// nothing from the upstream network may reach the device or the LAN unasked.
fn firewall_script() -> String {
    let p = PREFIX;
    let mut out = String::from("set -eu\n");
    for (bin, table, _, chain) in HOOKS {
        out.push_str(&format!(
            "{bin} -w 2 -t {table} -N {p}_{chain} 2>/dev/null || {bin} -w 2 -t {table} -F {p}_{chain}\n"
        ));
    }
    out.push_str(&format!(
        "iptables -w 2 -A {p}_IN -i {IFACE} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -w 2 -A {p}_IN -i {IFACE} -p udp --sport 67 --dport 68 -j ACCEPT
iptables -w 2 -A {p}_IN -i {IFACE} -j DROP
iptables -w 2 -A {p}_FWD -i br-lan -o {IFACE} -j ACCEPT
iptables -w 2 -A {p}_FWD -i {IFACE} -o br-lan -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -w 2 -A {p}_FWD -i {IFACE} -j DROP
iptables -w 2 -t nat -A {p}_NAT -o {IFACE} -j MASQUERADE
iptables -w 2 -t mangle -A {p}_MSS -o {IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
iptables -w 2 -t mangle -A {p}_MSS -i {IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
"
    ));
    out.push_str(&hook_script());
    out
}

fn hook_script() -> String {
    let mut out = String::new();
    for (bin, table, hook, chain) in HOOKS {
        let c = format!("{PREFIX}_{chain}");
        if bin == "iptables" && table == "filter" && hook == "FORWARD" && chain == "FWD" {
            // Place `OUUP_FWD` AFTER any active tunnel kill-switch (`OUWG_FWD`/`OUCL_FWD`
            // and `_HOLD`) so `OUUP_FWD -i br-lan -o ou-sta0 -j ACCEPT` can never bypass a
            // selected client's fail-closed tunnel guard when Wi-Fi uplink starts after it.
            out.push_str(&format!(
                "while iptables -w 2 -t filter -C FORWARD -j {c} 2>/dev/null; do iptables -w 2 -t filter -D FORWARD -j {c} || break; done\n\
                 pos=$(iptables -w 2 -t filter -S FORWARD | awk '$1 == \"-A\" && $2 == \"FORWARD\" {{ n++; if ($0 ~ /-j OU(WG|CL)_(FWD|HOLD)($| )/) last = n }} END {{ print last + 1 }}') && iptables -w 2 -t filter -I FORWARD \"$pos\" -j {c} 2>/dev/null || iptables -w 2 -t filter -A FORWARD -j {c}\n"
            ));
        } else {
            out.push_str(&format!(
                "{bin} -w 2 -t {table} -C {hook} -j {c} 2>/dev/null || {bin} -w 2 -t {table} -I {hook} 1 -j {c}\n"
            ));
        }
    }
    out
}

/// Exits non-zero unless every chain is hooked (a firmware firewall reload drops hooks).
fn hooks_check() -> String {
    let mut out = String::from("set -e\n");
    for (bin, table, hook, chain) in HOOKS {
        out.push_str(&format!(
            "{bin} -w 2 -t {table} -C {hook} -j {PREFIX}_{chain} 2>/dev/null\n"
        ));
    }
    out
}

fn cleanup_script() -> String {
    let mut out = String::new();
    for (bin, table, hook, chain) in HOOKS {
        let c = format!("{PREFIX}_{chain}");
        out.push_str(&format!(
            "while {bin} -w 2 -t {table} -C {hook} -j {c} 2>/dev/null; do {bin} -w 2 -t {table} -D {hook} -j {c} || break; done\n{bin} -w 2 -t {table} -F {c} 2>/dev/null || true\n{bin} -w 2 -t {table} -X {c} 2>/dev/null || true\n"
        ));
    }
    for prio in [PRIO_SOURCE, PRIO_MAIN, PRIO_ALL, PRIO_TS_MAIN, PRIO_TS] {
        out.push_str(&format!(
            "while ip -4 rule del priority {prio} 2>/dev/null; do :; done\n"
        ));
    }
    out.push_str(&format!(
        "ip -4 route flush table {TABLE} 2>/dev/null || true\n{}",
        resolver_release()
    ));
    out
}

/// Empties the resolver list only while it is still the one the uplink wrote.
fn resolver_release() -> String {
    format!("if grep -q '^{RESOLV_TAG}' {RESOLV} 2>/dev/null; then : > {RESOLV}; fi\n")
}

/// Whether the router has no resolver of its own: the firmware's list exists but is empty.
fn resolver_missing() -> bool {
    fs::read_to_string(RESOLV).is_ok_and(|s| !s.lines().any(|l| l.starts_with("nameserver")))
}

/// The uplink table and the source rule, for a lease.
fn lease_script(l: &Lease) -> String {
    format!(
        "set -eu
ip -4 route flush table {TABLE} 2>/dev/null || true
ip -4 route replace {subnet} dev {IFACE} src {ip} table {TABLE}
ip -4 route replace default via {gw} dev {IFACE} src {ip} table {TABLE}
while ip -4 rule del priority {PRIO_SOURCE} 2>/dev/null; do :; done
ip -4 rule add priority {PRIO_SOURCE} from {ip} table {TABLE}
",
        subnet = l.subnet(),
        ip = l.ip,
        gw = l.gateway
    )
}

/// Everything onto the uplink: rules, DNS redirect and IPv6 hold for LAN devices.
/// Devices routed by WireGuard or Clash keep their own DNS.
#[cfg(test)]
fn online_script(l: &Lease) -> String {
    online_script_with_doh(l, &crate::dns_doh::UplinkCoverage::none())
}

/// Like `online_script`; yields `OUUP_DNS` and `OUUP_OUT` ONLY for the exact traffic scope
/// that Local DoH is actively intercepting (so router-only LAN mode or disabled host DoH
/// never loses Wi-Fi uplink DNS fallback).
fn online_script_with_doh(l: &Lease, cov: &crate::dns_doh::UplinkCoverage) -> String {
    let (p, dns) = (PREFIX, l.resolver());
    let mut out = format!(
        "set -eu
while ip -4 rule del priority {PRIO_MAIN} 2>/dev/null; do :; done
while ip -4 rule del priority {PRIO_ALL} 2>/dev/null; do :; done
ip -4 rule add priority {PRIO_MAIN} table main suppress_prefixlength 0
ip -4 rule add priority {PRIO_ALL} table {TABLE}
while ip -4 rule del priority {PRIO_TS_MAIN} 2>/dev/null; do :; done
while ip -4 rule del priority {PRIO_TS} 2>/dev/null; do :; done
ip -4 rule add priority {PRIO_TS_MAIN} fwmark {TS_MARK} table main suppress_prefixlength 0
ip -4 rule add priority {PRIO_TS} fwmark {TS_MARK} table {TABLE}
if [ -f {RESOLV} ] && {{ grep -q '^{RESOLV_TAG}' {RESOLV} || ! grep -q '^nameserver' {RESOLV}; }}; then
\tprintf '{RESOLV_TAG}\\nnameserver {dns}\\n' > {RESOLV}
fi
iptables -w 2 -t nat -F {p}_DNS
iptables -w 2 -t nat -F {p}_OUT
ip6tables -w 2 -F {p}_V6
"
    );
    let doh_mark = crate::dns_doh::BYPASS_MARK;
    for proto in ["udp", "tcp"] {
        if !cov.lan_all && !cov.ts_exit_node {
            let exclude_router = cov
                .lan_router_ip
                .as_deref()
                .map(|ip| format!(" ! -d {ip}/32"))
                .unwrap_or_default();
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_DNS -i br-lan -m mark --mark 0/{TUNNEL_MARKS}{exclude_router} -p {proto} --dport 53 -j DNAT --to-destination {dns}\n"
            ));
        }
        if cov.host {
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_OUT -o {IFACE} -m mark --mark {doh_mark}/{doh_mark} ! -d {dns} -p {proto} --dport 53 -j DNAT --to-destination {dns}\n"
            ));
        } else {
            out.push_str(&format!(
                "iptables -w 2 -t nat -A {p}_OUT -o {IFACE} ! -d {dns} -p {proto} --dport 53 -j DNAT --to-destination {dns}\n"
            ));
        }
    }
    out.push_str(&format!(
        "ip6tables -w 2 -A {p}_V6 -i br-lan -o br-lan -j RETURN\nip6tables -w 2 -A {p}_V6 -i br-lan -j REJECT\n"
    ));
    out
}

/// Mark cleanup necessary *before* invoking a fallible script: it can install policy
/// and then fail while adding DNS or V6. The error handler must not trust old flags.
#[cfg(test)]
fn install_online(
    routing: &mut bool,
    lease: &Lease,
    run: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    install_online_with_doh(routing, lease, &crate::dns_doh::UplinkCoverage::none(), run)
}

fn install_online_with_doh(
    routing: &mut bool,
    lease: &Lease,
    cov: &crate::dns_doh::UplinkCoverage,
    run: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    *routing = true;
    run(&online_script_with_doh(lease, cov))
}

#[cfg(test)]
fn firewall_restore_script(lease: Option<&Lease>, routing: bool) -> Result<String, String> {
    firewall_restore_script_with_doh(lease, routing, &crate::dns_doh::UplinkCoverage::none())
}

fn firewall_restore_script_with_doh(
    lease: Option<&Lease>,
    routing: bool,
    cov: &crate::dns_doh::UplinkCoverage,
) -> Result<String, String> {
    let mut script = firewall_script();
    if routing {
        script.push_str(&online_script_with_doh(
            lease.ok_or("Missing Wi-Fi lease during firewall recovery")?,
            cov,
        ));
    }
    Ok(script)
}

fn offline_script() -> String {
    let p = PREFIX;
    format!(
        "while ip -4 rule del priority {PRIO_MAIN} 2>/dev/null; do :; done
while ip -4 rule del priority {PRIO_ALL} 2>/dev/null; do :; done
while ip -4 rule del priority {PRIO_TS_MAIN} 2>/dev/null; do :; done
while ip -4 rule del priority {PRIO_TS} 2>/dev/null; do :; done
iptables -w 2 -t nat -F {p}_DNS 2>/dev/null || true
iptables -w 2 -t nat -F {p}_OUT 2>/dev/null || true
ip6tables -w 2 -F {p}_V6 2>/dev/null || true
{}",
        resolver_release()
    )
}

fn ip_rules() -> String {
    egress::run("ip", &["-4", "rule", "show"]).unwrap_or_default()
}

/// Whether `rules` (the output of `ip -4 rule show`) holds the lease's source rule and,
/// for `online`, everything that puts traffic on the uplink.
fn rules_present(rules: &str, online: bool) -> bool {
    let has = |prio: &str| rules.lines().any(|l| l.starts_with(&format!("{prio}:")));
    has(PRIO_SOURCE)
        && (!online
            || (has(PRIO_MAIN)
                && has(PRIO_ALL)
                && has(PRIO_TS_MAIN)
                && has(PRIO_TS)
                && !resolver_missing()))
}

/// What the connectivity check found.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Probe {
    Online,
    /// Something answered for the resolver with a page of its own: a network that wants a
    /// web login first. The login page, when the answer named one.
    Portal(Option<String>),
    Unreachable,
}

/// HTTP endpoints of public resolvers, addressed by IP so the check needs no DNS. Each
/// has a recognisable answer; a redirect or any other page instead is a login portal.
/// Not port 53: DNS leaving over the uplink is redirected to the upstream network's own
/// resolver, which answers even when that network has no internet.
/// Whether a body is the endpoint's real answer.
type Answer = fn(&str) -> bool;
/// What an endpoint's real answer looks like.
#[derive(Clone, Copy)]
enum Expect {
    /// 200 with a body the function recognises.
    Body(Answer),
    /// A permanent redirect to exactly this address: the endpoint's own move to HTTPS,
    /// which no login portal sends.
    Redirect(&'static str),
}
impl Expect {
    fn met(self, status: u16, location: Option<&str>, body: &str) -> bool {
        match self {
            Expect::Body(valid) => status == 200 && valid(body),
            Expect::Redirect(to) => matches!(status, 301 | 308) && location == Some(to),
        }
    }
}
/// Balanced across mainland China (AliDNS, DNSPod) and global anycast (Cloudflare
/// primary + secondary), all raw IPv4 over HTTP/80 so probing never depends on DNS
/// and cleanly distinguishes captive portals from real internet access.
const PROBES: [(Ipv4Addr, &str, Expect); 4] = [
    (
        Ipv4Addr::new(223, 5, 5, 5),
        "/resolve?name=alidns.com&type=1",
        Expect::Body(alidns_answer),
    ),
    (
        Ipv4Addr::new(119, 29, 29, 29),
        "/d?dn=qq.com",
        Expect::Body(dnspod_answer),
    ),
    (
        Ipv4Addr::new(1, 1, 1, 1),
        "/cdn-cgi/trace",
        Expect::Redirect("https://1.1.1.1/cdn-cgi/trace"),
    ),
    (
        Ipv4Addr::new(1, 0, 0, 1),
        "/cdn-cgi/trace",
        Expect::Redirect("https://1.0.0.1/cdn-cgi/trace"),
    ),
];
/// Opened by a browser when a portal gave no address of its own; any portal intercepts it.
const PORTAL_FALLBACK: &str = "http://neverssl.com/";

fn alidns_answer(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    compact.starts_with('{') && compact.contains("\"Status\":0")
}

fn dnspod_answer(body: &str) -> bool {
    let t = body.trim();
    !t.is_empty() && t.split([';', ',']).all(|ip| ip.parse::<Ipv4Addr>().is_ok())
}

fn run_single_probe(ip: Ipv4Addr, idx: usize, timeout: Duration) -> Probe {
    let (target, path, expect) = PROBES[idx];
    let Some((status, location, body)) = http_get(ip, target, path, timeout) else {
        return Probe::Unreachable;
    };
    if expect.met(status, location.as_deref(), &body) {
        Probe::Online
    } else {
        let base = format!("http://{target}{path}");
        Probe::Portal(portal_url(&base, location.as_deref(), &body))
    }
}

/// Zero-bias adaptive probe runner:
/// - When a previous probe succeeded (`preferred = Some(idx)`), fast-paths that single
///   target first (1 socket, minimal radio wake-up regardless of region).
/// - On initial connect, lease change, or fast-path failure, races the remaining targets
///   concurrently via `mpsc` and returns `Probe::Online` immediately on the first winner
///   without waiting for slow/blocked regions to time out.
fn probe_adaptive<F>(count: usize, preferred: &mut Option<usize>, run: F) -> Probe
where
    F: Fn(usize, Duration) -> Probe + Send + Sync + 'static,
{
    let mut portal = None;
    let skip = preferred.filter(|&i| i < count);
    if let Some(idx) = skip {
        match run(idx, Duration::from_millis(2000)) {
            Probe::Online => return Probe::Online,
            Probe::Portal(url) => portal = Some(url),
            Probe::Unreachable => {}
        }
    }
    let run = std::sync::Arc::new(run);
    let (tx, rx) = std::sync::mpsc::channel();
    for idx in 0..count {
        if skip == Some(idx) {
            continue;
        }
        let tx = tx.clone();
        let run = std::sync::Arc::clone(&run);
        std::thread::spawn(move || {
            let _ = tx.send((idx, run(idx, Duration::from_millis(2500))));
        });
    }
    drop(tx);
    for (idx, res) in rx {
        match res {
            Probe::Online => {
                *preferred = Some(idx);
                return Probe::Online;
            }
            Probe::Portal(url) if portal.is_none() => portal = Some(url),
            _ => {}
        }
    }
    *preferred = None;
    portal.map_or(Probe::Unreachable, Probe::Portal)
}

/// The check, from the uplink address. Packets bound to that address follow the source
/// rule, so it works whichever link carries other traffic.
fn probe(ip: Ipv4Addr, preferred: &mut Option<usize>) -> Probe {
    probe_adaptive(PROBES.len(), preferred, move |idx, timeout| {
        run_single_probe(ip, idx, timeout)
    })
}

/// The login page a portal's answer points at: its redirect, else a URL in a meta refresh
/// or script, made absolute against the probed URL. Only plain http(s) URLs pass.
fn portal_url(base: &str, location: Option<&str>, body: &str) -> Option<String> {
    let from_body = || {
        let lower = body.to_ascii_lowercase();
        [
            "url=",
            "location.href=",
            "location.href = ",
            "location=",
            "location.replace(",
        ]
        .iter()
        .find_map(|key| {
            let at = lower.find(key)? + key.len();
            let rest = body[at..].trim_start_matches(['\'', '"', ' ', '(']);
            let end = rest
                .find(['\'', '"', ' ', '>', ';', ')'])
                .unwrap_or(rest.len());
            Some(rest[..end].to_string())
        })
    };
    let raw = location.map(str::to_string).or_else(from_body)?;
    let raw = raw.trim();
    let url = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        let path = raw.strip_prefix('/')?;
        let host_end = base[7..].find('/').map_or(base.len(), |i| i + 7);
        format!("{}/{path}", &base[..host_end])
    };
    (url.len() <= 512 && !url.chars().any(|c| c.is_control() || c.is_whitespace())).then_some(url)
}

fn sockaddr(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    a.sin_family = libc::AF_INET as libc::sa_family_t;
    a.sin_port = port.to_be();
    a.sin_addr = libc::in_addr {
        s_addr: u32::from(ip).to_be(),
    };
    a
}

/// A TCP connection from `source` on the uplink interface.
fn connect_from(
    source: Ipv4Addr,
    target: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> Option<TcpStream> {
    unsafe {
        let fd = libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        );
        if fd < 0 {
            return None;
        }
        let ok = (|| {
            let dev = IFACE.as_bytes();
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev.as_ptr().cast(),
                dev.len() as libc::socklen_t,
            ) != 0
            {
                return false;
            }
            let local = sockaddr(source, 0);
            let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::bind(fd, (&local as *const libc::sockaddr_in).cast(), len) != 0 {
                return false;
            }
            let remote = sockaddr(target, port);
            if libc::connect(fd, (&remote as *const libc::sockaddr_in).cast(), len) == 0 {
                return true;
            }
            if *libc::__errno_location() != libc::EINPROGRESS {
                return false;
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            if libc::poll(&mut pfd, 1, timeout.as_millis() as i32) != 1 {
                return false;
            }
            let mut err: libc::c_int = 0;
            let mut elen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut err as *mut libc::c_int).cast(),
                &mut elen,
            ) == 0
                && err == 0
        })();
        if !ok {
            libc::close(fd);
            return None;
        }
        let stream = TcpStream::from_raw_fd(fd);
        (stream.set_nonblocking(false).is_ok()
            && stream.set_read_timeout(Some(timeout)).is_ok()
            && stream.set_write_timeout(Some(timeout)).is_ok())
        .then_some(stream)
    }
}

/// `GET http://<target><path>` from the uplink address: status, Location and up to 16 KiB
/// of body. None when nothing answered.
fn http_get(
    source: Ipv4Addr,
    target: Ipv4Addr,
    path: &str,
    timeout: Duration,
) -> Option<(u16, Option<String>, String)> {
    let mut stream = connect_from(source, target, 80, timeout)?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let deadline = Instant::now() + timeout;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while raw.len() < 16384 && Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    parse_http_bytes(&raw)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_http_bytes(raw: &[u8]) -> Option<(u16, Option<String>, String)> {
    let (head_bytes, body_bytes) = match find_bytes(raw, b"\r\n\r\n") {
        Some(pos) => (&raw[..pos], &raw[pos + 4..]),
        None => (raw, &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines();
    let status = lines
        .next()?
        .strip_prefix("HTTP/1.")?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let location = lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("location")
            .then(|| v.trim().to_string())
    });
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if chunked {
        String::from_utf8_lossy(&dechunk_bytes(body_bytes)).into_owned()
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    Some((status, location, body))
}

#[cfg(test)]
fn parse_http(text: &str) -> Option<(u16, Option<String>, String)> {
    parse_http_bytes(text.as_bytes())
}

fn dechunk_bytes(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = find_bytes(body, b"\r\n") {
        let size_line = String::from_utf8_lossy(&body[..pos]);
        let rest = &body[pos + 2..];
        let Ok(n) = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
        else {
            break;
        };
        if n == 0 || rest.len() < n {
            out.extend_from_slice(&rest[..rest.len().min(n)]);
            break;
        }
        out.extend_from_slice(&rest[..n]);
        let Some(tail) = rest[n..].strip_prefix(b"\r\n") else {
            break;
        };
        body = tail;
    }
    out
}

// ---------- Supervisor ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Off,
    Unavailable,
    Connecting,
    ObtainingIp,
    Checking,
    Online,
    NoInternet,
    /// Associated with an address, but the network answers with its own login page.
    NeedsLogin,
    /// Login mode: traffic is on the uplink until the login is done or the window ends.
    LoggingIn,
}

impl State {
    /// One character for the screen's `R` record.
    pub fn code(self) -> char {
        match self {
            State::Off => 'o',
            State::Unavailable => 'u',
            State::Connecting => 'c',
            State::ObtainingIp => 'd',
            State::Checking => 'k',
            State::Online => 'n',
            State::NoInternet => 'i',
            State::NeedsLogin => 'p',
            State::LoggingIn => 'g',
        }
    }
}

#[derive(Clone)]
struct Link {
    ssid: String,
    bssid: String,
    frequency: u32,
    network_id: Option<u64>,
}

#[derive(Clone)]
struct Snapshot {
    state: State,
    reason: Option<String>,
    link: Option<Link>,
    signal: Option<i32>,
    lease: Option<Lease>,
    online: bool,
    /// Monotonic `CLOCK_BOOTTIME` seconds when the relay entered `online` (immune to wall-clock jumps).
    online_since: Option<u64>,
    /// The login page the network's portal pointed at.
    portal_url: Option<String>,
    /// Interface counters when it was added, so traffic counts from then.
    rx_base: u64,
    tx_base: u64,
}

impl Snapshot {
    const fn new() -> Self {
        Self {
            state: State::Off,
            reason: None,
            link: None,
            signal: None,
            lease: None,
            online: false,
            online_since: None,
            portal_url: None,
            rx_base: 0,
            tx_base: 0,
        }
    }

    fn online_for(&self) -> Option<u64> {
        crate::clock_sync::boot_seconds().checked_sub(self.online_since?)
    }

    fn online_epoch(&self) -> Option<u64> {
        now_secs().checked_sub(self.online_for()?)
    }
}

/// The supervisor's own state: the snapshot plus the processes it runs.
struct Runtime {
    view: Snapshot,
    supplicant: Option<Child>,
    dhcp: Option<Child>,
    /// The saved revision the supplicant configuration was last checked for, and the
    /// text written then: a save that leaves it unchanged must not drop the connection.
    written: Option<(u64, String)>,
    passes: u32,
    fails: u32,
    /// The online rules and DNS redirect are in place (online, or login mode).
    routing: bool,
    last_check: Option<Instant>,
    /// Last `PROBES` index that answered `Online` on the current lease (zero-bias fast path).
    last_probe: Option<usize>,
    /// When the hooks were last checked or installed.
    last_hooks: Option<Instant>,
    lost_since: Option<Instant>,
    /// The phy seen on the previous pass: a vdev is only added to a stable radio.
    last_phy: Option<String>,
    /// The interface was added by this run and not removed by it.
    created: bool,
    /// When the interface vanished without the agent removing it.
    losses: VecDeque<Instant>,
    /// The saved revision the relay was paused at.
    paused: Option<u64>,
    /// Last Local DoH interception coverage applied into `OUUP_DNS`/`OUUP_OUT`.
    doh_coverage: crate::dns_doh::UplinkCoverage,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Online after `PASSES_TO_JOIN` passing checks in a row, offline after
/// `FAILS_TO_DROP` failures in a row. Returns the new online flag.
fn judge(online: bool, passed: bool, passes: &mut u32, fails: &mut u32) -> bool {
    if passed {
        *passes = passes.saturating_add(1);
        *fails = 0;
    } else {
        *fails = fails.saturating_add(1);
        *passes = 0;
    }
    if online {
        *fails < FAILS_TO_DROP
    } else {
        *passes >= PASSES_TO_JOIN
    }
}

/// Adaptive probe cadence:
/// - Login mode or initial checking (`!online && fails == 0`): every `LOOP` (3 s).
/// - Online steady-state (`online && fails == 0`): every `CHECK_EVERY` (10 s).
/// - Online with a recent failure (`online && fails > 0`): accelerate to `LOOP` (3 s) so a
///   silently dead upstream Wi-Fi falls back to cellular in ~15–19 s instead of ~56 s.
/// - Offline dead Wi-Fi (`!online && fails > 0`): stay on `CHECK_EVERY` (10 s).
fn probe_interval(online: bool, fails: u32, login: bool) -> Duration {
    if login {
        LOOP
    } else if online {
        if fails > 0 {
            LOOP
        } else {
            CHECK_EVERY
        }
    } else if fails > 0 {
        CHECK_EVERY
    } else {
        LOOP
    }
}

fn go_offline(rt: &mut Runtime) {
    if rt.routing {
        let _ = sh(&offline_script());
        crate::egress::notify_uplink_change();
        log_line("uplink: traffic back on the cellular link");
    }
    rt.routing = false;
    rt.view.online = false;
    rt.view.online_since = None;
    rt.last_probe = None;
}

/// Whether login mode is on; an elapsed window is cleared.
fn login_active() -> bool {
    let mut login = LOGIN.lock().unwrap_or_else(|e| e.into_inner());
    if login.is_some_and(|until| Instant::now() >= until) {
        *login = None;
        log_line("uplink: login mode ended");
    }
    login.is_some()
}

fn login_left() -> Option<u64> {
    LOGIN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map(|until| until.saturating_duration_since(Instant::now()).as_secs())
}

fn flush_uplink_addrs() {
    let _ = sh(&format!(
        "while ip -4 rule del priority {PRIO_SOURCE} 2>/dev/null; do :; done\nip -4 route flush table {TABLE} 2>/dev/null || true\nip -4 addr flush dev {IFACE} 2>/dev/null || true\n"
    ));
}

fn drop_lease(rt: &mut Runtime) {
    let lease_file = format!("{RUN}/lease");
    let had_state = rt.dhcp.is_some()
        || rt.view.lease.is_some()
        || rt.view.online
        || Path::new(&lease_file).exists();
    go_offline(rt);
    stop(&mut rt.dhcp);
    let _ = fs::remove_file(&lease_file);
    rt.view.lease = None;
    if had_state {
        flush_uplink_addrs();
    }
    rt.passes = 0;
    rt.fails = 0;
    rt.last_check = None;
    rt.view.portal_url = None;
}

/// Everything down: processes, interface, rules and chains.
fn teardown(rt: &mut Runtime) {
    drop_lease(rt);
    stop(&mut rt.supplicant);
    GENERATION.fetch_add(1, Ordering::Relaxed);
    kill_stale();
    delete_iface();
    let _ = sh(&cleanup_script());
    rt.created = false;
    rt.last_hooks = None;
    rt.written = None;
    rt.view.link = None;
    rt.view.signal = None;
    rt.lost_since = None;
}

fn prepare_run_dir() -> Result<(), String> {
    fs::create_dir_all(ctrl_dir()).map_err(|_| "Cannot create the uplink runtime directory")?;
    fs::set_permissions(RUN, fs::Permissions::from_mode(0o700))
        .map_err(|_| "Cannot protect the uplink runtime directory")?;
    let script = Path::new(RUN).join("dhcp.sh");
    if fs::read_to_string(&script).ok().as_deref() != Some(DHCP_SCRIPT) {
        storage::atomic_write(&script, DHCP_SCRIPT.as_bytes())
            .map_err(|_| "Cannot write the DHCP hook")?;
    }
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))
        .map_err(|_| "Cannot write the DHCP hook".into())
}

/// Copies the supplicant's events (wrong password, network not found…) into the log
/// through an attached control socket; its stdout is block-buffered in a pipe.
fn monitor(generation: u64) {
    std::thread::spawn(move || {
        let local = PathBuf::from(format!("{RUN}/monitor-{}-{generation}", std::process::id()));
        while GENERATION.load(Ordering::Relaxed) == generation {
            let _ = fs::remove_file(&local);
            let attached = UnixDatagram::bind(&local).ok().filter(|sock| {
                sock.set_read_timeout(Some(Duration::from_secs(5))).is_ok()
                    && sock.connect(ctrl_dir().join(IFACE)).is_ok()
                    && sock.send(b"ATTACH").is_ok()
            });
            let Some(sock) = attached else {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            };
            let mut buf = vec![0u8; 4096];
            let mut idle = 0;
            while GENERATION.load(Ordering::Relaxed) == generation {
                match sock.recv(&mut buf) {
                    Ok(n) => {
                        idle = 0;
                        let text = String::from_utf8_lossy(&buf[..n]);
                        if let Some(event) = text.strip_prefix('<').and_then(|t| t.split_once('>'))
                        {
                            log_line(event.1);
                        }
                    }
                    // Quiet for a minute: check the supplicant is still there.
                    Err(_) => {
                        idle += 1;
                        if idle >= 12 {
                            if sock.send(b"PING").is_err() {
                                break;
                            }
                            idle = 0;
                        }
                    }
                }
            }
        }
        let _ = fs::remove_file(&local);
    });
}

fn ensure_supplicant(rt: &mut Runtime, s: &Settings) -> Result<(), String> {
    let conf = Path::new(RUN).join("wpa.conf");
    if rt.written.as_ref().map(|w| w.0) != Some(s.revision) {
        let text = supplicant_config(s);
        if rt.written.as_ref().map(|w| &w.1) != Some(&text) {
            storage::atomic_write(&conf, text.as_bytes())
                .map_err(|_| "Cannot write the Wi-Fi client configuration")?;
            if alive(&mut rt.supplicant) {
                let _ = wpa("RECONFIGURE", Duration::from_secs(3));
            }
        }
        rt.written = Some((s.revision, text));
    }
    if alive(&mut rt.supplicant) {
        return Ok(());
    }
    let program =
        find_tool("wpa_supplicant").ok_or("wpa_supplicant is not installed on this device")?;
    let _ = fs::remove_file(ctrl_dir().join(IFACE));
    let conf = conf.to_string_lossy().to_string();
    rt.supplicant = Some(spawn(
        &program,
        &["-i", IFACE, "-D", "nl80211", "-c", &conf],
    )?);
    monitor(GENERATION.fetch_add(1, Ordering::Relaxed) + 1);
    Ok(())
}

fn read_link(rt: &mut Runtime) {
    let status = wpa("STATUS", Duration::from_secs(2)).unwrap_or_default();
    if kv(&status, "wpa_state").as_deref() == Some("COMPLETED") {
        rt.view.link = Some(Link {
            ssid: kv(&status, "ssid")
                .and_then(|s| unescape(&s))
                .unwrap_or_default(),
            bssid: kv(&status, "bssid").unwrap_or_default(),
            frequency: kv(&status, "freq")
                .and_then(|f| f.parse().ok())
                .unwrap_or(0),
            network_id: kv(&status, "id_str").and_then(|s| s.strip_prefix("ou")?.parse().ok()),
        });
        rt.view.signal = wpa("SIGNAL_POLL", Duration::from_secs(2))
            .ok()
            .and_then(|r| kv(&r, "RSSI"))
            .and_then(|v| v.parse().ok());
    } else {
        rt.view.link = None;
        rt.view.signal = None;
    }
}

/// The firmware has finished booting (or the device has been up for a while).
fn booted() -> bool {
    fs::read_to_string("/tmp/zte_boot_done").is_ok_and(|v| v.trim() == "1")
        || fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|u| u.split('.').next()?.parse::<u64>().ok())
            .is_some_and(|secs| secs > 180)
}

fn counters() -> (u64, u64) {
    let read = |f: &str| {
        fs::read_to_string(format!("/sys/class/net/{IFACE}/statistics/{f}"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    (read("rx_bytes"), read("tx_bytes"))
}

fn step(rt: &mut Runtime, s: &Settings) -> Result<(), String> {
    if !s.enabled {
        *LOGIN.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if rt.view.state != State::Off || iface_exists() || rt.supplicant.is_some() {
            teardown(rt);
        }
        rt.view.state = State::Off;
        rt.view.reason = None;
        return Ok(());
    }
    if rt.paused.is_some() && rt.paused != Some(s.revision) {
        rt.paused = None;
        rt.losses.clear();
    }
    if rt.paused.is_some() {
        rt.view.state = State::Unavailable;
        rt.view.reason = Some(PAUSED.into());
        return Ok(());
    }
    if !iface_exists() {
        // Gone with a firmware Wi-Fi reload (or never made): start over on the new radio.
        if rt.created {
            rt.created = false;
            rt.losses.push_back(Instant::now());
            rt.losses.retain(|t| t.elapsed() < LOSS_WINDOW);
            log_line("uplink: the client interface disappeared");
        }
        if rt.supplicant.is_some() || rt.view.lease.is_some() {
            teardown(rt);
        }
        if rt.losses.len() >= LOSSES_TO_PAUSE {
            teardown(rt);
            rt.paused = Some(s.revision);
            rt.view.state = State::Unavailable;
            rt.view.reason = Some(PAUSED.into());
            return Ok(());
        }
        if !booted() {
            rt.view.state = State::Unavailable;
            rt.view.reason = Some(BOOTING.into());
            return Ok(());
        }
        let radio = radio();
        let stable = radio.phy.is_some() && radio.phy == rt.last_phy;
        rt.last_phy = radio.phy.clone();
        if !stable {
            rt.view.state = State::Unavailable;
            rt.view.reason = Some(if radio.phy.is_none() {
                "The Wi-Fi radio is off; turn the hotspot on first".into()
            } else {
                "Waiting for the Wi-Fi radio to settle".into()
            });
            return Ok(());
        }
        if find_tool("wpa_supplicant").is_none() {
            return Err("wpa_supplicant is not installed on this device".into());
        }
        if find_tool("udhcpc").is_none() {
            return Err("udhcpc is not installed on this device".into());
        }
        prepare_run_dir()?;
        sh(&firewall_script())?;
        create_iface(&radio)?;
        rt.last_hooks = Some(Instant::now());
        rt.created = true;
        rt.written = None;
        (rt.view.rx_base, rt.view.tx_base) = counters();
        log_line(&format!(
            "uplink: client interface added on {}",
            radio.phy.unwrap_or_default()
        ));
    } else if rt.last_hooks.is_none_or(|t| t.elapsed() >= HOOKS_EVERY) {
        rt.last_hooks = Some(Instant::now());
        if egress::run("sh", &["-c", &hooks_check()]).is_err() {
            // Rebuilding flushes DNS/OUT/V6. Restore dynamic rules in the same checked
            // script, rather than trusting routing=true and leaving those chains empty.
            sh(&firewall_restore_script_with_doh(
                rt.view.lease.as_ref(),
                rt.routing,
                &rt.doh_coverage,
            )?)?;
        }
    }
    let was_running = rt.supplicant.is_some();
    if was_running && !alive(&mut rt.supplicant) {
        let last = LOGS.lock().unwrap().back().cloned().unwrap_or_default();
        log_line(&format!("uplink: wpa_supplicant exited: {last}"));
    }
    ensure_supplicant(rt, s)?;
    let before = rt.view.link.as_ref().and_then(|l| l.network_id);
    read_link(rt);
    let Some(link) = rt.view.link.as_ref() else {
        let lost = *rt.lost_since.get_or_insert_with(Instant::now);
        go_offline(rt);
        if lost.elapsed() >= RELEASE_AFTER {
            drop_lease(rt);
        }
        rt.view.state = State::Connecting;
        rt.view.reason = join_problem().map(String::from);
        return Ok(());
    };
    rt.lost_since = None;
    if before.is_some() && before != link.network_id {
        // Another saved network: the old lease belongs to the old one.
        drop_lease(rt);
    }
    if !alive(&mut rt.dhcp) {
        let udhcpc = find_tool("udhcpc").ok_or("udhcpc is not installed on this device")?;
        let script = format!("{RUN}/dhcp.sh");
        rt.dhcp = Some(spawn(
            &udhcpc,
            &[
                "-f", "-R", "-i", IFACE, "-s", &script, "-t", "4", "-T", "3", "-A", "5",
            ],
        )?);
    }
    let lease = fs::read_to_string(format!("{RUN}/lease"))
        .ok()
        .and_then(|t| parse_lease(&t));
    let Some(lease) = lease else {
        if rt.view.lease.is_some() {
            drop_lease(rt);
        }
        rt.view.state = State::ObtainingIp;
        rt.view.reason = None;
        return Ok(());
    };
    if lan_networks()
        .iter()
        .any(|lan| overlaps(*lan, lease.network()))
    {
        let should_flush = rt.view.lease.is_some() || rt.view.state != State::NoInternet;
        go_offline(rt);
        rt.view.lease = None;
        if should_flush {
            flush_uplink_addrs();
        }
        rt.view.state = State::NoInternet;
        rt.view.reason = Some(format!(
            "The upstream network {} overlaps the LAN; change the LAN address",
            lease.subnet()
        ));
        return Ok(());
    }
    // One read of the rules serves both checks of a pass, unless the pass rewrote them.
    let mut rules = Some(ip_rules());
    if rt.view.lease.as_ref() != Some(&lease)
        || !rules_present(rules.as_deref().unwrap_or(""), false)
    {
        rules = None;
        go_offline(rt);
        sh(&lease_script(&lease))?;
        rt.view.lease = Some(lease.clone());
        rt.passes = 0;
        rt.fails = 0;
        rt.last_check = None;
        rt.last_probe = None;
    }
    let login = login_active();
    let every = probe_interval(rt.view.online, rt.fails, login);
    if rt.last_check.is_none_or(|t| t.elapsed() >= every) {
        let result = probe(lease.ip, &mut rt.last_probe);
        rt.last_check = Some(Instant::now());
        match &result {
            Probe::Online => rt.view.portal_url = None,
            Probe::Portal(url) => {
                rt.view.portal_url = Some(url.clone().unwrap_or_else(|| PORTAL_FALLBACK.into()))
            }
            Probe::Unreachable => {}
        }
        let online = judge(
            rt.view.online,
            result == Probe::Online,
            &mut rt.passes,
            &mut rt.fails,
        );
        if online && !rt.view.online {
            rt.view.online = true;
            rt.view.online_since = Some(crate::clock_sync::boot_seconds());
            *LOGIN.lock().unwrap_or_else(|e| e.into_inner()) = None;
            log_line(&format!("uplink: traffic on Wi-Fi via {}", lease.gateway));
        } else if !online && rt.view.online {
            rt.view.online = false;
            rt.view.online_since = None;
        }
    }
    let route = rt.view.online || login_active();
    let mut doh_coverage = if rt.view.online && !login_active() {
        crate::dns_doh::uplink_coverage()
    } else {
        crate::dns_doh::UplinkCoverage::none()
    };
    if rt.view.online && !login_active() && crate::tailscale::exit_node_active() {
        doh_coverage.ts_exit_node = true;
    }
    if route
        && (!rt.routing
            || rt.doh_coverage != doh_coverage
            || !rules_present(&rules.take().unwrap_or_else(ip_rules), true))
    {
        let was_routing = rt.routing;
        install_online_with_doh(&mut rt.routing, &lease, &doh_coverage, sh)?;
        rt.doh_coverage = doh_coverage;
        if !was_routing && rt.routing {
            crate::egress::notify_uplink_change();
        }
        if !was_routing && !rt.view.online {
            log_line("uplink: login mode, traffic on Wi-Fi until the login is done");
        }
    } else if !route && rt.routing {
        go_offline(rt);
        rt.doh_coverage = crate::dns_doh::UplinkCoverage::none();
    }
    rt.view.state = if rt.view.online {
        State::Online
    } else if route {
        State::LoggingIn
    } else if rt.view.portal_url.is_some() {
        State::NeedsLogin
    } else if rt.fails > 0 {
        State::NoInternet
    } else {
        State::Checking
    };
    rt.view.reason = match rt.view.state {
        State::NeedsLogin => Some(NEEDS_LOGIN.into()),
        State::NoInternet => Some(NO_INTERNET.into()),
        _ => None,
    };
    Ok(())
}

/// Whether traffic is on the Wi-Fi uplink right now (otherwise it is on cellular).
pub(crate) fn online() -> bool {
    SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner()).online
}

/// True while the relay is in captive-portal web login mode (`logging_in`), so Local DoH
/// temporarily yields to the upstream network's DHCP DNS to reach portal login pages.
pub(crate) fn portal_active() -> bool {
    SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner()).state == State::LoggingIn
}

/// Wakes the uplink supervisor when Local DoH active state changes so `OUUP_DNS`/`OUUP_OUT`
/// reconcile immediately.
pub(crate) fn wake_from_dns() {
    wake();
}

fn publish(view: &Snapshot) {
    let portal_changed = {
        let mut last = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
        let changed = (last.state == State::LoggingIn) != (view.state == State::LoggingIn);
        // Each change of state goes to the agent log: when the relay dropped, and why.
        if last.state != view.state {
            let ssid = view
                .link
                .as_ref()
                .map(|l| format!(" {}", l.ssid))
                .unwrap_or_default();
            let reason = view
                .reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            eprintln!("[relay] {:?} -> {:?}{ssid}{reason}", last.state, view.state);
        }
        *last = view.clone();
        changed
    };
    if portal_changed {
        crate::dns_doh::wake();
    }
}

fn wake() {
    *WAKE.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    WAKE.1.notify_all();
}

/// Shared fail-closed path for configuration-load and step errors. Always run owned
/// cleanup, including when routing=false (a script might have partially succeeded).
fn fail_closed(rt: &mut Runtime, error: String, cleanup: impl FnOnce(&mut Runtime)) {
    cleanup(rt);
    rt.view.state = State::Unavailable;
    rt.view.reason = Some(error);
}

pub fn start() {
    std::thread::spawn(|| {
        kill_stale();
        // A previous agent's rules would keep all traffic on an uplink nobody checks;
        // this run puts them back once its own checks pass.
        let _ = sh(&offline_script());
        let mut rt = Runtime {
            view: Snapshot::new(),
            supplicant: None,
            dhcp: None,
            written: None,
            passes: 0,
            fails: 0,
            routing: false,
            last_check: None,
            last_probe: None,
            last_hooks: None,
            lost_since: None,
            last_phy: None,
            created: false,
            losses: VecDeque::new(),
            paused: None,
            doh_coverage: crate::dns_doh::UplinkCoverage::none(),
        };
        let mut first = true;
        let mut reconnect_seen = 0;
        loop {
            let pass = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match load() {
                    Ok(s) => {
                        let reconnect = RECONNECT.load(Ordering::Acquire);
                        if reconnect != reconnect_seen {
                            teardown(&mut rt);
                            *LOGIN.lock().unwrap_or_else(|e| e.into_inner()) = None;
                            rt.paused = None;
                            rt.losses.clear();
                            reconnect_seen = reconnect;
                        }
                        if first && !s.enabled {
                            // A previous agent may have left the interface and rules.
                            teardown(&mut rt);
                        }
                        if let Err(e) = step(&mut rt, &s) {
                            fail_closed(&mut rt, e, teardown);
                        }
                    }
                    Err(e) => fail_closed(&mut rt, e, teardown),
                }
            }));
            if pass.is_err() {
                eprintln!("[relay] supervisor pass panicked; failing closed and recovering");
                fail_closed(
                    &mut rt,
                    "relay supervisor recovered from panic".into(),
                    teardown,
                );
            }
            first = false;
            publish(&rt.view);
            let (lock, cvar) = &WAKE;
            let woken = lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut woken = cvar
                .wait_timeout_while(woken, LOOP, |w| !*w)
                .unwrap_or_else(|e| e.into_inner())
                .0;
            *woken = false;
        }
    });
}

// ---------- API ----------

fn traffic(view: &Snapshot) -> (u64, u64) {
    if !iface_exists() {
        return (0, 0);
    }
    let (rx, tx) = counters();
    (
        rx.saturating_sub(view.rx_base),
        tx.saturating_sub(view.tx_base),
    )
}

fn response(s: &Settings) -> Value {
    let view = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (rx, tx) = traffic(&view);
    let link = view.link.as_ref();
    let lease = view.lease.as_ref();
    json!({
        "revision": s.revision,
        "enabled": s.enabled,
        "state": view.state,
        "reason": view.reason,
        "ssid": link.map(|l| l.ssid.as_str()),
        "bssid": link.map(|l| l.bssid.as_str()),
        "frequency": link.map(|l| l.frequency),
        "band": link.map(|l| band(l.frequency)),
        "channel": link.and_then(|l| channel(l.frequency)),
        "network_id": link.and_then(|l| l.network_id),
        "signal": view.signal,
        "ip": lease.map(|l| l.ip.to_string()),
        "prefix": lease.map(|l| l.prefix),
        "gateway": lease.map(|l| l.gateway.to_string()),
        "dns": lease.map(|l| l.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>()).unwrap_or_default(),
        "online": view.online,
        "online_since": view.online_epoch(),
        "portal_url": view.portal_url,
        "login_remaining": login_left(),
        "online_for": view.online_for(),
        "rx_bytes": rx,
        "tx_bytes": tx,
        "networks": s.networks.iter().map(|n| json!({"id": n.id, "ssid": n.ssid, "security": n.security,
            "hidden": n.hidden, "avoid_dfs": n.avoid_dfs, "has_password": !n.password.is_empty()})).collect::<Vec<_>>(),
        "max_networks": MAX_NETWORKS,
        "tools": {"wpa_supplicant": find_tool("wpa_supplicant").is_some(), "udhcpc": find_tool("udhcpc").is_some()},
    })
}

pub fn get() -> (u16, Value) {
    match load() {
        Ok(s) => (200, json!({"ok": true, "data": response(&s)})),
        Err(e) => (500, json!({"ok": false, "error": e})),
    }
}

/// Build only the existing Update shape, preserving unedited secrets by saved ID.
/// Pure: tests exercise revision/identity/security/delete/reconnect without any I/O.
fn relay_edited(
    old: &Settings,
    action: &RelayAction,
    scan: &RelayScan,
    at: Instant,
) -> Result<(Settings, bool), String> {
    let mut edits: Vec<NetworkEdit> = old
        .networks
        .iter()
        .map(|n| NetworkEdit {
            id: Some(n.id),
            ssid: n.ssid.clone(),
            security: n.security,
            password: None,
            hidden: n.hidden,
            avoid_dfs: None,
        })
        .collect();
    let (revision, enabled, force) = match action {
        RelayAction::Save { revision, .. } | RelayAction::SaveScan { revision, .. } => {
            (*revision, None, false)
        }
        RelayAction::Connect { revision, id } => {
            let i = old
                .networks
                .iter()
                .position(|n| n.id == *id)
                .ok_or("Network not found; reload and try again")?;
            let entry = edits.remove(i);
            edits.insert(0, entry);
            (*revision, Some(true), true)
        }
        RelayAction::Reconnect { revision } => (*revision, Some(true), true),
        RelayAction::Disconnect { revision } => (*revision, Some(false), false),
        RelayAction::Delete { revision, id } => {
            let i = old
                .networks
                .iter()
                .position(|n| n.id == *id)
                .ok_or("Network not found; reload and try again")?;
            edits.remove(i);
            (
                *revision,
                if edits.is_empty() { Some(false) } else { None },
                true,
            )
        }
        RelayAction::Scan => return Err("Invalid relay action".into()),
    };
    if revision != old.revision {
        return Err("Configuration changed; reload and try again".into());
    }
    let new_edit = match action {
        RelayAction::Save {
            id,
            ssid,
            security,
            hidden,
            password,
            ..
        } => Some(NetworkEdit {
            id: if *id == 0 { None } else { Some(*id) },
            ssid: ssid.clone(),
            security: *security,
            hidden: *hidden,
            avoid_dfs: None,
            password: password.0.clone(),
        }),
        RelayAction::SaveScan {
            generation,
            index,
            id,
            password,
            ..
        } => {
            let seen = scan.choice(*generation, *index, at)?;
            let security = seen.security.ok_or("Unsupported Wi-Fi security")?;
            Some(NetworkEdit {
                id: if *id == 0 { None } else { Some(*id) },
                ssid: seen.ssid.clone(),
                security,
                hidden: false,
                avoid_dfs: None,
                password: password.0.clone(),
            })
        }
        _ => None,
    };
    if let Some(edit) = new_edit {
        if edit.security == Security::Open && edit.password.is_some() {
            return Err("Open network needs no password".into());
        }
        if let Some(id) = edit.id {
            let slot = edits
                .iter_mut()
                .find(|n| n.id == Some(id))
                .ok_or("Network not found; reload and try again")?;
            *slot = edit;
        } else {
            if edits.len() >= MAX_NETWORKS {
                return Err("Saved Wi-Fi list is full".into());
            }
            edits.push(edit);
        }
    }
    let next = edited(
        old,
        Update {
            expected_revision: revision,
            enabled,
            networks: Some(edits),
        },
    )?;
    Ok((next, force))
}

/// Only called by the existing serialized screen job worker. No caller can supply
/// arbitrary Update JSON, shell text, control socket verbs, or a raw stored password.
pub fn relay_action(action: &RelayAction) -> (u16, Value) {
    if matches!(action, RelayAction::Scan) {
        // A restart must not recycle generation 1 into an old, still-open dialog.
        // Entropy is local only; never fall back to a timestamp/counter on failure.
        let mut bytes = [0u8; 8];
        let entropy = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
        let generation = u64::from_ne_bytes(bytes);
        {
            let mut scan = RELAY_SCAN.lock().unwrap_or_else(|e| e.into_inner());
            let previous = scan.generation;
            scan.begin(); // immediately invalidate old rows, even if entropy failed
            if entropy.is_err() || generation == 0 || generation == previous {
                scan.state = "failed";
                return (
                    503,
                    json!({"ok":false,"error":"Cannot start a fresh Wi-Fi scan"}),
                );
            }
            scan.generation = generation;
        }
        let result = scan_networks();
        let result = RELAY_SCAN.lock().unwrap_or_else(|e| e.into_inner()).finish(
            result,
            Instant::now(),
            now_secs(),
        );
        return match result {
            Ok(()) => (200, json!({"ok":true})),
            Err(e) => (503, json!({"ok":false,"error":e})),
        };
    }
    let result = (|| -> Result<(), String> {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old = load()?;
        let (next, force) = {
            let scan = RELAY_SCAN.lock().unwrap_or_else(|e| e.into_inner());
            relay_edited(&old, action, &scan, Instant::now())?
        };
        commit(&old, &next, force)
    })();
    match result {
        Ok(()) => (200, json!({"ok":true})),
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

/// Redacted cached rows only. No scan, control socket request, radio operation or tools.
/// The caller uses this settings load for both R and L so their revisions agree, and passes
/// the shared `status_now` epoch so `S.stamp - L.stamp` equals pure monotonic scan age.
pub fn screen_view_at(now_epoch: u64) -> (Option<Summary>, String) {
    let Ok(s) = load() else {
        return (None, String::new());
    };
    let records = relay_records_at(
        &s,
        &RELAY_SCAN.lock().unwrap_or_else(|e| e.into_inner()),
        now_epoch,
    );
    (Some(summary_for(&s)), records)
}

#[allow(dead_code)]
pub fn screen_view() -> (Option<Summary>, String) {
    screen_view_at(now_secs())
}

fn security_word(s: Security) -> &'static str {
    match s {
        Security::Open => "open",
        Security::Wpa2 => "wpa2",
        Security::Wpa3 => "wpa3",
        Security::Wpa2Wpa3 => "wpa2_wpa3",
    }
}
fn relay_records_at(s: &Settings, scan: &RelayScan, now_epoch: u64) -> String {
    // Derive the emitted scan timestamp from monotonic `scan.finished.elapsed()` relative to
    // the current wall clock so `S.stamp - L.stamp` stays invariant across +/-8 h clock jumps.
    let emitted_stamp = match scan.finished {
        Some(fin) => now_epoch.saturating_sub(fin.elapsed().as_secs()),
        None => scan.stamp,
    };
    let mut out = format!(
        "L\t{}\t{}\t{}\t{}\t{}\t{}\n",
        s.revision,
        scan.generation,
        scan.state,
        emitted_stamp,
        s.networks.len(),
        scan.rows.len()
    );
    for (i, n) in s.networks.iter().take(MAX_NETWORKS).enumerate() {
        out.push_str(&format!(
            "l\t{}\t{}\t{}\t{}\t{}\t{}\n",
            n.id,
            u8::from(i == 0),
            security_word(n.security),
            u8::from(n.hidden),
            u8::from(!n.password.is_empty()),
            hex(n.ssid.as_bytes())
        ));
    }
    for (i, n) in scan.rows.iter().take(SCAN_ROWS).enumerate() {
        out.push_str(&format!(
            "w\t{i}\t{}\t{}\t{}\t{}\n",
            n.security.map_or("unsupported", security_word),
            n.signal,
            n.frequency,
            hex(n.ssid.as_bytes())
        ));
    }
    out
}

/// Saves under the lock; the supervisor applies the change on its next pass, at once.
fn save(u: Update) -> Result<Settings, String> {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = load()?;
    let next = edited(&old, u)?;
    commit(&old, &next, false)?;
    Ok(next)
}
fn commit(old: &Settings, next: &Settings, force: bool) -> Result<(), String> {
    persist(next)?;
    if force {
        RECONNECT.fetch_add(1, Ordering::Release);
    }
    if next.enabled != old.enabled {
        let mut view = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
        view.state = if next.enabled {
            State::Connecting
        } else {
            State::Off
        };
        view.reason = None;
        if next.enabled {
            LOGS.lock().unwrap().clear();
        }
    }
    wake();
    Ok(())
}

pub fn update(body: &[u8]) -> (u16, Value) {
    let result = serde_json::from_slice::<Update>(body)
        .map_err(|_| "Invalid Wi-Fi uplink request".to_string())
        .and_then(save);
    match result {
        Ok(s) => (200, json!({"ok": true, "data": response(&s)})),
        Err(e) => (
            if e.starts_with("Configuration changed;") {
                409
            } else {
                400
            },
            json!({"ok": false, "error": e}),
        ),
    }
}

/// Starts or ends login mode: for ten minutes traffic goes over the joined network even
/// though it has not passed the check, so its login page can be opened from a phone or
/// computer. It ends early once the check passes.
pub fn set_login(on: bool) -> Result<(), String> {
    if on {
        let enabled = load().is_ok_and(|s| s.enabled);
        let joined = SNAPSHOT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lease
            .is_some();
        if !enabled || !joined {
            return Err("Login mode needs a joined network with an address".into());
        }
        *LOGIN.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + LOGIN_WINDOW);
        log_line("uplink: login mode started");
    } else {
        *LOGIN.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    wake();
    Ok(())
}

/// POST /api/wifi/uplink/login — `{enabled}`; answers with the status once the
/// supervisor has acted on it.
pub fn login(body: &[u8]) -> (u16, Value) {
    let result = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("enabled")?.as_bool())
        .ok_or_else(|| "Invalid Wi-Fi uplink request".to_string())
        .and_then(set_login);
    match result.and_then(|_| load()) {
        Ok(s) => {
            // Let the supervisor put the rules in place before answering.
            std::thread::sleep(Duration::from_millis(500));
            (200, json!({"ok": true, "data": response(&s)}))
        }
        Err(e) => (400, json!({"ok": false, "error": e})),
    }
}

/// For the screen: the saved revision and on/off, and what the uplink is doing.
pub struct Summary {
    pub revision: u64,
    pub enabled: bool,
    pub state: State,
    pub reason: Option<String>,
    pub ssid: String,
    pub signal: Option<i32>,
    pub band: &'static str,
    pub ip: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub online_since: Option<u64>,
    pub saved: usize,
}

fn summary_for(s: &Settings) -> Summary {
    let view = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (rx_bytes, tx_bytes) = traffic(&view);
    Summary {
        revision: s.revision,
        enabled: s.enabled,
        state: view.state,
        reason: view.reason.clone(),
        ssid: view
            .link
            .as_ref()
            .map(|l| l.ssid.clone())
            .unwrap_or_default(),
        signal: view.signal,
        band: view.link.as_ref().map_or("", |l| band(l.frequency)),
        ip: view.lease.as_ref().map(|l| l.ip.to_string()),
        rx_bytes,
        tx_bytes,
        online_since: view.online_epoch(),
        saved: s.networks.len(),
    }
}

/// Turns the uplink on or off for the screen; a newer saved revision answers a conflict.
pub fn set_enabled(expected_revision: u64, enabled: bool) -> Result<(), String> {
    save(Update {
        expected_revision,
        enabled: Some(enabled),
        networks: None,
    })
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(id: u64, ssid: &str, security: Security, password: &str) -> Network {
        Network {
            id,
            ssid: ssid.into(),
            security,
            password: password.into(),
            hidden: false,
            avoid_dfs: false,
        }
    }

    fn relay_fixture() -> Settings {
        Settings {
            revision: 7,
            enabled: true,
            networks: vec![
                net(1, "First", Security::Wpa2, "fixture-only-secret"),
                net(2, "Second", Security::Open, ""),
            ],
        }
    }
    #[test]
    fn relay_edits_preserve_password_and_revisions() {
        let old = relay_fixture();
        let scan = RelayScan::new();
        let at = Instant::now();
        let action = RelayAction::Save {
            revision: 7,
            id: 1,
            ssid: "Renamed".into(),
            security: Security::Wpa2Wpa3,
            hidden: true,
            password: RelayPassword(None),
        };
        let (next, force) = relay_edited(&old, &action, &scan, at).unwrap();
        assert_eq!(next.revision, 8);
        assert_eq!(next.networks[0].password, old.networks[0].password);
        assert!(next.networks[0].hidden && next.enabled && !force);
        assert!(!format!("{action:?} {old:?}").contains("fixture-only-secret"));
        let add = RelayAction::Save {
            revision: 7,
            id: 0,
            ssid: "Third".into(),
            security: Security::Open,
            hidden: false,
            password: RelayPassword(None),
        };
        let (next, _) = relay_edited(&old, &add, &scan, at).unwrap();
        assert_eq!(next.networks.len(), 3);
        assert_eq!(next.networks[2].id, 3);
        for bad in [
            RelayAction::Delete { revision: 6, id: 1 },
            RelayAction::Delete {
                revision: 7,
                id: 99,
            },
            RelayAction::Save {
                revision: 7,
                id: 99,
                ssid: "Unknown".into(),
                security: Security::Open,
                hidden: false,
                password: RelayPassword(None),
            },
            RelayAction::Save {
                revision: 7,
                id: 0,
                ssid: "Protected".into(),
                security: Security::Wpa2,
                hidden: false,
                password: RelayPassword(None),
            },
            RelayAction::Save {
                revision: 7,
                id: 0,
                ssid: "First".into(),
                security: Security::Open,
                hidden: false,
                password: RelayPassword(None),
            },
        ] {
            assert!(relay_edited(&old, &bad, &scan, at).is_err());
        }
        let (one, _) =
            relay_edited(&old, &RelayAction::Delete { revision: 7, id: 1 }, &scan, at).unwrap();
        assert!(one.enabled);
        let (empty, _) =
            relay_edited(&one, &RelayAction::Delete { revision: 8, id: 2 }, &scan, at).unwrap();
        assert!(empty.networks.is_empty() && !empty.enabled);
    }
    #[test]
    fn relay_connect_reconnect_force_restart_even_unchanged() {
        let old = relay_fixture();
        let scan = RelayScan::new();
        let at = Instant::now();
        let (same, force) =
            relay_edited(&old, &RelayAction::Reconnect { revision: 7 }, &scan, at).unwrap();
        assert!(force && same.enabled);
        assert_eq!(same.networks, old.networks);
        assert_eq!(supplicant_config(&same), supplicant_config(&old));
        let (chosen, force) = relay_edited(
            &old,
            &RelayAction::Connect { revision: 7, id: 2 },
            &scan,
            at,
        )
        .unwrap();
        assert!(force && chosen.enabled);
        assert_eq!(chosen.networks[0].id, 2);
        let (off, force) =
            relay_edited(&old, &RelayAction::Disconnect { revision: 7 }, &scan, at).unwrap();
        assert!(!off.enabled && !force);
        assert_eq!(off.networks, old.networks);
        let empty = Settings::default();
        assert!(relay_edited(&empty, &RelayAction::Reconnect { revision: 0 }, &scan, at).is_err());
    }
    fn seen(ssid: &str) -> Seen {
        Seen {
            ssid: ssid.into(),
            bssid: "not-projected".into(),
            frequency: 2412,
            signal: -42,
            security: Some(Security::Open),
        }
    }
    #[test]
    fn relay_scan_choice_refuses_drift_expiry_and_failure() {
        let at = Instant::now();
        let mut cache = RelayScan::new();
        cache.begin();
        cache
            .finish(Ok(vec![seen("Exact SSID ")]), at, 100)
            .unwrap();
        let g = cache.generation;
        assert_eq!(cache.choice(g, 0, at).unwrap().ssid, "Exact SSID ");
        assert!(cache
            .choice(g, 0, at + SCAN_TTL + Duration::from_secs(1))
            .is_err());
        assert!(cache.choice(g + 1, 0, at).is_err());
        assert!(cache.choice(g, 1, at).is_err());
        let a = RelayAction::SaveScan {
            revision: 0,
            generation: g,
            index: 0,
            id: 0,
            password: RelayPassword(None),
        };
        let (saved, _) = relay_edited(&Settings::default(), &a, &cache, at).unwrap();
        assert_eq!(saved.networks[0].ssid, "Exact SSID ");
        cache.begin(); // a dialog for the old scan must not dispatch the replacement row
        cache.finish(Ok(vec![seen("Different")]), at, 101).unwrap();
        assert!(relay_edited(&Settings::default(), &a, &cache, at).is_err());
        cache.begin();
        assert!(cache.finish(Err("FAIL-BUSY".into()), at, 102).is_err());
        assert_eq!(cache.state, "failed");
        assert!(cache.rows.is_empty() && cache.choice(cache.generation, 0, at).is_err());
        let mut unsupported = seen("Enterprise");
        unsupported.security = None;
        cache.begin();
        cache.finish(Ok(vec![unsupported]), at, 103).unwrap();
        let a = RelayAction::SaveScan {
            revision: 0,
            generation: cache.generation,
            index: 0,
            id: 0,
            password: RelayPassword(None),
        };
        assert!(relay_edited(&Settings::default(), &a, &cache, at).is_err());
    }
    #[test]
    fn scan_rejection_never_accepts_cached_success() {
        let mut accepted = false;
        assert!(!scan_event(&mut accepted, "<3>CTRL-EVENT-SCAN-RESULTS").unwrap());
        assert!(scan_event(&mut accepted, "FAIL-BUSY\n").is_err());
        assert!(!scan_event(&mut accepted, "OK\n").unwrap());
        assert!(scan_event(&mut accepted, "<3>CTRL-EVENT-SCAN-FAILED ret=-16").is_err());
        assert!(scan_event(&mut accepted, "<3>CTRL-EVENT-SCAN-RESULTS").unwrap());
        assert_eq!(unescape("\\x家"), None);
        let rows =
            parse_iw_scan("BSS 00:00:00:00:00:01(on wlan0)\n\tfreq: 2412\n\tSSID:  exact  \n");
        assert_eq!(rows[0].ssid, " exact  ");
    }
    #[test]
    fn relay_records_redact_and_bound_max_catalog() {
        let mut s = relay_fixture();
        s.networks = (0..MAX_NETWORKS)
            .map(|i| {
                net(
                    u64::MAX - i as u64,
                    &format!("{i:032}"),
                    Security::Wpa2Wpa3,
                    "fixture-only-secret",
                )
            })
            .collect();
        let mut scan = RelayScan::new();
        scan.begin();
        scan.finish(
            Ok((0..SCAN_ROWS).map(|i| seen(&format!("{i:032}"))).collect()),
            Instant::now(),
            u64::MAX,
        )
        .unwrap();
        let records = relay_records_at(&s, &scan, u64::MAX);
        assert!(records.len() < 12 * 1024);
        assert_eq!(
            records.lines().filter(|l| l.starts_with("l\t")).count(),
            MAX_NETWORKS
        );
        assert_eq!(
            records.lines().filter(|l| l.starts_with("w\t")).count(),
            SCAN_ROWS
        );
        assert!(records.starts_with(&format!("L\t7\t1\tready\t{}\t8\t60\n", u64::MAX)));
        assert!(!records.contains("fixture-only-secret") && !records.contains("not-projected"));
        // Even if the wall clock jumps forward/backward from scan.stamp, emitted stamp tracks now_epoch.
        let shifted = relay_records_at(&s, &scan, 1_700_000_000);
        assert!(shifted.starts_with("L\t7\t1\tready\t1700000000\t8\t60\n"));
    }
    fn empty_runtime() -> Runtime {
        Runtime {
            view: Snapshot::new(),
            supplicant: None,
            dhcp: None,
            written: None,
            passes: 0,
            fails: 0,
            routing: false,
            last_check: None,
            last_probe: None,
            last_hooks: None,
            lost_since: None,
            last_phy: None,
            created: false,
            losses: VecDeque::new(),
            paused: None,
            doh_coverage: crate::dns_doh::UplinkCoverage::none(),
        }
    }
    #[test]
    fn cleanup_runs_on_load_and_partial_policy_errors_even_with_false_flag() {
        let lease = parse_lease("ip=10.9.0.2\nmask=24\nrouter=10.9.0.1\ndns=10.9.0.1\n").unwrap();
        let mut rt = empty_runtime();
        assert!(install_online(&mut rt.routing, &lease, |_| Err(
            "fixture partial failure".into()
        ))
        .is_err());
        assert!(rt.routing, "partial install must be marked for cleanup");
        for routing in [true, false] {
            rt.routing = routing;
            let mut cleaned = false;
            fail_closed(&mut rt, "fixture configuration load error".into(), |r| {
                cleaned = true;
                r.routing = false;
                r.view.online = false;
                r.view.lease = None;
            });
            assert!(cleaned && !rt.routing && !rt.view.online);
            assert_eq!(rt.view.state, State::Unavailable);
        }
        assert!(cleanup_script().contains(&format!("route flush table {TABLE}")));
        for p in [PRIO_SOURCE, PRIO_MAIN, PRIO_ALL, PRIO_TS_MAIN, PRIO_TS] {
            assert!(cleanup_script().contains(&format!("priority {p}")));
        }
        assert!(cleanup_script().contains(&resolver_release()));
    }
    #[test]
    fn firewall_rehook_restores_dynamic_dns_and_ipv6() {
        let lease = parse_lease("ip=10.9.0.2\nmask=24\nrouter=10.9.0.1\ndns=10.9.0.1\n").unwrap();
        let script = firewall_restore_script(Some(&lease), true).unwrap();
        for rule in ["-A OUUP_DNS", "-A OUUP_OUT", "-A OUUP_V6"] {
            assert!(script.contains(rule));
        }
        assert!(script.contains(&format!("rule add priority {PRIO_ALL}")));
        assert!(firewall_restore_script(None, true).is_err());
        assert!(!firewall_restore_script(None, false)
            .unwrap()
            .contains("-A OUUP_DNS"));
    }

    #[test]
    fn wpa_psk_matches_ieee_test_vectors() {
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            wpa_psk("password", b"IEEE"),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        );
        assert_eq!(
            wpa_psk("ThisIsAPassword", b"ThisIsASSID"),
            "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"
        );
    }

    #[test]
    fn supplicant_config_never_quotes_user_text() {
        let s = Settings {
            revision: 1,
            enabled: true,
            networks: vec![
                net(3, "Café \"x\" #1", Security::Wpa2, "pa\"ss#word"),
                net(4, "Open", Security::Open, ""),
                net(5, "W3", Security::Wpa3, "sae\"pass#"),
            ],
        };
        let conf = supplicant_config(&s);
        assert!(!conf.contains("pa\"ss") && !conf.contains("sae\"pass") && !conf.contains("Café"));
        assert!(conf.contains(&format!("ssid={}", hex("Café \"x\" #1".as_bytes()))));
        assert!(conf.contains("id_str=\"ou3\"\n\tpriority=3"));
        assert!(conf.contains("key_mgmt=NONE"));
        assert!(conf.contains(&format!("sae_password={}", hex(b"sae\"pass#"))));
        assert!(conf.contains(&format!(
            "psk={}",
            wpa_psk("pa\"ss#word", "Café \"x\" #1".as_bytes())
        )));
    }

    #[test]
    fn avoiding_dfs_is_opt_in_and_survives_edits_that_omit_it() {
        let mut s = Settings {
            revision: 4,
            enabled: true,
            networks: vec![net(1, "Home", Security::Wpa2, "homepassword")],
        };
        // Off by default: any channel is joined and the saved file keeps its old shape.
        assert!(!supplicant_config(&s).contains("freq_list"));
        assert!(!serde_json::to_string(&s).unwrap().contains("avoid_dfs"));
        let on: Update = serde_json::from_value(json!({"expected_revision": 4,
            "networks": [{"id": 1, "ssid": "Home", "security": "wpa2", "avoid_dfs": true}]}))
        .unwrap();
        s = edited(&s, on).unwrap();
        let conf = supplicant_config(&s);
        let list = conf
            .lines()
            .find_map(|l| l.trim().strip_prefix("freq_list="))
            .unwrap();
        let has = |f: &str| list.split(' ').any(|x| x == f);
        assert!(has("2412") && has("2472") && has("5180") && has("5240") && has("5745"));
        assert!(has("5785") && has("5885"));
        assert!(!has("5260") && !has("5320") && !has("5500") && !has("5720"));
        // The screen's edits carry no such field: the saved choice stays.
        let keep: Update = serde_json::from_value(json!({"expected_revision": 5,
            "networks": [{"id": 1, "ssid": "Home", "security": "wpa2"}]}))
        .unwrap();
        s = edited(&s, keep).unwrap();
        assert!(s.networks[0].avoid_dfs);
        let off: Update = serde_json::from_value(json!({"expected_revision": 6,
            "networks": [{"id": 1, "ssid": "Home", "security": "wpa2", "avoid_dfs": false}]}))
        .unwrap();
        assert!(!edited(&s, off).unwrap().networks[0].avoid_dfs);
    }

    #[test]
    fn edits_keep_saved_passwords_and_validate() {
        let old = Settings {
            revision: 4,
            enabled: false,
            networks: vec![net(1, "Home", Security::Wpa2, "homepassword")],
        };
        let u: Update = serde_json::from_value(json!({"expected_revision": 4, "enabled": true,
            "networks": [{"ssid": "Cafe", "security": "open"},
                         {"id": 1, "ssid": "Home", "security": "wpa2_wpa3", "password": PLACEHOLDER}]}))
        .unwrap();
        let next = edited(&old, u).unwrap();
        assert_eq!(next.revision, 5);
        assert!(next.enabled);
        assert_eq!(next.networks[0].id, 2);
        assert_eq!(next.networks[1].password, "homepassword");
        for body in [
            json!({"expected_revision": 3, "enabled": true}),
            json!({"expected_revision": 4, "networks": [{"ssid": "x", "security": "wpa2", "password": "short"}]}),
            json!({"expected_revision": 4, "networks": [{"ssid": "", "security": "open"}]}),
            json!({"expected_revision": 4, "networks": [{"ssid": "a", "security": "open"}, {"ssid": "a", "security": "open"}]}),
            json!({"expected_revision": 4, "networks": [{"id": 9, "ssid": "a", "security": "open"}]}),
            json!({"expected_revision": 4, "networks": [], "enabled": true}),
        ] {
            let u: Update = serde_json::from_value(body.clone()).unwrap();
            assert!(edited(&old, u).is_err(), "{body}");
        }
        let u: Update = serde_json::from_value(json!({"expected_revision": 3})).unwrap();
        assert!(edited(&old, u)
            .unwrap_err()
            .starts_with("Configuration changed;"));
    }

    #[test]
    fn parses_lease_and_detects_lan_overlap() {
        let l = parse_lease(
            "ip=192.168.50.23\nmask=255.255.255.0\nrouter=192.168.50.1\ndns=192.168.50.1 8.8.8.8\n",
        )
        .unwrap();
        assert_eq!(l.prefix, 24);
        assert_eq!(l.subnet(), "192.168.50.0/24");
        assert_eq!(l.resolver(), Ipv4Addr::new(192, 168, 50, 1));
        assert_eq!(
            parse_lease("ip=10.0.0.5\nmask=8\nrouter=10.0.0.1\ndns=\n")
                .unwrap()
                .resolver(),
            Ipv4Addr::new(223, 5, 5, 5)
        );
        assert!(parse_lease("ip=10.0.0.5\nmask=255.0.255.0\nrouter=10.0.0.1\n").is_none());
        assert!(overlaps(
            (Ipv4Addr::new(192, 168, 0, 0), 24),
            (Ipv4Addr::new(192, 168, 0, 0), 16)
        ));
        assert!(!overlaps(
            (Ipv4Addr::new(192, 168, 0, 0), 24),
            (Ipv4Addr::new(192, 168, 1, 0), 24)
        ));
    }

    #[test]
    fn parses_iw_dev_and_scan_output() {
        let dev = "phy#7\n\tInterface wlan2\n\t\tifindex 25\n\t\ttype AP\n\t\tchannel 149 (5745 MHz), width: 80 MHz\n\tInterface ou-sta0\n\t\ttype managed\n\tInterface wlan0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz\n";
        let r = parse_iw_dev(dev);
        assert_eq!(r.phy.as_deref(), Some("phy7"));
        assert!(r.station);
        assert_eq!(
            r.aps,
            vec![("wlan2".into(), Some(149)), ("wlan0".into(), Some(6))]
        );
        assert_eq!(parse_iw_dev("phy#3\n").phy.as_deref(), Some("phy3"));
        let scan = "BSS 02:00:00:00:00:01(on wlan0)\n\tfreq: 2437.0\n\tsignal: -48.00 dBm\n\tcapability: ESS Privacy (0x0011)\n\tSSID: Home\\xe5\\xae\\xb6\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: PSK SAE\n\
BSS 02:00:00:00:00:02(on wlan0)\n\tfreq: 5180\n\tsignal: -70.00 dBm\n\tcapability: ESS (0x0001)\n\tSSID: Cafe\n\
BSS 02:00:00:00:00:03(on wlan0)\n\tfreq: 5200\n\tsignal: -60.00 dBm\n\tcapability: ESS Privacy\n\tSSID: Corp\n\tRSN:\n\t\t * Authentication suites: IEEE 802.1X\n\
BSS 02:00:00:00:00:04(on wlan0)\n\tfreq: 2412\n\tsignal: -80.00 dBm\n\tSSID: \n\
BSS 02:00:00:00:00:05(on wlan0)\n\tfreq: 2412\n\tsignal: -40.00 dBm\n\tcapability: ESS (0x0001)\n\tSSID: Cafe\n";
        let seen = parse_iw_scan(scan);
        let names: Vec<&str> = seen.iter().map(|s| s.ssid.as_str()).collect();
        assert_eq!(names, ["Cafe", "Home家", "Corp"]);
        assert_eq!(seen[0].bssid, "02:00:00:00:00:05");
        assert_eq!(seen[1].security, Some(Security::Wpa2Wpa3));
        assert_eq!(seen[1].frequency, 2437);
        assert_eq!(seen[2].security, None);
        let results = "bssid / frequency / signal level / flags / ssid\n02:00:00:00:00:0a\t5745\t-55\t[WPA2-PSK-CCMP][ESS]\tUp\\\"stream\n02:00:00:00:00:0b\t2412\t-65\t[RSN-SAE-CCMP][ESS]\tW3\n02:00:00:00:00:0c\t2412\t-75\t[WPA2-EAP-CCMP][ESS]\tEnt\n02:00:00:00:00:0d\t2412\t-79\t[ESS]\tFree\n";
        let seen = parse_scan_results(results);
        assert_eq!(seen[0].ssid, "Up\"stream");
        assert_eq!(seen[0].security, Some(Security::Wpa2));
        assert_eq!(seen[1].security, Some(Security::Wpa3));
        assert_eq!(seen[2].security, None);
        assert_eq!(seen[3].security, Some(Security::Open));
        assert_eq!((channel(5745), band(5745)), (Some(149), "5"));
    }

    #[test]
    fn probe_answers_and_portals_are_told_apart() {
        assert!(alidns_answer(
            r#"{"Status":0,"TC":false,"Answer":[{"data":"49.79.229.97"}]}"#
        ));
        assert!(alidns_answer("{ \"Status\": 0 }"));
        assert!(!alidns_answer("<html><body>Please log in</body></html>"));
        assert!(!alidns_answer(r#"{"Status":2}"#));
        assert!(dnspod_answer("49.79.229.97;49.79.229.98\n"));
        assert!(!dnspod_answer(""));
        assert!(!dnspod_answer("<html>login</html>"));
        let cf_primary = PROBES[2].2;
        assert!(cf_primary.met(301, Some("https://1.1.1.1/cdn-cgi/trace"), "<html>"));
        assert!(!cf_primary.met(302, Some("http://portal.example/login"), ""));
        assert!(!cf_primary.met(301, Some("https://portal.example/"), ""));
        assert!(!cf_primary.met(200, None, "<html>Please log in</html>"));
        let cf_secondary = PROBES[3].2;
        assert!(cf_secondary.met(301, Some("https://1.0.0.1/cdn-cgi/trace"), "<html>"));
        assert!(!cf_secondary.met(301, Some("https://1.1.1.1/cdn-cgi/trace"), "<html>"));
        assert!(PROBES[0].2.met(200, None, r#"{"Status":0}"#));
        assert!(!PROBES[0].2.met(302, None, r#"{"Status":0}"#));
        let (status, location, body) = parse_http(
            "HTTP/1.1 302 Found\r\nLocation: http://portal.example/login?x=1\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            (status, location.as_deref(), body.as_str()),
            (302, Some("http://portal.example/login?x=1"), "")
        );
        let (status, _, body) = parse_http(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"Sta\r\n9\r\ntus\":0}\n\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(status, 200);
        assert!(alidns_answer(&body), "{body:?}");
        assert!(parse_http("garbage").is_none());
        let base = "http://223.5.5.5/resolve?name=x";
        assert_eq!(
            portal_url(base, Some("/auth/login"), "").as_deref(),
            Some("http://223.5.5.5/auth/login")
        );
        assert_eq!(
            portal_url(
                base,
                None,
                "<meta http-equiv=\"refresh\" content=\"0; URL='http://10.1.0.1/portal?ip=1'\">"
            )
            .as_deref(),
            Some("http://10.1.0.1/portal?ip=1")
        );
        assert_eq!(
            portal_url(
                base,
                None,
                "<script>window.location.href=\"https://wifi.hotel.example/\";</script>"
            )
            .as_deref(),
            Some("https://wifi.hotel.example/")
        );
        assert_eq!(portal_url(base, Some("javascript:alert(1)"), ""), None);
        assert_eq!(portal_url(base, None, "<html>Welcome</html>"), None);
    }

    #[test]
    fn online_needs_three_passes_and_three_failures_to_drop() {
        let (mut p, mut f) = (0, 0);
        assert!(!judge(false, true, &mut p, &mut f));
        assert!(!judge(false, true, &mut p, &mut f));
        assert!(judge(false, true, &mut p, &mut f));
        assert!(judge(true, false, &mut p, &mut f));
        assert!(judge(true, false, &mut p, &mut f));
        assert!(!judge(true, false, &mut p, &mut f));
        assert!(!judge(false, true, &mut p, &mut f));
        assert_eq!(probe_interval(true, 0, false), CHECK_EVERY);
        assert_eq!(probe_interval(true, 1, false), LOOP);
        assert_eq!(probe_interval(false, 1, false), CHECK_EVERY);
        assert_eq!(probe_interval(false, 0, false), LOOP);
        assert_eq!(probe_interval(true, 0, true), LOOP);
    }

    #[test]
    fn adaptive_probe_races_without_region_bias_then_sticks_to_winner() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let mut preferred = None;
        let started = Instant::now();
        // Cold start: index 2 (global) answers quickly while index 0 (CN) is slow/blocked.
        let res = probe_adaptive(4, &mut preferred, |idx, _| {
            if idx == 2 {
                Probe::Online
            } else {
                std::thread::sleep(Duration::from_secs(2));
                Probe::Unreachable
            }
        });
        assert_eq!(res, Probe::Online);
        assert_eq!(preferred, Some(2));
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "cold race should return immediately on first winner"
        );

        // Steady state: only the remembered winner (index 2) is queried (1 socket).
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let res = probe_adaptive(4, &mut preferred, move |idx, _| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            assert_eq!(idx, 2);
            Probe::Online
        });
        assert_eq!(res, Probe::Online);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(preferred, Some(2));

        // Fast-path failure: races remaining 3 and switches preference to new winner (index 0).
        let res = probe_adaptive(4, &mut preferred, |idx, _| match idx {
            2 => Probe::Unreachable,
            0 => Probe::Online,
            _ => Probe::Unreachable,
        });
        assert_eq!(res, Probe::Online);
        assert_eq!(preferred, Some(0));

        // Total interception: captures portal URL and clears preference for clean recovery race.
        let res = probe_adaptive(4, &mut preferred, |idx, _| {
            if idx == 1 {
                Probe::Portal(Some("http://portal.example/login".into()))
            } else {
                Probe::Unreachable
            }
        });
        assert_eq!(
            res,
            Probe::Portal(Some("http://portal.example/login".into()))
        );
        assert_eq!(preferred, None);
    }

    #[test]
    fn online_gives_tailscale_and_the_router_the_uplink() {
        let l = parse_lease("ip=10.9.0.2\nmask=24\nrouter=10.9.0.1\ndns=10.9.0.1\n").unwrap();
        let on = online_script(&l);
        assert!(on.contains(&format!(
            "rule add priority {PRIO_TS_MAIN} fwmark {TS_MARK} table main suppress_prefixlength 0"
        )));
        assert!(on.contains(&format!(
            "rule add priority {PRIO_TS} fwmark {TS_MARK} table {TABLE}"
        )));
        // Ahead of tailscaled's own fwmark rules (5210 main ... 5250 unreachable).
        assert!(PRIO_TS_MAIN < PRIO_TS && PRIO_TS < "5210");
        assert!(on.contains("printf '# openui-uplink\\nnameserver 10.9.0.1\\n' > /tmp/"));
        let off = offline_script();
        assert!(off.contains(&format!("rule del priority {PRIO_TS}")));
        assert!(off.contains(&resolver_release()) && resolver_release().contains(RESOLV_TAG));
    }
    #[test]
    fn policy_scripts_stay_on_owned_names() {
        let l = parse_lease("ip=10.9.0.2\nmask=24\nrouter=10.9.0.1\ndns=10.9.0.1\n").unwrap();
        let all = [
            firewall_script(),
            cleanup_script(),
            lease_script(&l),
            online_script(&l),
            offline_script(),
        ]
        .join("\n");
        for line in all.lines().filter(|l| l.contains("tables ")) {
            assert!(line.contains(PREFIX), "{line}");
        }
        for line in all.lines().filter(|l| l.contains(" rule ")) {
            assert!(
                [PRIO_SOURCE, PRIO_MAIN, PRIO_ALL, PRIO_TS_MAIN, PRIO_TS]
                    .iter()
                    .any(|p| line.contains(&format!("priority {p}"))),
                "{line}"
            );
        }
        assert!(
            !all.contains(" -P ")
                && !all.contains("table main\n")
                && !all.contains("route replace default dev")
        );
        assert_eq!(
            u32::from_str_radix(&TUNNEL_MARKS[2..], 16).unwrap(),
            u32::from_str_radix(&crate::clash::EGRESS.mark[2..], 16).unwrap()
                | u32::from_str_radix(&crate::wireguard::EGRESS.mark[2..], 16).unwrap()
        );
    }

    #[test]
    fn online_script_yields_dns_to_local_doh_only_where_covered() {
        let lease = parse_lease("ip=10.9.0.2\nmask=24\nrouter=10.9.0.1\ndns=10.9.0.1\n").unwrap();
        let none = crate::dns_doh::UplinkCoverage::none();
        let plain = online_script_with_doh(&lease, &none);
        assert!(plain.contains("OUUP_DNS -i br-lan -m mark --mark 0/0x60000000 -p udp --dport 53 -j DNAT --to-destination 10.9.0.1"));
        assert!(plain.contains(&format!(
            "OUUP_OUT -o {IFACE} ! -d 10.9.0.1 -p udp --dport 53 -j DNAT"
        )));

        // Full Local DoH (all LAN + host): OUUP_DNS skipped, OUUP_OUT scoped to BYPASS_MARK.
        let full = crate::dns_doh::UplinkCoverage {
            lan_all: true,
            lan_router_ip: None,
            host: true,
            ts_exit_node: false,
        };
        let with_full = online_script_with_doh(&lease, &full);
        assert!(!with_full.contains("-A OUUP_DNS "));
        assert!(with_full.contains(&format!(
            "OUUP_OUT -o {IFACE} -m mark --mark 0x10000000/0x10000000 ! -d 10.9.0.1 -p udp --dport 53 -j DNAT --to-destination 10.9.0.1"
        )));
        assert!(!with_full.contains(&format!("OUUP_OUT -o {IFACE} ! -d 10.9.0.1")));

        // LAN DoH on, host DoH OFF: router host keeps full OUUP_OUT fallback so it never breaks on Wi-Fi relay.
        let lan_only_no_host = crate::dns_doh::UplinkCoverage {
            lan_all: true,
            lan_router_ip: None,
            host: false,
            ts_exit_node: false,
        };
        let no_host = online_script_with_doh(&lease, &lan_only_no_host);
        assert!(!no_host.contains("-A OUUP_DNS "));
        assert!(no_host.contains(&format!(
            "OUUP_OUT -o {IFACE} ! -d 10.9.0.1 -p udp --dport 53 -j DNAT --to-destination 10.9.0.1"
        )));

        // Router-only LAN DoH + host DoH ON: OUUP_DNS excludes router IP (! -d 192.168.0.1/32)
        // so hardcoded external DNS clients still get Wi-Fi uplink fallback.
        let router_only = crate::dns_doh::UplinkCoverage {
            lan_all: false,
            lan_router_ip: Some("192.168.0.1".into()),
            host: true,
            ts_exit_node: false,
        };
        let partial = online_script_with_doh(&lease, &router_only);
        assert!(partial.contains("OUUP_DNS -i br-lan -m mark --mark 0/0x60000000 ! -d 192.168.0.1/32 -p udp --dport 53 -j DNAT --to-destination 10.9.0.1"));
        assert!(partial.contains(&format!(
            "OUUP_OUT -o {IFACE} -m mark --mark 0x10000000/0x10000000 ! -d 10.9.0.1 -p udp --dport 53 -j DNAT --to-destination 10.9.0.1"
        )));

        // Tailscale Exit Node active: OUUP_DNS must yield even when Local DoH is suppressed.
        let ts_exit = crate::dns_doh::UplinkCoverage {
            lan_all: false,
            lan_router_ip: None,
            host: false,
            ts_exit_node: true,
        };
        let with_ts_exit = online_script_with_doh(&lease, &ts_exit);
        assert!(!with_ts_exit.contains("-A OUUP_DNS "));
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    #[test]
    fn audit_fix_h01_dechunk_handles_multibyte_utf8_and_gbk_without_panic() {
        // UTF-8 multi-byte boundary: 2-byte chunk slices raw bytes without char-boundary panic.
        let utf8_raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\xe4\xb8\xad\r\n0\r\n\r\n";
        let (status, _, body) = parse_http_bytes(utf8_raw).expect("must not panic");
        assert_eq!(status, 200);
        assert!(!body.is_empty());

        // Real 2-byte GBK chunked captive portal payload: dechunks raw bytes BEFORE UTF-8 lossy conversion.
        let gbk_raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\xc4\xe3\r\n0\r\n\r\n";
        let (status, _, body) =
            parse_http_bytes(gbk_raw).expect("GBK chunked response must not panic");
        assert_eq!(status, 200);
        assert!(!body.is_empty());

        // Malformed chunk missing CRLF delimiter after chunk payload stops cleanly without over-consuming.
        let malformed = dechunk_bytes(b"2\r\nABXX1\r\nZ\r\n0\r\n\r\n");
        assert_eq!(malformed, b"AB");
    }
}
