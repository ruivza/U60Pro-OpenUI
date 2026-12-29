//! MAC-based LAN egress policy shared by the managed tunnel backends (WireGuard, Clash TUN).
//! Each backend owns a distinct chain prefix, fwmark bit, routing table and device, so
//! policies never change main routes, stock firewall chains, init.d, or UCI.
use crate::{process::BoundedCommand, storage, util::MutexExt};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

/// Leaf lock serializing all agent-originated iptables/ip6tables/policy scripts so
/// concurrent supervisors (`wireguard`, `clash`, `dns_doh`, `wifi_uplink`) never contend
/// on xtables locks or race on hook insertion positions.
static IPTABLES_LOCK: Mutex<()> = Mutex::new(());

/// Monotonic counter bumped whenever the managed Wi-Fi relay switches traffic onto or off
/// `ou-sta0`, so tunnel supervisors react promptly even when routes settle between polls.
static UPLINK_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn notify_uplink_change() {
    UPLINK_EPOCH.fetch_add(1, Ordering::AcqRel);
}

pub fn uplink_epoch() -> u64 {
    UPLINK_EPOCH.load(Ordering::Acquire)
}

/// Active IPv4 WAN egress route resolved by the kernel FIB (pure local lookup; sends no packets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressRoute {
    pub dev: String,
    pub src: Option<String>,
    pub via: Option<String>,
}

/// Parses `ip -4 route get <target>` output into an egress route fingerprint.
/// Rejects loopback and unreachable/blackhole/prohibit/throw routes.
pub fn parse_route_get(out: &str) -> Option<EgressRoute> {
    let line = out.lines().find(|l| !l.trim().is_empty())?.trim();
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let first = *tokens.first()?;
    if matches!(first, "unreachable" | "blackhole" | "prohibit" | "throw") {
        return None;
    }
    let find_after = |key: &str| -> Option<String> {
        tokens
            .windows(2)
            .find(|w| w[0] == key)
            .map(|w| w[1].to_string())
    };
    let dev = find_after("dev")?;
    if dev == "lo" {
        return None;
    }
    Some(EgressRoute {
        dev,
        src: find_after("src"),
        via: find_after("via"),
    })
}

/// Resolves the router's current unmarked IPv4 WAN route (covers both cellular `table main`
/// and SIM-less Wi-Fi relay `table 10431`).
pub fn default_ipv4_route() -> Option<EgressRoute> {
    run("ip", &["-4", "route", "get", "1.1.1.1"])
        .ok()
        .and_then(|out| parse_route_get(&out))
}

pub fn has_default_ipv4_route() -> bool {
    default_ipv4_route().is_some()
}

/// Reads the current MTU of a Linux network interface from `/sys/class/net/<dev>/mtu`.
/// Returns `None` if the interface name is unsafe, missing, unreadable, or below RFC 791 IPv4 minimum (576).
/// Interfaces with MTU > 65535 (such as Linux `lo` at 65536) saturate cleanly to `u16::MAX`.
pub fn iface_mtu(dev: &str) -> Option<u16> {
    if dev.is_empty()
        || dev.starts_with('.')
        || dev.contains("..")
        || !dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    fs::read_to_string(format!("/sys/class/net/{dev}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&m| m >= 576)
        .map(|m| m.min(u32::from(u16::MAX)) as u16)
}

/// Reads the active unmarked IPv4 WAN interface's MTU via `default_ipv4_route()`.
pub fn default_ipv4_wan_mtu() -> Option<u16> {
    let route = default_ipv4_route()?;
    iface_mtu(&route.dev)
}

/// Tracks changes in WAN egress route / uplink epoch with cooldown coalescing, including
/// `Some(A) -> None -> Some(A)` cellular drop-and-reconnect cycles that reuse the same IP.
#[derive(Debug, Default)]
pub struct EgressChangeTracker {
    initialized: bool,
    last: Option<EgressRoute>,
    last_epoch: u64,
    pending: bool,
    last_fired: Option<Instant>,
}

impl EgressChangeTracker {
    pub fn observe(
        &mut self,
        current: Option<EgressRoute>,
        epoch: u64,
        now: Instant,
        min_interval: Duration,
    ) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.last = current;
            self.last_epoch = epoch;
            return false;
        }
        if current != self.last || epoch != self.last_epoch {
            self.last = current;
            self.last_epoch = epoch;
            self.pending = true;
        }
        if self.pending
            && self
                .last_fired
                .is_none_or(|t| now.saturating_duration_since(t) >= min_interval)
        {
            self.pending = false;
            self.last_fired = Some(now);
            true
        } else {
            false
        }
    }
}

/// Tailscale's tunnel device, which runs beside a backend when it has no exit node.
const TAILNET: &str = "tailscale0";

pub struct Egress {
    /// User-facing backend name used in error messages.
    pub label: &'static str,
    /// iptables chain prefix; every owned chain is `{prefix}_*`.
    pub prefix: &'static str,
    /// Single fwmark bit, also used as its own mask.
    pub mark: &'static str,
    /// Routing table number, also used as the ip rule priority.
    pub table: &'static str,
    pub iface: &'static str,
    /// Root-only state directory holding the ownership marker.
    pub dir: &'static str,
    pub owner: &'static str,
    /// Source-NAT forwarded traffic leaving the device. A userspace TUN proxy keeps
    /// real LAN sources instead, so its rules and connection view can match them.
    pub masquerade: bool,
    /// Accept input from the device itself. The mihomo system stack loops forwarded
    /// connections back into the kernel through it, and fw3 has no zone for it.
    pub accept_input: bool,
}

pub fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(program)
        .args(args)
        .bounded_output()
        .map_err(|_| format!("Cannot run {program}"))?;
    if !o.status.success() {
        return Err(format!("{program} failed"));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().into())
}

/// Serializes direct `iptables`/`ip6tables` mutations (such as TTL clamping) with
/// egress/uplink/DoH policy scripts so xtables writes never race.
pub(crate) fn with_iptables_lock<T>(f: impl FnOnce() -> T) -> T {
    let _fw_guard = IPTABLES_LOCK.safe_lock();
    f()
}

/// Runs a generated network script; `label` names the feature in errors.
pub fn script(label: &str, text: &str) -> Result<(), String> {
    let _fw_guard = IPTABLES_LOCK.safe_lock();
    let mut cmd = Command::new("sh");
    let out = process_runner::output(
        &mut cmd,
        Some(text.as_bytes()),
        Duration::from_secs(90),
        32768,
    )
    .map_err(|_| format!("{label} network operation timed out"))?;
    if !out.status.success() {
        // Generated policy contains only validated non-secret network identifiers.
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{label} network operation failed: {}",
            msg.chars().take(350).collect::<String>()
        ));
    }
    Ok(())
}

/// How marked clients' UDP/TCP port-53 traffic is redirected in `{prefix}_DNS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsTarget<'a> {
    /// Destination-NAT to an IPv4 address routed through the backend tunnel (e.g. `198.19.0.53`
    /// for Clash TUN or the WireGuard profile's resolver IP).
    Dnat(&'a str),
    /// Redirect locally to a router port (e.g. SmartDNS WireGuard Remote DoH on `:5354`, whose
    /// outbound sockets carry `SO_MARK` back into the tunnel table).
    RedirectPort(u16),
}

impl Egress {
    fn hooks(&self) -> [(&'static str, &'static str, &'static str, String); 9] {
        let p = self.prefix;
        [
            ("iptables", "mangle", "PREROUTING", format!("{p}_MARK")),
            ("iptables", "nat", "PREROUTING", format!("{p}_DNS")),
            ("iptables", "nat", "POSTROUTING", format!("{p}_NAT")),
            ("iptables", "filter", "FORWARD", format!("{p}_FWD")),
            ("iptables", "mangle", "FORWARD", format!("{p}_MSS")),
            ("ip6tables", "filter", "FORWARD", format!("{p}_V6")),
            ("ip6tables", "filter", "INPUT", format!("{p}_DNS6")),
            ("iptables", "filter", "INPUT", format!("{p}_DNS4")),
            ("ip6tables", "filter", "OUTPUT", format!("{p}_V6OUT")),
        ]
    }
    fn specs(&self, with_hook: bool, order: &[usize]) -> String {
        let hooks = self.hooks();
        order
            .iter()
            .map(|&i| {
                let (bin, table, hook, chain) = &hooks[i];
                if with_hook {
                    format!("'{bin} {table} {hook} {chain}'")
                } else {
                    format!("'{bin} {table} {chain}'")
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
    /// Removes owned firewall hooks, the rule and the table but leaves the device, for
    /// backends whose device belongs to a running process (the Clash TUN).
    pub fn cleanup_policy(&self) -> String {
        self.cleanup_script(false, true)
    }
    /// Removes only owned LAN-facing iptables/ip6tables hooks while keeping the routing
    /// table, `ip rule`, IPv6 output kill-switch (`{p}_V6OUT`), and tunnel `MASQUERADE`
    /// (`{p}_NAT`) armed across in-place policy reloads (preventing `SO_MARK`-tagged
    /// helpers like WireGuard Remote DoH from leaking into `table main` or sending
    /// un-NAT'd packets).
    pub fn cleanup_firewall_only(&self) -> String {
        self.cleanup_script(false, false)
    }
    /// Arms `table {table}` (`unreachable default` + `default dev {iface}` + IPv6
    /// unreachable fallback + `{p}_V6OUT` block + `{p}_NAT` MASQUERADE when needed)
    /// BEFORE starting any `SO_MARK`-tagged helper process (such as SmartDNS `:6054`).
    pub fn arm_table_killswitch(&self) -> String {
        let (p, mark, table, iface) = (self.prefix, self.mark, self.table, self.iface);
        let mut out = format!(
            "set -eu\n\
             ip -4 route replace unreachable default metric 32760 table {table}\n\
             ip -4 route replace default dev {iface} metric 10 table {table}\n\
             ip -4 rule show | grep -q '^{table}:.*fwmark {mark}/{mark}.*lookup {table}' || ip -4 rule add priority {table} fwmark {mark}/{mark} table {table}\n\
             ip -6 route replace unreachable default metric 32760 table {table} 2>/dev/null || true\n\
             ip -6 rule show 2>/dev/null | grep -q '^{table}:.*fwmark {mark}/{mark}.*lookup {table}' || ip -6 rule add priority {table} fwmark {mark}/{mark} table {table} 2>/dev/null || true\n\
             ip6tables -w 2 -t filter -N {p}_V6OUT 2>/dev/null || true\n\
             ip6tables -w 2 -t filter -C {p}_V6OUT -m mark --mark {mark}/{mark} -j REJECT 2>/dev/null || ip6tables -w 2 -t filter -A {p}_V6OUT -m mark --mark {mark}/{mark} -j REJECT\n\
             ip6tables -w 2 -t filter -C OUTPUT -j {p}_V6OUT 2>/dev/null || ip6tables -w 2 -t filter -I OUTPUT 1 -j {p}_V6OUT\n"
        );
        if self.masquerade {
            out.push_str(&format!(
                "iptables -w 2 -t nat -N {p}_NAT 2>/dev/null || true\n\
                 iptables -w 2 -t nat -C {p}_NAT -o {iface} -m mark --mark {mark}/{mark} -j MASQUERADE 2>/dev/null || iptables -w 2 -t nat -A {p}_NAT -o {iface} -m mark --mark {mark}/{mark} -j MASQUERADE\n\
                 iptables -w 2 -t nat -C POSTROUTING -j {p}_NAT 2>/dev/null || iptables -w 2 -t nat -I POSTROUTING 1 -j {p}_NAT\n"
            ));
        }
        out
    }
    // Literal script is never combined with unvalidated configuration or arbitrary shell hooks.
    pub fn cleanup(&self) -> String {
        self.cleanup_script(true, true)
    }
    fn cleanup_script(&self, with_link: bool, with_routing: bool) -> String {
        // When keeping routing armed for an in-place reload, also keep `{p}_NAT` (index 2)
        // and `{p}_V6OUT` (index 8) armed so running `SO_MARK` helpers never lose MASQUERADE
        // or IPv6 containment mid-reload.
        let order: &[usize] = if with_routing {
            &[0, 1, 2, 3, 4, 5, 6, 7, 8]
        } else {
            &[0, 1, 3, 4, 5, 6, 7]
        };
        let (specs, mark, table) = (self.specs(true, order), self.mark, self.table);
        let routing = if with_routing {
            format!(
                "while ip -4 rule del priority {table} fwmark {mark}/{mark} table {table} 2>/dev/null; do :; done\n\
                 ip -4 route flush table {table} 2>/dev/null || true\n\
                 while ip -6 rule del priority {table} fwmark {mark}/{mark} table {table} 2>/dev/null; do :; done\n\
                 ip -6 route flush table {table} 2>/dev/null || true\n"
            )
        } else {
            String::new()
        };
        let link = if with_link {
            format!("ip link del {} 2>/dev/null || true\n", self.iface)
        } else {
            String::new()
        };
        format!(
            r#"
for spec in {specs}; do
 set -- $spec
 while "$1" -w 2 -t "$2" -C "$3" -j "$4" 2>/dev/null; do "$1" -w 2 -t "$2" -D "$3" -j "$4" || exit 1; done
 "$1" -w 2 -t "$2" -F "$4" 2>/dev/null || true
 "$1" -w 2 -t "$2" -X "$4" 2>/dev/null || true
done
{routing}{link}"#
        )
    }
    fn selection(
        &self,
        mode: &str,
        macs: &[String],
        bin: &str,
        table: &str,
        chain: &str,
        action: &str,
    ) -> String {
        let mut out = String::new();
        for mac in macs {
            let target = if mode == "all" { "RETURN" } else { action };
            out.push_str(&format!(
                "{bin} -w 2 -t {table} -A {chain} -m mac --mac-source {mac} -j {target}\n"
            ));
        }
        if mode == "all" {
            out.push_str(&format!("{bin} -w 2 -t {table} -A {chain} -j {action}\n"));
        }
        out
    }
    /// Combines this backend's dedicated tunnel fwmark bit with stock B31's `0x100`
    /// (`mark_not_accel`) bit so Qualcomm IPA/SFE hardware offload never bypasses
    /// `mangle PREROUTING` for tunnel-routed UDP/443 (QUIC), WebRTC, or push flows.
    fn mark_with_no_accel(&self) -> String {
        let base = u32::from_str_radix(self.mark.trim_start_matches("0x"), 16).unwrap_or(0);
        format!("0x{:x}", base | 0x100)
    }
    fn mss_rules(&self, tunnel_mtu: Option<u16>) -> String {
        let (p, iface) = (self.prefix, self.iface);
        // Outbound SYN (`-o {iface}`) already has `dst_mtu == iface`.
        // Inbound SYN,ACK (`-i {iface}`): Linux `xt_TCPMSS` `tcpmss_reverse_mtu()` zeros
        // `flowi4_mark`, so `--clamp-mss-to-pmtu` looks up `table main` (WAN MTU 1280/1500)
        // instead of our fwmark routing table. Explicitly clamp inbound MSS to `tunnel_mtu - 40`
        // (guarded by `-m tcpmss --mss (mss+1):65535` when available so smaller server MSS values
        // are never raised).
        let mut out = format!(
            "iptables -w 2 -t mangle -A {p}_MSS -o {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n"
        );
        if let Some(mtu) = tunnel_mtu.filter(|&m| m >= 576) {
            let mss = mtu.saturating_sub(40);
            let mss_gt = mss.saturating_add(1);
            out.push_str(&format!(
                "iptables -w 2 -t mangle -A {p}_MSS -i {iface} -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss {mss_gt}:65535 -j TCPMSS --set-mss {mss} 2>/dev/null || \
                 iptables -w 2 -t mangle -A {p}_MSS -i {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss {mss}\n"
            ));
        } else {
            out.push_str(&format!(
                "iptables -w 2 -t mangle -A {p}_MSS -i {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n"
            ));
        }
        out
    }
    /// Replaces only `{prefix}_MSS` in place after an active tunnel MTU adjustment.
    pub fn mss_update_script(&self, tunnel_mtu: u16) -> String {
        let p = self.prefix;
        format!(
            "set -eu\n\
             iptables -w 2 -t mangle -N {p}_MSS 2>/dev/null || iptables -w 2 -t mangle -F {p}_MSS\n\
             {}\
             iptables -w 2 -t mangle -C FORWARD -j {p}_MSS 2>/dev/null || iptables -w 2 -t mangle -I FORWARD 1 -j {p}_MSS\n",
            self.mss_rules(Some(tunnel_mtu))
        )
    }
    /// `mode` is `all` (macs are exclusions) or `selected`; `dns` is either a tunnel-routed DNAT
    /// IPv4 target or a local `REDIRECT` port. Pass `tunnel_mtu` for exact inbound `SYN,ACK` MSS
    /// clamping. Inputs must already be validated.
    pub fn policy_with_dns_mtu(
        &self,
        mode: &str,
        macs: &[String],
        dns: DnsTarget<'_>,
        tunnel_mtu: Option<u16>,
    ) -> String {
        let (p, mark, table, iface) = (self.prefix, self.mark, self.table, self.iface);
        let mut out = String::from("set -eu\n");
        // Create unreachable fallback first: marked packets must never fall through to WAN.
        out.push_str(&format!(
            "ip -4 route replace unreachable default metric 32760 table {table}\n\
             ip -4 route replace default dev {iface} metric 10 table {table}\n\
             ip -4 rule show | grep -q '^{table}:.*fwmark {mark}/{mark}.*lookup {table}' || ip -4 rule add priority {table} fwmark {mark}/{mark} table {table}\n\
             ip -6 route replace unreachable default metric 32760 table {table} 2>/dev/null || true\n\
             ip -6 rule show 2>/dev/null | grep -q '^{table}:.*fwmark {mark}/{mark}.*lookup {table}' || ip -6 rule add priority {table} fwmark {mark}/{mark} table {table} 2>/dev/null || true\n"
        ));
        // Never flush `{p}_NAT` (index 2) or `{p}_V6OUT` (index 8) during reload: they each
        // carry a single static rule and must stay continuously armed so already-running
        // `SO_MARK` helpers (such as SmartDNS `:6054`) never suffer an un-NAT'd or unblocked
        // packet window mid-policy-replacement.
        out.push_str(&format!(
            "for spec in {}; do set -- $spec; \"$1\" -w 2 -t \"$2\" -N \"$3\" 2>/dev/null || \"$1\" -w 2 -t \"$2\" -F \"$3\"; done\n",
            self.specs(false, &[0, 1, 3, 4, 5, 6, 7])
        ));
        if self.masquerade {
            out.push_str(&format!(
                "iptables -w 2 -t nat -N {p}_NAT 2>/dev/null || true\n\
                 iptables -w 2 -t nat -C {p}_NAT -o {iface} -m mark --mark {mark}/{mark} -j MASQUERADE 2>/dev/null || iptables -w 2 -t nat -A {p}_NAT -o {iface} -m mark --mark {mark}/{mark} -j MASQUERADE\n\
                 iptables -w 2 -t nat -C POSTROUTING -j {p}_NAT 2>/dev/null || iptables -w 2 -t nat -I POSTROUTING 1 -j {p}_NAT\n"
            ));
        }
        out.push_str(&format!(
            "ip6tables -w 2 -t filter -N {p}_V6OUT 2>/dev/null || true\n\
             ip6tables -w 2 -t filter -C {p}_V6OUT -m mark --mark {mark}/{mark} -j REJECT 2>/dev/null || ip6tables -w 2 -t filter -A {p}_V6OUT -m mark --mark {mark}/{mark} -j REJECT\n\
             ip6tables -w 2 -t filter -C OUTPUT -j {p}_V6OUT 2>/dev/null || ip6tables -w 2 -t filter -I OUTPUT 1 -j {p}_V6OUT\n"
        ));
        out.push_str(&format!(
            "iptables -w 2 -t mangle -A {p}_MARK ! -i br-lan -j RETURN\n"
        ));
        // Keep router/LAN and broadcast discovery local. Actual connected subnet is discovered, never hardcoded.
        out.push_str(&format!("for net in $(ip -o -4 route show dev br-lan scope link | awk '{{print $1}}'); do\niptables -w 2 -t mangle -A {p}_MARK -d \"$net\" -p tcp ! --dport 53 -j RETURN\niptables -w 2 -t mangle -A {p}_MARK -d \"$net\" -p udp ! --dport 53 -j RETURN\niptables -w 2 -t mangle -A {p}_MARK -d \"$net\" -p icmp -j RETURN\ndone\niptables -w 2 -t mangle -A {p}_MARK -d 224.0.0.0/4 -j RETURN\niptables -w 2 -t mangle -A {p}_MARK -d 255.255.255.255/32 -j RETURN\n"));
        let mark_no_accel = self.mark_with_no_accel();
        out.push_str(&self.selection(
            mode,
            macs,
            "iptables",
            "mangle",
            &format!("{p}_MARK"),
            &format!("MARK --set-xmark {mark_no_accel}/{mark_no_accel}"),
        ));
        for proto in ["udp", "tcp"] {
            match dns {
                DnsTarget::Dnat(ip) => out.push_str(&format!("iptables -w 2 -t nat -A {p}_DNS -i br-lan -m mark --mark {mark}/{mark} -p {proto} --dport 53 -j DNAT --to-destination {ip}\n")),
                DnsTarget::RedirectPort(port) => out.push_str(&format!("iptables -w 2 -t nat -A {p}_DNS -i br-lan -m mark --mark {mark}/{mark} -p {proto} --dport 53 -j REDIRECT --to-ports {port}\n")),
            }
        }
        // Tailscale's own rule (table 52, before every backend's) already sent a marked
        // device's packets for a tailnet peer to its tunnel. Accept them there: the
        // reject below is for packets about to leave over the WAN, and without this a
        // device the backend routes cannot reach the tailnet while Tailscale runs
        // beside it. Nothing matches while Tailscale is off or holds no route.
        let inbound_fwd_drop = if self.accept_input {
            String::new()
        } else {
            format!("iptables -w 2 -A {p}_FWD -i {iface} -j DROP\n")
        };
        out.push_str(&format!(
            "iptables -w 2 -A {p}_FWD -i {iface} -o br-lan -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
             {inbound_fwd_drop}\
             iptables -w 2 -A {p}_FWD -i br-lan -o {iface} -m mark --mark {mark}/{mark} -j ACCEPT\n\
             iptables -w 2 -A {p}_FWD -i br-lan -o {TAILNET} -m mark --mark {mark}/{mark} -j ACCEPT\n\
             iptables -w 2 -A {p}_FWD -i br-lan -m mark --mark {mark}/{mark} ! -o br-lan -j REJECT\n"
        ));
        out.push_str(&self.mss_rules(tunnel_mtu));
        // Mark-independent MAC kill-switch: if a stock mangle rule wipes our fwmark (e.g. B31
        // re-appending `mark_not_accel` after `{p}_MARK`) or short-circuits PREROUTING with
        // ACCEPT, selected LAN clients still fail closed instead of leaking out WAN.
        out.push_str(&format!(
            "iptables -w 2 -A {p}_FWD ! -i br-lan -j RETURN\n\
             iptables -w 2 -A {p}_FWD -o br-lan -j RETURN\n\
             iptables -w 2 -A {p}_FWD -o {iface} -j RETURN\n\
             iptables -w 2 -A {p}_FWD -o {TAILNET} -j RETURN\n\
             iptables -w 2 -A {p}_FWD -d 224.0.0.0/4 -j RETURN\n\
             iptables -w 2 -A {p}_FWD -d 255.255.255.255/32 -j RETURN\n"
        ));
        out.push_str(&self.selection(
            mode,
            macs,
            "iptables",
            "filter",
            &format!("{p}_FWD"),
            "REJECT",
        ));
        out.push_str(&format!("ip6tables -w 2 -A {p}_V6 ! -i br-lan -j RETURN\nip6tables -w 2 -A {p}_V6 -o br-lan -j RETURN\nip6tables -w 2 -A {p}_DNS6 ! -i br-lan -j RETURN\n"));
        out.push_str(&self.selection(
            mode,
            macs,
            "ip6tables",
            "filter",
            &format!("{p}_V6"),
            "REJECT",
        ));
        // DNS over IPv6 to the router must not escape through the stock resolver.
        for m in macs {
            if mode == "all" {
                out.push_str(&format!(
                    "ip6tables -w 2 -A {p}_DNS6 -m mac --mac-source {m} -j RETURN\n"
                ));
            }
        }
        for proto in ["tcp", "udp"] {
            if mode == "all" {
                out.push_str(&format!(
                    "ip6tables -w 2 -A {p}_DNS6 -p {proto} --dport 53 -j REJECT\n"
                ));
            } else {
                for m in macs {
                    out.push_str(&format!("ip6tables -w 2 -A {p}_DNS6 -m mac --mac-source {m} -p {proto} --dport 53 -j REJECT\n"));
                }
            }
        }
        if self.accept_input {
            out.push_str(&format!("iptables -w 2 -A {p}_DNS4 -i {iface} -j ACCEPT\n"));
        } else {
            // Drop unsolicited inbound connections arriving over an untrusted VPN peer
            // interface (e.g. ou-wg0) while allowing replies to router-originated DoH/DNS.
            out.push_str(&format!(
                "iptables -w 2 -A {p}_DNS4 -i {iface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
                 iptables -w 2 -A {p}_DNS4 -i {iface} -j DROP\n"
            ));
        }
        if let DnsTarget::RedirectPort(port) = dns {
            for proto in ["tcp", "udp"] {
                out.push_str(&format!("iptables -w 2 -A {p}_DNS4 -i br-lan -m mark --mark {mark}/{mark} -p {proto} --dport {port} -j ACCEPT\n"));
            }
        }
        let local_doh_port = crate::dns_doh::LOCAL_PORT;
        for proto in ["tcp", "udp"] {
            for port in [53u16, local_doh_port] {
                out.push_str(&format!("iptables -w 2 -A {p}_DNS4 -i br-lan -m mark --mark {mark}/{mark} -p {proto} --dport {port} -j REJECT\n"));
            }
        }
        // Mark-independent IPv4 DNS guard: selected LAN clients whose fwmark was wiped (or
        // that dial `<lan_ip>:6053` directly while the tunnel is down) must not fall through
        // to stock router dnsmasq OR Local DoH `:6053`.
        out.push_str(&format!(
            "iptables -w 2 -A {p}_DNS4 ! -i br-lan -j RETURN\n"
        ));
        if mode == "all" {
            for m in macs {
                out.push_str(&format!(
                    "iptables -w 2 -A {p}_DNS4 -m mac --mac-source {m} -j RETURN\n"
                ));
            }
            for proto in ["tcp", "udp"] {
                for port in [53u16, local_doh_port] {
                    out.push_str(&format!(
                        "iptables -w 2 -A {p}_DNS4 -p {proto} --dport {port} -j REJECT\n"
                    ));
                }
            }
        } else {
            for m in macs {
                for proto in ["tcp", "udp"] {
                    for port in [53u16, local_doh_port] {
                        out.push_str(&format!(
                            "iptables -w 2 -A {p}_DNS4 -m mac --mac-source {m} -p {proto} --dport {port} -j REJECT\n"
                        ));
                    }
                }
            }
        }
        // Attach marking last, after all forwarding and DNS protection is ready.
        // Deduplicate jumps first so idempotent reloads never leave duplicate hooks.
        // Append `{p}_MARK` to the end of `mangle PREROUTING` so stock B31 rules like
        // `mark_not_accel` (`--set-xmark 0x100/0xffffffff`) execute first and cannot wipe
        // our tunnel bit (`--set-xmark {mark}/{mark}` preserves lower stock bits).
        out.push_str(&format!(
            "for spec in {}; do set -- $spec; while \"$1\" -w 2 -t \"$2\" -C \"$3\" -j \"$4\" 2>/dev/null; do \"$1\" -w 2 -t \"$2\" -D \"$3\" -j \"$4\" || break; done; \"$1\" -w 2 -t \"$2\" -I \"$3\" 1 -j \"$4\"; done\n",
            self.specs(true, &[5, 6, 7, 3, 4, 1])
        ));
        out.push_str(&format!(
            "while iptables -w 2 -t mangle -C PREROUTING -j {p}_MARK 2>/dev/null; do iptables -w 2 -t mangle -D PREROUTING -j {p}_MARK || break; done\n\
             iptables -w 2 -t mangle -A PREROUTING -j {p}_MARK\n"
        ));
        out
    }
    // During a policy replacement, briefly pause forwarded LAN traffic and client DNS.
    // This guard remains if the agent is interrupted mid-transaction. LAN management
    // and the router's own WAN connection remain available for recovery.
    pub fn hold(&self) -> String {
        let p = self.prefix;
        let local_doh_port = crate::dns_doh::LOCAL_PORT;
        format!(
            r#"
set -eu
for bin in iptables ip6tables; do
 $bin -w 2 -N {p}_HOLD 2>/dev/null || true
 $bin -w 2 -C {p}_HOLD -i br-lan ! -o br-lan -j REJECT 2>/dev/null || $bin -w 2 -A {p}_HOLD -i br-lan ! -o br-lan -j REJECT
 $bin -w 2 -C FORWARD -j {p}_HOLD 2>/dev/null || $bin -w 2 -I FORWARD 1 -j {p}_HOLD
 $bin -w 2 -N {p}_HD 2>/dev/null || true
 for proto in udp tcp; do
  for port in 53 {local_doh_port}; do
   $bin -w 2 -C {p}_HD -i br-lan -p $proto --dport $port -j REJECT 2>/dev/null || $bin -w 2 -A {p}_HD -i br-lan -p $proto --dport $port -j REJECT
  done
 done
 $bin -w 2 -C INPUT -j {p}_HD 2>/dev/null || $bin -w 2 -I INPUT 1 -j {p}_HD
done
"#
        )
    }
    pub fn release(&self) -> String {
        let p = self.prefix;
        format!(
            r#"
set -eu
for bin in iptables ip6tables; do
 while $bin -w 2 -C FORWARD -j {p}_HOLD 2>/dev/null; do $bin -w 2 -D FORWARD -j {p}_HOLD; done
 while $bin -w 2 -C INPUT -j {p}_HD 2>/dev/null; do $bin -w 2 -D INPUT -j {p}_HD; done
 $bin -w 2 -F {p}_HOLD 2>/dev/null || true
 $bin -w 2 -X {p}_HOLD 2>/dev/null || true
 $bin -w 2 -F {p}_HD 2>/dev/null || true
 $bin -w 2 -X {p}_HD 2>/dev/null || true
done
"#
        )
    }
    pub fn script(&self, text: &str) -> Result<(), String> {
        script(self.label, text)
    }
    /// Whether the transition guard is in place. Only meaningful under the backend's lock,
    /// where no transaction can be running: a guard seen then was left by a failed one.
    pub fn held(&self) -> bool {
        run(
            "iptables",
            &[
                "-w",
                "2",
                "-C",
                "FORWARD",
                "-j",
                &format!("{}_HOLD", self.prefix),
            ],
        )
        .is_ok()
    }
    pub fn owned(&self) -> bool {
        Path::new(&format!("{}/owned", self.dir)).exists()
    }
    pub fn claim(&self) -> Result<(), String> {
        if self.owned() {
            return Ok(());
        }
        let (label, mark, table) = (self.label, self.mark, self.table);
        if Path::new(&format!("/sys/class/net/{}", self.iface)).exists()
            || run("ip", &["-4", "rule", "show"]).is_ok_and(|s| {
                s.lines()
                    .any(|l| l.starts_with(&format!("{table}:")) || l.contains(mark))
            })
            || run("ip", &["-4", "route", "show", "table", table]).is_ok_and(|s| !s.is_empty())
        {
            return Err(format!(
                "{label} interface, mark or routing table is already in use"
            ));
        }
        let prefix = format!("{}_", self.prefix);
        for bin in ["iptables", "ip6tables"] {
            for t in ["filter", "nat", "mangle"] {
                if run(bin, &["-w", "2", "-t", t, "-S"])
                    .is_ok_and(|s| has_foreign_firewall_conflict(&s, &prefix, mark))
                {
                    return Err(format!(
                        "Reserved {label} firewall resources are already in use"
                    ));
                }
            }
        }
        storage::atomic_write(
            Path::new(&format!("{}/owned", self.dir)),
            format!("{}\n", self.owner).as_bytes(),
        )
        .map_err(|_| format!("Cannot record {label} resource ownership"))
    }
    /// Exits non-zero unless every hook, the rule and both table routes are present,
    /// and `{prefix}_MARK` remains after any stock `mangle PREROUTING` mark writers.
    pub fn health_check(&self) -> String {
        let (p, mark, table, iface) = (self.prefix, self.mark, self.table, self.iface);
        let order: &[usize] = if self.masquerade {
            &[0, 1, 2, 3, 4, 5, 7, 6, 8]
        } else {
            &[0, 1, 3, 4, 5, 7, 6, 8]
        };
        format!(
            r#"
set -e
for spec in {}; do
 set -- $spec
 "$1" -w 2 -t "$2" -C "$3" -j "$4" 2>/dev/null
done
iptables -w 2 -t mangle -S PREROUTING | awk -v c="{p}_MARK" -v p="{p}_" '$1 == "-A" && $2 == "PREROUTING" {{ if (seen && $0 !~ /-j TTL($| )/ && $0 !~ ("-j (" p "|OUDNS_|OUUP_)")) {{ bad = 1; exit }} if ($0 == "-A PREROUTING -j " c) seen = 1 }} END {{ exit (bad || !seen) }}'
iptables -w 2 -t filter -S FORWARD | awk -v c="{p}_FWD" '$1 == "-A" && $2 == "FORWARD" {{ if ($0 == "-A FORWARD -j " c) {{ seen = 1; exit }} if ($0 ~ /-j OUUP_FWD($| )/) {{ bad = 1; exit }} }} END {{ exit (bad || !seen) }}'
iptables -w 2 -t filter -S INPUT | awk -v c="{p}_DNS4" '$1 == "-A" && $2 == "INPUT" {{ if ($0 == "-A INPUT -j " c) {{ seen = 1; exit }} if ($0 ~ /-j OUDNS_IN($| )/) {{ bad = 1; exit }} }} END {{ exit (bad || !seen) }}'
for net in $(ip -o -4 route show dev br-lan scope link | awk '{{print $1}}'); do
 case "$net" in */*) ;; *) net="$net/32" ;; esac
 iptables -w 2 -t mangle -S {p}_MARK | grep -Fq -- " -d $net "
done
if iptables -w 2 -C FORWARD -j {p}_HOLD 2>/dev/null; then exit 1; fi
ip -4 rule show | grep -q '^{table}:.*fwmark {mark}/{mark}.*lookup {table}'
ip -4 route show table {table} | grep -q 'default dev {iface}'
ip -4 route show table {table} | grep -q 'unreachable default'
"#,
            self.specs(true, order)
        )
    }
    pub fn healthy(&self) -> bool {
        run("sh", &["-c", &self.health_check()]).is_ok()
    }
}

/// Checks `iptables -S` output for pre-existing ownership of `prefix` or foreign usage of
/// `mark`, while ignoring OpenUI's own sibling bypass/yield chains (`OUDNS_*` and `OUUP_*`)
/// that intentionally reference tunnel marks to avoid looping or hijacking tunnel traffic.
fn has_foreign_firewall_conflict(rules: &str, prefix: &str, mark: &str) -> bool {
    rules.lines().any(|line| {
        if line.contains(prefix) {
            return true;
        }
        if !line.contains(mark) {
            return false;
        }
        let is_openui_sibling = line.starts_with("-A OUDNS_")
            || line.starts_with("-N OUDNS_")
            || line.starts_with("-A OUUP_")
            || line.starts_with("-N OUUP_");
        !is_openui_sibling
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: Egress = Egress {
        label: "Test",
        prefix: "OUWG",
        mark: "0x40000000",
        table: "10420",
        iface: "ou-wg0",
        dir: "/tmp/test-egress",
        owner: "test",
        masquerade: true,
        accept_input: false,
    };

    #[test]
    fn policy_appends_mangle_mark_at_end_of_prerouting() {
        let script =
            SAMPLE.policy_with_dns_mtu("all", &[], DnsTarget::RedirectPort(6054), Some(1220));
        assert!(
            script.contains("iptables -w 2 -t mangle -A PREROUTING -j OUWG_MARK\n"),
            "mangle PREROUTING hook must be appended after stock mark writers"
        );
        assert!(
            !script.contains("'iptables mangle PREROUTING OUWG_MARK'"),
            "OUWG_MARK must not be inserted at position 1 ahead of mark_not_accel"
        );
        assert!(script.contains("'iptables nat PREROUTING OUWG_DNS'"));
        assert!(script.contains("'iptables filter FORWARD OUWG_FWD'"));
    }

    #[test]
    fn health_check_verifies_mark_chain_is_after_stock_mark_writers() {
        let hc = SAMPLE.health_check();
        let awk_line = hc
            .lines()
            .find(|l| l.contains("iptables -w 2 -t mangle -S PREROUTING"))
            .expect("missing mangle PREROUTING ordering check");
        let awk_cmd = awk_line.split_once('|').unwrap().1.trim();

        let check = |rules: &str| {
            process_runner::output(
                Command::new("sh").args(["-c", awk_cmd]),
                Some(rules.as_bytes()),
                Duration::from_secs(5),
                4096,
            )
            .unwrap()
            .status
            .success()
        };

        // B31 stock chains before OUWG_MARK -> healthy.
        assert!(check(
            "-P PREROUTING ACCEPT\n\
             -A PREROUTING -j mark_not_accel\n\
             -A PREROUTING -j mark_ptmap_3wan\n\
             -A PREROUTING -j remote_mark\n\
             -A PREROUTING -j OUWG_MARK\n"
        ));
        // Non-marking TTL spoofing rule after OUWG_MARK -> still healthy.
        assert!(check(
            "-P PREROUTING ACCEPT\n\
             -A PREROUTING -j mark_not_accel\n\
             -A PREROUTING -j OUWG_MARK\n\
             -A PREROUTING -i br-lan -j TTL --ttl-set 65\n"
        ));
        // Stock mark writer appended after OUWG_MARK -> unhealthy (triggers re-apply).
        assert!(!check(
            "-P PREROUTING ACCEPT\n\
             -A PREROUTING -j OUWG_MARK\n\
             -A PREROUTING -j mark_not_accel\n"
        ));
        // Foreign backend mark chain after OUWG_MARK -> unhealthy (consistent with clash_diag).
        assert!(!check(
            "-P PREROUTING ACCEPT\n\
             -A PREROUTING -j OUWG_MARK\n\
             -A PREROUTING -j OUCL_MARK\n"
        ));
        // Conditional stray jump does not satisfy exact unconditional hook check.
        assert!(!check(
            "-P PREROUTING ACCEPT\n\
             -A PREROUTING -i eth0 -j OUWG_MARK\n"
        ));
        // Missing OUWG_MARK -> unhealthy.
        assert!(!check(
            "-P PREROUTING ACCEPT\n\
             -A PREROUTING -j mark_not_accel\n"
        ));
    }

    #[test]
    fn policy_includes_mark_independent_mac_killswitch_and_dns4_guard() {
        let all_script = SAMPLE.policy_with_dns_mtu(
            "all",
            &["aa:bb:cc:dd:ee:ff".into()],
            DnsTarget::RedirectPort(6054),
            Some(1220),
        );
        assert!(all_script.contains("iptables -w 2 -A OUWG_FWD -o ou-wg0 -j RETURN"));
        assert!(all_script.contains(
            "iptables -w 2 -t filter -A OUWG_FWD -m mac --mac-source aa:bb:cc:dd:ee:ff -j RETURN"
        ));
        assert!(all_script.contains("iptables -w 2 -t filter -A OUWG_FWD -j REJECT"));
        assert!(all_script.contains(
            "iptables -w 2 -A OUWG_DNS4 -m mac --mac-source aa:bb:cc:dd:ee:ff -j RETURN"
        ));
        assert!(all_script.contains("iptables -w 2 -A OUWG_DNS4 -p udp --dport 53 -j REJECT"));
        assert!(all_script.contains("iptables -w 2 -A OUWG_DNS4 -p udp --dport 6053 -j REJECT"));
        assert!(all_script.contains("iptables -w 2 -A OUWG_DNS4 -p tcp --dport 6053 -j REJECT"));

        let sel_script = SAMPLE.policy_with_dns_mtu(
            "selected",
            &["aa:bb:cc:dd:ee:ff".into()],
            DnsTarget::Dnat("10.0.0.1"),
            Some(1220),
        );
        assert!(sel_script.contains(
            "iptables -w 2 -t filter -A OUWG_FWD -m mac --mac-source aa:bb:cc:dd:ee:ff -j REJECT"
        ));
        assert!(sel_script.contains(
            "iptables -w 2 -A OUWG_DNS4 -m mac --mac-source aa:bb:cc:dd:ee:ff -p udp --dport 53 -j REJECT"
        ));
        assert!(sel_script.contains(
            "iptables -w 2 -A OUWG_DNS4 -m mac --mac-source aa:bb:cc:dd:ee:ff -p udp --dport 6053 -j REJECT"
        ));
        assert!(!sel_script.contains("iptables -w 2 -t filter -A OUWG_FWD -j REJECT\n"));

        // `cleanup_firewall_only` preserves the routing table kill-switch across reloads.
        let fw_only = SAMPLE.cleanup_firewall_only();
        assert!(!fw_only.contains("ip -4 rule del"));
        assert!(!fw_only.contains("ip -4 route flush"));

        // `hold()` blocks both port 53 and Local DoH port 6053 while a transition is in progress.
        let hold_script = SAMPLE.hold();
        assert!(hold_script.contains("for port in 53 6053; do"));
    }

    #[test]
    fn claim_conflict_ignores_openui_sibling_bypass_marks_but_catches_foreign_use() {
        let with_local_doh = "-N OUDNS_OUT\n\
            -A OUDNS_OUT -m mark --mark 0x40000000/0x40000000 -j RETURN\n\
            -A OUUP_DNS -i br-lan -m mark --mark 0/0x60000000 -p udp --dport 53 -j DNAT\n";
        assert!(!has_foreign_firewall_conflict(
            with_local_doh,
            "OUWG_",
            "0x40000000"
        ));
        let with_foreign_mark = "-A CUSTOM_CHAIN -m mark --mark 0x40000000/0x40000000 -j ACCEPT\n";
        assert!(has_foreign_firewall_conflict(
            with_foreign_mark,
            "OUWG_",
            "0x40000000"
        ));
        let with_own_prefix = "-N OUWG_MARK\n";
        assert!(has_foreign_firewall_conflict(
            with_own_prefix,
            "OUWG_",
            "0x40000000"
        ));
    }

    #[test]
    fn parse_route_get_handles_cellular_wifi_and_no_route() {
        assert_eq!(
            parse_route_get("1.1.1.1 dev rmnet_data0 src 10.24.1.5 uid 0\n    cache\n"),
            Some(EgressRoute {
                dev: "rmnet_data0".into(),
                src: Some("10.24.1.5".into()),
                via: None,
            })
        );
        assert_eq!(
            parse_route_get(
                "1.1.1.1 via 192.168.10.1 dev ou-sta0 src 192.168.10.42 uid 0\n    cache\n"
            ),
            Some(EgressRoute {
                dev: "ou-sta0".into(),
                src: Some("192.168.10.42".into()),
                via: Some("192.168.10.1".into()),
            })
        );
        assert_eq!(parse_route_get("unreachable 1.1.1.1"), None);
        assert_eq!(parse_route_get("blackhole 1.1.1.1"), None);
        assert_eq!(parse_route_get("1.1.1.1 dev lo src 127.0.0.1"), None);
        assert_eq!(parse_route_get(""), None);
    }

    #[test]
    fn egress_change_tracker_detects_ip_switch_same_ip_reconnect_and_cooldown() {
        let cell_a = Some(EgressRoute {
            dev: "rmnet_data0".into(),
            src: Some("10.1.0.1".into()),
            via: None,
        });
        let cell_b = Some(EgressRoute {
            dev: "rmnet_data0".into(),
            src: Some("10.1.0.2".into()),
            via: None,
        });
        let t0 = Instant::now();
        let min_gap = Duration::from_secs(5);
        let mut tr = EgressChangeTracker::default();

        // First observation seeds state without firing.
        assert!(!tr.observe(cell_a.clone(), 0, t0, min_gap));
        assert!(!tr.observe(cell_a.clone(), 0, t0 + Duration::from_secs(10), min_gap));

        // New WAN IP triggers immediately once cooldown allows.
        assert!(tr.observe(cell_b.clone(), 0, t0 + Duration::from_secs(15), min_gap));
        assert!(!tr.observe(cell_b.clone(), 0, t0 + Duration::from_secs(16), min_gap));

        // Drop -> reconnect with same IP inside cooldown coalesces and fires after cooldown.
        assert!(!tr.observe(None, 0, t0 + Duration::from_secs(17), min_gap));
        assert!(!tr.observe(cell_b.clone(), 0, t0 + Duration::from_secs(18), min_gap));
        assert!(tr.observe(cell_b.clone(), 0, t0 + Duration::from_secs(20), min_gap));

        // Uplink epoch bump fires even if route snapshot looks identical.
        assert!(tr.observe(cell_b, 1, t0 + Duration::from_secs(26), min_gap));
    }

    #[test]
    fn health_check_matches_masquerade_setting() {
        let wg_health = crate::wireguard::EGRESS.health_check();
        assert!(wg_health.contains("OUWG_NAT"));
        assert!(wg_health.contains("OUWG_V6OUT"));
        let clash_health = crate::clash::EGRESS.health_check();
        assert!(!clash_health.contains("OUCL_NAT"));
        assert!(clash_health.contains("OUCL_V6OUT"));
    }

    #[test]
    fn iface_mtu_rejects_unsafe_names_and_reads_loopback() {
        assert_eq!(iface_mtu(""), None);
        assert_eq!(iface_mtu("."), None);
        assert_eq!(iface_mtu(".."), None);
        assert_eq!(iface_mtu("../eth0"), None);
        assert_eq!(iface_mtu("eth0;id"), None);
        assert_eq!(iface_mtu("nonexistent_ou_test_if0"), None);
        if Path::new("/sys/class/net/lo/mtu").is_file() {
            assert!(iface_mtu("lo").is_some_and(|m| m >= 1500));
        }
    }

    #[test]
    fn policy_sets_ipa_bypass_bit_and_clamps_inbound_tcpmss_to_tunnel_mtu() {
        let wg = crate::wireguard::EGRESS.policy_with_dns_mtu(
            "all",
            &[],
            DnsTarget::Dnat("1.1.1.1"),
            Some(1220),
        );
        assert!(wg.contains("-A OUWG_MARK -j MARK --set-xmark 0x40000100/0x40000100"));
        assert!(wg.contains(
            "-A OUWG_MSS -o ou-wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
        ));
        assert!(wg.contains(
            "-A OUWG_MSS -i ou-wg0 -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1181:65535 -j TCPMSS --set-mss 1180"
        ));

        let mss_upd = crate::wireguard::EGRESS.mss_update_script(1220);
        assert!(mss_upd.contains("iptables -w 2 -t mangle -F OUWG_MSS"));
        assert!(mss_upd.contains("--set-mss 1180"));

        let clash = crate::clash::EGRESS.policy_with_dns_mtu(
            "selected",
            &["02:11:22:33:44:55".into()],
            DnsTarget::Dnat("198.19.0.53"),
            Some(1200),
        );
        assert!(clash
            .contains("--mac-source 02:11:22:33:44:55 -j MARK --set-xmark 0x20000100/0x20000100"));
        assert!(clash.contains("--mss 1161:65535 -j TCPMSS --set-mss 1160"));
    }
}
