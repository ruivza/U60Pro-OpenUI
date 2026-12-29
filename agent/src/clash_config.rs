//! Composes the mihomo configuration from a subscription profile. The subscription
//! supplies nodes, groups, rules, providers and DNS upstreams; everything that opens
//! a port, touches routing or the firewall, or reaches outside the state directory is
//! decided here instead.
use serde_norway::{Mapping, Value};

/// Subscription profiles are downloaded with this size cap.
pub const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;
pub const MIXED_PORT: u16 = 7890;
pub const DNS_LISTEN: &str = "127.0.0.1:1053";
/// Default TUN MTU on standard 1500-MTU WANs; dynamically clamped below low-MTU cellular WANs
/// (e.g. roaming `rmnet_data0` MTU 1280 -> 1200) so UDP proxy payloads do not fragment.
pub const DEFAULT_TUN_MTU: u16 = 1400;
const CLASH_UDP_OVERHEAD: u16 = 80;
const MIN_TUN_MTU: u16 = 1200;

pub fn effective_tun_mtu(wan_mtu: Option<u16>) -> u16 {
    match wan_mtu {
        Some(wan) if wan > CLASH_UDP_OVERHEAD => wan
            .saturating_sub(CLASH_UDP_OVERHEAD)
            .clamp(MIN_TUN_MTU, DEFAULT_TUN_MTU),
        _ => DEFAULT_TUN_MTU,
    }
}
/// The TUN takes the first /30 of this range; the rest is the fake-IP pool.
pub const FAKE_IP_RANGE: &str = "198.18.0.1/16";
/// B31 has been seen keeping Beijing time in the system clock as if it were UTC (8 h
/// ahead), and the firmware's own NITZ/NTP writes it back. VMess, Shadowsocks 2022 and
/// some REALITY servers reject handshakes that far off, so the core keeps its own
/// NTP-corrected clock and never writes the system's. Cloudflare global anycast IPv4 so
/// time works worldwide without waiting on DNS.
pub(crate) const NTP_SERVER: &str = "162.159.200.1";
/// Minutes between syncs; also how long the core waits after a failed sync, such as
/// the first one at boot before the WAN is up.
pub(crate) const NTP_INTERVAL: u16 = 5;

/// Top-level subscription keys carried into the generated configuration. Anything
/// else (listeners, tunnels, controller, iptables, interface/mark, ntp, tls, ...) is dropped.
const KEEP: &[&str] = &[
    "proxies",
    "proxy-groups",
    "proxy-providers",
    "rules",
    "rule-providers",
    "sub-rules",
    "hosts",
    "sniffer",
    "unified-delay",
    "tcp-concurrent",
    "global-client-fingerprint",
    "global-ua",
    "keep-alive-idle",
    "keep-alive-interval",
    "disable-keep-alive",
    "geodata-mode",
    "geosite-matcher",
    "geox-url",
    "etag-support",
];
/// DNS keys that bind, pick the resolver mode or the fake-IP pool belong to the agent.
const DNS_OWNED: &[&str] = &[
    "enable",
    "listen",
    "listen-routing-mark",
    "ipv6",
    "ipv6-timeout",
    "enhanced-mode",
    "fake-ip-range",
    "fake-ip-range6",
];
/// DNS keys holding server lists, and policies whose values are server lists.
const DNS_SERVER_LISTS: &[&str] = &[
    "nameserver",
    "fallback",
    "default-nameserver",
    "proxy-server-nameserver",
    "direct-nameserver",
];
const DNS_SERVER_POLICIES: &[&str] = &["nameserver-policy", "proxy-server-nameserver-policy"];
/// Region-neutral encrypted IP-DoH fallback for `profile` mode when a subscription
/// omits `dns.nameserver` (2 CN + 2 global; TLS prevents mainland UDP/53 spoofing).
const DEFAULT_NAMESERVERS: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
];
/// Plain-IP bootstrap fallback required by Mihomo's `default-nameserver` validator
/// (Mihomo rejects `https://` schemes in `default-nameserver`; region-neutral 2 CN + 2 global).
const DEFAULT_BOOTSTRAP_NAMESERVERS: &[&str] = &["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"];
const DEFAULT_FAKE_IP_FILTER: &[&str] = &[
    "+.lan",
    "+.local",
    "+.home.arpa",
    "+.ts.net",
    "+.tailscale.com",
    "+.ztedevice.com",
    "+.zte.home",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "+.pool.ntp.org",
    "time.*.com",
    "ntp.*.com",
];
/// Private/LAN domains resolved via the router's `br-lan` dnsmasq listener (fallback `system`)
/// because B31 `/etc/resolv.conf` points to external WAN DNS and `dnsmasq` excludes `lo`.
const MANAGED_LAN_PRIVATE_DOMAINS: &[&str] = &[
    "+.lan",
    "+.local",
    "+.home.arpa",
    "+.ztedevice.com",
    "+.zte.home",
];
/// Tailscale MagicDNS suffix routed to `100.100.100.100#DIRECT` when `tailscale0` is active
/// (otherwise kept on the local private resolver so it never leaks to public DoH).
const MANAGED_TAILNET_PRIVATE_DOMAINS: &[&str] = &["+.ts.net"];
/// Public Tailscale control-plane domains kept on direct Local DoH in both Rule and Global modes.
const MANAGED_DIRECT_PUBLIC_DOMAINS: &[&str] = &["+.tailscale.com"];

pub struct ManagedDns<'a> {
    pub local_servers: &'a [String],
    pub remote_servers: &'a [String],
    pub bootstrap_servers: &'a [String],
    pub extra_fake_ip_filter: &'a [String],
    pub has_geosite: bool,
    /// Dynamically discovered `br-lan` IPv4 address (where stock `dnsmasq` listens on B31).
    pub lan_dns: Option<&'a str>,
    /// Tailscale MagicDNS IPv4 (`100.100.100.100`) when `tailscale0` is present.
    pub tailscale_dns: Option<&'a str>,
}

pub struct Options<'a> {
    pub proxy_mode: &'a str,
    pub log_level: &'a str,
    pub stack: &'a str,
    pub dns_mode: &'a str,
    pub iface: &'a str,
    pub controller: &'a str,
    pub tun_mtu: u16,
    pub managed_dns: Option<ManagedDns<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub proxies: usize,
    pub groups: usize,
    pub rules: usize,
    pub providers: usize,
}

fn key(k: &str) -> Value {
    Value::String(k.into())
}
fn strings(items: &[&str]) -> Value {
    Value::Sequence(items.iter().map(|s| key(s)).collect())
}
fn len(m: &Mapping, k: &str) -> usize {
    match m.get(k) {
        Some(Value::Sequence(s)) => s.len(),
        Some(Value::Mapping(m)) => m.len(),
        _ => 0,
    }
}

/// Parses a subscription and rejects anything that is not a usable Clash profile.
pub fn parse(text: &str) -> Result<Mapping, String> {
    if text.len() > MAX_PROFILE_BYTES {
        return Err("Subscription exceeds 8 MiB".into());
    }
    let mut value: Value = serde_norway::from_str(text).map_err(|e| {
        let at = e
            .location()
            .map(|l| format!(" at line {}", l.line()))
            .unwrap_or_default();
        if text
            .trim_start()
            .starts_with(|c: char| c.is_ascii_alphanumeric())
            && !text.contains(':')
        {
            "Subscription is not a Clash YAML profile (base64 node lists are not supported)".into()
        } else {
            format!("Subscription YAML is invalid{at}")
        }
    })?;
    value
        .apply_merge()
        .map_err(|_| "Subscription YAML has an invalid merge key")?;
    let Value::Mapping(mut map) = value else {
        return Err(
            "Subscription is not a Clash YAML profile (base64 node lists are not supported)".into(),
        );
    };
    // Some providers wrap lists in merge-applied mappings; only the kept sections matter.
    map.retain(|k, _| k.as_str().is_some());
    if len(&map, "proxies") + len(&map, "proxy-providers") == 0 {
        return Err("Subscription contains no proxies or proxy providers".into());
    }
    for k in ["proxies", "proxy-groups", "rules"] {
        if map.get(k).is_some_and(|v| !v.is_sequence() && !v.is_null()) {
            return Err(format!("Subscription {k} must be a list"));
        }
    }
    validate_providers_and_geox(&map)?;
    Ok(map)
}

pub fn summary(map: &Mapping) -> Summary {
    Summary {
        proxies: len(map, "proxies"),
        groups: len(map, "proxy-groups"),
        rules: len(map, "rules"),
        providers: len(map, "proxy-providers") + len(map, "rule-providers"),
    }
}

/// The port after the last colon of a listen address: "127.0.0.1:7874", ":7874", "[::]:53".
fn listen_port(listen: &str) -> Option<u16> {
    listen.rsplit_once(':')?.1.parse().ok()
}
/// The port of a DNS server entry on this device's own loopback (or unspecified)
/// address: "udp://127.0.0.1:7874", "127.0.0.1:7874", "tcp://[::1]:7874". Other hosts,
/// and schemes without a port (system, dhcp, rcode), are left alone.
fn loopback_port(server: &str) -> Option<u16> {
    let server = server.split('#').next()?.trim();
    let (scheme, rest) = server.split_once("://").unwrap_or(("udp", server));
    let default = match scheme {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" | "h3" => 443,
        _ => return None,
    };
    let authority = rest.split('/').next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, tail) = v6.split_once(']')?;
            (host, tail.strip_prefix(':'))
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = port.map_or(Some(default), |p| p.parse().ok())?;
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    local.then_some(port)
}
/// Drops the entries of a server list (or a single server) that point at `ports` on
/// loopback; false when nothing is left.
fn drop_servers(value: &mut Value, ports: &[u16]) -> bool {
    let stale = |v: &Value| {
        v.as_str()
            .and_then(loopback_port)
            .is_some_and(|p| ports.contains(&p))
    };
    match value {
        Value::Sequence(list) => {
            list.retain(|v| !stale(v));
            !list.is_empty()
        }
        v => !stale(v),
    }
}
fn string_vec(items: &[String]) -> Value {
    Value::Sequence(items.iter().map(|s| key(s)).collect())
}
fn direct_tagged(servers: &[String]) -> Vec<String> {
    servers.iter().map(|s| format!("{s}#DIRECT")).collect()
}
fn merged_fake_ip_filter(source: Option<&Value>, extra: &[String]) -> Value {
    let mut list: Vec<String> = DEFAULT_FAKE_IP_FILTER
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if let Some(Value::Mapping(m)) = source {
        if let Some(Value::Sequence(seq)) = m.get("fake-ip-filter") {
            for item in seq {
                if let Some(s) = item.as_str() {
                    if !list.iter().any(|x| x == s) {
                        list.push(s.to_string());
                    }
                }
            }
        }
    }
    for item in extra {
        if !list.iter().any(|x| x == item) {
            list.push(item.clone());
        }
    }
    string_vec(&list)
}
/// Composes OpenUI-managed Local + Remote DoH DNS config tailored to `o.proxy_mode`:
/// - `rule`: Local DoH (#DIRECT) for CN/LAN/direct/node domains; Remote DoH via rules for proxy.
/// - `global`: Remote DoH uniformly via GLOBAL (only LAN/Tailscale + node bootstrap stay direct).
/// - `direct`: Local DoH (#DIRECT) uniformly; never dials Remote DoH (avoids domestic timeouts).
fn managed_dns(source: Option<&Value>, o: &Options, m: &ManagedDns) -> Value {
    let local_direct = direct_tagged(m.local_servers);
    let lan_private: Vec<String> = match m.lan_dns {
        Some(ip) => vec![format!("{ip}#DIRECT")],
        None => vec!["system".into()],
    };
    let tailnet_private: Vec<String> = match m.tailscale_dns {
        Some(ip) => vec![format!("{ip}#DIRECT")],
        None => lan_private.clone(),
    };
    let insert_private_policies = |policy: &mut Mapping| {
        if m.has_geosite {
            policy.insert(key("geosite:private"), string_vec(&lan_private));
        }
        for dom in MANAGED_LAN_PRIVATE_DOMAINS {
            policy.insert(key(dom), string_vec(&lan_private));
        }
        for dom in MANAGED_TAILNET_PRIVATE_DOMAINS {
            policy.insert(key(dom), string_vec(&tailnet_private));
        }
    };
    let mut out = Mapping::new();
    out.insert(key("enable"), Value::Bool(true));
    out.insert(key("listen"), key(DNS_LISTEN));
    out.insert(key("ipv6"), Value::Bool(false));
    out.insert(key("enhanced-mode"), key(o.dns_mode));
    out.insert(key("fake-ip-range"), key(FAKE_IP_RANGE));
    out.insert(key("use-hosts"), Value::Bool(true));
    out.insert(key("use-system-hosts"), Value::Bool(true));
    out.insert(key("prefer-h3"), Value::Bool(false));
    out.insert(key("default-nameserver"), string_vec(m.bootstrap_servers));
    out.insert(key("proxy-server-nameserver"), string_vec(&local_direct));
    out.insert(key("direct-nameserver"), string_vec(&local_direct));
    out.insert(key("direct-nameserver-follow-policy"), Value::Bool(false));

    match o.proxy_mode {
        "direct" => {
            out.insert(key("respect-rules"), Value::Bool(false));
            out.insert(key("nameserver"), string_vec(&local_direct));
            let mut policy = Mapping::new();
            insert_private_policies(&mut policy);
            out.insert(key("nameserver-policy"), Value::Mapping(policy));
        }
        "global" => {
            // Global mode: all public lookups use Remote DoH; private LAN names stay on the
            // router's `br-lan` resolver (`#DIRECT`), and Tailscale control domains stay on
            // direct Local DoH.
            out.insert(key("respect-rules"), Value::Bool(true));
            out.insert(key("nameserver"), string_vec(m.remote_servers));
            let mut policy = Mapping::new();
            insert_private_policies(&mut policy);
            for dom in MANAGED_DIRECT_PUBLIC_DOMAINS {
                policy.insert(key(dom), string_vec(&local_direct));
            }
            out.insert(key("nameserver-policy"), Value::Mapping(policy));
        }
        _ => {
            // Rule mode (default): private LAN names -> `br-lan` resolver (`#DIRECT`),
            // CN/Tailscale -> Local DoH (`#DIRECT`), everything else -> Remote DoH (via rules).
            out.insert(key("respect-rules"), Value::Bool(true));
            out.insert(key("nameserver"), string_vec(m.remote_servers));
            let mut policy = Mapping::new();
            insert_private_policies(&mut policy);
            if m.has_geosite {
                policy.insert(key("geosite:cn"), string_vec(&local_direct));
            } else {
                policy.insert(key("+.cn"), string_vec(&local_direct));
            }
            for dom in MANAGED_DIRECT_PUBLIC_DOMAINS {
                policy.insert(key(dom), string_vec(&local_direct));
            }
            out.insert(key("nameserver-policy"), Value::Mapping(policy));
        }
    }

    if o.dns_mode == "fake-ip" {
        out.insert(
            key("fake-ip-filter"),
            merged_fake_ip_filter(source, m.extra_fake_ip_filter),
        );
    }
    Value::Mapping(out)
}
fn dns(source: Option<&Value>, o: &Options) -> Value {
    if let Some(m) = &o.managed_dns {
        return managed_dns(source, o, m);
    }
    let mut dns = match source {
        Some(Value::Mapping(m)) => m.clone(),
        _ => Mapping::new(),
    };
    // A profile written for a standalone client may point its servers, typically
    // proxy-server-nameserver, at its own DNS listener. That listener is replaced by
    // DNS_LISTEN, and pointing them there instead would hand node names fake IPs: such
    // entries go, and what they resolved falls back to the main resolver.
    let ports: Vec<u16> = [dns.get("listen").and_then(Value::as_str), Some(DNS_LISTEN)]
        .into_iter()
        .flatten()
        .filter_map(listen_port)
        .collect();
    dns.retain(|k, _| k.as_str().is_some_and(|k| !DNS_OWNED.contains(&k)));
    for k in DNS_SERVER_LISTS {
        if dns.get_mut(*k).is_some_and(|v| !drop_servers(v, &ports)) {
            dns.remove(*k);
        }
    }
    for k in DNS_SERVER_POLICIES {
        if let Some(Value::Mapping(policy)) = dns.get_mut(*k) {
            policy.retain(|_, v| drop_servers(v, &ports));
        }
    }
    let empty = |m: &Mapping, k: &str| m.get(k).is_none_or(|v| len_value(v) == 0);
    let had_default_ns = !empty(&dns, "default-nameserver");
    if empty(&dns, "nameserver") {
        dns.insert(key("nameserver"), strings(DEFAULT_NAMESERVERS));
    }
    if !had_default_ns {
        dns.insert(
            key("default-nameserver"),
            strings(DEFAULT_BOOTSTRAP_NAMESERVERS),
        );
    }
    // The core refuses respect-rules, or a proxy-server-nameserver-policy, without a
    // proxy-server-nameserver: reuse the profile's own default-nameserver if present,
    // otherwise fall back to our encrypted IP-DoH defaults.
    if empty(&dns, "proxy-server-nameserver")
        && (dns.get("respect-rules").and_then(Value::as_bool) == Some(true)
            || !empty(&dns, "proxy-server-nameserver-policy"))
    {
        let fallback = if had_default_ns {
            dns["default-nameserver"].clone()
        } else {
            strings(DEFAULT_NAMESERVERS)
        };
        dns.insert(key("proxy-server-nameserver"), fallback);
    }
    if o.dns_mode == "fake-ip" && empty(&dns, "fake-ip-filter") {
        dns.insert(key("fake-ip-filter"), strings(DEFAULT_FAKE_IP_FILTER));
    }
    let mut out = Mapping::new();
    out.insert(key("enable"), Value::Bool(true));
    out.insert(key("listen"), key(DNS_LISTEN));
    out.insert(key("ipv6"), Value::Bool(false));
    out.insert(key("enhanced-mode"), key(o.dns_mode));
    out.insert(key("fake-ip-range"), key(FAKE_IP_RANGE));
    out.extend(dns);
    Value::Mapping(out)
}
fn len_value(v: &Value) -> usize {
    match v {
        Value::Sequence(s) => s.len(),
        Value::Mapping(m) => m.len(),
        Value::Null => 0,
        _ => 1,
    }
}

fn is_loopback_or_self_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_link_local()
        || a == 0
        || a >= 240
        || (a == 198 && (18..=19).contains(&b)) // Mihomo TUN / Fake-IP range
}

fn is_loopback_or_self_ipv6(v6: std::net::Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_loopback_or_self_ipv4(mapped_v4);
    }
    #[allow(deprecated)]
    if let Some(compat_v4) = v6.to_ipv4() {
        if !(v6.is_loopback() || v6.is_unspecified()) {
            return is_loopback_or_self_ipv4(compat_v4);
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

/// Validates a provider or geox URL: requires `http(s)` and blocks loopback, unspecified,
/// link-local, multicast, Mihomo Fake-IP (`198.18.0.0/15`), and `localhost`, while allowing
/// self-hosted LAN NAS / Tailnet (`100.64.0.0/10`) subscription/rule converters.
fn is_safe_provider_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    let Some(authority) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    // Reject backslashes inside authority (URL parser differential: `127.0.0.1\@example.com`).
    if authority.is_empty() || authority.contains('\\') {
        return false;
    }
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(v6_rest) = authority.strip_prefix('[') {
        let Some((raw_v6, tail)) = v6_rest.split_once(']') else {
            return false;
        };
        if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return false;
            }
        } else if !tail.is_empty() {
            return false;
        }
        // Strip optional RFC 6874 zone ID (`%25eth0` / `%lo`) before strict IPv6 parse.
        let v6_str = raw_v6.split('%').next().unwrap_or(raw_v6);
        let Ok(v6) = v6_str.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        return !is_loopback_or_self_ipv6(v6);
    }
    let raw_host = match authority.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return false;
            }
            h
        }
        None => authority,
    };
    let host = raw_host.trim_end_matches('.');
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return false;
    }
    if let Ok(v4) = lower.parse::<std::net::Ipv4Addr>() {
        return !is_loopback_or_self_ipv4(v4);
    }
    // Reject decimal/octal/hex IPv4 shorthands (e.g. `2130706433`, `0177.0.0.1`,
    // `0x7f000001`, `0x7f.0.0.1`, `127.0x0.0.1`, `127.1`).
    !lower.split('.').all(is_numeric_ip_label)
}

fn validate_providers_and_geox(map: &Mapping) -> Result<(), String> {
    for section in ["proxy-providers", "rule-providers"] {
        let Some(Value::Mapping(providers)) = map.get(section) else {
            continue;
        };
        for (k, v) in providers {
            let name = k.as_str().unwrap_or("<unnamed>");
            let Value::Mapping(entry) = v else {
                continue;
            };
            if let Some(u) = entry.get("url") {
                if !u.as_str().is_some_and(is_safe_provider_url) {
                    return Err(format!(
                        "Subscription {section} '{name}' uses a disallowed loopback or non-HTTP(S) URL"
                    ));
                }
            }
            let is_http = entry
                .get("type")
                .and_then(Value::as_str)
                .is_none_or(|t| t.eq_ignore_ascii_case("http"));
            let has_url = entry
                .get("url")
                .and_then(Value::as_str)
                .is_some_and(is_safe_provider_url);
            if let Some(p_val) = entry.get("path") {
                let path_ok = p_val.as_str().is_some_and(is_safe_provider_path);
                if !path_ok && !(is_http && has_url) {
                    return Err(format!(
                        "Subscription {section} '{name}' uses an unsafe file path"
                    ));
                }
            }
        }
    }
    if let Some(Value::Mapping(geox)) = map.get("geox-url") {
        for (k, v) in geox {
            let name = k.as_str().unwrap_or("<unnamed>");
            if !v.as_str().is_some_and(is_safe_provider_url) {
                return Err(format!(
                    "Subscription geox-url '{name}' uses a disallowed loopback or non-HTTP(S) URL"
                ));
            }
        }
    }
    Ok(())
}

fn is_safe_provider_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return false;
    }
    let p = std::path::Path::new(path);
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(os) => {
                let Some(seg) = os.to_str() else {
                    return false;
                };
                if seg.is_empty() || seg.starts_with('.') {
                    return false;
                }
            }
            _ => return false,
        }
    }
    // Never allow a subscription provider path (even inside a subdir or any case) to clobber
    // mihomo state, configuration, database, or geodata files.
    let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = fname.to_ascii_lowercase();
    let forbidden = [
        "geosite.dat",
        "geoip.dat",
        "geoip.metadb",
        "country.mmdb",
        "asn.mmdb",
        "config.yaml",
        "config.yml",
        "cache.db",
    ];
    !forbidden.contains(&lower.as_str())
}

fn sanitize_providers(val: &Value) -> Option<Value> {
    let Value::Mapping(map) = val else {
        return None;
    };
    let mut clean = Mapping::new();
    for (k, v) in map {
        let Value::Mapping(entry) = v else {
            continue;
        };
        if let Some(u) = entry.get("url") {
            if !u.as_str().is_some_and(is_safe_provider_url) {
                continue;
            }
        }
        let has_remote_url = entry
            .get("url")
            .and_then(Value::as_str)
            .is_some_and(is_safe_provider_url);
        let is_http = entry
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|t| t.eq_ignore_ascii_case("http"));
        let mut clean_entry = entry.clone();
        if let Some(p_val) = entry.get("path") {
            if !p_val.as_str().is_some_and(is_safe_provider_path) {
                if has_remote_url && is_http {
                    clean_entry.remove("path");
                } else {
                    continue;
                }
            }
        }
        clean.insert(k.clone(), Value::Mapping(clean_entry));
    }
    (!clean.is_empty()).then_some(Value::Mapping(clean))
}

fn sanitize_geox_url(val: &Value) -> Option<Value> {
    let Value::Mapping(map) = val else {
        return None;
    };
    let mut clean = Mapping::new();
    for (k, v) in map {
        if v.as_str().is_some_and(is_safe_provider_url) {
            clean.insert(k.clone(), v.clone());
        }
    }
    (!clean.is_empty()).then_some(Value::Mapping(clean))
}

/// Builds the complete mihomo configuration. Only local, non-routable listeners are
/// opened: a loopback mixed port, a loopback DNS listener and the Unix controller.
pub fn compose(source: &Mapping, o: &Options) -> String {
    let mut out = Mapping::new();
    let mut set = |k: &str, v: Value| {
        out.insert(key(k), v);
    };
    set("mixed-port", Value::Number(MIXED_PORT.into()));
    set("bind-address", key("127.0.0.1"));
    set("allow-lan", Value::Bool(false));
    set("mode", key(o.proxy_mode));
    set("log-level", key(o.log_level));
    set("ipv6", Value::Bool(false));
    set("external-controller-unix", key(o.controller));
    set("find-process-mode", key("off"));
    set("geodata-loader", key("memconservative"));
    set("geo-auto-update", Value::Bool(false));
    let mut ntp = Mapping::new();
    ntp.insert(key("enable"), Value::Bool(true));
    ntp.insert(key("server"), key(NTP_SERVER));
    ntp.insert(key("port"), Value::Number(123.into()));
    ntp.insert(key("interval"), Value::Number(NTP_INTERVAL.into()));
    ntp.insert(key("write-to-system"), Value::Bool(false));
    set("ntp", Value::Mapping(ntp));
    let mut profile = Mapping::new();
    profile.insert(key("store-selected"), Value::Bool(true));
    profile.insert(key("store-fake-ip"), Value::Bool(o.dns_mode == "fake-ip"));
    set("profile", Value::Mapping(profile));
    // The agent owns routing: no auto-route/redirect, and the device name is fixed so
    // the egress policy can point its routing table at it.
    let tun_mtu = if o.tun_mtu == 0 {
        DEFAULT_TUN_MTU
    } else {
        o.tun_mtu.clamp(MIN_TUN_MTU, DEFAULT_TUN_MTU)
    };
    let mut tun = Mapping::new();
    tun.insert(key("enable"), Value::Bool(true));
    tun.insert(key("device"), key(o.iface));
    tun.insert(key("stack"), key(o.stack));
    tun.insert(key("mtu"), Value::Number(tun_mtu.into()));
    tun.insert(key("auto-route"), Value::Bool(false));
    tun.insert(key("auto-redirect"), Value::Bool(false));
    tun.insert(key("auto-detect-interface"), Value::Bool(false));
    tun.insert(key("strict-route"), Value::Bool(false));
    tun.insert(key("dns-hijack"), strings(&["any:53", "tcp://any:53"]));
    set("tun", Value::Mapping(tun));
    set("dns", dns(source.get("dns"), o));
    for k in KEEP {
        if let Some(v) = source.get(*k) {
            match *k {
                "proxy-providers" | "rule-providers" => {
                    if let Some(clean) = sanitize_providers(v) {
                        set(k, clean);
                    }
                }
                "geox-url" => {
                    if let Some(clean) = sanitize_geox_url(v) {
                        set(k, clean);
                    }
                }
                _ => set(k, v.clone()),
            }
        }
    }
    if source.get("rules").is_none() {
        set("rules", strings(&["MATCH,GLOBAL"]));
    }
    serde_norway::to_string(&Value::Mapping(out)).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn options() -> Options<'static> {
        Options {
            proxy_mode: "rule",
            log_level: "warning",
            stack: "system",
            dns_mode: "fake-ip",
            iface: "ou-clash0",
            controller: "/data/local/tmp/openui-clash/home/mihomo.sock",
            tun_mtu: DEFAULT_TUN_MTU,
            managed_dns: None,
        }
    }
    const SUB: &str = r#"
port: 7890
socks-port: 7891
allow-lan: true
bind-address: '*'
mode: global
external-controller: 0.0.0.0:9090
secret: hunter2
external-ui: /etc/passwd
interface-name: rmnet_data0
routing-mark: 6666
iptables: {enable: true}
listeners: [{name: lan, type: socks, port: 1080, listen: 0.0.0.0}]
tunnels: [{network: [tcp], address: 0.0.0.0:6553, target: 1.1.1.1:53, proxy: A}]
tun: {enable: true, stack: gvisor, auto-route: true, device: utun}
ntp: {enable: false, server: time.example, write-to-system: true}
dns:
  enable: true
  listen: 0.0.0.0:53
  ipv6: true
  enhanced-mode: redir-host
  nameserver: [https://doh.pub/dns-query]
  fake-ip-filter: ['+.example.cn']
x-base: &base {type: ss, cipher: aes-128-gcm, password: pw, udp: true}
proxies:
  - {<<: *base, name: A, server: 192.0.2.1, port: 443}
  - {<<: *base, name: B, server: 192.0.2.2, port: 443, udp: false}
proxy-groups:
  - {name: PROXY, type: select, proxies: [A, B]}
rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - MATCH,PROXY
"#;
    fn composed() -> Mapping {
        let text = compose(&parse(SUB).unwrap(), &options());
        serde_norway::from_str(&text).unwrap()
    }
    #[test]
    fn unsafe_subscription_keys_are_replaced_or_dropped() {
        let c = composed();
        for k in [
            "port",
            "socks-port",
            "external-controller",
            "secret",
            "external-ui",
            "interface-name",
            "routing-mark",
            "iptables",
            "listeners",
            "tunnels",
            "x-base",
        ] {
            assert!(c.get(k).is_none(), "{k} survived");
        }
        assert_eq!(c["allow-lan"], Value::Bool(false));
        assert_eq!(c["bind-address"], key("127.0.0.1"));
        assert_eq!(c["mode"], key("rule"));
        assert_eq!(c["mixed-port"], Value::Number(7890.into()));
        assert_eq!(c["find-process-mode"], key("off"));
        let tun = &c["tun"];
        assert_eq!(tun["device"], key("ou-clash0"));
        assert_eq!(tun["stack"], key("system"));
        assert_eq!(tun["auto-route"], Value::Bool(false));
        assert_eq!(tun["auto-redirect"], Value::Bool(false));
    }
    #[test]
    fn core_keeps_its_own_clock_without_touching_the_system() {
        let ntp = &composed()["ntp"];
        assert_eq!(ntp["enable"], Value::Bool(true));
        assert_eq!(ntp["server"], key(NTP_SERVER));
        assert_eq!(ntp["port"], Value::Number(123.into()));
        assert_eq!(ntp["interval"], Value::Number(NTP_INTERVAL.into()));
        assert_eq!(ntp["write-to-system"], Value::Bool(false));
    }
    #[test]
    fn dns_keeps_upstreams_but_not_listeners() {
        let c = composed();
        let dns = &c["dns"];
        assert_eq!(dns["listen"], key(DNS_LISTEN));
        assert_eq!(dns["ipv6"], Value::Bool(false));
        assert_eq!(dns["enhanced-mode"], key("fake-ip"));
        assert_eq!(dns["fake-ip-range"], key(FAKE_IP_RANGE));
        assert_eq!(dns["nameserver"], strings(&["https://doh.pub/dns-query"]));
        assert_eq!(dns["fake-ip-filter"], strings(&["+.example.cn"]));
        assert_eq!(
            dns["default-nameserver"],
            strings(DEFAULT_BOOTSTRAP_NAMESERVERS)
        );
        // Mihomo strictly requires pure IP addresses in default-nameserver.
        for ip in DEFAULT_BOOTSTRAP_NAMESERVERS {
            assert!(ip.parse::<std::net::IpAddr>().is_ok(), "{ip}");
        }
        // Fallback nameservers are region-neutral encrypted IP-DoH URLs (2 CN + 2 global).
        assert_eq!(DEFAULT_NAMESERVERS.len(), 4);
        for url in DEFAULT_NAMESERVERS {
            assert!(url.starts_with("https://"), "{url}");
        }
    }
    /// Issue #1: a profile for a standalone client resolves node names through its own
    /// DNS listener, which the agent replaces.
    #[test]
    fn servers_pointing_at_the_profiles_own_listener_go() {
        let compose_dns = |dns: &str| -> Mapping {
            let map = parse(&format!(
                "dns:\n{dns}\nproxies:\n  - {{name: A, type: socks5, server: a.example, port: 1080}}\n"
            ))
            .unwrap();
            let c: Mapping = serde_norway::from_str(&compose(&map, &options())).unwrap();
            c["dns"].as_mapping().unwrap().clone()
        };
        let dns = compose_dns(
            "  listen: 127.0.0.1:7874\n  nameserver: [tls://119.29.29.29, tls://223.5.5.5]\n  proxy-server-nameserver: [udp://127.0.0.1:7874]",
        );
        assert!(dns.get("proxy-server-nameserver").is_none(), "{dns:?}");
        assert_eq!(
            dns["nameserver"],
            strings(&["tls://119.29.29.29", "tls://223.5.5.5"])
        );
        assert_eq!(dns["listen"], key(DNS_LISTEN));
        // Only the stale entries go; the agent's own port counts too (the issue's workaround).
        let dns = compose_dns(
            "  listen: 0.0.0.0:7874\n  proxy-server-nameserver: ['127.0.0.1:7874', 'tcp://[::1]:7874#DIRECT', 'udp://127.0.0.1:1053', 'tls://1.12.12.12', '127.0.0.1', 'udp://127.0.0.1:5353', 'udp://192.168.0.1:7874']\n  nameserver: [udp://localhost:7874]\n  fallback: ['127.0.0.1:7874']\n  nameserver-policy: {'+.a.example': '127.0.0.1:7874', '+.b.example': ['127.0.0.1:7874', '223.5.5.5']}",
        );
        assert_eq!(
            dns["proxy-server-nameserver"],
            strings(&[
                "tls://1.12.12.12",
                "127.0.0.1",
                "udp://127.0.0.1:5353",
                "udp://192.168.0.1:7874"
            ])
        );
        assert_eq!(dns["nameserver"], strings(DEFAULT_NAMESERVERS));
        assert!(dns.get("fallback").is_none());
        let policy = dns["nameserver-policy"].as_mapping().unwrap();
        assert!(policy.get("+.a.example").is_none());
        assert_eq!(policy["+.b.example"], strings(&["223.5.5.5"]));
        // The core needs a proxy-server-nameserver with respect-rules or a policy for it.
        for extra in [
            "  respect-rules: true",
            "  proxy-server-nameserver-policy: {'+.n.example': 223.5.5.5}",
        ] {
            let dns = compose_dns(&format!(
                "  listen: 127.0.0.1:7874\n  proxy-server-nameserver: [udp://127.0.0.1:7874]\n  default-nameserver: [119.29.29.29]\n{extra}"
            ));
            assert_eq!(
                dns["proxy-server-nameserver"],
                strings(&["119.29.29.29"]),
                "{extra}"
            );
        }
        // Without a profile default-nameserver, synthesized proxy-server-nameserver uses
        // encrypted IP-DoH DEFAULT_NAMESERVERS (immune to plaintext UDP/53 spoofing).
        let dns = compose_dns("  respect-rules: true\n  nameserver: [https://1.1.1.1/dns-query]");
        assert_eq!(dns["proxy-server-nameserver"], strings(DEFAULT_NAMESERVERS));
        assert_eq!(
            dns["default-nameserver"],
            strings(DEFAULT_BOOTSTRAP_NAMESERVERS)
        );
        // Without a listen of its own, a loopback server on port 53 stays.
        let dns = compose_dns("  proxy-server-nameserver: [127.0.0.1]");
        assert_eq!(dns["proxy-server-nameserver"], strings(&["127.0.0.1"]));
    }
    #[test]
    fn anchors_and_merge_keys_expand_in_order() {
        let c = composed();
        let proxies = c["proxies"].as_sequence().unwrap();
        assert_eq!(proxies[0]["name"], key("A"));
        assert_eq!(proxies[0]["cipher"], key("aes-128-gcm"));
        assert_eq!(proxies[0]["udp"], Value::Bool(true));
        assert_eq!(proxies[1]["udp"], Value::Bool(false));
        assert_eq!(c["rules"][1], key("MATCH,PROXY"));
        assert_eq!(
            summary(&parse(SUB).unwrap()),
            Summary {
                proxies: 2,
                groups: 1,
                rules: 2,
                providers: 0
            }
        );
    }
    #[test]
    fn minimal_profile_gets_default_dns_and_rules() {
        let map = parse("proxies:\n  - {name: A, type: socks5, server: 192.0.2.1, port: 1080}\n")
            .unwrap();
        let c: Mapping = serde_norway::from_str(&compose(&map, &options())).unwrap();
        assert_eq!(c["dns"]["nameserver"], strings(DEFAULT_NAMESERVERS));
        assert_eq!(c["dns"]["fake-ip-filter"], strings(DEFAULT_FAKE_IP_FILTER));
        assert_eq!(c["rules"], strings(&["MATCH,GLOBAL"]));
    }
    #[test]
    fn non_profiles_are_rejected() {
        for bad in [
            "c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0hjQE1USTNMakF1TUM0eE9qZ3pPRGc9",
            "just text",
            "- a\n- b\n",
            "rules: [MATCH,DIRECT]\n",
            "proxies: {a: 1}\n",
            "proxies: [\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let err =
            parse("c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0hjQE1USTNMakF1TUM0eE9qZ3pPRGc9").unwrap_err();
        assert!(err.contains("base64"), "{err}");
    }
    #[test]
    fn managed_doh_adapts_dns_routing_across_rule_global_and_direct_modes() {
        let local = vec!["https://223.5.5.5/dns-query".to_string()];
        let remote = vec!["https://1.1.1.1/dns-query".to_string()];
        let boot = vec!["223.5.5.5".to_string()];
        let extra = vec!["+.corp.lan".to_string()];
        let source = parse(SUB).unwrap();

        let render = |proxy_mode: &str,
                      has_geosite: bool,
                      lan_dns: Option<&str>,
                      tailscale_dns: Option<&str>|
         -> Mapping {
            let opts = Options {
                proxy_mode,
                log_level: "warning",
                stack: "system",
                dns_mode: "fake-ip",
                iface: "ou-clash0",
                controller: "/tmp/mihomo.sock",
                tun_mtu: DEFAULT_TUN_MTU,
                managed_dns: Some(ManagedDns {
                    local_servers: &local,
                    remote_servers: &remote,
                    bootstrap_servers: &boot,
                    extra_fake_ip_filter: &extra,
                    has_geosite,
                    lan_dns,
                    tailscale_dns,
                }),
            };
            let text = compose(&source, &opts);
            let parsed: Mapping = serde_norway::from_str(&text).unwrap();
            parsed["dns"].as_mapping().unwrap().clone()
        };

        // Rule mode with GeoSite.dat, B31 br-lan dnsmasq IP, and Tailscale MagicDNS.
        let rule = render("rule", true, Some("192.168.0.1"), Some("100.100.100.100"));
        assert_eq!(rule["respect-rules"], Value::Bool(true));
        assert_eq!(rule["use-system-hosts"], Value::Bool(true));
        assert_eq!(rule["prefer-h3"], Value::Bool(false));
        assert_eq!(rule["nameserver"], strings(&["https://1.1.1.1/dns-query"]));
        assert_eq!(
            rule["proxy-server-nameserver"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );
        assert_eq!(
            rule["direct-nameserver"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );
        let rp = rule["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(rp["geosite:private"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(rp["+.lan"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(rp["+.zte.home"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(rp["+.ts.net"], strings(&["100.100.100.100#DIRECT"]));
        assert_eq!(
            rp["geosite:cn"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );
        assert_eq!(
            rp["+.tailscale.com"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );
        // Preserves subscription fake-ip-filter + defaults + extra.
        let fif = rule["fake-ip-filter"].as_sequence().unwrap();
        assert!(fif.contains(&key("+.example.cn")));
        assert!(fif.contains(&key("+.ts.net")));
        assert!(fif.contains(&key("+.corp.lan")));

        // Rule mode without GeoSite.dat or Tailscale falls back to +.cn and LAN private DNS.
        let rule_nogeo = render("rule", false, Some("192.168.0.1"), None);
        let rp_ng = rule_nogeo["nameserver-policy"].as_mapping().unwrap();
        assert!(rp_ng.get("geosite:cn").is_none());
        assert_eq!(rp_ng["+.ts.net"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(
            rp_ng["+.cn"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );

        // Fallback to `system` only when br-lan IP cannot be discovered.
        let rule_nolan = render("rule", true, None, None);
        let rp_nl = rule_nolan["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(rp_nl["geosite:private"], strings(&["system"]));
        assert_eq!(rp_nl["+.lan"], strings(&["system"]));
        assert_eq!(rp_nl["+.ts.net"], strings(&["system"]));

        // Global mode: Remote DoH uniformly (no geosite:cn local leak), private LAN stays on
        // `br-lan` dnsmasq (`#DIRECT`), and node bootstrap stays `#DIRECT`.
        let global = render("global", true, Some("192.168.0.1"), Some("100.100.100.100"));
        assert_eq!(global["respect-rules"], Value::Bool(true));
        assert_eq!(
            global["nameserver"],
            strings(&["https://1.1.1.1/dns-query"])
        );
        assert_eq!(
            global["proxy-server-nameserver"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );
        let gp = global["nameserver-policy"].as_mapping().unwrap();
        assert!(gp.get("geosite:cn").is_none());
        assert_eq!(gp["geosite:private"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(gp["+.lan"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(gp["+.ts.net"], strings(&["100.100.100.100#DIRECT"]));
        assert_eq!(
            gp["+.tailscale.com"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );

        // Direct mode: Local DoH (#DIRECT) uniformly for public names, private LAN stays on br-lan.
        let direct = render("direct", true, Some("192.168.0.1"), None);
        assert_eq!(direct["respect-rules"], Value::Bool(false));
        assert_eq!(
            direct["nameserver"],
            strings(&["https://223.5.5.5/dns-query#DIRECT"])
        );
        let dp = direct["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(dp["geosite:private"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(dp["+.lan"], strings(&["192.168.0.1#DIRECT"]));
        assert_eq!(dp["+.ts.net"], strings(&["192.168.0.1#DIRECT"]));
        assert!(dp.get("geosite:cn").is_none());
    }

    #[test]
    fn exported_smoke_configuration() {
        // `OPENUI_CLASH_TEST_CONFIG=path cargo test` writes a composed file for `mihomo -t`.
        if let Ok(path) = std::env::var("OPENUI_CLASH_TEST_CONFIG") {
            std::fs::write(path, compose(&parse(SUB).unwrap(), &options())).unwrap();
        }
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    #[test]
    fn audit_fix_m08_compose_strips_loopback_providers_unsafe_paths_and_local_geox() {
        let yaml = r#"
proxies:
  - name: p1
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pass
proxy-providers:
  bad_local:
    type: http
    url: http://127.0.0.1:9090/api/device/status
    path: GeoSite.dat
  good_remote:
    type: http
    url: https://example.com/sub.yaml
    path: GeoSite.dat
  lan_subconverter:
    type: http
    url: http://192.168.1.10:25500/sub.yaml
    path: ./providers/nas.yaml
rule-providers:
  bad_file:
    type: file
    behavior: domain
    path: ../escape.yaml
  good_rules:
    type: http
    behavior: domain
    url: https://example.com/rules.yaml
    path: rules/good.yaml
geox-url:
  geoip: http://127.0.0.1:9090/api/system/info
  geosite: https://example.com/geosite.dat
rules:
  - MATCH,DIRECT
"#;
        // parse() explicitly rejects disallowed loopback provider URLs naming the provider.
        let err = parse(yaml).unwrap_err();
        assert!(
            err.contains("bad_local") && err.contains("proxy-providers"),
            "expected explicit provider error, got: {err}"
        );

        // compose() defense-in-depth still strips unsafe loopback URLs and reserved paths while
        // preserving legitimate remote and LAN NAS subconverter providers.
        let source: Mapping = serde_norway::from_str(yaml).unwrap();
        let opts = Options {
            proxy_mode: "rule",
            log_level: "warning",
            stack: "system",
            dns_mode: "fake-ip",
            iface: "mihomo0",
            controller: "/tmp/mihomo.sock",
            tun_mtu: DEFAULT_TUN_MTU,
            managed_dns: None,
        };
        let rendered = compose(&source, &opts);
        assert!(!rendered.contains("127.0.0.1:9090"), "{rendered}");
        assert!(!rendered.contains("GeoSite.dat"), "{rendered}");
        assert!(!rendered.contains("../escape.yaml"), "{rendered}");
        assert!(
            rendered.contains("https://example.com/sub.yaml"),
            "{rendered}"
        );
        assert!(
            rendered.contains("http://192.168.1.10:25500/sub.yaml"),
            "LAN subconverter should be allowed: {rendered}"
        );
        assert!(rendered.contains("rules/good.yaml"), "{rendered}");
        assert!(
            rendered.contains("https://example.com/geosite.dat"),
            "{rendered}"
        );
    }

    #[test]
    fn audit_fix_v3_m08_blocks_loopback_fakeip_and_reserved_paths_while_allowing_lan_and_tailnet() {
        for blocked_url in [
            "http://127.0.0.1:9090/api/device/status",
            "http://[::1]:9090/api/device/status",
            "http://[::1%25lo]:9090/api/device/status",
            "http://[fe80::1%25br-lan]:9090/x",
            "http://[not-an-ip]:9090/x",
            "http://[::ffff:127.0.0.1]:9090/api/device/status",
            "http://[::127.0.0.1]:9090/api/device/status",
            "http://0.0.0.0:9090/x",
            "http://198.18.0.1:9090/api/clash",
            "http://localhost.:9090/api/system/info",
            "http://sub.localhost/x",
            "http://2130706433/x",
            "http://0x7f000001:9090/x",
            "http://0x7f.0.0.1:9090/x",
            "http://127.0x0.0.1:9090/x",
            "http://127.0.0.1\\@example.com/x",
            "http://127.0.0.1\t/x",
            "file:///etc/passwd",
        ] {
            assert!(
                !is_safe_provider_url(blocked_url),
                "URL should be blocked: {blocked_url}"
            );
        }
        // Public URLs, LAN NAS subconverters, and Tailscale peer services are all allowed.
        for allowed_url in [
            "https://sub.example.com/profile.yaml",
            "https://[2606:4700:4700::1111]/sub",
            "http://192.168.1.10:25500/sub?target=clash",
            "http://100.64.0.10:8080/rules.yaml",
            "http://nas.lan:8080/sub.yaml",
            "http://subconverter.local:25500/sub",
        ] {
            assert!(
                is_safe_provider_url(allowed_url),
                "URL should be allowed: {allowed_url}"
            );
        }

        for blocked_path in [
            "GeoSite.dat",
            "sub/GeoSite.dat",
            "nested/dir/cache.db",
            "nested/config.yaml",
            ".hidden/rules.yaml",
            "rules/.secret.yaml",
            "../escape.yaml",
            "/etc/passwd",
            ".",
            "./",
        ] {
            assert!(
                !is_safe_provider_path(blocked_path),
                "provider path should be blocked: {blocked_path}"
            );
        }
        assert!(is_safe_provider_path("providers/my_sub.yaml"));
        assert!(is_safe_provider_path("./ruleset/apple.yaml"));
    }

    #[test]
    fn tun_mtu_clamps_below_low_mtu_cellular_wan() {
        assert_eq!(effective_tun_mtu(None), 1400);
        assert_eq!(effective_tun_mtu(Some(1500)), 1400);
        assert_eq!(effective_tun_mtu(Some(1480)), 1400);
        assert_eq!(effective_tun_mtu(Some(1400)), 1320);
        assert_eq!(effective_tun_mtu(Some(1280)), 1200);
        assert_eq!(effective_tun_mtu(Some(1200)), 1200);

        let yaml = "proxies: [{name: A, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: pw}]\nrules: [MATCH,DIRECT]\n";
        let opts = Options {
            proxy_mode: "rule",
            log_level: "warning",
            stack: "system",
            dns_mode: "fake-ip",
            iface: "ou-clash0",
            controller: "/tmp/mihomo.sock",
            tun_mtu: effective_tun_mtu(Some(1280)),
            managed_dns: None,
        };
        let text = compose(&parse(yaml).unwrap(), &opts);
        let parsed: Mapping = serde_norway::from_str(&text).unwrap();
        assert_eq!(parsed["tun"]["mtu"], Value::Number(1200.into()));
    }
}
