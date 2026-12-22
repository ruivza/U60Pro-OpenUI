use serde_json::Value;

const MAX_DEPTH: usize = 8;
const MAX_STRING_LEN: usize = 4096;
const MAX_KEYS: usize = 64;
const MAX_ARRAY_LEN: usize = 256;

pub fn validate_ubus_input(value: &Value) -> Result<(), String> {
    match value {
        Value::Object(_) | Value::Array(_) => check_depth(value, 0),
        Value::Null => Err("expected JSON object or array, got null".into()),
        _ => Err("expected JSON object or array".into()),
    }
}

fn check_depth(v: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("JSON nesting too deep".into());
    }
    match v {
        Value::Object(map) => {
            if map.len() > MAX_KEYS {
                return Err(format!("too many keys ({})", map.len()));
            }
            for val in map.values() {
                check_depth(val, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            if arr.len() > MAX_ARRAY_LEN {
                return Err(format!("array too large ({})", arr.len()));
            }
            for val in arr {
                check_depth(val, depth + 1)?;
            }
        }
        Value::String(s) if s.len() > MAX_STRING_LEN => {
            return Err(format!("string too long ({})", s.len()));
        }
        _ => {}
    }
    Ok(())
}

/// True when a non-canonical host looks like a decimal, octal, hex, or shorthand IPv4
/// address accepted by `curl`/glibc `inet_aton` (e.g. `2130706433`, `0x7f000001`, `127.1`).
fn is_noncanonical_numeric_ip(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && if let Some(hex) = label.strip_prefix("0x") {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                label.bytes().all(|b| b.is_ascii_digit())
            }
    })
}

/// Returns `true` when `host` (bare hostname, IPv4, or bracketed/unbracketed IPv6)
/// points to loopback, link-local, unspecified, multicast, or RFC1918/ULA private space,
/// or uses non-canonical numeric/zone-ID obfuscations accepted by `curl`.
pub fn is_disallowed_remote_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.contains('%') || trimmed.contains('\\') {
        return true;
    }
    let bracketed = trimmed.starts_with('[') || trimmed.ends_with(']');
    let host = trimmed
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
    {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        return v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || a == 0
            || (a == 100 && (64..=127).contains(&b))
            || a >= 240;
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return is_disallowed_remote_host(&mapped.to_string());
        }
        #[allow(deprecated)]
        if let Some(compat) = v6.to_ipv4() {
            return is_disallowed_remote_host(&compat.to_string());
        }
        let seg0 = v6.segments()[0];
        return v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || (seg0 & 0xfe00) == 0xfc00
            || (seg0 & 0xffc0) == 0xfe80;
    }
    bracketed || host.contains(':') || is_noncanonical_numeric_ip(&host)
}

/// Extracts the authority host from an `http://` or `https://` URL and checks SSRF bounds.
pub fn url_host_disallowed(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return true;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('\\') {
        return true;
    }
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(v6) = hostport.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, tail)) => {
                if !tail.is_empty() && !tail.starts_with(':') {
                    return true;
                }
                if h.parse::<std::net::Ipv6Addr>().is_err() {
                    return true;
                }
                h
            }
            None => return true,
        }
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    is_disallowed_remote_host(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_obfuscated_and_private_hosts() {
        for bad in [
            "http://127.0.0.1:9090/",
            "http://127.1:9090/",
            "http://2130706433:9090/",
            "http://0x7f000001:9090/",
            "http://0177.0.0.1:9090/",
            "http://192.168.0.1/",
            "http://[::1]:9090/",
            "http://[::ffff:127.0.0.1]:9090/",
            "http://[::127.0.0.1]:9090/",
            "https://[fe80::1%25br-lan]/",
            "http://127.0.0.1\\@example.com/",
            "http://localhost/ubus",
        ] {
            assert!(url_host_disallowed(bad), "expected disallowed: {bad}");
        }
        for good in [
            "https://example.com/sub",
            "https://1.1.1.1/dns-query",
            "https://[2606:4700:4700::1111]/dns-query",
        ] {
            assert!(!url_host_disallowed(good), "expected allowed: {good}");
        }
    }
}
