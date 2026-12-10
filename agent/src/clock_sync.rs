//! Set the system clock after boot from a clock-safe time source.
//!
//! The device has no battery-backed RTC and gets no cellular time on the Wi-Fi relay, so
//! it boots into the past (seen: 2025) until something corrects it. A wrong clock breaks
//! TLS everywhere — most visibly Tailscale, which then reports "not signed in" and never
//! connects. OpenWrt's own NTP client is disabled on this firmware, so the agent syncs the
//! clock itself, before Tailscale and independently of it.
//!
//! The time comes from a domestic site's plain-HTTP `Date` header: there is no TLS, so a
//! wrong clock cannot block the fetch, and Clash routes `cn` traffic DIRECT, so the proxy's
//! 120 s skew check cannot block it either (the same source clash_diag::clock uses).

use crate::clash_diag::http_date;
use std::{
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CURL: &str = "/usr/bin/curl";
/// Plain-HTTP sites that answer with a live `Date` header. The first three are domestic
/// and DIRECT-routed by Clash; the last two are reachable where those are not, so the
/// clock does not depend on one region. (Not captive.apple.com: its `Date` is a cached
/// one, seen a day old.)
const SOURCES: [&str; 5] = [
    "http://www.baidu.com",
    "http://www.qq.com",
    "http://www.taobao.com",
    "http://www.gstatic.com/generate_204",
    "http://www.msftconnecttest.com/connecttest.txt",
];
/// Any epoch below this is implausible: a system clock under it is wrong and a fetched
/// time under it is rejected. 2026-06-01 UTC, comfortably before this build.
const FLOOR: i64 = 1_780_000_000;
/// Upper plausibility bound (~25 years past FLOOR, 2051-06) so a spoofed HTTP Date
/// cannot push the system clock to year 2099 / overflow ranges.
const CEILING: i64 = FLOOR + 25 * 365 * 86_400;
/// Maximum allowed discrepancy between agreeing time sources for quorum.
const QUORUM_SPREAD: i64 = 120;
/// Correct the clock only past this gap, so sub-second fetch latency is not a reason to set.
const SKEW_LIMIT: i64 = 30;
/// Retry quickly until the first good sync (the uplink may not be up yet at boot), then
/// re-check slowly for drift.
const FAST: Duration = Duration::from_secs(10);
const SLOW: Duration = Duration::from_secs(3600);

/// True when the system clock is inside the plausible range (safe for TLS/DoH verification).
pub(crate) fn clock_plausible() -> bool {
    (FLOOR..=CEILING).contains(&now())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A source's `Date` header as epoch seconds, fetched directly (no TLS, Clash sends it
/// DIRECT). `None` when the source is unreachable or answers without a usable date.
fn fetch(url: &str) -> Option<i64> {
    let out = Command::new(CURL)
        .args(["-sI", "--max-time", "6", url])
        .output()
        .ok()?;
    let headers = String::from_utf8_lossy(&out.stdout);
    headers
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("date"))
        })
        .and_then(|(_, v)| http_date(v.trim()))
}

/// Returns the median of the first agreeing pair of plausible timestamps
/// from at least two independent sources within `QUORUM_SPREAD` seconds.
fn quorum_time(samples: &[i64]) -> Option<i64> {
    let mut plausible: Vec<i64> = samples
        .iter()
        .copied()
        .filter(|&t| (FLOOR..=CEILING).contains(&t))
        .collect();
    plausible.sort_unstable();
    for pair in plausible.windows(2) {
        if pair[1] - pair[0] <= QUORUM_SPREAD {
            return Some(pair[0] + (pair[1] - pair[0]) / 2);
        }
    }
    None
}

/// Selects a consensus server time from collected samples. Always prefers a 2-source
/// quorum; if the local clock is implausible (outside `[FLOOR, CEILING]`, e.g. `< FLOOR`
/// at boot or corrupted far-future RTC) on a restricted network where only a single source
/// is reachable, falls back to that single plausible sample.
fn resolve_server_time(samples: &[i64], system: i64) -> Option<i64> {
    if let Some(agreed) = quorum_time(samples) {
        return Some(agreed);
    }
    if !(FLOOR..=CEILING).contains(&system) {
        return samples
            .iter()
            .copied()
            .find(|&t| (FLOOR..=CEILING).contains(&t));
    }
    None
}

/// Queries time sources, stopping early as soon as two sources agree within `QUORUM_SPREAD`.
fn server_time(system: i64) -> Option<i64> {
    let mut samples = Vec::new();
    for u in SOURCES {
        if let Some(t) = fetch(u) {
            if !(FLOOR..=CEILING).contains(&t) {
                eprintln!("[clock] ignoring out-of-range HTTP Date {t} from {u}");
                continue;
            }
            samples.push(t);
            if let Some(agreed) = quorum_time(&samples) {
                return Some(agreed);
            }
        }
    }
    resolve_server_time(&samples, system)
}

/// Whether a fetched server time should replace the system time: plausible (within
/// `[FLOOR, CEILING]`) and off by more than the tolerated skew (in either direction,
/// so a fast clock such as B31's +8h Beijing-as-UTC offset or a prior spoof recovers).
fn should_set(server: i64, system: i64) -> bool {
    (FLOOR..=CEILING).contains(&server) && (server - system).abs() > SKEW_LIMIT
}

/// Set the system clock, leaving the timezone alone. Returns the OS error text on failure.
fn set_clock(epoch: i64) -> Result<(), String> {
    let tv = libc::timeval {
        tv_sec: epoch as _, // the field's platform type (64-bit on musl 1.2)
        tv_usec: 0,
    };
    // SAFETY: `tv` outlives the call; the timezone pointer is null so the zone is untouched.
    if unsafe { libc::settimeofday(&tv, std::ptr::null()) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

/// One reconcile. Returns true once the clock is known-good, so the caller can slow down.
fn tick() -> bool {
    let current = now();
    let Some(server) = server_time(current) else {
        return false; // no uplink or no source consensus yet
    };
    if !should_set(server, current) {
        return true; // already in sync
    }
    let skew = server - now();
    match set_clock(server) {
        Ok(()) => {
            eprintln!("[clock] set from HTTP Date (was off by {skew}s)");
            crate::dns_doh::wake();
            true
        }
        Err(e) => {
            eprintln!("[clock] cannot set system time: {e}");
            false
        }
    }
}

pub fn start() {
    std::thread::spawn(|| {
        let mut synced = false;
        loop {
            if tick() {
                synced = true;
            }
            std::thread::sleep(if synced { SLOW } else { FAST });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syncs_only_when_plausible_and_skewed() {
        let base = 1_793_000_000; // above FLOOR
        assert!(should_set(base, base - 3600)); // an hour behind ⇒ set
        assert!(should_set(base, 1_735_949_422)); // booted into 2025 ⇒ set
        assert!(!should_set(base, base - 5)); // within tolerance ⇒ leave
        assert!(!should_set(base, base + 5)); // slightly ahead ⇒ leave
        assert!(!should_set(1_000, base)); // implausible source ⇒ never set
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    #[test]
    fn audit_fix_h04_bounds_ceiling_quorum_and_bidirectional_correction() {
        let now_2026 = 1_795_000_000_i64;
        let year_2099 = http_date("Thu, 01 Jan 2099 00:00:00 GMT").unwrap();
        assert!(!should_set(year_2099, now_2026), "must reject year 2099");
        // Must allow correcting a clock that jumped ahead (e.g. B31 +8h Beijing-as-UTC or prior spoof)
        assert!(
            should_set(now_2026, now_2026 + 8 * 3600),
            "must correct +8h fast clock backward"
        );
        assert!(
            should_set(now_2026, 1_735_949_422),
            "must still correct implausible boot clock"
        );
        // Once system clock is plausible, single source or disagreeing pair is rejected
        assert_eq!(resolve_server_time(&[now_2026], now_2026 + 120), None);
        assert_eq!(quorum_time(&[now_2026, now_2026 + 5000]), None);
        assert_eq!(quorum_time(&[now_2026, now_2026 + 10]), Some(now_2026 + 5));
        // When system clock is implausible (< FLOOR or > CEILING), single reachable source bootstraps
        assert_eq!(
            resolve_server_time(&[now_2026], 1_735_949_422),
            Some(now_2026)
        );
        assert_eq!(resolve_server_time(&[now_2026], year_2099), Some(now_2026));
    }
}
