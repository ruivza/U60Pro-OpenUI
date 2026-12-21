//! Verified UTC clock synchronization and monotonic boot-time helper.
//!
//! B31 has no battery-backed RTC and can boot into 2025 or step `CLOCK_REALTIME` by +8 h
//! (Beijing time written as UTC) mid-session. A wrong wall clock breaks TLS everywhere —
//! including Local/Remote DoH certificate verification, Tailscale, and proxy protocols.
//!
//! Design:
//! - Never modifies `/etc/TZ` or depends on a SIM or Web client.
//! - Uses two independent TLS-authenticated HTTPS origins (`curl --cacert`) for consensus.
//! - On a cold boot with an implausible clock, plain HTTP `Date` is used ONLY as an
//!   unauthenticated `-attime` hint for B31's OpenSSL 3 (`openssl s_client -verify_return_error`)
//!   which strictly verifies the certificate chain, hostname/IP, and validity before trusting
//!   any timestamp.
//! - Keeps a `boot_id`-bound `(utc, boot_seconds)` anchor so firmware clock steps (e.g. +8 h)
//!   are repaired automatically within 5 s even while completely offline, and wakes `dns_doh`.

use crate::{clash_diag::http_date, storage};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{mpsc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FILE: &str = "/data/local/tmp/openui-clock-anchor.json";
const CA: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Any epoch below this is implausible (2026-06-01 UTC).
const FLOOR: u64 = 1_780_000_000;
/// Upper plausibility bound (~25 years past FLOOR, 2051-06) so a spoofed Date cannot push
/// the system clock into far-future / overflow ranges.
const CEILING: u64 = FLOOR + 25 * 365 * 86_400;
const PERIOD: u64 = 3600;
const MAX_SKEW: u64 = 3;
const CHECKPOINT: u64 = 6 * PERIOD;
const MAX_HOLD: u64 = 7 * 86_400;
const GUARD_TICK: Duration = Duration::from_secs(5);
const AGREE_SPREAD_SECS: u64 = 5;
const MAX_PROBE_ELAPSED_SECS: u64 = 6;

/// Independent operators (2 CN + 2 global, 3 IP-addressed so cold boot works even
/// before DNS is ready), probed concurrently so the first two agreeing sources win
/// regardless of region or roaming eSIM.
const SITES: [(&str, &str); 4] = [
    ("223.5.5.5", "/resolve?name=alidns.com&type=1"),
    ("cloud.tencent.com", "/"),
    ("1.1.1.1", "/"),
    ("8.8.8.8", "/"),
];

fn probe_target(path: &str, start: u64) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}time={start}")
}

fn plausible(utc: u64) -> bool {
    (FLOOR..=CEILING).contains(&utc)
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// True when the system clock is inside the plausible range (safe for TLS/DoH verification).
pub(crate) fn clock_plausible() -> bool {
    plausible(wall())
}

/// Monotonic seconds since kernel boot, including suspend. Unaffected by carrier NITZ,
/// firmware +8 h steps, SNTP, or our own `settimeofday` corrections.
pub(crate) fn boot_seconds() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a writable `timespec`; `CLOCK_BOOTTIME` is supported on Linux >= 2.6.39.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } == 0 {
        return t.tv_sec.max(0) as u64;
    }
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sample {
    utc: u64,
    boot: u64,
}

impl Sample {
    fn at(self, boot: u64) -> Option<u64> {
        let elapsed = boot.checked_sub(self.boot)?;
        let utc = self.utc.checked_add(elapsed)?;
        (elapsed <= MAX_HOLD && plausible(self.utc) && plausible(utc)).then_some(utc)
    }
}

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    boot_id: String,
    sample: Sample,
}

impl Checkpoint {
    fn restore(self, id: &str, boot: u64) -> Option<Sample> {
        if id.is_empty() || self.boot_id != id {
            return None;
        }
        self.sample.at(boot)?;
        Some(self.sample)
    }
}

#[derive(Default)]
struct State {
    anchor: Option<Sample>,
    busy: bool,
    failures: u32,
    next: u64,
    last_write: Option<u64>,
    corrections: u32,
    last_delta: Option<i64>,
    write_failed: bool,
}

static CLOCK: Mutex<Option<State>> = Mutex::new(None);

impl State {
    fn reference(&self, boot: u64) -> Option<u64> {
        self.anchor?.at(boot)
    }

    fn result(&mut self, sample: Option<Sample>, boot: u64) {
        self.busy = false;
        if let Some(s) = sample.filter(|s| s.at(boot).is_some() && boot - s.boot <= 60) {
            self.anchor = Some(s);
            self.failures = 0;
            self.next = boot + PERIOD;
        } else {
            self.failures = self.failures.saturating_add(1);
            self.next = boot + (10u64 << (self.failures - 1).min(5)).min(300);
        }
    }

    /// Single writer: repairs a drifted system clock from the verified UTC anchor even
    /// while offline, rate-limited to once per 30 s if another daemon fights us.
    /// Returns `true` when `CLOCK_REALTIME` was actually corrected.
    fn repair(&mut self, boot: u64, raw: u64, set: impl FnOnce(u64) -> bool) -> bool {
        let Some(utc) = self.reference(boot) else {
            return false;
        };
        if raw.abs_diff(utc) <= MAX_SKEW {
            self.write_failed = false;
            return false;
        }
        if self.last_write.is_some_and(|t| boot.saturating_sub(t) < 30) {
            return false;
        }
        self.last_write = Some(boot);
        if self
            .anchor
            .is_some_and(|s| boot.saturating_sub(s.boot) >= 60)
            && self.failures == 0
        {
            self.next = boot;
        }
        let delta = utc as i64 - raw as i64;
        self.write_failed = !set(utc);
        if self.write_failed {
            eprintln!("[clock] could not verify UTC correction ({delta:+}s)");
            false
        } else {
            self.corrections = self.corrections.saturating_add(1);
            self.last_delta = Some(delta);
            eprintln!("[clock] corrected system UTC {delta:+}s from verified reference");
            true
        }
    }
}

/// Verified UTC epoch derived from this boot's TLS-authenticated anchor, if available.
pub(crate) fn utc() -> Option<u64> {
    CLOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()?
        .reference(boot_seconds())
}

/// Signed wall-clock skew (`CLOCK_REALTIME - verified_utc`) in seconds, if anchored.
pub(crate) fn skew() -> Option<i64> {
    utc().map(|u| wall() as i64 - u as i64)
}

fn parse_headers(bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    for block in text.split("\r\n\r\n").take_while(|b| !b.is_empty()) {
        let mut lines = block.lines();
        let mut status = lines.next()?.split_whitespace();
        if !status.next()?.starts_with("HTTP/") {
            return None;
        }
        match status.next()?.parse::<u16>().ok()? {
            100..=199 => continue,
            200..=399 => (),
            _ => return None,
        }
        let mut date = None;
        for line in lines {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("age") && v.trim() != "0" {
                return None;
            }
            if k.eq_ignore_ascii_case("date") {
                if date.is_some() {
                    return None;
                }
                let epoch = u64::try_from(http_date(v.trim())?).ok()?;
                date = Some(epoch);
            }
        }
        return date.filter(|&t| plausible(t));
    }
    None
}

fn timed(start: u64, stdout: &[u8]) -> Option<Sample> {
    let end = boot_seconds();
    if end.checked_sub(start)? > MAX_PROBE_ELAPSED_SECS {
        return None;
    }
    Some(Sample {
        utc: parse_headers(stdout)?,
        boot: end,
    })
}

fn curl_probe(host: &str, path: &str, tls: bool) -> Result<Option<Sample>, ()> {
    let scheme = if tls { "https" } else { "http" };
    let start = boot_seconds();
    let target = probe_target(path, start);
    let url = format!("{scheme}://{host}{target}");
    let out = process_runner::output(
        Command::new("/usr/bin/curl").args([
            "-q",
            "-sI",
            "--http1.1",
            "--noproxy",
            "*",
            "--cacert",
            CA,
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "-H",
            "Cache-Control: no-cache",
            &url,
        ]),
        None,
        Duration::from_secs(6),
        32 * 1024,
    )
    .ok();
    // Curl exit code 60: peer certificate validation failed (e.g. device booted into 2025).
    if out.as_ref().and_then(|v| v.status.code()) == Some(60) {
        return Err(());
    }
    Ok(out
        .filter(|o| o.status.success())
        .and_then(|o| timed(start, &o.stdout)))
}

/// On a cold boot with a bad system clock, plain HTTP `Date` supplies ONLY an unauthenticated
/// `-attime` hint for OpenSSL 3 (`-verify_return_error`), which strictly validates the CA
/// chain, hostname/IP, and certificate validity window before trusting the HTTPS `Date`.
fn openssl_bootstrap(host: &str, path: &str, hint: u64) -> Option<Sample> {
    let start = boot_seconds();
    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
    let target = probe_target(path, start);
    let request = format!(
        "HEAD {target} HTTP/1.1\r\nConnection: close\r\nHost: {host}\r\nCache-Control: no-cache\r\n\r\n"
    );
    let hint_str = hint.to_string();
    let connect = format!("{host}:443");
    let mut args = vec![
        "s_client",
        "-quiet",
        "-ignore_unexpected_eof",
        "-verify_return_error",
        "-attime",
        &hint_str,
        "-CAfile",
        CA,
        if is_ip {
            "-verify_ip"
        } else {
            "-verify_hostname"
        },
        host,
    ];
    if !is_ip {
        // RFC 6066 forbids IP literals in TLS SNI; pass -servername only for hostnames.
        args.extend(["-servername", host]);
    }
    args.extend(["-connect", &connect]);
    let out = process_runner::output(
        Command::new("/usr/bin/openssl").args(&args),
        Some(request.as_bytes()),
        Duration::from_secs(6),
        32 * 1024,
    )
    .ok()?;
    if !out.status.success() || !out.stdout.windows(4).any(|s| s == b"\r\n\r\n") {
        return None;
    }
    timed(start, &out.stdout).filter(|s| s.utc.abs_diff(hint) <= 10)
}

fn agree(seen: &mut Vec<Sample>, sample: Sample) -> Option<Sample> {
    for s in seen.iter() {
        let prev = s.at(sample.boot)?;
        if prev.abs_diff(sample.utc) <= AGREE_SPREAD_SECS {
            return Some(Sample {
                utc: (prev + sample.utc) / 2,
                ..sample
            });
        }
    }
    seen.push(sample);
    None
}

fn race_hint<F>(sites: &'static [(&'static str, &'static str)], probe: F) -> Option<Sample>
where
    F: Fn(&'static str, &'static str) -> Option<Sample> + Send + Sync + 'static,
{
    let probe = std::sync::Arc::new(probe);
    let (tx, rx) = mpsc::channel();
    for &(host, path) in sites {
        let tx = tx.clone();
        let probe = std::sync::Arc::clone(&probe);
        thread::spawn(move || {
            let _ = tx.send(probe(host, path));
        });
    }
    drop(tx);
    rx.into_iter().flatten().next()
}

fn race_agree<F>(
    sites: &'static [(&'static str, &'static str)],
    probe: F,
) -> (Option<Sample>, usize)
where
    F: Fn(&'static str, &'static str) -> Result<Option<Sample>, ()> + Send + Sync + 'static,
{
    let probe = std::sync::Arc::new(probe);
    let (tx, rx) = mpsc::channel();
    for &(host, path) in sites {
        let tx = tx.clone();
        let probe = std::sync::Arc::clone(&probe);
        thread::spawn(move || {
            let _ = tx.send(probe(host, path));
        });
    }
    drop(tx);
    let mut seen = Vec::new();
    let mut cert_errors = 0usize;
    for res in rx {
        match res {
            Ok(Some(s)) => {
                if let Some(pair) = agree(&mut seen, s) {
                    return (Some(pair), cert_errors);
                }
            }
            Err(()) => {
                cert_errors += 1;
                if cert_errors >= 2 {
                    // Two independent operators rejected TLS certificates (cold-boot clock
                    // skew): trigger OpenSSL -attime bootstrap immediately without waiting
                    // for unreachable/blocked regions to time out.
                    return (None, cert_errors);
                }
            }
            Ok(None) => (),
        }
    }
    (None, cert_errors)
}

fn cold_start() -> Option<Sample> {
    let hint = race_hint(&SITES, |h, p| curl_probe(h, p, false).ok().flatten())?;
    let (agreed, _) = race_agree(&SITES, move |host, path| {
        let h = hint.at(boot_seconds());
        Ok(h.and_then(|utc| openssl_bootstrap(host, path, utc)))
    });
    agreed
}

fn measure() -> Option<Sample> {
    let (agreed, cert_errors) = race_agree(&SITES, |host, path| curl_probe(host, path, true));
    if agreed.is_some() {
        return agreed;
    }
    if cert_errors > 0 || !plausible(wall()) {
        cold_start()
    } else {
        None
    }
}

fn set_clock(utc: u64) -> bool {
    let tv = libc::timeval {
        tv_sec: utc as _,
        tv_usec: 0,
    };
    // SAFETY: `tv` outlives the call; null timezone leaves the system timezone untouched.
    (unsafe { libc::settimeofday(&tv, std::ptr::null()) } == 0) && wall().abs_diff(utc) <= 1
}

pub fn start() {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let anchor = fs::read(FILE)
        .ok()
        .and_then(|b| serde_json::from_slice::<Checkpoint>(&b).ok())
        .and_then(|c| c.restore(&id, boot_seconds()));
    *CLOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(State {
        anchor,
        ..State::default()
    });

    thread::spawn(move || {
        let mut saved = anchor.map(|s| s.boot);
        let (tx, rx) = mpsc::channel::<Option<Sample>>();
        loop {
            let mut checkpoint = None;
            let corrected;
            let probe;
            {
                let mut guard = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
                let state = guard.as_mut().unwrap();
                let boot = boot_seconds();
                if let Ok(sample) = rx.try_recv() {
                    state.result(sample, boot);
                    if state.failures == 0 {
                        if saved.is_none_or(|v| boot.saturating_sub(v) >= CHECKPOINT) {
                            checkpoint = state.anchor;
                        }
                    } else if state.failures == 1 {
                        eprintln!("[clock] no HTTPS consensus; retrying with backoff");
                    }
                }
                corrected = state.repair(boot, wall(), set_clock);
                // Never block the local drift guard (or any caller) on DNS or TLS.
                probe = !state.busy && boot >= state.next;
                if probe {
                    state.busy = true;
                }
            }
            if corrected {
                crate::dns_doh::wake();
            }
            if probe {
                let send = tx.clone();
                thread::spawn(move || {
                    let _ = send.send(measure());
                });
            }
            if let Some(sample) = checkpoint.filter(|_| !id.is_empty()) {
                let data = Checkpoint {
                    boot_id: id.clone(),
                    sample,
                };
                if storage::atomic_write(Path::new(FILE), &serde_json::to_vec(&data).unwrap())
                    .is_ok()
                {
                    saved = Some(sample.boot);
                }
            }
            thread::sleep(GUARD_TICK);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_reject_cache_interception_duplicates_and_bad_dates() {
        let good = "Date: Wed, 16 Dec 2026 02:51:09 GMT";
        let parse =
            |code, h: &str| parse_headers(format!("HTTP/1.1 {code} OK\r\n{h}\r\n\r\n").as_bytes());
        assert!(parse(204, good).is_some());
        assert!(parse(301, &format!("{good}\r\nAge: 0")).is_some());
        for h in [
            format!("{good}\r\nAGE: 77"),
            format!("{good}\r\n{good}"),
            "Date: Fri, 30 Feb 2029 16:02:02 GMT".into(),
            "Date: Thu, 01 Jan 1970 00:00:00 GMT".into(),
            "Date: Thu, 01 Jan 2099 00:00:00 GMT".into(),
        ] {
            assert!(parse(200, &h).is_none(), "expected rejection for: {h}");
        }
        assert!(parse(500, good).is_none());
        assert!(parse(200, "Location: /login").is_none());
    }

    #[test]
    fn two_source_agreement_adjusts_for_elapsed_boot_time() {
        let mut seen = Vec::new();
        let mut add = |utc, boot| agree(&mut seen, Sample { utc, boot });
        assert!(add(1_793_000_000, 1).is_none());
        // Disagreeing second source is kept without forming consensus.
        assert!(add(1_793_018_000, 4).is_none());
        // Third source agrees with second after +6 s elapsed boot time.
        let agreed = add(1_793_018_006, 10).unwrap();
        assert_eq!(agreed.utc, 1_793_018_006);
        assert_eq!(agreed.boot, 10);
    }

    #[test]
    fn checkpoint_restores_only_for_same_boot_and_within_holdover() {
        let sample = Sample {
            utc: 1_795_000_000,
            boot: 50,
        };
        let cp = Checkpoint {
            boot_id: "boot-a".into(),
            sample,
        };
        assert_eq!(cp.restore("boot-a", 150), Some(sample));
        assert_eq!(
            Checkpoint {
                boot_id: "boot-a".into(),
                sample,
            }
            .restore("boot-b", 150),
            None
        );
        assert_eq!(
            Checkpoint {
                boot_id: "boot-a".into(),
                sample,
            }
            .restore("boot-a", 50 + MAX_HOLD + 1),
            None
        );
    }

    #[test]
    fn offline_anchor_repairs_beijing_offset_and_rate_limits_fighting_daemon() {
        let mut st = State::default();
        st.result(
            Some(Sample {
                utc: 1_795_000_000,
                boot: 100,
            }),
            100,
        );
        assert_eq!(st.failures, 0);
        assert_eq!(st.next, 100 + PERIOD);

        // Within MAX_SKEW (3 s) -> no write.
        assert!(!st.repair(110, 1_795_000_012, |_| panic!("must not write")));

        // Firmware steps clock +8 h ahead -> repaired offline from boot anchor.
        let mut wrote = None;
        assert!(st.repair(120, 1_795_000_020 + 8 * 3600, |u| {
            wrote = Some(u);
            true
        }));
        assert_eq!(wrote, Some(1_795_000_020));
        assert_eq!(st.corrections, 1);
        assert_eq!(st.last_delta, Some(-8 * 3600));

        // Immediate repeat step within 30 s is rate-limited.
        assert!(!st.repair(130, 1_795_000_030 + 8 * 3600, |_| {
            panic!("must rate-limit")
        }));
        // Past 30 s cooldown -> repairs again and triggers an earlier network re-verify.
        assert!(st.repair(170, 1_795_000_070 + 8 * 3600, |_| true));
        assert_eq!(st.corrections, 2);
        assert_eq!(st.next, 170);
    }

    #[test]
    fn boot_seconds_is_monotonic() {
        let a = boot_seconds();
        let b = boot_seconds();
        assert!(b >= a);
    }

    #[test]
    fn probe_target_appends_time_preserving_existing_query() {
        assert_eq!(probe_target("/", 42), "/?time=42");
        assert_eq!(
            probe_target("/resolve?name=alidns.com&type=1", 42),
            "/resolve?name=alidns.com&type=1&time=42"
        );
    }

    #[test]
    fn parallel_race_returns_on_first_two_agreeing_sources_without_waiting_on_slow_region() {
        static TEST_SITES: [(&str, &str); 4] = [
            ("slow-cn-1", "/"),
            ("slow-cn-2", "/"),
            ("fast-gl-1", "/"),
            ("fast-gl-2", "/"),
        ];
        let started = Instant::now();
        let (agreed, cert_errors) = race_agree(&TEST_SITES, |host, _| {
            if host.starts_with("slow") {
                thread::sleep(Duration::from_secs(2));
                return Ok(None);
            }
            Ok(Some(Sample {
                utc: 1_795_000_100,
                boot: 50,
            }))
        });
        assert_eq!(cert_errors, 0);
        assert_eq!(
            agreed,
            Some(Sample {
                utc: 1_795_000_100,
                boot: 50,
            })
        );
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "should not wait for slow/blocked sites"
        );
    }

    #[test]
    fn parallel_race_short_circuits_on_two_cert_errors_and_fast_hint() {
        static TEST_SITES: [(&str, &str); 4] = [
            ("blocked-1", "/"),
            ("blocked-2", "/"),
            ("cert-err-1", "/"),
            ("cert-err-2", "/"),
        ];
        let started = Instant::now();
        let (agreed, cert_errors) = race_agree(&TEST_SITES, |host, _| {
            if host.starts_with("blocked") {
                thread::sleep(Duration::from_secs(2));
                return Ok(None);
            }
            Err(())
        });
        assert!(agreed.is_none());
        assert_eq!(cert_errors, 2);
        assert!(started.elapsed() < Duration::from_millis(800));

        let hint_started = Instant::now();
        let hint = race_hint(&TEST_SITES, |host, _| {
            if host != "cert-err-2" {
                thread::sleep(Duration::from_secs(2));
                return None;
            }
            Some(Sample {
                utc: 1_795_000_200,
                boot: 60,
            })
        });
        assert_eq!(
            hint,
            Some(Sample {
                utc: 1_795_000_200,
                boot: 60,
            })
        );
        assert!(hint_started.elapsed() < Duration::from_millis(800));
    }
}
