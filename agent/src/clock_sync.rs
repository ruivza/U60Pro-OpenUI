//! Verified UTC clock synchronization and monotonic boot-time helper.
//!
//! B31 has no battery-backed RTC and can boot into 2025 or step `CLOCK_REALTIME` by +8 h
//! (Beijing time written as UTC) mid-session. A wrong wall clock breaks TLS everywhere —
//! including Local/Remote DoH certificate verification, Tailscale, and proxy protocols.
//!
//! Design:
//! - Does not depend on a SIM or Web client; syncs `/etc/TZ` via `PUT /api/system/timezone`
//!   or one-time `CST-8` auto-seeding when stock `/etc/TZ` is `UTC` and NITZ steps by `+8 h`.
//! - Uses two independent TLS-authenticated HTTPS origins (`curl --cacert`) for consensus.
//! - On a cold boot with an implausible clock, plain HTTP `Date` is used ONLY as an
//!   unauthenticated `-attime` hint for B31's OpenSSL 3 (`openssl s_client -verify_return_error`)
//!   which strictly verifies the certificate chain, hostname/IP, and validity before trusting
//!   any timestamp.
//! - Keeps a `boot_id`-bound `(utc, boot_seconds)` anchor so firmware clock steps (e.g. +8 h)
//!   are repaired automatically within 2 s even while completely offline, and wakes `dns_doh`.

use crate::{clash_diag::http_date, storage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FILE: &str = "/data/local/tmp/openui-clock-anchor.json";
const TZ_FILE: &str = "/data/local/tmp/openui-timezone.json";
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
/// Fast in-process drift check (pure `CLOCK_BOOTTIME` arithmetic; zero forks when skew <= 3 s)
/// so firmware NITZ `+8 h` jumps are reverted within <= 2 s instead of lingering at UTC+16.
const GUARD_TICK: Duration = Duration::from_secs(2);
const SMALL_DRIFT_COOLDOWN_SECS: u64 = 30;
const LARGE_STEP_THRESHOLD_SECS: u64 = 1800;
const LARGE_STEP_COOLDOWN_SECS: u64 = 2;
const CN_NITZ_TZ: &str = "CST-8";
const CN_NITZ_LABEL: &str = "Asia/Shanghai (CST, UTC+8)";
const CN_OFFSET_SECS: i64 = 8 * 3600;
const CN_OFFSET_TOLERANCE_SECS: i64 = 900;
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

/// Plain-HTTP port-80 endpoints used ONLY to gather an unauthenticated `-attime` hint
/// during cold boot before OpenSSL 3 strictly validates TLS certificates against `SITES`.
/// Omits `8.8.8.8:80` (which does not serve HTTP) and includes global + CN endpoints.
const HTTP_HINT_SITES: [(&str, &str); 4] = [
    ("223.5.5.5", "/resolve?name=alidns.com&type=1"),
    ("cloud.tencent.com", "/"),
    ("1.1.1.1", "/"),
    ("connectivitycheck.gstatic.com", "/generate_204"),
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimezoneConfig {
    posix_tz: String,
    label: String,
}

static TZ_CACHE: OnceLock<Mutex<TimezoneConfig>> = OnceLock::new();
static FORCE_SYNC: AtomicBool = AtomicBool::new(false);

fn parse_tz_name(s: &str) -> Option<&str> {
    if let Some(rest) = s.strip_prefix('<') {
        let (inside, after) = rest.split_once('>')?;
        if !(2..=10).contains(&inside.len())
            || !inside
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'))
        {
            return None;
        }
        return Some(after);
    }
    let len = s.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
    if !(3..=10).contains(&len) {
        return None;
    }
    Some(&s[len..])
}

fn parse_tz_offset(s: &str) -> Option<&str> {
    let rest = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    let h_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if !(1..=2).contains(&h_len) {
        return None;
    }
    let hours: u32 = rest[..h_len].parse().ok()?;
    if hours > 24 {
        return None;
    }
    let mut cur = &rest[h_len..];
    for max_part in [59u32, 59u32] {
        let Some(after_colon) = cur.strip_prefix(':') else {
            break;
        };
        let d_len = after_colon
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if d_len != 2 {
            return None;
        }
        let val: u32 = after_colon[..2].parse().ok()?;
        if val > max_part {
            return None;
        }
        cur = &after_colon[2..];
    }
    Some(cur)
}

fn valid_dst_rule(rule: &str) -> bool {
    let (date_part, time_part) = match rule.split_once('/') {
        Some((d, t)) => (d, Some(t)),
        None => (rule, None),
    };
    let date_ok = if let Some(m) = date_part.strip_prefix('M') {
        let parts: Vec<&str> = m.split('.').collect();
        parts.len() == 3
            && parts[0]
                .parse::<u8>()
                .is_ok_and(|mo| (1..=12).contains(&mo))
            && parts[1].parse::<u8>().is_ok_and(|wk| (1..=5).contains(&wk))
            && parts[2].parse::<u8>().is_ok_and(|dy| dy <= 6)
    } else if let Some(j) = date_part.strip_prefix('J') {
        j.parse::<u16>().is_ok_and(|d| (1..=365).contains(&d))
    } else {
        date_part.parse::<u16>().is_ok_and(|d| d <= 365)
    };
    if !date_ok {
        return false;
    }
    match time_part {
        None => true,
        Some(t) => parse_tz_offset(t).is_some_and(str::is_empty),
    }
}

/// Validates strict POSIX.1-2008 `std offset [dst [offset][,start[/time],end[/time]]]` grammar.
/// Supports both alphabetic (`AEST-10AEDT,M10.1.0,M4.1.0/3`) and quoted numeric (`<+08>-8`)
/// abbreviations while rejecting file-path `TZ` strings (`:/dev/...`, `/proc/...`, `..`).
pub(crate) fn validate_posix_tz(raw: &str) -> Result<String, String> {
    let tz = raw.trim();
    if tz == "UTC" {
        return Ok("UTC0".into());
    }
    if tz == "GMT" {
        return Ok("GMT0".into());
    }
    if tz.len() < 3
        || tz.len() > 64
        || tz.starts_with(':')
        || tz.starts_with('/')
        || tz.contains("..")
    {
        return Err("Invalid POSIX timezone string".into());
    }
    let after_std = parse_tz_name(tz).ok_or_else(|| {
        "POSIX timezone must start with a valid abbreviation (e.g. AEST-10 or <+08>-8)".to_string()
    })?;
    let after_off = parse_tz_offset(after_std).ok_or_else(|| {
        "POSIX timezone must include a valid UTC offset (e.g. UTC0, CST-8, AEST-10)".to_string()
    })?;
    if after_off.is_empty() {
        return Ok(tz.to_string());
    }
    let after_dst = parse_tz_name(after_off)
        .ok_or_else(|| "Invalid DST abbreviation in POSIX timezone".to_string())?;
    let after_dst_off = if after_dst.is_empty() || after_dst.starts_with(',') {
        after_dst
    } else {
        parse_tz_offset(after_dst)
            .ok_or_else(|| "Invalid DST offset in POSIX timezone".to_string())?
    };
    if after_dst_off.is_empty() {
        return Ok(tz.to_string());
    }
    let Some(rules) = after_dst_off.strip_prefix(',') else {
        return Err("Invalid POSIX timezone DST transition rule".into());
    };
    let Some((start, end)) = rules.split_once(',') else {
        return Err("POSIX timezone DST rule must specify start and end transitions".into());
    };
    if end.contains(',') || !valid_dst_rule(start) || !valid_dst_rule(end) {
        return Err("Invalid POSIX timezone DST transition rule".into());
    }
    Ok(tz.to_string())
}

fn load_initial_timezone() -> TimezoneConfig {
    if let Ok(bytes) = fs::read(TZ_FILE) {
        if let Ok(cfg) = serde_json::from_slice::<TimezoneConfig>(&bytes) {
            if validate_posix_tz(&cfg.posix_tz).is_ok() {
                return cfg;
            }
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/TZ") {
        if let Ok(tz) = validate_posix_tz(&raw) {
            return TimezoneConfig {
                label: tz.clone(),
                posix_tz: tz,
            };
        }
    }
    TimezoneConfig {
        posix_tz: "UTC0".into(),
        label: "UTC".into(),
    }
}

fn tz_lock() -> &'static Mutex<TimezoneConfig> {
    TZ_CACHE.get_or_init(|| Mutex::new(load_initial_timezone()))
}

pub(crate) fn current_posix_tz() -> String {
    tz_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .posix_tz
        .clone()
}

/// Reader-writer lock serializing `settimeofday` steps against critical sections (such as
/// pinned upstream IMEI helpers waiting on `CLOCK_REALTIME` condvars) with zero TOCTOU.
static CLOCK_STEP_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

pub(crate) struct ClockStepDefer(#[allow(dead_code)] std::sync::RwLockReadGuard<'static, ()>);

pub(crate) fn defer_clock_steps() -> ClockStepDefer {
    ClockStepDefer(CLOCK_STEP_LOCK.read().unwrap_or_else(|e| e.into_inner()))
}

fn sync_system_etc_tz(posix_tz: &str) {
    // Best-effort sync of OpenWrt `/etc/TZ` so CLI tools (`date`, `logread`) match too.
    // Skip write when content is already identical to avoid unnecessary NAND wear on boot.
    let expected = format!("{posix_tz}\n");
    if fs::read_to_string("/etc/TZ").ok().as_deref() == Some(expected.as_str()) {
        return;
    }
    let _ = fs::write("/etc/TZ", expected);
}

/// True when the device has no user-saved timezone (`TZ_FILE` absent), `/etc/TZ` is still
/// stock `UTC`/`UTC0`, and `clock_sync` just reverted the CN B31 firmware's `+8 h`
/// Beijing-as-UTC offset (`delta ≈ -28800 s`). Auto-seeding `CST-8` keeps `localtime()`
/// continuous for stock `zte_topsw_mc` (`mc_reboot_schedule`) so Tuesday 02:00 scheduled
/// reboots do not fire in the middle of the morning (10:00–12:00 CST).
fn should_autoseed_cn_tz(tz_file_exists: bool, current_tz: &str, delta_s: i64) -> bool {
    !tz_file_exists
        && matches!(current_tz, "UTC" | "UTC0")
        && (delta_s + CN_OFFSET_SECS).abs() <= CN_OFFSET_TOLERANCE_SECS
}

fn maybe_autoseed_cn_timezone(delta_s: i64) {
    let mut guard = tz_lock().lock().unwrap_or_else(|e| e.into_inner());
    if !should_autoseed_cn_tz(Path::new(TZ_FILE).exists(), &guard.posix_tz, delta_s) {
        return;
    }
    let cfg = TimezoneConfig {
        posix_tz: CN_NITZ_TZ.into(),
        label: CN_NITZ_LABEL.into(),
    };
    if let Ok(bytes) = serde_json::to_vec(&cfg) {
        let _ = storage::atomic_write(Path::new(TZ_FILE), &bytes);
    }
    *guard = cfg;
    sync_system_etc_tz(CN_NITZ_TZ);
    eprintln!(
        "[clock] detected +8h firmware clock offset with UTC timezone; defaulted /etc/TZ to {CN_NITZ_TZ}"
    );
}

pub fn timezone_get() -> (u16, Value) {
    let cfg = tz_lock().lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (synced, corrections, last_delta) = {
        let guard = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .map(|st| (st.anchor.is_some(), st.corrections, st.last_delta))
            .unwrap_or((false, 0, None))
    };
    (
        200,
        json!({
            "ok": true,
            "data": {
                "posix_tz": cfg.posix_tz,
                "label": cfg.label,
                "utc_epoch": wall(),
                "clock_plausible": clock_plausible(),
                "synced": synced,
                "skew_s": skew(),
                "corrections": corrections,
                "last_delta_s": last_delta,
            }
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimezoneUpdate {
    posix_tz: Option<String>,
    label: Option<String>,
    sync_now: Option<bool>,
}

pub fn timezone_set(body: &[u8]) -> (u16, Value) {
    let req: TimezoneUpdate = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "Invalid timezone request"}),
            )
        }
    };
    if req.posix_tz.is_none() && req.sync_now != Some(true) {
        return (
            400,
            json!({"ok": false, "error": "Provide posix_tz or sync_now"}),
        );
    }
    if let Some(raw_tz) = req.posix_tz {
        let posix_tz = match validate_posix_tz(&raw_tz) {
            Ok(tz) => tz,
            Err(e) => return (400, json!({"ok": false, "error": e})),
        };
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty() && s.chars().count() <= 64 && !s.chars().any(char::is_control)
            })
            .map(str::to_string)
            .unwrap_or_else(|| posix_tz.clone());
        let cfg = TimezoneConfig {
            posix_tz: posix_tz.clone(),
            label,
        };
        let bytes = match serde_json::to_vec(&cfg) {
            Ok(b) => b,
            Err(_) => return (500, json!({"ok": false, "error": "Cannot encode timezone"})),
        };
        let mut guard = tz_lock().lock().unwrap_or_else(|e| e.into_inner());
        if storage::atomic_write(Path::new(TZ_FILE), &bytes).is_err() {
            return (
                500,
                json!({"ok": false, "error": "Cannot save timezone settings"}),
            );
        }
        *guard = cfg;
        sync_system_etc_tz(&posix_tz);
    }
    if req.sync_now == Some(true) {
        FORCE_SYNC.store(true, Ordering::Release);
    }
    timezone_get()
}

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
    /// while offline. Small drift is rate-limited to once per 30 s, while large firmware
    /// NITZ timezone steps (>= 30 min, e.g. +8 h) use a 2 s cooldown so `localtime()`
    /// never lingers at UTC+16 or poisons WireGuard TAI64N handshake timestamps.
    /// Returns `true` when `CLOCK_REALTIME` was actually corrected.
    fn repair(&mut self, boot: u64, raw: u64, set: impl FnOnce(u64) -> bool) -> bool {
        let Some(utc) = self.reference(boot) else {
            return false;
        };
        let diff = raw.abs_diff(utc);
        if diff <= MAX_SKEW {
            self.write_failed = false;
            return false;
        }
        let cooldown = if diff >= LARGE_STEP_THRESHOLD_SECS {
            LARGE_STEP_COOLDOWN_SECS
        } else {
            SMALL_DRIFT_COOLDOWN_SECS
        };
        if self
            .last_write
            .is_some_and(|t| boot.saturating_sub(t) < cooldown)
        {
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
        // Threads may finish out of order (`sample.boot < s.boot`); always project the
        // earlier boot timestamp forward to the later one and skip any invalid entry.
        let (earlier, later) = if sample.boot >= s.boot {
            (*s, sample)
        } else {
            (sample, *s)
        };
        let Some(projected) = earlier.at(later.boot) else {
            continue;
        };
        if projected.abs_diff(later.utc) <= AGREE_SPREAD_SECS {
            return Some(Sample {
                utc: (projected + later.utc) / 2,
                boot: later.boot,
            });
        }
    }
    seen.push(sample);
    None
}

/// Collects plain-HTTP `Date` hints concurrently, preferring a 2-source quorum within a short
/// grace window so a single fast captive portal or skewed middlebox cannot DoS cold-start
/// TLS `-attime` bootstrap, while falling back to a single plausible response quickly on
/// restricted networks.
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
    let mut seen = Vec::new();
    let mut first: Option<Sample> = None;
    let mut grace_deadline: Option<Instant> = None;
    loop {
        let next = match grace_deadline {
            None => rx.recv().ok(),
            Some(dl) => match dl.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => rx.recv_timeout(rem).ok(),
                _ => break,
            },
        };
        let Some(res) = next else {
            break;
        };
        if let Some(s) = res {
            if first.is_none() {
                first = Some(s);
                grace_deadline = Some(Instant::now() + Duration::from_millis(350));
            }
            if let Some(pair) = agree(&mut seen, s) {
                return Some(pair);
            }
        }
    }
    first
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
    let hint = race_hint(&HTTP_HINT_SITES, |h, p| {
        curl_probe(h, p, false).ok().flatten()
    })?;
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
    let Ok(_step_guard) = CLOCK_STEP_LOCK.try_write() else {
        return false;
    };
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

    // Ensure persisted POSIX timezone is loaded and mirrored to `/etc/TZ` on boot.
    let initial_tz = current_posix_tz();
    if Path::new(TZ_FILE).exists() {
        sync_system_etc_tz(&initial_tz);
    }

    thread::spawn(move || {
        let mut saved = anchor.map(|s| s.boot);
        let (tx, rx) = mpsc::channel::<Option<Sample>>();
        loop {
            let mut checkpoint = None;
            let corrected;
            let corrected_delta;
            let large_step;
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
                corrected = if CLOCK_STEP_LOCK.try_write().is_ok() {
                    state.repair(boot, wall(), set_clock)
                } else {
                    false
                };
                corrected_delta = if corrected { state.last_delta } else { None };
                large_step = corrected_delta.is_some_and(|d| d.abs() >= 60);
                // Never block the local drift guard (or any caller) on DNS or TLS.
                let forced = FORCE_SYNC.swap(false, Ordering::AcqRel);
                probe = !state.busy && (forced || boot >= state.next);
                if probe {
                    state.busy = true;
                }
            }
            if let Some(delta) = corrected_delta {
                maybe_autoseed_cn_timezone(delta);
                crate::dns_doh::wake();
            }
            if large_step {
                crate::dns_doh::notify_clock_step();
                crate::wireguard::notify_clock_step();
                crate::clash::notify_clock_step();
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

        // Out-of-order completion (`sample.boot < s.boot`) still forms valid consensus.
        let mut ooo = Vec::new();
        assert!(agree(
            &mut ooo,
            Sample {
                utc: 1_793_000_002,
                boot: 102
            }
        )
        .is_none());
        let pair = agree(
            &mut ooo,
            Sample {
                utc: 1_793_000_001,
                boot: 101,
            },
        )
        .unwrap();
        assert_eq!(pair.utc, 1_793_000_002);
        assert_eq!(pair.boot, 102);

        // POSIX timezone validator accepts global/DST strings and rejects shell/garbage input.
        assert!(validate_posix_tz("UTC0").is_ok());
        assert!(validate_posix_tz("CST-8").is_ok());
        assert!(validate_posix_tz("AEST-10AEDT,M10.1.0,M4.1.0/3").is_ok());
        assert!(validate_posix_tz("IST-5:30").is_ok());
        assert!(validate_posix_tz("CST-8;reboot").is_err());
        assert!(validate_posix_tz("1234").is_err());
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

        // Large NITZ step (>= 30 min) uses a short 2 s cooldown so back-to-back NITZ steps
        // cannot linger 30 s at UTC+16, while still throttling sub-2 s loops.
        assert!(!st.repair(121, 1_795_000_021 + 8 * 3600, |_| {
            panic!("must throttle sub-2s repeat")
        }));
        assert!(st.repair(122, 1_795_000_022 + 8 * 3600, |_| true));
        assert_eq!(st.corrections, 2);

        // Small drift (< 30 min) retains the 30 s rate-limit against fighting daemons.
        assert!(!st.repair(135, 1_795_000_035 + 15, |_| {
            panic!("must rate-limit small drift")
        }));
        assert!(st.repair(170, 1_795_000_070 + 15, |_| true));
        assert_eq!(st.corrections, 3);
        assert_eq!(st.next, 170);

        // Auto-seed CN timezone only when TZ_FILE is absent, current TZ is UTC, and delta ≈ -8 h.
        assert!(should_autoseed_cn_tz(false, "UTC0", -28800));
        assert!(should_autoseed_cn_tz(false, "UTC", -28785));
        assert!(!should_autoseed_cn_tz(true, "UTC0", -28800));
        assert!(!should_autoseed_cn_tz(false, "AEST-10", -28800));
        assert!(!should_autoseed_cn_tz(false, "UTC0", -3600));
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

    #[test]
    fn posix_tz_validation_accepts_quoted_numeric_and_blocks_paths() {
        for ok in [
            "UTC",
            "GMT",
            "UTC0",
            "CST-8",
            "JST-9",
            "<+08>-8",
            "<+07>-7",
            "<-03>3",
            "IST-5:30",
            "AEST-10AEDT,M10.1.0,M4.1.0/3",
            "ACST-9:30ACDT,M10.1.0,M4.1.0/3",
            "EST5EDT,M3.2.0,M11.1.0",
            "GMT0BST,M3.5.0/1,M10.5.0",
        ] {
            assert!(validate_posix_tz(ok).is_ok(), "expected ok: {ok}");
        }
        for bad in [
            "",
            ":/proc/kmsg",
            ":/dev/fb0",
            "/etc/passwd1",
            "a/../../dev/ttyMSM0",
            "BAD;rm -rf /",
            "AEST-25",
            "AEST-10AEDT,M13.1.0,M4.1.0/3",
            "AB-10",
        ] {
            assert!(validate_posix_tz(bad).is_err(), "expected err: {bad}");
        }
    }
}
