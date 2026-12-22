//! DevUI touchscreen 4-digit PIN lock configuration and runtime lockout state.
//!
//! Persists only a salted, iterated SHA-256 digest (never the plaintext PIN) under
//! `/data/local/tmp/openui-devui/lock.json` (`0o600`). Runtime lockout uses a monotonic
//! clock (`CLOCK_BOOTTIME` with `CLOCK_MONOTONIC` fallback) so carrier NITZ wall-clock
//! jumps can neither bypass nor freeze a security lockout.
use crate::storage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Mutex, OnceLock},
};

const DIR: &str = "/data/local/tmp/openui-devui";
const FILE: &str = "/data/local/tmp/openui-devui/lock.json";
const HASH_ITERATIONS: u32 = 10_000;
const MAX_ATTEMPTS: u32 = 5;
const LOCKOUT_BASE_SECS: u64 = 300;
const LOCKOUT_MAX_SECS: u64 = 900;
const MONO_BASE_SECS: u64 = 1_000_000;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    revision: u64,
    enabled: bool,
    #[serde(default)]
    pin_salt: Option<String>,
    #[serde(default)]
    pin_hash: Option<String>,
    #[serde(default = "default_timeout")]
    timeout_seconds: u16,
    #[serde(default = "default_hide_sensitive")]
    hide_sensitive: bool,
    #[serde(default)]
    failed_attempts: u32,
    #[serde(default)]
    lockout_remaining_secs: u64,
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stored")
            .field("revision", &self.revision)
            .field("enabled", &self.enabled)
            .field("has_pin", &self.has_pin())
            .field("timeout_seconds", &self.timeout_seconds)
            .field("hide_sensitive", &self.hide_sensitive)
            .finish()
    }
}

fn default_timeout() -> u16 {
    60
}

fn default_hide_sensitive() -> bool {
    true
}

impl Default for Stored {
    fn default() -> Self {
        Self {
            revision: 1,
            enabled: false,
            pin_salt: None,
            pin_hash: None,
            timeout_seconds: default_timeout(),
            hide_sensitive: default_hide_sensitive(),
            failed_attempts: 0,
            lockout_remaining_secs: 0,
        }
    }
}

impl Stored {
    fn has_pin(&self) -> bool {
        self.pin_salt.as_deref().is_some_and(|s| s.len() == 32)
            && self.pin_hash.as_deref().is_some_and(|h| h.len() == 64)
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.timeout_seconds != 0 && !(30..=600).contains(&self.timeout_seconds) {
            return Err("Auto-lock timeout must be 0 or between 30 and 600 seconds");
        }
        if self.enabled && !self.has_pin() {
            return Err("Set a 4-digit PIN before enabling screen lock");
        }
        Ok(())
    }
}

struct Runtime {
    cfg: Stored,
    locked: bool,
    failed_attempts: u32,
    lockout_until: u64,
}

impl Runtime {
    fn new(cfg: Stored) -> Self {
        let locked = cfg.enabled && cfg.has_pin();
        let failed_attempts = cfg.failed_attempts;
        let lockout_until = if cfg.lockout_remaining_secs > 0 {
            now_secs().saturating_add(cfg.lockout_remaining_secs.min(LOCKOUT_MAX_SECS))
        } else {
            0
        };
        Self {
            cfg,
            locked,
            failed_attempts,
            lockout_until,
        }
    }

    fn lockout_remaining(&self, now: u64) -> u64 {
        self.lockout_until.saturating_sub(now)
    }

    fn view(&self, now: u64) -> Value {
        let active = self.cfg.enabled && self.cfg.has_pin();
        let remaining = self.lockout_remaining(now);
        json!({
            "revision": self.cfg.revision,
            "enabled": active,
            "has_pin": self.cfg.has_pin(),
            "timeout_seconds": self.cfg.timeout_seconds,
            "hide_sensitive": self.cfg.hide_sensitive,
            "locked": active && self.locked,
            "failed_attempts": self.failed_attempts,
            "max_attempts": MAX_ATTEMPTS,
            "lockout_remaining_secs": remaining,
        })
    }

    fn ipc_record(&self, now: u64) -> String {
        let active = self.cfg.enabled && self.cfg.has_pin();
        let locked = active && self.locked;
        let remaining = if active {
            self.lockout_remaining(now)
        } else {
            0
        };
        format!(
            "p\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            u8::from(active),
            u8::from(locked),
            self.cfg.timeout_seconds,
            u8::from(self.cfg.hide_sensitive),
            self.failed_attempts,
            remaining,
            self.cfg.revision,
        )
    }

    fn retire_expired_lockout(
        &mut self,
        now: u64,
        save: impl FnOnce(&Stored) -> std::io::Result<()>,
    ) {
        if self.lockout_until > 0 && now >= self.lockout_until {
            self.lockout_until = 0;
            if self.cfg.lockout_remaining_secs > 0 {
                self.cfg.lockout_remaining_secs = 0;
                let _ = save(&self.cfg);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    NotConfigured,
    Wrong { remaining: u32 },
    LockedOut { remaining_secs: u64 },
}

fn now_secs() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid writable timespec pointer for clock_gettime.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        // SAFETY: fallback monotonic clock on kernels lacking CLOCK_BOOTTIME.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    }
    MONO_BASE_SECS.saturating_add(ts.tv_sec.max(0) as u64)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn random_salt_hex() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return hex_encode(&buf);
        }
    }
    // Fallback entropy only if /dev/urandom is unavailable in a restricted sandbox.
    let mut h = Sha256::new();
    h.update(now_secs().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let d = h.finalize();
    hex_encode(&d[..16])
}

fn hash_pin(salt_hex: &str, pin: &str) -> String {
    let mut current = Sha256::new();
    current.update(b"openui-devui-pin-v1:");
    current.update(salt_hex.as_bytes());
    current.update(b":");
    current.update(pin.as_bytes());
    let mut digest = current.finalize();
    for _ in 1..HASH_ITERATIONS {
        let mut h = Sha256::new();
        h.update(digest);
        h.update(salt_hex.as_bytes());
        digest = h.finalize();
    }
    hex_encode(&digest)
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn valid_pin_digits(pin: &str) -> bool {
    pin.len() == 4 && pin.bytes().all(|b| b.is_ascii_digit())
}

fn persist(cfg: &Stored) -> std::io::Result<()> {
    fs::create_dir_all(DIR)?;
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o700))?;
    storage::atomic_write(Path::new(FILE), &serde_json::to_vec_pretty(cfg)?)?;
    fs::set_permissions(FILE, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn state() -> &'static Mutex<Runtime> {
    static STATE: OnceLock<Mutex<Runtime>> = OnceLock::new();
    STATE.get_or_init(|| {
        let saved = fs::read(FILE)
            .ok()
            .and_then(|b| serde_json::from_slice::<Stored>(&b).ok())
            .filter(|s| s.validate().is_ok())
            .unwrap_or_default();
        Mutex::new(Runtime::new(saved))
    })
}

pub fn get() -> (u16, Value) {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    let now = now_secs();
    rt.retire_expired_lockout(now, persist);
    (200, json!({"ok": true, "data": rt.view(now)}))
}

pub fn is_locked() -> bool {
    let rt = state().lock().unwrap_or_else(|e| e.into_inner());
    rt.cfg.enabled && rt.cfg.has_pin() && rt.locked
}

pub fn arm_on_open() {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    if rt.cfg.enabled && rt.cfg.has_pin() {
        rt.locked = true;
    }
}

pub fn lock_now() {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    if rt.cfg.enabled && rt.cfg.has_pin() {
        rt.locked = true;
    }
}

pub fn ipc_record() -> String {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    let now = now_secs();
    rt.retire_expired_lockout(now, persist);
    rt.ipc_record(now)
}

fn verify_in(rt: &mut Runtime, pin: &str, now: u64) -> Result<(), VerifyError> {
    if !rt.cfg.enabled || !rt.cfg.has_pin() {
        return Err(VerifyError::NotConfigured);
    }
    let remaining_secs = rt.lockout_remaining(now);
    if remaining_secs > 0 {
        return Err(VerifyError::LockedOut { remaining_secs });
    }
    rt.retire_expired_lockout(now, persist);
    let (Some(salt), Some(expected)) = (rt.cfg.pin_salt.as_deref(), rt.cfg.pin_hash.as_deref())
    else {
        return Err(VerifyError::NotConfigured);
    };
    if valid_pin_digits(pin) && ct_eq(&hash_pin(salt, pin), expected) {
        let need_persist = rt.cfg.failed_attempts > 0 || rt.cfg.lockout_remaining_secs > 0;
        rt.locked = false;
        rt.failed_attempts = 0;
        rt.lockout_until = 0;
        rt.cfg.failed_attempts = 0;
        rt.cfg.lockout_remaining_secs = 0;
        if need_persist {
            let _ = persist(&rt.cfg);
        }
        return Ok(());
    }
    rt.failed_attempts = rt.failed_attempts.saturating_add(1);
    rt.cfg.failed_attempts = rt.failed_attempts;
    if rt.failed_attempts >= MAX_ATTEMPTS {
        let extra = rt.failed_attempts.saturating_sub(MAX_ATTEMPTS).min(2);
        let dur = (LOCKOUT_BASE_SECS << extra).min(LOCKOUT_MAX_SECS);
        rt.lockout_until = now.saturating_add(dur);
        rt.cfg.lockout_remaining_secs = dur;
        let _ = persist(&rt.cfg);
        return Err(VerifyError::LockedOut {
            remaining_secs: dur,
        });
    }
    rt.cfg.lockout_remaining_secs = 0;
    let _ = persist(&rt.cfg);
    Err(VerifyError::Wrong {
        remaining: MAX_ATTEMPTS - rt.failed_attempts,
    })
}

pub fn verify_pin(pin: &str) -> Result<(), VerifyError> {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    verify_in(&mut rt, pin, now_secs())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    expected_revision: u64,
    enabled: Option<bool>,
    pin: Option<String>,
    #[serde(default)]
    clear_pin: bool,
    timeout_seconds: Option<u16>,
    hide_sensitive: Option<bool>,
}

fn prepare_update(old: &Stored, body: &[u8]) -> Result<Stored, (u16, &'static str)> {
    let u: UpdateBody =
        serde_json::from_slice(body).map_err(|_| (400, "Invalid DevUI lock settings"))?;
    if u.expected_revision != old.revision {
        return Err((409, "DevUI lock settings changed. Reload before saving."));
    }
    let next_rev = old
        .revision
        .checked_add(1)
        .ok_or((400, "Revision limit reached"))?;
    let mut next = old.clone();
    next.revision = next_rev;
    if u.clear_pin {
        if u.pin.is_some() {
            return Err((400, "Cannot set and clear PIN in the same request"));
        }
        next.pin_salt = None;
        next.pin_hash = None;
        next.enabled = false;
    } else if let Some(pin) = u.pin.as_deref() {
        if !valid_pin_digits(pin) {
            return Err((400, "PIN must be exactly 4 digits"));
        }
        let salt = random_salt_hex();
        let digest = hash_pin(&salt, pin);
        next.pin_salt = Some(salt);
        next.pin_hash = Some(digest);
    }
    if let Some(enabled) = u.enabled {
        next.enabled = enabled;
    }
    if let Some(timeout) = u.timeout_seconds {
        next.timeout_seconds = timeout;
    }
    if let Some(hide) = u.hide_sensitive {
        next.hide_sensitive = hide;
    }
    next.validate().map_err(|e| (400, e))?;
    Ok(next)
}

pub fn update(body: &[u8]) -> (u16, Value) {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    let next = match prepare_update(&rt.cfg, body) {
        Ok(v) => v,
        Err((code, msg)) => return (code, json!({"ok": false, "error": msg})),
    };
    let turned_on = !rt.cfg.enabled && next.enabled;
    let pin_changed = rt.cfg.pin_hash != next.pin_hash && next.has_pin();
    let disabled = !next.enabled || !next.has_pin();
    let now = now_secs();
    let mut next = next;
    if disabled || turned_on || pin_changed {
        next.failed_attempts = 0;
        next.lockout_remaining_secs = 0;
    } else if rt.lockout_until == 0 || now >= rt.lockout_until {
        next.lockout_remaining_secs = 0;
    }
    if persist(&next).is_err() {
        return (
            500,
            json!({"ok": false, "error": "Cannot save DevUI lock settings"}),
        );
    }
    rt.cfg = next;
    if disabled {
        rt.locked = false;
        rt.failed_attempts = 0;
        rt.lockout_until = 0;
    } else if turned_on || pin_changed {
        rt.locked = true;
        rt.failed_attempts = 0;
        rt.lockout_until = 0;
    }
    (200, json!({"ok": true, "data": rt.view(now_secs())}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateBody {
    action: String,
}

fn apply_state_in(
    rt: &mut Runtime,
    body: &[u8],
    now: u64,
    save: impl FnOnce(&Stored) -> std::io::Result<()>,
) -> (u16, Value) {
    let Ok(req) = serde_json::from_slice::<StateBody>(body) else {
        return (400, json!({"ok": false, "error": "Invalid lock action"}));
    };
    match req.action.as_str() {
        "lock" => {
            if !rt.cfg.enabled || !rt.cfg.has_pin() {
                return (
                    400,
                    json!({"ok": false, "error": "Enable DevUI PIN lock before locking"}),
                );
            }
            rt.locked = true;
            (200, json!({"ok": true, "data": rt.view(now)}))
        }
        "unlock" => {
            let mut next_cfg = rt.cfg.clone();
            next_cfg.failed_attempts = 0;
            next_cfg.lockout_remaining_secs = 0;
            if (rt.cfg.failed_attempts > 0 || rt.cfg.lockout_remaining_secs > 0)
                && save(&next_cfg).is_err()
            {
                return (
                    500,
                    json!({"ok": false, "error": "Cannot save DevUI lock settings"}),
                );
            }
            rt.cfg = next_cfg;
            rt.locked = false;
            rt.failed_attempts = 0;
            rt.lockout_until = 0;
            (200, json!({"ok": true, "data": rt.view(now)}))
        }
        _ => (
            400,
            json!({"ok": false, "error": "Unsupported lock action"}),
        ),
    }
}

pub fn set_state(body: &[u8]) -> (u16, Value) {
    let mut rt = state().lock().unwrap_or_else(|e| e.into_inner());
    apply_state_in(&mut rt, body, now_secs(), persist)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_validation_and_redaction() {
        assert!(valid_pin_digits("0429"));
        for bad in ["", "123", "12345", "12a4", "12 4", "１２３４"] {
            assert!(!valid_pin_digits(bad), "{bad}");
        }
        let cfg = prepare_update(
            &Stored::default(),
            br#"{"expected_revision":1,"enabled":true,"pin":"2580","timeout_seconds":60,"hide_sensitive":true}"#,
        )
        .unwrap();
        assert_eq!(cfg.revision, 2);
        assert!(cfg.enabled && cfg.has_pin());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("2580") && !dbg.contains(cfg.pin_hash.as_deref().unwrap()));
        let rt = Runtime::new(cfg);
        let view = rt.view(MONO_BASE_SECS + 10);
        let serialized = view.to_string();
        assert!(!serialized.contains("pin_hash") && !serialized.contains("pin_salt"));
        assert_eq!(view["enabled"], true);
        assert_eq!(view["has_pin"], true);
        assert_eq!(view["locked"], true);
        assert_eq!(view["timeout_seconds"], 60);
    }

    #[test]
    fn cannot_enable_without_pin_and_rejects_stale_revision() {
        let err = prepare_update(
            &Stored::default(),
            br#"{"expected_revision":1,"enabled":true}"#,
        )
        .unwrap_err();
        assert_eq!(err.0, 400);
        let err = prepare_update(
            &Stored::default(),
            br#"{"expected_revision":99,"enabled":false}"#,
        )
        .unwrap_err();
        assert_eq!(err.0, 409);
        let err = prepare_update(
            &Stored::default(),
            br#"{"expected_revision":1,"timeout_seconds":10}"#,
        )
        .unwrap_err();
        assert_eq!(err.0, 400);
    }

    #[test]
    fn verify_backoff_and_web_unlock() {
        let cfg = prepare_update(
            &Stored::default(),
            br#"{"expected_revision":1,"enabled":true,"pin":"1357","timeout_seconds":120}"#,
        )
        .unwrap();
        let mut rt = Runtime::new(cfg);
        let t0 = MONO_BASE_SECS + 500;
        assert!(rt.locked);

        // 4 wrong attempts leave decreasing remaining counts.
        for attempt in 1..=4u32 {
            assert_eq!(
                verify_in(&mut rt, "0000", t0 + u64::from(attempt)),
                Err(VerifyError::Wrong {
                    remaining: MAX_ATTEMPTS - attempt
                })
            );
            assert!(rt.locked);
        }
        // 5th wrong attempt triggers 5-minute lockout.
        assert_eq!(
            verify_in(&mut rt, "0000", t0 + 5),
            Err(VerifyError::LockedOut {
                remaining_secs: LOCKOUT_BASE_SECS
            })
        );
        // Even the correct PIN is refused during lockout.
        assert_eq!(
            verify_in(&mut rt, "1357", t0 + 105),
            Err(VerifyError::LockedOut {
                remaining_secs: 200
            })
        );
        assert_eq!(rt.ipc_record(t0 + 105), "p\t1\t1\t120\t1\t5\t200\t2\n");

        // Authenticated web unlock immediately clears lockout, persists cleared counters, & unlocks.
        let mut persisted: Option<(u32, u64)> = None;
        let (code, v) = apply_state_in(&mut rt, br#"{"action":"unlock"}"#, t0 + 110, |cfg| {
            persisted = Some((cfg.failed_attempts, cfg.lockout_remaining_secs));
            Ok(())
        });
        assert_eq!(code, 200);
        assert_eq!(persisted, Some((0, 0)));
        assert_eq!(v["data"]["locked"], false);
        assert_eq!(v["data"]["lockout_remaining_secs"], 0);
        assert_eq!(rt.ipc_record(t0 + 110), "p\t1\t0\t120\t1\t0\t0\t2\n");

        // Web lock immediately re-locks; correct PIN unlocks cleanly.
        let (code, v) = apply_state_in(&mut rt, br#"{"action":"lock"}"#, t0 + 120, |_| Ok(()));
        assert_eq!(code, 200);
        assert_eq!(v["data"]["locked"], true);
        assert_eq!(verify_in(&mut rt, "1357", t0 + 125), Ok(()));
        assert!(!rt.locked);
        assert_eq!(rt.failed_attempts, 0);

        // Lockout expiring passively must retire and persist lockout_remaining_secs=0 once on observation.
        rt.locked = true;
        rt.lockout_until = t0 + 500;
        rt.cfg.lockout_remaining_secs = LOCKOUT_BASE_SECS;
        let mut saves = 0usize;
        rt.retire_expired_lockout(t0 + 499, |_| {
            saves += 1;
            Ok(())
        });
        assert_eq!(saves, 0);
        rt.retire_expired_lockout(t0 + 500, |cfg| {
            assert_eq!(cfg.lockout_remaining_secs, 0);
            saves += 1;
            Ok(())
        });
        assert_eq!(saves, 1);
        rt.retire_expired_lockout(t0 + 505, |_| {
            saves += 1;
            Ok(())
        });
        assert_eq!(saves, 1, "subsequent reads must not re-persist");
    }
}
