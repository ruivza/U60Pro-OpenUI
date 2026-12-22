use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::util::MutexExt;

const SALT_PATH: &str = "/data/.zte-agent-salt";
const TOKEN_TTL_SECS: u64 = 3600;
const MAX_TOKENS: usize = 10;
const HASH_ITERATIONS: u32 = 10_000;
const MAX_LOGIN_ATTEMPTS: u32 = 5;
const LOGIN_LOCKOUT_SECS: u64 = 30;
const PIN_GLOBAL_KEY: &str = "__pin_global__";
const MAX_PIN_LOCKOUT_SECS: u64 = 900;
/// Forget a client's failure history after this long without a failed attempt,
/// so the map can't accumulate one row per IP that ever mistyped a password.
const LOGIN_ATTEMPT_TTL_SECS: u64 = 3600;
/// Arbitrary non-zero monotonic origin so test subtractions (`now - 1`) never underflow.
const MONO_BASE_SECS: u64 = 1_000_000;

pub struct AuthState {
    password_hash: Mutex<Option<String>>,
    pin_hash: Mutex<Option<String>>,
    salt: Mutex<Vec<u8>>,
    tokens: Mutex<Vec<Token>>,
    failed_logins: Mutex<HashMap<String, LoginAttempt>>,
}

struct Token {
    value: String,
    expires: u64,
}

struct LoginAttempt {
    count: u32,
    locked_until: u64,
    last_attempt: u64,
}

impl AuthState {
    pub fn new() -> Self {
        let salt = load_or_create_salt();
        Self {
            password_hash: Mutex::new(None),
            pin_hash: Mutex::new(None),
            salt: Mutex::new(salt),
            tokens: Mutex::new(Vec::new()),
            failed_logins: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_password(&self, password: &str) {
        if password.is_empty() {
            eprintln!("[WARN] refusing empty password; authentication remains unconfigured");
            return;
        }
        let salt = self.salt.safe_lock();
        let hash = iterated_hash(&salt, password);
        *self.password_hash.safe_lock() = Some(hash);
    }

    pub fn set_pin(&self, pin: &str) -> Result<(), String> {
        validate_pin(pin)?;
        let salt = self.salt.safe_lock();
        let hash = iterated_hash(&salt, pin);
        *self.pin_hash.safe_lock() = Some(hash);
        Ok(())
    }

    pub fn has_pin(&self) -> bool {
        self.pin_hash.safe_lock().is_some()
    }

    pub fn has_password(&self) -> bool {
        self.password_hash.safe_lock().is_some()
    }

    pub fn login_password(&self, password: &str, client_ip: &str) -> LoginResult {
        self.login_against(password, &self.password_hash, client_ip)
    }

    pub fn login_pin(&self, pin: &str, client_ip: &str) -> LoginResult {
        let now = epoch_secs();
        if let Some(retry_after_secs) = self.check_locked(PIN_GLOBAL_KEY, now) {
            return LoginResult::Locked { retry_after_secs };
        }
        if validate_pin(pin).is_err() {
            self.record_failed_login(client_ip, now);
            self.record_failed_pin(now);
            return LoginResult::Invalid;
        }
        let res = self.login_against(pin, &self.pin_hash, client_ip);
        match res {
            LoginResult::Ok { .. } => {
                self.failed_logins.safe_lock().remove(PIN_GLOBAL_KEY);
            }
            LoginResult::Invalid => {
                self.record_failed_pin(now);
            }
            LoginResult::Locked { .. } => {}
        }
        res
    }

    fn check_locked(&self, key: &str, now: u64) -> Option<u64> {
        let mut attempts = self.failed_logins.safe_lock();
        if let Some(attempt) = attempts.get_mut(key) {
            if now < attempt.locked_until {
                return Some(attempt.locked_until - now);
            }
            // Expired quiet history past TTL is forgotten completely; otherwise keep
            // accumulated count across back-to-back lockouts so exponential backoff
            // escalates (`30s -> 60s -> 120s -> ... -> 900s`) until a valid PIN or TTL expiry.
            if now.saturating_sub(attempt.last_attempt) >= LOGIN_ATTEMPT_TTL_SECS {
                attempts.remove(key);
            }
        }
        None
    }

    fn record_failed_pin(&self, now: u64) {
        let mut attempts = self.failed_logins.safe_lock();
        if attempts.get(PIN_GLOBAL_KEY).is_some_and(|a| {
            now >= a.locked_until && now.saturating_sub(a.last_attempt) >= LOGIN_ATTEMPT_TTL_SECS
        }) {
            attempts.remove(PIN_GLOBAL_KEY);
        }
        let entry = attempts
            .entry(PIN_GLOBAL_KEY.to_string())
            .or_insert(LoginAttempt {
                count: 0,
                locked_until: 0,
                last_attempt: now,
            });
        entry.count = entry.count.saturating_add(1);
        entry.last_attempt = now;
        // Arm a lockout on every multiple of MAX_LOGIN_ATTEMPTS (5, 10, 15, ...),
        // doubling the lockout duration on each consecutive lockout tier up to MAX_PIN_LOCKOUT_SECS.
        if entry.count >= MAX_LOGIN_ATTEMPTS && entry.count.is_multiple_of(MAX_LOGIN_ATTEMPTS) {
            let tier = ((entry.count / MAX_LOGIN_ATTEMPTS) - 1).min(5);
            let backoff =
                (LOGIN_LOCKOUT_SECS.saturating_mul(1u64 << tier)).min(MAX_PIN_LOCKOUT_SECS);
            entry.locked_until = now + backoff;
        }
    }

    fn login_against(
        &self,
        credential: &str,
        stored_hash: &Mutex<Option<String>>,
        client_ip: &str,
    ) -> LoginResult {
        let now = epoch_secs();

        {
            let mut attempts = self.failed_logins.safe_lock();
            if let Some(attempt) = attempts.get(client_ip) {
                if attempt.count >= MAX_LOGIN_ATTEMPTS {
                    if now < attempt.locked_until {
                        return LoginResult::Locked {
                            retry_after_secs: attempt.locked_until - now,
                        };
                    }
                    // Lockout expired — clear the counter and let this attempt run.
                    // Only clear here: clearing on every unlocked attempt (as this
                    // used to) reset `count` to 1 each time, so the threshold was
                    // never reached and the lockout never armed.
                    attempts.remove(client_ip);
                }
            }
        }

        let salt = self.salt.safe_lock();
        let hash = iterated_hash(&salt, credential);
        let stored = stored_hash.safe_lock();
        let matched = stored
            .as_deref()
            .is_some_and(|s| ct_eq(s.as_bytes(), hash.as_bytes()));
        if !matched {
            drop(stored);
            drop(salt);
            self.record_failed_login(client_ip, now);
            return LoginResult::Invalid;
        }
        drop(stored);
        drop(salt);

        {
            let mut attempts = self.failed_logins.safe_lock();
            attempts.remove(client_ip);
        }

        let mut random_bytes = [0u8; 16];
        read_urandom(&mut random_bytes);

        let token_bytes = {
            let mut hasher = Sha256::new();
            hasher.update(random_bytes);
            hasher.update(hash.as_bytes());
            hasher.update(now.to_le_bytes());
            let digest = hasher.finalize();
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&digest[..16]);
            arr
        };
        let token = hex_encode(&token_bytes);

        let mut tokens = self.tokens.safe_lock();
        tokens.retain(|t| t.expires > now);
        if tokens.len() >= MAX_TOKENS {
            tokens.remove(0);
        }
        tokens.push(Token {
            value: token.clone(),
            expires: now + TOKEN_TTL_SECS,
        });

        LoginResult::Ok { token }
    }

    fn record_failed_login(&self, client_ip: &str, now: u64) {
        let mut attempts = self.failed_logins.safe_lock();
        attempts.retain(|_, a| {
            now < a.locked_until || now.saturating_sub(a.last_attempt) < LOGIN_ATTEMPT_TTL_SECS
        });
        let entry = attempts
            .entry(client_ip.to_string())
            .or_insert(LoginAttempt {
                count: 0,
                locked_until: 0,
                last_attempt: now,
            });
        entry.count += 1;
        entry.last_attempt = now;
        if entry.count >= MAX_LOGIN_ATTEMPTS {
            entry.locked_until = now + LOGIN_LOCKOUT_SECS;
        }
    }

    /// Validate a bearer token, sliding its expiry forward on success. Without
    /// the slide a dashboard left open is logged out mid-poll on the hour.
    pub fn validate(&self, token: &str) -> bool {
        let now = epoch_secs();
        let mut tokens = self.tokens.safe_lock();
        tokens.retain(|t| t.expires > now);
        match tokens
            .iter_mut()
            .find(|t| ct_eq(t.value.as_bytes(), token.as_bytes()))
        {
            Some(t) => {
                t.expires = now + TOKEN_TTL_SECS;
                true
            }
            None => false,
        }
    }
}

pub enum LoginResult {
    Ok { token: String },
    Invalid,
    Locked { retry_after_secs: u64 },
}

fn validate_pin(pin: &str) -> Result<(), String> {
    if pin.len() != 6 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err("PIN must be exactly 6 digits".into());
    }
    Ok(())
}

fn iterated_hash(salt: &[u8], password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(password.as_bytes());
    let mut digest = hasher.finalize();
    for _ in 1..HASH_ITERATIONS {
        let mut hasher = Sha256::new();
        hasher.update(salt);
        hasher.update(digest);
        digest = hasher.finalize();
    }
    hex_encode(&digest)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn load_or_create_salt() -> Vec<u8> {
    if let Ok(salt_hex) = fs::read_to_string(SALT_PATH) {
        if let Ok(salt) = hex_decode(salt_hex.trim()) {
            if salt.len() >= 16 {
                return salt;
            }
        }
    }
    let mut salt = vec![0u8; 32];
    read_urandom(&mut salt);
    let _ = crate::storage::atomic_write(
        std::path::Path::new(SALT_PATH),
        hex_encode(&salt).as_bytes(),
    );
    salt
}

fn read_urandom(buf: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    // Fallback to kernel getrandom(2) if /dev/urandom is unavailable (e.g. FD exhaustion).
    let mut filled = 0;
    while filled < buf.len() {
        let n = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                buf[filled..].as_mut_ptr(),
                buf.len() - filled,
                0 as libc::c_uint,
            )
        };
        if n > 0 {
            filled += n as usize;
        } else {
            panic!("failed to obtain cryptographic randomness from /dev/urandom and getrandom");
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) {
        return Err(());
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

/// Monotonic `CLOCK_BOOTTIME` seconds (counts through kernel suspend too) so wall-clock
/// jumps (`clock_sync` / NITZ / firmware +8 h steps) cannot extend lockouts or expire tokens.
fn epoch_secs() -> u64 {
    MONO_BASE_SECS + crate::clock_sync::boot_seconds()
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: &str = "192.168.0.42";

    fn authed() -> AuthState {
        let auth = AuthState::new();
        auth.set_password("correct-horse");
        auth
    }

    fn token_of(result: LoginResult) -> String {
        match result {
            LoginResult::Ok { token } => token,
            LoginResult::Invalid => panic!("expected success, got Invalid"),
            LoginResult::Locked { .. } => panic!("expected success, got Locked"),
        }
    }

    #[test]
    fn lockout_arms_after_max_attempts() {
        let auth = authed();
        for i in 0..MAX_LOGIN_ATTEMPTS {
            assert!(
                matches!(auth.login_password("wrong", IP), LoginResult::Invalid),
                "attempt {i} should be Invalid, not locked yet"
            );
        }
        // Armed: even the correct password is refused while locked out.
        assert!(matches!(
            auth.login_password("correct-horse", IP),
            LoginResult::Locked { .. }
        ));
    }

    #[test]
    fn lockout_is_scoped_to_the_client_ip() {
        let auth = authed();
        for _ in 0..MAX_LOGIN_ATTEMPTS {
            let _ = auth.login_password("wrong", IP);
        }
        assert!(matches!(
            auth.login_password("wrong", IP),
            LoginResult::Locked { .. }
        ));
        // A different client is unaffected.
        let _ = token_of(auth.login_password("correct-horse", "192.168.0.99"));
    }

    #[test]
    fn successful_login_clears_failure_count() {
        let auth = authed();
        for _ in 0..MAX_LOGIN_ATTEMPTS - 1 {
            let _ = auth.login_password("wrong", IP);
        }
        let _ = token_of(auth.login_password("correct-horse", IP));

        // Counter reset, so we get a fresh full budget of attempts.
        for i in 0..MAX_LOGIN_ATTEMPTS {
            assert!(
                matches!(auth.login_password("wrong", IP), LoginResult::Invalid),
                "attempt {i} after reset should be Invalid"
            );
        }
    }

    #[test]
    fn validate_slides_token_expiry() {
        let auth = authed();
        let token = token_of(auth.login_password("correct-horse", IP));

        // Age the token to one second short of expiry.
        {
            let mut tokens = auth.tokens.safe_lock();
            tokens[0].expires = epoch_secs() + 1;
        }

        assert!(auth.validate(&token));
        let expires = auth.tokens.safe_lock()[0].expires;
        assert!(
            expires >= epoch_secs() + TOKEN_TTL_SECS - 2,
            "validate() should push expiry back out to the full TTL"
        );
    }

    #[test]
    fn validate_rejects_expired_and_unknown_tokens() {
        let auth = authed();
        let token = token_of(auth.login_password("correct-horse", IP));
        assert!(!auth.validate("not-a-real-token"));

        auth.tokens.safe_lock()[0].expires = epoch_secs() - 1;
        assert!(!auth.validate(&token));
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    #[test]
    fn audit_fix_m02_empty_password_stays_unconfigured() {
        let auth = AuthState::new();
        auth.set_password("");
        assert!(!auth.has_password());
        assert!(matches!(
            auth.login_password("", "127.0.0.1"),
            LoginResult::Invalid
        ));
    }

    #[test]
    fn audit_fix_m04_pin_global_lockout_across_rotating_ips() {
        let auth = AuthState::new();
        auth.set_password("strong-pass");
        auth.set_pin("123456").unwrap();
        for i in 0..MAX_LOGIN_ATTEMPTS {
            let ip = format!("192.168.0.{}", 10 + i);
            assert!(matches!(
                auth.login_pin("000000", &ip),
                LoginResult::Invalid
            ));
        }
        // Even a fresh client IP (or spoofed UA) is globally locked out on PIN.
        assert!(matches!(
            auth.login_pin("123456", "192.168.0.200"),
            LoginResult::Locked { .. }
        ));
    }

    #[test]
    fn audit_fix_v2_m04_pin_backoff_escalates_and_expires_after_ttl() {
        let auth = AuthState::new();
        auth.set_password("strong-pass");
        auth.set_pin("123456").unwrap();

        // Tier 1: 5 failures -> 30s lockout
        for i in 0..MAX_LOGIN_ATTEMPTS {
            let ip = format!("10.0.1.{i}");
            assert!(matches!(
                auth.login_pin("000000", &ip),
                LoginResult::Invalid
            ));
        }
        match auth.login_pin("123456", "10.0.9.1") {
            LoginResult::Locked { retry_after_secs } => {
                assert!((28..=LOGIN_LOCKOUT_SECS).contains(&retry_after_secs));
            }
            _ => panic!("expected tier-1 30s lockout"),
        }

        // Simulate first 30s lockout expiring (while still within 1h TTL)
        let now = epoch_secs();
        auth.failed_logins
            .safe_lock()
            .get_mut(PIN_GLOBAL_KEY)
            .unwrap()
            .locked_until = now - 1;

        // Tier 2: next 5 failures -> escalated 60s lockout!
        for i in 0..MAX_LOGIN_ATTEMPTS {
            let ip = format!("10.0.2.{i}");
            assert!(matches!(
                auth.login_pin("000000", &ip),
                LoginResult::Invalid
            ));
        }
        match auth.login_pin("123456", "10.0.9.2") {
            LoginResult::Locked { retry_after_secs } => {
                assert!(
                    retry_after_secs > LOGIN_LOCKOUT_SECS
                        && retry_after_secs <= LOGIN_LOCKOUT_SECS * 2,
                    "expected escalated ~60s backoff, got {retry_after_secs}s"
                );
            }
            _ => panic!("expected tier-2 60s lockout"),
        }

        // Simulate quiet period exceeding LOGIN_ATTEMPT_TTL_SECS -> history cleared, valid PIN succeeds
        {
            let mut map = auth.failed_logins.safe_lock();
            let entry = map.get_mut(PIN_GLOBAL_KEY).unwrap();
            entry.locked_until = now - 1;
            entry.last_attempt = now - LOGIN_ATTEMPT_TTL_SECS - 5;
        }
        assert!(matches!(
            auth.login_pin("123456", "10.0.9.3"),
            LoginResult::Ok { .. }
        ));
    }
}
