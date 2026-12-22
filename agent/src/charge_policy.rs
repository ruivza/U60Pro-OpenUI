use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::MutexExt;
use crate::{storage, ubus};

const STORAGE_PATH: &str = "/data/local/tmp/charge_limit.json";
const POLL_ACTIVE_SECS: u64 = 60;
const POLL_IDLE_SECS: u64 = 300;
const DIRECT_FLOOR_MIN: u8 = 10;
const DIRECT_FLOOR_MAX: u8 = 50;
const DIRECT_FLOOR_RESUME_DELTA: u8 = 5;
const WRITE_ECHO_DEBOUNCE: Duration = Duration::from_secs(5);

fn default_limit() -> u8 {
    80
}
fn default_hysteresis() -> u8 {
    3
}
fn default_direct_floor() -> u8 {
    15
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChargeMode {
    Normal,
    Limit,
    Direct,
}

impl ChargeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Limit => "limit",
            Self::Direct => "direct",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    mode: Option<ChargeMode>,
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_limit")]
    limit: u8,
    #[serde(default = "default_hysteresis")]
    hysteresis: u8,
    #[serde(default = "default_direct_floor")]
    direct_floor: u8,
}

impl Persisted {
    fn effective_mode(&self) -> ChargeMode {
        self.mode.unwrap_or(if self.enabled {
            ChargeMode::Limit
        } else {
            ChargeMode::Normal
        })
    }

    fn valid(&self) -> bool {
        (50..=100).contains(&self.limit)
            && (1..=20).contains(&self.hysteresis)
            && (DIRECT_FLOOR_MIN..=DIRECT_FLOOR_MAX).contains(&self.direct_floor)
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChargeUpdate {
    pub mode: Option<ChargeMode>,
    pub charging_stopped: Option<bool>,
    pub charge_limit_enabled: Option<bool>,
    pub charge_limit: Option<u8>,
    pub hysteresis: Option<u8>,
    pub direct_floor: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChargeError {
    Validation(String),
    Hardware(String),
}

impl ChargeError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Validation(_) => 400,
            Self::Hardware(_) => 503,
        }
    }
    pub fn message(&self) -> &str {
        match self {
            Self::Validation(m) | Self::Hardware(m) => m,
        }
    }
}

struct LimitState {
    policy: Persisted,
    /// `None` = automatic mode enforcement; `Some(true)` = manual pause charging;
    /// `Some(false)` = manual resume charging (held until unplug or next policy change).
    manual_override: Option<bool>,
    /// One-shot boot self-heal flag so `Normal` mode heals any orphaned hardware stop once
    /// after startup without periodically overriding stock firmware thermal pauses.
    boot_heal_pending: bool,
    /// Monotonic timestamp of the last hardware `set_stopped` write, used to suppress
    /// self-generated `BSP_CHARGER_EVENT` (`charger_connect=1`) echoes.
    last_write_at: Option<Instant>,
    last_error: Option<String>,
}

#[derive(Clone, Copy)]
struct Snapshot {
    stopped: bool,
    capacity: u8,
    /// Authoritative plugged-in signal (`charger_connect == 1` from `zwrt_bsp.charger list`).
    /// Never derived solely from `battery/status == "Discharging"`, because ZTE/Qualcomm
    /// `qti_battery_charger` reports `Discharging` while `direct_power_supply_mode == "enable"`
    /// even with the USB-C charger plugged in.
    charger_connected: bool,
    otg_powerbank: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChargerHardwareState {
    pub stopped: bool,
    pub charger_connected: Option<bool>,
    pub otg_powerbank: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyView {
    pub mode: ChargeMode,
    pub limit_enabled: bool,
    pub limit: u8,
    pub hysteresis: u8,
    pub direct_floor: u8,
    pub manual_override: bool,
    pub manual_override_state: Option<bool>,
}

trait Charger: Send + Sync {
    fn snapshot(&self) -> Result<Snapshot, String>;
    fn set_stopped(&self, stopped: bool) -> Result<(), String>;
    fn persist(&self, policy: &Persisted) -> Result<(), String>;
}
struct Hardware;

/// Last charger switch state read from the firmware: 0 unknown, 1 allowed, 2 stopped.
static LAST_STOPPED: AtomicU8 = AtomicU8::new(0);
/// Last charger plug state read from `zwrt_bsp.charger list`: 0 unknown, 1 unplugged, 2 plugged.
static LAST_CHARGER_CONNECTED: AtomicU8 = AtomicU8::new(0);

/// Whether charging was stopped at the last read, without another ubus call.
pub fn charging_stopped() -> Option<bool> {
    match LAST_STOPPED.load(Ordering::Relaxed) {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

/// Whether external USB power was connected at the last firmware read, without another ubus call.
pub fn charger_connected() -> Option<bool> {
    match LAST_CHARGER_CONNECTED.load(Ordering::Relaxed) {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

fn parse_bool_flag(v: &Value, key: &str) -> Option<bool> {
    let field = &v[key];
    if field.is_null() {
        return None;
    }
    match field {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_u64().map(|x| x != 0),
        Value::String(s) => match s.trim() {
            "1" | "true" | "enable" => Some(true),
            "0" | "false" | "disable" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn parse_charger_list_value(value: &Value) -> Result<ChargerHardwareState, String> {
    let stopped = match value["direct_power_supply_mode"].as_str() {
        Some("enable") => true, // Firmware semantics are inverted.
        Some("disable") => false,
        _ => return Err("charger control state is unavailable".into()),
    };
    let charger_connected = parse_bool_flag(value, "charger_connect");
    let otg_powerbank = parse_bool_flag(value, "otg_powerbank_state").unwrap_or(false);
    Ok(ChargerHardwareState {
        stopped,
        charger_connected,
        otg_powerbank,
    })
}

/// Reads `direct_power_supply_mode`, `charger_connect`, and `otg_powerbank_state` from
/// `zwrt_bsp.charger list` in a single ubus call (note: `zwrt_bsp.powerbank` only exposes
/// `set`/`get`, never `list`).
pub fn charger_hardware_state() -> Result<ChargerHardwareState, String> {
    let value = ubus::call("zwrt_bsp.charger", "list", Some("{}"))?;
    let hw = parse_charger_list_value(&value)?;
    LAST_STOPPED.store(if hw.stopped { 2 } else { 1 }, Ordering::Relaxed);
    if let Some(connected) = hw.charger_connected {
        LAST_CHARGER_CONNECTED.store(if connected { 2 } else { 1 }, Ordering::Relaxed);
    }
    Ok(hw)
}

pub fn stopped_state() -> Result<bool, String> {
    charger_hardware_state().map(|hw| hw.stopped)
}
impl Charger for Hardware {
    fn snapshot(&self) -> Result<Snapshot, String> {
        let capacity = fs::read_to_string("/sys/class/power_supply/battery/capacity")
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .filter(|v| *v <= 100)
            .ok_or("battery capacity sensor is unavailable")?;
        let hw = charger_hardware_state()?;
        let charger_connected = match hw.charger_connected {
            Some(c) => c,
            None => {
                // Fallback only if a firmware omits `charger_connect`: preserve `v1.2.12`'s
                // guard (`!discharging || stopped`) so direct-power "Discharging" never oscillates.
                let discharging = fs::read_to_string("/sys/class/power_supply/battery/status")
                    .map(|s| s.trim() == "Discharging")
                    .unwrap_or(false);
                !discharging || hw.stopped
            }
        };
        Ok(Snapshot {
            stopped: hw.stopped,
            capacity,
            charger_connected,
            otg_powerbank: hw.otg_powerbank,
        })
    }
    fn set_stopped(&self, stopped: bool) -> Result<(), String> {
        let mode = if stopped { "enable" } else { "disable" };
        ubus::call(
            "zwrt_bsp.charger",
            "set",
            Some(&format!(r#"{{"direct_power_supply_mode":"{mode}"}}"#)),
        )?;
        for _ in 0..3 {
            if stopped_state()? == stopped {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("charger did not confirm the requested state".into())
    }
    fn persist(&self, policy: &Persisted) -> Result<(), String> {
        let bytes = serde_json::to_vec(policy).map_err(|e| e.to_string())?;
        storage::atomic_write(Path::new(STORAGE_PATH), &bytes)
            .map_err(|e| format!("saving charge policy: {e}"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WakeReason {
    Periodic,
    Update,
    ChargerEvent { unplugged: bool },
}

pub struct ChargeLimitEnforcer {
    // All manual/configuration/enforcement changes use this one lock, including
    // hardware reads, writes and persistence. A tick cannot apply an old policy
    // after the user has disabled it.
    inner: Mutex<LimitState>,
    hardware: Box<dyn Charger>,
    wake_tx: Mutex<Option<mpsc::Sender<WakeReason>>>,
}

fn desired(policy: &Persisted, snapshot: Snapshot) -> bool {
    // Unplugged (`charger_connect == 0`) or OTG reverse-charging: always release hardware
    // direct-power switch (`direct_power_supply_mode = "disable"`) so unplugging cleanly
    // switches to battery and resets firmware state even if BSP_CHARGER_EVENT was missed.
    if !snapshot.charger_connected || snapshot.otg_powerbank {
        return false;
    }
    match policy.effective_mode() {
        ChargeMode::Normal => false,
        ChargeMode::Direct => {
            let resume_at = policy
                .direct_floor
                .saturating_add(DIRECT_FLOOR_RESUME_DELTA)
                .min(100);
            if snapshot.capacity <= policy.direct_floor {
                // Emergency low-SoC recharge floor prevents deep battery drain while plugged.
                false
            } else if snapshot.capacity >= resume_at {
                true
            } else {
                snapshot.stopped
            }
        }
        ChargeMode::Limit => {
            if snapshot.capacity >= policy.limit {
                true
            } else if snapshot.capacity <= policy.limit.saturating_sub(policy.hysteresis) {
                false
            } else {
                snapshot.stopped
            }
        }
    }
}

impl ChargeLimitEnforcer {
    pub fn new() -> Self {
        let default_policy = || Persisted {
            mode: Some(ChargeMode::Normal),
            enabled: false,
            limit: default_limit(),
            hysteresis: default_hysteresis(),
            direct_floor: default_direct_floor(),
        };
        let loaded = fs::read_to_string(STORAGE_PATH);
        let (policy, last_error) = match loaded {
            Ok(text) => match serde_json::from_str::<Persisted>(&text) {
                Ok(mut p) if p.valid() => {
                    let mode = p.effective_mode();
                    p.mode = Some(mode);
                    p.enabled = mode == ChargeMode::Limit;
                    (p, None)
                }
                _ => (
                    default_policy(),
                    Some("invalid saved charge policy; enforcement disabled".into()),
                ),
            },
            Err(e) => (
                default_policy(),
                (e.kind() != std::io::ErrorKind::NotFound)
                    .then(|| format!("reading charge policy: {e}")),
            ),
        };
        Self {
            inner: Mutex::new(LimitState {
                policy,
                manual_override: None,
                boot_heal_pending: true,
                last_write_at: None,
                last_error,
            }),
            hardware: Box::new(Hardware),
            wake_tx: Mutex::new(None),
        }
    }

    fn wake_loop(&self) {
        if let Some(tx) = self.wake_tx.safe_lock().as_ref() {
            let _ = tx.send(WakeReason::Update);
        }
    }

    pub fn start(self: &Arc<Self>, events: mpsc::Receiver<Value>) {
        let (tx, rx) = mpsc::channel::<WakeReason>();
        *self.wake_tx.safe_lock() = Some(tx.clone());
        std::thread::spawn(move || {
            while let Ok(event) = events.recv() {
                let is_unplug = matches!(&event["charger_connect"], Value::Number(n) if n.as_u64() == Some(0))
                    || event["charger_connect"].as_str() == Some("0");
                if tx
                    .send(WakeReason::ChargerEvent {
                        unplugged: is_unplug,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let enforcer = Arc::clone(self);
        std::thread::spawn(move || {
            // Seed the cached switch + plug state even when no limit is enforced.
            let _ = charger_hardware_state();
            let mut reason = WakeReason::Periodic;
            loop {
                enforcer.reconcile_reason(reason);
                let interval = {
                    let state = enforcer.inner.safe_lock();
                    let active_policy = state.policy.effective_mode() != ChargeMode::Normal
                        || state.manual_override.is_some();
                    if active_policy {
                        POLL_ACTIVE_SECS
                    } else {
                        POLL_IDLE_SECS
                    }
                };
                // Always timed, including when unplugged or the event listener is
                // restarting. A missed reconnect/unplug self-heals on the next tick,
                // and `update()` wakes this loop immediately when switching from idle.
                reason = match rx.recv_timeout(Duration::from_secs(interval)) {
                    Ok(r) => r,
                    Err(mpsc::RecvTimeoutError::Timeout) => WakeReason::Periodic,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        std::thread::sleep(Duration::from_secs(interval));
                        WakeReason::Periodic
                    }
                };
            }
        });
    }

    #[cfg(test)]
    fn reconcile(&self, unplugged: bool) {
        self.reconcile_reason(if unplugged {
            WakeReason::ChargerEvent { unplugged: true }
        } else {
            WakeReason::Periodic
        });
    }

    fn reconcile_reason(&self, reason: WakeReason) {
        let mut state = self.inner.safe_lock();
        let unplugged = matches!(reason, WakeReason::ChargerEvent { unplugged: true });
        // Suppress self-generated `BSP_CHARGER_EVENT` (`charger_connect=1`) echoes right after
        // we write `direct_power_supply_mode` so firmware state transitions can never ping-pong.
        if matches!(reason, WakeReason::ChargerEvent { unplugged: false })
            && state
                .last_write_at
                .is_some_and(|at| at.elapsed() < WRITE_ECHO_DEBOUNCE)
        {
            return;
        }
        let mode = state.policy.effective_mode();
        // In steady-state `Normal` mode (after one-shot boot self-heal), leave `zwrt_bsp.charger`
        // untouched so we never fight stock firmware thermal charge pauses.
        if !unplugged
            && mode == ChargeMode::Normal
            && state.manual_override.is_none()
            && !state.boot_heal_pending
        {
            return;
        }
        let result = (|| {
            let snapshot = self.hardware.snapshot()?;
            if unplugged || !snapshot.charger_connected {
                // Genuine cable unplug (`charger_connect == 0`): clear manual override and
                // release direct-power flag even if BSP_CHARGER_EVENT was missed.
                if snapshot.stopped {
                    self.hardware.set_stopped(false)?;
                    state.last_write_at = Some(Instant::now());
                }
                state.manual_override = None;
                state.boot_heal_pending = false;
                return Ok::<_, String>(());
            }
            if snapshot.otg_powerbank {
                if snapshot.stopped {
                    self.hardware.set_stopped(false)?;
                    state.last_write_at = Some(Instant::now());
                }
                state.manual_override = None;
                state.boot_heal_pending = false;
                return Ok(());
            }
            let stopped = match state.manual_override {
                Some(true) if snapshot.capacity <= state.policy.direct_floor => {
                    // Safety floor: even a manual pause yields to emergency recharge so weak
                    // USB-C adapters can never deep-discharge the battery while plugged in.
                    state.manual_override = None;
                    false
                }
                Some(override_stopped) => override_stopped,
                None if mode == ChargeMode::Normal => false,
                None => desired(&state.policy, snapshot),
            };
            if stopped != snapshot.stopped {
                self.hardware.set_stopped(stopped)?;
                state.last_write_at = Some(Instant::now());
            }
            state.boot_heal_pending = false;
            Ok(())
        })();
        state.last_error = result.err();
        if let Some(error) = &state.last_error {
            eprintln!("[charge_policy] {error}");
        }
    }

    pub fn view(&self) -> PolicyView {
        let state = self.inner.safe_lock();
        let mode = state.policy.effective_mode();
        PolicyView {
            mode,
            limit_enabled: mode == ChargeMode::Limit,
            limit: state.policy.limit,
            hysteresis: state.policy.hysteresis,
            direct_floor: state.policy.direct_floor,
            manual_override: state.manual_override.is_some(),
            manual_override_state: state.manual_override,
        }
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner.safe_lock().last_error.clone()
    }

    pub fn update(&self, update: ChargeUpdate) -> Result<(), ChargeError> {
        let mut state = self.inner.safe_lock();
        let policy_changed = update.mode.is_some()
            || update.charge_limit_enabled.is_some()
            || update.charge_limit.is_some()
            || update.hysteresis.is_some()
            || update.direct_floor.is_some();
        if !policy_changed && update.charging_stopped.is_none() {
            return Err(ChargeError::Validation(
                "at least one charge control field is required".into(),
            ));
        }
        let next_mode = if let Some(m) = update.mode {
            m
        } else if let Some(enabled) = update.charge_limit_enabled {
            if enabled {
                ChargeMode::Limit
            } else {
                ChargeMode::Normal
            }
        } else {
            state.policy.effective_mode()
        };
        let policy = Persisted {
            mode: Some(next_mode),
            enabled: next_mode == ChargeMode::Limit,
            limit: update.charge_limit.unwrap_or(state.policy.limit),
            hysteresis: update.hysteresis.unwrap_or(state.policy.hysteresis),
            direct_floor: update.direct_floor.unwrap_or(state.policy.direct_floor),
        };
        if !policy.valid() {
            return Err(ChargeError::Validation(
                "limit must be 50-100, hysteresis 1-20, and direct_floor 10-50".into(),
            ));
        }
        let result = (|| -> Result<(), String> {
            let before = self.hardware.snapshot()?;
            let natural = desired(&policy, before);
            let stopped = match update.charging_stopped {
                Some(explicit) => {
                    before.charger_connected
                        && !before.otg_powerbank
                        && explicit
                        && before.capacity > policy.direct_floor
                }
                None => natural,
            };
            // Always verify an explicit manual command, even if the read already
            // matches. Failed mutations never report a successful configuration.
            if let Err(error) = self.hardware.set_stopped(stopped) {
                let rollback = self.hardware.set_stopped(before.stopped);
                return Err(format!(
                    "{error}; restore previous charging state: {rollback:?}"
                ));
            }
            state.last_write_at = Some(Instant::now());
            if policy_changed {
                if let Err(error) = self.hardware.persist(&policy) {
                    let hardware_restore = self.hardware.set_stopped(before.stopped);
                    let storage_restore = self.hardware.persist(&state.policy);
                    return Err(format!("{error}; restore charger: {hardware_restore:?}; restore policy: {storage_restore:?}"));
                }
            }
            state.policy = policy;
            state.boot_heal_pending = false;
            state.manual_override = match update.charging_stopped {
                Some(explicit) => {
                    if !before.charger_connected
                        || before.otg_powerbank
                        || (explicit && before.capacity <= state.policy.direct_floor)
                        || (state.policy.effective_mode() == ChargeMode::Normal && !explicit)
                    {
                        None
                    } else {
                        Some(explicit)
                    }
                }
                None if policy_changed => None,
                None => state.manual_override,
            };
            Ok(())
        })();
        state.last_error = result.as_ref().err().cloned();
        drop(state);
        if result.is_ok() {
            self.wake_loop();
        }
        result.map_err(ChargeError::Hardware)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake {
        snapshot: Arc<Mutex<Snapshot>>,
        writes: Arc<Mutex<Vec<bool>>>,
        fail_write: bool,
        fail_save: bool,
    }
    impl Charger for Fake {
        fn snapshot(&self) -> Result<Snapshot, String> {
            Ok(*self.snapshot.lock().unwrap())
        }
        fn set_stopped(&self, value: bool) -> Result<(), String> {
            if self.fail_write {
                return Err("hardware failure".into());
            }
            self.writes.lock().unwrap().push(value);
            self.snapshot.lock().unwrap().stopped = value;
            Ok(())
        }
        fn persist(&self, _: &Persisted) -> Result<(), String> {
            if self.fail_save {
                Err("storage full".into())
            } else {
                Ok(())
            }
        }
    }
    type Fixture = (
        ChargeLimitEnforcer,
        Arc<Mutex<Snapshot>>,
        Arc<Mutex<Vec<bool>>>,
    );
    fn fixture(fail_write: bool, fail_save: bool) -> Fixture {
        let snapshot = Arc::new(Mutex::new(Snapshot {
            capacity: 90,
            stopped: false,
            charger_connected: true,
            otg_powerbank: false,
        }));
        let writes: Arc<Mutex<Vec<bool>>> = Arc::default();
        let hardware = Fake {
            snapshot: snapshot.clone(),
            writes: writes.clone(),
            fail_write,
            fail_save,
        };
        (
            ChargeLimitEnforcer {
                inner: Mutex::new(LimitState {
                    policy: Persisted {
                        mode: Some(ChargeMode::Limit),
                        enabled: true,
                        limit: 80,
                        hysteresis: 5,
                        direct_floor: 15,
                    },
                    manual_override: None,
                    boot_heal_pending: false,
                    last_write_at: None,
                    last_error: None,
                }),
                hardware: Box::new(hardware),
                wake_tx: Mutex::new(None),
            },
            snapshot,
            writes,
        )
    }
    #[test]
    fn dropped_reconnect_is_repaired_by_next_periodic_tick() {
        let (enforcer, snapshot, _) = fixture(false, false);
        enforcer.reconcile(false);
        assert!(snapshot.lock().unwrap().stopped);
        enforcer.reconcile(true);
        assert!(!snapshot.lock().unwrap().stopped);
        enforcer.reconcile(false); // No reconnect event was received.
        assert!(snapshot.lock().unwrap().stopped);
    }
    #[test]
    fn persistence_failure_restores_hardware_and_keeps_previous_policy() {
        let (enforcer, snapshot, _) = fixture(false, true);
        assert!(enforcer
            .update(ChargeUpdate {
                charge_limit: Some(70),
                ..Default::default()
            })
            .is_err());
        assert!(!snapshot.lock().unwrap().stopped);
        assert_eq!(enforcer.view().limit, 80);
        assert!(enforcer.last_error().unwrap().contains("storage full"));
    }
    #[test]
    fn hardware_failure_does_not_claim_policy_was_disabled() {
        let (enforcer, _, _) = fixture(true, false);
        assert!(enforcer
            .update(ChargeUpdate {
                charge_limit_enabled: Some(false),
                ..Default::default()
            })
            .is_err());
        assert!(enforcer.view().limit_enabled);
    }
    #[test]
    fn direct_power_mode_manual_resume_and_unplug_self_heal() {
        let (enforcer, snapshot, writes) = fixture(false, false);
        // C25(a): Manual "Resume charging" (`charging_stopped: Some(false)`) must persist across
        // periodic ticks instead of being re-stopped 60 s later!
        enforcer.reconcile(false);
        assert!(snapshot.lock().unwrap().stopped);
        enforcer
            .update(ChargeUpdate {
                charging_stopped: Some(false),
                ..Default::default()
            })
            .unwrap();
        assert!(!snapshot.lock().unwrap().stopped);
        assert_eq!(enforcer.view().manual_override_state, Some(false));
        enforcer.reconcile(false);
        assert!(!snapshot.lock().unwrap().stopped);

        // Pure Direct-Power mode: holds current SoC (55%) without charging, charges below floor (15%).
        snapshot.lock().unwrap().capacity = 55;
        enforcer
            .update(ChargeUpdate {
                mode: Some(ChargeMode::Direct),
                ..Default::default()
            })
            .unwrap();
        assert!(snapshot.lock().unwrap().stopped);
        assert_eq!(enforcer.view().mode, ChargeMode::Direct);

        // Repeated ticks + BSP_CHARGER_EVENT echoes while `charger_connected == true` MUST
        // produce zero PMIC toggles (regression guard for v1.2.13 real-hardware oscillation).
        let before_writes = writes.lock().unwrap().len();
        for _ in 0..5 {
            enforcer.reconcile(false);
            enforcer.reconcile_reason(WakeReason::ChargerEvent { unplugged: false });
        }
        assert_eq!(writes.lock().unwrap().len(), before_writes);
        assert!(snapshot.lock().unwrap().stopped);

        // Emergency low-SoC floor (<= 15%): resumes charging until >= 20%, then returns to direct power.
        snapshot.lock().unwrap().capacity = 15;
        enforcer.reconcile(false);
        assert!(!snapshot.lock().unwrap().stopped);
        snapshot.lock().unwrap().capacity = 18;
        enforcer.reconcile(false);
        assert!(!snapshot.lock().unwrap().stopped);
        snapshot.lock().unwrap().capacity = 20;
        enforcer.reconcile(false);
        assert!(snapshot.lock().unwrap().stopped);

        // C25(b): Missed unplug event (`unplugged=false`, `charger_connected=false`) self-heals
        // hardware switch back to disabled so battery takeover & next plug-in stay clean.
        snapshot.lock().unwrap().capacity = 85;
        snapshot.lock().unwrap().charger_connected = false;
        enforcer.reconcile(false);
        assert!(!snapshot.lock().unwrap().stopped);

        // Plugging back in (`charger_connected=true`) automatically re-engages Direct-Power mode.
        snapshot.lock().unwrap().charger_connected = true;
        enforcer.reconcile(false);
        assert!(snapshot.lock().unwrap().stopped);

        // Even a manual stop yields to the emergency low-SoC safety floor.
        enforcer
            .update(ChargeUpdate {
                charging_stopped: Some(true),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(enforcer.view().manual_override_state, Some(true));
        snapshot.lock().unwrap().capacity = 14;
        enforcer.reconcile(false);
        assert!(!snapshot.lock().unwrap().stopped);
        assert_eq!(enforcer.view().manual_override_state, None);
    }
    #[test]
    fn real_u60pro_charger_list_and_normal_mode_thermal_pause_safety() {
        // Real `ubus call zwrt_bsp.charger list '{}'` payload observed on ZTE U60 Pro B31:
        let payload: Value = serde_json::from_str(
            r#"{
                "charger_connect": 1,
                "charger_type": 9,
                "charge_status": 2,
                "ui_charger_type": 3,
                "direct_power_supply_mode": "enable",
                "otg_powerbank_state": 0,
                "is_required_ac_adapter": 0
            }"#,
        )
        .unwrap();
        let hw = parse_charger_list_value(&payload).unwrap();
        assert_eq!(
            hw,
            ChargerHardwareState {
                stopped: true,
                charger_connected: Some(true),
                otg_powerbank: false,
            }
        );

        // Steady-state Normal mode must NOT fight stock thermal charge pauses.
        let (enforcer, snapshot, writes) = fixture(false, false);
        enforcer
            .update(ChargeUpdate {
                mode: Some(ChargeMode::Normal),
                ..Default::default()
            })
            .unwrap();
        let after_switch = writes.lock().unwrap().len();
        snapshot.lock().unwrap().stopped = true; // simulated firmware thermal pause
        enforcer.reconcile(false);
        assert!(snapshot.lock().unwrap().stopped);
        assert_eq!(writes.lock().unwrap().len(), after_switch);
    }
    #[test]
    fn hysteresis_and_manual_override_are_respected() {
        let (enforcer, snapshot, _) = fixture(false, false);
        enforcer
            .update(ChargeUpdate {
                charging_stopped: Some(true),
                ..Default::default()
            })
            .unwrap();
        snapshot.lock().unwrap().capacity = 60;
        enforcer.reconcile(false);
        assert!(snapshot.lock().unwrap().stopped);
        enforcer
            .update(ChargeUpdate {
                charge_limit: Some(80),
                ..Default::default()
            })
            .unwrap();
        assert!(!snapshot.lock().unwrap().stopped);
        snapshot.lock().unwrap().capacity = 78;
        enforcer.reconcile(false);
        assert!(!snapshot.lock().unwrap().stopped);
    }
    #[test]
    fn invalid_or_overflowing_updates_are_rejected() {
        assert!(serde_json::from_str::<ChargeUpdate>(r#"{"charge_limit":336}"#).is_err());
        assert!(serde_json::from_str::<ChargeUpdate>(r#"{"charging_stopped":"true"}"#).is_err());
    }
}
