//! SIM-aware APN selection. The firmware's manual choice is global, even after
//! swapping cards or eSIM profiles. Do not infer the subscriber from the visited
//! network, Wi-Fi connectivity or a camped emergency cell. Never cycle through APNs.
//!
//! Power discipline: when disabled (default), the supervisor parks on a condvar with
//! zero background `ubus` polling; live mobile-link state for active dashboard/APN
//! viewers is read on demand behind a 15 s TTL cache.
#[cfg(not(test))]
use crate::{storage, ubus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(not(test))]
use std::path::Path;
use std::{
    fs,
    io::Read,
    sync::{Condvar, Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};
#[cfg(test)]
use tests::ubus;

const FILE: &str = "/data/local/tmp/openui-apn.json";
const OBJ: &str = "zwrt_apn_object";
const TICK: u64 = 6;
const IDLE_LINK_TTL: Duration = Duration::from_secs(15);
#[cfg(test)]
mod tests;

/// Emergency camping can have a very strong RSRP. It is not registration.
/// APN/packet-data problems must not be reported as a missing SIM either.
pub fn registration(v: &Value, link: &Value) -> &'static str {
    if v["sim_absent"] == true {
        return "absent";
    }
    match v["sim_status"].as_str() {
        Some("pin") => return "pin",
        Some("puk") => return "puk",
        _ => {}
    }
    let rat = v["network_type"]
        .as_str()
        .unwrap_or("")
        .to_ascii_uppercase();
    if rat.contains("LIMITED") || rat.contains("EMERGENCY") {
        return "limited";
    }
    if rat.contains("NO_SERVICE")
        || rat == "NO SERVICE"
        || rat.contains("SEARCH")
        || rat.contains("NO_SRV")
        || rat.contains("DENIED")
    {
        return "search";
    }
    if rat.is_empty() || rat == "-" || rat == "UNKNOWN" {
        return "unknown";
    }
    match link.as_str() {
        Some("online") => "online",
        Some("offline") => "offline",
        Some("disabled") => "disabled",
        _ => "unknown",
    }
}

// Only serialize configuration writes. Dashboard/IPC reads never wait for EDIT.
static EDIT: Mutex<()> = Mutex::new(());
static VIEW: Mutex<Value> = Mutex::new(Value::Null);
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
static IDLE_LINK: Mutex<Option<(Instant, Option<Data>)>> = Mutex::new(None);
type Response = (u16, Value);

fn wake() {
    let (lock, cvar) = &WAKE;
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
    cvar.notify_all();
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Choice {
    Firmware,
    Manual { id: String, signature: String },
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    enabled: bool,
    salt: [u8; 16],
    // Newest at the end. Card keys are device-salted; no raw SIM identifiers,
    // credentials, phone numbers or duplicate APN profiles are written here.
    known: Vec<(String, Choice)>,
}

impl Settings {
    fn remember(&mut self, key: &str, choice: Choice) {
        self.known.retain(|(k, _)| k != key);
        self.known.push((key.into(), choice));
        if self.known.len() > 16 {
            self.known.remove(0);
        }
    }
    fn save(&self) -> bool {
        #[cfg(not(test))]
        {
            storage::atomic_write(Path::new(FILE), &serde_json::to_vec(self).unwrap()).is_ok()
        }
        #[cfg(test)]
        {
            true
        }
    }
}

#[derive(Default)]
struct Watch {
    card: Option<Card>,
    stable: u32,
    missing: u8,
    offline: u8,
    observed: Option<Choice>,
    success: u8,
    done: bool,
    source: &'static str,
    pending: Option<(Choice, Choice, u32)>,
}

#[derive(Default)]
struct State {
    settings: Settings,
    watch: Watch,
    link: Option<Data>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        let settings = fs::read(FILE)
            .ok()
            .and_then(|s| serde_json::from_slice::<Settings>(&s).ok())
            .filter(|s| s.known.len() <= 16 && s.salt != [0; 16])
            .unwrap_or_default();
        Mutex::new(State {
            settings,
            ..State::default()
        })
    })
}

#[derive(PartialEq, Eq, Clone)]
struct Card {
    key: String,
    home: String,
    slot: u8,
}

fn string(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .or_else(|| v.as_u64().map(|i| i.to_string()))
        .unwrap_or_default()
}

fn yes(v: &Value) -> bool {
    *v == true || *v == 1 || *v == "1"
}

fn card(v: &Value, salt: &[u8; 16]) -> Option<Card> {
    if v["sim_states"] != "sim ready" || v["modem_main_state"] != "modem_init_complete" {
        return None;
    }
    let iccid = v["sim_iccid"].as_str()?.trim().trim_end_matches(['F', 'f']);
    let mcc = string(&v["mdm_mcc"]);
    let mut mnc = string(&v["mdm_mnc"]);
    // Firmware emits leading-zero MNCs (e.g. China 460-00, Australia Telstra 505-01,
    // Germany 262-01, UK 234-02) as single-digit integers; restore the leading zero for
    // any valid 3-digit MCC.
    if mcc.len() == 3 && mcc != "000" && mnc.len() == 1 {
        mnc.insert(0, '0');
    }
    let slot = string(&v["current_sim_slot"]).parse().ok()?;
    let home = format!("{mcc}{mnc}");
    if !matches!(slot, 1 | 2)
        || !(18..=22).contains(&iccid.len())
        || !iccid.starts_with("89")
        || !iccid.bytes().all(|b| b.is_ascii_digit())
        || mcc.len() != 3
        || mcc == "000"
        || !(2..=3).contains(&mnc.len())
        || !home.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let key = format!(
        "{:x}",
        Sha256::new()
            .chain_update(salt)
            .chain_update(iccid)
            .chain_update(&home)
            .finalize()
    );
    Some(Card { key, home, slot })
}

fn read_card(salt: &[u8; 16]) -> Result<Option<Card>, ()> {
    let v = ubus::call("zwrt_zte_mdm.api", "get_sim_info", Some("{}")).map_err(|_| ())?;
    Ok(card(&v, salt))
}

fn call(method: &str, params: Value) -> Result<Value, ()> {
    ubus::call(OBJ, method, Some(&params.to_string())).map_err(|_| ())
}

fn profile(row: &Value) -> Option<Choice> {
    let id = string(&row["profileId"]);
    let apn = row["wanapn"].as_str()?.trim().to_ascii_lowercase();
    if id.is_empty()
        || id.len() > 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || apn.is_empty()
        || apn.len() > 100
    {
        return None;
    }
    let signature = format!(
        "{:x}",
        Sha256::digest(format!(
            "{apn}:{}:{}",
            string(&row["pdpType"]),
            string(&row["pppAuthMode"])
        ))
    );
    Some(Choice::Manual { id, signature })
}

fn mode() -> Result<bool, ()> {
    match string(&call("get_apn_mode", json!({}))?["apn_mode"]).as_str() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(()),
    }
}

fn profiles() -> Result<Vec<Value>, ()> {
    call("get_manu_apn_list", json!({}))?["apnListArray"]
        .as_array()
        .cloned()
        .ok_or(())
}

fn selected(manual: bool, rows: &[Value]) -> Option<Choice> {
    if !manual {
        return Some(Choice::Firmware);
    }
    let mut active = rows.iter().filter(|r| yes(&r["isEnable"]));
    let p = profile(active.next()?)?;
    active.next().is_none().then_some(p)
}

fn candidate(
    home: &str,
    remembered: Option<&Choice>,
    auto: &[Value],
    rows: &[Value],
) -> Option<(Choice, &'static str)> {
    if let Some(old) = remembered {
        if *old == Choice::Firmware || rows.iter().any(|r| profile(r).as_ref() == Some(old)) {
            return Some((old.clone(), "memory"));
        }
    }
    // Do not invent APNs, pick one of multiple PAP profiles, or treat a
    // general visited PLMN as an MVNO match. Only use existing presets.
    let usable = |r: &&Value| {
        r["wanapn"].as_str().is_some_and(|s| {
            !s.trim().is_empty()
                && !s.to_ascii_lowercase().split('.').any(|part| {
                    matches!(
                        part.trim(),
                        "ims" | "sos" | "mms" | "vzwims" | "emergency" | "admin"
                    )
                })
        })
    };
    // Multiple custom/enterprise supplied rows with no clear default are not a match.
    match auto.iter().filter(usable).count() {
        0 => (),
        1 => return Some((Choice::Firmware, "firmware")),
        _ => return None,
    }
    let apn = match home {
        "311480" => "vzwinternet",
        "310260" => "fast.t-mobile.com",
        "46000" | "46002" | "46007" | "46008" => "cmnet",
        "46001" | "46006" | "46009" => "3gnet",
        "46003" | "46005" | "46011" => "ctnet",
        _ => return None,
    };
    let mut matching = rows.iter().filter(|r| {
        r["wanapn"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(apn))
            && string(&r["pppAuthMode"]) == "0"
            && matches!(string(&r["pdpType"]).as_str(), "1" | "3")
            && ["username", "password"]
                .iter()
                .all(|k| r[*k].as_str().unwrap_or("").is_empty())
    });
    let best = profile(matching.next()?)?;
    matching.next().is_none().then_some((best, "preset"))
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
enum Data {
    Online,
    Offline,
    Disabled,
    Busy,
}

fn data(v: &Value) -> Data {
    if string(&v["cid"]) != "1" {
        return Data::Busy;
    }
    if string(&v["enable"]) == "0" {
        return Data::Disabled;
    }
    if !yes(&v["enable"]) {
        return Data::Busy;
    }
    match v["connect_status"].as_str() {
        Some("ipv4_ipv6_connected" | "ipv4_connected" | "ipv6_connected" | "connected") => {
            Data::Online
        }
        Some("disconnected") => Data::Offline,
        _ => Data::Busy,
    }
}

fn link_label(d: Option<Data>) -> &'static str {
    match d {
        Some(Data::Online) => "online",
        Some(Data::Offline) => "offline",
        Some(Data::Disabled) => "disabled",
        _ => "unknown",
    }
}

fn mobile() -> Result<Data, ()> {
    Ok(data(
        &ubus::call("zwrt_data", "get_wwaniface", Some(r#"{"cid":1}"#)).map_err(|_| ())?,
    ))
}

/// On-demand mobile link read when automatic SIM switching is off (bounded by `IDLE_LINK_TTL`),
/// so active dashboard/APN pages still see accurate cellular session status without any
/// background polling while idle.
fn cached_idle_link() -> Option<Data> {
    let cache = IDLE_LINK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, link)) = *cache {
        if at.elapsed() < IDLE_LINK_TTL {
            return link;
        }
    }
    drop(cache);
    let fresh = mobile().ok();
    *IDLE_LINK.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), fresh));
    fresh
}

fn apply(next: &Choice) -> Result<(), ()> {
    let manual = matches!(next, Choice::Manual { .. });
    if mode()? != manual {
        call("set_apn_mode", json!({"apn_mode": u8::from(manual)}))?;
        if mode()? != manual {
            return Err(());
        }
    }
    if let Choice::Manual { id, .. } = next {
        let reply = call("enable_manu_apn_id", json!({"profileId": id}))?;
        if !reply["result"].is_null() && string(&reply["result"]) != "0" {
            return Err(());
        }
    }
    if selected(mode()?, &profiles()?).as_ref() != Some(next) {
        return Err(());
    }
    Ok(())
}

fn still_offline(s: &Settings, c: &Card) -> bool {
    read_card(&s.salt).ok().flatten().as_ref() == Some(c) && mobile() == Ok(Data::Offline)
}

impl Watch {
    fn observe(&mut self, c: &Card) {
        if self.card.as_ref() != Some(c) {
            *self = Self {
                card: Some(c.clone()),
                ..Self::default()
            };
        }
        self.stable = self.stable.saturating_add(1);
    }
    fn confirmed(&mut self, choice: Option<Choice>) -> bool {
        if choice.is_none() || self.observed != choice {
            self.success = 0;
            self.observed = choice;
        }
        if self.observed.is_some() {
            self.success = self.success.saturating_add(1);
        }
        self.success >= 3
    }
    fn check(&mut self, s: &mut Settings, c: &Card, d: Data) -> Result<&'static str, ()> {
        self.observe(c);
        self.offline = if d == Data::Offline {
            self.offline.saturating_add(1)
        } else {
            0
        };
        if self.stable < 2 {
            return Ok("checking");
        }
        if d != Data::Online {
            self.confirmed(None);
        }
        if d == Data::Disabled {
            return Ok("disabled");
        }
        if d == Data::Busy {
            return Ok("checking");
        }
        // Once verified, only poll the card and CID state. Recheck the
        // actual binding every minute in case the stock UI made an edit.
        if d == Data::Online && self.success >= 3 && self.done && !self.stable.is_multiple_of(10) {
            return Ok("learned");
        }
        if d == Data::Offline && self.pending.is_none() {
            // Don't hammer the modem for a new list when there is no match.
            if !self.done && self.offline > 4 && !self.stable.is_multiple_of(10) {
                return Ok("unmatched");
            }
            if self.done {
                return Ok(if self.source == "manual" {
                    "manual"
                } else if self.source == "rollback" {
                    "review"
                } else {
                    "offline"
                });
            }
            if self.offline < 4 {
                return Ok("checking");
            }
        }
        let manual = mode()?;
        let rows = if manual || d == Data::Offline {
            profiles()?
        } else {
            vec![]
        };
        let Some(current) = selected(manual, &rows) else {
            // An empty or ambiguous list breaks a run of consecutive successes.
            self.confirmed(None);
            return Ok("unmatched");
        };
        if d == Data::Online {
            // A checked radio button is not a working APN. CID 1 must actually
            // be connected with that profile for three consecutive samples.
            let cid = call("get_apn_at_cid", json!({"cid": 1}))?;
            let verified = yes(&cid["isValid"])
                && cid["wanapn"].as_str().is_some_and(|a| !a.is_empty())
                && (!manual || profile(&cid).as_ref() == Some(&current));
            if !self.confirmed(verified.then_some(current.clone())) {
                return Ok("checking");
            }
            if !s.known.contains(&(c.key.clone(), current.clone())) {
                if read_card(&s.salt)?.as_ref() != Some(c) || mobile()? != Data::Online {
                    return Ok("checking");
                }
                let mut next = s.clone();
                next.remember(&c.key, current);
                if !next.save() {
                    return Err(());
                }
                *s = next;
            }
            self.pending = None;
            self.done = true;
            return Ok("learned");
        }
        if let Some((old, target, at)) = &self.pending {
            if current != *target {
                self.pending = None;
                return Ok("manual");
            }
            if self.stable.saturating_sub(*at) < 20 || self.offline < 4 {
                return Ok("verifying");
            }
            let old = old.clone();
            if !still_offline(s, c) {
                return Ok("verifying");
            }
            self.source = "rollback";
            if old == Choice::Firmware || rows.iter().any(|r| profile(r).as_ref() == Some(&old)) {
                apply(&old)?;
            }
            self.pending = None;
            return Ok("review");
        }
        let remembered = s.known.iter().find(|(k, _)| k == &c.key).map(|(_, p)| p);
        let auto = if !remembered.is_some_and(|v| {
            *v == Choice::Firmware || rows.iter().any(|r| profile(r).as_ref() == Some(v))
        }) {
            call("get_auto_apn_list", json!({"slotId": c.slot}))?
        } else {
            Value::Null
        };
        let Some((target, source)) = candidate(
            &c.home,
            remembered,
            auto["apnListArray"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
            &rows,
        ) else {
            return Ok("unmatched");
        };
        if selected(mode()?, &profiles()?).as_ref() != Some(&current) || !still_offline(s, c) {
            return Ok("checking");
        }
        self.done = true;
        self.source = source;
        if target == current {
            return Ok("offline");
        }
        // A ready SIM may be camped for emergencies only. A missing packet
        // session alone is not evidence of an APN failure. Gate new changes,
        // never a rollback, on a separate, fresh serving network observation.
        let radio =
            ubus::call("zte_nwinfo_api", "nwinfo_get_netinfo", Some("{}")).map_err(|_| ())?;
        if registration(&radio, &json!("offline")) != "offline"
            || !string(&radio["rmcc"])
                .parse::<u16>()
                .is_ok_and(|v| (100..=999).contains(&v))
        {
            self.done = false;
            self.source = "";
            self.offline = 0;
            return Ok("registration");
        }
        if !still_offline(s, c) {
            self.done = false;
            self.source = "";
            return Ok("checking");
        }
        if apply(&target).is_err() {
            if still_offline(s, c) {
                let _ = apply(&current);
            }
            self.source = "rollback";
            return Err(());
        }
        self.pending = Some((current, target, self.stable));
        Ok("verifying")
    }
}

fn publish(s: &State, status: &str) {
    let c = s
        .watch
        .card
        .as_ref()
        .filter(|_| s.watch.missing == 0 && status != "error");
    *VIEW.lock().unwrap_or_else(|e| e.into_inner()) = json!({
        "enabled": s.settings.enabled,
        "status": status,
        "link": link_label(s.link),
        "source": s.watch.source,
        "home": c.map(|c| &c.home),
        "remembered": c.is_some_and(|c| s.settings.known.iter().any(|(k, _)| k == &c.key)),
        "count": s.settings.known.len(),
    });
}

/// Returns the current SIM-switching status snapshot. When automatic switching is disabled,
/// populates `link` on demand behind a 15 s TTL cache so idle devices perform zero polling.
pub fn view() -> Value {
    let mut v = VIEW.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if v.is_null() {
        let s = state().lock().unwrap_or_else(|e| e.into_inner());
        v = json!({
            "enabled": s.settings.enabled,
            "status": if s.settings.enabled { "checking" } else { "off" },
            "link": link_label(s.link),
            "source": s.watch.source,
            "home": Value::Null,
            "remembered": false,
            "count": s.settings.known.len(),
        });
    }
    if v["enabled"] == false {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("link".into(), json!(link_label(cached_idle_link())));
        }
    }
    v
}

fn tick(s: &mut State) -> Result<&'static str, ()> {
    if !s.settings.enabled {
        s.link = None;
        return Ok("off");
    }
    s.link = mobile().ok();
    let Some(c) = read_card(&s.settings.salt)? else {
        // During an eSIM profile switch the SIM briefly leaves 'ready'. Do not
        // lose a rollback or the owner's explicit choice on a single bad read.
        s.watch.missing = s.watch.missing.saturating_add(1);
        s.watch.confirmed(None);
        s.watch.offline = 0;
        if s.watch.missing >= 5 {
            s.watch = Watch::default();
        }
        return Ok("waiting");
    };
    s.watch.missing = 0;
    s.watch.check(&mut s.settings, &c, s.link.ok_or(())?)
}

pub fn start() {
    thread::spawn(|| loop {
        let enabled = {
            let _guard = EDIT.lock().unwrap_or_else(|e| e.into_inner());
            let mut s = state().lock().unwrap_or_else(|e| e.into_inner());
            let is_on = s.settings.enabled;
            let status = tick(&mut s).unwrap_or_else(|_| {
                s.watch.confirmed(None);
                s.watch.offline = 0;
                "error"
            });
            publish(&s, status);
            is_on
        };
        let (lock, cvar) = &WAKE;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut woken = if enabled {
            cvar.wait_timeout_while(guard, Duration::from_secs(TICK), |w| !*w)
                .unwrap_or_else(|e| e.into_inner())
                .0
        } else {
            // Park completely when disabled so idle devices do zero background ubus polling.
            cvar.wait_while(guard, |w| !*w)
                .unwrap_or_else(|e| e.into_inner())
        };
        *woken = false;
    });
}

pub fn serialize(f: impl FnOnce() -> Response) -> Response {
    let _guard = EDIT.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Explicit mode/profile changes win until the next card. On success the new
/// setting is learned instead.
pub fn manual(f: impl FnOnce() -> Response) -> Response {
    let _guard = EDIT.lock().unwrap_or_else(|e| e.into_inner());
    // Some firmwares briefly drop SIM-ready while applying a manual change.
    let before = {
        let s = state().lock().unwrap_or_else(|e| e.into_inner());
        if s.settings.enabled {
            read_card(&s.settings.salt).ok().flatten()
        } else {
            None
        }
    };
    let result = f();
    if result.0 == 200 {
        let mut s = state().lock().unwrap_or_else(|e| e.into_inner());
        if s.settings.enabled {
            s.watch = Watch {
                card: before.or_else(|| read_card(&s.settings.salt).ok().flatten()),
                done: true,
                source: "manual",
                ..Watch::default()
            };
            publish(&s, "manual");
        }
    }
    result
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toggle {
    enabled: bool,
}

pub fn update(body: &[u8]) -> Response {
    let Ok(t) = serde_json::from_slice::<Toggle>(body) else {
        return (
            400,
            json!({"ok": false, "error": "Invalid auto APN option"}),
        );
    };
    let _guard = EDIT.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = state().lock().unwrap_or_else(|e| e.into_inner());
    let mut next = s.settings.clone();
    next.enabled = t.enabled;
    if (next.salt == [0; 16]
        && fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut next.salt))
            .is_err())
        || !next.save()
    {
        return (
            500,
            json!({"ok": false, "error": "Cannot save auto APN preference"}),
        );
    }
    s.settings = next;
    s.watch = Watch::default();
    if !t.enabled {
        s.link = None;
    }
    publish(&s, if t.enabled { "checking" } else { "off" });
    drop(s);
    *IDLE_LINK.lock().unwrap_or_else(|e| e.into_inner()) = None;
    wake();
    (200, json!({"ok": true, "data": view()}))
}
