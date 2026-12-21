//! In-process B31 stand-in: even the switch/rollback tests never call a modem.
use super::*;
use std::cell::RefCell;

fn sim(id: &str, home: &str) -> Value {
    json!({"sim_states":"sim ready", "modem_main_state":"modem_init_complete", "mdm_mcc":&home[..3], "mdm_mnc":&home[3..], "current_sim_slot":"1", "sim_iccid":id})
}
fn row(id: &str, apn: &str, enabled: bool) -> Value {
    json!({"profileId":id,"wanapn":apn,"isEnable":enabled,"isValid":1,"pdpType":3,"pppAuthMode":0,"username":"","password":""})
}
const ID1: &str = "8900000000000000001";
const ID2: &str = "8900000000000000002";

struct Radio {
    sim: Value,
    network: Value,
    rows: Vec<Value>,
    auto: Vec<Value>,
    manual: bool,
    link: &'static str,
    enabled: bool,
    changes: usize,
    wwan_calls: usize,
}
impl Default for Radio {
    fn default() -> Self {
        Self {
            sim: sim(ID1, "311480"),
            network: json!({"network_type":"LTE","rmcc":311}),
            rows: vec![
                row("manu1", "fast.t-mobile.com", true),
                row("manu2", "vzwinternet", false),
            ],
            auto: vec![],
            manual: true,
            link: "disconnected",
            enabled: true,
            changes: 0,
            wwan_calls: 0,
        }
    }
}
thread_local! {static MOCK:RefCell<Radio>=RefCell::new(Radio::default());}
fn edit<T>(f: impl FnOnce(&mut Radio) -> T) -> T {
    MOCK.with(|r| f(&mut r.borrow_mut()))
}
pub(super) mod ubus {
    use super::*;
    pub fn call(_obj: &str, method: &str, args: Option<&str>) -> Result<Value, ()> {
        edit(|r| {
            let args: Value = serde_json::from_str(args.unwrap()).unwrap();
            Ok(match method {
                "get_sim_info" => r.sim.clone(),
                "nwinfo_get_netinfo" => r.network.clone(),
                "get_wwaniface" => {
                    r.wwan_calls += 1;
                    json!({"cid":1,"enable":u8::from(r.enabled),"connect_status":r.link})
                }
                "get_manu_apn_list" => json!({"apnListArray":r.rows}),
                "get_auto_apn_list" => json!({"apnListArray":r.auto}),
                "get_apn_at_cid" => r.rows.iter().find(|v| yes(&v["isEnable"])).unwrap().clone(),
                "get_apn_mode" => json!({"apn_mode":u8::from(r.manual)}),
                "set_apn_mode" => {
                    r.manual = yes(&args["apn_mode"]);
                    r.changes += 1;
                    json!({"result":0})
                }
                "enable_manu_apn_id" => {
                    for p in &mut r.rows {
                        p["isEnable"] = json!(p["profileId"] == args["profileId"]);
                    }
                    r.changes += 1;
                    json!({"result":0})
                }
                _ => panic!("unexpected call: {method}"),
            })
        })
    }
}
fn init() -> State {
    edit(|r| *r = Radio::default());
    State {
        settings: Settings {
            enabled: true,
            salt: [4; 16],
            ..Default::default()
        },
        ..Default::default()
    }
}
fn ticks(s: &mut State, n: usize) -> &'static str {
    (0..n).map(|_| tick(s).unwrap()).last().unwrap()
}

#[test]
fn swaps_learn_and_restore_without_interrupting_data() {
    let mut s = init();
    assert_eq!(ticks(&mut s, 3), "checking");
    assert_eq!(edit(|r| r.changes), 0);
    assert_eq!(ticks(&mut s, 1), "verifying");
    assert_eq!(s.watch.source, "preset");
    edit(|r| r.link = "ipv4_ipv6_connected");
    assert_eq!(ticks(&mut s, 2), "checking");
    assert!(s.settings.known.is_empty());
    assert_eq!(ticks(&mut s, 1), "learned");
    assert_eq!(s.settings.known.len(), 1);
    edit(|r| {
        r.link = "disconnected";
        r.sim = sim(ID2, "310260");
    });
    assert_eq!(ticks(&mut s, 4), "verifying");
    edit(|r| r.link = "ipv4_connected");
    assert_eq!(ticks(&mut s, 4), "learned");
    edit(|r| {
        r.link = "disconnected";
        r.sim = sim(ID1, "311480");
        r.auto.push(row("auto1", "internet", true));
    });
    assert_eq!(ticks(&mut s, 4), "verifying");
    assert_eq!(s.watch.source, "memory");
    edit(|r| r.link = "ipv6_connected");
    assert_eq!(ticks(&mut s, 30), "learned");
    assert_eq!(edit(|r| r.changes), 3);
    assert_eq!(s.settings.known.len(), 2);
    assert!(!serde_json::to_string(&s.settings).unwrap().contains(ID1));
    edit(|r| r.link = "disconnected");
    assert_eq!(ticks(&mut s, 32), "offline");
    assert_eq!(edit(|r| r.changes), 3);
}

#[test]
fn disabled_tick_does_not_poll_modem() {
    let mut s = init();
    s.settings.enabled = false;
    assert_eq!(ticks(&mut s, 5), "off");
    assert_eq!(edit(|r| r.wwan_calls), 0);
    assert_eq!(edit(|r| r.changes), 0);
}

#[test]
fn emergency_camping_never_switches_apns() {
    let mut s = init();
    edit(|r| r.sim = json!({"sim_states":"sim undetected"}));
    assert_eq!(ticks(&mut s, 6), "waiting");
    edit(|r| {
        r.sim = sim(ID1, "311480");
        r.network = json!({"network_type":"LIMITED_SERVICE_SA","rmcc":311});
    });
    assert_eq!(ticks(&mut s, 8), "registration");
    edit(|r| r.network = json!({"network_type":"LTE","rmcc":0}));
    assert_eq!(ticks(&mut s, 4), "registration");
    assert_eq!(edit(|r| r.changes), 0);
    edit(|r| r.network = json!({"network_type":"LTE","rmcc":"311"}));
    assert_eq!(ticks(&mut s, 4), "verifying");
    assert_eq!(edit(|r| r.changes), 1);
}

#[test]
fn no_guessing_or_redial_loop() {
    let mut s = init();
    edit(|r| r.rows.push(row("manu3", "vzwinternet", false)));
    assert_eq!(ticks(&mut s, 6), "unmatched");
    edit(|r| r.sim = sim(ID2, "310410"));
    assert_eq!(ticks(&mut s, 6), "unmatched");
    assert_eq!(edit(|r| r.changes), 0);
    edit(|r| r.auto.push(row("auto1", "ims", true)));
    assert_eq!(ticks(&mut s, 1), "unmatched");
    edit(|r| r.auto.push(row("auto2", "phone", true)));
    // A previously ambiguous list is re-checked at most once a minute.
    assert_eq!(ticks(&mut s, 3), "verifying");
    assert!(!edit(|r| r.manual));
    assert_eq!(ticks(&mut s, 19), "verifying");
    assert_eq!(ticks(&mut s, 50), "review");
    assert!(edit(|r| r.manual));
    assert_eq!(edit(|r| r.changes), 3);
    assert!(s.settings.known.is_empty());
}

#[test]
fn hold_manual_disabled_busy_and_online() {
    let mut s = init();
    edit(|r| r.enabled = false);
    assert_eq!(ticks(&mut s, 9), "disabled");
    edit(|r| {
        r.enabled = true;
        r.link = "connecting";
    });
    assert_eq!(ticks(&mut s, 9), "checking");
    edit(|r| r.link = "disconnected");
    assert_eq!(ticks(&mut s, 3), "checking");
    s.watch.done = true;
    s.watch.source = "manual";
    assert_eq!(ticks(&mut s, 5), "manual");
    edit(|r| r.link = "ipv4_connected");
    assert_eq!(ticks(&mut s, 5), "learned");
    edit(|r| r.sim["sim_states"] = json!("sim pin"));
    assert_eq!(ticks(&mut s, 8), "waiting");
    s.settings.enabled = false;
    assert_eq!(ticks(&mut s, 2), "off");
    assert_eq!(edit(|r| r.changes), 0);
}

#[test]
fn transient_card_and_cid_reads_do_not_commit_or_loop() {
    let mut s = init();
    assert_eq!(ticks(&mut s, 4), "verifying");
    edit(|r| r.sim["sim_states"] = json!("busy"));
    assert_eq!(ticks(&mut s, 3), "waiting");
    edit(|r| {
        r.sim = sim(ID1, "311480");
        r.link = "ipv4_connected";
        r.rows[1]["isValid"] = json!(0);
    });
    assert_eq!(ticks(&mut s, 5), "checking");
    assert!(s.settings.known.is_empty());
    edit(|r| r.link = "disconnected");
    assert_eq!(ticks(&mut s, 20), "review");
    assert!(edit(|r| yes(&r.rows[0]["isEnable"])));
    assert_eq!(edit(|r| r.changes), 2);
}

#[test]
fn interrupted_learning_requires_three_fresh_matches() {
    let mut s = init();
    edit(|r| r.link = "ipv4_connected");
    assert_eq!(ticks(&mut s, 3), "checking");
    edit(|r| r.rows[1]["isEnable"] = json!(true));
    assert_eq!(ticks(&mut s, 1), "unmatched");
    edit(|r| r.rows[1]["isEnable"] = json!(false));
    assert_eq!(ticks(&mut s, 2), "checking");
    assert!(s.settings.known.is_empty());
    assert_eq!(ticks(&mut s, 1), "learned");
    assert_eq!(edit(|r| r.changes), 0);
}

#[test]
fn carrier_and_identity_guards() {
    let mut home = sim(ID2, "46000");
    home["mdm_mnc"] = json!(0);
    assert_eq!(card(&home, &[3; 16]).unwrap().home, "46000");
    assert!(candidate(
        "311480",
        None,
        &[row("a", "private", true), row("b", "public", false)],
        &[row("b", "vzwinternet", true)]
    )
    .is_none());
    assert_eq!(
        registration(
            &json!({"network_type":"LIMITED_SERVICE_SA"}),
            &json!("online")
        ),
        "limited"
    );
    assert_eq!(
        registration(&json!({"network_type":"LTE-NSA"}), &json!("offline")),
        "offline"
    );
    assert_eq!(
        registration(
            &json!({"network_type":"NO_SERVICE", "sim_status":"pin"}),
            &json!("unknown")
        ),
        "pin"
    );
    assert!(card(&sim("", "311480"), &[2; 16]).is_none());
    assert!(card(&sim(ID1, "311480"), &[1; 16]) != card(&sim(ID1, "311480"), &[2; 16]));
    let mut r = row("manu1", "vzwinternet", true);
    let old = profile(&r).unwrap();
    r["wanapn"] = json!("elsewhere");
    assert_eq!(candidate("311480", Some(&old), &[], &[r]), None);
    assert_eq!(
        candidate(
            "311480",
            None,
            &[],
            &[row("manu1", "fast.t-mobile.com", true)]
        ),
        None
    );
    assert!(candidate("46000", None, &[], &[row("manu3", "CMNET", false)]).is_some());
    assert!(candidate("311480", None, &[], &[row("../bad", "vzwinternet", false)]).is_none());
    assert_eq!(
        data(&json!({"enable":1,"connect_status":"disconnected"})),
        Data::Busy
    );
}
