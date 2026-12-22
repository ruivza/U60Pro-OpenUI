use crate::process::BoundedCommand;
mod admin_services;
mod agent_log;
mod apn_auto;
mod at_cmd;
mod auth;
mod cache;
mod cell;
mod charge_policy;
mod clash;
mod clash_cfopt;
mod clash_config;
mod clash_core;
mod clash_ctl;
mod clash_diag;
mod clash_sub;
mod clock_sync;
mod connection_logger;
mod csv_utils;
mod device_ext;
mod dns_doh;
mod egress;
mod esim;
mod event_bus;
mod firmware_lock;
mod handlers;
mod imei;
mod lan;
mod logging;
mod lpac;
mod network_ext;
mod process;
mod proxy;
mod qmi;
mod router;
mod screen;
mod screen_lock;
mod screen_settings;
mod screen_shortcut;
mod server;
mod signal_logger;
mod sim;
mod sms;
mod storage;
mod system;
mod tailscale;
mod transition;
mod ubus;
mod uci_transaction;
mod usb;
mod util;
mod validate;
mod wifi;
mod wifi_uplink;
mod wireguard;

use std::sync::Arc;

use event_bus::EventBus;
use handlers::AppState;

const DEFAULT_THREADS: usize = 8;
const INSTANCE_LOCK: &str = "/var/run/openui-zte-agent.lock";
const INSTANCE_LOCK_FALLBACK: &str = "/data/local/tmp/openui-zte-agent.lock";
const STARTUP_SCRIPT: &str = "/data/local/tmp/start_zte_agent.sh";
const TTL_SCRIPT: &str = "/data/local/tmp/start_ttl.sh";

/// Acquires an exclusive non-blocking flock (retrying briefly for `agent_restart` handoff)
/// so duplicate `zte-agent` instances can never run competing supervisors concurrently.
fn acquire_instance_lock() -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let path = std::env::var("ZTE_AGENT_LOCK").unwrap_or_else(|_| {
        if std::path::Path::new("/var/run").is_dir() {
            INSTANCE_LOCK.into()
        } else {
            INSTANCE_LOCK_FALLBACK.into()
        }
    });
    if path.is_empty() {
        return None;
    }
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[ERROR] cannot open instance lock {path}: {e}; exiting");
            std::process::exit(1);
        }
    };
    for attempt in 0..30 {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Some(file);
        }
        if attempt == 29 {
            eprintln!("[ERROR] another zte-agent instance already holds {path}; exiting");
            std::process::exit(0);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Some(file)
}

/// Root's own regular file (not a link), made private before it is run.
fn ttl_script_trusted(path: &std::path::Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    meta.file_type().is_file()
        && meta.uid() == 0
        && std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).is_ok()
}

fn main() {
    // The start script pipes the agent's output through a second copy of itself.
    if std::env::args().nth(1).as_deref() == Some("log-writer") {
        agent_log::run_writer(agent_log::AGENT);
        return;
    }
    let _instance_lock = acquire_instance_lock();
    let threads: usize = std::env::var("ZTE_AGENT_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_THREADS);

    migrate_drop_removed_features();

    let state = Arc::new(AppState::new());

    // Set password from environment if provided
    if let Ok(pw) = std::env::var("ZTE_AGENT_PASSWORD") {
        state.auth.set_password(&pw);
    } else if let Some(pw) = read_startup_export("ZTE_AGENT_PASSWORD") {
        // Fallback: try reading from the startup script if executed manually
        state.auth.set_password(&pw);
    }

    let pin = std::env::var("ZTE_AGENT_PIN")
        .ok()
        .or_else(|| read_startup_export("ZTE_AGENT_PIN"));
    if let Some(pin) = pin {
        if let Err(e) = state.auth.set_pin(&pin) {
            eprintln!("[WARN] ignoring invalid ZTE_AGENT_PIN: {e}");
        }
    }
    // Scrub credentials from the process environment on the single startup thread
    // before spawning any worker thread or child process (mihomo, curl, lpac, sh, ...).
    std::env::remove_var("ZTE_AGENT_PASSWORD");
    std::env::remove_var("ZTE_AGENT_PIN");

    // Event bus: single `ubus listen` process dispatches to subscribers
    let event_bus = EventBus::new();
    let charger_rx = event_bus.subscribe("BSP_CHARGER_EVENT");
    event_bus.start();

    state.charge_limit.start(charger_rx);

    // Apply persisted TTL settings if they exist. The file is run as root: one left
    // writable by others (earlier builds wrote it in place and kept such a mode) is
    // closed first, and a file that is not root's own regular file is not run at all.
    if ttl_script_trusted(std::path::Path::new(TTL_SCRIPT)) {
        let _ = std::process::Command::new("sh")
            .arg(TTL_SCRIPT)
            .bounded_output();
    }

    // Before Tailscale: a clock stuck in the past after a battery-less reboot breaks its
    // TLS sign-in. Syncs the system clock in the background, for everything, not just this.
    clock_sync::start();
    apn_auto::start();
    // Clean up stale SmartDNS PIDs & OUDNS_* chains synchronously BEFORE WireGuard/Clash
    // supervisors spawn so startup cleanup can never kill a freshly spawned `:6054`.
    dns_doh::cleanup_on_start();
    tailscale::start();
    wireguard::start();
    // Before the supervisor: an interrupted core update may have left its files or lock.
    clash_core::cleanup_on_start();
    clash::start();
    clash_cfopt::start();
    wifi_uplink::start();
    dns_doh::start();
    admin_services::start();
    firmware_lock::start();
    screen::start(state.clone());

    usb::remember_boot_composition();
    usb::enforce_usb_mode_on_boot();
    usb::start_usb_lan_enforcer();
    wifi::start_name_guard();

    state.lan.recover();
    server::start(threads.clamp(1, 32), state);
}

/// Unquotes a single POSIX shell word produced by `shlex.quote()` (handling `'...'`,
/// `'foo'"'"'bar'` concatenated segments, and `"..."` escapes) without stripping
/// legitimate leading/trailing quotes inside the password.
fn unquote_shell_word(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.trim_end_matches('\r').chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                for sc in chars.by_ref() {
                    if sc == '\'' {
                        break;
                    }
                    out.push(sc);
                }
            }
            '"' => {
                while let Some(dc) = chars.next() {
                    if dc == '"' {
                        break;
                    }
                    if dc == '\\' {
                        if let Some(&next) = chars.peek() {
                            if matches!(next, '"' | '\\' | '$' | '`') {
                                out.push(chars.next().unwrap());
                                continue;
                            }
                        }
                    }
                    out.push(dc);
                }
            }
            '\\' => {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Read `export KEY='value'` out of the startup script.
fn read_startup_export(key: &str) -> Option<String> {
    let script = std::fs::read_to_string(STARTUP_SCRIPT).ok()?;
    let prefix = format!("export {key}=");
    script
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(unquote_shell_word))
}

/// One-shot cleanup for features removed from the agent (DoH proxy, SMS
/// forwarder, job scheduler).
///
/// The DoH part matters: enabling DoH pointed dnsmasq at the agent's own
/// resolver on 127.0.0.1:5353, and the module that undid that is gone. Without
/// this, a device that had DoH enabled would come back up forwarding DNS to a
/// port nothing listens on. Safe to run when DoH was never enabled — the config
/// file only exists if it was configured at least once.
fn migrate_drop_removed_features() {
    const DOH_CONFIG: &str = "/data/local/tmp/doh_config.json";

    if std::path::Path::new(DOH_CONFIG).exists() {
        eprintln!("[migrate] DoH was configured on this device — restoring dnsmasq defaults");
        let _ = std::process::Command::new("sh")
            .args([
                "-c",
                "rm -f /tmp/dnsmasq.d/doh.conf; \
                 uci delete dhcp.lan_dns.server 2>/dev/null; \
                 uci delete dhcp.lan_dns.noresolv 2>/dev/null; \
                 uci commit dhcp; \
                 /etc/init.d/dnsmasq restart",
            ])
            .bounded_output();
        let _ = std::fs::remove_file(DOH_CONFIG);
    }

    for orphan in [
        "/data/local/tmp/sms_forward.json",
        "/data/local/tmp/sms_forward_state.json",
        "/data/local/tmp/scheduler.json",
    ] {
        let _ = std::fs::remove_file(orphan);
    }
}
