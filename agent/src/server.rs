use crate::process::BoundedCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tiny_http::{Header, Method, Request, Response, Server};

use crate::at_cmd;
use crate::cell;
use crate::clash;
use crate::clash_cfopt;
use crate::clash_core;
use crate::clash_diag;
use crate::connection_logger;
use crate::device_ext;
use crate::esim;
use crate::handlers::{self, AppState};
use crate::network_ext;
use crate::proxy;
use crate::router;
use crate::screen;
use crate::signal_logger;
use crate::sim;
use crate::sms;
use crate::usb;
use crate::wifi;
use crate::wifi_uplink;
use crate::wireguard;

/// How long a worker blocks before re-checking whether the listener died.
/// Also bounds how long a rebuild waits for the other workers to drain.
const WORKER_POLL: Duration = Duration::from_millis(500);
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

pub fn start(threads: usize, state: Arc<AppState>) {
    // Seed the CPU tracker with a baseline (speed tracker self-seeds)
    state.cpu.seed();

    // tiny_http's accept thread exits permanently on its first accept() error
    // — plausible here via EMFILE, ENOBUFS under memory pressure, or interface
    // churn. That used to leave every worker blocked forever on a listener that
    // would never yield another request, with the process still alive and
    // nothing to restart it. Supervise instead: a worker that sees the failure
    // flags it, all workers drain, and we rebuild the listener.
    let mut retry = RETRY_MIN;
    loop {
        let bind = state.binding.address();
        let generation = state.binding.generation.load(Ordering::Acquire);
        let (server, shutdown_handle) = match bind_server_with_shutdown_handle(&bind) {
            Ok((s, handle)) => {
                retry = RETRY_MIN;
                (Arc::new(s), handle)
            }
            Err(e) => {
                eprintln!(
                    "[server] bind {bind} failed: {e}; retrying in {}s",
                    retry.as_secs()
                );
                std::thread::sleep(retry);
                retry = (retry * 2).min(RETRY_MAX);
                continue;
            }
        };

        let dead = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();

        for _ in 0..threads {
            let server = Arc::clone(&server);
            let state = Arc::clone(&state);
            let dead = Arc::clone(&dead);
            handles.push(std::thread::spawn(move || loop {
                if state.binding.generation.load(Ordering::Acquire) != generation {
                    dead.store(true, Ordering::Relaxed);
                }
                if dead.load(Ordering::Relaxed) {
                    return;
                }
                match server.recv_timeout(WORKER_POLL) {
                    Ok(Some(request)) => handle_request(request, &state),
                    // Idle timeout — loop round and re-check `dead`.
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("[server] listener failed: {e}");
                        dead.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        shutdown_server_and_release(server, shutdown_handle);

        if state.binding.generation.load(Ordering::Acquire) != generation {
            // Intentional LAN IP rebind or rollback: release backoff and rebind promptly.
            retry = RETRY_MIN;
            continue;
        }

        eprintln!("[server] listener down, rebuilding in {}s", retry.as_secs());
        std::thread::sleep(retry);
        retry = (retry * 2).min(RETRY_MAX);
    }
}

fn bind_server_with_shutdown_handle(
    bind: &str,
) -> Result<(Server, std::net::TcpListener), Box<dyn std::error::Error + Send + Sync>> {
    let listener = std::net::TcpListener::bind(bind)?;
    let shutdown_handle = listener.try_clone()?;
    let server = Server::from_listener(listener, None)?;
    Ok((server, shutdown_handle))
}

fn shutdown_server_and_release(server: Arc<Server>, shutdown_handle: std::net::TcpListener) {
    use std::os::unix::io::AsRawFd;
    // Mark closing before waking accept() so the accept loop exits quietly without logging an error.
    // SHUT_RDWR wakes Linux accept() in 0 ms even if the bound LAN IP was already deleted from br-lan,
    // allowing Server::drop to join the accept thread and release the kernel socket immediately
    // (avoiding EADDRINUSE when a 120s LAN rollback returns to the previous IP).
    server.request_close();
    let shutdown_ok = unsafe { libc::shutdown(shutdown_handle.as_raw_fd(), libc::SHUT_RDWR) == 0 };
    if shutdown_ok {
        server.mark_externally_woken();
    }
    drop(shutdown_handle);
    drop(server);
}

const DESTRUCTIVE_PATHS: &[&str] = &[
    "/api/device/reboot",
    "/api/esim/delete",
    "/api/device/shutdown",
    "/api/system/kill-bloat",
    "/api/clash/core/upload",
];

/// Default socket read timeout restored after a tight per-request body deadline.
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Tight cumulative deadline for unauthenticated JSON endpoints (`/api/auth/login`, `/api/router/lan/confirm`).
const UNAUTH_BODY_DEADLINE: Duration = Duration::from_secs(2);
/// Cumulative deadline for authenticated JSON API request bodies (up to 1 MiB; generous for slow cellular/tailnet links).
const AUTH_BODY_DEADLINE: Duration = Duration::from_secs(45);

fn valid_hostname_token(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && !h.contains("..")
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn load_extra_allowed_hosts() -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |name: &str| {
        let trimmed = name.trim().trim_end_matches('.');
        if valid_hostname_token(trimmed)
            && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    };
    if let Ok(extra) = std::env::var("ZTE_AGENT_ALLOWED_HOSTS") {
        for item in extra.split(',') {
            push(item);
        }
    }
    #[cfg(not(test))]
    if let Ok(hostname) = crate::ubus::uci_get("system.@system[0].hostname") {
        let h = hostname.trim().trim_end_matches('.');
        if valid_hostname_token(h) && !h.contains('.') {
            push(h);
            push(&format!("{h}.lan"));
            push(&format!("{h}.local"));
        }
    }
    out
}

fn extra_allowed_hosts() -> &'static std::sync::Mutex<Vec<String>> {
    static HOSTS: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> = std::sync::OnceLock::new();
    HOSTS.get_or_init(|| std::sync::Mutex::new(load_extra_allowed_hosts()))
}

fn is_extra_allowed_host(host: &str) -> bool {
    let candidate = host.trim_end_matches('.');
    !candidate.is_empty()
        && extra_allowed_hosts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|h| h.eq_ignore_ascii_case(candidate))
}

fn parse_host_port(authority: &str) -> Option<&str> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        } else if !tail.is_empty() {
            return None;
        }
        return Some(host);
    }
    match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
            Some(host)
        }
        None => Some(authority),
    }
}

fn is_allowed_lan_host_str(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return true;
    }
    if crate::tailscale::own_ipv4().as_deref() == Some(host)
        || crate::tailscale::is_own_dns_name(host)
        || is_extra_allowed_host(host)
    {
        return true;
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00;
    }
    let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn is_allowed_host(host_header: Option<&str>) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    parse_host_port(raw.trim()).is_some_and(is_allowed_lan_host_str)
}

fn is_lan_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    parse_host_port(authority).is_some_and(is_allowed_lan_host_str)
}

fn is_json_content_type(ct: Option<&str>) -> bool {
    ct.and_then(|v| v.split(';').next())
        .map(str::trim)
        .is_some_and(|mime| mime.eq_ignore_ascii_case("application/json"))
}

fn read_body_bounded(
    request: &mut Request,
    cap: u64,
    deadline_dur: Duration,
) -> Result<Vec<u8>, (u16, String)> {
    let deadline = Instant::now() + deadline_dur;
    let mut body = Vec::new();
    let mut chunk = [0u8; 4096];
    let limit = (cap + 1) as usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            request.set_read_timeout(Some(SOCKET_READ_TIMEOUT));
            return Err((408, "request body timed out".into()));
        }
        let remaining = deadline.saturating_duration_since(now);
        request.set_read_timeout(Some(remaining));
        let max_read = chunk.len().min(limit.saturating_sub(body.len()));
        if max_read == 0 {
            break;
        }
        match std::io::Read::read(request.as_reader(), &mut chunk[..max_read]) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&chunk[..n]);
                if body.len() as u64 > cap {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                request.set_read_timeout(Some(SOCKET_READ_TIMEOUT));
                return Err((408, "request body timed out".into()));
            }
            Err(e) => {
                request.set_read_timeout(Some(SOCKET_READ_TIMEOUT));
                return Err((400, format!("failed to read body: {e}")));
            }
        }
    }
    request.set_read_timeout(Some(SOCKET_READ_TIMEOUT));
    Ok(body)
}

fn cors_headers(origin: Option<&str>) -> Vec<Header> {
    let allowed = origin
        .and_then(|o| is_lan_origin(o).then_some(o))
        .unwrap_or("");
    vec![
        Header::from_bytes("Access-Control-Allow-Origin", allowed).unwrap(),
        Header::from_bytes(
            "Access-Control-Allow-Methods",
            "GET, POST, PUT, DELETE, OPTIONS",
        )
        .unwrap(),
        Header::from_bytes(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, X-Confirm",
        )
        .unwrap(),
        Header::from_bytes("Access-Control-Max-Age", "86400").unwrap(),
    ]
}

fn handle_request(mut request: Request, state: &AppState) {
    let method = request.method().clone();
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or(&url).to_string();
    let origin = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Origin"))
        .map(|h| h.value.as_str().to_string());
    let origin_ref = origin.as_deref();
    let client_ip = request
        .remote_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let user_agent = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("User-Agent"))
        .map(|h| h.value.as_str().to_string());
    let user_agent_ref = user_agent.as_deref();
    let host_header = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .map(|h| h.value.as_str().to_string());
    let content_type = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Content-Type"))
        .map(|h| h.value.as_str().to_string());

    // Guard against DNS rebinding: require a local/LAN/tailnet Host header.
    if !is_allowed_host(host_header.as_deref()) {
        respond(
            request,
            403,
            json!({"ok": false, "error": "invalid Host header"}),
            origin_ref,
        );
        return;
    }

    if method == Method::Options {
        let mut response = Response::empty(200);
        for h in cors_headers(origin_ref) {
            response = response.with_header(h);
        }
        let _ = request.respond(response);
        return;
    }

    // The LAN confirmation nonce authorises only the pending change. It lets
    // the browser prove connectivity without sending its session bearer token
    // to a new IP that might already be occupied by another host.
    let needs_auth =
        path != "/api/auth/login" && !(method == Method::Post && path == "/api/router/lan/confirm");
    if !needs_auth {
        // Reject cross-origin requests and non-JSON CORS-simple requests (e.g. text/plain)
        // so external web pages cannot trigger login lockouts or probe unauthenticated POSTs.
        if let Some(o) = origin_ref {
            if !is_lan_origin(o) {
                respond(
                    request,
                    403,
                    json!({"ok": false, "error": "cross-origin request rejected"}),
                    origin_ref,
                );
                return;
            }
        }
        if method == Method::Post && !is_json_content_type(content_type.as_deref()) {
            respond(
                request,
                415,
                json!({"ok": false, "error": "Content-Type must be application/json"}),
                origin_ref,
            );
            return;
        }
    }
    if needs_auth {
        let authorized = request
            .headers()
            .iter()
            .find(|h| h.field.as_str().to_ascii_lowercase() == "authorization")
            .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
            .map(|token| state.auth.validate(token))
            .unwrap_or(false);

        if !state.auth.has_password() {
            respond(
                request,
                403,
                json!({"ok": false, "error": "no password configured. Set ZTE_AGENT_PASSWORD environment variable."}),
                origin_ref,
            );
            return;
        } else if !authorized {
            respond(
                request,
                401,
                json!({"ok": false, "error": "unauthorized"}),
                origin_ref,
            );
            return;
        }
    }

    if DESTRUCTIVE_PATHS.contains(&path.as_str()) {
        let confirmed = request
            .headers()
            .iter()
            .any(|h| h.field.equiv("X-Confirm") && h.value.as_str() == "true");
        if !confirmed {
            respond(
                request,
                400,
                json!({"ok": false, "error": "destructive action requires X-Confirm: true header"}),
                origin_ref,
            );
            return;
        }
    }

    // A core upload streams to disk instead of through the 1 MiB body buffer below, and is
    // refused before its body is accepted. The patched tiny_http times out a sender that
    // stops mid-way, which ends the upload job.
    if let (&Method::Put, "/api/clash/core/upload") = (&method, path.as_str()) {
        let length = request.body_length().map(|n| n as u64);
        let (status, body_json) = match clash_core::upload_rejection(length) {
            Some(rejected) => rejected,
            None => clash_core::upload(request.as_reader(), length),
        };
        respond(request, status, body_json, origin_ref);
        return;
    }

    if method == Method::Get {
        let download = match (&method, path.as_str()) {
            (&Method::Get, "/api/logger/signal/download") => {
                Some((signal_logger::LOG_PATH, "signal_log.csv"))
            }
            (&Method::Get, "/api/logger/connection/download") => {
                Some((connection_logger::LOG_PATH, "connection_log.csv"))
            }
            _ => None,
        };
        if let Some((path, name)) = download {
            match crate::logging::open_download(path) {
                Ok((file, len)) => {
                    use std::io::Read;
                    let mut response = Response::new(
                        tiny_http::StatusCode(200),
                        vec![],
                        file.take(len),
                        Some(len as usize),
                        None,
                    )
                    .with_header(
                        Header::from_bytes("Content-Type", "text/csv; charset=utf-8").unwrap(),
                    )
                    .with_header(
                        Header::from_bytes(
                            "Content-Disposition",
                            format!("attachment; filename=\"{name}\""),
                        )
                        .unwrap(),
                    )
                    .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap());
                    for header in cors_headers(origin_ref) {
                        response = response.with_header(header);
                    }
                    let _ = request.respond(response);
                }
                Err(_) => respond(
                    request,
                    404,
                    json!({"ok": false, "error": "no readable log file"}),
                    origin_ref,
                ),
            }
            return;
        }
    }

    // Unauthenticated endpoints and IMEI are small control requests; cap them tightly
    // and enforce a short cumulative read deadline so slow-body senders cannot pin workers.
    let body_cap = if !needs_auth || path == "/api/imei" {
        4096
    } else {
        1024 * 1024
    };
    let body_deadline = if !needs_auth {
        UNAUTH_BODY_DEADLINE
    } else {
        AUTH_BODY_DEADLINE
    };
    let body = match read_body_bounded(&mut request, body_cap, body_deadline) {
        Ok(b) => b,
        Err((status, msg)) => {
            respond(
                request,
                status,
                json!({"ok": false, "error": msg}),
                origin_ref,
            );
            return;
        }
    };

    if body.len() as u64 > body_cap {
        let err = if path == "/api/imei" {
            "imei_body_too_large"
        } else if !needs_auth {
            "request body exceeds 4 KiB"
        } else {
            "request body exceeds 1 MiB"
        };
        respond(request, 413, json!({"ok": false, "error": err}), origin_ref);
        return;
    }

    let (status, body_json) = route(&method, &path, state, &body, &client_ip, user_agent_ref);
    respond(request, status, body_json, origin_ref);
}

pub fn route(
    method: &Method,
    path: &str,
    state: &AppState,
    body: &[u8],
    client_ip: &str,
    user_agent: Option<&str>,
) -> (u16, Value) {
    match (method, path) {
        // Auth
        (&Method::Post, "/api/auth/login") => handlers::login(state, body, client_ip, user_agent),
        // Batch — the dashboard's heartbeat; feeds Home, Signal and Modem/Data
        (&Method::Get, "/api/dashboard") => handlers::dashboard(state),
        // Device / system
        (&Method::Get, "/api/device") => handlers::device(state),
        (&Method::Get, "/api/cpu") => handlers::cpu(state),
        (&Method::Get, "/api/memory") => handlers::memory(state),
        (&Method::Get, "/api/system/top") => handlers::system_top(state),
        (&Method::Get, "/api/screen/settings") => crate::screen_settings::get(),
        (&Method::Put, "/api/screen/settings") => crate::screen_settings::update(body),
        (&Method::Put, "/api/screen/language") => crate::screen_settings::set_language(body),
        (&Method::Get, "/api/screen/lock") => crate::screen_lock::get(),
        (&Method::Put, "/api/screen/lock") => crate::screen_lock::update(body),
        (&Method::Post, "/api/screen/lock/state") => crate::screen_lock::set_state(body),
        (&Method::Get, "/api/screen") => screen::get(),
        (&Method::Post, "/api/screen") => screen::open(),
        (&Method::Delete, "/api/screen") => screen::close(),
        (&Method::Get, "/api/wireguard") => wireguard::get(),
        (&Method::Put, "/api/wireguard") => wireguard::update(body),
        (&Method::Get, "/api/tailscale") => crate::tailscale::get(),
        (&Method::Put, "/api/tailscale") => crate::tailscale::update(body),
        (&Method::Get, "/api/proxy") => proxy::get(),
        (&Method::Put, "/api/proxy") => proxy::set(body),
        (&Method::Get, "/api/clash") => clash::get(),
        (&Method::Put, "/api/clash") => clash::update(body),
        (&Method::Post, "/api/clash/subscription/refresh") => clash::refresh(body),
        (&Method::Get, "/api/clash/proxies") => clash::proxies(),
        (&Method::Put, "/api/clash/proxies") => clash::select(body),
        (&Method::Post, "/api/clash/delay") => clash::delay(body),
        (&Method::Get, "/api/clash/connections") => clash::connections(),
        (&Method::Delete, "/api/clash/connections") => clash::close_connections(),
        (&Method::Get, "/api/clash/logs") => clash::logs(),
        (&Method::Get, "/api/clash/cfopt") => clash_cfopt::get(),
        (&Method::Put, "/api/clash/cfopt") => clash_cfopt::update(body),
        (&Method::Post, "/api/clash/cfopt/run") => clash_cfopt::run(),
        (&Method::Get, "/api/clash/core") => clash_core::get(),
        (&Method::Post, "/api/clash/core") => clash_core::post(body),
        (&Method::Get, "/api/clash/diagnostics") => clash_diag::get(),
        (&Method::Post, "/api/clash/diagnostics") => clash_diag::run(),
        (&Method::Get, "/api/esim") => esim::get(),
        (&Method::Post, "/api/esim") => esim::post(body),
        (&Method::Post, "/api/esim/delete") => esim::delete_profile(body),
        (&Method::Post, "/api/system/kill-bloat") => handlers::system_kill_bloat(state, body),
        (&Method::Post, "/api/system/drop-caches") => handlers::system_drop_caches(),
        (&Method::Post, "/api/system/restart-agent") => device_ext::agent_restart(state),
        (&Method::Post, "/api/device/reboot") => device_ext::device_reboot(state),
        (&Method::Post, "/api/device/shutdown") => device_ext::device_shutdown(state),
        (&Method::Get, "/api/device/battery-info") => network_ext::network_battery_ubus(state),
        (&Method::Get, "/api/device/thermal/all") => device_ext::device_thermal_all(state),
        (&Method::Get, "/api/device/battery/detail") => device_ext::device_battery_detail(state),
        (&Method::Get, "/api/device/charger") => device_ext::device_charger(state),
        (&Method::Get, "/api/device/charge-control") => device_ext::charge_control_get(state),
        (&Method::Put, "/api/device/charge-control") => device_ext::charge_control_set(state, body),
        // Network
        (&Method::Get, "/api/network/clients") => network_ext::network_clients(state),
        // WiFi
        (&Method::Get, "/api/wifi/status") => wifi::wifi_status(state),
        (&Method::Put, "/api/wifi/settings") => wifi::wifi_set(state, body),
        (&Method::Get, "/api/system/logs") => crate::agent_log::get(),
        (&Method::Get, "/api/wifi/blocked") => wifi::blocked_get(),
        (&Method::Put, "/api/wifi/blocked") => wifi::blocked_set(body),
        (&Method::Get, "/api/wifi/uplink") => wifi_uplink::get(),
        (&Method::Put, "/api/wifi/uplink") => wifi_uplink::update(body),
        (&Method::Post, "/api/wifi/uplink/scan") => wifi_uplink::scan(),
        (&Method::Post, "/api/wifi/uplink/login") => wifi_uplink::login(body),
        // Modem
        (&Method::Put, "/api/data-usage/reset-day") => {
            handlers::data_usage_reset_day_set(state, body)
        }
        (&Method::Get, "/api/modem/capabilities") => cell::modem_capabilities(state),
        (&Method::Put, "/api/modem/network-mode") => cell::modem_network_mode_set(state, body),
        // SMS
        (&Method::Get, "/api/sms/capabilities") => sms::sms_capabilities(state),
        (&Method::Post, "/api/sms/list") => sms::sms_list(state, body),
        (&Method::Post, "/api/sms/send") => sms::sms_send(state, body),
        (&Method::Post, "/api/sms/delete") => sms::sms_delete(state, body),
        (&Method::Post, "/api/sms/read") => sms::sms_mark_read(state, body),
        // SIM
        (&Method::Get, "/api/sim/info") => sim::sim_info(state),
        (&Method::Get, "/api/sim/imei") => sim::sim_imei(state),
        // Shared protected IMEI controller. GET is cached only; explicit actions are queued.
        (&Method::Get, "/api/imei") => (200, crate::imei::status()),
        (&Method::Post, "/api/imei") => imei_post(body),
        // Cell / band lock
        (&Method::Post, "/api/cell/lock/nr") => cell::cell_lock_nr(state, body),
        (&Method::Post, "/api/cell/lock/lte") => cell::cell_lock_lte(state, body),
        (&Method::Post, "/api/cell/lock/reset") => cell::cell_lock_reset(state),
        (&Method::Post, "/api/cell/band/nr") => cell::cell_band_nr(state, body),
        (&Method::Post, "/api/cell/band/lte") => cell::cell_band_lte(state, body),
        (&Method::Post, "/api/cell/band/reset") => cell::cell_band_reset(state),
        // Router
        (&Method::Get, "/api/router/dns") => router::router_dns_get(state),
        (&Method::Put, "/api/router/dns") => router::router_dns_set(state, body),
        (&Method::Get, "/api/dns/doh") => crate::dns_doh::get(),
        (&Method::Put, "/api/dns/doh") => crate::dns_doh::update(body),
        (&Method::Post, "/api/dns/doh/test") => crate::dns_doh::test(),
        (&Method::Get, "/api/router/lan") => router::router_lan_get(state),
        (&Method::Put, "/api/router/lan") => router::router_lan_set(state, body),
        (&Method::Post, "/api/router/lan/confirm") => router::router_lan_confirm(state, body),
        (&Method::Get, "/api/router/apn/mode") => router::router_apn_mode_get(state),
        (&Method::Put, "/api/router/apn/mode") => {
            crate::apn_auto::manual(|| router::router_apn_mode_set(state, body))
        }
        (&Method::Put, "/api/router/apn/auto") => crate::apn_auto::update(body),
        (&Method::Get, "/api/router/apn/profiles") => router::router_apn_profiles_get(state),
        (&Method::Post, "/api/router/apn/profiles") => {
            crate::apn_auto::serialize(|| router::router_apn_profiles_add(state, body))
        }
        (&Method::Post, "/api/router/apn/profiles/delete") => {
            crate::apn_auto::serialize(|| router::router_apn_profiles_delete(state, body))
        }
        (&Method::Post, "/api/router/apn/profiles/activate") => {
            crate::apn_auto::manual(|| router::router_apn_profiles_activate(state, body))
        }
        // Owned native services: normal authenticated dispatch, no login exemptions.
        (&Method::Get, "/api/admin/services") => crate::admin_services::get(),
        (&Method::Put, "/api/admin/services") => crate::admin_services::put(body),
        (&Method::Get, "/api/firmware/lock") => crate::firmware_lock::get(),
        (&Method::Put, "/api/firmware/lock") => crate::firmware_lock::put(body),
        // USB
        (&Method::Get, "/api/usb/status") => usb::usb_status(state),
        (&Method::Put, "/api/usb/mode") => usb::usb_mode_set(state, body),
        (&Method::Put, "/api/usb/default") => usb::usb_default_set(state, body),
        (&Method::Put, "/api/usb/powerbank") => usb::usb_powerbank_set(state, body),
        (&Method::Get, "/api/usb/lan") => usb::usb_lan_get(),
        (&Method::Put, "/api/usb/lan") => usb::usb_lan_set(body),
        // System timezone & verified clock
        (&Method::Get, "/api/system/timezone") => crate::clock_sync::timezone_get(),
        (&Method::Put, "/api/system/timezone") => crate::clock_sync::timezone_set(body),
        // TTL clamping
        (&Method::Get, "/api/ttl/status") => ttl_status(),
        (&Method::Put, "/api/ttl/set") => ttl_set(body),
        (&Method::Delete, "/api/ttl/clear") => ttl_clear(),
        // AT console
        (&Method::Post, "/api/at/send") => at_console(state, body),
        (&Method::Get, "/api/at/port") => at_port(state),
        // Signal logger
        (&Method::Post, "/api/logger/signal/start") => signal_logger::start_logging(state, body),
        (&Method::Post, "/api/logger/signal/stop") => signal_logger::stop_logging(state),
        (&Method::Get, "/api/logger/signal/status") => signal_logger::status(state),
        // Connection logger
        (&Method::Post, "/api/logger/connection/start") => {
            connection_logger::start_logging(state, body)
        }
        (&Method::Post, "/api/logger/connection/stop") => connection_logger::stop_logging(state),
        (&Method::Get, "/api/logger/connection/status") => connection_logger::status(state),
        // Fallback
        _ => (404, json!({"ok": false, "error": "not found"})),
    }
}

/// Parse only the typed IMEI protocol; never reflect targets or malformed request text.
fn imei_post(body: &[u8]) -> (u16, Value) {
    if body.len() > 4096 {
        return (413, json!({"ok":false,"error":"imei_body_too_large"}));
    }
    let action = match serde_json::from_slice::<crate::imei::Action>(body) {
        Ok(action) => action,
        Err(_) => return (400, json!({"ok":false,"error":"invalid_imei_request"})),
    };
    match crate::imei::submit(action) {
        Ok(reply) => (200, reply),
        Err(reply) => reply,
    }
}

// --- AT console ---

fn at_console(state: &AppState, body: &[u8]) -> (u16, Value) {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (400, json!({"ok": false, "error": "invalid JSON"})),
    };
    let command = match parsed["command"].as_str() {
        Some(c) if !c.is_empty() => c,
        _ => return (400, json!({"ok": false, "error": "missing 'command'"})),
    };
    let timeout = parsed["timeout"].as_u64().unwrap_or(2).min(30);

    if !is_at_command_allowed(command) {
        return (
            403,
            json!({"ok": false, "error": "command not allowed. Only read-only AT commands are permitted."}),
        );
    }

    match at_cmd::send(&state.at_port, command, timeout) {
        Ok(resp) => (200, json!({"ok": true, "data": {"response": resp.trim()}})),
        Err(e) => (503, json!({"ok": false, "error": e})),
    }
}

const AT_BLOCKED_PREFIXES: &[&str] = &[
    "AT+CFUN",
    "AT^",
    "AT$QCRMCALL",
    "AT+CLCK",
    "AT+CMGD",
    "AT+CMGF=1;+CMGS",
    "AT+CGDCONT=",
    "AT+CGACT=",
];

const AT_ALLOWED_EXACT: &[&str] = &[
    "AT",
    "ATI",
    "AT+CSQ",
    "AT+COPS?",
    "AT+COPS=?",
    "AT+CGDCONT?",
    "AT+CREG?",
    "AT+CGREG?",
    "AT+CEREG?",
    "AT+CGPADDR",
    "AT+CGACT?",
    "AT+CLAC",
    "AT+CGSN",
    "AT+CGMI",
    "AT+CGMM",
    "AT+CGMR",
    "AT+QENG=\"SERVINGCELL\"",
    "AT+QNWINFO",
    "AT+QRSRP",
    "AT+QRSRQ",
    "AT+QINISTAT",
    "AT+QSPN",
    "AT+QCIDINCOMING",
    "AT+CGCONTRDP",
];

fn is_at_command_allowed(cmd: &str) -> bool {
    let upper = cmd.trim().to_uppercase();
    if upper.is_empty() {
        return false;
    }
    for prefix in AT_BLOCKED_PREFIXES {
        if upper.starts_with(prefix) {
            return false;
        }
    }
    AT_ALLOWED_EXACT.contains(&upper.as_str())
}

/// GET /api/at/port — report the detected AT serial port (if any)
fn at_port(state: &AppState) -> (u16, Value) {
    match state.at_port.detect_serialized() {
        Some(port) => (
            200,
            json!({"ok": true, "data": {"port": port, "available": true}}),
        ),
        None => (
            200,
            json!({"ok": true, "data": {"port": null, "available": false}}),
        ),
    }
}

// --- TTL handlers ---

pub fn ttl_status() -> (u16, Value) {
    let ipv4 = std::process::Command::new("iptables")
        .args(["-t", "mangle", "-L", "PREROUTING", "-n"])
        .bounded_output();
    let ipv6 = std::process::Command::new("ip6tables")
        .args(["-t", "mangle", "-L", "PREROUTING", "-n"])
        .bounded_output();
    let mut active = false;
    let mut ttl_value: u32 = 0;
    if let Ok(out) = &ipv4 {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            if line.contains("TTL set to") {
                active = true;
                if let Some(v) = line.rsplit("TTL set to ").next() {
                    ttl_value = v.trim().parse().unwrap_or(0);
                }
                break;
            }
        }
    }
    let mut hl_active = false;
    if let Ok(out) = &ipv6 {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            if line.contains("HL set to") {
                hl_active = true;
                if ttl_value == 0 {
                    if let Some(v) = line.rsplit("HL set to ").next() {
                        ttl_value = v.trim().parse().unwrap_or(0);
                    }
                }
                break;
            }
        }
    }
    (
        200,
        json!({"ok": true, "data": {
            "active": active,
            "ipv6_active": hl_active,
            "ttl_value": ttl_value,
        }}),
    )
}

fn delete_mangle_prerouting_rules(bin: &str, needle: &str) {
    let Ok(out) = std::process::Command::new(bin)
        .args(["-w", "2", "-t", "mangle", "-S", "PREROUTING"])
        .bounded_output()
    else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if !line.contains(needle) {
            continue;
        }
        let mut parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() == Some(&"-A") {
            parts[0] = "-D";
            let _ = std::process::Command::new(bin)
                .args(["-w", "2", "-t", "mangle"])
                .args(&parts)
                .bounded_output();
        }
    }
}

pub fn ttl_set(body: &[u8]) -> (u16, Value) {
    let val: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (400, json!({"ok": false, "error": "invalid JSON"})),
    };
    let ttl = match val.get("ttl").and_then(|v| v.as_u64()) {
        Some(v) if (1..=255).contains(&v) => v as u32,
        _ => return (400, json!({"ok": false, "error": "ttl must be 1-255"})),
    };
    let (ok4, ok6) = crate::egress::with_iptables_lock(|| {
        // Clear existing rules safely without shell word-splitting.
        delete_mangle_prerouting_rules("iptables", "TTL --ttl-set");
        delete_mangle_prerouting_rules("ip6tables", "HL --hl-set");
        // Add new rules with xtables lock wait (`-w 2`).
        let ttl_str = ttl.to_string();
        let r4 = std::process::Command::new("iptables")
            .args([
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                "PREROUTING",
                "-i",
                "br-lan",
                "-j",
                "TTL",
                "--ttl-set",
                &ttl_str,
            ])
            .bounded_output();
        let r6 = std::process::Command::new("ip6tables")
            .args([
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                "PREROUTING",
                "-i",
                "br-lan",
                "-j",
                "HL",
                "--hl-set",
                &ttl_str,
            ])
            .bounded_output();
        (
            r4.map(|o| o.status.success()).unwrap_or(false),
            r6.map(|o| o.status.success()).unwrap_or(false),
        )
    });
    if ok4 || ok6 {
        let mut script = String::from("#!/bin/sh\n");
        if ok4 {
            script.push_str(&format!(
                "iptables -w 2 -t mangle -C PREROUTING -i br-lan -j TTL --ttl-set {ttl} 2>/dev/null || iptables -w 2 -t mangle -A PREROUTING -i br-lan -j TTL --ttl-set {ttl}\n"
            ));
        }
        if ok6 {
            script.push_str(&format!(
                "ip6tables -w 2 -t mangle -C PREROUTING -i br-lan -j HL --hl-set {ttl} 2>/dev/null || ip6tables -w 2 -t mangle -A PREROUTING -i br-lan -j HL --hl-set {ttl}\n"
            ));
        }
        // Replaced, never rewritten in place: the agent runs this file as root at every
        // start, so it must not keep a mode that lets another user edit it.
        let _ = crate::storage::atomic_write(
            std::path::Path::new("/data/local/tmp/start_ttl.sh"),
            script.as_bytes(),
        );
        (
            200,
            json!({"ok": true, "data": {"ttl": ttl, "ipv4": ok4, "ipv6": ok6}}),
        )
    } else {
        (
            500,
            json!({"ok": false, "error": format!("ipv4={ok4} ipv6={ok6}")}),
        )
    }
}

pub fn ttl_clear() -> (u16, Value) {
    crate::egress::with_iptables_lock(|| {
        delete_mangle_prerouting_rules("iptables", "TTL --ttl-set");
        delete_mangle_prerouting_rules("ip6tables", "HL --hl-set");
    });
    // Remove persistence script content (keep file but make it a no-op)
    let _ = crate::storage::atomic_write(
        std::path::Path::new("/data/local/tmp/start_ttl.sh"),
        b"#!/bin/sh\n# TTL disabled\n",
    );
    (200, json!({"ok": true}))
}

fn respond(request: Request, status: u16, body: Value, origin: Option<&str>) {
    let body_str = serde_json::to_string(&body).unwrap_or_default();
    let content_type = Header::from_bytes("Content-Type", "application/json").unwrap();
    let mut response = Response::from_string(body_str)
        .with_status_code(status)
        .with_header(content_type);
    for h in cors_headers(origin) {
        response = response.with_header(h);
    }
    let _ = request.respond(response);
}

#[cfg(test)]
mod tests {
    use super::{is_at_command_allowed, is_lan_origin};
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    #[test]
    fn origins_are_lan_or_the_routers_own_tailnet_address() {
        assert!(is_lan_origin("http://192.168.0.1:8080"));
        assert!(!is_lan_origin("https://192.168.0.1:8080"));
        assert!(!is_lan_origin("http://100.64.0.7:8080"));
        crate::tailscale::set_own_ipv4(Some("100.64.0.7"));
        assert!(is_lan_origin("http://100.64.0.7:8080"));
        // Other tailnet or carrier-NAT addresses stay out.
        assert!(!is_lan_origin("http://100.64.0.8:8080"));
        assert!(!is_lan_origin("http://100.64.0.7.evil.example:8080"));
        crate::tailscale::set_own_ipv4(None);
    }

    /// One request to a real tiny_http server on loopback; returns the raw reply.
    fn exchange(raw: &[u8], respond: fn(tiny_http::Request)) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let handler = std::thread::spawn(move || {
            if let Ok(Some(request)) = server.recv_timeout(std::time::Duration::from_secs(2)) {
                respond(request);
            }
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        client.write_all(raw).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        let _ = client.read_to_end(&mut reply);
        handler.join().unwrap();
        String::from_utf8_lossy(&reply).into_owned()
    }
    #[test]
    fn a_huge_content_length_is_not_allocated() {
        // Unpatched tiny_http allocated the whole remaining length when the body was left
        // unread, aborting the agent.
        let raw = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999999999\r\n\r\nabc";
        let reply = exchange(raw, |request| {
            let _ = request.respond(tiny_http::Response::empty(413));
        });
        assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
    }
    #[test]
    fn header_lines_and_counts_are_bounded() {
        let long = format!(
            "GET /x HTTP/1.1\r\nX-Long: {}\r\n\r\n",
            "a".repeat(64 * 1024)
        );
        assert_eq!(exchange(long.as_bytes(), |_| panic!("served")), "");
        let many: String = (0..200).map(|i| format!("X-{i}: 1\r\n")).collect();
        let raw = format!("GET /x HTTP/1.1\r\n{many}\r\n");
        assert!(exchange(raw.as_bytes(), |_| panic!("served")).starts_with("HTTP/1.1 400"));
        let ok = exchange(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n", |request| {
            let _ = request.respond(tiny_http::Response::empty(204));
        });
        assert!(ok.starts_with("HTTP/1.1 204"), "{ok}");
    }

    /// Answers `count` requests without reading their bodies, the first with a 401 as the
    /// agent answers an unauthenticated one, and reports how long each `respond` took: it
    /// writes the reply, then drops the request, which drains the unread body.
    fn answer_unread(server: tiny_http::Server, count: usize) -> mpsc::Receiver<Duration> {
        let (took, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for i in 0..count {
                let Ok(Some(request)) = server.recv_timeout(Duration::from_secs(5)) else {
                    return;
                };
                let reply = match i {
                    0 => tiny_http::Response::from_string("unauthorized").with_status_code(401),
                    _ => tiny_http::Response::from_string("second"),
                };
                let started = Instant::now();
                let _ = request.respond(reply);
                let _ = took.send(started.elapsed());
            }
        });
        receiver
    }

    /// The next time reported by `answer_unread`; fails instead of waiting on a handler
    /// still stuck in a drain.
    fn handler_time(took: &mpsc::Receiver<Duration>) -> Duration {
        took.recv_timeout(Duration::from_secs(5))
            .expect("the handler is still busy")
    }

    const UNSENT_BODY: &[u8] =
        b"POST /api/clash HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\n";

    /// Reads one response, delimited by its Content-Length, leaving the connection open.
    fn read_response(stream: &mut impl Read) -> String {
        let mut raw = Vec::new();
        let mut byte = [0];
        while !raw.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            raw.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |value| value.trim().parse().unwrap());
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        raw.extend(body);
        String::from_utf8(raw).unwrap()
    }

    #[test]
    fn an_unsent_body_does_not_hold_the_handler() {
        // The drain of an unread body waited for it with the 60 s connection timeout on the
        // handler's thread, so four such requests stalled the agent's four workers.
        fn unsent_body(server: tiny_http::Server, mut client: impl Read + Write) -> Duration {
            let took = answer_unread(server, 1);
            client.write_all(UNSENT_BODY).unwrap();
            // To the end: the connection is closed after the reply, without the body.
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
            handler_time(&took)
        }

        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(server.server_addr().to_ip().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let took = unsent_body(server, client);
        assert!(took < Duration::from_secs(2), "{took:?}");

        let path = std::env::temp_dir().join(format!("openui-unsent-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let server = tiny_http::Server::http_unix(&path).unwrap();
        let client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let took = unsent_body(server, client);
        assert!(took < Duration::from_secs(2), "unix: {took:?}");
    }

    #[test]
    fn a_trickled_body_does_not_hold_the_handler() {
        // Each byte renewed the 60 s timeout of the drain's next read. First a byte every
        // 300 ms, slower than a drain read now waits, then one every 50 ms, which only the
        // drain's deadline stops.
        for every in [Duration::from_millis(300), Duration::from_millis(50)] {
            let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
            let mut client =
                std::net::TcpStream::connect(server.server_addr().to_ip().unwrap()).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let took = answer_unread(server, 1);
            client.write_all(UNSENT_BODY).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let trickle = {
                let mut client = client.try_clone().unwrap();
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) && client.write_all(b"x").is_ok() {
                        std::thread::sleep(every);
                    }
                })
            };
            // Ends when the server closes, possibly with a reset for the unread bytes.
            let mut reply = Vec::new();
            let _ = client.read_to_end(&mut reply);
            stop.store(true, Ordering::Relaxed);
            trickle.join().unwrap();
            let took = handler_time(&took);
            let reply = String::from_utf8_lossy(&reply);
            assert!(reply.starts_with("HTTP/1.1 401"), "{every:?}: {reply}");
            assert!(took < Duration::from_secs(2), "{every:?}: {took:?}");
        }
    }

    #[test]
    fn a_kept_alive_connection_survives_an_unread_body() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let mut client =
            std::net::TcpStream::connect(server.server_addr().to_ip().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let took = answer_unread(server, 2);
        // Over 1 KiB, which tiny_http leaves to the handler instead of reading it up front.
        let body = "x".repeat(4000);
        let head = format!(
            "POST /api/clash HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        client.write_all((head + &body).as_bytes()).unwrap();
        let first = read_response(&mut client);
        let first_took = handler_time(&took);
        // Longer than a drain read waits: the connection's timeout must be back.
        std::thread::sleep(Duration::from_millis(500));
        client
            .write_all(b"GET /api/proxy HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        let second = read_response(&mut client);
        assert!(first.starts_with("HTTP/1.1 401"), "{first}");
        assert!(first.ends_with("\r\n\r\nunauthorized"), "{first}");
        assert!(second.starts_with("HTTP/1.1 200"), "{second}");
        assert!(second.ends_with("\r\n\r\nsecond"), "{second}");
        assert!(first_took < Duration::from_secs(1), "{first_took:?}");
    }

    #[test]
    fn a_body_that_ends_early_still_gets_its_response() {
        // The client half-closes after 3 of the declared bytes. tiny_http drops the body
        // reader at that EOF while the handler is still reading, so the connection is
        // abandoned before the response is written; the response must still arrive.
        let raw = b"PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999999999\r\n\r\nabc";
        let reply = exchange(raw, |mut request| {
            let mut body = Vec::new();
            let _ = request.as_reader().read_to_end(&mut body);
            assert_eq!(body, b"abc");
            let _ = request.respond(tiny_http::Response::empty(400));
        });
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    }
    #[test]
    fn a_response_after_an_early_end_keeps_its_write_timeout() {
        // The abandoned connection lingers on its own thread while the handler still
        // answers, and the lingering must not shorten that answer's write timeout: the
        // client reads it only after a pause, and it is larger than the socket buffers.
        const SIZE: u64 = 32 << 20;
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let handler = std::thread::spawn(move || {
            let wait = std::time::Duration::from_secs(2);
            let mut request = server.recv_timeout(wait).unwrap().unwrap();
            let _ = request.as_reader().read_to_end(&mut Vec::new());
            // The connection thread lingers before the response starts.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let data = vec![b'x'; SIZE as usize];
            let _ = request.respond(tiny_http::Response::from_data(data));
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        // Over 1 KiB: tiny_http reads a smaller body before the request is handled.
        let raw = b"PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 2000\r\n\r\nabc";
        client.write_all(raw).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let mut head = [0u8; 12];
        client.read_exact(&mut head).unwrap();
        let rest = std::io::copy(&mut client, &mut std::io::sink()).unwrap_or(0);
        handler.join().unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
        assert!(rest > SIZE, "{rest} bytes after the status line");
    }
    #[test]
    fn http2_request_lines_get_505_without_hanging() {
        // Unpatched tiny_http wrote the 505 through a writer that waited for the request's
        // own, so the connection thread hung and the client never got an answer.
        let reply = exchange(b"GET /x HTTP/2.0\r\nHost: a\r\n\r\n", |_| panic!("served"));
        assert!(reply.starts_with("HTTP/1.1 505"), "{reply}");
    }
    #[test]
    fn the_rest_of_an_abandoned_body_is_not_parsed() {
        // A body ending in a request line, just past the 1 MiB where tiny_http stops
        // draining: the connection must close rather than serve it.
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let mut client =
            std::net::TcpStream::connect(server.server_addr().to_ip().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let took = answer_unread(server, 2);
        let drained = 1024 * 1024;
        let next = b"GET /api/proxy HTTP/1.1\r\nHost: a\r\n\r\n";
        let head = format!(
            "POST /api/clash HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
            drained + next.len()
        );
        let mut raw = head.into_bytes();
        raw.resize(raw.len() + drained, b'x');
        raw.extend_from_slice(next);
        client.write_all(&raw).unwrap();
        // Ends when the server closes, possibly with a reset for the unread bytes.
        let mut reply = Vec::new();
        let _ = client.read_to_end(&mut reply);
        let reply = String::from_utf8_lossy(&reply);
        assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
        assert!(!reply.contains("second"), "{reply}");
        let took = handler_time(&took);
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn at_allowlist_is_exact_and_read_only() {
        assert!(is_at_command_allowed("AT"));
        assert!(is_at_command_allowed("at+csq"));
        assert!(is_at_command_allowed("AT+QENG=\"servingcell\""));
        assert!(!is_at_command_allowed("AT+CSQ=1"));
        assert!(!is_at_command_allowed("AT+FOO"));
        assert!(!is_at_command_allowed("AT+CFUN=1"));
        assert!(!is_at_command_allowed("AT^RESET"));
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn test_state() -> Arc<AppState> {
        let state = Arc::new(AppState::new());
        state.auth.set_password("secret-test-pw");
        state.auth.set_pin("123456").unwrap();
        state
    }

    fn raw_exchange(raw: &[u8], respond: fn(tiny_http::Request)) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok(Some(req)) = server.recv_timeout(Duration::from_secs(2)) {
                respond(req);
            }
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(raw).unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        handle.join().unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn audit_fix_h03_trickled_unauth_login_times_out_within_deadline() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let state = test_state();

        let worker = std::thread::spawn(move || {
            let req = server
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            let started = Instant::now();
            handle_request(req, &state);
            started.elapsed()
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(
                b"POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2048\r\n\r\n",
            )
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let trickle = {
            let mut c = client.try_clone().unwrap();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) && c.write_all(b" ").is_ok() {
                    std::thread::sleep(Duration::from_millis(250));
                }
            })
        };
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp);
        stop.store(true, Ordering::Relaxed);
        let _ = trickle.join();
        let elapsed = worker.join().unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 408"), "got {resp_str}");
        assert!(
            elapsed < Duration::from_secs(3),
            "expected handler released within 3s, took {elapsed:?}"
        );
    }

    #[test]
    fn audit_fix_h03_unauth_login_capped_at_4kib() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let state = test_state();

        let worker = std::thread::spawn(move || {
            let req = server
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            handle_request(req, &state);
        });

        let body = vec![b' '; 5 * 1024];
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            c,
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        let _ = c.write_all(&body);
        let mut r = String::new();
        let _ = c.read_to_string(&mut r);
        worker.join().unwrap();
        assert!(r.starts_with("HTTP/1.1 413"), "got {r}");
    }

    #[test]
    fn audit_fix_h05_rejects_external_host_cross_origin_and_text_plain_login() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let state = test_state();

        let worker = std::thread::spawn(move || {
            for _ in 0..4 {
                let req = server
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .unwrap();
                handle_request(req, &state);
            }
        });

        let send = |raw: &str| -> String {
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.write_all(raw.as_bytes()).unwrap();
            let mut r = String::new();
            let _ = c.read_to_string(&mut r);
            r
        };

        let body = r#"{"password":"wrong"}"#;
        // 1) DNS rebinding Host rejected with 403
        let r1 = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: evil.rebind.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        assert!(r1.starts_with("HTTP/1.1 403"), "external Host: {r1}");

        // 2) Cross-origin login rejected with 403
        let r2 = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        assert!(r2.starts_with("HTTP/1.1 403"), "cross-origin: {r2}");

        // 3) CORS-simple text/plain login rejected with 415
        let r3 = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        assert!(r3.starts_with("HTTP/1.1 415"), "text/plain: {r3}");

        // 4) Legitimate LAN JSON login still works (401 on wrong password, NOT locked out by rejected requests above)
        let r4 = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1:9090\r\nOrigin: http://192.168.0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        assert!(r4.starts_with("HTTP/1.1 401"), "valid JSON login: {r4}");

        worker.join().unwrap();
    }

    #[test]
    fn audit_fix_h06_core_upload_in_destructive_paths() {
        assert!(DESTRUCTIVE_PATHS.contains(&"/api/clash/core/upload"));
    }

    #[test]
    fn audit_fix_m01_is_lan_origin_handles_ipv6_and_rejects_control_chars() {
        assert!(is_lan_origin("http://[::1]:9090"));
        assert!(is_lan_origin("http://[::1]"));
        assert!(is_lan_origin("http://192.168.0.1:8080"));
        assert!(!is_lan_origin("http://localhost:80\nX-Injected: yes"));
        assert!(!is_lan_origin("http://localhost:80\rX-Injected: yes"));
        assert!(!is_lan_origin("http://localhost:80/extra"));
        assert!(!is_lan_origin("http://localhost:99999"));
        assert!(Header::from_bytes("X-Test", "a\nb").is_err());
        assert!(Header::from_bytes("X-Test", "a\rb").is_err());

        // Bare CR on wire must be rejected by tiny_http (never reflected).
        let wire = raw_exchange(
            b"OPTIONS /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:80\rX-Injected: yes\r\nConnection: close\r\n\r\n",
            |_| panic!("bare-CR request must not reach handler"),
        );
        assert!(
            !wire.contains("X-Injected"),
            "wire leaked CR injection: {wire:?}"
        );
    }

    #[test]
    fn audit_fix_m03_tiny_http_rejects_cl_te_dup_cl_and_bogus_te() {
        let r1 = raw_exchange(
            b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            |_| panic!("CL+TE must be rejected"),
        );
        assert!(r1.starts_with("HTTP/1.1 400"), "CL+TE: {r1}");

        let r2 = raw_exchange(
            b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            |_| panic!("duplicate CL must be rejected"),
        );
        assert!(r2.starts_with("HTTP/1.1 400"), "dup CL: {r2}");

        let r3 = raw_exchange(
            b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n",
            |_| panic!("unsupported TE must be rejected"),
        );
        assert!(r3.starts_with("HTTP/1.1 400"), "bogus TE: {r3}");
    }

    #[test]
    fn audit_fix_v2_h03_small_cl_500_slow_trickle_times_out_within_3s() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let state = test_state();

        let worker = std::thread::spawn(move || {
            let start = Instant::now();
            let req = server
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            handle_request(req, &state);
            start.elapsed()
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // Content-Length: 500 (<= 1024) previously blocked inside tiny_http::request::new_request
        // before handle_request's 2s UNAUTH_BODY_DEADLINE could run.
        client
            .write_all(
                b"POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n",
            )
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let trickle = {
            let mut c = client.try_clone().unwrap();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) && c.write_all(b" ").is_ok() {
                    std::thread::sleep(Duration::from_millis(250));
                }
            })
        };
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp);
        stop.store(true, Ordering::Relaxed);
        let _ = trickle.join();
        let elapsed = worker.join().unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 408"), "got {resp_str}");
        assert!(
            elapsed < Duration::from_secs(3),
            "expected small-CL handler released within 3s, took {elapsed:?}"
        );
    }

    #[test]
    fn audit_fix_v2_m03_unread_chunked_body_abandons_keepalive_preventing_smuggling() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let state = test_state();

        let worker = std::thread::spawn(move || {
            let req = server
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            // Rejects with 401 BEFORE reading the chunked body.
            handle_request(req, &state);
            // If keep-alive were NOT abandoned on drop of unread ChunkedBodyReader,
            // the remaining chunk payload would be parsed as a second HTTP request!
            server
                .recv_timeout(Duration::from_millis(300))
                .unwrap()
                .is_some()
        });

        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // Send an unauthenticated chunked POST whose chunk body starts with a valid HTTP/1.1 request line.
        let smuggled = "GET /api/auth/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let payload = format!(
            "POST /api/device/reboot HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            smuggled.len(),
            smuggled
        );
        c.write_all(payload.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        let saw_second_req = worker.join().unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"), "got {resp}");
        assert!(
            !saw_second_req,
            "unread chunked body MUST abandon keep-alive so chunk bytes cannot become a second request"
        );
    }

    #[test]
    fn audit_fix_v2_h05_tailscale_magicdns_and_ipv6_ula_allowed_while_foreign_ts_rejected() {
        crate::tailscale::set_own_dns_names(&["u60pro.tail1234.ts.net", "u60pro"]);
        assert!(is_allowed_host(Some("u60pro.tail1234.ts.net:9090")));
        assert!(is_allowed_host(Some("U60PRO.TAIL1234.TS.NET:9090")));
        assert!(is_allowed_host(Some("u60pro:9090")));
        assert!(is_lan_origin("http://u60pro.tail1234.ts.net:8080"));
        assert!(is_lan_origin("http://u60pro:8080"));
        assert!(is_lan_origin("http://[fd12:3456:789a::1]:8080"));
        assert!(is_allowed_host(Some("[fd12:3456:789a::1]:9090")));
        assert!(!is_allowed_host(Some("other-node.tail1234.ts.net:9090")));
        assert!(!is_lan_origin("http://other-node.tail1234.ts.net:8080"));
        assert!(!is_lan_origin("http://[2001:4860:4860::8888]:8080"));
        crate::tailscale::set_own_dns_names(&[]);
    }

    #[test]
    fn audit_fix_v3_tiny_http_idle_conn_flood_returns_503_and_does_not_starve_other_clients() {
        // Bind on 0.0.0.0:0 so Linux loopback lets us connect from distinct peer IPs
        // (attacker on 127.0.0.1 vs legitimate peer on 127.0.0.2).
        let server = Arc::new(tiny_http::Server::http("0.0.0.0:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let state = test_state();

        let srv = Arc::clone(&server);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                if let Ok(Some(req)) = srv.recv_timeout(Duration::from_millis(50)) {
                    handle_request(req, &state);
                }
            }
        });

        // Attacker opens 80 idle TCP connections from 127.0.0.1 sending zero bytes.
        // Per-IP cap (32) must fast-reject excess sockets with CORS-annotated JSON 503 instead
        // of pinning 80 threads.
        let mut held = Vec::new();
        let mut fast_503 = 0usize;
        let mut cors_json_503 = 0usize;
        for _ in 0..80 {
            let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            held.push(s);
        }
        // Give accept thread a brief moment to process all 80 sockets, then inspect excess sockets.
        std::thread::sleep(Duration::from_millis(120));
        for s in held.iter_mut().skip(32) {
            let mut buf = [0u8; 512];
            if let Ok(n) = s.read(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..n]);
                if text.starts_with("HTTP/1.1 503") {
                    fast_503 += 1;
                    if text.contains("Access-Control-Allow-Origin: *")
                        && text.contains(r#"{"ok":false"#)
                    {
                        cors_json_503 += 1;
                    }
                }
            }
        }
        assert!(
            fast_503 >= 40 && cors_json_503 == fast_503,
            "expected excess idle connections from one IP to receive fast CORS JSON 503, got {fast_503} (cors_json={cors_json_503})"
        );

        // Meanwhile, a legitimate client from another IP (127.0.0.2 bound as source IP)
        // must be served immediately!
        let t0 = Instant::now();
        let mut legit = {
            use std::os::unix::io::FromRawFd;
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                assert!(fd >= 0);
                let src = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes([127, 0, 0, 2]),
                    },
                    sin_zero: [0; 8],
                };
                assert_eq!(
                    libc::bind(
                        fd,
                        (&src as *const libc::sockaddr_in).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                    ),
                    0
                );
                let dst = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                    },
                    sin_zero: [0; 8],
                };
                assert_eq!(
                    libc::connect(
                        fd,
                        (&dst as *const libc::sockaddr_in).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                    ),
                    0
                );
                TcpStream::from_raw_fd(fd)
            }
        };
        legit
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        legit
            .write_all(
                b"OPTIONS /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let mut resp = String::new();
        let _ = legit.read_to_string(&mut resp);
        let elapsed = t0.elapsed();
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "legitimate peer must get 200 OK during 64-conn flood, got {resp:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "legitimate peer must not stall behind idle flood (took {elapsed:?})"
        );

        drop(held);
        stop.store(true, Ordering::Relaxed);
        let _ = worker.join();
    }

    #[test]
    fn audit_fix_v3_host_whitelist_allows_configured_extra_hosts() {
        {
            let mut hosts = extra_allowed_hosts().lock().unwrap();
            hosts.push("u60router.lan".into());
            hosts.push("u60router".into());
        }
        assert!(is_allowed_host(Some("u60router.lan:9090")));
        assert!(is_allowed_host(Some("U60ROUTER:9090")));
        assert!(is_lan_origin("http://u60router.lan:8080"));
        assert!(!is_allowed_host(Some("evil.example:9090")));
        extra_allowed_hosts()
            .lock()
            .unwrap()
            .retain(|h| h != "u60router.lan" && h != "u60router");
    }

    #[test]
    fn audit_fix_v3_taskpool_burst_does_not_head_of_line_block_legit_request() {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let state = test_state();

        let srv = Arc::clone(&server);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                if let Ok(Some(req)) = srv.recv_timeout(Duration::from_millis(20)) {
                    handle_request(req, &state);
                }
            }
        });

        // 5 consecutive tight bursts of 4 idle sockets + 1 immediate legit request on socket #5:
        // TaskPool must spawn worker #5 immediately rather than queueing behind the 4 idle sockets.
        for trial in 0..5 {
            let mut idle = Vec::new();
            for _ in 0..4 {
                idle.push(TcpStream::connect(("127.0.0.1", port)).unwrap());
            }
            let t0 = Instant::now();
            let mut legit = TcpStream::connect(("127.0.0.1", port)).unwrap();
            legit
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            legit
                .write_all(
                    b"OPTIONS /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            let mut resp = String::new();
            let _ = legit.read_to_string(&mut resp);
            let elapsed = t0.elapsed();
            drop(idle);
            assert!(
                resp.starts_with("HTTP/1.1 200") && elapsed < Duration::from_millis(500),
                "trial {trial}: conn #5 head-of-line blocked for {elapsed:?} behind 4 burst idle sockets (resp={resp:?})"
            );
        }

        stop.store(true, Ordering::Relaxed);
        let _ = worker.join();
    }

    #[test]
    fn round1_c1_shutdown_server_releases_bound_socket_immediately_for_rebind() {
        let (server, shutdown_handle) = bind_server_with_shutdown_handle("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap().to_string();
        let server = Arc::new(server);
        // Give the accept thread a brief moment to enter blocking accept().
        std::thread::sleep(Duration::from_millis(20));

        let t0 = Instant::now();
        shutdown_server_and_release(server, shutdown_handle);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "shutdown_server_and_release must wake accept() immediately, took {elapsed:?}"
        );

        // Immediately rebinding the exact same address must succeed without EADDRINUSE.
        let (rebound, rebound_handle) = bind_server_with_shutdown_handle(&addr)
            .expect("exact same IP:port must be immediately rebindable after shutdown");
        shutdown_server_and_release(Arc::new(rebound), rebound_handle);
    }
}
