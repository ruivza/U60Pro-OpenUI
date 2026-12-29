# Technical Reference (`ruivza/U60Pro-OpenUI`)

[简体中文 README](../README.md) | [繁體中文 README](../README.zh-TW.md) | [English README](../README.en.md)

This document details the architecture, netfilter/routing invariants, security hardening, resource footprint, and verification suite added in `ruivza/U60Pro-OpenUI` on top of [`wgltony/U60Pro-OpenUI`](https://github.com/wgltony/U60Pro-OpenUI) (`v1.2.9`).

---

## 1. Overview & Design Principles

Compared with upstream `v1.2.9`, this repository introduces two major layers without adding a single new Rust crate dependency (`Cargo.toml` dependencies remain unchanged; DNS probing, Seccomp-BPF installation, and `/proc` socket inspection are implemented with `std` + existing `libc`):

1. **Encrypted DNS (Local DNS + Remote DNS over DoH / DoT / DoQ)**:
   - Runtime-only Local DoH via a checksum-pinned static aarch64 SmartDNS binary (`Release48.5`).
   - Managed 3-mode Clash DNS (`rule`, `global`, `direct`) integrated with Mihomo.
   - Optional isolated WireGuard Remote DoH locked into routing `table 10420`.
2. **Multi-Round Security & ZTE B31 Stability Hardening**:
   - Hardening of the embedded HTTP server (`vendor/tiny_http` + `agent/src/server.rs`), authentication, Clash subscription/core validation, clock synchronization, Wi-Fi relay, SMS encoding/decoding, USB/eSIM/IMEI/transaction tooling, and B31-specific firewall invariants.

### Router Zero-Intrusion Redlines

All DNS additions strictly preserve the stock safety boundaries documented in [SAFETY.md](SAFETY.md):

- **Never** writes UCI `dhcp` configuration.
- **Never** edits `/etc/resolv.conf`.
- **Never** restarts or reconfigures stock `dnsmasq` (reads `/etc/hosts` and `/tmp/dhcp.leases` read-only).
- **Never** adds `/etc/rc.local` entries, `/etc/init.d/*` services, or touches `zte_topsw_daemon.conf`.
- **Never** mutates global kernel `sysctl` (such as `net.ipv4.tcp_fastopen`).
- **Never** edits stock firewall chains in place—only attaches/detaches owned runtime `OUDNS_*` jumps that clear cleanly on disable or reboot.

---

## 2. Encrypted DNS Architecture (`agent/src/dns_doh.rs`)

### 2.1 Dual Isolated SmartDNS Instances

SmartDNS (`Release48.5`, build `1.2026.11.20-0147`, static-pie ELF64 aarch64, SHA-256 pinned in [scripts/prepare-smartdns.py](../scripts/prepare-smartdns.py)) is deployed to `/data/bin/smartdns` and supervised directly by `zte-agent`. Runtime configs and PID files live exclusively in tmpfs (`/tmp/openui-dns/`); persistent settings live in `/data/local/tmp/openui-dns/config.json` (`0700`).

| Instance | Bind Ports | Cache & Persistence | `SO_MARK` (Decimal) | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Local SmartDNS** | `0.0.0.0:6053` (UDP/TCP)<br>`127.0.0.1:6055` (UDP `-no-cache`) | `cache-size 4096`, `serve-expired yes`, `cache-persist no`, `log-file /dev/null` | `268435456` (`0x10000000`) | Encrypts router-host and direct LAN queries; preserves `/etc/hosts` (firmware lock) and `/tmp/dhcp.leases` (`local-domain lan`) |
| **WireGuard Remote SmartDNS** | `0.0.0.0:6054` (UDP/TCP)<br>`127.0.0.1:6056` (UDP `-no-cache`) | `cache-size 2048`, `serve-expired yes` (`3600 s`), `cache-persist no`, `log-file /dev/null` | `1073741824` (`0x40000000`) | Optional encrypted DNS for WireGuard-routed clients; bootstrap uses tunnel `t.dns` inside `ou-wg0` |

> **Implementation notes:**
> - Non-mDNS high ports (`6053` / `6054` / `6055` / `6056`) avoid collisions with mDNS (`5353/udp`).
> - SmartDNS parses `-set-mark` via base-10 `atoi` (`0x...` silently becomes `0`), so decimal marks are always rendered.
> - Listener readiness is verified by matching `/proc/<pid>/fd` socket inodes against `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` (`pid_owns_listeners()`), preventing false positives if another process holds the port.

### 2.2 Per-Process Seccomp-BPF TFO Mitigation

SmartDNS `Release48.5` unconditionally enables client-side TCP Fast Open (`TCP_FASTOPEN_CONNECT`) on TCP/TLS/HTTPS upstream sockets. ZTE B31 ships with `net.ipv4.tcp_fastopen=1` and `tcp_fastopen_blackhole_timeout_sec=0`; cellular roaming middleboxes frequently drop TFO SYN packets for ~6 s, colliding with SmartDNS's 6 s connect timeout and causing intermittent `RCODE 2` failures.

In `start_smartdns()` (`Command::pre_exec`), the agent installs a minimal **10-instruction Seccomp-BPF filter** (`install_disable_tfo_seccomp()`) on the SmartDNS child process only:

- Checks `AUDIT_ARCH` (`aarch64` / `x86_64`), `SYS_setsockopt`, and the low 32 bits of `args[1]` (`IPPROTO_TCP`) and `args[2]` (`TCP_FASTOPEN_CONNECT = 30`) to match Linux kernel `int` truncation.
- Returns `SECCOMP_RET_ERRNO | ENOPROTOOPT` for that single socket option and `SECCOMP_RET_ALLOW` for all other syscalls.
- SmartDNS cleanly falls back to standard TCP handshakes without changing global sysctl. Startup logs a warning if `/proc/<pid>/status` does not report `Seccomp: 2`.

### 2.3 Netfilter Chains, `fwmark` Layout & Strict Hook Ordering

#### `fwmark` Bit Map

| Mark / Mask | Owner | Usage |
| :--- | :--- | :--- |
| `0x00000100` (written as `0x100/0xffffffff` by stock) | ZTE B31 `mark_not_accel` | Stock acceleration bypass on ports 22/53/80/443/8080/123 & ICMP |
| `0x00080000/0x00ff0000` | Tailscale | Tailscale outbound traffic exempted from `OUDNS_OUT` |
| `0x10000000` (bit 28) | OpenUI Local DoH (`BYPASS_MARK`) | Local SmartDNS upstream & bootstrap packets; breaks loops in `OUDNS_OUT` |
| `0x20000000` (bit 29) | OpenUI Clash (`OUCL_*`) | Clash-routed LAN traffic |
| `0x40000000` (bit 30) | OpenUI WireGuard (`OUWG_*`) | WireGuard-routed LAN traffic & WG SmartDNS (`:6054`) outbound sockets |

#### Packet Flow

```mermaid
flowchart TD
    LAN["LAN Clients (br-lan)"] --> MANGLE["mangle PREROUTING\nStock mark_not_accel -> Appended OUWG_MARK / OUCL_MARK"]
    MANGLE -->|"Unmarked (0/0x60000000) port 53"| OUDNS_LAN["nat OUDNS_LAN\nREDIRECT -> :6053"]
    MANGLE -->|"Unmarked & outside DoH scope"| OUUP_DNS["nat OUUP_DNS\nWi-Fi Relay DHCP DNS"]
    MANGLE -->|"Clash mark (0x20000000) port 53"| OUCL_DNS["nat OUCL_DNS\nDNAT -> 198.19.0.53 (Mihomo)"]
    MANGLE -->|"WG mark (0x40000000) port 53"| OUWG_DNS["nat OUWG_DNS\nPlain DNAT or REDIRECT -> :6054"]

    HOST["Router Host (OUTPUT port 53)"] --> OUDNS_OUT["nat OUDNS_OUT\nExempt 0x10000000 / 0x40000000 / TS_MARK / 100.100.100.100 (if tailscale0) / br-lan IP"]
    OUDNS_OUT --> SD_LOCAL["SmartDNS Local (:6053 / Probe :6055)\nSeccomp no-TFO | mark 268435456"]
    OUDNS_LAN --> SD_LOCAL
    SD_LOCAL --> WAN["WAN / Wi-Fi Uplink"]

    OUWG_DNS --> SD_WG["SmartDNS WG Remote (:6054 / Probe :6056)\nSeccomp no-TFO | mark 1073741824"]
    SD_WG -->|"ip rule 10420"| T10420["table 10420\ndefault dev ou-wg0 + unreachable default"]
```

#### Critical Hook-Ordering & Fail-Closed Invariants

1. **B31 `mark_not_accel` survival & IPA offload bypass (`agent/src/egress.rs`, `agent/src/clash_diag.rs`)**:
   - `{p}_MARK` (`OUWG_MARK` / `OUCL_MARK`) is **appended** at the end of `mangle PREROUTING` (`-A PREROUTING -j {p}_MARK`) instead of inserted at position 1. Stock `mark_not_accel` runs first, then `{p}_MARK` sets both its dedicated tunnel bit and `0x100` (`--set-xmark 0x40000100/0x40000100` / `0x20000100/0x20000100`) so Qualcomm IPA/SFE hardware offload never bypasses `mangle PREROUTING` on tunnel-routed QUIC (`UDP/443`), WebRTC, or push flows, while unselected direct clients keep full hardware acceleration.
   - `{p}_MSS` (`mangle FORWARD`) clamps outbound `SYN` (`-o {iface}`) via `--clamp-mss-to-pmtu` and clamps inbound `SYN,ACK` (`-i {iface}`) explicitly to `tunnel_mtu - 40` (`-m tcpmss --mss (mss+1):65535 -j TCPMSS --set-mss mss`, falling back to `--set-mss mss`), because Linux `xt_TCPMSS` `tcpmss_reverse_mtu()` zeros `flowi4_mark` and would otherwise clamp inbound `SYN,ACK` to `table main`'s WAN MTU (`1280`/`1500`) instead of the tunnel MTU (`1220`/`1200`). Dynamic MTU adjustments refresh `{p}_MSS` in place via `mss_update_script()`.
   - Both `egress::health_check()` and `clash_diag::hook_last()` verify exact unconditional jump placement and re-apply if firmware appends a new mark writer after `{p}_MARK`.
2. **Mark-independent MAC kill-switches (`agent/src/egress.rs`)**:
   - Even if a rogue stock rule later wipes a tunnel fwmark, `{p}_FWD` enforces a MAC-based `REJECT` for selected LAN clients attempting to egress outside `{iface}` / `tailscale0` / `br-lan`.
   - `{p}_DNS4` enforces both fwmark-based and MAC-based `REJECT` for `br-lan` UDP/TCP queries to **both `:53` and `:6053`** (blocking fallback to stock dnsmasq or Local DoH).
   - Transition guard `hold()` (`{p}_HD`) likewise blocks both `:53` and `:6053`.
3. **Cross-module hook order enforcement**:
   - `filter FORWARD`: `OUUP_FWD` (Wi-Fi uplink) is always inserted **after** `OU(WG|CL)_(FWD|HOLD)` (`agent/src/wifi_uplink.rs`) so Wi-Fi relay `ACCEPT` cannot short-circuit tunnel kill-switches.
   - `filter INPUT`: `OUDNS_IN` is always inserted **after** `OU(WG|CL)_(DNS4|HD)` (`agent/src/dns_doh.rs`) so tunnel-protected clients cannot dial `:6053` before `{p}_DNS4` rejects them (`OUUP_IN` matches only `-i ou-sta0` and is allowed ahead).
   - `egress::claim()` (`has_foreign_firewall_conflict()`) ignores OpenUI sibling bypass references (`OUDNS_*` / `OUUP_*`) while rejecting genuine external conflicts.
4. **Owned `OUDNS_*` chains**:
   - `OUDNS_IN` (`filter INPUT`): allows `lo` & `br-lan` to `:6053`, allows `lo` & `0x40000000`-marked `br-lan` to `:6054`, drops all external/WAN traffic to `:6053`/`:6054`.
   - `OUDNS_LAN` (`nat PREROUTING`): redirects unmarked (`0/0x60000000`) `br-lan` port-53 traffic (all destinations, or `-d <lan_ip>/32` in router-only mode) to `:6053`.
   - `OUDNS_OUT` (`nat OUTPUT`): exempts `BYPASS_MARK`, `WG_MARK`, `TS_MARK`, `100.100.100.100/32` (only when `ip -4 route get 100.100.100.100` confirms `dev tailscale0`, avoiding carrier CGNAT leaks), and `<lan_ip>/32` (so Clash managed private DNS reaches `br-lan` dnsmasq); redirects remaining host port-53 queries to `:6053`.
   - `OUDNS_DNS6` (`ip6tables INPUT`) & `OUDNS_V6DNS` (`ip6tables FORWARD`): rejects direct LAN IPv6 port-53 queries when `block_lan_ipv6_dns` is enabled (AAAA records still resolve over IPv4 DoH).

### 2.4 Fail-Open Supervisor, Probe Cadence & Coexistence

- **Uncached health probes**: Pure-Rust RFC 1035 UDP queries sent concurrently to `127.0.0.1:6055` (`4 s` timeout, Local DoH) and `127.0.0.1:6056` (`5 s` timeout, WG Remote DoH), both `-no-cache`, ensuring `serve-expired yes` never masks upstream outages and a stalled VPN never delays Local DoH fail-open.
- **Cold-start warmup**: When any upstream is hostname-based, `RCODE 2` responses during the first `8 s` (`pending_server` promotion in SmartDNS) are retried every `500 ms`, aborting only on `SETTINGS_EPOCH` updates (never starved by non-config `clock_sync` / `wireguard` wakes).
- **Adaptive probe cadence & wedged-socket self-heal**:
  - Healthy steady-state: **30 s** (allows cellular baseband sleep while keeping worst-case 2-strike fail-open under ~47 s — strictly inside stock `zte_cutoff_protect`'s 60 s reboot budget), plus immediate probes on WAN route/IP changes (`EgressChangeTracker`), large clock steps (`|delta| >= 60 s`), and WireGuard endpoint refreshes.
  - First failure / startup / wake: **5 s** (trimmed by elapsed probe time with a `1 s` floor so strike 2 does not pad an extra 5 s sleep); **2 consecutive failures** trigger automatic fail-open: Local DoH withdraws `OUDNS_*` interception hooks cleanly FIRST and WG Remote DoH switches `OUWG_DNS` back to tunnel plaintext `t.dns` (still 100% inside `ou-wg0`). Strictly **after** failing open, a rate-limited forced SmartDNS restart (`60 s` → `300 s` cooldown) clears wedged HTTP/2/TLS sockets with zero client blackhole window.
  - Sustained outage: progressive backoff **15 s → 30 s → 60 s**.
- **Race & blackhole prevention**:
  - Settings updates re-check `revision` and dynamic gates after probes before applying rules.
  - On disable or corrupt persisted config, `OUDNS_*` hooks are detached **before** stopping SmartDNS `:6053` (leaving `:6054` intact if WG Remote DoH is active).
- **Dynamic suppression & Wi-Fi relay coordination**:
  - Automatically pauses when `!clock_sync::clock_plausible()`, `tailscale::exit_node_active()`, or `wifi_uplink::portal_active()`.
  - Publishes exact `UplinkCoverage { lan_all, lan_router_ip, host }` to `wifi_uplink.rs` so `OUUP_DNS` / `OUUP_OUT` yield **only** for the traffic slice Local DoH actively intercepts.

### 2.5 Managed Clash DNS (`agent/src/clash_config.rs`, `agent/src/clash.rs`)

When `clash_dns_policy == "managed"`, `clash_config::compose()` generates a mode-aware Mihomo `dns:` block (`use-hosts: true`, `use-system-hosts: true`, `prefer-h3: false`, `proxy-server-nameserver` & `direct-nameserver` = `local_servers#DIRECT`):

| Clash `proxy_mode` | `respect-rules` | Primary `nameserver` | `nameserver-policy` |
| :--- | :--- | :--- | :--- |
| **`rule`** | `true` | `remote_servers` | Private LAN domains → `<br-lan IP>#DIRECT` (fallback `system`); `+.ts.net` → `100.100.100.100#DIRECT` (when `tailscale0` routed); `geosite:cn` (or `+.cn`) & `+.tailscale.com` → `local_servers#DIRECT` |
| **`global`** | `true` | `remote_servers` | Private LAN domains → `<br-lan IP>#DIRECT`; `+.ts.net` → `100.100.100.100#DIRECT`; `+.tailscale.com` → `local_servers#DIRECT` (no `geosite:cn` leak) |
| **`direct`** | `false` | `local_servers#DIRECT` | Private LAN domains → `<br-lan IP>#DIRECT`; `+.ts.net` → `100.100.100.100#DIRECT` |

- Switching `proxy_mode` in managed mode triggers a full profile recompose and hot reload (`PUT /configs?force=true`).
- The Clash supervisor tracks `COMPOSED_PRIVATE_DNS` (committed only after `mihomo` actually reloads) and automatically recomposes on `br-lan` IP or `tailscale0` route changes using a dedicated `15 s` `dns_retry_at` timer so transient DNS reloads never delay crash recovery.
- `DEFAULT_FAKE_IP_FILTER` is expanded to `+.lan`, `+.local`, `+.home.arpa`, `+.ts.net`, `+.tailscale.com`, `+.ztedevice.com`, `+.zte.home`, `captive.apple.com`, `connectivitycheck.gstatic.com`, merged with subscription entries and user `extra_fake_ip_filter`.

### 2.6 WireGuard Remote DoH (`agent/src/wireguard.rs`)

- **Arm before spawn & fail-open-until-verified**: Both `wireguard::apply_with_endpoint()` and `reapply_policy_locked()` call `EGRESS.arm_table_killswitch()` (creating `unreachable default metric 32760`, `default dev ou-wg0 metric 10`, `ip rule 10420`, `OUWG_V6OUT`, and `OUWG_NAT`) **before** starting SmartDNS `:6054`, ensuring even the first bootstrap packet cannot fall through to `table main`. `OUWG_DNS` stays on tunnel plaintext `t.dns` (still 100% inside `ou-wg0`) until live uncached `:6056` probing confirms Remote DoH is healthy and the system clock is plausible (`WG_REMOTE_READY`), preventing cold-boot or domain-preset `SERVFAIL` blackholes.
- **In-place reload safety**: `reapply_policy_locked()` uses `EGRESS.cleanup_firewall_only()` so `ip rule 10420`, `OUWG_NAT`, and `OUWG_V6OUT` stay armed across policy switches; if `:6054` fails to start or fails 2 health probes, `OUWG_DNS` switches cleanly to plaintext tunnel DNAT (`t.dns`) before any forced `:6054` restart.
- **Teardown & atomic supervision**: `apply()` stops `:6054` via `sync_wg_remote_quiet(None)` before removing `table 10420`. The DNS supervisor drives `wireguard::reconcile_remote_doh()` under `transition::try_lock()` -> `wireguard::LOCK` (`RemoteDohOutcome::{Busy, Applied}`), immediately stopping `:6054` if `ou-wg0` or `ip rule 10420` disappears externally and detaching `OUWG_DNS` before stopping `:6054` on disable.

### 2.7 HTTP API Surface

- `GET /api/dns/doh`: returns settings, optimistic `revision`, SmartDNS install/version/PID/uptime/RSS stats, active/health/suppression flags, and active backend/mode context.
- `PUT /api/dns/doh`: requires `expected_revision` (returns `409` on stale writes), strictly validates encrypted URLs (`https://`, `h3://`, `tls://`, `quic://`, rejecting loopback/reserved/Fake-IP/shell-metacharacters/numeric IP shorthands) and IPv4 bootstraps, wakes the supervisor, and propagates reloads to Clash / WireGuard without holding `SETTINGS_LOCK`.
- `POST /api/dns/doh/test`: runs live uncached dual-path probes for Local DoH (`:6055` or Clash fallback) and Remote DoH (`:6056` or Clash `/dns/query`), returning `via`, `latency_ms`, `ips`, and `error`.

---

## 3. Security & Stability Hardening (Beyond Upstream `v1.2.9`)

| Area | Key Hardening Changes | Primary Files |
| :--- | :--- | :--- |
| **HTTP Server & `tiny_http`** | Per-IP concurrency cap (`16`, normalizing IPv4-mapped IPv6); bounded worker pool (`MIN=4`, `MAX=64`, backlog `MAX=128`) with fast non-blocking `503`; burst head-of-line fix (`queue.len() >= waiting`); tight timeouts (`5 s` first-byte, `2 s` under pressure `>= 32`, `10 s` header with `250 ms` throttled `SO_RCVTIMEO`, `2 s / 4 KiB` unauth body, `45 s / 1 MiB` auth body, `600 s` streaming upload); RFC 9112 framing checks (reject `CL+TE`, duplicate `CL`, unsupported `TE`, bare CR/LF, header CTL bytes); `ChunkedBodyReader` calls `abandon()` on unread drop to block keep-alive smuggling; DNS rebinding `Host` whitelist (LAN/loopback/tailnet IP & MagicDNS/UCI hostname/`ZTE_AGENT_ALLOWED_HOSTS`) + strict origin & `application/json` on unauth POST; `/api/clash/core/upload` added to `DESTRUCTIVE_PATHS` (`X-Confirm: true`). | `vendor/tiny_http/src/{lib,client,request,common,connection}.rs`, `vendor/tiny_http/src/util/{task_pool,equal_reader}.rs`, `agent/src/server.rs`, `agent/src/tailscale.rs` |
| **Authentication** | Switched all token/lockout timers from `SystemTime` to monotonic `Instant`; refuses empty password; added global cross-IP PIN lockout with exponential backoff (`30 s → 60 s → ... → 900 s`, 1 h quiet TTL); scrubs `ZTE_AGENT_PASSWORD` and `ZTE_AGENT_PIN` from process env on the single startup thread. | `agent/src/auth.rs`, `agent/src/main.rs` |
| **Clash Config & Core** | Explicit SSRF & path-traversal validation in `parse()` plus defense-in-depth sanitization in `compose()` (blocks loopback, unspecified, link-local, `198.18/15`, IPv6 zone-IDs, IPv4-compat IPv6, decimal/octal/hex IP shorthands, backslash authority differentials, `..`, hidden segments, and 8 reserved mihomo filenames, while allowing self-hosted LAN NAS / Tailnet converters); pre-execution `check_mihomo_static()` verifies ELF64 program headers, `PT_LOAD`, system-only `PT_INTERP`, and Go buildinfo+Mihomo or `UPX!` markers; `env_clear()` in `run_version()` & `test_profile()`. | `agent/src/clash_config.rs`, `agent/src/clash_core.rs`, `agent/src/clash.rs` |
| **Clock Sync** | Adds upper bound `CEILING = FLOOR + 25y` (2051-06); requires 2-source `120 s` quorum for plausible clocks; permits single-source bootstrap only when local clock is outside `[FLOOR, CEILING]`; enables bidirectional correction (fixes B31 +8 h fast RTC skew) and wakes `dns_doh` after sync. | `agent/src/clock_sync.rs` |
| **Wi-Fi Relay & Band Guard** | Byte-safe `dechunk_bytes()` before lossy UTF-8 conversion (prevents UTF-8/GBK captive-portal panics) + `catch_unwind` supervisor fail-closed recovery; `udhcpc` hook refuses to bind addresses overlapping `br-lan`; skips 3 s shell forks when already cleared; `relay-band-guard.sh` retains `$STATE` until `uci_resume` / reload / hostapd enable succeed. | `agent/src/wifi_uplink.rs`, `scripts/device/relay-band-guard.sh` |
| **SMS Codec** | Uses `.encode_utf16()` in `sms.rs` for valid UTF-16BE surrogate pairs (non-BMP emoji); web decoder switches to `String.fromCharCode`, stops short-circuiting `GSM7_default`, and distinguishes pure-digit UCS-2 alphanumeric sender IDs/numbers from plain numbers, OTPs, and hex words. | `agent/src/sms.rs`, `web-app/src/data/api.ts` |
| **USB / eSIM / IMEI / Tooling** | Blocks NCM everywhere on B31 (`firmware_switch_only()`); confines `GadgetSnapshot` paths and symlink targets; eSIM uses curl `data-raw` + control-char escaping + header validation; IMEI `Action::Check` retires `Stage::Complete` journal in a single `inspect()` session only when `cid` + `mode` match and `config_flag == 0`; `zte_config.c` permits `EFS_SYNC` (48/49) during interrupted pre-commit cleanup (with `SIGNAL_PRE_COMMIT` C test & updated `PROVENANCE.json`); `transaction.sh` persists `need-http-restart` and avoids `ENOTDIR` when restoring directories over files/symlinks; Tauri `bundle.rs` uses `MultiGzDecoder` with trailing-byte verification; `offline-adb` blocks trailing-slash hardlink aliases. | `agent/src/usb.rs`, `agent/src/esim.rs`, `agent/src/imei.rs`, `agent/src/imei/store.rs`, `tools/imei-native/src/zte_config.c`, `scripts/device/transaction.sh`, `installer/src-tauri/src/bundle.rs`, `scripts/offline-adb/*.py` |

---

## 4. Resource Footprint & Deployment Mechanics

- **Storage**: `/data/bin/smartdns` (static-pie aarch64 binary, checksum-pinned in `scripts/prepare-smartdns.py`, hard cap 16 MiB) + `/data/local/tmp/openui-dns/config.json` (a few KB). Runtime configs/PIDs reside in tmpfs (`/tmp/openui-dns/`) with `cache-persist no` and `log-file /dev/null` (zero periodic flash wear).
- **Resident Processes & RAM**:
  - **Disabled (default)**: 0 extra processes, 0 extra RAM.
  - **Local DoH enabled**: +1 `smartdns` process (~6–7 MiB RSS, capped by `cache-size 4096`).
  - **WireGuard Remote DoH enabled (with WG up)**: +1 isolated `smartdns` process (~5 MiB RSS, capped by `cache-size 2048`).
- **Deployment & Rollback**:
  - `scripts/prepare-smartdns.py` caches verified binaries by SHA-256.
  - `install.sh` and `scripts/windows/deploy.ps1` prepare SmartDNS and pass `--smartdns` to `scripts/deploy-components.py` (gracefully continuing if SmartDNS download fails).
  - `scripts/deploy-components.py` verifies ELF64/static linkage/SHA-256, runs `/data/bin/smartdns.staged -v` on-device before atomic `mv`, supports `--skip-unchanged`, and recycles stale SmartDNS PIDs on upgrade.
  - `scripts/device/transaction.sh` includes `data/bin/smartdns` in transactional backup/rollback snapshots.

---

## 5. Verification & Test Suite

Compared with upstream `v1.2.9`, automated test coverage expanded as follows:

- **Rust unit tests (`agent/src`)**: `313 → 360` (+47 tests: 27 `audit_fix_*` security/stability tests + 20 DNS/egress/Clash/WireGuard/relay tests, including a real kernel `Command::pre_exec` Seccomp-BPF test).
- **Python unit tests (`tests/`)**: `103 → 105` (+2 tests covering SmartDNS checksum/`--skip-unchanged` deployment and transactional rollback).
- **C native transaction tests (`tools/imei-native/tests/`)**: +1 `SIGNAL_PRE_COMMIT` simulated-reboot durability test.
- **Linux kernel netns E2E test (`tests/doh-netns.sh`)**: 440-line 3-namespace (`client <-> router <-> upstream`) end-to-end suite verifying 11 scenarios: domain bootstrap zero-loop, LAN UDP/TCP & hardcoded `8.8.8.8` interception, router host encryption, Tailscale MagicDNS exemption, `/etc/hosts` & DHCP `.lan` preservation, WAN port isolation (`:6053`/`:6054`), IPv6 DNS guard, router-only mode, WireGuard Remote DoH surviving simulated B31 `mark_not_accel`, rogue post-mark-wipe MAC kill-switch, `ou-wg0` down fail-closed, and zero leftover chains after cleanup.

### Running Checks Locally

```sh
# Rust, Python, C, API contract, secret hygiene, and web dashboard checks
cargo test --locked -p zte-agent -p process-runner
python3 -m unittest discover -s tests -v
python3 tools/imei-native/tests/run_all.py
python3 scripts/check-api-contract.py
python3 scripts/check-device-secrets.py
(cd web-app && npm run build && npm run lint && npm test)

# Optional: real Linux netns DoH end-to-end verification (requires root / CAP_NET_ADMIN & dig/openssl)
BASE=/tmp/openui-doh-check
python3 scripts/prepare-smartdns.py --output "$BASE/smartdns"
OPENUI_DOH_TEST_SCRIPTS="$BASE" cargo test -p zte-agent export_doh_netns_scripts -- --exact
sudo BASE="$BASE" bash tests/doh-netns.sh
```
