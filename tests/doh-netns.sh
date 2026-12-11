#!/bin/bash
# End-to-end verification of Option A Local DNS + Remote DNS (DoH) on real Linux netns.
#
# Requires root (CAP_NET_ADMIN) and:
#   - $BASE/smartdns (aarch64 static SmartDNS binary, e.g. from scripts/prepare-smartdns.py)
#   - $BASE/{apply-full,apply-router-only,cleanup,hooks-full,wg-doh,wg-cleanup}.sh
#     (exported via: OPENUI_DOH_TEST_SCRIPTS=$BASE cargo test -p zte-agent export_doh_netns_scripts)
#   - python3, openssl, ip, iptables, ip6tables, dig
set -euo pipefail

BASE="${BASE:-/tmp/openui-doh-check}"
SMARTDNS="${SMARTDNS:-$BASE/smartdns}"
R="oudoh-check-r"
C="oudoh-check-c"
S="oudoh-check-s"
PIDS=""

cleanup() {
  for p in $PIDS; do
    kill "$p" 2>/dev/null || true
  done
  for p in $PIDS; do
    wait "$p" 2>/dev/null || true
  done
  for n in "$C" "$R" "$S"; do
    ip netns del "$n" 2>/dev/null || true
  done
  rm -f "$BASE"/ca.* "$BASE"/server.* "$BASE"/smartdns-*.conf "$BASE"/hosts "$BASE"/dhcp.leases \
        "$BASE"/mock_upstream.py "$BASE"/*.log "$BASE"/ready
}
trap cleanup EXIT HUP INT TERM

[ -x "$SMARTDNS" ] || { echo "FAIL: missing executable SMARTDNS=$SMARTDNS"; exit 1; }
for f in apply-full.sh apply-router-only.sh cleanup.sh hooks-full.sh wg-doh.sh wg-cleanup.sh; do
  [ -f "$BASE/$f" ] || { echo "FAIL: missing $BASE/$f (export with OPENUI_DOH_TEST_SCRIPTS=$BASE)"; exit 1; }
done
for cmd in ip iptables ip6tables openssl python3 dig; do
  command -v "$cmd" >/dev/null || { echo "FAIL: missing required command: $cmd"; exit 1; }
done

for n in "$R" "$C" "$S"; do
  if ip netns list | grep -q "^$n\b"; then
    echo "FAIL: test namespace $n already exists"
    exit 1
  fi
  ip netns add "$n"
  ip netns exec "$n" ip link set lo up
done

# ── Topology: C (LAN client) <-> R (br-lan / wan-test / ou-wg0) <-> S (upstream) ──
ip netns exec "$R" ip link add br-lan type bridge
ip netns exec "$R" ip link set br-lan up
ip netns exec "$R" ip address add 192.0.2.1/24 dev br-lan
ip netns exec "$R" ip -6 address add fd00:192::1/64 dev br-lan nodad

ip netns exec "$R" ip link add cl-r type veth peer name cl-c
ip netns exec "$R" ip link set cl-c netns "$C"
ip netns exec "$R" ip link set cl-r master br-lan
ip netns exec "$R" ip link set cl-r up

ip netns exec "$C" ip link set cl-c address 02:11:22:33:44:55
ip netns exec "$C" ip address add 192.0.2.2/24 dev cl-c
ip netns exec "$C" ip -6 address add fd00:192::2/64 dev cl-c nodad
ip netns exec "$C" ip link set cl-c up
ip netns exec "$C" ip route add default via 192.0.2.1
ip netns exec "$C" ip -6 route add default via fd00:192::1

ip netns exec "$R" ip link add wan-test type veth peer name wan-peer
ip netns exec "$R" ip link set wan-peer netns "$S"
ip netns exec "$R" ip address add 198.18.0.1/30 dev wan-test
ip netns exec "$R" ip -6 address add fd00:198::1/64 dev wan-test nodad
ip netns exec "$R" ip link set wan-test up
ip netns exec "$R" ip route add default via 198.18.0.2
ip netns exec "$R" ip -6 route add default via fd00:198::2

ip netns exec "$S" ip address add 198.18.0.2/30 dev wan-peer
ip netns exec "$S" ip -6 address add fd00:198::2/64 dev wan-peer nodad
ip netns exec "$S" ip link set wan-peer up
ip netns exec "$S" ip -6 route add fd00:192::/64 via fd00:198::1

# Simulated WireGuard tunnel link between R (ou-wg0) and S (wg-peer)
setup_wg_link() {
  ip netns exec "$R" ip link add ou-wg0 type veth peer name wg-peer
  ip netns exec "$R" ip link set wg-peer netns "$S"
  ip netns exec "$R" ip address add 10.200.0.1/24 dev ou-wg0
  ip netns exec "$R" ip link set ou-wg0 mtu 1280 up
  ip netns exec "$R" sh -c 'echo 2 > /proc/sys/net/ipv4/conf/ou-wg0/rp_filter'
  ip netns exec "$S" ip address add 10.200.0.2/24 dev wg-peer
  ip netns exec "$S" ip link set wg-peer up
  ip netns exec "$S" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/wg-peer/rp_filter'
}
setup_wg_link

# Upstream service IPs in S
ip netns exec "$S" ip address add 203.0.113.10/32 dev lo
ip netns exec "$S" ip address add 203.0.113.20/32 dev lo
ip netns exec "$S" ip address add 203.0.113.53/32 dev lo
ip netns exec "$S" ip address add 8.8.8.8/32 dev lo
ip netns exec "$S" ip address add 100.100.100.100/32 dev lo
ip netns exec "$S" ip -6 address add fd00:198::53/128 dev lo nodad
ip netns exec "$S" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/wan-peer/rp_filter'

ip netns exec "$R" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
ip netns exec "$R" iptables -t nat -A POSTROUTING -o wan-test -j MASQUERADE

# ── Test TLS CA + server cert with IP SANs (203.0.113.10, 203.0.113.20) ────────
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$BASE/ca.key" -out "$BASE/ca.pem" -days 2 \
  -subj "/CN=OpenUI-DoH-Test-CA" >/dev/null 2>&1
cat > "$BASE/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:203.0.113.10,IP:203.0.113.20,DNS:local-doh.test,DNS:remote-doh.test
EOF
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$BASE/server.key" -out "$BASE/server.csr" \
  -subj "/CN=203.0.113.10" >/dev/null 2>&1
openssl x509 -req -in "$BASE/server.csr" -CA "$BASE/ca.pem" -CAkey "$BASE/ca.key" \
  -CAcreateserial -out "$BASE/server.pem" -days 2 -extfile "$BASE/server.ext" >/dev/null 2>&1

# ── Mock upstream server in S (Local DoH, Remote DoH, plaintext traps, MagicDNS) ──
cat > "$BASE/mock_upstream.py" <<'PY'
import base64, http.server, socket, ssl, struct, sys, threading, urllib.parse
from pathlib import Path

BASE = Path(sys.argv[1])

def build_dns_reply(query: bytes, ipv4: str) -> bytes:
    if len(query) < 12:
        return b""
    txid = query[:2]
    # Walk QNAME
    i = 12
    while i < len(query) and query[i] != 0:
        if (query[i] & 0xC0) == 0xC0:
            i += 2
            break
        i += 1 + query[i]
    else:
        i += 1
    if i + 4 > len(query):
        return b""
    question = query[12 : i + 4]
    qtype, qclass = struct.unpack("!HH", query[i : i + 4])
    if qtype == 1 and qclass == 1:
        header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(ipv4)
        return header + question + answer
    # NOERROR empty answer for AAAA/HTTPS/etc.
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
    return header + question

def make_doh_handler(answer_ip: str, log_file: Path):
    class DohHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def _answer(self, wire: bytes):
            log_file.open("a").write(f"{self.client_address[0]}\n")
            resp = build_dns_reply(wire, answer_ip)
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            self._answer(self.rfile.read(n))
        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("dns", [""])[0]
            pad = "=" * ((4 - len(q) % 4) % 4)
            self._answer(base64.urlsafe_b64decode(q + pad))
        def log_message(self, *args):
            pass
    return DohHandler

def serve_doh(bind_ip: str, answer_ip: str, log_file: Path):
    srv = http.server.ThreadingHTTPServer((bind_ip, 443), make_doh_handler(answer_ip, log_file))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(BASE / "server.pem"), str(BASE / "server.key"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()

def serve_udp_dns(family, bind_ip: str, answer_ip: str, log_file: Path):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, 53))
    while True:
        data, addr = sock.recvfrom(4096)
        log_file.open("a").write(f"{addr[0]}\n")
        reply = build_dns_reply(data, answer_ip)
        if reply:
            sock.sendto(reply, addr)

def serve_tcp_dns(bind_ip: str, answer_ip: str, log_file: Path):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, 53))
    srv.listen(16)
    while True:
        conn, addr = srv.accept()
        try:
            hdr = conn.recv(2)
            if len(hdr) == 2:
                length = struct.unpack("!H", hdr)[0]
                data = conn.recv(length)
                log_file.open("a").write(f"tcp:{addr[0]}\n")
                reply = build_dns_reply(data, answer_ip)
                conn.sendall(struct.pack("!H", len(reply)) + reply)
        finally:
            conn.close()

threads = [
    threading.Thread(target=serve_doh, args=("203.0.113.10", "198.51.100.10", BASE / "local_doh.log"), daemon=True),
    threading.Thread(target=serve_doh, args=("203.0.113.20", "198.51.100.20", BASE / "remote_doh.log"), daemon=True),
    threading.Thread(target=serve_udp_dns, args=(socket.AF_INET, "203.0.113.53", "203.0.113.10", BASE / "bootstrap.log"), daemon=True),
    threading.Thread(target=serve_udp_dns, args=(socket.AF_INET, "8.8.8.8", "203.0.113.88", BASE / "plain53_trap.log"), daemon=True),
    threading.Thread(target=serve_tcp_dns, args=("8.8.8.8", "203.0.113.88", BASE / "plain53_trap.log"), daemon=True),
    threading.Thread(target=serve_udp_dns, args=(socket.AF_INET, "100.100.100.100", "100.64.0.7", BASE / "magicdns.log"), daemon=True),
    threading.Thread(target=serve_udp_dns, args=(socket.AF_INET6, "fd00:198::53", "203.0.113.66", BASE / "v6_trap.log"), daemon=True),
]
for t in threads:
    t.start()
(BASE / "ready").write_text("ok\n")
threading.Event().wait()
PY

touch "$BASE/local_doh.log" "$BASE/remote_doh.log" "$BASE/bootstrap.log" "$BASE/plain53_trap.log" "$BASE/magicdns.log" "$BASE/v6_trap.log"
ip netns exec "$S" python3 "$BASE/mock_upstream.py" "$BASE" &
PIDS="$PIDS $!"
for _ in $(seq 1 40); do
  [ -f "$BASE/ready" ] && break
  sleep 0.1
done
[ -f "$BASE/ready" ] || { echo "FAIL: mock upstream did not start"; exit 1; }

# ── Start Local SmartDNS (:6053) and WG Remote SmartDNS (:6054) in R ───────────
cat > "$BASE/hosts" <<'EOF'
127.0.0.1 localhost
255.255.255.255 dmcn.ztems.com
EOF
cat > "$BASE/dhcp.leases" <<'EOF'
1700000000 02:11:22:33:44:55 192.0.2.2 test-phone *
EOF

cat > "$BASE/smartdns-local.conf" <<EOF
bind 0.0.0.0:6053 -group local
bind-tcp 0.0.0.0:6053 -group local
ca-file $BASE/ca.pem
cache-size 128
cache-persist no
prefetch-domain no
serve-expired no
speed-check-mode none
force-qtype-SOA 65
local-domain lan
hosts-file $BASE/hosts
dnsmasq-lease-file $BASE/dhcp.leases
server 203.0.113.53 -bootstrap-dns -set-mark 268435456
server-https https://local-doh.test/dns-query -group local -exclude-default-group -set-mark 268435456
EOF

cat > "$BASE/smartdns-wg.conf" <<EOF
bind 0.0.0.0:6054 -group wg-remote
bind-tcp 0.0.0.0:6054 -group wg-remote
ca-file $BASE/ca.pem
cache-size 0
cache-persist no
prefetch-domain no
serve-expired no
speed-check-mode none
force-qtype-SOA 65
hosts-file $BASE/hosts
server-https https://203.0.113.20/dns-query -group wg-remote -exclude-default-group -set-mark 1073741824
EOF

# ── 1. Apply full Local DoH firewall ruleset in R BEFORE starting SmartDNS ─────
# Starting SmartDNS while OUDNS_OUT is already active proves its -bootstrap-dns
# (-set-mark 268435456) escapes OUDNS_OUT without looping!
ip netns exec "$R" sh "$BASE/apply-full.sh"
ip netns exec "$R" sh "$BASE/hooks-full.sh"
echo "PASS: OUDNS_* full rules applied and hook check passed"

ip netns exec "$R" "$SMARTDNS" -f -c "$BASE/smartdns-local.conf" -p - >/dev/null 2>&1 &
PIDS="$PIDS $!"
ip netns exec "$R" "$SMARTDNS" -f -c "$BASE/smartdns-wg.conf" -p - >/dev/null 2>&1 &
PIDS="$PIDS $!"

# SmartDNS resolves pending domain DoH servers on its 1 s tick.
ans=""
for _ in $(seq 1 20); do
  ans=$(ip netns exec "$C" dig +short +time=2 +tries=1 @192.0.2.1 udp-router.test A || true)
  [ "$ans" = "198.51.100.10" ] && break
  sleep 0.25
done

# ── 2. LAN client UDP & TCP to router (192.0.2.1:53) -> Local DoH ──────────────
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: LAN UDP router query got '$ans'"; exit 1; }
[ "$(wc -l < "$BASE/bootstrap.log")" -gt 0 ] || { echo "FAIL: domain DoH bootstrap did not hit 203.0.113.53"; exit 1; }
ans=$(ip netns exec "$C" dig +short +tcp +time=3 +tries=1 @192.0.2.1 tcp-router.test A)
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: LAN TCP router query got '$ans'"; exit 1; }
echo "PASS: LAN UDP & TCP queries answered via domain-based Local DoH (bootstrap zero-loop verified)"

# ── 3. LAN client hardcoded 8.8.8.8:53 (UDP & TCP) -> intercepted by Local DoH ─
ans=$(ip netns exec "$C" dig +short +time=3 +tries=1 @8.8.8.8 hardcoded-udp.test A)
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: LAN hardcoded UDP query got '$ans'"; exit 1; }
ans=$(ip netns exec "$C" dig +short +tcp +time=3 +tries=1 @8.8.8.8 hardcoded-tcp.test A)
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: LAN hardcoded TCP query got '$ans'"; exit 1; }
[ "$(wc -l < "$BASE/plain53_trap.log")" -eq 0 ] || { echo "FAIL: plaintext port-53 leak detected"; exit 1; }
echo "PASS: LAN hardcoded 8.8.8.8 UDP & TCP intercepted with 0 plaintext leaks"

# ── 4. Router host DNS (OUDNS_OUT + 0x10000000 zero-loop) ──────────────────────
ans=$(ip netns exec "$R" dig +short +time=3 +tries=1 @127.0.0.1 host-loopback.test A)
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: router host loopback DNS got '$ans'"; exit 1; }
ans=$(ip netns exec "$R" dig +short +time=3 +tries=1 @8.8.8.8 host-external.test A)
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: router host external DNS got '$ans'"; exit 1; }
[ "$(wc -l < "$BASE/plain53_trap.log")" -eq 0 ] || { echo "FAIL: router host leaked plaintext port-53"; exit 1; }
echo "PASS: Router host DNS encrypted with zero loop and 0 plaintext leaks"

# ── 5. Tailscale MagicDNS (100.100.100.100:53) exempted from OUDNS_OUT ─────────
ans=$(ip netns exec "$R" dig +short +time=3 +tries=1 @100.100.100.100 node.ts.net A)
[ "$ans" = "100.64.0.7" ] || { echo "FAIL: MagicDNS exemption failed, got '$ans'"; exit 1; }
echo "PASS: Tailscale MagicDNS 100.100.100.100 exempted from OUDNS_OUT"

# ── 6. Firmware lock (/etc/hosts) and LAN DHCP hostname (.lan) preserved ───────
ans=$(ip netns exec "$C" dig +short +time=3 +tries=1 @192.0.2.1 dmcn.ztems.com A)
[ "$ans" = "255.255.255.255" ] || { echo "FAIL: firmware lock /etc/hosts broken, got '$ans'"; exit 1; }
ans=$(ip netns exec "$C" dig +short +time=3 +tries=1 @192.0.2.1 test-phone.lan A)
[ "$ans" = "192.0.2.2" ] || { echo "FAIL: DHCP lease hostname broken, got '$ans'"; exit 1; }
echo "PASS: Firmware lock (/etc/hosts) and DHCP lease (.lan) resolution preserved"

# ── 7. WAN port isolation (OUDNS_IN blocks WAN access to :6053 and :6054) ──────
if ip netns exec "$S" dig +short +time=1 +tries=1 -p 6053 @198.18.0.1 wan-probe.test A | grep -q '[0-9]'; then
  echo "FAIL: WAN reached SmartDNS :6053"; exit 1
fi
if ip netns exec "$S" dig +short +time=1 +tries=1 -p 6054 @198.18.0.1 wan-probe.test A | grep -q '[0-9]'; then
  echo "FAIL: WAN reached SmartDNS :6054"; exit 1
fi
echo "PASS: WAN blocked from SmartDNS :6053 and :6054"

# ── 8. LAN IPv6 DNS guard (OUDNS_DNS6 + OUDNS_V6DNS) ───────────────────────────
if ip netns exec "$C" dig +short +time=1 +tries=1 @fd00:192::1 v6-router.test A | grep -q '[0-9]'; then
  echo "FAIL: LAN IPv6 DNS to router was not blocked"; exit 1
fi
if ip netns exec "$C" dig +short +time=1 +tries=1 @fd00:198::53 v6-external.test A | grep -q '[0-9]'; then
  echo "FAIL: LAN IPv6 DNS to external server was not blocked"; exit 1
fi
[ "$(wc -l < "$BASE/v6_trap.log")" -eq 0 ] || { echo "FAIL: IPv6 DNS packet escaped to upstream"; exit 1; }
echo "PASS: Direct LAN IPv6 port-53 DNS blocked with 0 upstream leaks"

# ── 9. Router-only interception mode (intercept_all_lan_dns = false) ───────────
ip netns exec "$R" sh "$BASE/apply-router-only.sh"
ans=$(ip netns exec "$C" dig +short +time=3 +tries=1 @192.0.2.1 router-only-lan.test A)
[ "$ans" = "198.51.100.10" ] || { echo "FAIL: router-only mode did not intercept router DNS, got '$ans'"; exit 1; }
ans=$(ip netns exec "$C" dig +short +time=3 +tries=1 @8.8.8.8 router-only-direct.test A)
[ "$ans" = "203.0.113.88" ] || { echo "FAIL: router-only mode blocked external 8.8.8.8, got '$ans'"; exit 1; }
: > "$BASE/plain53_trap.log"
echo "PASS: Router-only interception mode verified"

# ── 10. WireGuard Remote DoH (:6054 + 0x40000000 + table 10420 + kill-switch) ──
# Simulate B31's stock `mark_not_accel` chain (`--set-xmark 0x100/0xffffffff` on port 53/80/443/icmp)
# in `mangle PREROUTING` BEFORE applying `wg-doh.sh` so this test fails if `OUWG_MARK` is ever
# inserted ahead of `mark_not_accel` and gets its `0x40000000` mark wiped.
ip netns exec "$R" sh -eu -c '
  iptables -t mangle -N mark_not_accel
  iptables -t mangle -A mark_not_accel -p udp --dport 53 -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A mark_not_accel -p tcp --dport 53 -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A mark_not_accel -p tcp --dport 443 -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A mark_not_accel -p icmp -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A PREROUTING -j mark_not_accel
'
ip netns exec "$R" sh "$BASE/apply-full.sh"
ip netns exec "$R" sh "$BASE/wg-doh.sh"
# Re-applying OUDNS_* AFTER OUWG_* must keep OUDNS_IN below OUWG_DNS4 in INPUT!
ip netns exec "$R" sh "$BASE/apply-full.sh"
ip netns exec "$R" sh "$BASE/hooks-full.sh"
: > "$BASE/remote_doh.log"
ans=$(ip netns exec "$C" dig +short +time=4 +tries=1 @192.0.2.1 wg-remote.test A)
[ "$ans" = "198.51.100.20" ] || { echo "FAIL: WG Remote DoH query got '$ans'"; exit 1; }
grep -qx '10.200.0.1' "$BASE/remote_doh.log" || { echo "FAIL: WG Remote DoH did not arrive from ou-wg0 (10.200.0.1): $(cat "$BASE/remote_doh.log")"; exit 1; }
if grep -qx '198.18.0.1' "$BASE/remote_doh.log"; then
  echo "FAIL: WG Remote DoH leaked over WAN (198.18.0.1)!"; exit 1
fi
[ "$(wc -l < "$BASE/plain53_trap.log")" -eq 0 ] || { echo "FAIL: WG Remote DoH leaked plaintext port-53"; exit 1; }
echo "PASS: WireGuard Remote DoH survived B31 mark_not_accel and traversed ou-wg0 (10.200.0.1) with 0 WAN leaks"

# Mark-independent kill-switch regression: even if a rogue stock rule is appended AFTER
# `OUWG_MARK` and wipes the 0x40000000 mark on port 53/443/icmp while Local DoH (`OUDNS_LAN`
# + `OUDNS_IN`) is active, LAN client traffic AND DNS (including `:6053`) must still fail closed!
ip netns exec "$R" sh -eu -c '
  iptables -t mangle -N rogue_wipe
  iptables -t mangle -A rogue_wipe -p icmp -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A rogue_wipe -p udp --dport 53 -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A rogue_wipe -p tcp --dport 53 -j MARK --set-xmark 0x100/0xffffffff
  iptables -t mangle -A PREROUTING -j rogue_wipe
'
if ip netns exec "$C" ping -c 1 -W 1 203.0.113.20 >/dev/null 2>&1; then
  echo "FAIL: ICMP leaked out WAN after post-OUWG_MARK mark wipe"; exit 1
fi
if ip netns exec "$C" dig +short +time=2 +tries=1 @192.0.2.1 wiped-router.test A | grep -q '[0-9]'; then
  echo "FAIL: router DNS leaked to Local DoH :6053 after port-53 mark wipe"; exit 1
fi
if ip netns exec "$C" dig +short +time=2 +tries=1 @8.8.8.8 wiped-ext.test A | grep -q '[0-9]'; then
  echo "FAIL: external DNS leaked to Local DoH :6053 after port-53 mark wipe"; exit 1
fi
if ip netns exec "$C" dig +short +time=2 +tries=1 -p 6053 @192.0.2.1 direct-6053.test A | grep -q '[0-9]'; then
  echo "FAIL: direct :6053 query bypassed WG DNS4 guard"; exit 1
fi
ip netns exec "$R" sh -eu -c '
  iptables -t mangle -D PREROUTING -j rogue_wipe
  iptables -t mangle -F rogue_wipe
  iptables -t mangle -X rogue_wipe
'
echo "PASS: Mark-independent MAC kill-switch blocked WAN + :53/:6053 leaks even after rogue mark wipe"

# Kill-switch: delete ou-wg0 and verify fresh query (including direct :6053) fails closed with 0 WAN leaks
: > "$BASE/remote_doh.log"
ip netns exec "$R" ip link del ou-wg0
if ip netns exec "$C" dig +short +time=2 +tries=1 @192.0.2.1 wg-killswitch.test A | grep -q '[0-9]'; then
  echo "FAIL: WG Remote DoH answered after ou-wg0 went down"; exit 1
fi
if ip netns exec "$C" dig +short +time=2 +tries=1 -p 6053 @192.0.2.1 wg-killswitch-6053.test A | grep -q '[0-9]'; then
  echo "FAIL: direct :6053 bypassed WG kill-switch while ou-wg0 was down"; exit 1
fi
[ "$(wc -l < "$BASE/remote_doh.log")" -eq 0 ] || { echo "FAIL: WG Remote DoH leaked to WAN after tunnel down: $(cat "$BASE/remote_doh.log")"; exit 1; }
[ "$(wc -l < "$BASE/plain53_trap.log")" -eq 0 ] || { echo "FAIL: plaintext port-53 leaked after tunnel down"; exit 1; }
echo "PASS: WireGuard Remote DoH kill-switch fail-closed with 0 WAN leaks"

# ── 11. Clean teardown removes every OUDNS_* and OUWG_* chain ──────────────────
ip netns exec "$R" sh "$BASE/wg-cleanup.sh"
ip netns exec "$R" sh "$BASE/cleanup.sh"
for tool in iptables ip6tables; do
  for tbl in filter nat mangle; do
    if ip netns exec "$R" "$tool" -t "$tbl" -S 2>/dev/null | grep -qE 'OU(DNS|WG)_'; then
      echo "FAIL: leftover chain in $tool/$tbl"
      exit 1
    fi
  done
done
echo "PASS: Clean teardown left 0 OUDNS_*/OUWG_* chains"
echo "ALL DoH netns E2E checks PASSED."
