#!/bin/sh
set -eu
sh /data/local/tmp/stop_open_u60_listener.sh dropbear 08AE
sleep 1
CFG_IP=$(uci -q get zwrt_router.network.lan_ipaddr 2>/dev/null || true)
LAN_IP=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
    BR_IP=$(ip -o -4 addr show dev br-lan scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}' || true)
    if [ -n "$BR_IP" ] && { [ -z "$CFG_IP" ] || [ "$BR_IP" = "$CFG_IP" ]; }; then
        LAN_IP="$BR_IP"
        break
    fi
    sleep 1
done
if [ -z "$LAN_IP" ]; then
    LAN_IP=$(ip -o -4 addr show dev br-lan scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}' || true)
fi
if [ -n "$LAN_IP" ]; then
    /data/bin/dropbear -s -P /var/run/open-u60-dropbear.pid \
        -p 127.0.0.1:2222 -p "${LAN_IP}:2222" \
        -r /etc/dropbear/dropbear_ed25519_host_key \
        -r /etc/dropbear/dropbear_rsa_host_key
else
    /data/bin/dropbear -s -P /var/run/open-u60-dropbear.pid \
        -p 127.0.0.1:2222 \
        -r /etc/dropbear/dropbear_ed25519_host_key \
        -r /etc/dropbear/dropbear_rsa_host_key
fi
