#!/bin/bash
# SPDX-License-Identifier: MIT
# setup_veth_lab.sh - a virtual attacker on this machine: a network
# namespace ("attacker") joined to the host by a veth pair, so the attacks
# and the flood benchmark in docs/testing.md run without a second machine.
#
#   ./tools/setup_veth_lab.sh start [--start-services] [--open-firewall]
#   ./tools/setup_veth_lab.sh stop
#
# It changes nothing else on the host unless asked:
#   --start-services  start nginx and sshd, so web and SSH attacks reach
#                     real services (they are left running afterwards)
#   --open-firewall   put the lab interface in firewalld's "trusted" zone
#                     until `stop` (runtime only; nothing else is opened)
set -euo pipefail
cd "$(dirname "$0")/.."

IFACE_IN="veth-bench"
IFACE_OUT="veth-gen"
NETNS="attacker"
IP_IN="198.51.100.1"
IP_OUT="198.51.100.2"

detach_bouncer() {
    # bouncer-xdp owns the XDP program; its cleanup refuses an attachment
    # on any other interface, so this can't touch a real one.
    if [ -x build/bouncer-xdp ]; then
        sudo ./build/bouncer-xdp cleanup "$IFACE_IN" >/dev/null 2>&1 || true
    fi
}

case "${1:-}" in
    start)
        shift
        start_services=0
        open_firewall=0
        for opt in "$@"; do
            case "$opt" in
                --start-services) start_services=1 ;;
                --open-firewall) open_firewall=1 ;;
                *) echo "unknown option: $opt" >&2; exit 1 ;;
            esac
        done

        echo "[*] Removing any previous lab..."
        detach_bouncer
        sudo ip link del "$IFACE_IN" 2>/dev/null || true
        sudo ip netns del "$NETNS" 2>/dev/null || true

        echo "[*] Creating namespace $NETNS and veth pair $IFACE_IN <-> $IFACE_OUT..."
        sudo ip netns add "$NETNS"
        sudo ip link add "$IFACE_IN" type veth peer name "$IFACE_OUT"
        sudo ip link set "$IFACE_OUT" netns "$NETNS"

        sudo ip addr add "$IP_IN/24" dev "$IFACE_IN"
        sudo ip link set "$IFACE_IN" up
        sudo ethtool -K "$IFACE_IN" tx off rx off 2>/dev/null || true

        sudo ip netns exec "$NETNS" ip link set lo up
        sudo ip netns exec "$NETNS" ip addr add "$IP_OUT/24" dev "$IFACE_OUT"
        sudo ip netns exec "$NETNS" ip link set "$IFACE_OUT" up
        sudo ip netns exec "$NETNS" ip route add default via "$IP_IN"
        sudo ip netns exec "$NETNS" ethtool -K "$IFACE_OUT" tx off rx off 2>/dev/null || true

        if [ "$start_services" = 1 ]; then
            echo "[*] Starting nginx and sshd (left running after stop)..."
            sudo systemctl start nginx sshd
        fi
        if [ "$open_firewall" = 1 ]; then
            echo "[*] firewalld: trusting $IFACE_IN until stop (runtime only)..."
            sudo firewall-cmd --zone=trusted --add-interface="$IFACE_IN" >/dev/null
        fi

        echo "[+] Lab ready."
        echo "    Host side (protected):  $IFACE_IN  $IP_IN"
        echo "    Attacker namespace:     $NETNS  $IP_OUT ($IFACE_OUT)"
        if [ "$start_services" = 0 ]; then
            echo "    Web and SSH attacks need nginx/sshd running (or use --start-services)."
        fi
        echo ""
        echo "Then, each in its own terminal (or stop the installed services first):"
        echo "  sudo ./build/bouncer-xdp $IFACE_IN --lapi-token your-secret"
        echo "  LOCAL_API_TOKEN=your-secret ./build/local-api engine.db 8088"
        echo "  sudo ./build/engine $IFACE_IN --enforce"
        echo "  sudo ip netns exec $NETNS bash      (attacks from here target $IP_IN)"
        echo "Dashboard: http://127.0.0.1:8088/ui/ (from local-api)"
        ;;
    stop)
        echo "[*] Removing the lab..."
        detach_bouncer
        sudo firewall-cmd --zone=trusted --remove-interface="$IFACE_IN" >/dev/null 2>&1 || true
        sudo ip link del "$IFACE_IN" 2>/dev/null || true
        sudo ip netns del "$NETNS" 2>/dev/null || true
        echo "[+] Done. nginx/sshd, if --start-services started them, are still running."
        ;;
    *)
        echo "Usage: $0 start [--start-services] [--open-firewall] | stop" >&2
        exit 1
        ;;
esac
