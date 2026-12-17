#!/bin/bash
# SPDX-License-Identifier: MIT
#
# The installed services under a real systemd: install.sh, the three units
# on a veth pair, then uninstall.sh --purge. The other end-to-end tests run
# the programs directly, so they can't catch a unit file that sandboxes a
# service out of something it needs.
#   1. all three start, each as its own user, and the engine takes
#      commands as soon as `systemctl start` returns (it says when it is
#      ready);
#   2. local-api refuses a request for another Host;
#   3. an SSH brute force (log lines) is blocked in the kernel, by the
#      engine itself, and the attacker's open connection is reset (the
#      helper runs as the service user with only CAP_NET_ADMIN);
#   4. systemctl reload re-reads the rules; after systemctl restart the
#      engine takes commands at once;
#   5. the bouncer starts again after its pins were removed (it has to
#      create them under its sandbox) and the block comes back from
#      local-api;
#   6. uninstall.sh --purge leaves no unit, pin, program or user.
#
# For CI machines only: it installs to /opt, /etc and /var/lib and removes
# everything after, including settings. Refuses if xdp-engine is installed.
set -euo pipefail
cd "$(dirname "$0")/../.."

NS=xe-svc
HOST_IF=xe-svc-h
PEER_IF=xe-svc-p
HOST_IP=10.203.0.1
ATTACKER=10.203.0.2
CLIENT=10.203.0.3
AUTH_LOG=/var/log/xe-svc-auth.log
PORT=8099

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo "needs systemd" >&2; exit 1; }
[[ ! -e /opt/xdp-engine && ! -e /etc/xdp-engine ]] || { echo "xdp-engine is installed here; this test would remove it" >&2; exit 1; }
for f in engine local-api bouncer-xdp xdp_prog.bpf.o; do [[ -e build/$f ]] || { echo "run make first" >&2; exit 1; }; done

failures=0
pass() { echo "PASS: $*"; }
fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}
logs() { for u in xdp-engine-api xdp-engine-bouncer xdp-engine; do echo "--- $u"; journalctl -u "$u" -n 15 --no-pager; done; }
die() {
    echo "FAIL: $*"
    logs
    exit 1
}
PROBE_PID=""
HOLD_PIDS=()
HOLD_OUT=$(mktemp /tmp/xe-svc-hold.XXXXXX)
cleanup() {
    [[ -n $PROBE_PID ]] && kill "$PROBE_PID" 2>/dev/null
    for p in "${HOLD_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    rm -f "$HOLD_OUT"
    [[ -x ./uninstall.sh && -e /opt/xdp-engine ]] && ./uninstall.sh --purge >/dev/null 2>&1
    ip link del "$HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    rm -f "$AUTH_LOG"
}
trap cleanup EXIT
wait_for() {
    local tries=$(($1 * 4))
    shift
    for _ in $(seq "$tries"); do
        if "$@"; then return 0; fi
        sleep 0.25
    done
    return 1
}
tcp_ok() {
    ip netns exec "$NS" python3 -c 'import socket, sys
socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2, source_address=(sys.argv[3], 0)).close()' \
        "$HOST_IP" "$PORT" "$1" 2>/dev/null
}
blocked() { ! tcp_ok "$ATTACKER"; }
all_active() { [[ $(systemctl is-active xdp-engine-api xdp-engine-bouncer xdp-engine | sort -u) == active ]]; }

echo "== setup"
ip netns add "$NS"
ip link add "$HOST_IF" type veth peer name "$PEER_IF"
ip link set "$PEER_IF" netns "$NS"
ip addr add "$HOST_IP/24" dev "$HOST_IF"
ip link set "$HOST_IF" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$ATTACKER/24" dev "$PEER_IF"
ip netns exec "$NS" ip addr add "$CLIENT/24" dev "$PEER_IF"
ip netns exec "$NS" ip link set "$PEER_IF" up
python3 tests/integration/net_probe.py listen "$HOST_IP" "$PORT" >/dev/null 2>&1 &
PROBE_PID=$!
python3 tests/integration/net_probe.py listen-hold "$HOST_IP" $((PORT - 1)) >/dev/null 2>&1 &
HOLD_PIDS+=($!)
: >"$AUTH_LOG"
chmod 644 "$AUTH_LOG"

env -u SUDO_USER ./install.sh >/tmp/xe-svc-install.log 2>&1 || { cat /tmp/xe-svc-install.log; die "install.sh failed"; }
ENV=/etc/xdp-engine/xdp-engine.env
sed -i "s|^IFACE=.*|IFACE=$HOST_IF|; s|^ENGINE_ARGS=.*|ENGINE_ARGS=--enforce --auth-log $AUTH_LOG|" "$ENV"
TOKEN=$(sed -n 's/^LOCAL_API_TOKEN=//p' "$ENV")

echo "== 1. the services start"
systemctl start xdp-engine-api xdp-engine-bouncer xdp-engine
if /opt/xdp-engine/engine-cli list >/dev/null 2>&1; then
    pass "engine-cli works as soon as systemctl start returns"
else
    fail "engine-cli could not reach the engine right after systemctl start"
fi
if wait_for 40 all_active; then pass "all three are active"; else die "not all active: $(systemctl is-active xdp-engine-api xdp-engine-bouncer xdp-engine | tr '\n' ' ')"; fi
sleep 3
users=$(ps -o user= -C engine,local-api,bouncer-xdp | sort -u | tr '\n' ' ')
if [[ $users == "xdp-engine xdp-engine-api xdp-engine-bouncer " ]]; then pass "each runs as its own user ($users)"; else fail "users: $users"; fi

echo "== 2. local-api's Host check"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: attacker.example" http://127.0.0.1:8088/healthz)
if [[ $code == 403 ]]; then pass "another Host gets 403"; else fail "another Host got $code"; fi
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8088/decisions)
if [[ $code == 200 ]]; then pass "the token reads /decisions"; else fail "/decisions with the token: $code"; fi

echo "== 3. a brute force is blocked"
wait_for 10 tcp_ok "$ATTACKER" || die "the attacker can't connect before the attack"
ip netns exec "$NS" python3 tests/integration/net_probe.py hold "$ATTACKER" "$HOST_IP" $((PORT - 1)) 20 >"$HOLD_OUT" 2>&1 &
HOLD_PIDS+=($!)
wait_for 5 grep -q connected "$HOLD_OUT" || fail "no held connection from the attacker"
for i in 1 2 3 4 5 6 7 8; do
    echo "$(date '+%b %e %H:%M:%S') svc sshd[4242]: Failed password for root from $ATTACKER port 5000$i ssh2" >>"$AUTH_LOG"
done
if wait_for 15 blocked; then pass "blocked in the kernel"; else fail "the attacker still connects"; logs; fi
if journalctl -u xdp-engine --no-pager | grep -q "$ATTACKER .*dropped in the kernel now"; then
    pass "the engine wrote the block into the kernel itself"
else
    fail "the block waited for the bouncer's poll"
fi
if wait_for 5 grep -q reset "$HOLD_OUT"; then
    pass "the attacker's open connection was reset"
else
    fail "the attacker's open connection was not reset: $(cat "$HOLD_OUT"); $(journalctl -u xdp-engine --no-pager | grep -i reset | tail -n 3)"
fi
if tcp_ok "$CLIENT"; then pass "an ordinary client still connects"; else fail "the client was blocked"; fi

echo "== 4. systemctl reload"
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl reload xdp-engine
if wait_for 10 bash -c "journalctl -u xdp-engine --since '$since' --no-pager | grep -q 'reloaded .* rules'"; then
    pass "reload re-read the rules"
else
    fail "no reload in the journal"
fi
if systemctl is-active --quiet xdp-engine; then pass "the engine still runs"; else fail "the engine stopped"; fi
systemctl restart xdp-engine
if /opt/xdp-engine/engine-cli list >/dev/null 2>&1; then
    pass "after systemctl restart, engine-cli works at once"
else
    fail "engine-cli could not reach the engine right after systemctl restart"
fi

echo "== 5. the bouncer recreates its pins"
systemctl stop xdp-engine-bouncer
/opt/xdp-engine/bouncer-xdp cleanup "$HOST_IF" >/dev/null
[[ ! -e /sys/fs/bpf/xdp_engine ]] || fail "cleanup left the pin folder"
if wait_for 5 tcp_ok "$ATTACKER"; then pass "no program, no block"; else fail "still blocked with the program removed"; fi
systemctl start xdp-engine-bouncer
if wait_for 20 test -e /sys/fs/bpf/xdp_engine/link_xdp_firewall && systemctl is-active --quiet xdp-engine-bouncer; then
    pass "the bouncer created its pins again under systemd"
else
    fail "the bouncer did not come back: $(journalctl -u xdp-engine-bouncer -n 5 --no-pager)"
fi
if wait_for 10 blocked; then pass "the block came back from local-api"; else fail "the attacker connects after the bouncer restart"; fi

echo "== 6. uninstall.sh --purge"
./uninstall.sh --purge >/dev/null
left=""
for p in /opt/xdp-engine /etc/xdp-engine /var/lib/xdp-engine /sys/fs/bpf/xdp_engine /etc/systemd/system/xdp-engine.service; do
    [[ -e $p ]] && left+=" $p"
done
for u in xdp-engine xdp-engine-api xdp-engine-bouncer; do id "$u" >/dev/null 2>&1 && left+=" user:$u"; done
if [[ -z $left ]]; then pass "nothing left"; else fail "left behind:$left"; fi

echo
if [[ $failures -eq 0 ]]; then
    echo "all service checks passed"
else
    echo "$failures check(s) failed"
    exit 1
fi
