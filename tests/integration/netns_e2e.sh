#!/bin/bash
# SPDX-License-Identifier: MIT
# End-to-end test of the whole stack on a virtual network.
#
# local-api, bouncer-xdp and the engine run on this host, with bouncer-xdp
# attached to one end of a veth pair. The other end sits in its own network
# namespace, where the test plays an attacker and an ordinary client.
#
# Checks:
#   1. clients can connect once everything is running;
#   2. an SSH brute force in the auth log gets the attacker blocked in the kernel;
#   3. the block stays in force while the engine is stopped and after it restarts,
#      and across a bouncer restart even with local-api down;
#   4. packets with forged source addresses raise alerts but never create blocks;
#   4b. engine-cli reload and SIGHUP re-read the settings, and a broken file
#      changes nothing;
#   5. local-api serves the dashboard, and its data (behind the token) shows the block;
#   6. the bouncer token reads /decisions and nothing else;
#   7. with bouncer-nft instead of XDP (engine --no-xdp), blocks still work.
#
# Run as root from the repository root after `make`:
#   sudo tests/integration/netns_e2e.sh
# It refuses to run while the installed services or the demo are using XDP.
set -euo pipefail
cd "$(dirname "$0")/../.."

NS=xe-e2e
HOST_IF=xe-host
PEER_IF=xe-peer
HOST_IP=10.200.0.1
ATTACKER_IP=10.200.0.2
CLIENT_IP=10.200.0.3
NFT_ATTACKER_IP=10.200.0.4
FORGED_IP=10.200.0.77
PORT=8099
API_PORT=18088
TOKEN=e2e-token
BOUNCER_TOKEN=e2e-bouncer-token
PIN=/sys/fs/bpf/xdp_engine/link_xdp_firewall
SOCK=/run/xdp_engine.sock
PROBE=(python3 tests/integration/net_probe.py)

WORK=""
BG_PIDS=()
ENGINE_PID=""
ENGINE_RUNS=0
failures=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
die() { echo "error: $*" >&2; exit 2; }

wait_for() {
    local tries=$(($1 * 4))
    shift
    for _ in $(seq "$tries"); do
        if "$@"; then return 0; fi
        sleep 0.25
    done
    return 1
}

can_connect() { ip netns exec "$NS" "${PROBE[@]}" connect "$1" "$HOST_IP" "$PORT"; }
is_blocked() { ! can_connect "$1"; }

decisions() {
    curl -sf -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$API_PORT/decisions"
}
has_decision() { decisions | grep -q "\"ip\":\"$1\""; }

alert_count() {
    python3 - "$WORK/engine.db" "$1" "$2" <<'EOF'
import sqlite3, sys
db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
print(db.execute("SELECT COUNT(*) FROM alerts WHERE rule = ? AND src_ip = ?",
                 (sys.argv[2], sys.argv[3])).fetchone()[0])
EOF
}
has_alert() { [ "$(alert_count "$1" "$2")" -gt 0 ]; }

start_engine() {
    ENGINE_RUNS=$((ENGINE_RUNS + 1))
    ./build/engine "$HOST_IF" --enforce --auth-log "$WORK/auth.log" \
        --db "$WORK/engine.db" --state-dir "$WORK/state" --config-dir "$WORK/config" "$@" \
        >"$WORK/engine.$ENGINE_RUNS.log" 2>&1 &
    ENGINE_PID=$!
    for _ in $(seq 120); do
        [ ! -S "$SOCK" ] || break
        kill -0 "$ENGINE_PID" 2>/dev/null || die "engine exited during startup"
        sleep 0.25
    done
    [ -S "$SOCK" ] || die "engine did not open $SOCK within 30 s"
    sleep 1
}

stop_engine() {
    kill "$ENGINE_PID"
    wait "$ENGINE_PID" || true
    ENGINE_PID=""
}

cleanup() {
    local status=$?
    if [ -n "$ENGINE_PID" ]; then kill "$ENGINE_PID" 2>/dev/null || true; fi
    for p in "${BG_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    ./build/bouncer-xdp cleanup "$HOST_IF" >/dev/null 2>&1 || true
    ./build/bouncer-nft cleanup >/dev/null 2>&1 || true
    ip link del "$HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    if [ -n "$WORK" ]; then
        if [ "$status" -ne 0 ]; then
            for f in "$WORK"/*.log; do
                echo "----- $f (last 40 lines)"
                tail -n 40 "$f"
            done
        fi
        rm -rf "$WORK"
    fi
}

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0"
for f in engine local-api bouncer-xdp xdp_prog.bpf.o; do
    [ -e "build/$f" ] || die "build/$f is missing: run make first"
done
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
[ ! -e "$PIN" ] || die "bouncer-xdp is already attached somewhere (stop the services or the demo first)"
[ ! -S "$SOCK" ] || die "an engine is already running ($SOCK exists)"

WORK=$(mktemp -d /tmp/xdp-e2e.XXXXXX)
trap cleanup EXIT
mkdir "$WORK/state"
cp -r config "$WORK/config"
: >"$WORK/auth.log"

echo "== setting up $HOST_IF ($HOST_IP) <-> $PEER_IF in namespace $NS"
ip netns add "$NS"
ip link add "$HOST_IF" type veth peer name "$PEER_IF"
ip link set "$PEER_IF" netns "$NS"
ip addr add "$HOST_IP/24" dev "$HOST_IF"
ip link set "$HOST_IF" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$ATTACKER_IP/24" dev "$PEER_IF"
ip netns exec "$NS" ip addr add "$CLIENT_IP/24" dev "$PEER_IF"
ip netns exec "$NS" ip addr add "$NFT_ATTACKER_IP/24" dev "$PEER_IF"
ip netns exec "$NS" ip link set "$PEER_IF" up

"${PROBE[@]}" listen "$HOST_IP" "$PORT" >"$WORK/listener.log" 2>&1 &
BG_PIDS+=($!)
HOLD_PORT=$((PORT - 1))
"${PROBE[@]}" listen-hold "$HOST_IP" "$HOLD_PORT" >"$WORK/hold-listener.log" 2>&1 &
BG_PIDS+=($!)

echo "== starting local-api, bouncer-xdp and the engine"
start_api() {
    LOCAL_API_TOKEN="$TOKEN" LOCAL_API_BOUNCER_TOKEN="$BOUNCER_TOKEN" ./build/local-api "$WORK/engine.db" "$API_PORT" >>"$WORK/local-api.log" 2>&1 &
    API_PID=$!
    BG_PIDS+=("$API_PID")
    wait_for 10 curl -sf "http://127.0.0.1:$API_PORT/healthz" -o /dev/null || die "local-api did not start"
}
start_bouncer() {
    LOCAL_API_BOUNCER_TOKEN="$BOUNCER_TOKEN" ./build/bouncer-xdp "$HOST_IF" --lapi-url "http://127.0.0.1:$API_PORT" \
        --poll-interval 1 >>"$WORK/bouncer-xdp.log" 2>&1 &
    BOUNCER_PID=$!
    BG_PIDS+=("$BOUNCER_PID")
}
start_api
start_bouncer
wait_for 10 test -e "$PIN" || die "bouncer-xdp did not attach"

start_engine

echo "== 1. connections work after startup"
if wait_for 5 can_connect "$ATTACKER_IP" && can_connect "$CLIENT_IP"; then
    pass "both addresses can connect"
else
    fail "a client cannot connect with nothing blocked"
fi

echo "== 2. an SSH brute force gets blocked"
# Connections open before the block: the attacker's must be reset, the
# client's left alone.
for who in "$ATTACKER_IP" "$CLIENT_IP"; do
    ip netns exec "$NS" "${PROBE[@]}" hold "$who" "$HOST_IP" "$HOLD_PORT" 20 >"$WORK/hold.$who" 2>&1 &
    BG_PIDS+=($!)
done
wait_for 5 grep -q connected "$WORK/hold.$ATTACKER_IP" || fail "no held connection from $ATTACKER_IP"
wait_for 5 grep -q connected "$WORK/hold.$CLIENT_IP" || fail "no held connection from $CLIENT_IP"
for i in 1 2 3 4 5 6 7 8; do
    echo "$(date '+%b %d %H:%M:%S') e2e sshd[4242]: Failed password for invalid user admin from $ATTACKER_IP port 5000$i ssh2" >>"$WORK/auth.log"
done
if wait_for 15 is_blocked "$ATTACKER_IP"; then
    pass "$ATTACKER_IP is dropped by XDP"
else
    fail "$ATTACKER_IP can still connect"
fi
if has_decision "$ATTACKER_IP"; then pass "local-api lists the block"; else fail "local-api has no decision for $ATTACKER_IP"; fi
# The engine writes the block into the kernel itself; the bouncer's next
# poll finds it there and writes nothing.
sleep 3
if grep -q "$ATTACKER_IP .*dropped in the kernel now" "$WORK/engine.$ENGINE_RUNS.log" &&
   ! grep -q "ENFORCE\] blocking $ATTACKER_IP\b" "$WORK/bouncer-xdp.log"; then
    pass "the engine blocked it in the kernel, without waiting for the bouncer"
else
    fail "the block went through the bouncer's poll: $(grep "$ATTACKER_IP" "$WORK/engine.$ENGINE_RUNS.log" "$WORK/bouncer-xdp.log" | tail -n 3)"
fi
if wait_for 5 grep -q reset "$WORK/hold.$ATTACKER_IP"; then
    pass "the attacker's open connection was reset at once"
else
    fail "the attacker's open connection was not reset: $(cat "$WORK/hold.$ATTACKER_IP")"
fi
if grep -q "reset 1 open connection(s) with $ATTACKER_IP" "$WORK/engine.$ENGINE_RUNS.log"; then
    pass "the engine says so"
else
    fail "no reset line in the engine log"
fi
if [[ $(cat "$WORK/hold.$CLIENT_IP") == connected ]]; then
    pass "$CLIENT_IP's open connection is untouched"
else
    fail "$CLIENT_IP's open connection ended: $(cat "$WORK/hold.$CLIENT_IP")"
fi
if can_connect "$CLIENT_IP"; then pass "$CLIENT_IP is unaffected"; else fail "$CLIENT_IP was blocked too"; fi

echo "== 2b. an address that logged in isn't blocked"
# The operator logs in, then mistypes a password eight times: an alert, not
# a lock-out (login_trust.h).
echo "$(date '+%b %d %H:%M:%S') e2e sshd[4243]: Accepted publickey for alice from $CLIENT_IP port 50100 ssh2" >>"$WORK/auth.log"
sleep 0.5
for i in 1 2 3 4 5 6 7 8 9; do
    echo "$(date '+%b %d %H:%M:%S') e2e sshd[4244]: Failed password for alice from $CLIENT_IP port 5010$i ssh2" >>"$WORK/auth.log"
done
if wait_for 10 has_alert SSH_BRUTE_FORCE "$CLIENT_IP"; then pass "the operator's typos still raise an alert"; else fail "no alert for $CLIENT_IP"; fi
sleep 1
if can_connect "$CLIENT_IP"; then pass "but $CLIENT_IP isn't blocked: it logged in"; else fail "$CLIENT_IP was blocked after logging in"; fi
out=$(./build/engine-cli why "$CLIENT_IP" 2>&1)
if grep -q "Protected from automatic blocks: yes, logged in over SSH" <<<"$out"; then
    pass "engine-cli why says so"
else
    fail "engine-cli why said: $out"
fi
out=$(./build/engine-cli block "$CLIENT_IP" 2>&1)
if grep -q "^refused: $CLIENT_IP is logged in over SSH" <<<"$out"; then pass "a manual block of it needs force"; else fail "manual block said: $out"; fi

echo "== 3. the block survives an engine restart"
stop_engine
sleep 2
if is_blocked "$ATTACKER_IP"; then pass "still blocked while the engine is stopped"; else fail "block lifted when the engine stopped"; fi
start_engine
sleep 2
if is_blocked "$ATTACKER_IP"; then pass "still blocked after the engine restarted"; else fail "block lifted after the engine restarted"; fi
if has_decision "$ATTACKER_IP"; then pass "decision still listed after restart"; else fail "decision gone after restart"; fi
if can_connect "$CLIENT_IP"; then pass "$CLIENT_IP still connects"; else fail "$CLIENT_IP cannot connect after restart"; fi

echo "== 3b. the block survives a bouncer restart with local-api down"
kill "$API_PID"
kill "$BOUNCER_PID"
wait "$BOUNCER_PID" 2>/dev/null || true
if is_blocked "$ATTACKER_IP"; then pass "still blocked while the bouncer is stopped"; else fail "block lifted when the bouncer stopped"; fi
start_bouncer
if wait_for 10 grep -q "replaced the program on $HOST_IF in place" "$WORK/bouncer-xdp.log"; then
    pass "the restarted bouncer swapped its program in without detaching"
else
    fail "the bouncer did not replace its program in place: $(tail -n 3 "$WORK/bouncer-xdp.log")"
fi
sleep 2
if is_blocked "$ATTACKER_IP"; then pass "still blocked after the bouncer restarted, local-api down"; else fail "block lifted by the bouncer restart"; fi
if can_connect "$CLIENT_IP"; then pass "$CLIENT_IP still connects"; else fail "$CLIENT_IP cannot connect after the bouncer restart"; fi
start_api

echo "== 4. forged-source packets raise alerts, never blocks"
ip netns exec "$NS" "${PROBE[@]}" forged-syns "$FORGED_IP" "$HOST_IP" 30
ip netns exec "$NS" "${PROBE[@]}" forged-syns "$CLIENT_IP" "$HOST_IP" 30
if wait_for 10 has_alert PORT_SCAN "$FORGED_IP" && wait_for 5 has_alert PORT_SCAN "$CLIENT_IP"; then
    pass "the port-scan detector saw both forged scans"
else
    fail "no PORT_SCAN alert for the forged scans (the check below proves nothing without it)"
fi
sleep 3
if has_decision "$FORGED_IP" || has_decision "$CLIENT_IP"; then
    fail "forged packets created a block: $(decisions)"
else
    pass "no block for $FORGED_IP or $CLIENT_IP"
fi
if can_connect "$CLIENT_IP"; then
    pass "$CLIENT_IP, whose address was forged, still connects"
else
    fail "$CLIENT_IP was locked out by packets it never sent"
fi

echo "== 4b. reloading the settings"
out=$(./build/engine-cli reload 2>&1)
if grep -q "every rule kept its counts" <<<"$out"; then pass "engine-cli reload: $out"; else fail "engine-cli reload said: $out"; fi
cp "$WORK/config/rules.yaml" "$WORK/rules.good"
echo "- {name: BROKEN}" >>"$WORK/config/rules.yaml"
out=$(./build/engine-cli reload 2>&1)
if grep -q "reload refused, nothing changed" <<<"$out"; then pass "a broken rules.yaml is refused"; else fail "broken rules.yaml: $out"; fi
cp "$WORK/rules.good" "$WORK/config/rules.yaml"
sed -i '/^- name: HTTP_FLOOD$/,/^$/{/skip_static/d}' "$WORK/config/rules.yaml"
kill -HUP "$ENGINE_PID"
if wait_for 5 grep -q "1 new or changed rule(s) start counting afresh" "$WORK/engine.$ENGINE_RUNS.log"; then
    pass "SIGHUP reloads, keeping the other rules' counts"
else
    fail "no reload after SIGHUP: $(tail -n 3 "$WORK/engine.$ENGINE_RUNS.log")"
fi
cp "$WORK/rules.good" "$WORK/config/rules.yaml"
if kill -0 "$ENGINE_PID" 2>/dev/null; then pass "the engine is still running"; else fail "the engine stopped"; fi

echo "== 5. the dashboard"
ui_headers=$(curl -s -D - -o /dev/null "http://127.0.0.1:$API_PORT/ui/")
if grep -q "^HTTP/1.1 200" <<<"$ui_headers" && grep -qi "^Content-Security-Policy: default-src 'self'" <<<"$ui_headers"; then
    pass "local-api serves the dashboard with its security policy"
else
    fail "no dashboard at /ui/ (or no Content-Security-Policy)"
fi
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$API_PORT/api/dashboard/overview")
if [ "$code" = 401 ]; then pass "dashboard data needs the token"; else fail "dashboard data without a token answered $code"; fi
overview=$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$API_PORT/api/dashboard/overview")
if grep -q "\"ip\":\"$ATTACKER_IP\"" <<<"$overview" && grep -q '"running":true' <<<"$overview"; then
    pass "the dashboard shows the engine running and $ATTACKER_IP blocked"
else
    fail "dashboard overview is missing the block or the running engine: ${overview:0:300}"
fi

echo "== 6. the bouncer token"
api_code() { curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $1" "http://127.0.0.1:$API_PORT$2"; }
if [ "$(api_code "$BOUNCER_TOKEN" /decisions)" = 200 ]; then pass "it reads /decisions"; else fail "it cannot read /decisions"; fi
codes="$(api_code "$BOUNCER_TOKEN" '/export?type=events') $(api_code "$BOUNCER_TOKEN" /api/dashboard/overview) $(api_code "$BOUNCER_TOKEN" /metrics)"
if [ "$codes" = "401 401 401" ]; then pass "it cannot export, open the dashboard or read metrics"; else fail "bouncer token answered $codes"; fi
page=$(curl -s -D - -o /dev/null -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$API_PORT/export?type=events&limit=1")
if grep -qi '^X-Next-After-Id: [0-9]' <<<"$page"; then pass "/export pages"; else fail "/export?limit=1 has no X-Next-After-Id"; fi

echo "== 7. a host without XDP: bouncer-nft and engine --no-xdp"
if ! command -v nft >/dev/null 2>&1; then
    echo "SKIP: nft is not installed"
else
    stop_engine
    kill "$BOUNCER_PID"
    wait "$BOUNCER_PID" 2>/dev/null || true
    ./build/bouncer-xdp cleanup "$HOST_IF" >/dev/null
    LOCAL_API_BOUNCER_TOKEN="$BOUNCER_TOKEN" ./build/bouncer-nft --iface "$HOST_IF" \
        --lapi-url "http://127.0.0.1:$API_PORT" --poll-interval 1 >"$WORK/bouncer-nft.log" 2>&1 &
    BG_PIDS+=($!)
    start_engine --no-xdp
    if grep -q "XDP:       not used" "$WORK/engine.$ENGINE_RUNS.log"; then
        pass "the engine starts without XDP and says so"
    else
        fail "no 'not used' line in the engine banner"
    fi
    if wait_for 10 is_blocked "$ATTACKER_IP"; then pass "nftables enforces the earlier block"; else fail "$ATTACKER_IP not blocked by nftables"; fi
    for i in 1 2 3 4 5 6 7 8; do
        echo "$(date '+%b %d %H:%M:%S') e2e sshd[4243]: Failed password for invalid user admin from $NFT_ATTACKER_IP port 6000$i ssh2" >>"$WORK/auth.log"
    done
    if wait_for 15 is_blocked "$NFT_ATTACKER_IP"; then pass "a new brute force is blocked by nftables"; else fail "$NFT_ATTACKER_IP can still connect"; fi
    if can_connect "$CLIENT_IP"; then pass "$CLIENT_IP is unaffected"; else fail "$CLIENT_IP was blocked by nftables"; fi
fi

echo
if [ "$failures" -eq 0 ]; then
    echo "all end-to-end checks passed"
else
    echo "$failures end-to-end check(s) failed"
    exit 1
fi
