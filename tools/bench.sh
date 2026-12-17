#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Measures what the README's numbers table reports, on a veth pair:
#
#   0. The XDP program alone: its time per packet over a million runs
#      (BPF_PROG_TEST_RUN), with no driver. On a network card with native
#      XDP the packet never becomes a kernel socket buffer, so this is
#      most of the cost of a drop.
#   1. Drop cost. One source floods 64-byte TCP SYNs at the host; that
#      source is on a block list of 1 or 10,000 addresses, enforced by
#      bouncer-xdp (XDP), bouncer-nft (nftables) or iptables (legacy, one
#      rule per address, the classic way). The receiving side runs on its
#      own CPU core, so that core's busy time divided by the packets it
#      handled is the cost per packet, and 1 s / that cost is how many
#      packets per second one core could drop. "No filter" is the stack
#      answering every SYN with a reset.
#   2. Block latency. From the moment the 8th failed SSH login is written to
#      the log until the attacker's next connection fails: engine, local-api
#      and bouncer-xdp. The engine writes the block into the kernel itself;
#      the bouncer's 2-second poll is only the fallback. The attacker tries
#      to connect every 0.3 ms or so, so the drop is timed to about 0.3 ms;
#      the decision comes from its own timestamp, in whole milliseconds.
#
#   make && make xdp-prog-test && sudo tools/bench.sh [SECONDS_PER_RUN] [LATENCY_RUNS]
#
# SECONDS_PER_RUN 0 skips (0) and (1) and measures block latency only.
#
# On a veth pair every packet starts as a socket buffer, and XDP has to
# convert it first, so (1) shows XDP costing about what nftables does: it
# is the worst case for XDP. What (1) does show is how each one scales
# with the size of the block list.
#
# Needs 2+ CPU cores, nft and iptables-legacy. It refuses to run while an
# XDP program is pinned (installed services). Numbers depend on the CPU
# and are for a veth pair: no network card driver is involved.
set -euo pipefail
cd "$(dirname "$0")/.."

SECS=${1:-10}
RUNS=${2:-10}
NS=xe-bench
H=xe-bench-h
G=xe-bench-g
HOST_IP=198.51.100.1
ATTACKER=198.51.100.2
API_PORT=18090
PROBE_PORT=8099

[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0" >&2; exit 1; }
NCPU=$(nproc)
[[ $NCPU -ge 2 ]] || { echo "needs 2 or more CPU cores" >&2; exit 1; }
for t in nft iptables-legacy iptables-legacy-restore ethtool taskset python3; do
    command -v "$t" >/dev/null || { echo "needs $t" >&2; exit 1; }
done
for f in engine local-api bouncer-xdp bouncer-nft bench_flood xdp-prog-test; do
    [[ -x build/$f ]] || { echo "build/$f is missing: run make" >&2; exit 1; }
done
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
[[ ! -e /sys/fs/bpf/xdp_engine/link_xdp_firewall ]] || { echo "an XDP program is pinned (installed services?); stop them first" >&2; exit 1; }

RX_CPU=$((NCPU - 1))
GEN_CPUS=0-$((NCPU - 2))
GEN_THREADS=$((NCPU - 1))
WORK=$(mktemp -d /tmp/xe-bench.XXXXXX)
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.5
    ./build/bouncer-xdp cleanup "$H" >/dev/null 2>&1 || true
    ./build/bouncer-nft cleanup >/dev/null 2>&1 || true
    iptables-legacy -t raw -F PREROUTING 2>/dev/null || true
    ip link del "$H" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    rm -f /run/xe-bench.sock
    if [[ $WORK == /tmp/xe-bench.* ]]; then rm -rf "$WORK"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

ip netns add "$NS"
ip link add "$H" type veth peer name "$G"
ip link set "$G" netns "$NS"
ip addr add "$HOST_IP/24" dev "$H"
ip link set "$H" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$ATTACKER/24" dev "$G"
# Latency attackers each in their own /24: automatic blocks are capped at 8
# per /24 in 10 minutes.
for k in $(seq 1 "$RUNS"); do ip netns exec "$NS" ip addr add "10.77.$k.2/16" dev "$G"; done
ip netns exec "$NS" ip link set "$G" up
ip route add 10.77.0.0/16 dev "$H"
# Receive through NAPI in its own kernel thread, on its own core.
ethtool -K "$H" gro on >/dev/null
ip netns exec "$NS" ethtool -K "$G" tso off gso off >/dev/null
echo 1 >"/sys/class/net/$H/threaded"
MAC=$(cat "/sys/class/net/$H/address")
pin_napi() { for p in $(pgrep -f "napi/$H"); do taskset -pc "$RX_CPU" "$p" >/dev/null; done; }
pin_napi

# A stand-in for local-api: serves a block list of N addresses, the
# attacker's last.
cat >"$WORK/api.py" <<'EOF'
import http.server, json, sys, time
n = int(open(sys.argv[2]).read())
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        exp = int(time.time()) + 3600
        ips = [f"10.{1 + i // 65536}.{(i // 256) % 256}.{i % 256}" for i in range(int(open(sys.argv[2]).read()) - 1)]
        body = json.dumps([{"ip": ip, "expires_at_unix": exp} for ip in ips + ["198.51.100.2"]]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
echo 1 >"$WORK/n"
python3 "$WORK/api.py" "$API_PORT" "$WORK/n" &
PIDS+=($!)

cpu_busy() {  # busy and total jiffies of one core
    awk -v c="cpu$1" '$1 == c { t = 0; for (i = 2; i <= NF; i++) t += $i; print t - $5 - $6, t }' /proc/stat
}
xdp_drops() { ethtool -S "$H" | awk '/rx_queue_0_xdp_drops/ {print $2}'; }
rx_packets() { cat "/sys/class/net/$H/statistics/rx_packets"; }

# measure LABEL COUNTER: flood for SECS, print a table row
measure() {
    local label=$1 counter=$2 p0 p1 b0 t0 b1 t1
    pin_napi
    p0=$($counter)
    read -r b0 t0 < <(cpu_busy "$RX_CPU")
    timeout -s INT "$SECS" ip netns exec "$NS" taskset -c "$GEN_CPUS" \
        ./build/bench_flood "$HOST_IP" "$ATTACKER" "$GEN_THREADS" "$G" 80 tcp "$MAC" >/dev/null 2>&1 || true
    p1=$($counter)
    read -r b1 t1 < <(cpu_busy "$RX_CPU")
    python3 - "$label" "$((p1 - p0))" "$((b1 - b0))" "$((t1 - t0))" "$SECS" <<'EOF'
import os, sys
label, pkts, busy, total, secs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
hz = os.sysconf("SC_CLK_TCK")
if pkts == 0:
    print(f"| {label} | 0 | - | - | - |")
    sys.exit()
ns = busy / hz * 1e9 / pkts
print(f"| {label} | {pkts / secs / 1e6:.2f} M | {100 * busy / max(total, 1):.0f}% | {ns:.0f} ns | {1e9 / ns / 1e6:.1f} M |")
EOF
}

wait_enforced() {  # LOG N: the bouncer has written N "blocking" lines
    for _ in $(seq 1 120); do
        [[ $(grep -c "blocking" "$1" 2>/dev/null || true) -ge $2 ]] && return 0
        sleep 0.5
    done
    echo "bouncer did not enforce $2 entries: $(tail -n 2 "$1")" >&2
    return 1
}

if [[ $SECS != 0 ]]; then
{
echo "The XDP program alone, average over a million runs:"
echo
./build/xdp-prog-test --bench | grep '^|'
echo
echo "Drop cost, $SECS s per run, receive side on 1 core ($(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), kernel $(uname -r)):"
echo
echo "| Filter | Packets handled per second | Receive core busy | Cost per packet | Packets per second one core could drop |"
echo "|---|---|---|---|---|"
measure "No filter (the stack answers each SYN)" rx_packets

for n in 1 10000; do
    echo "$n" >"$WORK/n"
    lines=$WORK/ipt.rules
    python3 - "$n" >"$lines" <<'EOF'
import sys
n = int(sys.argv[1])
print("*raw")
for i in range(n - 1):
    print(f"-A PREROUTING -s 10.{1 + i // 65536}.{(i // 256) % 256}.{i % 256}/32 -j DROP")
print("-A PREROUTING -s 198.51.100.2/32 -j DROP")
print("COMMIT")
EOF
    iptables-legacy-restore -n <"$lines"
    measure "iptables, $n rule(s)" rx_packets
    iptables-legacy -t raw -F PREROUTING

    LOCAL_API_BOUNCER_TOKEN=x ./build/bouncer-nft --iface "$H" --lapi-url "http://127.0.0.1:$API_PORT" \
        --poll-interval 1 >"$WORK/nft.$n.log" 2>&1 &
    nft_pid=$!
    PIDS+=("$nft_pid")
    wait_enforced "$WORK/nft.$n.log" "$n"
    measure "nftables (bouncer-nft), $n address(es)" rx_packets
    kill "$nft_pid"
    wait "$nft_pid" 2>/dev/null || true
    ./build/bouncer-nft cleanup >/dev/null 2>&1

    LOCAL_API_BOUNCER_TOKEN=x ./build/bouncer-xdp "$H" --lapi-url "http://127.0.0.1:$API_PORT" \
        --poll-interval 1 --state-entries 4096 >"$WORK/xdp.$n.log" 2>&1 &
    xdp_pid=$!
    PIDS+=("$xdp_pid")
    wait_enforced "$WORK/xdp.$n.log" "$n"
    measure "XDP (bouncer-xdp), $n address(es)" xdp_drops
    kill "$xdp_pid"
    wait "$xdp_pid" 2>/dev/null || true
    ./build/bouncer-xdp cleanup "$H" >/dev/null 2>&1
done
} | tee "$WORK/drop.md"
fi

# ---- block latency ----
echo
echo "Block latency, $RUNS runs (each line: seconds to the decision, to the drop):"
mkdir -p "$WORK/db" "$WORK/state"
: >"$WORK/auth.log"
LOCAL_API_TOKEN=bench LOCAL_API_BOUNCER_TOKEN=bench-b ./build/local-api "$WORK/db/engine.db" "$((API_PORT + 1))" >"$WORK/local-api.log" 2>&1 &
PIDS+=($!)
LOCAL_API_BOUNCER_TOKEN=bench-b ./build/bouncer-xdp "$H" --lapi-url "http://127.0.0.1:$((API_PORT + 1))" \
    --state-entries 4096 >"$WORK/bouncer.log" 2>&1 &
PIDS+=($!)
XDP_ENGINE_SOCKET=/run/xe-bench.sock ./build/engine "$H" --enforce --auth-log "$WORK/auth.log" \
    --db "$WORK/db/engine.db" --state-dir "$WORK/state" </dev/null >"$WORK/engine.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 120); do [[ -S /run/xe-bench.sock ]] && break; sleep 0.25; done
[[ -S /run/xe-bench.sock ]] || { echo "the engine did not start: $(tail -n 3 "$WORK/engine.log")" >&2; exit 1; }
python3 tests/integration/net_probe.py listen "$HOST_IP" "$PROBE_PORT" >/dev/null 2>&1 &
PIDS+=($!)
sleep 1
for k in $(seq 1 "$RUNS"); do
    sleep "$(python3 -c 'import random; print(random.uniform(0, 2))')"  # not in step with any poll
    ip netns exec "$NS" python3 - "$HOST_IP" "$PROBE_PORT" "10.77.$k.2" "$WORK/auth.log" "$WORK/db/engine.db" <<'EOF'
import socket, sqlite3, sys, time
host, port, src, log, dbpath = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
def connects():
    try:
        socket.create_connection((host, port), timeout=0.2, source_address=(src, 0)).close()
        return True
    except OSError:
        return False
assert connects(), "not reachable before the attack"
stamp = time.strftime("%b %e %H:%M:%S")
with open(log, "a") as f:
    for i in range(7):
        f.write(f"{stamp} bench sshd[42]: Failed password for root from {src} port {50000 + i} ssh2\n")
    f.flush()
    time.sleep(0.2)
    f.write(f"{stamp} bench sshd[42]: Failed password for root from {src} port 50007 ssh2\n")
    w0, t0 = time.time(), time.monotonic()
    f.flush()
# Nothing but connection attempts until the block: each answers in well
# under a millisecond, so the first refused one started at most one loop
# (about 0.3 ms) after the drop began.
while True:
    t_try = time.monotonic() - t0
    if not connects():
        break
    if t_try > 10:
        print("timeout timeout")
        sys.exit()
    time.sleep(0.0002)
t_blocked = t_try
# The decision's own timestamp (whole milliseconds) against the write.
db = sqlite3.connect(f"file:{dbpath}?mode=ro", uri=True)
row = db.execute("SELECT MIN(ts_ms) FROM decisions WHERE ip = ? AND action = 'block'", (src,)).fetchone()
t_decided = max(0.0, row[0] / 1000 - w0) if row and row[0] else t_blocked
print(f"{t_decided:.5f} {t_blocked:.5f}")
EOF
done | tee "$WORK/latency.txt"
python3 - "$WORK/latency.txt" <<'EOF'
import statistics, sys
rows = [l.split() for l in open(sys.argv[1]) if l.strip() and "timeout" not in l]
lost = sum(1 for l in open(sys.argv[1]) if "timeout" in l)
print("\n| From the 8th failed login to | Min | Median | Max |\n|---|---|---|---|")
def fmt(x, whole_ms=False):
    if whole_ms and x < 0.001:
        return "under 1 ms"
    if x < 0.01 and not whole_ms:
        return f"{x * 1000:.1f} ms"
    return f"{x * 1000:.0f} ms" if x < 1 else f"{x:.2f} s"
for i, what in ((0, "the block decision (engine)"), (1, "packets dropped")):
    v = sorted(float(r[i]) for r in rows)
    if v:
        print(f"| {what} | {fmt(v[0], i == 0)} | {fmt(statistics.median(v), i == 0)} | {fmt(v[-1], i == 0)} |")
print(f"\n{len(rows)} runs" + (f", {lost} never blocked within 10 s" if lost else ""))
EOF
