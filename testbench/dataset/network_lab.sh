#!/bin/bash
# SPDX-License-Identifier: MIT
# network_lab.sh - the one piece of the real-dataset pipeline that needs
# real hardware (root + a live XDP hook) and so can't be built or tested
# in a cloud sandbox - it must run on your Fedora laptop, same as every
# other testbench/ scenario so far.
#
# It reuses the EXISTING, already-proven-real scenario tools
# (port_scan.sh, icmp_sweep.sh, build/bench_flood) - no new attack code -
# just loops them, each iteration against a DISTINCT spoofed source IP
# (same alias-per-attacker technique run_demo.sh already uses), so every
# iteration's detection outcome can be attributed to it individually
# afterwards, by IP, from the engine's own real alert history - and so
# the escalation-ladder trap from the single-host demo (one shared IP
# climbing to a 24h block and starving later iterations) can't happen
# here either.
#
# Each iteration appends one line to network_events.csv (its OWN record
# of what it did and when - src_ip/label/timing/whatever real stat the
# tool itself reported). After every iteration across every category has
# run, this script calls engine-cli's real `export alerts` ONCE to get
# the real, complete alert history for the whole run, then hands both
# files to network_join.py, which marks each iteration BLOCKED/ALLOWED
# by checking whether ITS src_ip actually appears in that real alert
# export - exactly the same IP-level join replay_and_score.py uses for
# the SSH/HTTP categories - and writes network_ground_truth.csv in the
# same schema as ssh_lab.py/http_lab.py/dns_lab.py, so
# replay_and_score.py's --network-csv can merge it straight in.
#
# Usage (run from the repo root, with `engine` already started via
# testbench/run_demo.sh start, on a real interface):
#   sudo testbench/dataset/network_lab.sh <out_dir> <iface> \
#       [port_scan_count] [syn_flood_count] [udp_flood_count] [icmp_count]
#
# Each count is a number of INDEPENDENT instances, not packets - a count
# of 500 for port_scan means 500 separate real nmap scans, each from its
# own real spoofed loopback IP. Pick counts you can actually afford in
# wall-clock time: each port-scan/icmp instance costs a few real
# seconds, each flood instance costs ~1-2 real seconds
# (BENCH_DURATION_S below) - a few hundred of each is a reasonable,
# honest scale for one laptop in one sitting; it does not need to reach
# 50k on its own, since the much cheaper SSH/HTTP/DNS categories (a few
# thousand real sessions in minutes) carry most of that volume - see
# testbench/dataset/README.md for the overall plan.
set -u

OUT_DIR="${1:?Usage: $0 <out_dir> <iface> [port_scan_n] [syn_flood_n] [udp_flood_n] [icmp_n]}"
IFACE="${2:?Usage: $0 <out_dir> <iface> [port_scan_n] [syn_flood_n] [udp_flood_n] [icmp_n]}"
PORT_SCAN_N="${3:-200}"
SYN_FLOOD_N="${4:-200}"
UDP_FLOOD_N="${5:-200}"
ICMP_N="${6:-200}"

TARGET="127.0.0.1"
BENCH_DURATION_S=2
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LAB_DIR="$REPO_ROOT/testbench/lab_scenarios"
BENCH="$REPO_ROOT/build/bench_flood"

mkdir -p "$OUT_DIR"
EVENTS_CSV="$OUT_DIR/network_events.csv"
echo "start_ts,end_ts,src_ip,label,duration_s,real_stat,dst_port" > "$EVENTS_CSV"

# Spoofed source IPs are allocated from 10.60.0.0/16 - a private range
# that reads as a real external/internal attacker address, not
# 127.0.0.x (which would make every row obviously "this all ran on one
# box talking to itself" - see testbench/dataset/ipspace.py for the
# full reasoning, shared with ssh_lab.py/http_lab.py/dns_lab.py). Still
# just an alias on `lo` underneath - TARGET stays 127.0.0.1 since that's
# what run_demo.sh's already-running XDP setup actually protects, and
# changing it would stop matching that setup, not make it more real.
# One address per iteration, added just before use and removed right
# after, so nothing is left behind if this script is interrupted.
ip_counter=0
# Sets the global CUR_IP instead of echoing - every call site MUST invoke
# this as a plain statement (`next_ip; ip="$CUR_IP"`), never via command
# substitution (`ip="$(next_ip)"`). $(...) forks a subshell, and
# ip_counter's increment inside that subshell is thrown away the instant
# it exits - the parent script's copy never advances past 1, so every
# "new" IP silently comes back identical. Caught the hard way: a real
# 600-instance network_lab.sh run on real hardware produced 600 rows that
# all shared the exact same spoofed source IP, which made the whole
# per-instance IP-level join meaningless (one IP getting blocked once
# retroactively "blocked" every later instance that reused it, not
# because each instance was independently detected).
next_ip() {
    ip_counter=$((ip_counter + 1))
    local b=$(( (ip_counter / 254) % 254 + 1 ))
    local c=$(( ip_counter % 254 + 1 ))
    CUR_IP="10.60.$b.$c"
}

# /32, not /8: unlike 127.0.0.0/8, this range isn't inherently local, so
# claiming anything wider than the one address being aliased would be
# wrong, even though it's confined to `lo` either way.
ensure_alias() { ip addr add "$1/32" dev lo >/dev/null 2>&1 || true; }
remove_alias() { ip addr del "$1/32" dev lo >/dev/null 2>&1 || true; }

run_port_scan() {
    local n="$1"
    for ((i = 1; i <= n; i++)); do
        local ip; next_ip; ip="$CUR_IP"
        ensure_alias "$ip"
        local t0; t0=$(date +%s.%N)
        "$LAB_DIR/port_scan.sh" "$TARGET" "$ip" "$IFACE" >/dev/null 2>&1
        local t1; t1=$(date +%s.%N)
        echo "$t0,$t1,$ip,port_scan,$(echo "$t1 - $t0" | bc),20,-" >> "$EVENTS_CSV"
        remove_alias "$ip"
    done
    echo "[network_lab] port_scan: $n real instances done"
}

run_flood() {
    # $2 is a space-separated pool of realistic target ports for this
    # flood type (e.g. "80 443 8080" for syn_flood) - a different real
    # port per iteration instead of always hammering the same one, plus
    # a randomized 1-3s burst length instead of a fixed 2s every time.
    # $4 is the real L4 protocol to send - "tcp" (SYN flood, the
    # original behavior) or "udp" (genuine UDP datagrams, bench_flood's
    # new --proto support). udp_flood used to just call the TCP path at
    # a UDP-looking port, which wasn't real UDP traffic at all - see
    # tools/bench_flood.c's use_udp comment for the full story.
    local label="$1" ports="$2" n="$3" proto="${4:-tcp}"
    read -ra port_pool <<< "$ports"
    for ((i = 1; i <= n; i++)); do
        local ip; next_ip; ip="$CUR_IP"
        local port="${port_pool[$((RANDOM % ${#port_pool[@]}))]}"
        local duration=$((1 + RANDOM % 3))
        ensure_alias "$ip"
        local t0; t0=$(date +%s.%N)
        local out; out="$("$BENCH" "$TARGET" "$ip" 2 "$IFACE" "$port" "$proto" 2>&1 & \
            bench_pid=$!; sleep "$duration"; kill "$bench_pid" 2>/dev/null; \
            wait "$bench_pid" 2>/dev/null)"
        local t1; t1=$(date +%s.%N)
        local total; total="$(echo "$out" | grep -oE 'Total frames injected: [0-9]+' | grep -oE '[0-9]+' | tail -1)"
        total="${total:-0}"
        echo "$t0,$t1,$ip,$label,$(echo "$t1 - $t0" | bc),$total,$port" >> "$EVENTS_CSV"
        remove_alias "$ip"
    done
    echo "[network_lab] $label: $n real instances done (ports: $ports)"
}

run_icmp_sweep() {
    local n="$1"
    for ((i = 1; i <= n; i++)); do
        local ip; next_ip; ip="$CUR_IP"
        ensure_alias "$ip"
        local t0; t0=$(date +%s.%N)
        "$LAB_DIR/icmp_sweep.sh" "$TARGET" "$ip" >/dev/null 2>&1
        local t1; t1=$(date +%s.%N)
        echo "$t0,$t1,$ip,icmp_sweep,$(echo "$t1 - $t0" | bc),4,-" >> "$EVENTS_CSV"
        remove_alias "$ip"
    done
    echo "[network_lab] icmp_sweep: $n real instances done"
}

echo "[network_lab] starting - make sure testbench/run_demo.sh start is already running"
echo "[network_lab] against iface=$IFACE target=$TARGET"

run_port_scan "$PORT_SCAN_N"
run_flood volumetric_syn_flood "80 443 8080 8443" "$SYN_FLOOD_N" tcp
run_flood udp_flood "53 123 161 500" "$UDP_FLOOD_N" udp
run_icmp_sweep "$ICMP_N"

echo "[network_lab] all iterations done - exporting real alert history"
PREFIX="$OUT_DIR/network_run"
"$REPO_ROOT/engine-cli" export alerts "$(basename "$PREFIX")" >/tmp/network_lab_export.log 2>&1 || true
# engine-cli export writes under /tmp by default (capability-drop fix) -
# move it next to our other outputs rather than guessing its exact path.
found="$(ls -t /tmp/"$(basename "$PREFIX")"*alerts.csv 2>/dev/null | head -1)"
if [ -z "$found" ]; then
    echo "[network_lab] WARNING: could not find exported alerts CSV - check /tmp/network_lab_export.log"
    echo "[network_lab] you can re-run: sudo ./build/engine-cli export alerts network_run"
    exit 1
fi
cp "$found" "$OUT_DIR/network_alerts.csv"
echo "[network_lab] alerts export -> $OUT_DIR/network_alerts.csv"

python3 "$(dirname "$0")/network_join.py" \
    --events-csv "$EVENTS_CSV" \
    --alerts-csv "$OUT_DIR/network_alerts.csv" \
    --out-csv "$OUT_DIR/network_ground_truth.csv"

echo "[network_lab] done. ground truth -> $OUT_DIR/network_ground_truth.csv"
