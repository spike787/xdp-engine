#!/bin/bash
# SPDX-License-Identifier: MIT
# spoofed_flood.sh - scenario 10 (spoofed-source distributed flood). Run
# from inside the 'client' namespace, against host-xdp, ISOLATED LAB ONLY -
# never against a real public IP (ROADMAP.md). See
# testbench/lab_scenarios/README.md.
#
# tools/bench_flood.c already builds raw packets with an arbitrary spoofed
# source IP (its 2nd argument) - this script just launches several
# instances in parallel, each spoofing a DIFFERENT source IP, to spread one
# flood thin across many fake sources instead of one real one.
#
# THIS IS THE ONE SCENARIO EXPECTED TO PARTIALLY EVADE (ROADMAP.md says so
# explicitly - report this honestly, it is not a bug): bouncer-xdp's
# rate_state map is keyed per-source-IP (ADR-0008's documented scope), so a
# flood spread across N spoofed sources needs roughly N times the total
# packet rate before ANY single source crosses rate_state's own threshold
# and gets XDP_DROP'd - the same per-source-key limitation that lets
# scenario 2's distributed credential stuffing through, for the same
# underlying reason.
set -e
TARGET="${1:?Usage: $0 <target-ip> <iface> [num-spoofed-sources] [port]}"
IFACE="${2:?Usage: $0 <target-ip> <iface> [num-spoofed-sources] [port]}"
N="${3:-8}"
PORT="${4:-80}"
BENCH="$(dirname "$0")/../../tools/bench_flood"

if [ ! -x "$BENCH" ]; then
    echo "error: $BENCH not built - run 'make bench' first" >&2
    exit 1
fi

echo "[*] Launching $N parallel spoofed-source floods against $TARGET:$PORT via $IFACE..."
pids=()
for i in $(seq 1 "$N"); do
    spoofed_ip="203.0.113.$((10 + i))"
    sudo "$BENCH" "$TARGET" "$spoofed_ip" 2 "$IFACE" "$PORT" &
    pids+=($!)
    echo "    source #$i: spoofing $spoofed_ip"
done

echo "[*] Running for 8s, then stopping..."
sleep 8
for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
wait 2>/dev/null || true

echo "[*] Done. Check bouncer-xdp stats and whether any/all of the $N spoofed"
echo "    sources individually crossed the rate limit (report whichever happened -"
echo "    full detection, partial, or none, honestly either way)."
