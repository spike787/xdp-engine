#!/bin/bash
# SPDX-License-Identifier: MIT
# icmp_sweep.sh - scenario 9 (ICMP sweep) traffic generator. Run from
# inside the 'client' namespace against host-xdp. See
# testbench/lab_scenarios/README.md for the full walkthrough.
#
# bouncer-xdp's kernel-side ICMP telemetry (xdp_prog.bpf.c's icmp_state
# map) emits at most one ringbuf event per 5 seconds per source - it's a
# sampling/de-dup mechanism, not a counter. rules.yaml's ICMP_SWEEP rule
# needs 3 of those events within a 20-second window, which needs genuine
# sustained pinging across at least ~10-15 seconds, not a single ping -
# hence the spaced-out loop below rather than a burst.
set -e
TARGET="${1:?Usage: $0 <target-ip> (e.g. 10.99.0.11 for host-xdp)}"
# Optional 2nd arg: spoof the ping's source address (see port_scan.sh's
# comment on SOURCE_IP for why - same engine.cpp 127.0.0.1-allowlist
# problem applies here on loopback). iputils ping's -I accepts a source
# address directly, no separate interface flag needed.
SOURCE_IP="${2:-}"
echo "[*] Sending 4 pings to $TARGET, spaced 6s apart (needs >5s gaps to each"
echo "    register as a separate icmp_state event; ICMP_SWEEP's threshold is"
echo "    3 within 20s)..."
for i in 1 2 3 4; do
    if [ -n "$SOURCE_IP" ]; then
        ping -c1 -W1 -I "$SOURCE_IP" "$TARGET" || true
    else
        ping -c1 -W1 "$TARGET" || true
    fi
    [ "$i" -lt 4 ] && sleep 6
done
echo "[*] Done. Check 'engine-cli list' / 'engine-cli alerts' for ICMP_SWEEP."
