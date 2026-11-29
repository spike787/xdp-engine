#!/bin/bash
# SPDX-License-Identifier: MIT
# port_scan.sh - scenario 5 (port scan) traffic generator, ROADMAP.md
# Phase 4's attack testbench. Run from inside the 'client' namespace of
# tools/multihost_lab.sh against host-xdp - see testbench/lab_scenarios/README.md
# for the full walkthrough (this script only generates the traffic; it
# doesn't check the result, since that requires engine-cli running
# wherever engine was started).
#
# bouncer-xdp's kernel-side scan detector (xdp_prog.bpf.c's scan_state map)
# flags a source once it's hit >= 10 distinct destination ports within a
# 5-second window - nmap's default timing comfortably crosses that against
# more than 10 ports in well under 5 seconds.
set -e
TARGET="${1:?Usage: $0 <target-ip> (e.g. 10.99.0.11 for host-xdp)}"
echo "[*] Port-scanning $TARGET, ports 1-20 (need >=10 distinct ports hit fast for"
echo "    bouncer-xdp's scan_state detector to fire)..."
nmap -sS -p1-20 -T4 --max-retries 0 "$TARGET" || true
echo "[*] Done. Check 'engine-cli list' / 'engine-cli alerts' for PORT_SCAN."
