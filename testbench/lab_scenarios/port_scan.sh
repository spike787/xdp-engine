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
# Optional 2nd/3rd args: spoof the scan's source address instead of using
# this host's real one. In the multi-host lab these are left unset and
# nothing below changes - the client namespace's own veth IP is already a
# real, non-allowlisted source. They exist for run_demo.sh's single-host
# loopback demo, where the real source would otherwise always be
# 127.0.0.1 - which engine.cpp hardcodes into the kernel allowlist
# (self-lockout protection), so a same-host scan against 127.0.0.1 is
# silently let through before scan_state is ever consulted. nmap's -S
# needs -e to pick the interface explicitly (routing a spoofed source
# isn't unambiguous otherwise) and -Pn to skip host discovery (a discovery
# probe sent from a spoofed source doesn't behave like a normal one).
SOURCE_IP="${2:-}"
IFACE="${3:-}"
echo "[*] Port-scanning $TARGET, ports 1-20 (need >=10 distinct ports hit fast for"
echo "    the XDP program's port-scan detector to fire)..."
if [ -n "$SOURCE_IP" ] && [ -n "$IFACE" ]; then
    echo "    (spoofing source $SOURCE_IP via $IFACE)"
    nmap -sS -p1-20 -T4 --max-retries 0 -Pn -e "$IFACE" -S "$SOURCE_IP" "$TARGET" || true
else
    nmap -sS -p1-20 -T4 --max-retries 0 "$TARGET" || true
fi
echo "[*] Done. Check 'engine-cli list' / 'engine-cli alerts' for PORT_SCAN."
