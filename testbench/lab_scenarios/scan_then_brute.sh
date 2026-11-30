#!/bin/bash
# SPDX-License-Identifier: MIT
# scan_then_brute.sh - scenario 6 (scan-then-brute correlation). Run from
# inside the 'client' namespace. See testbench/lab_scenarios/README.md.
#
# SCAN_THEN_BRUTE (rules.yaml) is a sequence rule: [port_scan, ssh_failed]
# within 300s, correlated per source IP. The port_scan half needs a real
# kernel-sourced event (same traffic as port_scan.sh, which this reuses).
# For the ssh_failed half, this appends a synthetic auth-log line directly
# to the log file engine's SshDetector is tailing, rather than standing up
# a real sshd + failed login inside the namespace - the detection code
# path (LogParser regex -> Event -> RuleEngine) is the same regardless of
# where the line came from, and that exact path is already independently
# verified by the log-replay testbench (testbench/run_log_scenarios.sh,
# scenario 1). The one thing that must be real here is the IP: it has to
# match the client's actual address exactly, or the two halves won't
# correlate to the same per-source sequence state.
set -e
TARGET="${1:?Usage: $0 <target-ip> <client-ip> <auth-log-path-on-host-xdp>}"
CLIENT_IP="${2:?Usage: $0 <target-ip> <client-ip> <auth-log-path-on-host-xdp>}"
AUTH_LOG="${3:?Usage: $0 <target-ip> <client-ip> <auth-log-path-on-host-xdp>}"
# Optional 4th arg: interface to spoof CLIENT_IP as the scan's source on
# (see port_scan.sh's comment - same fix, same reason). In the multi-host
# lab CLIENT_IP already IS this namespace's real source address, so
# leaving this unset changes nothing there.
IFACE="${4:-}"

echo "[*] Step 1/2: port scan against $TARGET (real kernel-sourced port_scan event)..."
if [ -n "$IFACE" ]; then
    echo "    (spoofing source $CLIENT_IP via $IFACE)"
    nmap -sS -p1-20 -T4 --max-retries 0 -Pn -e "$IFACE" -S "$CLIENT_IP" "$TARGET" || true
else
    nmap -sS -p1-20 -T4 --max-retries 0 "$TARGET" || true
fi

echo "[*] Step 2/2: appending a synthetic ssh_failed line for $CLIENT_IP to $AUTH_LOG"
echo "    (run this part where $AUTH_LOG actually lives - likely needs sudo/the"
echo "    right namespace; see the README)..."
echo "Nov 29 10:00:00 host sshd[1234]: Failed password for invalid user admin from $CLIENT_IP port 40000 ssh2" >> "$AUTH_LOG"

echo "[*] Done. Check 'engine-cli list' / 'engine-cli alerts' for SCAN_THEN_BRUTE."
