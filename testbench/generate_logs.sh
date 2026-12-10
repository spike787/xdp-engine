#!/bin/bash
# SPDX-License-Identifier: MIT
# generate_logs.sh - synthetic log lines for the log-replay scenarios
# (ROADMAP.md Phase 4's attack testbench). Regenerated fresh into
# testbench/logs/ every run rather than committed, same reason engine.db
# isn't committed - deterministic, reproducible from this script, and
# nothing to go stale in git.
#
# Scenarios 5 (port scan), 6 (scan-then-brute), 7 (SYN flood), 9 (ICMP
# sweep), and 10 (spoofed-source flood) are NOT here - they're kernel-
# level events (xdp_prog.bpf.c's ringbuf), not log lines, so replay-cli
# can't exercise them at all. See testbench/lab_scenarios/ for those -
# they need a real interface and (for 7/9/10) must only ever run inside
# the isolated multi-host lab, never against a real public IP, per
# ROADMAP.md.
set -e

OUT_DIR="$(dirname "$0")/logs"
mkdir -p "$OUT_DIR"

# Timestamps are "now" (minus a few minutes for the longer scenarios). The
# engine judges rule windows by the time written in each line, and keeps
# alerts for 7 days, so lines dated in the past would be pruned at once.
export LC_ALL=C
NOW=$(date +%s)
syslog_ts() { date -d "@$(( NOW + $1 ))" '+%b %e %H:%M:%S'; }        # local time, like sshd via syslog
nginx_ts()  { date -u -d "@$(( NOW + $1 ))" '+%d/%b/%Y:%H:%M:%S +0000'; }

# ---- Scenario 1: SSH brute force (single source, fast) ----
# SSH_BRUTE_FORCE: threshold 5 / window 60s. 6 attempts from one IP - expect
# a fire (on the 5th attempt the rule crosses threshold; the 6th is just
# evidence it would keep re-triggering within the window if un-blocked).
{
    for i in $(seq 1 6); do
        echo "$(syslog_ts $(( i - 7 ))) host sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 4000$i ssh2"
    done
} > "$OUT_DIR/01_ssh_brute_force.log"

# ---- Scenario 2: credential stuffing (distributed, slow) ----
# The actual point of this scenario: 25 DIFFERENT source IPs, each making
# only 1-2 attempts against a handful of common usernames - the kind of
# low-and-slow, distributed pattern credential-stuffing tools use
# specifically to stay under a per-source-IP threshold. No single IP here
# ever reaches SSH_BRUTE_FORCE's threshold of 5. This is expected NOT to
# fire - see docs/testbench.md for why, and what it would take to catch
# this (cross-IP correlation on the same target username, which
# SSH_BRUTE_FORCE's per-IP threshold logic was never designed to do).
{
    users=(admin root ubuntu deploy postgres)
    n=0
    for i in $(seq 1 25); do
        ip="198.51.100.$i"
        user="${users[$((i % ${#users[@]}))]}"
        echo "$(syslog_ts $(( n * 60 - 1500 ))) host sshd[1234]: Failed password for invalid user $user from $ip port 40000 ssh2"
        if [ $((i % 3)) -eq 0 ]; then
            # a second attempt from the same source, still well under threshold
            echo "$(syslog_ts $(( n * 60 - 1495 ))) host sshd[1234]: Failed password for invalid user $user from $ip port 40001 ssh2"
        fi
        n=$(( n + 1 ))
    done
} > "$OUT_DIR/02_credential_stuffing.log"

# ---- Scenario 3: SQL injection (single request, HTTP_SQLI) ----
# threshold: 1 - a single matching request already fires.
{
    echo "198.51.100.50 - - [$(nginx_ts -2)] \"GET /products?id=1%20union%20select%20username,password%20from%20users HTTP/1.1\" 200 512 \"-\" \"curl/8.0\""
    echo "198.51.100.50 - - [$(nginx_ts -1)] \"GET /products?id=5 HTTP/1.1\" 200 1024 \"-\" \"curl/8.0\""
} > "$OUT_DIR/03_sql_injection.log"

# ---- Scenario 4: path traversal (HTTP_TRAVERSAL, not HTTP_SQLI) ----
{
    echo "198.51.100.51 - - [$(nginx_ts -2)] \"GET /../../../../etc/passwd HTTP/1.1\" 404 128 \"-\" \"curl/8.0\""
    echo "198.51.100.51 - - [$(nginx_ts -1)] \"GET /static/app.css HTTP/1.1\" 200 2048 \"-\" \"curl/8.0\""
} > "$OUT_DIR/04_path_traversal.log"

# ---- Scenario 8: web recon/scanner (HTTP_SCANNER, by User-Agent) ----
{
    echo "198.51.100.52 - - [$(nginx_ts -2)] \"GET / HTTP/1.1\" 200 1024 \"-\" \"sqlmap/1.7.2#stable\""
    echo "198.51.100.52 - - [$(nginx_ts -1)] \"GET /admin HTTP/1.1\" 404 128 \"-\" \"sqlmap/1.7.2#stable\""
} > "$OUT_DIR/08_web_scanner.log"

echo "Generated 5 log-replay scenario files under $OUT_DIR/"
