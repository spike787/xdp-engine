#!/bin/bash
# SPDX-License-Identifier: MIT
# run_demo.sh - single-host live demo runner for all 10 attack testbench
# scenarios (ROADMAP.md Phase 4 / testbench/).
#
# The multi-host lab (tools/multihost_lab.sh) exists to PROVE this project's
# distributed, multi-bouncer architecture across real namespace/network
# boundaries - that's its whole point, and it's intentionally more
# elaborate because of it. For just SHOWING all 10 scenarios working, that
# much ceremony is overkill. This script does the same detection and
# enforcement on a single host instead: bouncer-xdp attaches to `lo`
# (loopback), and every scenario targets 127.0.0.1. This is still REAL
# enforcement, not a simulation - loopback is a real net_device with a
# real ingress path, and traffic to 127.0.0.1 genuinely traverses it, the
# same way `./build/engine lo` has already been used elsewhere in this project.
#
# Every scenario below reuses the actual existing testbench scripts/fixture
# generator (testbench/lab_scenarios/*.sh, testbench/generate_logs.sh) -
# nothing here reimplements detection logic or invents new attack traffic;
# it just points the same real scenarios at 127.0.0.1 instead of a lab
# node, and for the log-based scenarios (1-4, 8), appends the exact same
# synthetic log lines generate_logs.sh already produces straight into the
# live files `engine` is tailing, instead of batch-feeding them through
# replay-cli.
#
# CONFIRMED ON REAL HARDWARE: all 10 scenarios run in order on the same
# live session (testbench/README.md has the summary). Two real bugs were
# found and fixed in the process, both specific to loopback (neither
# applies to the multi-host lab, where the attacker already has its own
# real IP):
# (1) engine.cpp hardcodes 127.0.0.1 into the kernel allowlist
# (self-lockout protection), checked BEFORE the port-scan/rate-limit/
# ICMP-sweep detectors - since attacker and target are both 127.0.0.1 on
# loopback, scenarios 5/6/7/9 never reached those detectors at all until
# this script started spoofing a second loopback address per scenario as
# the attacker instead (SPOOF_IP_*, below - a distinct one per scenario,
# not shared, since this project's own repeat-offense escalation means a
# shared address blocked by an earlier scenario starves every later
# one's traffic too).
# (2) Appending a synthetic log line from a sudo-elevated sub-script
# failed with "Permission denied" even running as root - almost certainly
# Fedora's SELinux denying it under a different confined context than
# the file was created under. Fixed by narrowing sudo to just the one
# command that actually needs root, leaving the log append to run as the
# invoking user.
#
# One honest non-finding: scenario 10 didn't show the expected partial-
# evasion gap here either, for the same reason the multi-host lab run
# already documented (docs/testbench.md) - bench_flood's per-thread rate
# is still millions of packets/sec even split across 8 spoofed sources,
# far above the per-source threshold, so everything got dropped rather
# than diluted through. If scenario 7 or 10 shows zero drops for you
# instead (a different symptom - loopback's framing rejecting
# bench_flood's raw AF_PACKET frames outright), fall back to the hping3
# commands noted below, which don't share that assumption.
#
# Also surfaced, not fixed (harmless - the allowlist already protects
# against it): xdp_prog.bpf.c's ICMP detector doesn't distinguish
# echo-request from echo-reply, so on loopback a target's own reply
# packets can trip the same per-source ICMP_SWEEP logic under the
# replying host's own address. Never actually enforced here since
# 127.0.0.1 is allowlisted either way, and wouldn't happen on a real NIC
# at all (egress replies don't cross an ingress-only XDP hook) - a real
# gap in the detector's scope, not something this loopback setup caused.
#
# Usage:
#   sudo ./testbench/run_demo.sh start          # terminal 1: set up + engine in foreground
#   ./testbench/run_demo.sh scenario <1-10>     # terminal 2: run one scenario
#   ./testbench/run_demo.sh check               # terminal 2: engine-cli list + alerts
#   sudo ./testbench/run_demo.sh stop           # terminal 1 (Ctrl+C) or terminal 2: tear down
set -e
cd "$(dirname "$0")/.."

RUN_DIR=/tmp/xdp_demo
AUTH_LOG=/tmp/demo_auth.log
ACCESS_LOG=/tmp/demo_access.log
TARGET=127.0.0.1
IFACE=lo
TOKEN=demo-secret
LAPI_URL="http://127.0.0.1:8088"
# engine.cpp hardcodes 127.0.0.1 into the kernel allowlist (self-lockout
# protection), and the XDP program checks that allowlist BEFORE the
# port-scan/rate-limit/ICMP-sweep detectors run - so a same-host scan
# against 127.0.0.1 is always let through, never reaching scan_state at
# all (confirmed live: passed/TCP counters climbed during a port scan,
# zero drops, zero PORT_SCAN alert). On real hardware this never matters,
# since the attacker has its own real IP - it only bites here because
# attacker and target are both forced to be 127.0.0.1 on loopback.
# SPOOF_IP_* are second loopback addresses (127.0.0.0/8 is NOT
# allowlisted, only the literal 127.0.0.1) used as the "attacker" for
# scenarios that need the kernel to actually see a real, non-allowlisted
# source. A DISTINCT one per scenario, not one shared address, because
# this project's own repeat-offense escalation (playbook_runner.cpp's
# duration ladder: longer blocks for an IP's 2nd/3rd+ offense, up to 24h)
# means a shared address blocked by an earlier scenario goes on to starve
# every later scenario's own traffic too - hit this for real: scenario
# 5's block was still active when 6 first ran (filtered, not closed,
# scan), and by its second successful run 127.0.0.2 had escalated to a
# 24h block, which would have silently sunk scenarios 7 and 9 as well.
SPOOF_IP_5=127.0.0.2
SPOOF_IP_6=127.0.0.3
SPOOF_IP_7=127.0.0.4
SPOOF_IP_9=127.0.0.5

ensure_spoof_alias() {
    sudo ip addr add "$1/8" dev lo >/dev/null 2>&1 || true
}

usage() {
    echo "Usage: $0 {start [--detect]|scenario <1-10>|check|stop}"
    exit 1
}

start() {
    # --detect: alert and record decisions but never block (used by the
    # dataset generator, so blocks don't cut attack traffic short).
    MODE_FLAG="--enforce"
    if [ "${1:-}" = "--detect" ]; then MODE_FLAG=""; fi
    if [ "$(id -u)" -ne 0 ]; then
        echo "error: run 'start' with sudo - bouncer-xdp and engine both need it." >&2
        exit 1
    fi
    # The demo and the installed services share bouncer-xdp's pin folder
    # and port 8088, so they can't run at the same time.
    if systemctl is-active --quiet xdp-engine-bouncer 2>/dev/null || systemctl is-active --quiet xdp-engine-api 2>/dev/null; then
        echo "error: the xdp-engine services are running. Stop them first:" >&2
        echo "  sudo systemctl stop xdp-engine xdp-engine-bouncer xdp-engine-api" >&2
        exit 1
    fi
    if [ ! -x build/engine ] || [ ! -x build/bouncer-xdp ] || [ ! -x build/local-api ]; then
        echo "error: build first: make" >&2
        exit 1
    fi
    mkdir -p "$RUN_DIR"
    # rm + recreate, not truncate-in-place: these files are never deleted
    # between runs (only $RUN_DIR is, in stop()), so a leftover file from
    # an earlier session keeps whatever SELinux context it was created
    # under - and a plain truncate ('> file' on an existing inode) keeps
    # that context too. Hit this for real on Fedora (SELinux enforcing by
    # default): root failed "Permission denied" truncating a leftover
    # /tmp/demo_auth.log from a prior run, the same class of denial we'd
    # already found on scan_then_brute.sh's log append (a confined
    # domain denied against the file's existing label, not a DAC/ownership
    # problem - root always wins those). A fresh inode gets a fresh,
    # unconfined label under /tmp's default context.
    rm -f "$AUTH_LOG" "$ACCESS_LOG"
    : > "$AUTH_LOG"
    : > "$ACCESS_LOG"
    # 'start' runs under sudo (root), but 'scenario'/'check' are meant to be
    # run WITHOUT sudo in terminal 2 - these log files were just created by
    # root, so a non-root scenario call appending to them would otherwise
    # fail with "Permission denied" (hit this for real testing this script).
    # Hand them to the actual invoking user so both sides can write/read
    # them without needing sudo everywhere. root (engine, run via exec
    # below) can still read/write any file regardless of ownership.
    if [ -n "${SUDO_USER:-}" ]; then
        chown "$SUDO_USER" "$AUTH_LOG" "$ACCESS_LOG"
    fi
    # Start the demo with an empty database, but keep the previous one as
    # engine.db.prev: it may hold alerts a dataset run still needs.
    if [ -f engine.db ]; then
        sqlite3 engine.db "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
        mv -f engine.db engine.db.prev
    fi
    rm -f engine.db-wal engine.db-shm
    # Leftover spoof aliases from a previous run (start without stop) sit on
    # $IFACE, and the engine auto-allowlists every address on its interface,
    # so their traffic would skip detection entirely. Remove them first.
    for ip in "$SPOOF_IP_5" "$SPOOF_IP_6" "$SPOOF_IP_7" "$SPOOF_IP_9"; do
        ip addr del "$ip/8" dev lo >/dev/null 2>&1 || true
    done

    echo "[demo] cleaning up any previous run on $IFACE..."
    # Kill stray processes from a previous attempt FIRST: bouncer-xdp's
    # bpf_link-based attach survives the process that created it on
    # purpose (see its own shutdown message), which means a lingering
    # process from a crashed earlier run can hold the link open even
    # after its bpffs pin is removed - 'ip link set ... xdp off' and
    # 'bouncer-xdp cleanup' both then fail with "Can't replace active BPF
    # XDP link" (hit this for real testing this script - killing the
    # actual process is what releases it, not the cleanup call itself).
    pkill -9 -f 'build/bouncer-xdp' 2>/dev/null || true
    pkill -9 -f 'build/local-api' 2>/dev/null || true
    pkill -f 'dashboard/app.py' 2>/dev/null || true
    sleep 1
    ./build/bouncer-xdp cleanup "$IFACE" >/dev/null 2>&1 || true

    echo "[demo] starting dashboard (http://127.0.0.1:5000/?showcase=1)..."
    (cd dashboard && ENGINE_DB="$(pwd)/../engine.db" python3 app.py) >"$RUN_DIR/dashboard.log" 2>&1 &
    echo $! > "$RUN_DIR/dashboard.pid"

    echo "[demo] starting local-api..."
    LOCAL_API_TOKEN="$TOKEN" ./build/local-api "$(pwd)/engine.db" 8088 >"$RUN_DIR/local-api.log" 2>&1 &
    echo $! > "$RUN_DIR/local-api.pid"
    sleep 1

    echo "[demo] starting bouncer-xdp on $IFACE..."
    LOCAL_API_TOKEN="$TOKEN" stdbuf -oL -eL ./build/bouncer-xdp "$IFACE" --lapi-url "$LAPI_URL" --poll-interval 1 \
        >"$RUN_DIR/bouncer-xdp.log" 2>&1 &
    echo $! > "$RUN_DIR/bouncer-xdp.pid"

    # Check the kernel's own authoritative state (the bpffs pin - same
    # check engine.cpp's own preflight uses) instead of grepping
    # bouncer-xdp's stdout: that log is only flushed when the file
    # buffer fills or the process exits unless forced line-buffered
    # (stdbuf above does that too, but polling the pin avoids any
    # remaining race instead of just narrowing it).
    pin="/sys/fs/bpf/xdp_engine/link_xdp_firewall"
    attached=0
    for i in $(seq 1 10); do
        [ -e "$pin" ] && { attached=1; break; }
        sleep 0.5
    done
    if [ "$attached" -ne 1 ]; then
        echo "error: bouncer-xdp didn't pin $pin within 5s - check $RUN_DIR/bouncer-xdp.log" >&2
        exit 1
    fi

    echo "[demo] dashboard: http://127.0.0.1:5000/?showcase=1"
    echo "[demo] everything above is running in the background under $RUN_DIR/*.log."
    echo "[demo] starting engine in ${MODE_FLAG:+ENFORCE}${MODE_FLAG:-DETECT} mode - THIS terminal now shows its live output."
    echo "[demo] open a second terminal and run: ./testbench/run_demo.sh scenario <1-10>"
    echo
    exec ./build/engine "$IFACE" --auth-log "$AUTH_LOG" --access-log "$ACCESS_LOG" $MODE_FLAG
}

run_scenario() {
    local n="$1"
    case "$n" in
        1)
            echo "[demo] Scenario 1: SSH brute force (SSH_BRUTE_FORCE - expect a fire)"
            for i in 1 2 3 4 5 6 7 8; do
                echo "$(date '+%b %d %H:%M:%S') host sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 400$i ssh2" >> "$AUTH_LOG"
            done
            ;;
        2)
            echo "[demo] Scenario 2: credential stuffing, 25 sources (SSH_CREDENTIAL_STUFFING - expect a fire)"
            ./testbench/generate_logs.sh >/dev/null
            cat testbench/logs/02_credential_stuffing.log >> "$AUTH_LOG"
            ;;
        3)
            echo "[demo] Scenario 3: SQL injection (HTTP_SQLI - expect a fire)"
            ./testbench/generate_logs.sh >/dev/null
            cat testbench/logs/03_sql_injection.log >> "$ACCESS_LOG"
            ;;
        4)
            echo "[demo] Scenario 4: path traversal (HTTP_TRAVERSAL - expect a fire)"
            ./testbench/generate_logs.sh >/dev/null
            cat testbench/logs/04_path_traversal.log >> "$ACCESS_LOG"
            ;;
        5)
            echo "[demo] Scenario 5: port scan (PORT_SCAN - expect an alert; no block, the source can be forged)"
            ensure_spoof_alias "$SPOOF_IP_5"
            sudo ./testbench/lab_scenarios/port_scan.sh "$TARGET" "$SPOOF_IP_5" "$IFACE"
            ;;
        6)
            echo "[demo] Scenario 6: scan-then-brute correlation (SCAN_THEN_BRUTE - expect a fire)"
            ensure_spoof_alias "$SPOOF_IP_6"
            # NOT prefixed with sudo (unlike scenarios 5/9's scripts): this
            # script's own step 2 appends to $AUTH_LOG directly and needs
            # to run as the invoking user, same reason scenario 1's append
            # does - the script elevates only its one nmap call internally.
            ./testbench/lab_scenarios/scan_then_brute.sh "$TARGET" "$SPOOF_IP_6" "$AUTH_LOG" "$IFACE"
            ;;
        7)
            echo "[demo] Scenario 7: volumetric SYN flood (in-kernel rate limiter, ~5s)"
            if [ -x build/bench_flood ]; then
                sudo build/bench_flood "$TARGET" "$SPOOF_IP_7" 2 "$IFACE" 80 &
                flood_pid=$!
                sleep 5
                kill "$flood_pid" 2>/dev/null || true
                wait 2>/dev/null || true
            elif command -v hping3 >/dev/null; then
                echo "    build/bench_flood not built (run 'make bench') - falling back to hping3"
                timeout 5 sudo hping3 -S -p 80 --flood -a "$SPOOF_IP_7" "$TARGET" || true
            else
                echo "error: need either 'make bench' (build/bench_flood) or hping3 installed" >&2
                exit 1
            fi
            echo "[demo] check 'engine-cli stats' - dropped should be climbing."
            ;;
        8)
            echo "[demo] Scenario 8: web scanner recon (HTTP_SCANNER - expect a fire)"
            ./testbench/generate_logs.sh >/dev/null
            cat testbench/logs/08_web_scanner.log >> "$ACCESS_LOG"
            ;;
        9)
            echo "[demo] Scenario 9: ICMP sweep (ICMP_SWEEP - expect an alert, takes ~18s; no block)"
            ensure_spoof_alias "$SPOOF_IP_9"
            sudo ./testbench/lab_scenarios/icmp_sweep.sh "$TARGET" "$SPOOF_IP_9"
            ;;
        10)
            echo "[demo] Scenario 10: spoofed distributed flood (expected to partially evade - report honestly)"
            if [ -x build/bench_flood ]; then
                sudo ./testbench/lab_scenarios/spoofed_flood.sh "$TARGET" "$IFACE" 8 80
            elif command -v hping3 >/dev/null; then
                echo "    build/bench_flood not built (run 'make bench') - falling back to hping3's"
                echo "    own --rand-source, which spreads over far more than 8 sources and is"
                echo "    actually a cleaner demonstration of the per-source-IP evasion gap:"
                timeout 5 sudo hping3 -S -p 80 --flood --rand-source "$TARGET" || true
            else
                echo "error: need either 'make bench' (build/bench_flood) or hping3 installed" >&2
                exit 1
            fi
            ;;
        *)
            echo "Usage: $0 scenario <1-10>"; exit 1 ;;
    esac
    echo "[demo] now run: ./testbench/run_demo.sh check"
}

check() {
    sudo ./build/engine-cli list
    sudo ./build/engine-cli alerts
}

stop() {
    echo "[demo] stopping everything..."
    # -9: a lingering bouncer-xdp/engine process holds the bpf_link open
    # independent of its bpffs pin (same reasoning as start()'s cleanup) -
    # a plain SIGTERM it might not act on fast enough still leaves the
    # link attached when 'cleanup' runs right after.
    pkill -9 -f 'build/engine ' 2>/dev/null || true
    pkill -9 -f 'build/bouncer-xdp' 2>/dev/null || true
    pkill -9 -f 'build/local-api' 2>/dev/null || true
    pkill -f 'dashboard/app.py' 2>/dev/null || true
    sleep 1
    ./build/bouncer-xdp cleanup "$IFACE" >/dev/null 2>&1 || true
    for ip in "$SPOOF_IP_5" "$SPOOF_IP_6" "$SPOOF_IP_7" "$SPOOF_IP_9"; do
        ip addr del "$ip/8" dev lo >/dev/null 2>&1 || true
    done
    rm -rf "$RUN_DIR"
    echo "[demo] stopped and cleaned up."
}

cmd="${1:-}"
shift || true
case "$cmd" in
    start) start "${1:-}" ;;
    scenario) run_scenario "${1:-}" ;;
    check) check ;;
    stop) stop ;;
    *) usage ;;
esac
