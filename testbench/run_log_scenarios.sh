#!/bin/bash
# SPDX-License-Identifier: MIT
# run_log_scenarios.sh - runs the log-replay half of the attack testbench
# (ROADMAP.md Phase 4) through build/replay-cli, entirely in userspace -
# no root, no kernel, no BPF/XDP, so this runs anywhere including this
# agent's own sandbox. See testbench/lab_scenarios/ for the other half
# (port scan, scan-then-brute, SYN flood, ICMP sweep, spoofed flood),
# which need a real interface and real hardware.
#
# Usage: ./testbench/run_log_scenarios.sh [path to repo root]
set -u

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
REPLAY_CLI="$ROOT/build/replay-cli"
RULES="$ROOT/config/rules.yaml"
SSH_PARSER="$ROOT/config/parsers/s01-parse/ssh-auth.yaml"
HTTP_PARSER="$ROOT/config/parsers/s01-parse/nginx-access.yaml"
LOG_DIR="$(dirname "$0")/logs"

if [ ! -x "$REPLAY_CLI" ]; then
    echo "error: $REPLAY_CLI not found/built - run 'make replay-cli' first" >&2
    exit 1
fi

"$(dirname "$0")/generate_logs.sh"

pass=0
fail=0

# run_scenario <id> <label> <parser> <logfile> <expected_rule_or_empty>
#   expected_rule_or_empty: a rule name that must appear in alerts[].rule,
#   or the literal string "NONE" if this scenario is EXPECTED not to fire
#   (the honest, documented detection gaps - see docs/testbench.md).
run_scenario() {
    local id="$1" label="$2" parser="$3" logfile="$4" expected="$5"
    local result
    result="$("$REPLAY_CLI" --rules "$RULES" --parser "$parser" --log "$logfile" --format json 2>&1)"
    if ! echo "$result" | jq -e . >/dev/null 2>&1; then
        echo "[$id] $label: RUNNER ERROR - replay-cli did not return valid JSON:"
        echo "$result"
        fail=$((fail + 1))
        return
    fi

    local rules_fired
    rules_fired="$(echo "$result" | jq -r '.alerts[].rule' | sort -u | tr '\n' ',' | sed 's/,$//')"

    if [ "$expected" = "NONE" ]; then
        if [ -z "$rules_fired" ]; then
            echo "[$id] $label: EXPECTED GAP CONFIRMED - no alert fired (as documented, not a bug)"
            pass=$((pass + 1))
        else
            echo "[$id] $label: UNEXPECTED - fired ($rules_fired) but this scenario was expected to evade detection"
            fail=$((fail + 1))
        fi
    else
        if echo ",$rules_fired," | grep -q ",$expected,"; then
            echo "[$id] $label: DETECTED ($rules_fired)"
            pass=$((pass + 1))
        else
            echo "[$id] $label: NOT DETECTED - expected '$expected', got '$rules_fired'"
            fail=$((fail + 1))
        fi
    fi
}

echo "=== Attack testbench: log-replay scenarios (1,2,3,4,8) ==="
echo

run_scenario 1 "SSH brute force"                 "$SSH_PARSER"  "$LOG_DIR/01_ssh_brute_force.log"   "SSH_BRUTE_FORCE"
run_scenario 2 "Credential stuffing (distributed/slow)" "$SSH_PARSER" "$LOG_DIR/02_credential_stuffing.log" "SSH_CREDENTIAL_STUFFING"
run_scenario 3 "SQL injection"                   "$HTTP_PARSER" "$LOG_DIR/03_sql_injection.log"     "HTTP_SQLI"
run_scenario 4 "Path traversal"                  "$HTTP_PARSER" "$LOG_DIR/04_path_traversal.log"    "HTTP_TRAVERSAL"
run_scenario 8 "Web recon/scanner"                "$HTTP_PARSER" "$LOG_DIR/08_web_scanner.log"       "HTTP_SCANNER"

echo
echo "=== $pass/$((pass + fail)) scenarios behaved as documented ==="
echo "(Scenarios 5,6,7,9,10 are kernel/packet-level - see testbench/lab_scenarios/)"

[ "$fail" -eq 0 ]
