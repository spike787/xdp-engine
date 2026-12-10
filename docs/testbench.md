# Attack testbench (ROADMAP.md Phase 4)

`docs/testing.md` already has ad hoc, one-off commands for a person to run
by hand against a real deployed box. This is different: `testbench/` is
scripted and repeatable, captures a measured pass/fail per scenario
instead of "go look at the dashboard," and — per ROADMAP.md's own
requirement — reports the scenarios expected to partially evade detection
honestly, rather than a testbench that quietly only demonstrates the
wins.

## Two closed detection gaps, found while building this

Three of the ten scenarios had no way to produce a real result before this
work, independent of writing any traffic generator — the rules to detect
them either didn't exist or were silently mislabeling things:

1. **`http_scanner` was a valid rule-engine match type with no rule ever
   using it.** `HttpClassifier` (`http_classifier.h`) already builds its
   scanner-pattern list generically from any rule declaring
   `match_type: http_scanner` — the classification logic was already
   correct and already wired into `HttpDetector`/`replay-cli`, just with
   nothing in `rules.yaml` to feed it. Added `HTTP_SCANNER`, matching
   known vulnerability-scanner User-Agents (`sqlmap`, `nikto`, `nmap`,
   `masscan`, `gobuster`, `dirbuster`, `wpscan`, `acunetix`, `nessus`,
   `zgrab`), mapped to `T1595.002` (Active Scanning: Vulnerability
   Scanning).
2. **`port_scan` only ever participated as a step inside `SCAN_THEN_BRUTE`.**
   A port scan with no follow-up brute-force attempt — scenario 5, on its
   own — generated no alert and no block at all, even though
   `bouncer-xdp`'s kernel-side `scan_state` detector was already correctly
   flagging it (`REASON_PORTSCAN` ring-buffer events were reaching
   `engine` and being persisted to the `events` table, just never matched
   against any rule). Added a standalone `PORT_SCAN` rule, deliberately
   lower severity than `SCAN_THEN_BRUTE` — a scan alone is a weaker signal
   than a scan followed by an actual exploitation attempt, which stays the
   stronger of the two.
3. **The old `HTTP_ATTACK` rule mixed SQLi and traversal patterns under
   `match_type: http_sqli`** — every path-traversal hit (`\.\./`, `%2e%2e`)
   was being classified, labeled, and alerted on as SQLi. Split into
   `HTTP_SQLI` and `HTTP_TRAVERSAL` (`http_traversal` was already a valid
   match type — `rule_engine.cpp`'s own sequence-step validator has always
   accepted it — just, like `http_scanner`, never actually fed by a rule).

All three verified directly against the real `rules.yaml` (not a test
fixture) with a standalone harness exercising `RuleEngine::process()` and
`HttpClassifier::classify()` before any scenario script was written — see
the commit for that harness's output. `make test`: 95/95, unaffected
(`tests/test_replay_core.cpp` uses its own embedded YAML fixture, not the
real `rules.yaml`).

## Results: scenarios 1, 2, 3, 4, 8 (log replay)

Run via `./testbench/run_log_scenarios.sh`, which regenerates the log
fixtures (`testbench/generate_logs.sh`) and feeds each through
`tools/replay-cli` — pure userspace, the exact `LogParser` →
`HttpClassifier` → `RuleEngine` path the live `engine` uses, no root or
kernel involved:

```
=== Attack testbench: log-replay scenarios (1,2,3,4,8) ===

[1] SSH brute force: DETECTED (SSH_BRUTE_FORCE)
[2] Credential stuffing (distributed/slow): EXPECTED GAP CONFIRMED - no alert fired (as documented, not a bug)
[3] SQL injection: DETECTED (HTTP_SQLI)
[4] Path traversal: DETECTED (HTTP_TRAVERSAL)
[8] Web recon/scanner: DETECTED (HTTP_SCANNER)

=== 5/5 scenarios behaved as documented ===
```

### Scenario 2 — why it's an expected gap, not a bug

`SSH_BRUTE_FORCE` is a per-source-IP threshold (5 failed attempts from one
IP within 60s). The scenario's actual traffic — 25 different source IPs,
each making only 1–2 attempts against a handful of common usernames — is
exactly the shape real credential-stuffing tools use *because* it's
designed to stay under a per-IP threshold. No single IP here ever gets
close to 5, so nothing fires, and that's the correct, honest outcome for
the detection this project currently has.

Catching this for real needs a fundamentally different kind of
correlation than `RuleEngine`'s threshold/sequence logic does today: not
"how many failures from this IP," but "how many distinct IPs are failing
against this same target username, across the fleet, within a window" —
a many-sources-one-target correlation `RuleEngine` wasn't built for.
That's a real feature, not a quick rule tweak, and it's explicitly out of
scope for this testbench PR — documented here rather than silently
building it on the side, or building it badly under time pressure to make
the scenario "pass."

## Scenarios 5, 6, 7, 9, 10 (real packets, isolated lab)

**Status: confirmed on real hardware**, via the 4-terminal walkthrough in
[testbench/lab_scenarios/README.md](../testbench/lab_scenarios/README.md)
(`tools/multihost_lab.sh`'s `host-xdp` node, `bouncer-xdp` + `engine` +
`local-api` all live, real packets on real veth interfaces). This run is
exactly why this half of the testbench isn't skipped in favor of trusting
the log-replay results alone — see the bug below, which no log-replay or
sandbox run could have caught.

| # | Scenario | Result |
|---|---|---|
| 5 | Port scan | `PORT_SCAN` fired → decision created → `bouncer-xdp` enforced it in-kernel. Confirmed twice: once via `engine-cli list` showing `[enforced]`, once via a live `ping` going from 100% delivered to 100% packet loss the moment the block took effect, with `[DROPPING]` counting each dropped packet |
| 6 | Scan-then-brute | Completing the sequence (scan, then a matching `ssh_failed` line) fired `SCAN_THEN_BRUTE`, escalated the offense count, extended the block to 3600s, and ran the `notify` step |
| 7 | Volumetric SYN flood | Confirmed dropped by the in-kernel SYN rate limiter (`rate_state`) independent of the blocklist path — first run was confounded by a pre-existing block on the same source, so it was re-run after manually unblocking that IP; `[FLOOD] SYN rate limit exceeded` + `[DROPPING]` fired with no decision ever created (`engine-cli list` stayed `<none>` throughout, as expected for a purely in-kernel, non-persistent defense) |
| 9 | ICMP sweep | `ICMP_SWEEP` fired on the 3rd ping within the window; the 4th ping (sent moments later by the same script) came back 100% packet loss in the same run — enforcement visibly caught up mid-scenario. Offense count reached 3, escalating the block to 86400s, the third rung of the ladder (`block_seconds` x 1, 6, 144) |
| 10 | Spoofed-source distributed flood | Ran, but didn't demonstrate the expected gap this time — see below |

### A real bug this run found: `playbooks.yaml` never followed `rules.yaml`'s split

The first real-hardware pass of scenario 5 alerted correctly
(`PORT_SCAN` showed up in `engine-cli alerts`) but never produced a
decision — `engine-cli list` stayed `<none>` through three repeated scans,
including after explicitly switching to `ENFORCE` mode. The cause:
`PlaybookRunner::execute()` (`playbook_runner.cpp`) looks up a playbook by
exact `alert.rule` name and silently returns if none is found — and
`playbooks.yaml` still only had entries for `SSH_BRUTE_FORCE`, the
now-dead `HTTP_ATTACK`, and `SCAN_THEN_BRUTE` from before this session's
`rules.yaml` split. `PORT_SCAN`, `ICMP_SWEEP`, `HTTP_SQLI`,
`HTTP_TRAVERSAL`, and `HTTP_SCANNER` all alerted correctly and silently
never reached `block_cb` — no decision, no enforcement, no error message,
just an empty active-blocks list that looked identical to "nothing
happened yet."

Fixed by adding the missing playbook entries (removing the now-unused
`HTTP_ATTACK` one) and verified in isolation with a standalone harness
linking `playbook_runner.cpp` directly before re-testing on real
hardware — all 7 rule names now reach `block_cb`. This is a second,
independent instance of the same root cause as the "two closed detection
gaps" above: `rules.yaml` grew new rule names this session, and a sibling
config file that has to stay in lockstep with it wasn't updated to match.
Nothing currently enforces that these two files' rule-name sets agree —
worth a lightweight startup check in its own right, not fixed here.

A second, unrelated setup mistake surfaced alongside it: the lab
walkthrough originally pointed `local-api` at a different SQLite file than
the one `engine` hardcodes (`Storage storage{"engine.db"}`, no CLI
override) — two processes faithfully serving two different databases,
`bouncer-xdp` polling the one `engine` never wrote to. Not a code bug;
fixed in the walkthrough by pointing `local-api` at the same `engine.db`
file (already safe for concurrent multi-process access — `storage.cpp`
sets `PRAGMA journal_mode=WAL` and a `busy_timeout` for exactly this).

### Scenario 10 — this run didn't actually demonstrate the expected gap

ROADMAP.md documents `rate_state` (the kernel-side SYN rate limiter) as
per-source-IP keyed, same as `scan_state`/`icmp_state`/`blocked_ips`/
`allowed_ips` (ADR-0008's scope), and predicts that a flood spread thin
across many spoofed sources should evade it by staying under each
source's individual threshold. In this run, all 8 spoofed sources
(`203.0.113.11`–`.18`) individually tripped `[FLOOD] SYN rate limit
exceeded` and got dropped — `tools/bench_flood`'s raw-socket generator
produces several million packets/sec *per thread*, so even split 8 ways
each spoofed source's share still landed far above the 200/s per-IP
threshold. The limiter held up fine against this particular flood shape;
it did not demonstrate the theoretical evasion case. Demonstrating that
for real would need either many more spoofed sources or a generator that
can be throttled to a controlled per-source rate — `bench_flood` wasn't
built for the latter, and spinning up dozens-to-hundreds of parallel
instances for the former is a heavier lab change than this PR's scope.
The gap itself is still real and still documented in ROADMAP.md; this run
just didn't happen to exercise it.

## What this testbench deliberately does not do

- **No new correlation engine for scenario 2 or a cross-source counter for
  scenario 10.** Both would be real, substantial features (fleet-wide
  per-target-username correlation; a global or coarser-grained rate
  counter alongside the per-source one) — scoped out of this PR
  deliberately, not quietly skipped.
- **No change to `bouncer-xdp`/`bouncer-nft`'s IPv4-only enforcement.**
  Out of scope here the same way it was for ADR-0008 and ADR-0013.
