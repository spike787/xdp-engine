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

**Status: scripts written and syntax-checked
(`testbench/lab_scenarios/*.sh`), not yet run.** These need
`bouncer-xdp`'s kernel-side ring-buffer telemetry (`scan_state`/
`icmp_state`/`rate_state`), which only exists with a real interface and a
real `engine` process consuming it — there is no userspace-only
equivalent the way `replay-cli` is for the log-based half. This agent's
own sandbox has already shown unexplained BPF/XDP behavior before (see
`docs/adr/0011-multihost-lab.md`'s "separate, still-unexplained sandbox
curiosity"), so per this project's own established pattern, these get
confirmed on real hardware rather than trusted from a sandbox run that
could be passing for the wrong reason. See
[testbench/lab_scenarios/README.md](../testbench/lab_scenarios/README.md)
for the full per-terminal walkthrough.

Expected results, to be confirmed:

| # | Scenario | Expected |
|---|---|---|
| 5 | Port scan | `PORT_SCAN` fires |
| 6 | Scan-then-brute | `SCAN_THEN_BRUTE` fires |
| 7 | Volumetric SYN flood | Dropped entirely in-kernel, no local-api round trip, no alert to check — the point is the drop itself |
| 9 | ICMP sweep | `ICMP_SWEEP` fires |
| 10 | Spoofed-source distributed flood | **Expected to partially evade** — see below |

### Scenario 10 — why partial evasion is the expected, documented result

Same underlying cause as scenario 2, one layer down the stack:
`rate_state` (the kernel-side SYN rate limiter, `xdp_prog.bpf.c`) is keyed
per-source-IP, same as `scan_state`/`icmp_state`/`blocked_ips`/
`allowed_ips` (ADR-0008's documented scope). A flood spread thin across N
spoofed source addresses needs roughly N times the aggregate packet rate
before *any single* spoofed source individually crosses that per-source
threshold and gets `XDP_DROP`'d. ROADMAP.md calls this out before a single
line of this testbench was written — this isn't a surprise discovered
after the fact, it's the predicted behavior of a per-source-keyed defense
meeting a distributed-source attack, confirmed rather than assumed once
real hardware runs it.

## What this testbench deliberately does not do

- **No new correlation engine for scenario 2 or a cross-source counter for
  scenario 10.** Both would be real, substantial features (fleet-wide
  per-target-username correlation; a global or coarser-grained rate
  counter alongside the per-source one) — scoped out of this PR
  deliberately, not quietly skipped.
- **No change to `bouncer-xdp`/`bouncer-nft`'s IPv4-only enforcement.**
  Out of scope here the same way it was for ADR-0008 and ADR-0013.
