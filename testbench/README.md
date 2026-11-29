# Attack testbench (ROADMAP.md Phase 4)

Ten scripted attack scenarios against this project's own detection and
enforcement, with measured results reported honestly — including the ones
expected to partially evade detection, which ROADMAP.md calls out
explicitly rather than letting a testbench quietly only show the wins.

| # | Scenario | How it's tested | Expected result |
|---|---|---|---|
| 1 | SSH brute force | log replay | Detected — `SSH_BRUTE_FORCE` |
| 2 | Credential stuffing (distributed/slow) | log replay | **Not detected** (documented gap) |
| 3 | SQL injection | log replay | Detected — `HTTP_SQLI` |
| 4 | Path traversal | log replay | Detected — `HTTP_TRAVERSAL` |
| 5 | Port scan | real packets, isolated lab | **Confirmed** — `PORT_SCAN` fired, enforced in-kernel |
| 6 | Scan-then-brute correlation | real packets + log line, isolated lab | **Confirmed** — `SCAN_THEN_BRUTE` fired, offense escalated |
| 7 | Volumetric SYN flood | real packets, isolated lab | **Confirmed** — dropped in-kernel by the per-source rate limiter, no decision ever created |
| 8 | Web recon/scanner | log replay | Detected — `HTTP_SCANNER` |
| 9 | ICMP sweep | real packets, isolated lab | **Confirmed** — `ICMP_SWEEP` fired, 4th ping showed 100% packet loss live |
| 10 | Spoofed-source distributed flood | real packets, isolated lab | Ran — didn't demonstrate the expected gap this time (see below) |

See [docs/testbench.md](../docs/testbench.md) for the full methodology and
results write-up: why 2 is an expected gap, why 10 didn't demonstrate its
expected gap in this particular run, and a real `playbooks.yaml` bug this
run found and fixed along the way (alerted correctly, never enforced —
see docs/testbench.md for the full story).

## Running it

**All 10, live, on one machine** (`testbench/run_demo.sh`) — for showing
this to someone rather than for the verification record. No multi-host
lab, no network namespaces: `bouncer-xdp` attaches to `lo`, every scenario
targets `127.0.0.1`, and it's still real kernel enforcement (loopback is a
real net_device with a real ingress path). Two terminals total:
```bash
# Terminal 1 - set up everything, stays open showing engine's live log
sudo ./testbench/run_demo.sh start

# Terminal 2 - run each scenario, checking the result after each
./testbench/run_demo.sh scenario 1    # ... through 10
./testbench/run_demo.sh check         # engine-cli list + alerts

# either terminal, when done
sudo ./testbench/run_demo.sh stop
```
Reuses the real scenario scripts and fixture generator unchanged (just
pointed at `127.0.0.1`/`lo` instead of a lab node) — see the script's own
header comment for exactly what's reused from where, and for the two
specific things about it that are **not yet confirmed on real hardware**
the way the lab run below is (attaching to `lo` specifically, and
`bench_flood`'s raw frames over loopback) — run through all 10 once
yourself before relying on this for an actual presentation.

**Scenarios 1, 2, 3, 4, 8 alone** — pure log replay through
`tools/replay-cli`, no root, no kernel, runs anywhere:
```bash
./testbench/run_log_scenarios.sh
```

**Scenarios 5, 6, 7, 9, 10** — need a real interface and the isolated
multi-host lab (`tools/multihost_lab.sh`); see
[lab_scenarios/README.md](lab_scenarios/README.md) for the full
per-terminal walkthrough. Confirmed on real hardware, not this agent's own
sandbox — that sandbox's BPF/XDP support has already shown unexplained
issues earlier in this project's history (see
`docs/adr/0011-multihost-lab.md`), the same category of thing every other
kernel-dependent claim in this project gets confirmed on real hardware
rather than trusted from a clean-looking sandbox run. That caution paid
off here: the real-hardware run found a genuine bug (`playbooks.yaml` out
of sync with `rules.yaml`) that log replay and a sandbox run would both
have missed entirely, since neither exercises `PlaybookRunner` against a
live `bouncer-xdp`.

## Why the split

Scenarios 1/2/3/4/8 detect off parsed *log lines* (`SshDetector`/
`HttpDetector`) — `tools/replay-cli` already feeds a log file through the
exact same `LogParser` → `HttpClassifier` → `RuleEngine` path the live
`engine` process uses (ROADMAP.md Phase 2), so there's nothing
kernel-specific to verify for these; a clean userspace test is just as
good evidence here, not a lesser one.

Scenarios 5/6/7/9/10 detect off `bouncer-xdp`'s kernel-side ring-buffer
telemetry (`scan_state`/`icmp_state`/`rate_state`), which genuinely cannot
be exercised without a real interface a real kernel is actually
dropping/counting packets on.
