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
| 5 | Port scan | real packets, isolated lab | Detected — `PORT_SCAN` |
| 6 | Scan-then-brute correlation | real packets + log line, isolated lab | Detected — `SCAN_THEN_BRUTE` |
| 7 | Volumetric SYN flood | real packets, isolated lab | Dropped in-kernel (no alert — see below) |
| 8 | Web recon/scanner | log replay | Detected — `HTTP_SCANNER` |
| 9 | ICMP sweep | real packets, isolated lab | Detected — `ICMP_SWEEP` |
| 10 | Spoofed-source distributed flood | real packets, isolated lab | **Expected to partially evade** (documented, per ROADMAP.md) |

See [docs/testbench.md](../docs/testbench.md) for the full methodology and
results write-up, including *why* 2 and 10 are expected gaps rather than
bugs, and what closing them for real would actually take.

## Running it

**Scenarios 1, 2, 3, 4, 8** — pure log replay through `tools/replay-cli`,
no root, no kernel, runs anywhere:
```bash
./testbench/run_log_scenarios.sh
```

**Scenarios 5, 6, 7, 9, 10** — need a real interface and the isolated
multi-host lab (`tools/multihost_lab.sh`); see
[lab_scenarios/README.md](lab_scenarios/README.md) for the full
per-terminal walkthrough. These were written and syntax-checked but not
run in this agent's own sandbox — that sandbox's BPF/XDP support has
already shown unexplained issues earlier in this project's history (see
`docs/adr/0011-multihost-lab.md`), the same category of thing every other
kernel-dependent claim in this project gets confirmed on real hardware
rather than trusted from a clean-looking sandbox run.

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
