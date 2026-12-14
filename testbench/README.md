# Attack testbench

Ten scripted attack scenarios against this project's own detection and
enforcement, with measured results reported honestly — including the ones
expected to partially evade detection, rather than a testbench that
quietly only shows the wins.

| # | Scenario | How it's tested | Expected result |
|---|---|---|---|
| 1 | SSH brute force | log replay | Detected — `SSH_BRUTE_FORCE` |
| 2 | Credential stuffing (distributed/slow) | log replay | Detected — `SSH_CREDENTIAL_STUFFING` |
| 3 | SQL injection | log replay | Detected — `HTTP_SQLI` |
| 4 | Path traversal | log replay | Detected — `HTTP_TRAVERSAL` |
| 5 | Port scan | real packets, isolated lab | **Confirmed** — `PORT_SCAN` fired (alert only: the source can be forged) |
| 6 | Scan-then-brute correlation | real packets + log line, isolated lab | **Confirmed** — `SCAN_THEN_BRUTE` fired, offense escalated |
| 7 | Volumetric SYN flood | real packets, isolated lab | **Confirmed** — dropped in-kernel by the per-source rate limiter, no decision ever created |
| 8 | Web recon/scanner | log replay | Detected — `HTTP_SCANNER`, `HTTP_RECON` |
| 9 | ICMP sweep | real packets, isolated lab | **Confirmed** — `ICMP_SWEEP` fired (alert only) |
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
real net_device with a real ingress path). Two terminals total.

Terminal 1 - set up everything, stays open showing engine's live log:

```bash
sudo ./testbench/run_demo.sh start
```

Terminal 2 - run each scenario (1 through 10), checking the result after each:

```bash
./testbench/run_demo.sh scenario 1
```

Then show `engine-cli list` and `alerts`:

```bash
./testbench/run_demo.sh check
```

Either terminal, when done:

```bash
sudo ./testbench/run_demo.sh stop
```
To hand someone a concrete artifact afterward instead of just the live
output, export whatever's been recorded so far to CSV (terminal 2, any
time after a few scenarios have fired):
```bash
sudo ./build/engine-cli export all demo_showcase
```
Writes `/tmp/demo_showcase_events.csv` and `/tmp/demo_showcase_alerts.csv`
(always under `/tmp` by default, regardless of where `engine` is actually
running from - it drops every Linux capability right at startup as
hardening, so it can't create a new file outside a world-writable
directory like `/tmp` once that's done; pass an absolute path as a second
argument to `export` if you need it somewhere else). `export` with no
arguments defaults to `events` only and an auto-generated, timestamped
prefix; `export alerts <prefix>` or `export events <prefix>` write just
one of the two.

Reuses the real scenario scripts and fixture generator unchanged (just
pointed at `127.0.0.1`/`lo` instead of a lab node) — see the script's own
header comment for exactly what's reused from where. **Confirmed on real
hardware, all 10 scenarios, in order, on the same run.** Two real bugs
found and fixed in the process, both specific to this loopback setup (not
present in the multi-host lab, where the attacker has its own real IP):

- the engine hardcodes `127.0.0.1` into the kernel allowlist
  (self-lockout protection), checked *before* the port-scan/rate-limit/
  ICMP-sweep detectors - on loopback, attacker and target are both
  `127.0.0.1`, so those detectors never fired at all until the script
  started spoofing a second loopback address as the attacker instead.
  Fixed with a distinct spoofed source per scenario (not one shared
  address - a shared one lets one scenario's own block/escalation starve
  the next scenario's traffic, via this project's own repeat-offense
  duration ladder).
- Appending a synthetic log line from a `sudo`-elevated sub-script failed
  with `Permission denied` even running as root - almost certainly
  SELinux denying it under a different confined context than the file
  was created under (Fedora ships SELinux enforcing by default). Fixed by
  narrowing `sudo` to just the one command that actually needs root (the
  raw-socket scan), leaving the log append to run as the invoking user.

One honest non-finding: scenario 10 (spoofed distributed flood) didn't
show the partial-evasion gap on this run either - `bench_flood`'s
per-thread rate is still millions of packets/sec even split across 8
spoofed sources, far above the 200/s threshold per source, so everything
got dropped rather than diluted through. Same characteristic the
multi-host lab run already documented in
[docs/testbench.md](../docs/testbench.md), reproduced here rather than
avoided.

Also surfaced, not fixed (harmless, allowlist already protects against
it): `xdp_prog.bpf.c`'s ICMP detector doesn't distinguish echo-request
from echo-reply, so on loopback a target's own replies back to a
pinging attacker are a second packet that also crosses the same ingress
hook and can trip the same per-source ICMP_SWEEP logic under the
replying host's own address. Never actually enforced here since
`127.0.0.1` is allowlisted either way; wouldn't happen on a real NIC at
all, since egress replies don't cross an ingress-only XDP hook - a
genuine gap in the detector's scope, not a bug this loopback setup
introduced.

**Scenarios 1, 2, 3, 4, 8 alone** — pure log replay through
`build/replay-cli`, no root, no kernel, runs anywhere:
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
`HttpDetector`) — `build/replay-cli` already feeds a log file through the
exact same `LogParser` → `HttpClassifier` → `RuleEngine` path the live
`engine` process uses, so there's nothing
kernel-specific to verify for these; a clean userspace test is just as
good evidence here, not a lesser one. One limit: `generate_logs.sh`
writes the log lines itself, in the format the parsers expect, so these
scenarios show the rules fire, not that every line real sshd or nginx
writes parses.

Scenarios 5/6/7/9/10 detect off `bouncer-xdp`'s kernel-side ring-buffer
telemetry (`scan_state`/`icmp_state`/`rate_state`), which genuinely cannot
be exercised without a real interface a real kernel is actually
dropping/counting packets on.
