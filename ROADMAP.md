# Roadmap: xdp-engine → distributed detection/enforcement platform

This document is the single source of truth for the project's direction. Any
session (human or agent) picking this project back up should read this file
first — it should never be necessary to re-derive the plan from a chat log.

## Why this rewrite

The original xdp-engine is a correct, well-tested single-host eBPF/XDP
firewall with a SOAR-style rule engine. Its limits are architectural, not
bugs: detection logic is hardcoded in C++, enforcement is tied to one
process writing BPF maps directly, and nothing is reusable across hosts.

This rewrite re-architects it around the same pattern used by CrowdSec
(detection/enforcement split via a Local API and pluggable "bouncers") and
Cilium Tetragon (inline kernel enforcement), at a scale honest for a
3.5-month student project — see `docs/adr/0001-architecture.md` for the
full comparison and rationale.

## Target architecture

```
Network traffic & logs
        |
        v
   [ Agent ]  <---- [ Rule hub ]        (per protected host)
  parsers + XDP       hot-reload
  telemetry            parsers/scenarios
        |
        v
  [ Local API ]  ----> [ Observability ]  (shared control plane)
  decisions + alert       metrics + alerts
  store + export
        |
        v  (fan-out, same decision, different hosts)
   ------------------------
   |                      |
[XDP bouncer]     [nftables bouncer]
   |                      |
   ------------------------
        |
        v
Attacker traffic dropped network-wide
```

## Phases

| Phase | Window | Scope |
|---|---|---|
| 1. Foundation | Now → mid-Dec | Local API (decisions/alerts/export), split XDP enforcement into its own bouncer binary that polls the API instead of deciding things in-process |
| 2. Detection content as data | Mid-Dec → Jan | Staged parser pipeline (raw/parse/enrich) in YAML instead of hardcoded regex; second bouncer (nftables); replay/backtest CLI |
| 3. Pluggable enforcement + hardening | Jan → Feb | Third bouncer (proxy/app-layer, later removed: see below); Prometheus metrics; capability drop instead of root; parser fuzzing; IPv6 header parsing |
| 4. Proof at small scale | Feb → March | Multi-host lab (2-3 nodes sharing one Local API); 10-scenario attack testbench with measured results; packaging (Docker Compose, systemd) |

## Status: detection and hardening work (done)

After phases 1-4, a series of changes went deeper into correctness,
detection coverage and hardening:

- **A** (#31): kernel fixes, honest audit records, parser hardening.
- **B** (#33): event time, bounded state, reliable log tailing, storage
  retention, config checks, structured logging.
- **C** (#34): decoded web requests, libinjection, behaviour rules, DNS
  tunnelling.
- **Kernel detection** (#35): stealth, UDP and slow port scans, ICMP
  sweeps, SYN/UDP floods, whole-host surges.
- **D1-D2** (#36, #37): IPv6 and address ranges everywhere, kernel-side
  block expiry, a per-CPU event budget
  ([ADR-0014](docs/adr/0014-ipv6-and-ranges.md)).
- **D3** (#38): every program runs as the `xdp-engine` user; systemd
  units and `install.sh`; `engine-cli` without `sudo`
  ([ADR-0015](docs/adr/0015-service-user.md)).
- **D4** (#39): `bouncer-proxy` removed (both packet-layer bouncers now
  enforce IPv6); `bouncer-nft` rebuilds its table if anything flushes it.
- **D5**: documentation brought up to date.

## Additions agreed in planning

- **Export**: `GET /export?format=csv|json&since=...` on the Local API,
  and `engine-cli export` as the CLI equivalent. Schema: timestamp,
  source IP, event type, matched rule, MITRE ID, severity, action taken,
  host. JSON-lines output is SIEM-ingestible (Elastic/Loki-compatible)
  without extra transformation.
- **10-scenario attack testbench** (`testbench/`): SSH brute force,
  credential stuffing (distributed/slow), SQL injection, path traversal,
  port scan, scan-then-brute correlation, volumetric SYN flood, web
  recon/scanner, ICMP sweep, spoofed-source distributed flood (the last
  one is expected to partially evade detection — that's intentional and
  should be reported honestly, not hidden). Scenarios 7/9/10 (floods,
  spoofing) run only inside an isolated lab network, never against a
  real public IP. **Built and confirmed on real hardware** — see
  [docs/testbench.md](docs/testbench.md). All 10 scenarios have measured
  results: 1/2/3/4/8 via log replay, 5/6/7/9/10 against a real interface
  in the isolated multi-host lab. Building this surfaced and closed two
  real detection gaps that predate it (`http_scanner` was a valid
  rule-engine match type with no rule ever using it; `port_scan` only
  ever fired as part of `SCAN_THEN_BRUTE`, never standalone), and the
  real-hardware run separately found and fixed a real bug this testbench
  exists specifically to catch: `playbooks.yaml` hadn't been updated to
  match `rules.yaml`'s new rule names, so several of the new rules
  alerted correctly but silently never enforced (see docs/testbench.md).

## Honest scope boundary

This project will not match CrowdSec, Tetragon, or Suricata in protocol
coverage, community threat intel, or production hardening — that gap is
years of accumulated scale, not something an architecture rewrite closes.
The goal is to correctly implement the same patterns those tools are built
on, at a scale that is demonstrable and defensible, and to be honest about
what's still a known limitation (see each phase's own limitations section
once written).

## Environment note

XDP attach requires a real Linux kernel with `CAP_BPF`/`CAP_NET_ADMIN` and
a real NIC. Agent-side sandboxes used for this work can build and unit-test
everything except the actual kernel attach/enforcement path — that must be
verified on a real box (VM or VPS) before being called done.

This is a sharper trap than it sounds: see
[docs/adr/0011-multihost-lab.md](docs/adr/0011-multihost-lab.md) for a
concrete case where `bouncer-xdp` attached to a software veth interface
with no reported error, pinned its maps correctly, and still never
actually processed a single packet in one such sandbox - a clean attach
and a correctly-updated map are not sufficient evidence that enforcement
works. That particular failure didn't reproduce on real hardware and
looks specific to that one sandbox, but it was never root-caused, so the
caution stands regardless: don't treat "it attached without an error" as
done for any kernel-attach change; confirm packet-level behavior (stats
counters moving, or the traffic itself actually being dropped/restored -
not just the attach call succeeding) on real hardware. Separately, if
`bouncer-xdp` ever needs to pin maps while running inside a non-default
network namespace (e.g. via `ip netns exec`), mount bpffs fresh inside
that same invocation first - `ip netns exec` gives every invocation its
own mount namespace, and bpffs mounted in the default one doesn't carry
over. `tools/multihost_lab.sh exec <namespace> <cmd>` does this; see
[docs/multihost-lab.md](docs/multihost-lab.md).
