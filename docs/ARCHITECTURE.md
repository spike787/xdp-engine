# Architecture

xdp-engine splits detection from enforcement (see
[ADR-0001](adr/0001-architecture.md) and
[ADR-0002](adr/0002-bouncer-xdp-separation.md)). `engine` decides what
to block and records the decision; `local-api` serves the current
decisions over HTTP; a **bouncer** polls them and enforces them. With
`bouncer-xdp` on the same host, the engine also writes each block into
the kernel block list itself the moment it decides, right after recording
it, so packets drop at once; the bouncer's poll is then the fallback and
the check ([ADR-0017](adr/0017-engine-writes-blocks.md)). The engine also
writes the allowlist (a safety rail it checks before any block) and a few
detection limits.

## Data flow

```mermaid
flowchart TD
    Traffic["External traffic (IPv4 and IPv6)"] --> XDP["Kernel XDP hook<br><code>xdp_prog.bpf.c</code>"]
    XDP -->|drop or pass| Net["Linux network stack & services<br>(SSH, nginx, DNS)"]
    XDP -.->|ring buffer: scans, floods, sweeps<br>maps: counters| Engine
    Net -->|auth, access & DNS logs| Engine["engine<br>parsers → rules → playbooks"]
    Net <-.->|"nginx auth_request: pass or refuse<br>(inline check)"| Engine
    Engine -->|block/unblock decisions| DB[("SQLite<br>/var/lib/xdp-engine/engine.db")]
    Engine -->|"each block, at once"| XDP
    CLI["engine-cli"] <-->|"/run/xdp_engine.sock<br>root + group xdp-engine"| Engine
    DB --> API["local-api<br>/decisions, /export, /metrics, /ui/"]
    API --> Dash["Web dashboard<br>dashboard/ (read-only)"]
    API -->|polled| BX["bouncer-xdp<br>blocked_ips trie"]
    API -->|polled| BN["bouncer-nft<br>nftables sets"]
    BX -->|map updates| XDP
    BN -.->|netfilter input hook| Net
```

`engine-cli list` shows whether each decision is in the kernel block list
yet (`[pending]` or `[enforced]`).

## Components

1. **Kernel: `xdp_prog.bpf.c`.** Loaded and attached by `bouncer-xdp`.
   For each packet, IPv4 or IPv6, it checks the allowlist, then the block
   list (both longest-prefix-match tries, so entries can be ranges), then
   runs the kernel detectors: port scans (fast and slow, including
   stealth flag combinations), ICMP/ICMPv6 sweeps, per-source SYN rate
   limiting and UDP flood alerts, and whole-host SYN/UDP surge counters
   for floods spread over many sources. IPv6 sources are tracked per
   `/64`. Findings reach the engine through a ring buffer, with a
   per-CPU, per-kind budget so a flood can't swamp it. See
   [Detection internals](detection.md).
2. **`engine` (C++20).** Tails the SSH, web and DNS logs (files or the
   journal), parses them through the staged parser pipeline, reads the
   kernel's findings, runs `rules.yaml` (threshold, distinct-count,
   sequence and score rules) and, on a match, the response in
   `playbooks.yaml`: label, block, notify, record. A block is recorded in
   the database, then written into the kernel block list. BanGuard sits in front of
   every automatic block: never-block list, score-only short blocks for
   signals that can be forged, per-neighbourhood and global caps. The
   engine also answers `engine-cli` over a UNIX socket.
3. **`local-api`.** Reads the database and serves `GET /decisions` to
   bouncers, `GET /export` for evidence and `GET /metrics` for Prometheus,
   with a bearer token and optional TLS/mTLS. See
   [Local API](local-api.md).
4. **Bouncers.** `bouncer-xdp` keeps the kernel block list in step with
   `/decisions`, including each entry's expiry, so blocks lapse on time
   even when Local API is down. `bouncer-nft` is the alternative for hosts
   without XDP: two nftables sets with a drop rule each, rebuilt if
   anything flushes them. Run one of them per host. See
   [Enforcement](enforcement.md).
5. **Web dashboard.** Plain HTML, CSS and JavaScript in `dashboard/`,
   served by local-api at `/ui/` and fed by its read-only
   `/api/dashboard/*` endpoints (`src/api/dashboard_api.cpp`), behind the
   same token. It shows health, the activity feed, alerts and active
   blocks, and cannot change anything
   ([ADR-0016](adr/0016-dashboard-in-local-api.md)).

## The engine's source files

`src/engine/main.cpp` is the entry point and reads as the start-up
sequence: options, checks, setup as root, switch user, start readers and
monitors, answer commands until stopped. Each step lives in its own file:

| File | What it does |
|---|---|
| `options.cpp` | command line |
| `preflight.cpp` | start-up checks (PASS/WARN/FAIL), waiting for bouncer-xdp, the banner |
| `host_info.cpp` | own addresses, gateways, never-block discovery |
| `xdp_maps.cpp` | opening bouncer-xdp's pinned maps |
| `blocklist.cpp` | block decisions and the kernel allowlist |
| `event_sink.cpp` | for every event: log, store, run rules and playbooks |
| `log_detectors.h`, `http_detector.cpp` | SSH and DNS log readers; the web log reader |
| `kernel_events.cpp` | ring-buffer events, surge and metrics monitors |
| `commands.cpp` | `engine-cli` commands |
| `control.cpp` | the control socket and the console |
| `rule_engine.cpp`, `playbook_runner.cpp`, `ban_guard.h` | rules, responses, spoofing safeguards |
| `check_config.cpp` | `engine --check-config` |

## Addresses

Everything handles IPv4 and IPv6, as single addresses or ranges
([ADR-0014](adr/0014-ipv6-and-ranges.md)). The kernel stores 16-byte
addresses, with IPv4 as `::ffff:a.b.c.d`. User space uses one canonical
text form (`addr_prefix.h`), so the same client logged two ways is one
key.

## Privileges

Installed as services (`install.sh`, `deploy/systemd/`), each program
runs as its own user ([ADR-0015](adr/0015-service-user.md)): `engine` as
`xdp-engine` (owns the database), `local-api` as `xdp-engine-api` (reads
it), the bouncers as `xdp-engine-bouncer`. `local-api` never runs as root.
`bouncer-xdp` and `engine` start as root only for setup (load XDP; open the
maps and create the socket), then switch user. Afterwards `bouncer-xdp`
holds no capabilities, `bouncer-nft` only `CAP_NET_ADMIN`, and `engine`
none, or `CAP_DAC_READ_SEARCH` if a log is root-only. The engine's helper
`engine-reset`, forked before the switch, runs as `xdp-engine` with only
`CAP_NET_ADMIN`; all it can do is reset the open TCP connections of an
address the engine has just blocked.
