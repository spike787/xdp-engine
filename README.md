# xdp-engine

An eBPF/XDP-based intrusion mitigation engine for Linux, built around a
CrowdSec-style split between detection and enforcement: a rule engine
correlates log and traffic signals into decisions, and independent
"bouncer" processes enforce those decisions at whichever layer suits the
host — in the kernel driver (XDP) or in netfilter (nftables).

The core firewall path (`xdp_prog.bpf.c`) attaches at the network driver
and drops blocked traffic there, before it reaches the kernel's normal
networking stack. On a virtual (veth) test link it dropped 1–2 million
packets per second from one source; it hasn't been measured on a physical
network card. Detection runs in two places: in the kernel (port
scans, ICMP sweeps, SYN and UDP floods) and in user space against SSH, web
and DNS logs (brute force, SQL injection, XSS, path traversal, command
injection, scanners, DNS tunnelling, multi-stage attacks). Responses are
driven by declarative YAML rules and playbooks and shown on a live web
dashboard. IPv4 and IPv6 are handled throughout, and blocks can be single
addresses or ranges.

[![Build](https://github.com/spike787/xdp-engine/actions/workflows/build.yml/badge.svg)](https://github.com/spike787/xdp-engine/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](#)

## Contents

- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Building](#building)
- [Running the stack](#running-the-stack)
- [Installing as a service](#installing-as-a-service)
- [Console commands](#console-commands)
- [Configuration files](#configuration-files)
- [Documentation](#documentation)
- [License](#license)

## Architecture

```mermaid
flowchart TD
    A["Incoming traffic & log streams"] --> B["Kernel XDP hook<br><code>xdp_prog.bpf.c</code>"]
    B -->|passed packets| C["Linux network stack & services (SSH, nginx)"]
    C -->|auth & access logs| D["Log tailers & detectors<br><code>http_detector.cpp, log_parser.h</code>"]
    B -->|telemetry via ring buffer| D
    D --> E{"Rule engine<br><code>rules.yaml</code>"}
    E -->|match| F["Playbook runner<br><code>playbooks.yaml</code>"]
    F -->|decision| G["Local API<br><code>local-api</code>"]
    G -->|polled| H["Bouncers<br>xdp / nftables"]
    H -->|enforce| B
    F -->|audit log| I[("SQLite<br><code>engine.db</code>")]
    I --> G
    G --> J["Web dashboard<br><code>/ui/</code>, served by local-api"]
```

Detection decides, `local-api` records and serves the decision, and
whichever bouncer you run enforces it — the three are independent
processes communicating only through that API. See
[`ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the component-level breakdown,
and [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) for trust boundaries and assumptions.

## Repository layout

| Folder | Contents |
|---|---|
| `bpf/` | the XDP program (`xdp_prog.bpf.c`, GPL-2.0) |
| `src/common/` | code several programs share: addresses, privileges, storage, logging |
| `src/engine/` | the detection engine: log parsers, rules, playbooks, BanGuard |
| `src/api/`, `src/bouncers/`, `src/cli/` | `local-api`; `bouncer-xdp` and `bouncer-nft`; `engine-cli` |
| `config/` | what you edit to tune detection: `rules.yaml`, `playbooks.yaml`, `parsers/`, optional label lists |
| `build/` | everything `make` produces (not in git) |
| `deploy/` | systemd units and the settings template used by `install.sh` |
| `dashboard/` | the web dashboard (HTML, CSS, JavaScript; local-api serves it) |
| `tests/`, `fuzz/` | unit tests, fuzzing corpora |
| `tools/` | replay, benchmark, lab and certificate helpers |
| `testbench/` | attack scenarios, demo runner, dataset generator |
| `docs/` | documentation and design records (`docs/adr/`) |

The engine looks for `config/` in the folder it's started from, then
next to its own folder (`build/../config`), then inside it (the installed
`/opt/xdp-engine/config`); `--config-dir DIR` overrides that (the
service uses `/etc/xdp-engine`).

## Requirements

- Linux kernel 5.12+ (the XDP program uses BPF atomic instructions from
  that release). Kernel BTF (`/sys/kernel/btf/vmlinux`) is not needed.
- Root for setup: loading XDP and editing nftables need it. Installed as
  services, every program then switches to an unprivileged `xdp-engine`
  user (see [Installing as a service](#installing-as-a-service)); run by
  hand with `sudo`, each still drops the capabilities it doesn't need.

### Fedora / RHEL

```bash
sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel \
    sqlite-devel yaml-cpp-devel libcurl-devel openssl-devel gtest-devel re2-devel make gcc-c++
```

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev libelf-dev libsqlite3-dev \
    libyaml-cpp-dev libcurl4-openssl-dev libssl-dev libgtest-dev libre2-dev make g++
```

## Building

```bash
git clone https://github.com/spike787/xdp-engine.git
cd xdp-engine
make
```

This builds, into `build/`, the eBPF object (`xdp_prog.bpf.o`) and every
C++20 program: `engine`, `engine-cli`, `local-api`, the two bouncers
(`bouncer-xdp`, `bouncer-nft`), `replay-cli` and `bench_flood`. Run
`make test` to build and run the unit tests (no root or kernel features
needed; run as root, they also test switching users). `make clean`
removes `build/`.

`make` uses every CPU core, and compiles each source file once into
`build/obj/`. After an edit, only the changed files (and the files that
include a changed header) are compiled again, so `make && make test`
takes seconds. Optional: install `ccache` (`sudo dnf install ccache` /
`sudo apt install ccache`), and even a build after `make clean` reuses
everything that didn't change.

More tests (each pull request runs all of them on GitHub):

| Command | What it checks |
|---|---|
| `make test-asan`, `make test-tsan` | The unit tests built with sanitizers: memory errors and undefined behaviour, then data races |
| `make xdp-prog-test` then `sudo ./build/xdp-prog-test` | The XDP program itself, with test packets run through it in the kernel |
| `make fuzz` | Fuzzers for the log parsers ([docs/detection.md](docs/detection.md)) |
| `sudo tests/integration/netns_e2e.sh` | The whole stack on a virtual network: clients connect, an SSH brute force gets blocked, the block survives an engine restart, and packets with forged sources never cause a block. Stop the services or the demo first |

## Running the stack

Start enforcement, the Local API (which also serves the dashboard), and
the engine, in that order — each later step depends on the one before it.

**1. Enforcement** — pick an interface first:

```bash
ip route get 1.1.1.1 | awk '{print $5; exit}'
sudo ./build/bouncer-xdp wlp8s0
```

This loads `xdp_prog.bpf.c`, attaches it, and pins its maps under
`/sys/fs/bpf/xdp_engine/`. Leave it running — see
[Enforcement (bouncers)](docs/enforcement.md) for what it's doing, how to
clean it up, and the alternative bouncer (`bouncer-nft`) for hosts
without XDP support.

**2. Local API**, so the bouncer has decisions to poll, and the web
dashboard. It reads the database the engine writes, `engine.db` in the
folder you start the engine from:

```bash
LOCAL_API_TOKEN=your-secret ./build/local-api engine.db 8088
```

It opens the database read-only and never creates it: until the engine
has run once, it answers `503` and bouncers keep what they enforce. It
listens on `127.0.0.1:8088`. For bouncers on other hosts, add
`LOCAL_API_BIND=0.0.0.0` (a token is then mandatory); see
[Local API](docs/local-api.md).

The dashboard is at `http://127.0.0.1:8088/ui/`; sign in with the token.
It says in one line whether the engine is enforcing, how many addresses
are blocked and how many alerts there were; below that, alerts per minute
for the last hour, the activity feed (repeats grouped, each alert with
what happened to it; click one for the evidence), what is blocked now,
the busiest sources and rules, and the engine's health.
`http://127.0.0.1:8088/ui/?view=wall` is a big-screen version with only
alerts and blocks. The dashboard only reads; times are in your browser's
time zone. Keys: `1`–`4` pick what the feed shows, `/` filters it, `p`
pauses it, `w` switches to the big-screen view, `Esc` closes a popup.
From another machine, use an SSH tunnel
(`ssh -L 8088:127.0.0.1:8088 <host>`).

**3. The engine itself:**

```bash
sudo ./build/engine wlp8s0
```

Or, to start directly in active kernel-drop mode:

```bash
sudo ./build/engine wlp8s0 --enforce
```

The engine waits up to 20 s for `bouncer-xdp`. If it then says
"bouncer-xdp is not attached", start step 1 first; if it says the bouncer
is attached to a different interface, the message tells you how to clear
it.

Useful options:

- `./build/engine --check-config` checks `rules.yaml`, `playbooks.yaml` and the
  parsers (no root needed) and prints each rule's block lengths.
- `--auth-log PATH|journald`, `--access-log PATH` and `--dns-log PATH`
  (optional, dnsmasq query log) pick the logs to read;
  `--state-dir DIR` (default `./state`) keeps read positions across
  restarts; `--db FILE` (default `engine.db`) is the database.
- `--allow ADDR|RANGE` adds to the kernel allowlist and `--never-block
  ADDR|RANGE` to the list automatic blocks never touch (both repeatable).
- `--trusted-proxy ADDR|RANGE` (repeatable): your reverse proxy, CDN or
  load balancer. Web requests from it are credited to the client in
  `X-Forwarded-For`, and it is never blocked. See
  [Web logs behind a proxy](docs/detection.md#web-logs-behind-a-proxy-and-json-logs).
- `--user NAME` switches to that user after setup (the services use
  `xdp-engine`); `--config-dir DIR` reads the detection settings from
  another folder.
- `--surge-min-syn N` / `--surge-min-udp N`: the lowest total rate (per
  second, all sources) that can count as a flood from many addresses.
- `--db-max-mb N` (default 1024): past this the oldest events, actions and
  alerts are removed; decisions never are.
- `--ipv6-prefix N` (default 64): the log rules count an IPv6 source by
  this prefix, so rotating addresses inside one `/64` stays one source.
- `--no-xdp`: for a host without XDP, with `bouncer-nft` enforcing. Log
  detection only; see [bouncer-nft](docs/enforcement.md#bouncer-nft).
- `--log-level debug|info|warn|error` and `--log-format text|json`. Every
  line is flushed as it's written; with `json`, stdout is one JSON object
  per line and the startup checks go to stderr.

A block decided by the rule engine, or typed via `block <ADDR>`, takes
effect once the bouncer applies it on its next poll (default every 2s),
not instantly — `list` shows `[pending]` vs `[enforced]` so you can see
exactly where a given IP is in that pipeline. `block`/`unblock` and
`allow`/`unallow` take IPv4 or IPv6 addresses and ranges
(`198.51.100.0/24`, `2001:db8::/48`); both bouncers enforce all of them.

## Installing as a service

```
make
sudo ./install.sh
sudo nano /etc/xdp-engine/xdp-engine.env
sudo systemctl enable --now xdp-engine-api xdp-engine-bouncer xdp-engine
```

(No XDP on this host? Add `--no-xdp` to `ENGINE_ARGS` and start
`xdp-engine-nft` instead of `xdp-engine-bouncer`.)

`install.sh` builds as you (not as root), copies the programs to
`/opt/xdp-engine`, keeps data in `/var/lib/xdp-engine` and settings in
`/etc/xdp-engine/`: `xdp-engine.env` (interface, engine options such as
`--enforce`, a random Local API token) and the detection settings from
`config/` (`rules.yaml`, `playbooks.yaml`, `parsers/`), which you edit
there. Check them with `/opt/xdp-engine/engine --check-config
/etc/xdp-engine`, then apply them with `sudo systemctl reload xdp-engine`
(no restart, rule counts kept).

Each service has its own user, and none stays root:

| Service | User | Can |
|---|---|---|
| `xdp-engine` (the engine) | `xdp-engine` | write the database; root only at start, to open the XDP maps |
| `xdp-engine-api` (local-api, dashboard) | `xdp-engine-api` | read the database (group `xdp-engine-data`), nothing else |
| `xdp-engine-bouncer` / `xdp-engine-nft` | `xdp-engine-bouncer` | update the block list it enforces; root only at start, to load XDP |

Group `xdp-engine` is for people: members may use `engine-cli` and read
the settings file. No service user is in it, so a service that is broken
into can't command the firewall. `install.sh` adds you to it and to
`xdp-engine-data` (to read exports); log out and back in, and `engine-cli`
works without `sudo`. The engine keeps `CAP_DAC_READ_SEARCH` (read any
file) only if it can't read a log otherwise, and says so at start;
`install.sh` adds it to the `systemd-journal` and `adm` groups so it
usually needn't. `xdp-engine-nft` keeps `CAP_NET_ADMIN`. The unit files
are in `deploy/systemd/`.

The engine starts in alert-only mode. To block, add `--enforce` to
`ENGINE_ARGS` in the settings file and run `sudo systemctl restart
xdp-engine`. Logs: `journalctl -u xdp-engine -f`. To stop and disable
everything: `sudo systemctl disable --now xdp-engine xdp-engine-bouncer
xdp-engine-api` (blocks already in the kernel stay; restarting the
bouncer never lifts them). Running `install.sh` again upgrades: data and
every settings file you changed are kept, and where a changed file has a
newer default it is put beside it as `<file>.new`. `sudo ./uninstall.sh`
removes the services, programs and XDP program and keeps data and
settings; `--purge` removes those too. See
[Enforcement](docs/enforcement.md#services) for the details.

## Console commands

Run `engine-cli <command>` from any terminal (installed as
`/usr/local/bin/engine-cli`, or `./build/engine-cli` in the source folder). It
talks to the engine over `/run/xdp_engine.sock`, which root and members of
the `xdp-engine` group can use; anyone else needs `sudo`. When the engine
runs in a terminal (not as a service), you can also type the commands
there.

| Command | Action |
|---|---|
| `mode enforce` | Switch to active kernel blocking (dashboard shows "enforcing") |
| `mode detect` | Switch to passive detection only (dashboard shows "detect only") |
| `mode` | Print the current operating mode |
| `block <ADDR> [TTL]` | Record a block decision (address or range, IPv4 or IPv6), default TTL 600 s; refused if it overlaps the allowlist |
| `unblock <ADDR>` | Record an unblock decision |
| `allow <ADDR>` / `unallow <ADDR>` | Add/remove an address or range on the kernel allowlist. A range wider than a /16 (IPv4) or /32 (IPv6) needs `force` at the end, for `allow` and `block` alike |
| `list` | Show every active decision, `[pending]` or `[enforced]` |
| `stats` | Packet counters: dropped, passed, TCP/UDP/ICMP |
| `alerts` | The 10 most recent alerts |
| `approve <id>` / `deny <id>` | Answer a block waiting for approval (rules with `approval: true`; cancelled after 2 minutes) |
| `export [events\|alerts\|all] [prefix]` | Write CSV files: `events` (default), `alerts` (with MITRE IDs) or both. A relative prefix goes into `exports/` next to the database (as a service, `/var/lib/xdp-engine/exports/`; default name `export_<time>`), readable by the owner and the `xdp-engine` group only. An existing file is never overwritten. The database keeps events for 24 hours and alerts, actions and old decisions for 7 days |
| `help` | List the commands |
| `reload` | Re-read `rules.yaml`, `playbooks.yaml`, `known_ips.txt` and `blocklist.txt`. Everything is checked first; on an error nothing changes and the reply says why. Rules whose counting is unchanged keep their counts. Same as `sudo systemctl reload xdp-engine` (SIGHUP). Parser changes still need a restart |
| `quit` | In the engine's own terminal: stop reading commands there; the engine keeps running. From `engine-cli` it does nothing |
| `shutdown` | Stop the engine. Blocks already in the kernel stay; nothing new is detected until it starts again. As a service, systemd doesn't restart it after a clean `shutdown`: use `sudo systemctl restart xdp-engine` |

## Configuration files

| File | Purpose |
|---|---|
| `config/rules.yaml` | Detection rules, regex signatures, sliding-window thresholds, severities |
| `config/playbooks.yaml` | Response actions per rule (block duration, webhook notifications, escalation) |
| `config/known_ips.txt` | Optional. `ADDR_OR_RANGE label` per line: the label is attached to alerts from those sources (enrich step). It doesn't allow or block anything |
| `config/blocklist.txt` | Optional. One address or range per line (from a threat feed, say): alerts from them are labelled `in_public_blocklist`. It doesn't block by itself |
| `config/parsers/s01-parse/*.yaml` | Per-log-source parsers — see [Detection internals](docs/detection.md) |
| `/etc/xdp-engine/xdp-engine.env` | Service settings: interface, Local API token, engine options (`install.sh` writes it) |

As a service, these live in `/etc/xdp-engine/` and every path is absolute (`/etc/xdp-engine`,
`/var/lib/xdp-engine/engine.db`, `/var/lib/xdp-engine/state`). Run by
hand, relative paths (`--db`, `--state-dir`, `--config-dir`, the logs)
are taken from the folder you start in. The start-up banner prints them
in full, so you can check local-api reads the same database
(`local-api` prints its own on start).

## Documentation

The sections above cover getting the stack running. Everything else lives
under [`docs/`](docs/):

- [Local API](docs/local-api.md) — decisions, evidence export, Prometheus metrics
- [Enforcement (bouncers)](docs/enforcement.md) — bouncer-xdp, bouncer-nft, privileges and the services
- [Detection internals](docs/detection.md) — the kernel detectors, the parser pipeline, rules, replay-cli, parser fuzzing
- [Testing & attack simulation lab](docs/testing.md) — commands to exercise every detection path, plus a drop-rate benchmark on a veth pair
- [Attack testbench](docs/testbench.md) — 10 scripted attack scenarios with measured results (`testbench/`)
- [Multi-host lab](docs/multihost-lab.md) — proving one shared Local API driving several independently-enforcing bouncers across real namespace/network boundaries
- [Troubleshooting & FAQ](docs/troubleshooting.md)
- [Architecture decision records](docs/adr/) — the reasoning behind each major design choice, numbered in order
- [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) — component breakdown and trust boundaries

## License

This project is open-source under the [MIT License](LICENSE), with one
exception: `bpf/xdp_prog.bpf.c` is licensed under [GPL-2.0](LICENSE-GPL-2.0)
instead, because it uses Linux kernel eBPF helpers that the kernel's BPF
verifier only allows GPL-licensed programs to call. Each source file's own
`SPDX-License-Identifier` header is the authoritative marker for which
license applies to it.
