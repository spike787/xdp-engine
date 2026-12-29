# xdp-engine

**Intrusion prevention for one Linux server: it reads your logs and
watches the host, decides in microseconds, and drops the attacker in the
kernel with XDP.**

An SSH password guesser is dropped within a millisecond of the 8th
failed login. The first SQL injection gets a 403 before it reaches your
app. A shell started under nginx is killed. And an address you just
logged in from is never the one that gets blocked.

[![Build](https://github.com/spike787/xdp-engine/actions/workflows/build.yml/badge.svg)](https://github.com/spike787/xdp-engine/actions/workflows/build.yml)
[![License: MIT and GPL-2.0 (XDP program)](https://img.shields.io/badge/license-MIT%20%2B%20GPL--2.0%20%28XDP%20program%29-blue.svg)](#license)
[![Latest release](https://img.shields.io/github/v/release/spike787/xdp-engine)](https://github.com/spike787/xdp-engine/releases/latest)

![The dashboard after the demo: five alerts, three addresses blocked in the kernel, two port scans alerted only](docs/img/dashboard.png)

## In numbers

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/charts/numbers-dark.svg">
  <img src="docs/img/charts/numbers-light.svg" alt="0.7 ms to block an SSH attacker, 25 µs to judge a web request, 34 to 41 ns to drop a packet, 2.7 million packets a second dropped by one core" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/charts/block-dark.svg">
  <img src="docs/img/charts/block-light.svg" alt="Median time to block an SSH password guesser: xdp-engine 0.7 ms, reaction 3.9 ms, fail2ban-rs 153 ms, fail2ban 455 ms, CrowdSec 536 ms polling every second and 8.7 s by default" width="100%">
</picture>

It blocks 92% of 1,366 SQL injection strings (command injection 69%, XSS
68%) and nobody by mistake among the 2,660 addresses in a real nginx log.
Four hours of real browsers and crawlers on WordPress and Gitea did find
two rules that flagged 5.7% of ordinary visitors; both are fixed, and the
figure hasn't been measured again yet ([accuracy](docs/accuracy.md),
[the lab](testbench/lab/README.md)).

**Status: early.** Tested on a laptop and in CI on kernels 5.15 to 7.3,
not yet on busy public servers. If you run it on one, please
[say what it caught and what it got wrong](https://github.com/spike787/xdp-engine/issues).

## Install

Packages for Fedora 44 and 45, Ubuntu 22.04, 24.04 and 26.04, and
Debian 12 and 13:

```bash
curl -fsSL https://github.com/spike787/xdp-engine/releases/latest/download/get.sh | sudo bash
sudo xdp-engine setup
```

Or from source, on Linux 5.12 or newer: `make && sudo ./install.sh &&
sudo xdp-engine setup`.

`setup` looks at the host and shows its plan first: the network
interface, where sshd logs, nginx's or Apache's access log, dnsmasq's
query log, whether the kernel can run the XDP program. Then it writes
the settings, adds the inline check to nginx (after asking; undone if
`nginx -t` refuses it) and starts everything in detect mode. Watch the
dashboard at `http://127.0.0.1:8088/ui/` (token in
`/etc/xdp-engine/xdp-engine.env`), then switch blocking on.

- `xdp-engine status`: the services, the mode, each log being read.
- Rules and playbooks are in `/etc/xdp-engine/`
  ([configuration](docs/configuration.md)); every command:
  [engine-cli](docs/engine-cli.md).
- Alerts to Telegram or email, a JSON log for Elastic or Splunk,
  Prometheus metrics and a Grafana dashboard:
  [integrations](docs/integrations.md).
- Upgrade with the package manager, or `git pull` and `sudo
  ./install.sh`; settings and blocks are kept. Remove with `dnf remove`,
  `apt purge` or `sudo ./uninstall.sh`.

Checking a download's signed build record, building the packages
yourself: [installing](docs/install.md).

## Try the demo in 5 minutes

Nothing touches your real network: the demo builds a private virtual
network, starts everything on it, and runs five attacks.

```bash
sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel zlib-devel sqlite-devel \
    yaml-cpp-devel libcurl-devel openssl-devel json-devel cpp-httplib-devel gtest-devel \
    re2-devel make gcc-c++
git clone https://github.com/spike787/xdp-engine && cd xdp-engine
make
sudo make demo
```

It prints what was blocked, then the dashboard address and token. Press
Enter to remove everything. Needs Linux 5.12 or newer; CI runs the XDP
program on every LTS kernel from 5.15 to 6.18, and on 7.0 and 7.3.
Ubuntu and Debian: [development](docs/development.md).

## What it catches

| Where it looks | What it catches | By default |
|---|---|---|
| SSH log or journald | password guessing (per address, per account, slow over a day, spread over a /24, on key-only servers), probing before login, credential stuffing, a login after many failures | blocks guessing and probing; alerts on the rest |
| nginx, from the access log and [inline](docs/detection.md#refusing-web-attacks-inline-nginx) (cookies, headers and bodies too) | SQL injection, XSS, path traversal, command injection, Log4Shell, 581 known-exploit paths, scanners, floods and [more](docs/detection.md) | blocks (scored, so search-box text doesn't) |
| DNS query log | tunnelling, fast and slow | alerts |
| Packets, in XDP | port scans, ping sweeps, SYN and UDP floods, floods spread over many sources | alerts (a packet's source can be forged); excess SYNs from one source dropped |
| [The host itself](docs/break-in.md) | an attack that worked: a shell or tool under the web server, the web account gaining root or running a program from memory, webshells, miners, reverse and bind shells, new SSH keys and cron jobs, unsigned kernel modules | kills the shell, miner or in-memory program (never root's); blocks the address using a webshell; alerts on the rest |
| [Rule packs](docs/packs.md), off until turned on | Caddy, Traefik, Apache, WordPress, Postfix, Dovecot, Nextcloud, Gitea, Vaultwarden, Jellyfin, MySQL, PostgreSQL, sudo and su | blocks guessing and probing |
| [Blocklists](docs/lists.md), off until turned on | Spamhaus DROP, FireHOL level 1 or your own; guessing spread over one provider | drops listed networks in XDP |
| All of the above | one risk score per address; an address two services caught | blocks for a day |

**How it blocks:** in the kernel with XDP (in the network driver itself
on cards with native XDP) or with nftables, addresses and ranges, IPv4
and IPv6 (an IPv6 attacker counts by its /64). Repeat offenders get 10
minutes, then an hour, then a day. Open connections of a blocked address
are reset at once. A playbook can also block only the service attacked,
or slow an address down instead, and a
[port filter](docs/port-blocks-and-filter.md) can close every port you
don't list.

## Safety

- **Never blocked automatically:** loopback, the host's own addresses,
  gateways, DNS resolvers, an address that logged in over SSH in the
  last day, and anything you list with `--allow` or `--never-block`.
- **Forged packets can't get anyone blocked:** kernel signals only
  alert, and they can't fill the database.
- **Caps:** each rule blocks at most 20 addresses a minute, and no /24
  gets more than 8 blocks in 10 minutes.
- **Try before trusting:** it starts in detect mode (reports, blocks
  nothing); `engine-cli mode enforce trial 10` blocks for ten minutes
  and undoes itself unless you confirm; `engine-cli why ADDR` explains
  any block; `engine-cli unblock ADDR` lifts it.
- **Least privilege:** each service runs as its own account, root only
  for a moment at start, under a seccomp filter
  ([security](SECURITY.md)).

## How it compares

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/charts/cost-dark.svg">
  <img src="docs/img/charts/cost-light.svg" alt="CPU time and peak memory to read a 100,000-line SSH log: xdp-engine 0.31 s and 49 MB, fail2ban-rs 0.34 s and 16 MB, reaction 0.82 s and 48 MB, fail2ban 14 s and 111 MB, CrowdSec 43 s and 3.9 GB" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/charts/drops-dark.svg">
  <img src="docs/img/charts/drops-light.svg" alt="Millions of packets one core can drop a second. With 1 address blocked: xdp-engine 2.8, iptables 2.8, nftables 0.7. With 10,000: xdp-engine 2.7, iptables 0.03, nftables 0.6" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/charts/web-dark.svg">
  <img src="docs/img/charts/web-light.svg" alt="Time for a small request through nginx: p50 82 µs alone and 136 µs with xdp-engine; p99 116 µs and 246 µs" width="100%">
</picture>

Of these tools, only xdp-engine and CrowdSec's AppSec component look
inside web requests before the app gets them. fail2ban-rs needs a third
of the memory. CrowdSec shares blocklists between its users, which this
doesn't. Every table, the method and the weak spots:
[benchmarks](docs/benchmarks.md).

## How it works

```mermaid
flowchart LR
    L["logs: sshd, nginx, DNS"] --> E["engine: rules and playbooks"]
    N["nginx inline check"] <--> E
    H["host: processes, files, sockets"] --> E
    X["XDP program: packet counters"] --> E
    E --> D[("decisions, alerts: engine.db")]
    E -- "blocks at once" --> X
    D --> A["local-api: dashboard, /metrics"]
    A --> B["bouncer: XDP or nftables"]
    B --> X
```

The engine reads the logs, the host and the kernel's counters, applies
the rules, and writes each block straight into the XDP program's map;
`local-api` serves the decisions, and a bouncer keeps the kernel in step
with them, on this host or another. More: [architecture](docs/ARCHITECTURE.md),
[threat model](docs/THREAT_MODEL.md), [write-up](docs/write-up.md).

## Limits

- It sees what the logs say: no TLS payloads (except through the inline
  check, which nginx runs after decrypting), no DNS over HTTPS or TLS.
- Local users can forge lines where sshd logs to a file (journald input
  is protected).
- Kernel signals only alert, by design.
- One host at a time: no shared blocklist between users, no central
  console beyond Prometheus and Grafana.
- Drop rates are measured on virtual links, not yet on a physical card.

## Documentation

- [Configuration](docs/configuration.md), [engine-cli](docs/engine-cli.md), [running by hand](docs/running.md)
- [Detection](docs/detection.md), [tuning](docs/tuning.md), [rule packs](docs/packs.md), [the break-in watch](docs/break-in.md)
- [Enforcement](docs/enforcement.md), [port blocks and the port filter](docs/port-blocks-and-filter.md), [blocklists and providers](docs/lists.md)
- [Local API](docs/local-api.md), [integrations](docs/integrations.md)
- [Installing](docs/install.md), [troubleshooting](docs/troubleshooting.md)
- [Benchmarks](docs/benchmarks.md), [accuracy](docs/accuracy.md), [testing](docs/testing.md), [attack testbench](docs/testbench.md), [multi-host lab](docs/multihost-lab.md)
- [Development](docs/development.md), [design records](docs/adr/), [roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md), [security policy](SECURITY.md)

## License

MIT ([LICENSE](LICENSE)), except `bpf/xdp_prog.bpf.c`, which is
GPL-2.0 ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)) because the kernel only lets
GPL programs call the BPF helpers it uses. Each file's
`SPDX-License-Identifier` says which applies.
