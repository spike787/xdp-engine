# xdp-engine

**Blocks SSH password guessing, web attacks and scanners on a Linux host:
decided from your logs, dropped in the network driver with XDP.**
For a laptop or a small server that wants fail2ban-style protection with
IPv6, address ranges and a live dashboard.

[![Build](https://github.com/spike787/xdp-engine/actions/workflows/build.yml/badge.svg)](https://github.com/spike787/xdp-engine/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

![The dashboard after the demo: five alerts, three addresses blocked in the kernel, two port scans alerted only](docs/img/dashboard.png)

## Try it in 5 minutes

Nothing touches your real network: the demo builds a private virtual
network, starts everything on it, and runs five attacks.

```bash
sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel sqlite-devel \
    yaml-cpp-devel libcurl-devel openssl-devel gtest-devel re2-devel make gcc-c++
git clone https://github.com/spike787/xdp-engine && cd xdp-engine
make
sudo make demo
```

It prints what was blocked, then the dashboard address and token. Press
Enter to remove everything. Needs Linux 5.12 or newer: CI runs the XDP
program on every LTS kernel from 5.15 to 6.18 and on 7.0 and 7.3. (Ubuntu packages and more:
[development](docs/development.md).)

## What it does

| Source | Detects | By default |
|---|---|---|
| SSH log or journald | password guessing (per address, per account, slow over a day, spread over a /24, and on servers that take keys only), probing before login, credential stuffing, a login after many failures | blocks guessing and probing; alerts on the rest |
| nginx access log (and, with the inline check, cookies, headers and bodies) | SQL injection, XSS, path traversal, command injection, template injection, XXE, NoSQL injection, PHP code, serialized objects, open redirects, CRLF and request smuggling, Log4Shell, Shellshock, cloud-metadata SSRF, secret-file grabs, known-exploit paths, scanners, recon, floods | blocks (scored, so search-box text doesn't) |
| DNS query log | tunnelling, fast and slow | alerts |
| XDP (packets) | port scans, ping sweeps, SYN and UDP floods | alerts (a packet's source can be forged) |
| [Rule packs](docs/packs.md), off until turned on | Caddy, Traefik, Apache; WordPress; Postfix, Dovecot; Nextcloud, Gitea, Vaultwarden, Jellyfin; MySQL, PostgreSQL; sudo and su | blocks guessing and probing (sudo: alerts) |
| [The host itself](docs/break-in.md): processes, web roots, `~/.ssh`, cron, sockets, kernel modules | an attack that worked: the web server's account starting a shell or network tool, gaining root or running a program from memory, miners, webshells dropped in the web root, reverse and bind shells, new SSH keys and cron jobs, unsigned kernel modules | kills the shell or miner (never root's), blocks the address using a webshell or a reverse shell's remote end; alerts on the rest |
| [Blocklists and providers](docs/lists.md), off until turned on | Spamhaus DROP, FireHOL level 1 or your own lists, minus private ranges and anything allowlisted; guessing spread over one provider (IPtoASN) | drops listed networks in the kernel; blocks each guessing address |
| All of the above | one risk score per address; an address two services caught (SSH and web, say) | blocks for a day |

Blocks are enforced in the network driver (XDP) or with nftables, for
single addresses or ranges, IPv4 and IPv6. An IPv6 attacker is counted
by its whole `/64`. Repeat offenders get longer blocks (10 minutes, then
an hour, then a day), remembered for 30 days, and rule counts carry over
a restart. Connections a blocked address already had are
reset at once, so a session it opened doesn't linger. It is careful not to lock you out: an
address that logs in over SSH is never blocked automatically for a day,
`engine-cli mode enforce trial` switches blocking on for a test that
undoes itself unless confirmed, and `engine-cli why <address>` explains
any block. With one line in
nginx's config, nginx asks the engine before passing each request on, so
the first SQL injection is refused and never reaches your app, and
cookies, headers and request bodies (which no access log has) are checked
too ([inline check](docs/detection.md#refusing-web-attacks-inline-nginx)).
Word lists come from the OWASP Core Rule Set, and 581 known-exploit paths
from CISA's exploited-vulnerabilities list.

## Numbers

With 10,000 addresses blocked, one source flooding, receive side on one
core of an Intel Core i7-13650HX laptop:

| | iptables | nftables | XDP |
|---|---|---|---|
| Cost per dropped packet | 29 µs | 1.6 µs | 0.37 µs |
| Packets per second one core could drop | 0.03 M | 0.6 M | 2.7 M |

- **The XDP program itself:** 34–41 ns per dropped packet, whether 1 or
  10,000 addresses are blocked.
- **Block latency, from the 8th failed SSH login written to the log to
  the attacker's packets being dropped:** 0.8 ms (median of 20 runs on
  the same laptop; 1.0 ms at most). The engine is woken by the kernel
  when the log changes and writes the block into the kernel itself.
- **Against fail2ban, fail2ban-rs, reaction and CrowdSec,** same SSH
  attack, each with its defaults, on GitHub's machine
  ([details](docs/benchmarks.md#against-fail2ban-fail2ban-rs-reaction-crowdsec-and-inner-warden)):

  | | xdp-engine | reaction | fail2ban-rs | fail2ban | CrowdSec |
  |---|---|---|---|---|---|
  | Time to block | **0.7 ms** | 3.9 ms | 153 ms | 455 ms | 8.7 s (0.5 s with its bouncer polling every second) |
  | CPU for a 100,000-line log | **0.31 s** | 0.82 s | 0.34 s | 14 s | 43 s |
  | Peak memory | 49 MB | 48 MB | **16 MB** | 111 MB | 3.7 GB |

  Inner Warden 0.17, measured on a laptop: 1.24 s to block, 181 s of CPU
  and 615 MB for the same log (its kernel sensors watch the whole host).

- **Web attacks, inline:** nginx asks the engine before passing a request
  on; the engine decides in about 25 µs, and the first SQL injection gets
  a 403 without reaching the app.
- **Accuracy, against public data:** of PayloadsAllTheThings' attack
  strings, one per address, 92% of SQL injection blocked, 88% of template
  injection, 88% of deep traversal, 94% of CRLF; 0 of 2,660 addresses
  blocked in a real nginx log; every SSH address with 8+ failed logins
  blocked in loghub's OpenSSH log. Weaker areas (XSS at 68%, command
  injection at 69%, generated traversal fuzz) and why:
  [accuracy](docs/accuracy.md) (`python3 tools/accuracy.py` to rerun).

Measured on a virtual link, where every packet has to be converted before
XDP sees it; not yet on a physical card with native XDP. Full tables,
method and caveats: [benchmarks](docs/benchmarks.md) (`sudo
tools/bench.sh` to run them yourself).

## Install

From the packages (Fedora 44 and 45, Ubuntu 22.04, 24.04 and 26.04,
Debian 12 and 13), once a release is published:

```bash
curl -fsSL https://github.com/spike787/xdp-engine/releases/latest/download/get.sh | sudo bash
sudo xdp-engine setup
```

Or from source, anywhere with Linux 5.12 or newer:

```bash
make
sudo ./install.sh
sudo xdp-engine setup
```

`setup` looks at the host and shows its plan before changing anything:
the network interface, where sshd logs, nginx's or Apache's access log,
dnsmasq's query log, and whether the kernel can run the XDP program. It
then writes the settings, adds the inline check to nginx's server blocks
(after asking; checked with `nginx -t` and undone if nginx refuses it),
and starts the services in **detect mode**: everything is reported,
nothing is blocked. `--dry-run` shows the plan only. Watch the dashboard
at `http://127.0.0.1:8088/ui/` (token in `/etc/xdp-engine/xdp-engine.env`)
for a while, then `sudo engine-cli mode enforce trial 10` blocks for ten
minutes and undoes itself unless you confirm.

- `xdp-engine status`: the services, the mode, each log being read.
- Rules and playbooks are in `/etc/xdp-engine/`; apply edits with `sudo
  systemctl reload xdp-engine` ([configuration](docs/configuration.md)).
- `engine-cli list`, `block`, `unblock`, `allow`, `mode`, `why`:
  [engine-cli](docs/engine-cli.md).
- Upgrade: the package manager, or `git pull` and `sudo ./install.sh`.
  Settings you changed are kept, and blocks stay in force through the
  restart.
- Remove: `sudo dnf remove xdp-engine`, `sudo apt purge xdp-engine` or
  `sudo ./uninstall.sh`. Each takes the inline check out of nginx first.

Each service runs as its own unprivileged user, root only for a moment
at start ([privileges](docs/enforcement.md#privileges)). Checking a
download, building the packages yourself: [installing](docs/install.md).
Running the programs by hand: [running by hand](docs/running.md).

## Safety

- **Never blocked automatically:** loopback, the host's own addresses,
  gateways, DNS resolvers, the address you're logged in over SSH from,
  and anything you list with `--allow` or `--never-block`.
- **Forged packets can't get anyone blocked.** Kernel signals (scans,
  floods) only alert, and they can't fill the database.
- **Caps:** each rule blocks at most 20 addresses a minute, and no `/24`
  gets more than 8 blocks in 10 minutes.
- **Undo:** `engine-cli unblock ADDR`, or `engine-cli mode detect` to
  stop blocking entirely. Blocks expire on their own, even with every
  service stopped.

## How it works

```mermaid
flowchart LR
    L["logs: sshd, nginx, DNS"] --> E["engine: rules and playbooks"]
    X["XDP program: packet counters"] --> E
    E --> D[("decisions, alerts: engine.db")]
    D --> A["local-api and dashboard"]
    A --> B["bouncer: XDP or nftables"]
    B --> X
```

The engine reads the logs and the kernel's counters, applies the rules
and writes decisions; `local-api` serves them; a bouncer enforces them.
They are separate processes that share only the decisions, so a bouncer
can also run on another host. More: [architecture](docs/ARCHITECTURE.md),
[threat model](docs/THREAT_MODEL.md).

## Limits

- It sees what the logs say: no TLS payloads, and DNS over HTTPS or TLS
  isn't seen.
- Log lines can be forged by local users where sshd logs to a file
  (journald input is protected).
- Kernel signals only alert, by design.
- Drop rates are measured on a virtual link only, not yet on a physical
  network card ([benchmarks](docs/benchmarks.md)).

## Documentation

- [Configuration](docs/configuration.md): files, reload, upgrades
- [engine-cli](docs/engine-cli.md): every command
- [Running by hand](docs/running.md): the three programs, the dashboard, engine options
- [Detection](docs/detection.md): parsers, rules, scores, replay and fuzzing
- [Rule packs](docs/packs.md): more services, and writing your own
- [Tuning](docs/tuning.md): turning rules off, simulating them, ignoring some events
- [The break-in watch](docs/break-in.md): what it catches on the host, and what it can't
- [Blocklists and providers](docs/lists.md): Spamhaus DROP, FireHOL, your own lists; who owns an address
- [Enforcement](docs/enforcement.md): bouncer-xdp, bouncer-nft, privileges, services
- [Local API](docs/local-api.md): decisions, evidence export, Prometheus metrics
- [Port blocks, slow-downs and the port filter](docs/port-blocks-and-filter.md): block only the service attacked, slow an address down, or close every port you don't list
- [Integrations](docs/integrations.md): Telegram and email alerts, a JSON log for Elastic or Splunk, rules for some countries
- [Installing](docs/install.md): packages, `xdp-engine setup`, checking a download, building packages
- [Benchmarks](docs/benchmarks.md): drop cost against iptables and nftables, block latency
- [Accuracy](docs/accuracy.md): catch rates and false alarms on public data, rule samples
- [Roadmap](ROADMAP.md): what is done and what comes next
- [Testing](docs/testing.md), [attack testbench](docs/testbench.md), [multi-host lab](docs/multihost-lab.md)
- [Development](docs/development.md): building, tests, repository layout
- [Troubleshooting](docs/troubleshooting.md)
- [Design records](docs/adr/)

## License

MIT ([LICENSE](LICENSE)), except `bpf/xdp_prog.bpf.c`, which is
GPL-2.0 ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)) because the kernel only lets
GPL programs call the BPF helpers it uses. Each file's
`SPDX-License-Identifier` says which applies.
