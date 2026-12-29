# Changelog

## 2.0.4 (2026-12-29)

- **A lab for false alarms** (`testbench/lab/`): real nginx, OpenSSH,
  WordPress, Gitea and Juice Shop used by real browsers and clients on a
  private network, and a report of how many ordinary visitors were
  alerted on. What you try by hand from a lab shell is scored too.
  `--pcap` adds one row per connection, in the generator's 41 columns.
- **Fewer false alarms**, found by a 4-hour run of the lab in which 78 of
  1,367 ordinary addresses would have been blocked:
  - Reading `.gitignore` or `.gitmodules` on Gitea counted as looking for
    secrets, and blocked crawlers. Files shown by Gitea, Forgejo and
    GitLab don't count any more, and dot-files without secrets count only
    when they aren't there.
  - `WP_AUTHOR_SCAN` (wordpress pack) counted the same `?author=1` three
    times over, and the links of sites without pretty permalinks. It now
    counts different numbers, answered with a redirect or 404.
  - New rule option `distinct: query`.
- The README shows its numbers as charts (`tools/charts.py`).

## 2.0.3 (2026-12-26)

- **`get.sh --setup` asks before changing anything.** Piped into bash,
  setup had no terminal on its input and took yes for every question,
  the change to nginx included. It now asks on the terminal. Without one
  it only installs; scripts that relied on the old behaviour need
  `--setup --yes`.
- **A source upgrade reports the new version.** `engine --version` is
  compiled in from VERSION, and `make` didn't rebuild it when only
  VERSION changed, so a laptop upgraded from 2.0.1 to 2.0.2 by `git pull`
  still said 2.0.1. The packages were right, since they build from scratch.
- **The build dependencies in the README and docs/development.md** now
  include the JSON and HTTP libraries (and zlib), as CI and the packages
  already did; a fresh machine following them stopped at
  `nlohmann/json.hpp: No such file or directory`.

## 2.0.2 (2026-12-24)

- **Switching blocking on blocks an attacker who carries on.** An alert
  made in detect mode starts the rule's cooldown (5 minutes for the web
  rules), and the same attacker's next attempts were counted but not
  alerted on, so `mode enforce` left them unblocked until it ran out. The
  cooldowns of the rules that block now end when blocking is switched on,
  and when a simulated rule is enforced again.
- **`sudo make demo` prints as it goes.** make held each job's output
  until the job ended, so the demo looked frozen until Enter was pressed.

## 2.0.1 (2026-12-20)

- **The one-line installer works on Ubuntu and Debian.** GitHub stores a
  `~` in a file name as `.`, so 2.0.0's `get.sh` found no deb
  (`2.0.0-1~ubuntu24.04`), and its `SHA256SUMS` listed names the
  downloads didn't have. The release now names the files as GitHub
  publishes them before writing `SHA256SUMS`, and `get.sh` accepts either
  form (so `--version 2.0.0` works too). Fedora was not affected.

## 2.0.0 (2026-12-20)

What started as fail2ban-style blocking in XDP now also sees inside web
requests, watches the host for an attack that worked, takes public
blocklists, and reports to the tools a team already runs.

**Upgrading from 1.0:** install over it (package manager, or `git pull`
and `sudo ./install.sh`), then `sudo systemctl restart xdp-engine-api
xdp-engine-bouncer xdp-engine`. Settings you changed are kept. The
database is updated at the engine's first start (schema 4 to 8), and
blocks stay in force through the restart. bouncer-xdp loads the new XDP
program in place and keeps its maps. Nothing needs editing: every new
feature is off, or only reports, until you turn it on.

### Blocking, faster and narrower

- The engine writes each block straight into the kernel's map: from the
  8th failed SSH login to dropped packets in under 1 ms, down from about
  1.5 s (#75). Logs are read the moment they are written, with inotify
  (#76).
- Connections a blocked address already had are reset at once, not left
  to time out (#78).
- **Inline web check:** nginx asks the engine before passing each request
  on (about 25 µs), so the first SQL injection gets a 403 and never
  reaches the app (#79, #80 for SELinux). Cookies, headers and request
  bodies are checked too (#87).
- **Port blocks and slow-downs:** a playbook can block only the attacked
  service's ports, or let an address through at N packets a second (#95).
- **Port filter:** close every port you don't list, in XDP, with a test
  mode that only counts (#95).
- **Blocklists:** Spamhaus DROP, FireHOL level 1 or your own, downloaded
  daily and dropped in XDP; the IPtoASN provider database, for "guessing
  spread over one provider" rules and `engine-cli why` (#91).

### Detection

- Web: template injection, XXE, NoSQL injection, PHP code, serialized
  objects, open redirects, CRLF and request smuggling, secret-file
  grabs, 581 known-exploit paths from CISA's list, word lists from the
  OWASP Core Rule Set (#87).
- SSH: slow guessing over a day, guessing spread over a /24, servers that
  take keys only, probing before login; one risk score per address
  across services, and a rule for an address two services caught (#88).
- **Rule packs** for 13 more services (Caddy, Traefik, Apache, WordPress,
  Postfix, Dovecot, Nextcloud, Gitea, Vaultwarden, Jellyfin, MySQL,
  PostgreSQL, sudo and su), off until turned on (#89).
- **Tuning from engine-cli:** turn a rule off, simulate it, or ignore
  some events, without editing files (#89).
- **Break-in watch:** signs that an attack worked. A shell or tool under
  the web server, webshells written or used, miners, reverse and bind
  shells, new SSH keys and cron jobs (#90). Also root by way of the web
  account, programs run from memory, and unsigned kernel modules (#95).
- Rules can be limited to sources from some countries (#94).

### Safety

- An address that logged in over SSH is never blocked automatically for
  24 hours; `mode enforce trial` blocks for a test and undoes itself
  unless confirmed; `why ADDR` explains any block (#83).
- Rule samples: every rule has log lines it must fire on and near-misses
  it must not, checked on every change (#84).
- Each log input's health is watched and reported (#84).

### Running it

- `xdp-engine setup` finds the services and logs and starts everything in
  detect mode; RPM and deb packages for Fedora 44 and 45, Ubuntu 22.04 to
  26.04 and Debian 12 and 13; signed releases (#86).
- One bouncer-xdp binary for every kernel from 5.12, with the XDP program
  built in; CI boots 5.10 (refused, with why), 5.15, 6.1, 6.6, 6.12, 6.18,
  7.0 and 7.3 (#85, #95).
- Telegram and email alerts with a severity floor and a rate limit; a
  JSON log in Elastic Common Schema for Elastic, Splunk or Loki; more
  Prometheus metrics (#94), and a Grafana dashboard checked against a
  live stack in CI (#96).

### Measured

- Against fail2ban, fail2ban-rs, reaction, CrowdSec and Inner Warden on
  the same SSH attack (#81, #92); accuracy on public attack strings and
  real logs (#84); block latency on a laptop (#77). See
  [benchmarks](docs/benchmarks.md) and [accuracy](docs/accuracy.md).

### Changed

- The XDP program now costs 32–41 ns a packet on the laptop, up from
  24–35 ns, so Linux 7.3's verifier accepts it with room to spare (#95).
- The local-api database schema is 8; local-api needs the engine to have
  started once after upgrading.

Versions 1.1 to 1.9 were never released on their own: they are this
release's steps.

## 1.0.0 (2026-12-17)

The first release. Blocks SSH password guessing, web attacks and
scanners on one Linux host: decided from the logs (sshd or journald,
nginx, dnsmasq), dropped in the network driver with XDP or with
nftables, for addresses and ranges, IPv4 and IPv6. Repeat offenders get
longer blocks; forged packets only alert; a live dashboard; Local API
with TLS for bouncers on other hosts; Prometheus metrics.
