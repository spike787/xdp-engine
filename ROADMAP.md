# Roadmap

xdp-engine aims to be the fastest, safest protection agent for a single
Linux server: block common attacks in about a millisecond, stop the first
web exploit, notice an attack that worked, and publish proof for every
claim.

## Done

- **Blocks in under a millisecond.** The engine writes each block into the
  kernel itself and reads logs the moment they are written: 0.8 ms from
  the 8th failed SSH login to dropped packets (1.65 s before).
- **Open connections reset** when their address is blocked.
- **Web attacks refused inline:** nginx asks the engine before passing a
  request on, so the first SQL injection gets a 403 (works under SELinux).
- **Measured against fail2ban and CrowdSec** (`tools/compare.py`,
  [benchmarks](docs/benchmarks.md#against-fail2ban-fail2ban-rs-reaction-crowdsec-and-inner-warden)).
- **Services tell systemd when they are ready.**
- **Lock-out protection:** a successful SSH login protects its address for
  a day; manual blocks of protected addresses need `force`; a trial of
  enforce mode undoes itself unless confirmed; `engine-cli why ADDR` and
  `unblock all`.
- **Rule testing:** every rule has samples it must and must not catch,
  checked in CI; catch rates and false alarms on public data
  ([accuracy](docs/accuracy.md)).
- **One build for every kernel from 5.12:** the XDP program is built into
  bouncer-xdp, libbpf is pinned, `bouncer-xdp check` explains a kernel
  that is too old, and CI runs the program on 5.15 to 7.0
  ([ADR-0018](docs/adr/0018-portable-build.md)).
- **`xdp-engine setup`:** finds the interface, sshd's log, nginx's or
  Apache's access log and dnsmasq's query log, adds the inline check to
  nginx (backed up, `nginx -t`, undone on failure) and starts in detect
  mode ([installing](docs/install.md)).
- **Packages and signed releases:** RPMs for Fedora 44 and 45, debs for
  Ubuntu 22.04, 24.04, 26.04 and Debian 12, 13, each tested through
  install, upgrade and removal in CI; releases with SHA256SUMS and signed
  build provenance; `get.sh` installs with one command.
- **A wider benchmark:** fail2ban-rs, reaction and Inner Warden join
  fail2ban and CrowdSec in `tools/compare.py` and its GitHub workflow.
  xdp-engine blocks fastest (0.7 ms; reaction 3.9 ms, fail2ban-rs 153 ms,
  Inner Warden 1.24 s); fail2ban-rs uses the least memory
  ([benchmarks](docs/benchmarks.md)).
- **Blocklists and providers:** Spamhaus DROP, FireHOL level 1 or your
  own lists, downloaded daily and dropped in the kernel (minus private
  ranges and anything allowlisted); an offline provider database
  (IPtoASN) to catch guessing spread over one provider and to show who
  owns an address ([lists](docs/lists.md)).
- **Break-in watch:** the web server's account starting a shell or a
  network tool, miners, webshells written under the web root (and the
  address requesting one, blocked), the web account connecting out to odd
  ports or opening new ones, new SSH keys and cron jobs. Kills the process
  in enforce mode, never root's ([break-in watch](docs/break-in.md)).
- **Rule packs:** Caddy, Traefik, Apache; WordPress; Postfix, Dovecot;
  Nextcloud, Gitea, Vaultwarden, Jellyfin; MySQL, PostgreSQL; sudo and su.
  One file each (log, parser, rules), off until `xdp-engine pack on`;
  setup offers the ones for what's installed. Checked against CrowdSec's
  test logs for the same services ([packs](docs/packs.md)).
- **Tuning from engine-cli:** `rules`, `rule disable|simulate`, `ignore`
  for an address, path or user, kept across restarts ([tuning](docs/tuning.md)).
- **Deeper SSH checks:** probing before login (non-SSH requests, SSH 1,
  old algorithms, held connections, sshd crashes); guessing on servers
  that take keys only; slow guessing over a day; guessing spread over a
  /24, where each address is blocked but never the range. The SSH parser
  can't be made to blame an address the client chose, through its user
  name or a key certificate. Rule counts survive restarts.
- **Risk across services:** one score per address from all its alerts,
  halving weekly; an address caught by two services (SSH and web, say) is
  blocked for a day. Repeat offences and scores are remembered for 30
  days (`engine-cli risk`).
- **Deeper web checks:** cookies, headers and request bodies checked
  inline; the OWASP Core Rule Set's lists (sensitive files, system files,
  shell commands, PHP functions, Java classes, scanners); template
  injection, XXE, NoSQL injection, PHP code, serialized objects, open
  redirects, CRLF and request smuggling; 581 known-exploit paths from
  CISA's list. SQL injection caught 92% (was 87%), deep traversal 88%
  (74%), command injection 69% (49%), with no new false alarms
  ([accuracy](docs/accuracy.md)).
- **Input health checks:** a log that goes missing, can't be read, stops
  being read or changes format shows in `engine-cli inputs`, `/healthz`
  and the dashboard, and is sent to the webhook.
- **Integrations:** Telegram and email alerts with a severity floor and a
  rate limit; a JSON log in Elastic Common Schema for Elastic, Splunk or
  Loki; alerts by severity and blocklist sizes in Prometheus; rules for
  sources from some countries only ([integrations](docs/integrations.md)).

- **Kernel side:** port blocks (only the service attacked) and slow-downs
  in XDP, a port filter that closes every port you don't list (test mode
  first), and three more break-in checks: root by way of the web
  account, programs run from memory, unsigned kernel modules
  ([port blocks and the filter](docs/port-blocks-and-filter.md)).

- **Version 2.0.0:** the README around one claim with a comparison
  table, [SECURITY.md](SECURITY.md), a [changelog](CHANGELOG.md), a
  [write-up](docs/write-up.md), a Grafana dashboard checked in CI, and
  the testbench docs brought up to date.

## Next, in order

### D. Range: more services
15. Optional: Sigma community rules.

### G. Present
22. A demo recording for the README.

### H. Proof
23. A month on a public $5 VPS, with weekly reports.
24. Native-XDP numbers on two cloud VMs.

## Not planned

- A PAM module for SSH: it would save under a millisecond.
- AI in blocking decisions: blocks stay rule-based and predictable.
- Full host monitoring of every kind: item 16 is the focused version.
