# Detection internals

How raw traffic and log lines become a classified alert, and the tooling
used to test and harden that path.

## Staged parser pipeline

The regex that recognizes a raw log line and extracts named fields from it
(an IP, a username, a request path, a user-agent) lives in versioned YAML
under `config/parsers/s01-parse/`, not hardcoded in C++ — see
[ADR-0003](adr/0003-staged-parser-pipeline.md). `SshDetector` and
`HttpDetector` each load one of these at startup via the `LogParser` class
(`log_parser.h`):

- **`config/parsers/s01-parse/ssh-auth.yaml`** — matches `Failed password for ...`
  lines from `/var/log/secure`/`/var/log/auth.log`, extracting `user` and
  `ip`. The pattern is anchored to the end of the line, because sshd logs
  an invalid username verbatim: an unanchored pattern let a username like
  `x from 192.0.2.53 port 1 ssh2` make the engine blame an address the
  attacker chose. sshd always writes the real client address last.
- **`config/parsers/s01-parse/nginx-access.yaml`** — matches nginx's combined log
  format, extracting `ip`, `path` (URL-decoded), and `user_agent`.

A parser file looks like this:

```yaml
name: ssh-auth-failed-password
source: ssh_log
pattern: 'Failed password for (?:invalid user )?(.+) from (\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2\s*$'
fields:
  - name: user
    group: 1          # 1-based regex capture group
  - name: ip
    group: 2
emit_type: ssh_failed  # fixed event type for this source; omit if
                       # classification depends on the extracted fields
                       # (see nginx-access.yaml, classified against
                       # rules.yaml's http_traversal/http_sqli/
                       # http_scanner pattern lists instead)
severity: 3
```

This only replaces *envelope* parsing. The attack-signature pattern lists
that classify an HTTP request as traversal/SQLi/scanner already live in
`rules.yaml` and are untouched by this — see the ADR for why those weren't
also duplicated into parser YAML.

## replay-cli — log replay / backtesting

`build/replay-cli` is a standalone CLI that answers
"would this rule have fired against this log?" without touching a kernel,
root, or the live engine at all. It feeds a captured log file through the
same `LogParser` + `HttpClassifier` + `RuleEngine` code paths the live
`engine` process uses, and prints what would have alerted:

```bash
./build/replay-cli --rules config/rules.yaml \
    --parser config/parsers/s01-parse/ssh-auth.yaml \
    --log /var/log/auth.log
```

```
Replayed 1 file(s) through 'config/parsers/s01-parse/ssh-auth.yaml' + 'config/rules.yaml'
  lines read:       5
  lines matched:    5
  alerts fired:     1
    - SSH_BRUTE_FORCE  src_ip=203.0.113.9  severity=high
```

- `--log` may be repeated to replay several files (e.g. rotated logs) as
  one combined run.
- `--format json` prints a machine-readable summary instead (counts plus
  one object per fired alert) for piping into other tooling.
- Pass an HTTP-style parser (`config/parsers/s01-parse/nginx-access.yaml`) to
  replay web-attack logs instead — the tool classifies traversal/SQLi/
  scanner the same way `HttpDetector` does, against the same `rules.yaml`
  pattern lists.

**Known limitation:** replayed events are timestamped with the replay's
own wall-clock time, not any timestamp recorded in the original log line.
For a single burst of lines (the common "did this attack log trip my
rule" use case) that's immaterial — threshold/sequence windows still see
the lines arrive in a tight cluster. It does mean a log file whose entries
were originally spread across hours replays as if they all happened in
whatever time it takes the tool to read the file. Faithfully replaying
original log timing would mean changing `RuleEngine`'s window/threshold
logic to run off parsed log timestamps instead of `steady_clock`, which
the live engine also depends on — judged out of scope for this phase. See
the comment at the top of `replay_core.h` for the full reasoning.

## Parser fuzzing

[ADR-0007](adr/0007-parser-fuzzing.md) has the full writeup. Three
`libFuzzer` harnesses under `tools/` target the parts of this codebase
that actually run on attacker-reachable bytes — a log line's envelope
regex (`LogParser::parse()`), and the two hand-rolled, byte-level
`url_decode()`/`sanitize_utf8()` helpers every extracted field goes
through (`text_util.h`):

Builds all three (needs clang's fuzzer+ASan+UBSan runtime)

```bash
make fuzz
./build/fuzz-url-decode      -max_total_time=60 -max_len=100000 fuzz/corpus/url_decode
./build/fuzz-sanitize-utf8   -max_total_time=60 -max_len=100000 fuzz/corpus/sanitize_utf8
./build/fuzz-log-parser      -max_total_time=60 -max_len=100000 -timeout=5 fuzz/corpus/log_parser
```

`-timeout=5` on the last one matters specifically: a log line is matched
against an operator-authored `std::regex`, which can hang (not crash) on a
pathological pattern+input combination (ReDoS) — a plain crash-only
fuzzing run wouldn't catch that class of bug. Not part of `all`/`test`:
CI runs each for 60 seconds on every pull request. `-max_len=100000`
lets inputs grow to 100 KB, the size of a long log line.

`make fuzz` needs clang's `compiler-rt` runtime (where libFuzzer itself
lives), which the base `clang`/`llvm` packages don't always pull in as a
dependency:

Fedora/RHEL:

```bash
sudo dnf install -y compiler-rt
```

Ubuntu/Debian — package name's version suffix tracks your installed clang's:

```bash
sudo apt install -y libclang-rt-18-dev
```

## IPv4 and IPv6 in the kernel

`xdp_prog.bpf.c` handles both families with one set of maps
([ADR-0014](adr/0014-ipv6-and-ranges.md); [ADR-0008](adr/0008-ipv6-header-parsing.md)
covers the first, count-only version). Every address is 16 bytes, with
IPv4 stored as `::ffff:a.b.c.d`.

- `allowed_ips` and `blocked_ips` are longest-prefix-match tries, so an
  entry is an address or a range. The allowlist is checked first and wins.
  Each block entry carries its expiry; an expired entry no longer drops.
- IPv6 extension headers (hop-by-hop, routing, fragment, authentication,
  destination options; up to eight) are walked to reach TCP, UDP or
  ICMPv6. A packet with more is dropped, since it would hide its TCP or UDP
  header from every detector (many routers drop these too, RFC 9098). A
  truncated one is counted but not classified.
- Up to two VLAN tags (802.1Q, QinQ) are skipped; a frame with three or
  more is dropped, as the network stack would.
- Only first fragments are classified; later fragments carry no ports.
- Detection state for an IPv6 source is kept per `/64`, so one host can't
  dodge the per-source limits by rotating addresses inside its own block.
  Alerts name the `/64`. The log rules do the same (SSH, HTTP and DNS
  events from one `/64` count as one source); `--ipv6-prefix N` (48 to
  128) changes the size, and 128 counts each address on its own.
- ICMPv6 echo requests count toward `ICMP_SWEEP`; neighbour discovery is
  ignored.
- Findings go to the engine through a 1 MiB ring buffer with a budget per
  CPU, per kind (1,000 events a second): a flood can't crowd out other
  kinds of alert, and what doesn't fit is counted rather than queued.

A tool verifies the kernel-side parsing logic itself, without needing a
NIC:

Needs CAP_BPF to load an XDP-type program - run as root:

```bash
make xdp-prog-test
sudo ./build/xdp-prog-test
```

It loads the real, compiled `xdp_prog.bpf.o` and runs synthetic IPv4 and
IPv6 packets through it via `BPF_PROG_TEST_RUN` (the same mechanism the
kernel's own BPF selftests use), checking both the returned verdict and
the counters it bumps. It covers ranges, allowlist precedence, expiry,
IPv6 extension headers and fragments, per-`/64` scan detection, ICMPv6
sweeps versus neighbour discovery, UDP floods and the event budget. Not
part of `all`/`test`, same reasoning as `asan`/`fuzz` being separate
opt-in targets.

---

See also: [Testing & attack simulation](testing.md) for exercising this
pipeline end to end, and [development](development.md) for build
instructions.

## Spoofable signals and BanGuard

Some event types come from a single packet with no handshake, so their
source address can be forged: `port_scan`, `icmp_seen`,
`rate_limit_exceeded` and `xdp_drop`. A rule is *spoofable* when it relies
only on those (set `spoofable: true|false` in `rules.yaml` to override; a
sequence rule is spoofable if any step is). `SCAN_THEN_BRUTE` is: its scan
can be forged "from" an admin, whose next password typo would complete the
sequence.

In the shipped `rules.yaml`, `PORT_SCAN`, `ICMP_SWEEP` and
`SCAN_THEN_BRUTE` are `action: alert`: they never block. If you set `action: block` on a
spoofable rule anyway, BanGuard handles it as below.

`PlaybookRunner` passes every automatic block through `BanGuard`
(`ban_guard.h`) first:

1. **Never-block list.** Loopback, the interface's own addresses and the
   default gateways (both families), nameservers from `/etc/resolv.conf`
   and `/run/systemd/resolve/resolv.conf`, the remote hosts of logged-in
   SSH sessions (from utmp and `SSH_CONNECTION`), and `--allow` /
   `--never-block` entries, which can be ranges. Resolvers and sessions
   are looked up again every minute, so a later admin login or a new
   DHCP or VPN resolver is covered too; entries are only added, until the
   engine restarts. A block that would cover any of these is refused too. Held in engine memory, so `unallow` can't
   remove an entry, and not added to the kernel allowlist, so these
   addresses don't skip XDP rate limiting.
   **Recent logins** count too: an address that logs in over SSH
   (`Accepted ... from ADDR`) is skipped for 24 hours from its last
   login (`login_trust.h`), so an operator who mistypes a password, or
   trips a web rule testing their own site, isn't locked out. Not if it
   had 3 or more failed logins in the hour before: that login is the
   one `SSH_LOGIN_AFTER_FAILURES` alerts on.
2. **Scoring for spoofable alerts.** Each adds 1 to the source's score
   (10-minute window). Under 3, nothing is blocked. At 3 or more the block
   lasts at most 60s, is not recorded as an offense (no ladder
   escalation), and counts against a separate budget of 10 spoofable
   blocks per minute, so spoofed scans can't use up the per-rule caps
   that real blocks rely on (below).
3. **Per-neighbourhood cap.** At most 8 automatic blocks per `/24`
   (IPv4) or `/48` (IPv6) in 10 minutes. Past that, a confirmed
   (non-spoofable) IPv6 attack blocks the whole `/48` instead, since one
   site is rotating through its `/64`s; it doesn't if the `/48` holds a
   never-block address. IPv4 just stops at the cap.

Each rule may also cause at most `max_blocks_per_minute` automatic blocks
(default 20). The cap is per rule, so many sources tripping one rule
(decoys, say) don't stop another rule from blocking. Past it the block is
skipped as `ratecap`.

Skipped blocks show in the engine log as `result=skipped: <reason>`
(`never-block`, `trusted (logged in)`, `scored (n/3)`, `spoof ratecap`, `subnet cap`, `ratecap`), and are
recorded in the actions table with that reason instead of `block`.
Manual `block` commands skip the scoring and the caps, but refuse a
never-block or trusted address unless `force` is added. The thresholds are the defaults
in `BanGuardConfig`.

## Rules and playbooks: what each setting does

- `notify` writes a console line, and POSTs the alert as JSON to
  `NOTIFY_WEBHOOK_URL` when that is set (in `/etc/xdp-engine/xdp-engine.env`
  for the service). The URL must be `https://` (`http://` only to
  localhost). With `NOTIFY_WEBHOOK_SECRET` set, each POST carries
  `X-XDP-Engine-Timestamp` and `X-XDP-Engine-Signature: sha256=<hex>`, the
  HMAC-SHA256 of `<timestamp>.<body>` with the secret, so the receiver can
  check where it came from and reject replays. Each message gets 3 tries
  (1 s and 2 s apart); at most 1,000 wait, and the rest are dropped and
  counted (`xdp_engine_webhooks_dropped_total`). It also sends Telegram
  messages and emails when those are set up, from a minimum severity and
  at most so many an hour or minute ([integrations](integrations.md)).
- `kill` (break-in watch rules) stops the process the alert names, in
  enforce mode, if it is still the same process and not root's.
- `action: block` lets the playbook's `block` step run. `action: alert`
  records the alert and skips the block step, even if the playbook has one.
- `block_seconds` is the first block length. A repeat offender (blocked
  before within 30 days) gets 6x, then 144x (600 s becomes 10 min, 1 h,
  24 h); at most 30 days. A `ladder: [..]` on the
  playbook's block step replaces this for that rule. Approved blocks
  (`approval: true`) use the same ladder and count as an offense.
- Spoofable rules don't use the ladder; see BanGuard above.
- `ports:` on the block step blocks only some ports
  ([details](port-blocks-and-filter.md)): `ports: service` takes the
  ports of the service attacked (sshd's from `sshd_config`, 80 and 443
  for the web, ...), or list them: `ports: [tcp/22, tcp/2222]`.
  `throttle: 20` slows the address down to 20 packets a second instead of
  blocking it (with `ports:`, on those ports only). Both need bouncer-xdp:
  without it a port block blocks every port and a slow-down is skipped.

Threshold rules count matching events per source within `window_seconds`
and fire at `threshold`. Options:

| option | what it does |
|---|---|
| `group_by: src_ip\|user\|target\|src_ip+user\|src_ip+domain\|global` | what the count is kept per (default: source address; `domain` is a DNS name's registered domain) |
| `ignore_domains: [list]` | skip events whose target is one of these names or under one |
| `distinct: src_ip\|user\|target\|query` | count different values instead of events; `query` is what the first `( )` group of the rule's `query:` pattern matched (`'author=([0-9]+)'`: different numbers) |
| `sum: score` | add up the events' scores instead (anomaly scoring) |
| `skip_static: true` | ignore requests for images, scripts, styles, fonts and media |
| `ratio_of: http_request` + `min_ratio: 0.5` | fire only if the matching events are at least this share of all `ratio_of` events from the same key in the window |
| `simulate: true` | the block step records what it would block instead of blocking |
| `detail_contains: text` | only events whose detail contains it (e.g. `invalid user`) |
| `status: [404]` | only HTTP requests with these status codes |
| `reset_on: [ssh_success]` | these events clear the count for that key |
| `method: POST`, `path: '^/wp-login\.php$'`, `query: 'author=[0-9]'` | web requests (`http_request`) only: one of these methods; the decoded path, the query match these RE2 patterns (case-insensitive) |
| `group_by: src_net` | one count per /24 (IPv4) or /48 (IPv6); the alert names no address unless `alert_each` |
| `group_by: asn` | one count per provider (autonomous system), with the [provider database](lists.md#the-provider-database) on; events from addresses of no known provider count for nothing, and the alert names no address unless `alert_each` |
| `alert_each: true` | with `distinct: src_ip`: once over the threshold, one alert per address counted, and one for each new one until the window passes |
| `unless: [patterns]` | skip events whose detail matches one of these RE2 patterns (threshold rules) |
| `country: [..]` / `not_country: [..]` | count only sources whose network is registered in one of these countries / in none of them (ISO codes; threshold rules; needs the provider database, and an unknown country never counts) ([integrations](integrations.md#rules-for-some-countries)) |
| `cooldown_seconds: N` | after an alert, none for the same key for N seconds; for a rule that blocks, the cooldowns end when blocking is switched on (`mode enforce`, or `rule enforce` after `rule simulate`), since the alerts before blocked nothing |
| `max_blocks_per_minute: N` | most automatic blocks this rule may cause per minute (default 20) |

## HTTP detection

Each access-log line is decoded the way the web server would see it
(`http_request.h`): URL decoding repeated until nothing changes, `%uXXXX`,
overlong UTF-8, nginx `\x` escapes, backslashes as slashes, NUL bytes; the
query is split into arguments and the path resolved. With the inline
check (below), nginx also passes the cookies, the other headers and the
request body, which no access log has. Detection runs on all of that
(`http_classifier.h`, `http_checks.h`):

- **Where it looks.** Query arguments; body fields (form, multipart and
  JSON bodies, up to 64 KB; uploaded file names); cookies; and headers.
  Every attack check below runs on arguments, body fields and cookies.
  Headers get the checks that make sense there: Log4j lookups, Shellshock
  and serialized objects in any header, SQL injection in address headers
  (`X-Forwarded-For`, `X-Real-IP`, ...). `Authorization` and
  `Proxy-Authorization` are never sent to the engine. There is no limit on
  the number of fields: an attack after 400 harmless ones is still found.

- `http_sqli`: libinjection (`third_party/libinjection`) on each argument
  name and value, the User-Agent and the Referer; and what libinjection
  misses: time delays (`sleep(`, `pg_sleep(`, `waitfor delay`,
  `benchmark(`), `xp_cmdshell`, `into outfile`, `load_file(`,
  `information_schema.`. Values that are only words ("credit union select
  savings") are not flagged.
- `http_xss`: libinjection on each argument, the path and the Referer;
  arguments that are `javascript:` / `vbscript:` / `data:text/html` URLs;
  and what libinjection misses: a tag with an `on...=` handler, a
  JavaScript call after a closing quote (`";alert(1)//`), also after
  JavaScript escapes (`\u0061lert`).
- `http_traversal`: the resolved path climbs above the web root (also
  Tomcat's `..;`); or an argument climbs 3+ directories, or 2 to a
  config/key/log-type file, reaches a known system file (also one of the
  Core Rule Set's 1,200 operating-system files, by `../` or as an
  absolute path that ends at it: `/home/x/.aws/credentials`), or uses a
  PHP wrapper (`php://filter`, `phar://`). Look-alike slashes and dots
  (`∕`, `／`, `．`) and stray bytes used as separators (`..%c0/`) count as
  the real thing. One `../` to a config-type file, or an absolute path
  into `/etc/` or `C:/`, is a weak sign. One `../` to anything else (a
  relative link) and paths like `/usr/share/doc` or `/var/www/uploads/a.png`
  are not flagged.
- `http_cmdi`: a shell separator (`;` `|` `&` newline `` ` `` `$(`)
  followed by a command, in an argument: `|id`, `$(whoami)`,
  `;cat /etc/passwd`, `${IFS}` for spaces, `/bin/sh` and the like by path.
  The commands are the Core Rule Set's list of about 400. Ordinary words (`cat`, `echo`,
  `sleep`) only count with a shell-style argument after them, so
  "fish & chips; cat videos" isn't flagged. Rule `HTTP_CMD_INJECTION`.
- `http_scanner`: the User-Agent matches `HTTP_SCANNER`'s patterns or
  the Core Rule Set's scanner list (about 80 tools: commix, Detectify,
  sqlninja, ...); the rule wants 10 such requests in a minute.
- `http_jndi`: a Log4j JNDI lookup (`${jndi:`) in the path, an argument,
  the User-Agent or the Referer, also when hidden inside other lookups
  (`${${lower:j}ndi:`, `${${::-j}ndi:`). Rule `HTTP_JNDI`.
- `http_shellshock`: the User-Agent, Referer or an argument starts with
  `() {`. Rule `HTTP_SHELLSHOCK`.
- `http_ssrf`: a URL in the path or an argument, or an argument that
  starts with a host, points at a cloud metadata service. The host is read
  as a URL library would, so every numeric spelling counts
  (`2852039166`, `0xa9.254.169.254`, `169.254.43518`, octal,
  `[::ffff:a9fe:a9fe]`), as do `169.254.170.2`, `fd00:ec2::254`,
  `100.100.100.200`, `instance-data` and `metadata.google.internal`. The
  address mentioned in text ("what is 169.254.169.254") isn't. Rule
  `HTTP_METADATA_SSRF`.
- `http_request`: every request (not stored), for `HTTP_RECON` (10+
  different missing pages per minute that are at least half the source's
  requests; missing images, scripts and fonts don't count), `HTTP_FLOOD`
  (300+ requests in 10 s from one source, static files not counted) and
  `HTTP_FLOOD_DISTRIBUTED` (300+ requests to one path in 10 s, from any
  number of sources).
- `http_oversized`: a log line over 256 KB, which isn't inspected. Rule
  `HTTP_OVERSIZED` alerts. Shorter lines are inspected in full, fields
  and arguments included, however much nginx's `\xHH` escaping lengthens
  them.
- `http_ssti` (template injection): Python/Jinja internals
  (`__class__`, `.mro()`, `config.items()`), Java expression languages
  (`${T(java.lang.Runtime)}`, OGNL, FreeMarker), Twig, Smarty and Mako
  calls, and Java classes from the Core Rule Set's list. Arithmetic probes
  (`{{7*7}}`, `${7*7}`) and `{{ self }}` are weak signs. Rule `HTTP_SSTI`.
- `http_xxe`: an XML external entity (`<!ENTITY x SYSTEM`), a parameter
  entity or XInclude, in a field or the raw body. Three or more entity
  declarations alone (an entity expansion bomb) are a weak sign. Rule
  `HTTP_XXE`.
- `http_nosqli`: MongoDB operators where a value is expected
  (`password[$ne]=x`, `{"$where": ...}`, `{"$gt": ""}`) and JavaScript
  breaking out of a string (`';return true;var a='`, `';sleep(5000)`).
  `$where`, `$function` and `$accumulator` are clear; other operators are
  weak signs. Rule `HTTP_NOSQLI`.
- `http_php`: PHP code (`<?php`, `system(`, `${@phpinfo()}`), PHP
  functions from the Core Rule Set's list followed by `(` (weak), and
  uploads named `.php`, `.phtml`, `.phar` (also `x.php.jpg`; weak). Rule
  `HTTP_PHP_INJECTION`.
- `http_deserialization`: serialized objects: Java (`rO0AB`, `aced0005`)
  and .NET (`AAEAAAD/////`) with a known gadget class are clear, without
  one weak; Python pickle only with a module and a call; PHP objects
  (`O:8:"stdClass"`); Ruby Marshal and YAML tags with a gadget; JSON
  `"@type"` / `"$type"` with a gadget or a class package. Rule
  `HTTP_DESERIALIZATION`.
- `http_redirect` (open redirect): a redirect-type argument (`next`,
  `url`, `return_to`, `redirect_uri`, ...) using a trick to leave the site:
  backslashes, `///`, a tab, `https:/x`, `user@host`, a numeric host,
  `/javascript:`. A plain `//other.example` is a weak sign; a plain
  `https://other.example` isn't flagged (single sign-on and payment pages
  do this all the time). Rule `HTTP_OPEN_REDIRECT`, which blocks for 5
  minutes.
- `http_smuggling`: a CR or LF followed by a header name or a request line,
  in the path, an argument or a cookie (response splitting, header
  injection); and a `Transfer-Encoding` other than plain `chunked`. Rule
  `HTTP_SMUGGLING`.
- `http_sensitive_file`: a request for a file that should never be served,
  from the Core Rule Set's list (`.env`, `.git/config`, `wp-config.php~`,
  `.aws/credentials`, `id_rsa`, ...), matched at a path segment so
  `/blog/env-tips` isn't. Dot-files are clear; other names (`config.xml`,
  `web.config`) and dot-files without secrets (`.gitignore`) count only when the answer was 4xx/5xx, so a crawler
  fetching a page that exists isn't blocked. `/.well-known/` is never
  flagged, nor are a repository's files shown by Gitea, Forgejo or GitLab
  (`/owner/repo/src/branch/main/.env.example`). Rule `HTTP_SENSITIVE_FILE`.
- `http_exploit`: a path from a known exploit for a CVE (581 paths, from
  CISA's Known Exploited Vulnerabilities list matched to nuclei's
  templates), with the exploit's query where the path alone is too common.
  Weak, and only on a 4xx/5xx answer: a site that really has that page
  isn't flagged. Rule `HTTP_EXPLOIT_PROBE`.
- `http_anomaly`: points for double encoding, overlong UTF-8, NUL, unusual
  methods, no User-Agent and the like; `HTTP_ANOMALY` alerts at 15 per
  source per minute.

### Scores

The attack rules (`HTTP_SQLI`, `HTTP_XSS`, `HTTP_TRAVERSAL`, `HTTP_JNDI`,
`HTTP_SHELLSHOCK`, `HTTP_METADATA_SSRF`, `HTTP_CMD_INJECTION`, and the
nine above from `HTTP_SSTI` to `HTTP_EXPLOIT_PROBE`) add up scores per
source and block at 10 within a minute:

| finding | score |
|---|---|
| a clear attack (injection in an ID-type argument, `../../../etc/passwd`, `${jndi:`, ...) | 10: blocks on its own |
| a weak sign (absolute path into `/etc/`, one `../` to a `.php` file) | 5 |
| anything in a free-text argument (`q`, `s`, `search`, `query`, `comment`, `message`, `title`, ...) | 3 |
| SQL injection or XSS in a cookie (cookies hold encoded data that sometimes looks like either) | at most 5 |

A request whose findings add up to 10 counts as 10. So someone searching
for "select * from users where id = 1" or "javascript: the good parts"
isn't blocked, but sqlmap working through the search box is, after a few
requests. Every finding is still stored as an event, whatever its score.

To try a rule on live traffic first, add `simulate: true` to it: the
block step then records "would block" (`simulated` in the actions table)
and blocks nothing.

`patterns:` on an http_* rule add RE2 matches on the decoded path, query
(and User-Agent for SQLi and scanners). POST bodies, cookies and most
headers are not in access logs: they are only checked with the inline
check below.

### Data files

The lists come from files in `config/data/` (installed to
`/opt/xdp-engine/data/`), read at start and on reload. A file of the same
name in a `data/` folder next to the rules file replaces the shipped one.

| file | what | from |
|---|---|---|
| `crs/restricted-files.data` | files that should never be served | OWASP Core Rule Set |
| `crs/lfi-os-files.data` | operating-system files a traversal goes for | OWASP Core Rule Set |
| `crs/unix-shell.data` | shell commands | OWASP Core Rule Set |
| `crs/php-function-names-933150.data` | PHP functions | OWASP Core Rule Set |
| `crs/java-classes.data` | Java classes used in template and expression injection | OWASP Core Rule Set |
| `crs/scanner-user-agents.regex` | security scanners' User-Agents (rule 913100's pattern) | OWASP Core Rule Set |
| `exploit-paths.txt` | paths of known exploits, with their CVEs | `tools/exploit_paths.py` |

The Core Rule Set files are copied unchanged (Apache 2.0; the commit is in
`config/data/crs/README.md`). `tools/exploit_paths.py` rebuilds
`exploit-paths.txt` from CISA's KEV list and nuclei's templates; it keeps
only paths specific enough not to match ordinary sites (`/administrator/`
alone, for example, is left out). If a file is missing the engine says
so at start and runs without that list.

## Refusing web attacks inline (nginx)

From the access log the engine sees a request only after nginx has passed
it to the app: the first SQL injection reaches the app, and the address is
blocked after. With one line in nginx's config, nginx asks the engine
first, and refuses (403) what the engine would block for:

```nginx
server {
    ...
    include /opt/xdp-engine/nginx/xdp-engine.conf;
}
```

then `sudo systemctl reload nginx`. The snippet
([deploy/nginx/xdp-engine.conf](../deploy/nginx/xdp-engine.conf)) uses
nginx's `auth_request`: for each request nginx asks the engine over a
local socket (`--inline-check`, by default `/run/xdp_engine-inline.sock`),
and the engine answers *pass* or *refuse*.

- **What is refused:** a request that alone is enough for an http_* rule
  that blocks (score summed per source, a threshold one request reaches,
  a block step in its playbook), judged by the same classifier as log
  lines; and any request from an address that is blocked (behind a proxy
  or CDN, where XDP sees only the proxy). Rules counted over many
  requests (recon, floods) still act from the log.
- **What else it sees:** cookies and headers, which aren't in the access
  log. A finding there is stored as an event like a log finding, so it
  counts toward the rule and can block the address.
- **Bodies:** `auth_request` can't see a request body, so the snippet also
  uses nginx's `mirror`: a copy of each request that has a body is sent to
  the engine after nginx has started passing it to the app. Bodies are
  therefore checked *after* the fact, like log lines: the first
  injection in a body reaches the app, and the address is blocked (and
  its open connections reset) a moment later. Bodies are checked up to
  64 KB; the rest is read and thrown away, and bodies over 16 MB aren't
  read at all. Requests without a body cost nothing extra.
- **Counted once:** nginx asks again after an internal redirect
  (`error_page`, `try_files`); the engine counts each request once, by
  nginx's `$request_id`.
- **Who may report:** the socket is open to every local account, so that
  any web server can reach it. Only root and the web server's account
  (`nginx`, `www-data`, `http`, `apache`, or one named with
  `--inline-user NAME`, repeatable) can turn what they send into events.
  The engine checks the account with `SO_PEERCRED` when the connection
  opens. Any other local user can still ask questions and get answers,
  but nothing they send is stored or blocks anyone; the engine log says
  so once per account (`[WARN] inline check: NAME isn't a web server
  account ...`).
- **Detect mode** refuses nothing; the engine logs what it would have
  refused.
- **If the engine is down,** nginx can't connect and lets requests through
  (fail open). nginx's error log then has a `connect() ... failed` line
  per request.
- **Cost:** the engine takes about 25 µs to decide (a request with a few
  cookies and headers, about 17 µs on a laptop core for the checks). Through a real nginx
  on a virtual machine, a request took 136 µs instead of 82 µs (median;
  p99 246 µs instead of 116 µs).
- With the shipped attack and ordinary-request samples
  (`tests/corpus/`), all 48 attacks were refused before reaching the app
  and none of the 51 ordinary requests was; Log4Shell in a header is
  stopped, SQL injection in a POST body gets its sender blocked, and
  ordinary posts with cookies raise nothing
  ([real_services.sh](../tests/integration/real_services.sh)).
- The engine log says what it refused, at most 20 lines a second; the
  metrics count `inline_allowed`, `inline_refused`, `inline_would_refuse`,
  `inline_decide_microseconds` and `inline_bodies_checked`.
- **SELinux (Fedora, RHEL):** the stock policy doesn't let nginx connect
  to the engine. The engine labels its socket `httpd_var_run_t`, and
  `install.sh` loads a one-rule policy module that lets nginx connect
  ([deploy/selinux/xdp_engine_nginx.cil](../deploy/selinux/xdp_engine_nginx.cil));
  `uninstall.sh` removes it. If nginx's error log shows `Permission
  denied` on the socket, requests are passing unchecked:
  `sudo ausearch -m avc -ts recent | grep xdp_engine` shows what SELinux
  refused.
- Only nginx has a snippet so far.

## Web logs behind a proxy, and JSON logs

Behind a reverse proxy, CDN or load balancer, nginx's `$remote_addr` is
the proxy. Blocking it would block everyone, so give its address or range
to the engine:

```bash
sudo ./build/engine eth0 --trusted-proxy 10.0.0.0/24 --trusted-proxy 2001:db8:1b::/48
```

and log the forwarded client, either by adding `"$http_x_forwarded_for"`
after the user agent of the usual combined format:

```nginx
log_format proxied '$remote_addr - $remote_user [$time_local] "$request" '
                   '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                   '"$http_x_forwarded_for"';
```

or with nginx's JSON format, which the engine also reads (one object per
line; `request_method` + `request_uri` may replace `request`):

```nginx
log_format json escape=json '{"time":"$time_iso8601","remote_addr":"$remote_addr",'
    '"request":"$request","status":"$status","http_referer":"$http_referer",'
    '"http_user_agent":"$http_user_agent","http_x_forwarded_for":"$http_x_forwarded_for"}';
```

A request from a trusted proxy is credited to the rightmost
`X-Forwarded-For` address that isn't itself a trusted proxy (earlier
entries are whatever the client claimed). The header is ignored for
requests that didn't come from a trusted proxy, since anyone can send it.
Trusted proxies are added to the never-block list. A request from a
trusted proxy whose line doesn't name a client is skipped, never credited
to the proxy, and counted in `xdp_engine_http_lines_proxy_unattributed_total`.
Lines in no known format are counted in
`xdp_engine_http_lines_unparsed_total`, and the first one is logged.

## Kernel-side detection (xdp_prog.bpf.c)

The XDP program sees every packet before the kernel's network stack. What
it detects comes from single packets with no handshake, so the source can
be forged: these rules alert and never block.

| rule | what the XDP program counts |
|---|---|
| `PORT_SCAN` | per source, different (protocol, port) pairs probed: 10+ in 5 s, or 20+ in 5 minutes for slow scans (nmap `-T1`/`-T2`, `--scan-delay`). Probes are SYN-only packets, stealth TCP (FIN, NULL, XMAS, SYN+FIN, SYN+RST - flag combinations no real connection uses) and UDP to ports below 32768. The alert's detail says which kinds. |
| `ICMP_SWEEP` | echo requests to 5+ different addresses from one source in 60 s (monitoring pings the same few) |
| `SYN_FLOOD` | a source over the SYN rate limit (200/s, a sliding one-second window, so no double burst at window edges); the excess is dropped |
| `UDP_FLOOD` | a source over 250 UDP packets/s to ports below 32768; alert only |
| `TRAFFIC_SURGE` | total SYN or UDP rate over a floor (`--surge-min-syn` 300, `--surge-min-udp` 250 per second) and 4x its usual level: a flood from many addresses |

UDP to ports 32768 and up (Linux's client port range) is treated as a reply
to this host's own traffic (DNS, NTP, QUIC answers) and not counted. For a
service on a high port (WireGuard on 51820, say), move that line with
`bouncer-xdp --udp-count-below PORT` (65536 counts every port). The
"usual" level for `TRAFFIC_SURGE` is the median of the first 30 seconds,
then an average of the quiet seconds, so a busy server's normal load
raises the bar and a long flood isn't learned as normal. It can't rise
past twice a half-hour average, so a flood that ramps up a little each
second is still seen; a day's real rise is slow enough to follow.
Alerts from rules counted over everyone (`TRAFFIC_SURGE`,
`HTTP_FLOOD_DISTRIBUTED`, `SSH_CREDENTIAL_STUFFING`) name no source: the
last packet's source would be one of many, often an innocent one. The
dashboard shows "many sources".

The `limits` map holds the kernel thresholds (index: SYN drop rate, UDP
alert rate, fast and slow scan ports); 0 keeps the default.

After upgrading, restart the bouncer to load the new XDP program:
`sudo systemctl restart xdp-engine-bouncer xdp-engine`. The new program is
swapped in place and blocks are kept ([enforcement](enforcement.md)). The
engine warns if the loaded program is older than itself.

## SSH and DNS behaviour rules

- `SSH_BRUTE_FORCE`: 8 failed logins from one source within an hour; a
  successful login from it resets the count, so a shared office address
  where people mistype passwords isn't flagged.
- `SSH_BRUTE_FORCE_SLOW`: 20 failed logins from one source within a day,
  for guessing kept under 8 an hour. Blocks for 6 hours.
- `SSH_BRUTE_FORCE_SUBNET`: 5 different addresses in one /24 (IPv6: /48)
  failing within an hour, each perhaps only once: a botnet spreading its
  guesses over a provider's range. Each of those addresses is blocked, and
  each new one from that /24 that fails during the rest of the hour; the
  /24 itself never is, because carrier NAT puts unrelated people behind
  one. A login from anywhere in it starts the count again. (Rule option
  `group_by: src_net` with `distinct: src_ip` and `alert_each: true`.)
- `SSH_ABANDONED_LOGINS`: 10 connections from one source within an hour
  that named an account and left without logging in. On a server that
  takes keys only, this is all password guessing at a real account
  leaves: sshd writes "Failed ..." for it only at `LogLevel VERBOSE`. A
  connection that names no account (a banner grab, a port check, a load
  balancer's health check) doesn't count.
- `SSH_PROBE`: probing before login, scored by the parser, 10 points
  within 10 minutes. Not SSH at all, such as an HTTP or TLS request to
  port 22 (5); SSH protocol 1 (5); no algorithm in common with the server
  (3); a connection held open without finishing a login (3); garbage
  after the handshake started (3); a connection that crashed sshd, as
  OpenSSH 9.8+ reports it (10). Banner grabs and health checks score
  nothing. The wording comes from OpenSSH's source, with the older forms
  of OpenSSH 7 and before.
- `SSH_BRUTE_FORCE_ACCOUNT`: 10 failed logins for one user from one source
  within an hour. Only a login *as that user* resets it, so an attacker
  with one valid account can't log into it between guesses at root to
  keep the count above at zero.
- `SSH_LOGIN_AFTER_FAILURES`: a successful login after 5 failures from
  the same source within 10 minutes (alert only: the guessing may have
  worked).
- `SSH_CREDENTIAL_STUFFING`: 10+ different sources failing on accounts
  that don't exist within 10 minutes (alert only).
- `RISK_CROSS_SERVICE`: see [risk across services](#risk-across-services).
- `DNS_TUNNEL` (needs `--dns-log`, a dnsmasq-style query log): 40+
  different names with a 20+ character label from one source under one
  registered domain per minute; `DNS_TUNNEL_SLOW`: 150+ in half an hour,
  for a tunnel that keeps under the first. Both alert only. Antivirus and
  spam-list lookups, which encode data in names on purpose, are in the
  rules' `ignore_domains`. DNS over HTTPS or TLS never reaches the query
  log, so it isn't seen.

### Who the parser blames

sshd writes `Failed METHOD for USER from IP port N ssh2[: INFO]`, and the
client chooses USER and, for key certificates and hostbased logins, part
of INFO (a certificate's ID, a client host name). Either could contain a
fake `from 192.0.2.1 port 1 ssh2`, so the parser takes care:

- password, none and keyboard-interactive write no INFO: the line must end
  at `ssh2`, and the last `from IP port N` is the client's;
- for methods with INFO, the user name must have no spaces, so the first
  `from IP` is the client's. A client that sends a spaced user name this
  way isn't counted from that line; its connection still is, when it
  leaves;
- a successful login names a real account, which has no spaces.

Tests feed the parser lines with forged addresses in every one of these
places (`tests/test_ssh_depth.cpp`).

### Counts across restarts

Rules with a window of an hour or more (and that aren't ratios or built
on forgeable packets) read the stored events of their window back at
start, so a restart or an upgrade doesn't reset a day of slow guessing.
The alerts these events would raise are not raised again. Events are kept
for 24 hours, which covers every shipped rule.

## Rule packs

Detection for more services (Postfix, Dovecot, Caddy, Traefik, Apache,
WordPress, Nextcloud, Gitea, Vaultwarden, Jellyfin, MySQL, PostgreSQL,
sudo) comes in [rule packs](packs.md): one file each with the log, the
parser and the rules, turned on with `sudo xdp-engine pack on NAME`. A
pack's event types start with its service (`mail_`, `app_`, `db_`,
`local_`); `local_` events (sudo) have a user and no address, and their
rules group by user and only alert. Rules can be turned off, simulated or
told to ignore some events from `engine-cli` ([tuning](tuning.md)).

## The break-in watch

Signs that an attack worked: a shell or tool started by the web server's
account, a miner, a webshell written under a web root (and the address
that then requests it), the web account connecting out to odd ports or
opening new ones, new SSH keys and cron jobs. `host_*` events from the
kernel's process events, inotify and `/proc/net/tcp`; the `HOST_*` rules
alert, block the address when there is one, and the playbooks' `kill`
step stops the process (enforce mode only, never root's). See
[the break-in watch](break-in.md).

## Blocklists and providers

Spamhaus DROP, FireHOL level 1 or your own lists, downloaded once a day,
are dropped in the kernel in enforce mode, minus private ranges and
anything allowlisted. The provider database (IPtoASN) says which network
each address belongs to; `SSH_BRUTE_FORCE_PROVIDER` catches guessing
spread over one provider. See [lists](lists.md).

## Risk across services

Every alert adds points to its address's risk score by severity: low 5,
medium 10, high 25, critical 50. The score halves every week. The engine
also remembers which services (SSH, web, DNS, network) raised alerts for
the address. When two or more did within two weeks, the address is going
after the host rather than one thing on it: `RISK_CROSS_SERVICE` blocks it
for a day (longer on a repeat, by the ladder), at most once a day.

Alerts that rest only on forgeable packets (port scans, floods) add
nothing, so a forged scan can't push an innocent address towards a block;
nor do rules over many sources, which name none. Scores are stored and
kept for 30 days, as are repeat offences for the escalation ladder
(before, 7 days). `engine-cli risk` lists the riskiest addresses, and
`engine-cli why ADDR` shows one's score.

`./build/engine --check-config` loads `rules.yaml`, `playbooks.yaml` and the
parsers without root, lists every problem (unknown type or `match_type`,
typos in keys, zero thresholds, duplicate names, bad regexes, a `block`
rule with no playbook block step, a playbook for a rule that doesn't
exist), and prints the block lengths each rule will get. The engine runs
the same checks at startup and refuses to start on an error.

## Event time and log positions

Rule windows count time from the log lines themselves (syslog, ISO 8601
or nginx timestamps), not from when the engine read them. A backlog read
in one burst is judged by when it happened, and `replay-cli` gives the
same alerts as the live engine did.

Each tailed file's device, inode and offset are saved under `--state-dir`
(default `./state`). After a restart the engine reads what was written
while it was down; if the file was rotated meanwhile, the rotated copy
(`file.1` or `file-DATE`) is found by inode and finished first.
`--auth-log journald` reads sshd from the systemd journal instead, with a
saved cursor; it's the default when neither `/var/log/secure` nor
`/var/log/auth.log` exists.
