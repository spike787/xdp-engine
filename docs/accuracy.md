# How accurate are the rules?

Two kinds of proof, both in the repository and both easy to rerun:

- **Rule samples** (`tests/rules/*.yaml`): for every rule, log lines it
  must catch and near-misses it must not. They run with the unit tests in
  CI, so a rule change that breaks one fails the build.
- **Public data** (`tools/accuracy.py`): thousands of known attack strings,
  and real web and SSH logs from public sources, replayed through the same
  parsers and rules the engine uses. This gives catch rates and
  false-alarm counts.

The numbers below are current, with the first measurement (before the
web checks were deepened) next to them. Some are still low, and the
sections after the tables explain why.

## Rerunning it

```
make
python3 tools/accuracy.py
```

The first run downloads the data into `~/.cache/xdp-engine-accuracy`
(about 20 MB; `--data DIR` puts it elsewhere). Every real request that
would have been blocked is listed in `accuracy-review.md`, so false alarms
can be checked by eye.

Sources:

- Attack strings: [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
  (MIT), the "Intruder" lists for SQL injection, XSS, directory traversal
  and command injection, and the lists for template injection, XXE, NoSQL
  injection, open redirect and CRLF injection.
- Real web traffic: [elastic/examples](https://github.com/elastic/examples)
  (Apache 2.0), an nginx and an Apache access log.
- Real SSH traffic: [loghub](https://github.com/logpai/loghub) `OpenSSH_2k.log`.

## Attack strings

Each string is sent as one request, from an address of its own, in a URL
parameter (`/item?id=...`, `/page?ref=...`, `/download?file=...`,
`/ping?host=...`, `/hello?name=...`, `/import?xml=...`, `/login?next=...`,
`/lang?l=...`; NoSQL strings that start with `[` go after the parameter
name, `password[$ne]=x`). It is tried twice: as the whole value, and appended
to an ordinary value (`1`, `hello`, `127.0.0.1`), the way it would be
used against a real form.

"Blocked" means a rule whose playbook blocks fired. "Any finding" also
counts weaker signals that only raise an alert (the anomaly score).

| Kind | Strings | Blocked, as the whole value | Blocked, appended to a normal value | Blocked either way | Any finding either way | Blocked either way, first measurement |
|---|---|---|---|---|---|---|
| SQL injection | 1,366 | 1,006 (74%) | 1,253 (92%) | 1,259 (92%) | 1,268 (93%) | 87% |
| XSS | 2,180 | 1,490 (68%) | 1,477 (68%) | 1,490 (68%) | 1,659 (76%) | 64% |
| Path traversal, hand-written list | 140 | 122 (87%) | – | 122 (87%) | 138 (99%) | 85% |
| Path traversal, deep | 677 | 597 (88%) | – | 597 (88%) | 637 (94%) | 74% |
| Path traversal, exotic encodings | 652 | 652 (100%) | – | 652 (100%) | 652 (100%) | 100% |
| Path traversal, dotdotpwn fuzz | 21,144 | 9,608 (45%) | – | 9,608 (45%) | 20,760 (98%) | 22% |
| Command injection | 496 | 341 (69%) | 304 (61%) | 341 (69%) | 412 (83%) | 49% |
| Template injection | 107 | 94 (88%) | 94 (88%) | 94 (88%) | 106 (99%) | not checked |
| XXE (in a parameter) | 102 | 82 (80%) | – | 82 (80%) | 83 (81%) | not checked |
| NoSQL injection | 26 | 22 (85%) | 20 (77%) | 22 (85%) | 23 (88%) | not checked |
| Open redirect | 234 | 174 (74%) | – | 174 (74%) | 204 (87%) | not checked |
| CRLF injection | 17 | 16 (94%) | – | 16 (94%) | 17 (100%) | not checked |

One string from one address is the hardest case. Several rules add up
evidence per address, so a real scanner that sends dozens of these is
usually blocked within its first few requests, even when no single
request is enough on its own.

### What changed

- **SQL injection and XSS:** checks for what libinjection misses (time
  delays, `xp_cmdshell`, `into outfile`; `on...=` handlers, calls after a
  closing quote, JavaScript escapes).
- **Traversal:** look-alike slashes and dots (`∕`, `／`, `．`), stray bytes
  used as separators (`..%c0/`), and the Core Rule Set's list of
  operating-system files.
- **Command injection:** the Core Rule Set's list of about 400 commands,
  and commands by path (`/bin/sh`).
- **New kinds:** template injection, XXE, NoSQL injection, PHP code,
  serialized objects, open redirect, CRLF injection and request smuggling,
  requests for files that should never be served, and paths of known
  exploits ([detection](detection.md#http-detection)).
- **Cookies, headers and bodies** are now checked with the inline check.
  This table sends everything in the URL, so it doesn't show that.

### What is missed, and why

- **Pieces that are not attacks by themselves.** About 550 lines of the
  XSS lists are bare names (`onAbort`, `FSCommand`), and about 490 lines
  of the SQL lists are fragments like `' '` or `" or "" "`. They are
  building blocks for a fuzzer, and blocking them would block ordinary
  text. These make up most of the XSS and SQL misses.
- **Encodings only old servers understood.** The dotdotpwn list is
  generated: every target file with every encoding trick. Much of it uses
  IIS's `%u` form or literal text like `..0x2f`, which no current server
  decodes. These raise the anomaly score (98% are noticed) but are not
  treated as traversal, so they alert without blocking.
- **Weak traversal signals in one request.** `C:/boot.ini` or
  `../.htaccess` alone score below the block threshold; a few of them
  from the same address are blocked.
- **Command injection written as text.** Commands split by escaped
  newlines written out (`\n/bin/ls -al\n`), `+` used for spaces, and
  commands hidden in Base64 pieces.
- **XXE without an entity**: XPath and CDATA strings in the XXE list are
  other attacks, or harmless on their own.
- **Plain offsite redirects** (`?next=https://other.example`) are not
  counted, by choice: single sign-on and payment pages send these all
  day. Redirects that use a trick to look local are.

### False alarms found while deepening

Each new check was run against the real logs below before it was kept.
Two would have blocked ordinary visitors and were changed:

- An exploit path list that included `/administrator/` (Joomla's normal
  admin page). Paths are now kept only when specific to the exploit.
- Googlebot fetching `/config.xml` twice. Files that aren't dot-files now
  count only when the server answered 4xx/5xx, so a page that exists is
  never held against the visitor.

The real-services test also caught `/files?path=/var/www/uploads/a.png`
counting as traversal, because the operating-system file list includes
`var/www`. A path named outright now counts only when it ends at a listed
file.

## Real web traffic (false alarms)

| Log | Requests | Addresses | Addresses blocked | Alerts |
|---|---|---|---|---|
| nginx | 51,462 | 2,660 | 0 | none |
| Apache | 10,000 | 1,753 | 1 | HTTP_ANOMALY 3, HTTP_RECON 1 |

The one block was the MJ12bot SEO crawler: within a minute it asked for
ten pages that didn't exist, some built from broken links
(`/misc/nmh//%22file://$file/%22`). That is what HTTP_RECON looks for, so
it is arguably a false alarm, and a harmless one (5 minutes).

These logs are old and contain few attacks, so they measure false alarms,
not catch rates.

## Real SSH traffic

From loghub's `OpenSSH_2k.log`:

- 24 addresses failed to log in, 521 attempts in all.
- 6 addresses were blocked. Those 6 made 473 of the attempts (91%).
- Every address with 8 or more attempts was blocked. The rest made at
  most 7 each, under the threshold of 8 in an hour.
- The one successful login was not blocked.
- The new slow, subnet, probe and abandoned-login rules blocked nobody
  else here. The slow rule fired only on addresses the hourly rule had
  already blocked. This log is 2,000 lines from one server in 2015, so it
  holds no probes in today's sshd wording and no subnet-wide guessing.
  Those rules are tested with samples instead (`tests/rules/ssh_depth.yaml`).

### sshd log lines, against fail2ban

fail2ban's test file for its sshd filter has 159 lines from many sshd
versions. Each is marked with whether fail2ban counts it against an
address, and which one. The parser gives the same verdict on 81. The
differences:

| | lines | why |
|---|---|---|
| fail2ban counts, we don't | 20 | Other systems and old formats: macOS and Solaris PAM messages, SSH protocol 1, RFC 5424 syslog |
| | 15 | Counted on another line: "Invalid user" and "not allowed because ..." are followed by a "Failed" line or a close, which is what's counted, so one attempt counts once |
| | 14 | Disconnect reasons ("Received disconnect ... Auth fail", "Too many authentication failures"): the close that follows is counted, or the line has no address |
| | 11 | fail2ban's `ddos` and `aggressive` modes: banner grabs, plain closes and resets. These are left out on purpose, because health checks and monitoring look exactly like that |
| | 7 | The line has no address; fail2ban joins it to an earlier one |
| | 5 | Other: a "Failed" line with no port (very old), `maximum authentication attempts` (each attempt is already counted), and three fragments with no address |
| we count, fail2ban doesn't | 5 | "Failed publickey" lines (fail2ban only counts them if no login follows; here a login resets the count) and one abandoned login in a sequence that ended in a login |
| both count, different address | 1 | A password failure with `from 10.10.1.2 port 55555 ssh2` after the real `ssh2`. fail2ban expects the first address. sshd writes nothing after `ssh2` for a password, so the last address is the client's and the first is text it chose as its user name |

`python3 tools/accuracy.py` reruns this and lists every difference in the
review file.

## Rule samples

`tests/rules/*.yaml` holds the samples. Each rule has cases it must fire
on and near-misses it must not, for example:

```yaml
- rule: SSH_BRUTE_FORCE
  parser: ssh-auth
  fires:
    - name: eight failed passwords in a minute
      ip: 203.0.113.9
      repeat: 8
      line: "{iso} h sshd[1]: Failed password for root from 203.0.113.9 port {port} ssh2"
  quiet:
    - name: seven failed passwords
      ip: 203.0.113.9
      repeat: 7
      line: "{iso} h sshd[1]: Failed password for root from 203.0.113.9 port {port} ssh2"
```

The test (`tests/test_rule_samples.cpp`) runs every case through the
parser, the web classifier and the rule engine, and fails if:

- a "fires" case doesn't raise its rule for that address;
- a "quiet" case does;
- a sample line doesn't parse, or produces no event (so a quiet case
  can't pass just because its lines were thrown away);
- a rule has no samples of either kind, including a newly added rule.

Rules fed by the kernel (port scans, floods) take `events:` instead of
log lines. The format is described at the top of the test file.

## Rule packs

CrowdSec keeps test logs for its own parsers of the same services (the
[hub](https://github.com/crowdsecurity/hub), MIT): real lines from many
versions. Each [pack](packs.md) reads them through its parser and rules.

| Pack | Test log | Lines | Read | Alerts |
|---|---|---|---|---|
| caddy | caddy-logs | 11 | 10 | - |
| traefik | traefik_clf | 16 | 15 | HTTP_SENSITIVE_FILE |
| traefik | traefik_json | 10 | 6 | HTTP_SENSITIVE_FILE |
| apache | apache2-logs | 9 | 7 | - |
| wordpress | http-bf-wordpress-bf | 9 | 9 | WP_LOGIN_GUESSING |
| wordpress | http-wordpress-scan | 8 | 8 | - (8 plugin files; the rule wants 10) |
| wordpress | http-wordpress_user-enum | 12 | 12 | WP_AUTHOR_SCAN, HTTP_EXPLOIT_PROBE |
| postfix | postfix-logs, -sasl-bf, -relay, -non-smtp, -spam | 21 | 16 | - |
| dovecot | dovecot-logs, -slow-bf, -time-based-bf, -spam | 35 | 20 | - |
| nextcloud | nextcloud-logs, nextcloud-bf | 24 | 16 | NEXTCLOUD_LOGIN_GUESSING, NEXTCLOUD_THROTTLED |
| gitea | gitea-logs, gitea-bf | 67 | 67 | GITEA_LOGIN_GUESSING |
| vaultwarden | vaultwarden-logs, vaultwarden-bf | 60 | 60 | VAULTWARDEN_LOGIN_GUESSING, VAULTWARDEN_ADMIN_GUESSING |
| jellyfin | jellyfin-logs, -bf, -syslog-logs, -syslog-bf | 18 | 15 | JELLYFIN_LOGIN_GUESSING |
| mysql | mysql-logs, -bf, mariadb-logs, -bf | 26 | 26 | MYSQL_LOGIN_GUESSING |
| sudo | pam-logs | 2 | 1 | - |

The lines not read are left out on purpose:

- **Other kinds of line.** Caddy's debug lines and Traefik's own messages;
  Apache's error log; successful Jellyfin logins; Nextcloud's
  trusted-domain errors; a `pam_tally2` line.
- **Counted once, not twice.** Dovecot's `auth-worker` lines
  (`pam(user,address): Password mismatch`) are written beside the login
  process's `Disconnected (auth failed, ...)` line for the same attempt,
  and only with `auth_verbose`. The pack counts the login line.
- **Not an attack by the client.** Postfix's `Connection lost to
  authentication server` (Postfix's own trouble), RBL and HELO rejects.
- **Not one address.** A Traefik line whose client is
  `192.168.1.100,10.0.0.50`.

The brute-force samples that raise nothing are below the pack's threshold
(Postfix's has 3 failures, Dovecot's 4; the rules want 5). Three gaps these
logs showed were fixed: Dovecot lines without `method=`, Vaultwarden's
e-mailed two-factor tokens, and nginx lines that arrive through syslog.
