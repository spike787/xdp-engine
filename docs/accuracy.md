# How accurate are the rules?

Two kinds of proof, both in the repository and both easy to rerun:

- **Rule samples** (`tests/rules/*.yaml`): for every rule, log lines it
  must catch and near-misses it must not. They run with the unit tests in
  CI, so a rule change that breaks one fails the build.
- **Public data** (`tools/accuracy.py`): thousands of known attack strings,
  and real web and SSH logs from public sources, replayed through the same
  parsers and rules the engine uses. This gives catch rates and
  false-alarm counts.

The numbers below are the current baseline. Some are low, and the
sections after the tables explain why. The web checks are deepened next
([roadmap](../ROADMAP.md), stage C), and this page will be updated with
the new numbers.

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
  and command injection.
- Real web traffic: [elastic/examples](https://github.com/elastic/examples)
  (Apache 2.0), an nginx and an Apache access log.
- Real SSH traffic: [loghub](https://github.com/logpai/loghub) `OpenSSH_2k.log`.

## Attack strings

Each string is sent as one request, from an address of its own, in a URL
parameter (`/item?id=...`, `/page?ref=...`, `/download?file=...`,
`/ping?host=...`). It is tried twice: as the whole value, and appended
to an ordinary value (`1`, `hello`, `127.0.0.1`), the way it would be
used against a real form.

"Blocked" means a rule whose playbook blocks fired. "Any finding" also
counts weaker signals that only raise an alert (the anomaly score).

| Kind | Strings | Blocked, as the whole value | Blocked, appended to a normal value | Blocked either way | Any finding either way |
|---|---|---|---|---|---|
| SQL injection | 1,366 | 767 (56%) | 1,187 (87%) | 1,194 (87%) | 1,262 (92%) |
| XSS | 2,180 | 1,390 (64%) | 1,386 (64%) | 1,390 (64%) | 1,626 (75%) |
| Path traversal, hand-written list | 140 | 119 (85%) | – | 119 (85%) | 138 (99%) |
| Path traversal, deep | 677 | 501 (74%) | – | 501 (74%) | 637 (94%) |
| Path traversal, exotic encodings | 652 | 652 (100%) | – | 652 (100%) | 652 (100%) |
| Path traversal, dotdotpwn fuzz | 21,144 | 4,598 (22%) | – | 4,598 (22%) | 20,760 (98%) |
| Command injection | 496 | 244 (49%) | 241 (49%) | 244 (49%) | 321 (65%) |

One string from one address is the hardest case. Several rules add up
evidence per address, so a real scanner that sends dozens of these is
usually blocked within its first few requests, even when no single
request is enough on its own.

### What is missed, and why

- **Pieces that are not attacks by themselves.** About 550 lines of the
  XSS lists are bare names (`onAbort`, `FSCommand`), and about 490 lines
  of the SQL lists are fragments like `' '` or `" or "" "`. They are
  building blocks for a fuzzer, and blocking them would block ordinary
  text. These make up most of the XSS and SQL misses.
- **JavaScript escapes** (`al\u0065rt(1)`, `top['al\x65rt'](1)`): they
  raise the anomaly score but are not decoded as XSS.
- **Encodings only old servers understood.** The dotdotpwn list is
  generated: every target file with every encoding trick. Most of it uses
  overlong UTF-8 (`..%c0%2f`) or IIS's `%u` form (`..%u2215`), which nginx
  and Apache on Linux don't decode, or literal text like `..0x2f`, which
  no server decodes. These raise the anomaly score (98% are noticed) but
  are not treated as traversal, so they alert without blocking.
- **Weak traversal signals in one request.** `C:/boot.ini` or
  `../.htaccess` alone score below the block threshold; a few of them
  from the same address are blocked.
- **Command injection the rules don't know.** PHP code (`;system('id')`),
  commands the list of known ones lacks (`;netstat -a;`), and commands
  split by escaped newlines (`\n/bin/ls -al\n`, alert only).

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
