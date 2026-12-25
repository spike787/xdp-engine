# Building xdp-engine

How a fail2ban-style blocker turned into a small host intrusion
prevention system, what was hard, and what the numbers say.

## The problem

A server on the internet is guessed at over SSH within minutes of going
up, and its web server is probed for the same few hundred known holes
all day. The usual answer is fail2ban: read the logs, find an address
that failed too often, add a firewall rule. It works, but:

- it is slow: a Python process reading logs on a timer, then running
  `iptables` per ban, half a second or more after the attack;
- iptables gets slower with every rule: with 10,000 addresses blocked
  each dropped packet costs about 29 µs;
- it only knows what a log line says, after the app has already answered;
- it can lock you out: one mistyped password too many from your own
  address and you're blocked from your own server.

The aim was something that blocks in under a millisecond, drops packets
before the network stack sees them, refuses a web attack before it
reaches the app, and is hard to turn against its own owner.

## The design

Four programs, sharing only a database of decisions:

- **bouncer-xdp** loads an XDP program on the interface (in the driver,
  with native XDP) and pins its maps. The program drops packets from blocked addresses (a
  longest-prefix-match trie, so ranges cost the same as single
  addresses), counts packets, and watches for scans, sweeps and floods.
  It does the parsing only; everything else is in a second function.
- **engine** reads the logs (sshd, nginx, DNS, journald) and the
  kernel's events, runs YAML rules (thresholds, sequences, scores) and
  playbooks (enrich, block, notify, kill, record), and writes each block
  straight into the XDP program's map.
- **local-api** serves the decisions to bouncers (on this host or
  others, over TLS), the dashboard, and Prometheus metrics.
- **bouncer-nft** does the bouncer's job with nftables, for kernels or
  cards where XDP isn't an option.

Splitting them means the part that runs as root for a moment (loading
XDP) is small, the part that parses untrusted input (the engine) has
no capabilities to speak of, and a crashed engine leaves the blocks in
force. The decisions in the database are the record; the kernel map is
a cache the bouncer reconciles every two seconds.

## What was hard

**The BPF verifier.** The kernel walks every path through an XDP program
before it loads it, and gives up after a million steps. IPv6 extension
headers are the problem: up to eight of them, each one of three kinds,
make thousands of paths, and every check after the parsing was walked
once per path. Adding port blocks and a port filter pushed Linux 7.3 over
the limit while 7.0 was fine, and CI only tested up to 7.0. The fix:
the main program only parses and hands a summary through a per-CPU slot
to a second, global function, which the verifier checks once. 7.3 went
from over 1,000,000 steps to 346,000, at a cost of about 7 ns a packet.
CI now boots eight kernels (5.10, refused with an explanation, to 7.3)
and prints the step count, so the next close call shows up early.

**Not being turned against its owner.** A packet's source address can be
forged, so anything seen only in packets (scans, sweeps, floods) alerts
and never blocks, and can't fill the database. Log lines can be forged
too where a local user can write to the log, so journald is preferred.
The host's own addresses, gateways, resolvers and anyone who logged in
over SSH in the last day are never blocked automatically; each rule and
each /24 has a cap; and `mode enforce trial` blocks for ten minutes and
undoes itself unless confirmed.

**Speed, end to end.** The first version read logs every 200 ms and let
the bouncer apply blocks on its next poll: about 1.5 s from attack to
drop. Reading with inotify, and writing the block into the kernel map
directly, brought it to under a millisecond. Open connections of a
blocked address are reset at once, by a small helper that keeps only
`CAP_NET_ADMIN`.

**Seeing inside web requests.** An access log says nothing about cookies,
headers or bodies, and is written after the app answered. With one line
in nginx (`auth_request`), nginx asks the engine about each request over
a Unix socket and gets an answer in about 25 µs; bodies come through
nginx's mirror. On Fedora, SELinux refused both the socket write and the
connection, so requests passed unchecked; the engine now labels its
socket and the installer loads a one-rule policy.

**Knowing an attack worked.** Most tools stop at "someone tried". The
break-in watch uses the kernel's process events, inotify and
`/proc/net/tcp`: a shell started under the web server, a webshell
written into the web root, a miner, a reverse shell, a new SSH key, the
web account reaching root or running a program from memory, an unsigned
kernel module. Desktop noise was the trap: another tool tried in the
comparison flagged KWin and Firefox for running code from memory, so
those checks look only at the web server's accounts. Testing on a laptop
also caught `sudo -u nginx ...` passing through "real nginx, effective
root" for a moment, which now no longer counts.

## The numbers

- 0.7 ms from the 8th failed SSH login to dropped packets on GitHub's
  runner; fail2ban 455 ms, CrowdSec 8.7 s with its defaults, reaction
  3.9 ms, fail2ban-rs 153 ms.
- 34–41 ns per dropped packet in the XDP program; 2.7 million packets a
  second dropped on one laptop core with 10,000 addresses blocked,
  against 0.6 million for nftables and 0.03 million for iptables.
- 0.31 s of CPU for a 100,000-line SSH log (fail2ban 14 s, CrowdSec 43
  s), 49 MB of memory.
- Of PayloadsAllTheThings' attack strings, 92% of SQL injection blocked,
  88% of template injection, 94% of CRLF; no address of 2,660 blocked
  in a real nginx log; XSS (68%) and command injection (69%) are the
  weak spots, written down with the reasons.

All on virtual links: the drop rates on a physical card with native XDP
are still to be measured.

## How it is tested

486 unit tests, also under AddressSanitizer, UBSan and ThreadSanitizer;
three fuzzers; every rule with log lines it must fire on and near-misses
it must not; 120 packet tests run inside seven kernels; end-to-end runs
with real nginx and sshd on a virtual network; the packages installed,
reinstalled, removed and purged on seven distributions; the Grafana dashboard checked
against live Prometheus and Grafana; and the comparison with fail2ban,
reaction and CrowdSec rerun on GitHub's machines.

## What it doesn't do

It protects one host at a time: there is no shared blocklist between
users (CrowdSec's strength) and no console beyond Prometheus and
Grafana. It sees what logs and nginx show, not TLS traffic elsewhere.
Kernel-only signals alert rather than block, on purpose. And a month on
a public server, with weekly reports, is the next real test.
