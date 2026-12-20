# Enforcement: bouncers and privileges

Detection and enforcement are separate processes. `engine` decides what to
block; a **bouncer** polls `local-api`'s `GET /decisions` and enforces the
list, the same split CrowdSec uses (see
[ADR-0001](adr/0001-architecture.md)). With `bouncer-xdp`, the engine on
the same host also writes each block into the kernel itself as soon as it
has recorded it, so nothing waits for the poll
([ADR-0017](adr/0017-engine-writes-blocks.md)). There are two bouncers. Run one per
host:

| | `bouncer-xdp` | `bouncer-nft` |
|---|---|---|
| Where it drops | In the network driver, before the kernel's network stack | netfilter `input` hook |
| Needs | XDP support, kernel 5.12+ | `nf_tables` and `nft` |
| Also runs | the kernel detectors (scans, sweeps, floods) | nothing else |
| IPv4 / IPv6 / ranges | yes / yes / yes | yes / yes / yes |
| Service | `xdp-engine-bouncer` | `xdp-engine-nft` |

The engine runs on top of `bouncer-xdp`'s maps and won't start without
them. A host running only `bouncer-nft` enforces decisions made elsewhere:
an engine on another host writing to a shared Local API (see the
[multi-host lab](multihost-lab.md)), or blocks added by hand.

Both accept addresses and ranges of either family: `203.0.113.9`,
`198.51.100.0/24`, `2001:db8::7`, `2001:db8:bad::/48`
([ADR-0014](adr/0014-ipv6-and-ranges.md)).

## bouncer-xdp

`bouncer-xdp` is the only program that loads `xdp_prog.bpf.c` and attaches
it ([ADR-0002](adr/0002-bouncer-xdp-separation.md)). It polls `/decisions`
and keeps the kernel's `blocked_ips` trie in step, writing each entry's
expiry with it. Entries the engine has already written are left as they
are. About once a minute it re-reads the whole trie, so anything there
that Local API no longer lists is released. It publishes its
`--min-prefix4/6` in the `limits` map, and the engine writes no range
wider than that.

```bash
sudo ./build/bouncer-xdp wlp8s0
sudo ./build/bouncer-xdp wlp8s0 --lapi-url http://127.0.0.1:8088 --lapi-token your-secret --poll-interval 2
sudo ./build/bouncer-xdp wlp8s0 --user xdp-engine-bouncer
```

`sudo bouncer-xdp check` says whether this kernel can run the XDP program:
it tries each BPF feature the program uses, then loads the program and
unloads it. On a kernel that is too old (before 5.12, unless the vendor
backported BPF atomics), it names what is missing, and `bouncer-nft` is
the way to go. bouncer-xdp runs the same check before loading. The
program is built into `bouncer-xdp`; `XDP_ENGINE_BPF_OBJECT=FILE` loads a
different build of it instead, for development.

It pins every map and the XDP link under `/sys/fs/bpf/xdp_engine/`, so
**restarting it doesn't stop enforcement**: on start it finds the pins and
resumes. It refuses to resume an attachment on a different interface (a
leftover from a demo on `lo`, say) and tells you how to clear it. On its
first poll after resuming it also releases entries that Local API no
longer lists.

Expiry doesn't depend on Local API being up: on every poll, reachable or
not, it removes entries whose time has passed, and the XDP program itself
lets an expired entry's traffic through.

The SYN, UDP, port-probe and ping-sweep detectors keep per-source state in
kernel maps that are allocated in full when the program loads, about 370
bytes per tracked source. By default each tracks up to about 1% of the
machine's memory worth of sources (a power of two from 16,384 to 262,144;
262,144 is about 98 MB). `--state-entries N` sets it (1,024 to
4,194,304); for the service, put it in `BOUNCER_ARGS` in
`/etc/xdp-engine/xdp-engine.env`. When a tracker is full, the source seen
longest ago is forgotten. The block and allow lists only take memory for
what is in them (up to 262,144 and 65,536 entries); a block that doesn't
fit fails and shows as `failed` on the dashboard.

Stopping the bouncer, or a crash, leaves the program attached and the
block list in force. On start it loads the program again and swaps it
into the pinned link in one step (`bpf_link_update`), so there is never a
moment with no program. Pinned maps the new program can use as they are
are kept; a map whose size or layout changed (an upgrade, a new
`--state-entries`) is created new and its entries copied across. The
start-up line says which: "replaced the program on IFACE in place; kept
N maps, rebuilt M". Restarting the bouncer is how an upgrade takes
effect, with no gap in blocking even if Local API is down then.

To detach and remove the pins:

```bash
sudo ./build/bouncer-xdp cleanup wlp8s0
```

## bouncer-nft

`bouncer-nft` does the same job with nftables, for hosts without XDP
([ADR-0004](adr/0004-nftables-bouncer.md)). On such a host, run the engine
with `--no-xdp`: it then needs no kernel maps, keeps the allowlist itself
(blocks overlapping it are still refused), and detects from logs only;
the packet-level detectors (port scans, ICMP sweeps, SYN and UDP floods)
are off, and the banner says so. As services: put `--no-xdp` in
`ENGINE_ARGS` and start `xdp-engine-nft` instead of `xdp-engine-bouncer`:

```bash
sudo systemctl enable --now xdp-engine-api xdp-engine-nft xdp-engine
```

```bash
sudo ./build/bouncer-nft
sudo ./build/bouncer-nft --iface wlp8s0
sudo ./build/bouncer-nft --user xdp-engine-bouncer
```

It owns `table inet xdp_engine`: two range-capable sets, `blocked_ips`
(IPv4) and `blocked_ips6` (IPv6), and an `input` rule dropping each. An
address inside a range that is also blocked is left out of the set, since
nftables refuses overlapping entries and the range already covers it.

Every poll it re-reads the whole table, so the kernel, not its memory, is
the record of what's enforced. If something flushes nftables (`nft flush
ruleset`, a firewall reload), deletes one of its rules or removes an
entry, the next poll puts it back. A table left by an older version
(sets without range support) is rebuilt on start.

It runs `nft` directly from a fixed path (`/usr/sbin/nft`, `/sbin/nft`,
`/usr/bin/nft` or `/bin/nft`, found at start), with no shell and an empty
environment. Stopping it leaves the table and its blocks (each with its
own timeout) in place. To remove the table:

```bash
sudo ./build/bouncer-nft cleanup
```

## Shared options

| Option | Environment | Meaning |
|---|---|---|
| `--lapi-url URL` | `LOCAL_API_URL` | Local API address (default `http://127.0.0.1:8088`) |
| `--lapi-token TOKEN` | `LOCAL_API_BOUNCER_TOKEN`, else `LOCAL_API_TOKEN` | bearer token |
| `--poll-interval SEC` | | whole seconds between polls, 1 to 3600 (default 2). Each wait varies by up to 10% so bouncers don't all poll at once; the connection to Local API is kept open between polls |
| `--lapi-ca-cert FILE` | `LAPI_CA_CERT` | CA for a TLS Local API |
| `--lapi-client-cert FILE`, `--lapi-client-key FILE` | `LAPI_CLIENT_CERT`, `LAPI_CLIENT_KEY` | client certificate for mTLS |
| `--lapi-insecure-skip-verify` | `LAPI_TLS_INSECURE_SKIP_VERIFY=1` | don't check the server certificate (lab only) |
| `--user NAME` | | switch to this user after setup |
| `--state-entries N` | | bouncer-xdp only: sources each XDP detector tracks (see above) |
| `--udp-count-below PORT` | | bouncer-xdp only: UDP scan and flood detection count ports below this (default 32768; 65536 = all); the port filter's UDP line too |
| `--filter FILE` | | bouncer-xdp only: the port filter's settings (default `/etc/xdp-engine/filter.yaml`; missing = off), read again when the file changes ([port filter](port-blocks-and-filter.md#the-port-filter)). `bouncer-xdp check-filter [FILE]` checks a file against what listens here; `suggest-filter` prints a starting one |
| `--lists-interval SEC` | | how often to ask Local API for the engine's blocklists (`/lists`), 5 to 3600 (default 60); an unchanged answer costs a 304 ([lists](lists.md)) |
| `--min-prefix4 N` / `--min-prefix6 N` | | refuse decisions wider than /N (defaults 16 and 32), so a bad decision can't cut the host off |

See [Local API](local-api.md#tls-and-mtls-adr-0012) for the server side
of TLS.

If Local API is unreachable, both bouncers keep the current blocks ("fail
static"): they neither drop them all nor block everyone.

## Open connections

A block stops new packets, but connections the address already had would
only stall until they time out, and resume if the block lapsed. So when
the engine blocks an address or range, it also resets every TCP
connection this host has with it, the way `ss -K` does: the local program
(sshd, nginx) gets ECONNABORTED and the peer a reset. Listening sockets
and TIME_WAIT are left alone. The engine log says how many:

```
[BLOCK] reset 1 open connection(s) with 203.0.113.9
```

It needs a kernel built with `CONFIG_INET_DIAG_DESTROY`, as most
distribution kernels are (`grep DIAG_DESTROY /boot/config-$(uname -r)`). Without it the engine says so once; blocks work
as before. It covers blocks the engine makes on this host; a block that
reaches a host only through Local API (an engine elsewhere) doesn't reset
connections there.

## Privileges

Installed with `install.sh`, each program runs as its own user
([ADR-0015](adr/0015-service-user.md)): the engine as `xdp-engine`,
local-api as `xdp-engine-api`, the bouncers as `xdp-engine-bouncer`. A program given `--user` does its
privileged setup as root, then switches user permanently, keeps only the
capabilities below, and sets `NO_NEW_PRIVS`. Every program, with or
without `--user`, then installs a seccomp filter that refuses system calls
it never needs (mount, ptrace, namespaces, modules, the clock and others;
[threat model](THREAT_MODEL.md)).

| Program | Root for | Keeps afterwards |
|---|---|---|
| `local-api` | nothing; started as `xdp-engine-api` | nothing |
| `bouncer-xdp` | loading and attaching XDP, pinning | nothing |
| `bouncer-nft` | nothing beyond switching user | `CAP_NET_ADMIN`, passed to the `nft` it runs |
| `engine` | opening the pinned maps, creating the control socket, handing its database to the user | nothing, or `CAP_DAC_READ_SEARCH` if a log is root-only |
| `engine-reset` (the engine's helper) | forked by the engine before it switches user | `CAP_NET_ADMIN`, to reset blocked addresses' open connections |
| `cleanup` subcommands | detaching, unpinning, removing the table | run as root, once |

Without `--user` (running from a source checkout with `sudo`, as the demo
scripts do), each program still drops every capability it doesn't need but
stays uid 0.

### Services

```bash
make
sudo ./install.sh
sudo nano /etc/xdp-engine/xdp-engine.env
sudo systemctl enable --now xdp-engine-api xdp-engine-bouncer xdp-engine
```

| Path | Contents | Owner |
|---|---|---|
| `/opt/xdp-engine/` | programs, and `config/` (rules, playbooks, parsers) copied from the source folder | root, read-only to others |
| `/var/lib/xdp-engine/` | `engine.db`, read positions (`state/`), `exports/` | `xdp-engine`, readable by group `xdp-engine-data` |
| `/etc/xdp-engine/xdp-engine.env` | `IFACE`, `LOCAL_API_TOKEN`, `LOCAL_API_BOUNCER_TOKEN`, `LOCAL_API_URL`, `LOCAL_API_PORT`, `ENGINE_ARGS`, `BOUNCER_ARGS` | root, readable by group `xdp-engine` |
| `/etc/systemd/system/xdp-engine*.service` | the units, from `deploy/systemd/` | root |

`install.sh` builds as the user who ran `sudo`, never as root. It writes
the settings file only once, with random tokens, and adds you to the
`xdp-engine` and `xdp-engine-data` groups: after logging out and back in,
`engine-cli` works without `sudo`. Running it again upgrades programs and units and keeps
settings and data. It installs `config/` from the source folder each
time, so make detection changes there and re-run it.

By default the engine only alerts. To block, add `--enforce` to
`ENGINE_ARGS` and restart. To use nftables instead of XDP, enable
`xdp-engine-nft` in place of `xdp-engine-bouncer` (the two units conflict,
so starting one stops the other). The engine needs `xdp-engine-bouncer`,
so on an nftables-only host run just Local API and `xdp-engine-nft`.

Each unit limits its capability bounding set to what its setup needs and
mounts the file system read-only apart from its own data.
`journalctl -u xdp-engine -u xdp-engine-bouncer -u xdp-engine-api` shows
all three.

---

See also: [Local API](local-api.md) for the `/decisions` feed, and the
[running by hand](running.md).
