# Benchmarks

All numbers here come from `tools/bench.sh` on a veth pair: no physical
network card. It was run on two machines:

- **a laptop:** Intel Core i7-13650HX, Fedora 44, Linux 7.3, on mains
  power;
- **a virtual machine:** 2 cores, Intel Xeon at 2.1 GHz, Linux 6.18.

The laptop's numbers come first: they're real hardware, and its receive
core was saturated in every run, so the cost per packet is simply 1 s
divided by what it handled. To run it yourself:

```bash
make && make xdp-prog-test
sudo tools/bench.sh 10 20
```

The two arguments are seconds per drop-cost run and the number of
block-latency runs. It needs 2 or more cores, `nft` and
`iptables-legacy`, and refuses to run while the installed services have
an XDP program attached.

The README's charts are drawn from these tables: after changing a number
here, change it in `tools/charts.py` and run that.

## The XDP program alone

The kernel runs the program a million times on one packet
(`BPF_PROG_TEST_RUN`) and reports the average. No driver is involved.

Laptop (i7-13650HX, Linux 7.3):

| Packet | Program time |
|---|---|
| TCP from an unblocked source (passed) | 32 ns |
| TCP SYN from an unblocked source (SYN rate and scan state checked and updated) | 60 ns |
| From a blocked source, 1 entry (dropped) | 34 ns |
| From a blocked source, 10,000 entries (dropped) | 41 ns |
| From a blocked IPv6 /64, 10,000 entries (dropped) | 36 ns |

These are with the port blocks and the port filter in the program. Before
them it was 24, 53, 27, 35 and 33 ns: the program now hands what it
parsed to a second function through a per-CPU slot (so the verifier on
Linux 7.3 stays well under its limit), which costs about 7 ns a packet.
The virtual machine's numbers below are from before.

Virtual machine:

| Packet | Program time |
|---|---|
| TCP from an unblocked source (passed) | 42 ns |
| TCP SYN from an unblocked source (SYN rate and scan state checked and updated) | 66 ns |
| From a blocked source, 1 entry (dropped) | 47 ns |
| From a blocked source, 10,000 entries (dropped) | 59 ns |
| From a blocked IPv6 /64, 10,000 entries (dropped) | 49 ns |

A block list of 10,000 entries adds about 10 ns: the lookup is a
longest-prefix-match trie, not a list.

## Drop cost by filter and block-list size

One source floods 64-byte TCP SYNs (valid checksums) at the host. That
source is on a block list of 1 or 10,000 addresses. Four setups enforce it:

- iptables (legacy, one rule per address in the `raw` table, which is the
  classic setup);
- `bouncer-nft` (an nftables interval set);
- `bouncer-xdp`;
- no filter at all, where the stack answers each SYN with a reset.

Receiving runs in its own kernel thread on its own core, so that core's
busy time divided by the packets it handled is the cost per packet.

Laptop:

| Filter | Packets handled per second | Receive core busy | Cost per packet | Packets per second one core could drop |
|---|---|---|---|---|
| No filter (the stack answers each SYN) | 0.67 M | 100% | 1493 ns | 0.7 M |
| iptables, 1 rule | 2.81 M | 100% | 356 ns | 2.8 M |
| nftables (bouncer-nft), 1 address | 0.69 M | 100% | 1459 ns | 0.7 M |
| XDP (bouncer-xdp), 1 address | 2.76 M | 100% | 362 ns | 2.8 M |
| iptables, 10,000 rules | 0.03 M | 100% | 29,411 ns | 0.03 M |
| nftables (bouncer-nft), 10,000 addresses | 0.61 M | 100% | 1638 ns | 0.6 M |
| XDP (bouncer-xdp), 10,000 addresses | 2.70 M | 100% | 370 ns | 2.7 M |

Virtual machine:

| Filter | Packets handled per second | Receive core busy | Cost per packet | Packets per second one core could drop |
|---|---|---|---|---|
| No filter (the stack answers each SYN) | 0.73 M | 99% | 1364 ns | 0.7 M |
| iptables, 1 rule | 1.22 M | 88% | 638 ns | 1.6 M |
| nftables (bouncer-nft), 1 address | 1.32 M | 95% | 717 ns | 1.4 M |
| XDP (bouncer-xdp), 1 address | 0.98 M | 78% | 784 ns | 1.3 M |
| iptables, 10,000 rules | 0.02 M | 100% | 45,123 ns | 0.02 M |
| nftables (bouncer-nft), 10,000 addresses | 0.83 M | 83% | 998 ns | 1.0 M |
| XDP (bouncer-xdp), 10,000 addresses | 1.10 M | 83% | 721 ns | 1.4 M |

How to read it:

- **Scaling is the clear result.** At 10,000 blocked addresses, iptables
  checks its rules one by one and drops 20,000–30,000 packets a second
  on a core. nftables slows by 15–40%. XDP doesn't slow at all.
- **On the laptop, bouncer-nft costs about what no filter does.** Its
  chain is on the `input` hook, which comes after connection tracking
  and routing. Fedora loads connection tracking (firewalld), so each
  packet is tracked and routed before it's dropped. The iptables rules
  here are in the `raw` table, which runs before connection tracking.
  The virtual machine had no connection tracking loaded, so there the
  two cost the same.
- **On a veth pair, XDP looks no cheaper than nftables for one entry.**
  That's a property of veth: every packet starts as a kernel socket
  buffer, and veth converts it before running XDP. Most of the ~750 ns is
  that conversion; the program itself is ~50 ns (table above). A card
  whose driver runs XDP natively hands the program the raw buffer before
  any socket buffer exists. That should make a drop far cheaper there,
  but it hasn't been measured here.
- Run-to-run differences are about 10%.

## Block latency

The test writes 8 failed SSH logins to the log the engine reads, then
times two things:

- when the attacker's next TCP connection fails. The attacker does
  nothing but try to connect, about every 0.3 ms, so this is timed to
  about 0.3 ms;
- when the block decision was recorded, from its timestamp in the
  database (whole milliseconds).

It uses the engine, local-api and `bouncer-xdp`, over 20 runs, each
starting at a random moment. `sudo tools/bench.sh 0 20` runs only this.

| From the 8th failed login to | Machine | Min | Median | Max |
|---|---|---|---|---|
| the block decision (engine) | laptop | under 1 ms | under 1 ms | under 1 ms |
| packets dropped | laptop | 0.5 ms | 0.8 ms | 1.0 ms |
| the block decision (engine) | virtual machine | under 1 ms | under 1 ms | under 1 ms |
| packets dropped | virtual machine | 0.1 ms | 0.7 ms | 1.1 ms |

Two things make it this fast:

- **The engine is woken by the kernel when the log changes** (inotify), so
  it reads a line as soon as it is written. It also re-reads every
  second in case a change was missed. The journal (`--auth-log
  journald`) was already read as entries arrive.
- **The engine writes the block into the kernel block list itself**,
  right after recording it ([ADR-0017](adr/0017-engine-writes-blocks.md)).
  `bouncer-xdp`'s poll is the fallback.

Before, each step waited for a timer:

| From the 8th failed login to packets dropped | Machine | Min | Median | Max |
|---|---|---|---|---|
| engine checks the log every 200 ms, writes the block itself | virtual machine | 14 ms | 82 ms | 185 ms |
| as above, and the bouncer applies blocks on its 2 s poll | laptop | 0.34 s | 1.65 s | 2.28 s |
| as above, and the bouncer applies blocks on its 2 s poll | virtual machine | 0.43 s | 1.00 s | 2.18 s |

## Against fail2ban, fail2ban-rs, reaction, CrowdSec and Inner Warden

`sudo tools/compare.py` runs the tools one after the other against the
same SSH attacks, on a virtual network like the tests above. Each tool
gets its own copy of its default settings, reads its own log file and
blocks with its own nftables table (`sudo tools/install_rivals.sh` puts
fail2ban-rs, reaction and Inner Warden in `/opt/xe-rivals`):

- **fail2ban:** the `sshd` jail (5 failures in 10 minutes), `backend =
  auto` (which picks inotify when pyinotify is installed), banning with
  `nftables-allports`.
- **fail2ban-rs:** a Rust rewrite of fail2ban; its default `sshd` jail (5
  in 10 minutes), nftables, all ports.
- **reaction:** the SSH filter from its README (3 failures in 6 hours),
  reading the log with `tail -F`, banning into an nftables set.
- **CrowdSec:** the `sshd` collection's parsers and scenarios, the nftables
  firewall bouncer with its default `update_frequency` of 10 s, and again
  with 1 s.
- **Inner Warden:** its sensor (auth log, `ssh_bruteforce`: 8 in 5
  minutes) and agent as installed, AI off: its automatic rule blocks SSH
  brute force through its nftables skill. Its sensor also starts its
  kernel sensors (eBPF, LSM) on the whole host, and their work counts in
  its numbers.
- **xdp-engine:** as installed: the engine, local-api and `bouncer-xdp`.

Two measurements:

1. **Time to block:** 10 failed SSH logins are written to the log at once
   (more than any of them needs); the time runs from that write to the
   attacker's first refused connection. 20 runs, each from a new address,
   at random moments.
2. **A heavy log:** 100,000 failed logins from 50,000 addresses, 2 each
   (below every tool's threshold, so nothing is blocked), then one
   attack. The time runs from the first line written until that attacker
   is blocked, so the tool has read everything; CPU time and peak memory
   are summed over all of the tool's processes.

On GitHub (the Compare workflow, December 2026; AMD EPYC 9V74, 4 cores,
Ubuntu 24.04, kernel 7.0; CrowdSec's current release from its own
repository):

| Time to block | Version | Min | Median | Max |
|---|---|---|---|---|
| xdp-engine | this tree | 0.4 ms | **0.7 ms** | 0.8 ms |
| reaction | 2.7.1 | 3.6 ms | 3.9 ms | 4.6 ms |
| fail2ban-rs | 1.5.5 | 21 ms | 153 ms | 233 ms |
| fail2ban | 1.0.2 (inotify) | 113 ms | 455 ms | 971 ms |
| CrowdSec, bouncer every 1 s | 1.8.3, bouncer 0.0.38 | 199 ms | 536 ms | 1.07 s |
| CrowdSec, bouncer every 10 s (default) | 1.8.3, bouncer 0.0.38 | 6.55 s | 8.68 s | 9.73 s |

| 100,000 lines, then one attack | Attacker blocked after | CPU time | Lines per CPU second | Peak memory |
|---|---|---|---|---|
| xdp-engine | **86 ms** | **0.31 s** | 322,581 | 49 MB |
| fail2ban-rs | 275 ms | 0.34 s | 294,118 | **16 MB** |
| reaction | 751 ms | 0.82 s | 121,951 | 48 MB |
| fail2ban | 13.07 s | 14.37 s | 6,959 | 111 MB |
| CrowdSec, bouncer every 1 s | 28.65 s | 43.25 s | 2,312 | 3,705 MB |
| CrowdSec, bouncer every 10 s | 29.63 s | 42.81 s | 2,336 | 3,875 MB |

On a laptop (Intel i7-13650HX, 20 cores, Fedora 44, kernel 7.3; 10 runs;
fail2ban and CrowdSec not installed there), with Inner Warden 0.17.26,
which GitHub's machine doesn't run because its kernel sensors would watch
the runner:

| Time to block | Min | Median | Max |
|---|---|---|---|
| xdp-engine | 0.3 ms | **0.5 ms** | 0.7 ms |
| reaction 2.7.1 | 2.1 ms | 2.9 ms | 6.7 ms |
| fail2ban-rs 1.5.5 | 16 ms | 112 ms | 223 ms |
| Inner Warden 0.17.26 | 731 ms | 1.24 s | 2.22 s |

| 100,000 lines, then one attack | Attacker blocked after | CPU time | Peak memory |
|---|---|---|---|
| xdp-engine | **69 ms** | 0.42 s | 53 MB |
| fail2ban-rs | 246 ms | **0.33 s** | **16 MB** |
| reaction | 460 ms | 0.50 s | 49 MB |
| Inner Warden | 153.23 s | 180.58 s | 615 MB |

Inner Warden does far more than read an auth log: every line becomes an
event for its knowledge graph and narratives, and its kernel sensors
report on the rest of the host meanwhile. That is what the heavy log
measures in its case. With its AI on (a local Ollama model), the block
was still made by its automatic rule; the AI spent its calls on what the
kernel sensors saw on the laptop's desktop.

**Inner Warden keeps kernel state after it stops,** as an installation
should: its LSM programs stay pinned under `/sys/fs/bpf/innerwarden` and
its blocks stay in the nftables table `inet innerwarden`. compare.py
removes both after measuring and won't run Inner Warden where they already
exist. Removing them by hand: `sudo nft delete table inet innerwarden;
sudo rm -rf /sys/fs/bpf/innerwarden`.

What this does and doesn't say:

- xdp-engine blocks fastest because the engine writes the block straight
  into the kernel's block table the moment the 8th failure is read
  (inotify); there is no firewall command to run. reaction is next: it
  also reads each line as it comes and runs `nft` once.
- fail2ban-rs uses about a third of xdp-engine's memory for the same CPU.
  xdp-engine's numbers include storing every event in its database,
  local-api and the bouncer, which the others don't have.
- fail2ban-rs reads the log every 250 ms, which is most of its time to
  block; fail2ban's time is reading the log line by line in Python, then
  running `nft`.
- Most of CrowdSec's time to block is its firewall bouncer's poll. Its
  memory is one leaky bucket per source address: the heavy log has 50,000.
- Inner Warden takes about a second to block because its agent reads the
  sensor's incidents on a timer; the rest of its time on the heavy log is
  its event pipeline.
- Only an SSH brute force through log lines is compared. CrowdSec's
  shared blocklists and scenarios, fail2ban's many jails, Inner Warden's
  eBPF sensors and honeypots aren't measured; neither is web detection.

- **Existing connections.** A block drops every packet from the address,
  and the engine resets the TCP connections it already had at once
  (the program gets ECONNABORTED, the peer a reset), as `ss -K` does. On a
  kernel without `CONFIG_INET_DIAG_DESTROY` they stall and time out
  instead; the engine logs that once.
- **If the XDP program fails to load,** `bouncer-xdp` exits and nothing is
  blocked (fail-open), and the engine refuses to start without it.
- **Once the program is loaded,** it and its block list are pinned in the
  kernel. Enforcement continues if the engine, local-api or the bouncer
  stop or crash, and blocks expire in the kernel on their own.

## Not measured yet

- **A physical network card.** The laptop's wired (Realtek `r8169`)
  and Wi-Fi (`rtw89`) drivers have no native XDP; most laptops' don't. In
  generic mode, XDP goes through a socket buffer much like veth. The engine's
  start-up banner shows the mode on its `XDP:` line (`native` or
  `generic`). A wired card with a native-XDP driver, flooded from a second
  machine, would give the number that matters for a server.
- **CPU cost under real mixed traffic,** rather than one flooding source.
