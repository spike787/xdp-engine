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

## The XDP program alone

The kernel runs the program a million times on one packet
(`BPF_PROG_TEST_RUN`) and reports the average. No driver is involved.

Laptop:

| Packet | Program time |
|---|---|
| TCP from an unblocked source (passed) | 24 ns |
| TCP SYN from an unblocked source (SYN rate and scan state checked and updated) | 53 ns |
| From a blocked source, 1 entry (dropped) | 27 ns |
| From a blocked source, 10,000 entries (dropped) | 35 ns |
| From a blocked IPv6 /64, 10,000 entries (dropped) | 33 ns |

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

## Related behaviour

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
