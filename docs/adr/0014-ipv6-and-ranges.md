# ADR 0014: IPv6 and address ranges end to end

## Status
Accepted. Supersedes the "known gap" in ADR-0008, and removes
`bouncer-proxy`, an HTTP reverse proxy that blocked at the application
layer (earlier ADR-0010 and ADR-0013, deleted).

## Context

ADR-0008 taught `xdp_prog.bpf.c` to parse IPv6 headers, but only for
counting: every enforcement and detection map was keyed by a 32-bit IPv4
address, and `bouncer-nft`'s set was typed `ipv4_addr`. An earlier ADR worked
around that by making `bouncer-proxy`, a userspace HTTP proxy, the one
bouncer that could block IPv6. That covered one web backend, not the
host.

User space had the same gap. The SSH, web and DNS readers, the rule
engine, the playbook's IP lists and BanGuard all checked "is this an IPv4
address" and silently skipped anything else, so an attacker reaching the
host over IPv6 was never detected, let alone blocked.

Blocks were also single addresses only: there was no way to block a
subnet, and the allowlist could not hold one.

## Decision

**Kernel.** Every address is 16 bytes. IPv4 is stored IPv4-mapped
(`::ffff:a.b.c.d`), so one code path and one set of maps serve both
families.

- `allowed_ips` and `blocked_ips` are `BPF_MAP_TYPE_LPM_TRIE` maps keyed
  by `{prefixlen, addr[4]}`, so each entry is an address or a range
  (an IPv4 `/n` is stored as prefix `96 + n`). The allowlist is checked
  first and wins.
- Each `blocked_ips` entry carries its expiry in `CLOCK_MONOTONIC`. The
  program lets an expired entry pass, and `bouncer-xdp` removes expired
  entries on every poll even when Local API is unreachable, so a block
  never outlives its TTL because a process is down.
- Detection state for IPv6 sources is kept per `/64`, the smallest block
  an end site normally gets; per-address state would let one host rotate
  through 2^64 addresses. Events from it name the `/64`.
- The program walks up to six IPv6 extension headers (hop-by-hop,
  routing, fragment, authentication, destination options) to find the
  transport header. Non-first fragments are not classified. ICMPv6 echo
  requests feed the sweep detector; neighbour discovery is ignored.

**User space.** Every address is handled as text in one canonical form
(`addr_prefix.h`): lower-case, compressed IPv6, and IPv4-mapped addresses
written as plain IPv4. So `::ffff:198.51.100.4` in an sshd log and
`198.51.100.4` in an nginx log count as one client.

- Log readers, replay, the rule engine and playbooks accept either
  family, and ranges where a source can be one (kernel IPv6 events).
- BanGuard's never-block list holds addresses or ranges; a block that
  would cover a never-block entry is refused. The neighbourhood cap is per
  `/24` for IPv4 and per `/48` (one site's allocation) for IPv6.
- `engine-cli block|unblock|allow|unallow` take addresses or ranges of
  either family. A block that overlaps the allowlist is refused.

**bouncer-nft.** Two sets with the `interval` flag, `blocked_ips`
(`ipv4_addr`) and `blocked_ips6` (`ipv6_addr`), and a drop rule for each.
nftables refuses overlapping elements in an interval set and aborts the
whole transaction when it meets one, so an address inside a range that is
also blocked is left out of the set; the range already covers it.

**bouncer-proxy is removed.** Its remaining reason to exist was IPv6, and
both packet-layer bouncers now enforce it for the whole host.

## Consequences

- The kernel maps are larger: 16-byte keys and a trie lookup instead of a
  hash lookup. The LRU detection maps are sized at 262,144 sources.
- An attacker with a whole IPv6 `/64` is one source to the detectors.
  One with many `/64`s is many sources, the same as an IPv4 attacker with
  many addresses; the `/48` cap limits how many automatic blocks one site
  can draw.
- An IPv6 range wide enough to cover `::ffff:0:0/96` also matches IPv4
  traffic in `bouncer-xdp` (one trie), but only IPv6 traffic in
  `bouncer-nft` (two sets). Nobody should block a range that wide.
- A table made by an older `bouncer-nft` (set without `interval`) is
  dropped and rebuilt on start; the first poll restores its contents.

## Verification

`tools/xdp-prog-test` runs the compiled program through
`BPF_PROG_TEST_RUN` with synthetic packets: ranges, allowlist precedence,
expiry, IPv6 extension headers and fragments, per-`/64` scan detection,
ICMPv6 sweeps, and the event budget. Unit tests cover canonical text,
BanGuard ranges and the `/48` cap, playbook labels for ranges, and
`bouncer-nft`'s parsing of real `nft -j` output. Live runs on `lo` showed
IPv6 SSH brute force, IPv6 SQL injection and an `::ffff:` client blocked
and enforced, and `bouncer-nft` enforcing and releasing addresses and
ranges of both families against real nftables.
