# ADR 0013: IPv6 blocking in bouncer-proxy

## Status
Superseded by [ADR-0014](0014-ipv6-and-ranges.md), which brought IPv6 enforcement to `bouncer-xdp` and `bouncer-nft`; `bouncer-proxy` was removed. Kept for history.

## Context

ADR-0008 gave `xdp_prog.bpf.c` IPv6 header parsing for classification and
telemetry, but was explicit that it added no enforcement for IPv6 at all,
and named exactly why: `blocked_ips`, `allowed_ips`, `rate_state`,
`scan_state`, and `icmp_state` are all `__u32`-keyed BPF maps, and
`bouncer-nft`'s enforcement set is typed `ipv4_addr`. Giving either of
those real IPv6 enforcement means new 128-bit-keyed kernel maps (or a
parallel `ipv6_addr` nftables set) — a substantially larger change than
this ADR makes.

`bouncer-proxy` doesn't have that constraint. ADR-0010 built it as a
plain userspace reverse proxy with its enforcement state being nothing
more than an in-memory `std::unordered_set` — no kernel object, no fixed
key width, nothing tying it to IPv4. And yet, before this change, it was
IPv4-only anyway, for a much weaker reason: `fetch_decisions()` filtered
every decision through `parse_ipv4()`, silently dropping anything that
didn't parse as IPv4, and the request handler did the same to
`req.remote_addr`. An IPv6 decision was never silently *rejected* with an
error — it just vanished, with no sign anything had gone wrong. Worse,
the request-handler side meant that **any client `bouncer-proxy` saw as
IPv6 — including a plain IPv4 client over a dual-stack listening socket
that reports an IPv4-mapped IPv6 peer address — bypassed enforcement
entirely**, falling through to `proxy_to_backend()` with no block check
at all, rather than failing safe.

## Decision

Make the whole decision pipeline that reaches `bouncer-proxy` dual-stack,
address family handled consistently end to end, rather than patching the
proxy alone and leaving IPv6 decisions unreachable upstream of it:

1. **`utils.h`** gains `canonicalize_ip(text) -> optional<string>`: parses
   either family, and renders a canonical string either way — including
   collapsing an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, RFC 4291
   §2.5.5.2) down to its plain IPv4 form, so a real IPv4 peer compares
   equal to a decision recorded as plain `"1.2.3.4"` regardless of which
   form the socket layer reported it in. `is_canonical_ipv6(text)` is a
   one-line helper for telling which family a canonicalized string is
   (a canonical IPv4 string never contains `:`; every canonical IPv6 form
   this project produces does). `parse_ipv4()` is untouched — it's still
   exactly right for `bouncer-xdp`/`bouncer-nft`, which must stay
   IPv4-only per ADR-0008.
2. **`bouncer_diff.h`** is now templated on the key type instead of being
   hardcoded to `std::uint32_t`. `bouncer-xdp`/`bouncer-nft` instantiate
   it exactly as before (template argument deduction, zero source change
   at their call sites); `bouncer-proxy` instantiates it at `std::string`.
   The reconciliation logic itself had no IP-specific assumption in it —
   it was already a pure set diff over any hashable key — so this is a
   type-level change, not a behavior change for either existing caller
   (confirmed: `make test` still 89/89 before this ADR's own new tests
   were added, then 95/95 after).
3. **`bouncer_proxy.cpp`**: `fetch_decisions()` now uses
   `canonicalize_ip()` instead of `parse_ipv4()`, so an IPv6 decision is
   enforced instead of silently dropped. `g_blocked` is now
   `std::unordered_set<std::string>` of canonical addresses. The
   pre-routing handler canonicalizes `req.remote_addr` the same way
   before checking it — closing the real bug above (an IPv6 client no
   longer bypasses enforcement; it's correctly matched against the same
   canonical-string decision set an IPv4 client is). A `canonicalize_ip()`
   failure on `remote_addr` (which a real TCP `accept()` should never
   produce — it's always a valid address of one family or the other) is
   logged and allowed through rather than blocking everyone on a
   should-never-happen path.
4. A new `--listen-addr` flag (default `"0.0.0.0"`, unchanged) lets
   `bouncer-proxy` bind `"::"` instead, which dual-stacks the listening
   socket on most Linux systems — the other half of actually letting a
   real IPv6 client reach this listener at all, not just fixing what
   happens once one does. Confirmed working on real hardware (see "What
   was actually verified"); kept opt-in rather than made the new default
   anyway, since flipping every existing deployment's listen behavior is
   a bigger change than this ADR needs to make to fix the bug it set out
   to fix.
5. **`engine.cpp`**: the one place in this project that originates a
   *manual* decision (`engine-cli block <ip>`/`unblock <ip>`) validated
   with `parse_ipv4_local()` only, so there was no way to create an IPv6
   decision anywhere in the system at all before this change — not even
   by hand. `BlockList` gains `block_ipv6()`/`unblock_ipv6()`, storage-
   only (same as `block()`/`unblock()` already are, post-ADR-0002), with
   one deliberate difference: they skip `is_allowed()` entirely rather
   than trying to consult it. `allowed_ips` is the same kind of
   `__u32`-keyed kernel map `blocked_ips` is (ADR-0008's Known gap again),
   so there is no way to check an IPv6 address against it — this is
   stated plainly in both the code and `engine-cli`'s own log line for a
   manual IPv6 block, not silently treated as "allowed" or "not allowed."
   The CLI dispatch tries `parse_ipv4_local()` first (unchanged path), and
   falls back to `canonicalize_ip()`/`is_canonical_ipv6()` for the IPv6
   path — `allow`/`unallow` are untouched and stay IPv4-only, since the
   kernel map they manage has no other option. `print_blocked()` (the
   `list` console command) now labels an IPv6 decision distinctly instead
   of showing `[pending]`, which would wrongly imply `bouncer-xdp` will
   eventually catch up to it.

## What was actually verified

- `canonicalize_ip()`/`is_canonical_ipv6()` directly, unit-tested
  (`tests/test_logic.cpp`): IPv4 round-trips; IPv6 round-trips; two
  different textual spellings of the same IPv6 address (expanded vs.
  compressed, upper-case vs. lower-case hex) canonicalize identically; an
  IPv4-mapped IPv6 address collapses to plain IPv4; invalid input
  (empty, garbage, out-of-range octets, shell metacharacters, malformed
  hex) is rejected.
- `diff_decisions<std::string>` directly, unit-tested
  (`tests/test_bouncer_diff.cpp`): the existing `uint32_t` tests pass
  unchanged, plus a new test instantiating the same function at
  `std::string` to confirm the template actually works at a different key
  type, not just that it still compiles for `uint32_t`.
- The full decision pipeline, end to end, with real processes (not just
  reading the code): inserted an IPv6 decision and an IPv4 decision
  directly into the shared SQLite database (the same technique this
  project's own docs already use for testing `bouncer-proxy` in
  isolation); confirmed `local-api`'s `GET /decisions` serves both
  untouched; confirmed `bouncer-proxy` correctly logged `[ENFORCE]
  blocking` for both, instead of silently ignoring the IPv6 one the way
  it would have before this change.
- The IPv4 regression path, with a real HTTP request through a real
  `bouncer-proxy` process to a real backend: unblocked client gets the
  backend's response; after a block decision lands, the same client gets
  `403`; this is the same mechanism (`canonicalize_ip()` applied to both
  the decision set and `req.remote_addr`) an IPv6 client would go through,
  confirming the refactor didn't regress the existing, already-proven
  IPv4 behavior.

## Real-hardware verification

This agent's own sandbox has no IPv6 stack at all (confirmed directly: no
`/proc/net/if_inet6`, no `net.ipv6.*` sysctls present), so the one piece
this ADR couldn't verify directly — whether `svr.listen("::", port)`
actually dual-stack binds and correctly reports peer addresses for both
families — was left as a stated gap and handed to the user to confirm on
real hardware, the same pattern ADR-0008 and ADR-0011 each used for their
own network-facing claims.

That confirmation has since been done, on the user's own machine, using
the multi-host lab (`tools/multihost_lab.sh`) extended with a second,
IPv6 subnet (`fd99::/64`) on the `client` and `host-proxy` namespaces
alongside the existing `10.99.0.0/24` one:

- `bouncer-proxy --listen-addr ::` bound dual-stack (`ss -tlnp` showed
  `:::8080`, not `0.0.0.0:8080`), and both an IPv4 (`curl -4`) and an IPv6
  (`curl -g -6`) client reached it successfully on the same socket.
- A block decision for the IPv4 client's address (`10.99.0.2`) was
  enforced against that client only: `curl -4` got `403` ("Blocked by
  xdp-engine") with nothing reaching the backend, while `curl -6` from
  the same host kept getting `200`, and `bouncer-proxy`'s own log showed
  exactly one `[ENFORCE] blocking 10.99.0.2` line — the IPv4-only
  decision did not leak onto the IPv6 client sharing that socket.
- The reverse was then confirmed too: a block decision for the IPv6
  client's address (`fd99::2`) got `[ENFORCE] blocking fd99::2`, blocked
  `curl -6` while leaving `curl -4` at `200`, and deleting that decision
  produced `[RELEASE] unblocking fd99::2` and restored `200` on both.

That rules out exactly the risk this ADR was written to avoid — a shared
dual-stack socket causing a decision recorded for one address family to
bleed onto the other — in both directions, with real processes and real
log output, not just a reading of the code. `tools/multihost_lab.sh` now
sets up this `fd99::/64` subnet by default (see
[docs/multihost-lab.md](../multihost-lab.md)) so this result is
reproducible rather than a one-off manual test.

## Alternatives considered

- **Also adding IPv6 enforcement to `bouncer-xdp`/`bouncer-nft`** in this
  same change. Rejected as exactly the scope ADR-0008 already declined for
  the same reason: 128-bit-keyed BPF maps and an `ipv6_addr` nftables set
  are a materially larger undertaking than extending a pure-userspace
  proxy's in-memory set, and conflating them would turn an otherwise
  tightly-scoped change into one that touches the kernel-facing parts of
  three different components at once.
- **A tagged union / variant type for an address (family + raw bytes)**
  instead of a canonical string, to avoid repeated text parsing on every
  request. Rejected: `bouncer-proxy`'s poll interval is seconds, not a
  hot path, and a plain string key lets `bouncer_diff.h`'s existing
  generic (now templated) diff logic work unmodified at a different type,
  rather than needing a custom hash/equality implementation for a new
  struct.
- **Making `allow`/`unallow` accept IPv6 too**, for symmetry with
  `block`/`unblock`. Rejected: the kernel allowlist they manage is the
  same `__u32`-keyed BPF map the blocklist is, so there is no mechanism
  to make this mean anything for an IPv6 address - unlike `block`, which
  has a real non-kernel place (the SQLite decision it records) to put an
  IPv6 entry.
