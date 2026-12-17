# ADR 0017: the engine writes its blocks into the kernel itself

## Status
Accepted. Replaces point 4 of [ADR-0002](0002-bouncer-xdp-separation.md)
("`BlockList::block()`/`unblock()` ... no longer touch `blocked_ips`").

## Context

Since ADR-0002 a block went: engine → SQLite → `local-api` →
`bouncer-xdp`'s next poll → `blocked_ips`. The engine decided within
about 0.1 s of the log line, then the attacker kept getting through for up
to one more poll: 1.0–1.65 s median, 2.3 s at worst, with the default
2-second poll ([benchmarks](../benchmarks.md)). Almost all of the delay
was waiting. The work itself (a map update) takes about a microsecond.

ADR-0002 already named the way out ("revisit this if ... poll latency is
unacceptable"). It is now: the project is meant to block in milliseconds.

## Decision

1. When `bouncer-xdp`'s maps are there, `BlockList::block()` records the
   decision first and then writes the entry straight into `blocked_ips`,
   with its expiry and with the hit count of an earlier entry kept.
   `unblock()` records the unblock first and then deletes the entry.
2. Decision first, map second, always. A block the database refused is
   never written to the kernel (nothing would know to release it), and
   `bouncer-xdp` can tell an entry still being written from a stale one
   (point 4).
3. Ranges are written only as wide as `bouncer-xdp` itself accepts. The
   bouncer publishes its `--min-prefix4/6` in the `limits` map
   (`LIMIT_MIN_PREFIX4/6`, stored plus one, 0 = not published), and the
   engine reads them at each block. With an older bouncer, single
   addresses only. Anything not written goes in on the bouncer's poll,
   or is refused there, as before.
4. `bouncer-xdp` still polls `/decisions` and reconciles, and is still
   the only process that loads and attaches the program. It now:
   - adopts an entry it finds already in the map with the right expiry,
     without writing or logging it again;
   - keeps the hit count whenever it rewrites an entry;
   - rebuilds its own view from the map about once a minute, so entries
     it never wrote (expired, or an engine's write it never saw listed)
     are released. It reads the map before asking Local API, and the
     engine records before it writes, so any entry in the map that Local
     API doesn't list was really released.

## Consequences

- From the decision to dropped packets: no measurable gap (under 1 ms;
  the benchmark times it to about 1 ms). What was left was the time to the
  decision, mostly the engine's 200 ms log poll; the engine now reads the
  log the moment it changes (inotify), and the whole path takes about
  0.7 ms ([benchmarks](../benchmarks.md)).
- Enforcement still survives the engine stopping: entries live in the
  pinned map, and the bouncer keeps expiring and reconciling them.
- `bouncer-nft` and engines on other hosts work as before, through the
  poll. The direct write is for an engine on the same host as
  `bouncer-xdp`.
- Two processes now write `blocked_ips`. Both write the latest decision
  for an address, which is also what Local API lists, so they agree. A
  short race (the bouncer acting on a poll fetched just before a manual
  unblock) can put an entry back for one poll interval; the next poll
  removes it.
- The engine needs no new privilege: it already opened the map as root
  before switching user, and writes through that fd (as it always has for
  `allowed_ips`).
