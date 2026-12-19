# engine-cli

Run `engine-cli <command>` from any terminal (installed as
`/usr/local/bin/engine-cli`, or `./build/engine-cli` in the source
folder). It talks to the engine over `/run/xdp_engine.sock`, which root
and members of the `xdp-engine` group can use; anyone else needs `sudo`.
`XDP_ENGINE_SOCKET` points it at another engine's socket (the demo's,
for one). When the engine runs in a terminal (not as a service), you can
also type the commands there.

| Command | Action |
|---|---|
| `mode enforce` | Switch to blocking (the dashboard shows "enforcing"). During a trial, this confirms it |
| `mode enforce trial [MINUTES]` | Block for a while (default 10 minutes) as a test. Unless confirmed with `mode enforce` in time, the engine goes back to detect mode and lifts the automatic blocks made meanwhile, so a mistake that locks you out undoes itself |
| `mode detect` | Switch to alerts only (the dashboard shows "detect only") |
| `mode` | Print the current mode, and the time left in a trial |
| `block <ADDR> [TTL]` | Record a block decision (address or range, IPv4 or IPv6), default TTL 600 s; refused if it overlaps the allowlist. Refused for a protected address (this host, its gateway or resolvers, a logged-in session, an address that logged in over SSH in the last 24 h) unless `force` is added |
| `unblock <ADDR>` | Record an unblock decision |
| `unblock all` | Lift every active block at once |
| `why <ADDR>` | Whether the address is blocked, by which rule, for how long and how to lift it; which blocklist it is on and its provider; whether it is allow-listed or protected; its risk score; its latest alerts and events |
| `rules` | Every rule (rules.yaml's and the packs'): on, off or simulate; its action; its alerts in the last 7 days; the file it's from ([tuning](tuning.md)) |
| `rule disable\|enable\|simulate\|enforce NAME` | Turn a rule off or on; let it alert while only recording the blocks it would make, or block again. Kept across restarts |
| `ignore RULE\|* [ADDR] [path=/x] [user=NAME] [for=7d] [note=TEXT]` | Events matching all of these don't count for that rule (or any). `ignores` lists them, `unignore ID` removes one |
| `lists` | Each blocklist on: how many ranges it blocks (or would, in detect mode), what was left out and why, when it was downloaded and checked; and the provider database ([lists](lists.md)) |
| `providers [DAYS]` | The providers (networks, by AS) behind the most addresses alerted on in the last DAYS (default 7), with the provider database on |
| `risk [ADDR]` | The 20 riskiest addresses (or one): risk score, which services caught it in the last two weeks, how many alerts, the last rule. Each alert adds 5 (low) to 50 (critical); the score halves every week ([detection](detection.md#risk-across-services)) |
| `allow <ADDR>` / `unallow <ADDR>` | Add or remove an address or range on the allowlist. A range wider than a /16 (IPv4) or /32 (IPv6) needs `force` at the end, for `allow` and `block` alike |
| `list` | Every active decision, `[pending]` or `[enforced]` |
| `stats` | Packet counters: dropped, passed, TCP/UDP/ICMP |
| `inputs` | Each log the engine reads (SSH, web, DNS), whether it is being read, how many lines and when the last one came. A problem is explained on the next line: `missing` (the file has been gone for a minute), `unreadable`, `stalled` (the reader stopped moving for 30 s) or `not understood` (100 web log lines in a row in no known format) |
| `alerts` | The 10 most recent alerts |
| `approve <id>` / `deny <id>` | Answer a block waiting for approval (rules with `approval: true`; cancelled after 2 minutes) |
| `export [events\|alerts\|all] [prefix]` | Write CSV files: `events` (default), `alerts` (with MITRE IDs) or both. A relative prefix goes into `exports/` next to the database (as a service, `/var/lib/xdp-engine/exports/`; default name `export_<time>`), readable by the owner and the `xdp-engine` group only. An existing file is never overwritten. The database keeps events for 24 hours and alerts, actions and old decisions for 7 days |
| `reload` | Re-read `rules.yaml`, `playbooks.yaml`, `known_ips.txt` and `blocklist.txt`. Everything is checked first; on an error nothing changes and the reply says why. Rules whose counting is unchanged keep their counts. Same as `sudo systemctl reload xdp-engine` (SIGHUP). Parser changes still need a restart |
| `help` | List the commands |
| `quit` | In the engine's own terminal: stop reading commands there; the engine keeps running. From `engine-cli` it does nothing |
| `shutdown` | Stop the engine. Blocks already in the kernel stay; nothing new is detected until it starts again. As a service, systemd doesn't restart it after a clean `shutdown`: use `sudo systemctl restart xdp-engine` |
