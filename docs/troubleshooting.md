# Troubleshooting & FAQ

**`engine-cli`: "the engine isn't running"**
- No control socket yet. Right after a start the engine is still doing its
  checks (and may be waiting up to 20 s for `bouncer-xdp`); try again a
  few seconds later. As a service: `systemctl status xdp-engine` and
  `journalctl -u xdp-engine -n 40 --no-pager`.

**`engine-cli`: "permission denied"**
- The socket is open to root and the `xdp-engine` group. `install.sh`
  adds you to the group, but that only takes effect in a new login: log
  out and back in, or for one command `sg xdp-engine -c "engine-cli
  stats"`. Otherwise use `sudo`.

**The engine says "bouncer-xdp is not attached"**
- The engine runs on top of `bouncer-xdp`'s pinned maps and waits up to
  20 s for them. Start the bouncer first (`sudo systemctl start
  xdp-engine-bouncer`, or `sudo ./build/bouncer-xdp <iface>`).

**"bouncer-xdp is attached to lo, not wlp8s0" (or similar)**
- Something else (`testbench/run_demo.sh`, an interrupted test, the
  multi-host lab) left
  the XDP program on another interface; all runs share one pin folder.
  Stop it, then `sudo ./build/bouncer-xdp cleanup lo` (the interface it
  names), then start the bouncer again.

**`local-api`: "cannot listen on 127.0.0.1:8088"**
- Another program, often an older `local-api`, holds the port. Find it
  with `sudo ss -ltnp 'sport = :8088'` and stop it. A second `local-api`
  also explains a bouncer logging `Local API returned HTTP 401`: it is
  asking the old one, which has a different token.

**A block stays `[pending]`**
- The engine writes blocks into the kernel itself; one it couldn't write
  (its log says why) the bouncer applies on its next poll (every 2 s). If
  it never becomes `[enforced]`, check that `local-api` reads the same database the
  engine writes (as services: `/var/lib/xdp-engine/engine.db`; by hand:
  `engine.db` in the folder the engine was started from, or its `--db`),
  and that the bouncer has the same `LOCAL_API_TOKEN`.

**`block` replies "refused"**
- The address or range overlaps the allowlist (the host's own addresses,
  gateways, `--allow`, `allow`). The engine log says which entry.
- Or it is protected: the reply says why (a resolver, a logged-in
  session, an address that logged in over SSH in the last 24 h). Add
  `force` if you really mean it.

**I locked myself out**
- From another address, or your provider's web console:
  `sudo engine-cli why <your address>` says what blocked it, and
  `sudo engine-cli unblock <your address>` (or `unblock all`) lifts it.
- To stop all blocking at once: `sudo engine-cli mode detect` and
  `sudo engine-cli unblock all`. To remove the XDP program entirely, see
  "How do I detach XDP completely?" below.
- To avoid it: a successful SSH login protects its address from automatic
  blocks for 24 hours, and so does an open session. When turning on
  blocking over SSH, use `engine-cli mode enforce trial`: unless you
  confirm with `engine-cli mode enforce`, it switches itself back off
  after 10 minutes and lifts what it blocked.

**nginx lets my test attack through**
- In detect mode that is expected: the engine only records that it would
  have refused it (`journalctl -u xdp-engine | grep "would refuse"`).
- Requests from the server itself (`curl http://127.0.0.1/...`) and from
  allow-listed addresses are never refused, in any mode: the engine never
  blocks its own host. Test from another machine.
- `grep -r xdp-engine.conf /etc/nginx` should show the include in the
  server block that answers; `sudo xdp-engine nginx on` adds it.
- An attack in a POST body reaches the app by design: bodies are checked
  from a copy, and the address is blocked right after.

**An attack in a cookie, header or body raises nothing**
- The engine log may say `inline check: NAME isn't a web server account
  the engine knows`. nginx's workers run as NAME; add `--inline-user NAME`
  to `ENGINE_ARGS` in `/etc/xdp-engine/xdp-engine.env` and restart the
  engine.
- After an upgrade nginx keeps the old snippet (no body copy) until it is
  reloaded: `sudo systemctl reload nginx`.

**Nothing is being detected**
- `sudo engine-cli inputs` shows each log the engine reads and whether it
  works. A quiet log is fine; `missing`, `unreadable`, `stalled` or
  `not understood` means attacks in that log go unseen. The same shows on
  the dashboard, in `/healthz` (`"status": "degraded"`) and in the journal
  (`[INPUT]` lines), and goes to the webhook if one is set.
- `not understood` on the web log usually means its format changed: the
  engine reads nginx's `combined` format, the Apache formats and nginx's
  JSON format (see [detection](detection.md)).
- `unreadable` with `journald`: journalctl keeps exiting. Check
  `journalctl -u xdp-engine` for its error.

**The dashboard badge stays on "Loading Mode..."**
- The dashboard prints the database it opened at start. It uses
  `ENGINE_DB` if set, else `/var/lib/xdp-engine/engine.db` (services),
  else `engine.db` next to the source checkout. Point it at the one the
  engine writes, and make sure the engine is running. To read the
  services' database you must be in the `xdp-engine-data` group.

**How do I detach XDP completely?**
- Stopping the services leaves the program attached, so blocks stay in
  force through restarts and upgrades. To detach:
  `sudo /opt/xdp-engine/bouncer-xdp cleanup <iface>` (or
  `./build/bouncer-xdp` run by hand), or remove everything with
  `sudo ./uninstall.sh`. If the binary is unavailable:
  `sudo ip link set dev <iface> xdp off` and
  `sudo rm -rf /sys/fs/bpf/xdp_engine`.

**`bouncer-nft` keeps saying the table is "missing or incomplete"**
- Something keeps flushing nftables (a firewall service reloading, a
  script running `nft flush ruleset`). The bouncer rebuilds the table
  every time, but blocks are missing until it does; find what is flushing.

---

See also: [Enforcement](enforcement.md), and the
[running by hand](running.md) for the startup order.
