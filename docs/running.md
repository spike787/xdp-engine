# Running by hand

As services, `install.sh` does all of this (see the [README](../README.md#install-as-a-service)).
The engine and `bouncer-xdp` tell systemd when they are ready, so
`systemctl start` or `restart` returns only once the bouncer is attached
and `engine-cli` can reach the engine.
To run from the source folder instead, start enforcement, then the Local
API (which also serves the dashboard), then the engine, each in its own
terminal.

**1. Enforcement.** Pick an interface first:

```bash
ip route get 1.1.1.1 | awk '{print $5; exit}'
sudo ./build/bouncer-xdp wlp8s0
```

This loads `xdp_prog.bpf.c`, attaches it, and pins its maps under
`/sys/fs/bpf/xdp_engine/`. See [Enforcement](enforcement.md) for what it
does, how to remove it, and `bouncer-nft` for hosts without XDP.

**2. Local API**, which the bouncer polls for decisions, and the
dashboard. It reads the database the engine writes, `engine.db` in the
folder you start the engine from:

```bash
LOCAL_API_TOKEN=your-secret ./build/local-api engine.db 8088
```

It opens the database read-only and never creates it: until the engine
has run once, it answers `503` and bouncers keep what they enforce. It
listens on `127.0.0.1:8088`. For bouncers on other hosts, add
`LOCAL_API_BIND=0.0.0.0` (a token is then mandatory); see
[Local API](local-api.md).

**3. The engine:**

```bash
sudo ./build/engine wlp8s0             # alerts only
sudo ./build/engine wlp8s0 --enforce   # blocks
```

The engine waits up to 20 s for `bouncer-xdp`. If it then says
"bouncer-xdp is not attached", start step 1 first; if the bouncer is
attached to a different interface, the message says how to clear it.

A block takes effect the moment the engine decides: it writes it into the
kernel block list itself. `engine-cli list` shows `[enforced]` for each,
or `[pending]` for one the bouncer will apply on its next poll (every 2 s):
a range wider than the bouncer allows, say, or a block from another host.

## The dashboard

`http://127.0.0.1:8088/ui/`; sign in with the token. The top line says
whether the engine is enforcing, how many addresses are blocked and how
many alerts there were. Below: alerts per minute for the last hour, the
activity feed (repeats grouped, each alert with what happened to it;
click one for the evidence), what is blocked now, the busiest sources and
rules, and the engine's health. `?view=wall` is a big-screen version with
only alerts and blocks. The dashboard only reads; times are in your
browser's time zone. Keys: `1`–`4` pick what the feed shows, `/` filters
it, `p` pauses it, `w` switches to the big-screen view, `Esc` closes a
popup. From another machine, use an SSH tunnel (`ssh -L
8088:127.0.0.1:8088 <host>`).

## Engine options

- `--enforce`: block, rather than only alert.
- `--auth-log PATH|journald`, `--access-log PATH` and `--dns-log PATH`
  (optional, dnsmasq query log) pick the logs to read;
  `--state-dir DIR` (default `./state`) keeps read positions across
  restarts; `--db FILE` (default `engine.db`) is the database.
- `--inline-check SOCKET|auto|off`: where nginx asks the engine about a
  request before passing it on (see [Refusing web attacks
  inline](detection.md#refusing-web-attacks-inline-nginx)). `auto`, the
  default, is `/run/xdp_engine-inline.sock` (next to the control socket).
- `--inline-user NAME` (repeatable): an account, besides root and the
  usual web server accounts (`nginx`, `www-data`, `http`, `apache`), whose
  connections to the inline socket may report findings from cookies,
  headers and bodies. Needed only if nginx's workers run as another user.
- `--host-watch on|off` (default on): the [break-in watch](break-in.md).
  `--web-root DIR` (repeatable): the folders whose scripts it watches
  (default: `/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html`,
  `/var/lib/nginx/html`, those that exist). `--inline-user` accounts also
  count as web server accounts for it.
- `--allow ADDR|RANGE` adds to the kernel allowlist and `--never-block
  ADDR|RANGE` to the list automatic blocks never touch (both repeatable).
- `--trusted-proxy ADDR|RANGE` (repeatable): your reverse proxy, CDN or
  load balancer. Web requests from it are credited to the client in
  `X-Forwarded-For`, and it is never blocked. See
  [Web logs behind a proxy](detection.md#web-logs-behind-a-proxy-and-json-logs).
- `--user NAME` switches to that user after setup (the service uses
  `xdp-engine`); `--config-dir DIR` reads the detection settings from
  another folder ([Configuration](configuration.md)).
- `--no-xdp`: for a host without XDP, with `bouncer-nft` enforcing. Log
  detection only; see [bouncer-nft](enforcement.md#bouncer-nft).
- `--surge-min-syn N` / `--surge-min-udp N`: the lowest total rate (per
  second, all sources) that can count as a flood from many addresses.
- `--db-max-mb N` (default 1024): past this the oldest events, actions and
  alerts are removed; decisions never are.
- `--ipv6-prefix N` (default 64): the log rules count an IPv6 source by
  this prefix, so rotating addresses inside one `/64` stays one source.
- `--log-level debug|info|warn|error` and `--log-format text|json`. Every
  line is flushed as it's written; with `json`, stdout is one JSON object
  per line and the startup checks go to stderr.
- `--json-log FILE` (and `--json-log-events`): alerts and actions (and
  every stored event) as Elastic Common Schema JSON lines, for a SIEM
  ([integrations](integrations.md#json-log-for-a-siem)).
- `./build/engine --check-config [DIR]` checks `rules.yaml`,
  `playbooks.yaml` and the parsers (no root needed) and prints each
  rule's block lengths.

Run by hand, relative paths (`--db`, `--state-dir`, `--config-dir`, the
logs) are taken from the folder you start in. The start-up banner prints
them in full, so you can check local-api reads the same database
(`local-api` prints its own on start).
