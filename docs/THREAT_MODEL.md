# Threat Model

## Assets
- **The host**: CPU, memory and kernel stability.
- **Protected services**: SSH, web servers and DNS on the host.
- **Engine data**: the SQLite database of events, alerts, decisions and
  metrics (`/var/lib/xdp-engine/engine.db` when installed).
- **Enforcement state**: the pinned BPF maps (`bouncer-xdp`) or the
  `inet xdp_engine` nftables table (`bouncer-nft`).
- **Credentials**: the Local API token in `/etc/xdp-engine/xdp-engine.env`.

## Attacker capabilities
We assume the attacker can:
- send any volume of IPv4 or IPv6 traffic from any address, and forge
  source addresses;
- control parts of what services log (usernames, URLs, User-Agent);
- craft malicious HTTP payloads (SQL injection, XSS, path traversal);
- brute-force exposed services.

We do not defend against an attacker who already has root on the host, or
who is a member of the `xdp-engine` group (the admin group for people).

## Trust boundaries
1. **Log files and the journal.** Untrusted content. Lines are parsed by
   anchored regular expressions (RE2, linear time) and never passed to a
   shell. Fields are size-capped and invalid UTF-8 is replaced before
   anything is stored or displayed.
2. **Packets.** Untrusted. The XDP program bounds-checks every header it
   reads, walks up to eight IPv6 extension headers (a longer chain, which
   would hide the TCP or UDP header, is dropped, as is a frame with three
   or more VLAN tags), and classifies only first fragments. The kernel verifier enforces memory safety.
3. **The control socket** (`/run/xdp_engine.sock`). Owned by root and group
   `xdp-engine`, mode `0660`; the engine also checks the peer's
   credentials (root, its own user, or a group member). Whoever can use it
   can block, unblock, allow and change mode, so the group is an admin
   group. Without the group the socket is root-only (`0600`).
4. **Local API.** Network-facing. With `LOCAL_API_TOKEN` set (as
   `install.sh` does), every request needs that bearer token, compared in
   constant time. It listens on `127.0.0.1` unless `LOCAL_API_BIND` says
   otherwise, and refuses to listen beyond loopback without a token;
   without one on loopback it runs unauthenticated and warns. TLS and mTLS
   are optional
   ([ADR-0012](adr/0012-tls-local-api.md)). It only reads the
   database.
5. **Enforcement state.** Only the bouncer writes the block list. The
   engine writes the allowlist and detection limits but never blocks
   directly; every block is a decision that goes through Local API.
6. **The inline check socket** (`/run/xdp_engine-inline.sock`). Mode
   `0666`, so any web server can reach it, and labelled for SELinux. Its
   input (URLs, headers, cookies, bodies up to 64 KB) is untrusted and
   handled like a log line; larger bodies are discarded unread past
   16 MB. Anyone may ask and get an answer, but findings become events
   (and so blocks) only from root and the web server's account, checked
   with `SO_PEERCRED`; another local user can't get an address blocked
   by forging requests. `Authorization` headers are dropped by nginx's
   snippet and ignored by the engine.
7. **The dashboard.** Served by local-api; its data needs the same token
   as `/decisions`, and its queries are refused if they could write.
   Attacker-controlled strings are only ever set as text, and the pages
   carry a strict Content-Security-Policy (no inline or third-party
   script). The token is kept in the browser tab's session storage (never
   on disk), so a script injected into the page could read it; the policy
   is what keeps such a script out. On loopback, local-api refuses
   requests whose `Host` names anything but this machine, so a web page
   that rebinds its own name to 127.0.0.1 can't read the API either.

## Built-in mitigations
- **Least privilege, one user per service.** The engine runs as
  `xdp-engine` and owns the database; `local-api`, the network-facing
  part, runs as `xdp-engine-api` and can only read it (group
  `xdp-engine-data`); the bouncers run as `xdp-engine-bouncer`. All have
  `NO_NEW_PRIVS`. `local-api` never runs as root; `bouncer-xdp` and
  `engine` are root only for setup. Afterwards `bouncer-xdp` and
  `local-api` hold no capabilities, `bouncer-nft` only `CAP_NET_ADMIN`,
  and `engine` none but `CAP_KILL` (the break-in watch stops a webshell's
  process; never a root process, and only the process it saw start), and
  `CAP_DAC_READ_SEARCH` only if a log can't be read without it. The engine's helper `engine-reset` keeps `CAP_NET_ADMIN`,
  but only reads fixed-size addresses from the engine and resets those
  peers' TCP connections; it parses no logs and no network input. None of the service users may use the control socket: only
  root and the `xdp-engine` group, which holds no service user. Code
  running inside `local-api` can't change the block list or command the
  engine. The systemd units add capability bounding sets and a read-only
  file system apart from each program's data
  ([ADR-0015](adr/0015-service-user.md)).
- **No blocking the world.** The bouncers refuse decisions wider than a
  /16 (IPv4) or /32 (IPv6) (`--min-prefix4`, `--min-prefix6`), and the
  console asks for `force` before allowing or blocking such a range.
- **System call filter.** Once set up, every daemon installs a seccomp
  filter (`syscall_filter.h`) that refuses debugging other processes,
  mounting, namespaces (`unshare`, `setns`, and `clone` with namespace
  flags; `clone3` answers ENOSYS), io_uring, kernel modules, kexec,
  reboot, swap, setting the clock, raw I/O ports and the kernel keyring,
  and ends the process on system calls from another ABI. `local-api` also
  refuses `bpf()`. The filter carries over to `nft` and
  `journalctl`, which the daemons start. The systemd units add a
  `SystemCallFilter=` of their own from the first instruction.
- **Validated addresses.** Every address from a log line, a command or
  Local API is parsed into one canonical form, IPv4 or IPv6, before use;
  anything else is rejected ([ADR-0014](adr/0014-ipv6-and-ranges.md)).
- **Allowlist wins.** Loopback, the host's own addresses (both families),
  the default gateways and `--allow` entries are allow-listed in the
  kernel, and a manual block overlapping the allowlist is refused.
- **Spoofed bans (BanGuard).** Kernel signals (scans, sweeps, floods)
  come from bare packets whose source can be forged to get a chosen
  address blocked. They only alert by default. Where configured to block,
  they add to a per-source score and cause at most a short, unescalated
  block, from their own budget. Addresses on the never-block list
  (loopback, own addresses, gateways, DNS resolvers, logged-in SSH peers
  (looked up every minute: someone who logs in with stolen credentials
  joins it, which is why `SSH_LOGIN_AFTER_FAILURES` alerts),
  `--allow`, `--never-block`, as addresses or ranges) are never blocked
  automatically, and no `/24` (IPv4) or `/48` (IPv6) gets more than 8
  automatic blocks per 10 minutes (past that, a confirmed IPv6 attack
  blocks the whole `/48` unless it holds a never-block address; forged
  signals never do). Signals that need a completed
  handshake (SSH, HTTP) block on their own.
- **Floods can't drown the pipeline.** The kernel sends findings through a
  ring buffer with a per-CPU, per-kind budget per second; excess is
  counted, not queued.
- **Forged traffic can't fill the disk.** The engine stores at most 60
  forgeable kernel events per type and 30 alerts per rule built on them
  each minute; the rest still feed the rules but aren't stored or acted
  on, and the count is logged. The database's history is cut back, oldest
  first, past `--db-max-mb` (1024), and below 256 MB free on its file
  system events and alerts stop being stored while decisions still are.
- **sshd entries from journald are checked.** Only entries journald itself
  records as written by root processes named `sshd` or `sshd-session` are
  read; the name a sender gives itself (`logger -t sshd`) is ignored.
- **Web logs are inspected in full.** Lines up to 256 KB are parsed whole,
  however much nginx's `\xHH` escaping lengthens them; longer ones raise
  `HTTP_OVERSIZED` for their client.
- **Expiry in two places.** Local API lists only decisions that are still
  active, and each kernel block entry also carries its expiry:
  `bouncer-xdp` removes expired entries every poll even when Local API is
  down, and the XDP program ignores an expired entry it meets.
- **Fail static.** If Local API is unreachable, bouncers leave the current
  blocks in place rather than dropping them all or blocking everyone.
  Enforcement survives a bouncer stop, restart or upgrade (pinned maps and
  link, the program swapped in place; the nftables table persists).
  Detaching is an explicit `cleanup` or `uninstall.sh`.
- **Self-repair.** `bouncer-nft` re-reads its table every poll and rebuilds
  anything flushed or deleted.
- **SSH log injection.** The client chooses the user name, and for key
  certificates and hostbased logins part of the text after `ssh2:`
  (a certificate's ID, a client host name). Neither can redirect a ban:
  for methods that write nothing after `ssh2` the line must end there and
  the last address is taken; for the others the user name may hold no
  spaces, so the first is ([detection](detection.md#who-the-parser-blames)).
- **Subnet-wide guessing** blocks each address taking part, never the
  /24, so carrier NAT neighbours who don't fail logins are untouched.
- **Risk across services** ignores alerts built on forgeable packets, so a
  forged scan can't add to an innocent address's score.
- **Rule packs** read other services' logs. Each pack's parser takes the
  address from a place the client can't write to (before the client's
  text, at a fixed end of line, a structured field, or after a one-word
  user name), and tests forge it in each ([packs](packs.md#who-the-parser-blames)).
  A pack reading the journal takes entries only from the service's own
  programs and accounts (journald's `_COMM` and `_UID`). A pack reading a
  syslog file has the same limit as auth.log below: a local user can write
  lines to it. `sudo` pack alerts can't block anyone.

- **Downloaded blocklists can't cut the host off.** A list (or someone
  who controls its server) could name anything. Before a list is blocked,
  private and reserved ranges, anything overlapping the allowlist or the
  never-block list, and entries wider than a /8 are taken out; at most
  150,000 ranges in all. Downloads are https only, capped at 64 MB, and
  replace the copy only when complete. Lists are off until turned on, and
  nothing is blocked in detect mode ([lists](lists.md)).

## Known limitations
- **The break-in watch is a tripwire, not a sandbox.** It knows the usual
  shells, tools and miners by name; a renamed binary under the web server
  is missed (its odd connections out are not). A process that is gone
  before `/proc` is read is missed. Reverse shells to ports 80 and 443
  look like API calls. Its `unless` patterns for PHP's `mail()` match the
  start of the command, so `sh -c "sendmail; nc ..."` passes as the
  shell, though `nc` itself, started under it, is still caught. Root can
  stop the engine. See [the break-in watch](break-in.md).
- **Distributed spoofed floods.** Per-source limits don't stop a flood
  spread thinly over many forged sources. The whole-host surge detector
  raises an alert for that case but can't attribute it to a source, so it
  blocks nothing.
- **An IPv6 attacker with many /48s** is many sources, as an IPv4 attacker
  with many addresses is. Rotating inside one `/64` doesn't help: rules
  count an IPv6 source by its `/64` (`--ipv6-prefix`). Rotating `/64`s
  inside one `/48` works until the per-neighbourhood cap: after 8 blocks
  there, a further confirmed attack blocks the whole `/48`.
- **No encrypted-payload inspection.** TLS traffic is only seen through
  application logs, and DNS over HTTPS or TLS doesn't appear in the DNS
  query log, so a tunnel over it isn't seen.
- **Log files can be forged by local users.** Where sshd logs to a file
  through rsyslog, any local user can write lines in its format with
  `logger`, and get an address blocked. Prefer journald (the default when
  there is no `/var/log/secure`), where the sender is checked.
- **`CAP_DAC_READ_SEARCH` is broad.** The engine keeps it, and can read any
  file, where a log it reads is root-only (`/var/log/secure` on Fedora with
  rsyslog). With journald, or logs readable through a group, it's dropped.
- **One decision store.** Several hosts' bouncers can share one Local API
  (see the multi-host lab), but detection state isn't shared between
  engines.
