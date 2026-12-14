# ADR 0015: Run as an unprivileged service user

## Status
Accepted. Builds on ADR-0006 (capability drop), which it completes.

## Context

ADR-0006 made every long-running binary drop the capabilities it no
longer needed once its privileged setup was done. That left each of them
running as uid 0 with an empty capability set. Uid 0 still owns every
root-owned file on the system, and ordinary permission checks let a file's
owner rewrite it: a bug in log parsing or HTTP handling could still change
`/etc` or replace the programs in `/opt`.

There was also no supported way to run the stack as services. The one
unit file started only the engine, as root, and the non-root recipe in
the docs asked the operator to create users and run `setpriv` by hand.

The engine's control socket was root-only (`0600`), so every `engine-cli`
command needed `sudo`.

## Decision

**Switch user after setup** (`privdrop.h`). A program given
`--user NAME` does its privileged setup as root, then:

1. drops the capability bounding set to what it will keep,
2. sets `PR_SET_KEEPCAPS`, then supplementary groups, gid and uid (real,
   effective and saved),
3. shrinks its capabilities to exactly the ones it keeps,
4. sets `PR_SET_NO_NEW_PRIVS`,
5. checks that switching back to root fails.

Any failed step stops the program. Then it installs a seccomp filter
(`syscall_filter.h`) on all its threads: a denylist, returning `EPERM`,
of calls none of the programs make once set up (ptrace and friends,
mount and the new mount API, unshare and setns, modules, kexec, reboot,
swap, the clock, raw I/O, the keyring, userfaultfd), and death for calls
from another ABI (32-bit or x32 on x86-64). A denylist rather than an
allowlist because the programs link libbpf, SQLite, OpenSSL and glibc,
whose exact calls change between versions, and a missed call in an
allowlist would stop the firewall. A failure to install it is a warning,
not a stop. The units also set `SystemCallFilter=` with the matching
systemd groups (`@debug` only for local-api, since libbpf's start-up
probes may use `perf_event_open`).

| Program | Setup as root | Keeps afterwards |
|---|---|---|
| Program | User | Setup as root | Keeps afterwards |
|---|---|---|---|
| `local-api` | `xdp-engine-api` (+ group `xdp-engine-data`) | none: started as its user by systemd | nothing |
| `bouncer-xdp` | `xdp-engine-bouncer` | load and attach XDP, pin maps | nothing |
| `bouncer-nft` | `xdp-engine-bouncer` | none beyond switching user | `CAP_NET_ADMIN` (ambient, for the `nft` it runs) |
| `engine` | `xdp-engine` (primary group `xdp-engine-data`) | open the pinned maps, create the control socket, hand its database and state folder to the user | `CAP_DAC_READ_SEARCH`, only if needed |

One user per program, so that taking over one doesn't give the others'
powers. In particular `local-api`, which parses HTTP from the network,
can only read the database: the folder is `2750 xdp-engine:xdp-engine-data`
and the files `0640`. SQLite can read a WAL database without write access
only while its `-wal` and `-shm` files exist, so the engine keeps them
when it closes the database (`SQLITE_FCNTL_PERSIST_WAL`).

The engine starts with `CAP_DAC_READ_SEARCH`, then tries each log and its
folder without it. If all can be read, it gives the capability up for
good; if not, it keeps it and names the logs that need it.
`/var/log/secure` is `0600 root` on Fedora with rsyslog; with journald the
service user reads the journal through group `systemd-journal`, which
`install.sh` adds it to (and `adm`, which owns `auth.log` and nginx logs
on Debian and Ubuntu).

**Control socket.** `/run/xdp_engine.sock` is owned by root and group
`xdp-engine`, mode `0660`, when that group exists (otherwise `0600` as
before). The engine also checks the peer's credentials: root, or a member
of the group. Not its own user: no service user is in the group, so a
broken-into service can't send commands. `engine-cli` explains whether the engine
isn't running or the caller lacks access.

**Services** (`deploy/systemd/`): `xdp-engine-api`, `xdp-engine-bouncer`,
`xdp-engine` and the alternative `xdp-engine-nft`. Each has a
`CapabilityBoundingSet` limited to its setup needs, `ProtectSystem=strict`
with only its data paths writable, and the other `Protect*`/`Restrict*`
options that don't interfere with BPF. Settings live in
`/etc/xdp-engine/xdp-engine.env`.

**Installer** (`install.sh`): builds as the user who ran `sudo`, never as
root; creates the three users and the groups `xdp-engine` (people) and
`xdp-engine-data` (may read the database), and takes the engine's user out
of `xdp-engine` on upgrade; installs the programs root-owned under
`/opt/xdp-engine`, data under `/var/lib/xdp-engine` (owned by
`xdp-engine`, readable by `xdp-engine-data`) and settings readable only by
root and `xdp-engine`; writes the settings file once, with random tokens;
and adds the invoking user to both groups.

**Start-up order.** The engine waits up to 20 s for `bouncer-xdp`'s pinned
link (pinned last, after every map, so its presence means "ready") and
refuses to start if the link is attached to a different interface.
`bouncer-xdp` likewise refuses to resume an attachment left on another
interface.

## Consequences

- Membership of `xdp-engine` is control of the engine: members can block,
  unblock, allow and switch modes. Treat it as an admin group, for people
  only.
- `CAP_DAC_READ_SEARCH`, where still kept, is broad for reading. Groups
  are used first; the capability only covers logs that are root-only.
- The engine's database must be in a folder the service user can write
  (SQLite creates `-wal` and `-shm` files next to it); the engine refuses
  `--user` with a `--db` it couldn't keep writing.
- Running from a source checkout as root, without `--user`, still works
  as before (capabilities dropped, uid 0 kept), which the demo scripts
  use.

## Verification

Unit tests switch users in a child process (when run as root) and check
uid, gid, the kept capability, `NO_NEW_PRIVS`, that switching back fails,
and that a root-only file can be read but not written. Other tests
install the system call filter in a child and check that the refused calls
fail with `EPERM` (also from a thread started earlier), that files,
sockets, threads and running another program still work, and that a
32-bit call ends the process. The first start
under real systemd on Fedora found that the engine's bounding set lacked
`CAP_DAC_OVERRIDE`/`CAP_FOWNER`, which root needs to work inside a folder
owned by `xdp-engine` before switching; that was fixed and confirmed by
reproducing the unit's bounding set with `setpriv`. On the same machine
all three services then ran as `xdp-engine` and `engine-cli` worked for a
group member without `sudo`.
