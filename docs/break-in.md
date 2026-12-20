# The break-in watch

The other rules catch attacks being tried. This one catches an attack that
worked: a webshell running, a miner started, a key or a cron job left
behind for later. It runs inside the engine (`src/engine/host_watch.h`,
the checks in `host_checks.h`), on by default; `--host-watch off` turns it
off.

## What it watches

| Rule | What happened | What the engine does |
|---|---|---|
| `HOST_WEB_SHELL` (critical) | the web server's account started a shell, a network tool (`nc`, `socat`, `curl`, `wget`, ...) or an interpreter (`python`, `perl`, ...), with a web server process (`nginx`, `apache2`, `httpd`, `php-fpm*`, `php-cgi*`, `uwsgi`, `gunicorn`, `caddy`, ...) among its first four parents | kills the process |
| `HOST_MINER` (critical) | a crypto miner started, under any account: by name (`xmrig`, `kinsing`, `kdevtmpfsi`, ...) or by its command line (`stratum+tcp://`, `--donate-level ... -o`) | kills the process |
| `HOST_WEBSHELL_FILE` (critical) | a script (`.php`, `.phtml`, `.phar`, `.jsp`, `.asp(x)`, `.cgi`, ...) written under a web root holds webshell code (eval of decoded or request data, a command from the request, a function named by the request, known shells by name), or any script with code was written into an uploads folder | alerts |
| `HOST_WEBSHELL_USED` (critical) | an address requested a webshell found above | blocks the address for a day |
| `HOST_WEB_OUTBOUND` (high) | the web server's account connected to a public address on a port web applications don't use (anything but web, DNS, mail, databases, caches, NTP, LDAP): a reverse shell or a download | blocks the remote address for a day |
| `HOST_WEB_LISTEN` (critical) | the web server's account opened a new port on a public address: a bind shell. Ports it already had when the engine started don't count | alerts |
| `HOST_SSH_KEY` (high) | a key was added to `~/.ssh/authorized_keys` of root or anyone under `/home` | alerts |
| `HOST_CRON` (medium) | a cron job was written (`/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, the cron spool) | alerts |
| `HOST_WEB_CRON` (critical) | the same, for the web server's account | alerts |
| `HOST_WEB_ROOT` (critical) | root by way of the web server's account: it ran a set-user-ID program as root (`sudo`, `su`, `pkexec`), or one of its processes started a program running as root, which is what a kernel exploit's shell looks like | alerts |
| `HOST_MEMFD_EXEC` (critical) | the web server's account ran a program from memory (`memfd_create` and `fexecve`, or `execve("/proc/self/fd/N")`): fileless malware, nothing on disk to find | kills the process |
| `HOST_KERNEL_MODULE` (high) | a kernel module loaded, after the engine started, that is unsigned or built outside the kernel tree (taint letters `E`, `O`, `F`, `P`): how rootkits get into the kernel | alerts |

The web server accounts are `www-data`, `nginx`, `apache`, `http`, `_www`,
`wwwrun`, `lighttpd`, `caddy` and any `--inline-user`. Web roots are
`/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html` and
`/var/lib/nginx/html`, those that exist; `--web-root DIR` (repeatable)
replaces them.

## How

- **Processes:** the kernel's process events (the proc connector, a
  netlink socket subscribed as root at start). On each program start the
  engine reads `/proc/PID` (name, account, command line, start time) and
  its parents'. No eBPF and no audit rules.
- **Files:** inotify on each web root and every folder under it (new
  folders are added as they appear; at most 50,000), on each `~/.ssh` and
  on the cron folders. A script is checked once it is written; up to its
  first 512 KB are read.
- **Sockets:** `/proc/net/tcp` and `tcp6` every 5 seconds. Each
  connection is reported once.
- **Root:** at each program start the engine compares the real and
  effective user IDs in `/proc/PID/status`, and the parent's. User ID
  changes on their own are not used: root dropping to a web account
  (`sudo -u nginx ...`, a service starting its workers) passes through
  "real nginx, effective root" on the way.
- **Programs run from memory:** after it drops root, the engine can't read
  another account's `/proc/PID/exe`, so it goes by the name the kernel
  gives such a program: `memfd:NAME` (`fexecve`), or just a number
  (`execve("/proc/self/fd/3")`).
- **Modules:** the kernel's uevents (`add@/module/NAME`, a netlink socket
  opened at start), then `/sys/module/NAME/taint`.

## Killing

The `kill` step (playbooks.yaml) stops the process the alert names, only in
enforce mode; in detect mode it logs `would kill`. Before killing it
checks that the process still has the start time it had when it was seen,
so a reused process number is never killed. It never kills a root process
or pid 1. `engine-cli rule simulate HOST_WEB_SHELL` keeps the alert and
skips the kill.

To kill, the engine keeps one capability, `CAP_KILL`, after it gives up
root. It doesn't keep the right to read other accounts' files for this
watch: if it can't read an `authorized_keys` file later, it reports that
the file changed without counting the keys.

## Ordinary things it leaves alone

- PHP's `mail()` runs `sh -c /usr/sbin/sendmail ...`; applications run
  `sh -c "command -v ..."` to find programs. `HOST_WEB_SHELL` has an
  `unless:` list (RE2 patterns on the event's detail) for these. Add yours
  there, or `engine-cli ignore HOST_WEB_SHELL user=www-data` for an
  account whose job it is to run commands (a CI runner, say).
- An admin's `sudo -u www-data sh` has `sudo` above it, not a web server.
- Root's children of a web server (Apache's piped logs, nginx's binary
  upgrade) are root's, not the web account's.
- `"<?php // Silence is golden"` files that plugins put in upload folders
  do nothing and don't count.
- An app server that already listened on a public port when the engine
  started.
- Programs run from memory and set-user-ID helpers are everyday things on
  a desktop (KWin, browsers, `fusermount3`), so those two checks only look
  at the web server's accounts. PAM's `unix_chkpwd`, `ping` and
  `fusermount` don't count as root by way of a web account.
- Modules loaded before the engine started (your NVIDIA or VirtualBox
  driver at boot) aren't reported. One that loads later is, signed by you
  or not: `engine-cli ignore HOST_KERNEL_MODULE` silences it.

## What it can't see

- Root gained without a program start or a user ID change in the web
  account's processes: a kernel exploit that only changes credentials
  inside the kernel shows up at the next program it starts, not before.
- A program run from memory and then renamed (`prctl(PR_SET_NAME)`).

- A shell or tool that isn't on the list (a compiled binary named
  something else) under the web server. Its network connections out are
  still seen on unusual ports.
- A process that has already ended (or started another program) when
  the engine reads `/proc` for it, a few milliseconds after it started.
  Its parent or the next command is usually still seen.
- A webshell that needs no new process (PHP code that reads files or
  talks to the database). `HOST_WEBSHELL_FILE` catches it when it is
  written under a web root, if its code matches.
- Reverse shells to ports 80 and 443. Web applications call APIs on
  those all day; telling them apart needs more than a port.
- Changes made by root with the engine's own privileges taken away (an
  attacker who is already root can stop the engine).
