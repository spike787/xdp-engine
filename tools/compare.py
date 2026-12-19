#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""xdp-engine against fail2ban, fail2ban-rs, reaction, CrowdSec and Inner
Warden, on the same SSH attacks.

    make && sudo tools/compare.py [--runs N] [--lines N] [--tools engine,fail2ban,...]
    sudo tools/install_rivals.sh      # fail2ban-rs, reaction, Inner Warden into /opt/xe-rivals

Each tool runs on its own, with its own copy of its settings, reading a
private log file, on a virtual network (a veth pair and a namespace) like
tools/bench.sh's. Two measurements per tool:

  1. Time to block. A burst of 10 failed SSH logins from one address is
     written to the log at once (more than any of the tools needs), and the
     attacker tries to connect every 0.3 ms or so; the time is from the
     write to the first refused connection. --runs times, a new address each.
  2. A heavy log. --lines failed logins from many addresses, 2 each
     (under every tool's threshold, so nothing is blocked), then one attack
     burst. Measured: the time from writing the first line until the
     attacker is blocked (so the tool has read everything), the CPU time
     all the tool's processes used, and their peak memory (sum of resident
     set sizes).

Settings are each tool's defaults where they matter: fail2ban's sshd jail
(maxretry 5, backend auto, which uses inotify when pyinotify is
installed) banning with nftables-allports; fail2ban-rs's sshd jail from
its default config (max_retry 5 in 10 minutes), nftables, all ports;
reaction with the SSH filter from its README (3 tries in 6 hours) banning
into an nftables set; CrowdSec's sshd collection with the nftables
firewall bouncer and its default 10 s update_frequency, and again with
1 s; Inner Warden's sensor (auth log collector, ssh_bruteforce detector:
8 in 5 minutes) and agent, which blocks only when its AI decides to: here
a local Ollama model (--ollama-model), with its block-ip-nftables skill;
xdp-engine as installed (XDP). Addresses come from 198.18.0.0/15, which no
tool allow-lists by default (Inner Warden skips private and documentation
addresses, not these). Inner Warden's CPU time and memory include
Ollama's, which does its deciding.

Needs root, iproute2, nft, a built tree for xdp-engine, fail2ban-server
for fail2ban, crowdsec + cscli + crowdsec-firewall-bouncer for CrowdSec;
fail2ban-rs, reaction and Inner Warden from PATH or /opt/xe-rivals/bin
(tools/install_rivals.sh), Ollama with a model for Inner Warden. Tools that
aren't installed are skipped. Refuses to run while xdp-engine's services
have an XDP program pinned.
"""
import argparse
import os
import random
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

NS, H, G = "xe-cmp", "xe-cmp-h", "xe-cmp-g"
HOST_IP = "198.51.100.1"
PROBE_PORT = 8099
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIN = "/sys/fs/bpf/xdp_engine/link_xdp_firewall"
RIVALS = "/opt/xe-rivals/bin"  # tools/install_rivals.sh
OLLAMA = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
if not OLLAMA.startswith("http"):
    OLLAMA = "http://" + OLLAMA


def find_bin(name):
    """A program from PATH, or from /opt/xe-rivals/bin."""
    found = shutil.which(name)
    if found:
        return found
    p = os.path.join(RIVALS, name)
    return p if os.access(p, os.X_OK) else None


def run(*args, check=True, quiet=False, **kw):
    if quiet:
        kw.setdefault("stdout", subprocess.DEVNULL)
        kw.setdefault("stderr", subprocess.DEVNULL)
    return subprocess.run(list(args), check=check, **kw)


def must(*args):
    """Runs a setup command; on failure, raises with what it printed."""
    r = subprocess.run(list(args), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed:\n{(r.stdout + r.stderr).strip()[-1500:]}")
    return r.stdout


def out(*args):
    r = subprocess.run(list(args), capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


def wait_for(fn, secs, what):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        try:
            if fn():
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {what}")


def tcp_open(host, port):
    try:
        socket.create_connection((host, port), timeout=0.5).close()
        return True
    except OSError:
        return False


# ---- the network --------------------------------------------------------

def net_up(addresses):
    net_down()
    run("ip", "netns", "add", NS)
    run("ip", "link", "add", H, "type", "veth", "peer", "name", G)
    run("ip", "link", "set", G, "netns", NS)
    run("ip", "addr", "add", f"{HOST_IP}/24", "dev", H)
    run("ip", "link", "set", H, "up")
    run("ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up")
    run("ip", "netns", "exec", NS, "ip", "addr", "add", "198.51.100.2/24", "dev", G)
    for a in addresses:
        run("ip", "netns", "exec", NS, "ip", "addr", "add", f"{a}/15", "dev", G)
    run("ip", "netns", "exec", NS, "ip", "link", "set", G, "up")
    run("ip", "route", "add", "198.18.0.0/15", "dev", H)


def net_down():
    run("ip", "link", "del", H, check=False, quiet=True)
    run("ip", "netns", "del", NS, check=False, quiet=True)


# Runs in the namespace: writes `lines` to `log` (the last one separately),
# then connects from `src` until refused. Prints the seconds to the first
# refused connection from the last line's write and from the first's.
PROBE = r"""
import errno, socket, sys, time
host, port, src, log, path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
lines = open(path, encoding="utf-8").read().splitlines(True)
def connects():
    # Only a refused or unanswered connection is a block. Hundreds of
    # connections a second use up the source's ports after a while
    # (EADDRNOTAVAIL): that is waiting for one, not being blocked.
    while True:
        try:
            socket.create_connection((host, port), timeout=0.2, source_address=(src, 0)).close()
            return True
        except OSError as e:
            if e.errno in (errno.EADDRNOTAVAIL, errno.EADDRINUSE):
                time.sleep(0.05)
                continue
            return False
if not connects():
    print("unreachable"); sys.exit()
with open(log, "a") as f:
    t_first = time.monotonic()
    f.writelines(lines[:-1])
    f.flush()
    f.write(lines[-1])
    t0 = time.monotonic()
    f.flush()
limit = float(sys.argv[6])
while True:
    t = time.monotonic() - t0
    if not connects():
        break
    if t > limit:
        print("timeout"); sys.exit()
    time.sleep(0.0002)
print(f"{t:.6f} {t + (t0 - t_first):.6f}")
"""


def stamp():
    return time.strftime("%b %e %H:%M:%S")


def attack_lines(src, n=10):
    s = stamp()
    return [f"{s} cmp sshd[4242]: Failed password for root from {src} port {50000 + i} ssh2\n" for i in range(n)]


def probe(log, src, lines, limit, work):
    path = os.path.join(work, "probe-lines.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    r = subprocess.run(["ip", "netns", "exec", NS, sys.executable, "-c", PROBE, HOST_IP, str(PROBE_PORT), src, log,
                        path, str(limit)], capture_output=True, text=True)
    s = r.stdout.strip()
    try:
        last, first = (float(x) for x in s.split())
        return last, first
    except ValueError:
        return None if s in ("timeout", "") else s


# ---- process accounting -------------------------------------------------

def children(pid):
    found = []
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{tid}/children") as f:
                found += [int(c) for c in f.read().split()]
    except OSError:
        pass
    return found


def tree(pids):
    seen, todo = set(), list(pids)
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        todo += children(p)
    return seen


def cpu_seconds(pids):
    hz = os.sysconf("SC_CLK_TCK")
    total = 0
    for p in pids:
        try:
            with open(f"/proc/{p}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            total += sum(int(x) for x in fields[11:15])  # utime stime cutime cstime
        except OSError:
            pass
    return total / hz


def rss_mb(pids):
    total = 0
    for p in pids:
        try:
            with open(f"/proc/{p}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        total += int(line.split()[1])
        except OSError:
            pass
    return total / 1024


class Sampler(threading.Thread):
    def __init__(self, roots):
        super().__init__(daemon=True)
        self.roots, self.peak, self.stop = roots, 0.0, threading.Event()

    def run(self):
        while not self.stop.is_set():
            self.peak = max(self.peak, rss_mb(tree(self.roots)))
            time.sleep(0.05)


# ---- the tools ----------------------------------------------------------

class Tool:
    name = ""
    procs = []

    def __init__(self, work):
        self.work = os.path.join(work, self.key)
        os.makedirs(self.work, exist_ok=True)
        self.log = os.path.join(self.work, "auth.log")
        open(self.log, "w").close()
        os.chmod(self.log, 0o644)
        self.procs = []

    # How long the time-to-block runs wait before calling an attack missed.
    block_limit = 60

    def helper_pids(self):
        """Processes counted in the tool's numbers that aren't its own (Ollama)."""
        return []

    def note(self):
        """A line about what the tool did, for the report, or ''."""
        return ""

    def spawn(self, args, name, env=None, cwd=None):
        f = open(os.path.join(self.work, f"{name}.out"), "w")
        p = subprocess.Popen(args, stdout=f, stderr=subprocess.STDOUT, env={**os.environ, **(env or {})},
                             start_new_session=True, cwd=cwd)
        self.procs.append(p)
        return p

    def pids(self):
        return [p.pid for p in self.procs if p.poll() is None]

    def stop(self):
        for p in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass
        for p in self.procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
        self.procs = []
        self.cleanup()

    def cleanup(self):
        pass

    def tail(self):
        txt = ""
        for n in sorted(os.listdir(self.work)):
            if n.endswith(".out") or n.endswith(".log") and n != "auth.log":
                with open(os.path.join(self.work, n), errors="replace") as f:
                    txt += f"--- {n}\n" + "".join(f.readlines()[-8:])
        return txt


class Engine(Tool):
    key, name = "engine", "xdp-engine"
    sock = "/run/xe-cmp.sock"

    @staticmethod
    def available():
        return all(os.access(os.path.join(REPO, "build", b), os.X_OK) for b in ("engine", "local-api", "bouncer-xdp"))

    def version(self):
        rev = out("git", "-C", REPO, "rev-parse", "--short", "HEAD")
        return f"git {rev}" if rev and " " not in rev else "this tree"

    def start(self):
        b = os.path.join(REPO, "build")
        os.makedirs(os.path.join(self.work, "db"), exist_ok=True)
        os.makedirs(os.path.join(self.work, "state"), exist_ok=True)
        env = {"LOCAL_API_TOKEN": "cmp", "LOCAL_API_BOUNCER_TOKEN": "cmp-b"}
        self.spawn([f"{b}/local-api", os.path.join(self.work, "db/engine.db"), "18091"], "local-api", env)
        self.spawn([f"{b}/bouncer-xdp", H, "--lapi-url", "http://127.0.0.1:18091", "--state-entries", "4096"],
                   "bouncer-xdp", env)
        wait_for(lambda: os.path.exists(PIN), 20, "bouncer-xdp")
        self.spawn([f"{b}/engine", H, "--enforce", "--auth-log", self.log, "--inline-check", "off",
                    "--db", os.path.join(self.work, "db/engine.db"), "--state-dir", os.path.join(self.work, "state")],
                   "engine", {"XDP_ENGINE_SOCKET": self.sock})
        wait_for(lambda: os.path.exists(self.sock), 30, "the engine")
        time.sleep(1)

    def cleanup(self):
        run(os.path.join(REPO, "build/bouncer-xdp"), "cleanup", H, check=False, quiet=True)
        if os.path.exists(self.sock):
            os.unlink(self.sock)


class Fail2ban(Tool):
    key, name = "fail2ban", "fail2ban"

    @staticmethod
    def available():
        return shutil.which("fail2ban-server") and os.path.isdir("/etc/fail2ban/filter.d")

    def version(self):
        v = out("fail2ban-server", "--version").splitlines()
        backend = "?"
        try:  # what "backend = auto" picked, from fail2ban's own log
            with open(os.path.join(self.work, "fail2ban.log"), errors="replace") as f:
                for line in f:
                    if "uses " in line and "sshd" in line:
                        backend = line.rsplit("uses ", 1)[1].split()[0]
        except OSError:
            pass
        return (v[0] if v else "?") + f" (backend auto: {backend})"

    def start(self):
        conf = os.path.join(self.work, "conf")
        if os.path.exists(conf):
            shutil.rmtree(conf)
        shutil.copytree("/etc/fail2ban", conf, ignore=shutil.ignore_patterns("jail.d", "fail2ban.d", "*.local"))
        os.makedirs(os.path.join(conf, "jail.d"))
        self.sockp = os.path.join(self.work, "f2b.sock")
        with open(os.path.join(conf, "fail2ban.local"), "w") as f:
            f.write(f"[Definition]\nlogtarget = {self.work}/fail2ban.log\nsocket = {self.sockp}\n"
                    f"pidfile = {self.work}/f2b.pid\ndbfile = :memory:\n")
        with open(os.path.join(conf, "jail.local"), "w") as f:
            f.write("[DEFAULT]\nbackend = auto\nbanaction = nftables-allports\n"
                    "banaction_allports = nftables-allports\nignoreip = 127.0.0.1/8 ::1\n\n"
                    f"[sshd]\nenabled = true\nbackend = auto\nlogpath = {self.log}\n")
        self.conf = conf
        self.spawn(["fail2ban-server", "-f", "-x", "-c", conf, "-s", self.sockp, "-p", f"{self.work}/f2b.pid"],
                   "fail2ban-server")
        wait_for(lambda: run("fail2ban-client", "-c", conf, "-s", self.sockp, "ping", check=False,
                             quiet=True).returncode == 0, 30, "fail2ban")
        time.sleep(1)

    def cleanup(self):
        run("nft", "delete", "table", "inet", "f2b-table", check=False, quiet=True)


class Fail2banRs(Tool):
    key, name = "fail2ban-rs", "fail2ban-rs"

    @staticmethod
    def available():
        return find_bin("fail2ban-rs")

    def version(self):
        return out(find_bin("fail2ban-rs"), "--version").splitlines()[0] + " (nftables, all ports)"

    def start(self):
        self.conf = os.path.join(self.work, "config.toml")
        self.sockp = os.path.join(self.work, "f2brs.sock")
        # Its default sshd jail, reading our log, banning on every port.
        with open(self.conf, "w") as f:
            f.write(f"""[global]
state_file = "{self.work}/state.bin"
socket_path = "{self.sockp}"

[jail.sshd]
enabled = true
log_path = "{self.log}"
date_format = "syslog"
filter = [
    'sshd\\[\\d+\\]: Failed password for .* from <HOST>',
    'sshd\\[\\d+\\]: Invalid user .* from <HOST>',
    'sshd\\[\\d+\\]: Connection closed by authenticating user .* <HOST>',
]
port = []
protocol = "tcp"
max_retry = 5
find_time = "10m"
ban_time = "1h"
backend = "nftables"
ignoreip = ["127.0.0.1/8", "::1/128"]
ignoreself = true
""")
        b = find_bin("fail2ban-rs")
        self.spawn([b, "-c", self.conf, "run"], "fail2ban-rs")
        wait_for(lambda: run(b, "-c", self.conf, "status", check=False, quiet=True).returncode == 0, 30, "fail2ban-rs")
        time.sleep(1)

    def cleanup(self):
        run("nft", "delete", "table", "inet", "fail2ban-rs", check=False, quiet=True)


class Reaction(Tool):
    key, name = "reaction", "reaction"
    table = "xe-cmp-reaction"

    @staticmethod
    def available():
        return find_bin("reaction")

    def version(self):
        return out(find_bin("reaction"), "--version").splitlines()[0] + " (tail -F, nftables set)"

    def start(self):
        nft = os.path.join(self.work, "setup.nft")
        with open(nft, "w") as f:
            f.write(f"""table inet {self.table} {{
    set ban4 {{ type ipv4_addr; }}
    chain input {{ type filter hook input priority -10; ip saddr @ban4 drop; }}
}}
""")
        # The SSH filter from reaction's README (3 tries in 6 hours, unban
        # after 48 hours), banning into an nftables set. Programs by their
        # full path: reaction runs actions without searching PATH.
        nftb, tailb = shutil.which("nft"), shutil.which("tail")
        # Its database and lock file (since 2.7: /var/lib/reaction and
        # /run/reaction) in our folder.
        for d in ("state", "run"):
            os.makedirs(os.path.join(self.work, d), exist_ok=True)
        conf = os.path.join(self.work, "reaction.yml")
        with open(conf, "w") as f:
            f.write(f"""state_directory: '{self.work}/state'
runtime_directory: '{self.work}/run'
patterns:
  ip:
    type: ip
    ignore:
      - 127.0.0.1
      - ::1
start:
  - ['{nftb}', '-f', '{nft}']
stop:
  - ['{nftb}', 'delete', 'table', 'inet', '{self.table}']
streams:
  ssh:
    cmd: ['{tailb}', '-Fn0', '{self.log}']
    filters:
      failedlogin:
        regex:
          - 'authentication failure;.*rhost=<ip>'
          - 'Failed password for .* from <ip>'
          - 'Invalid user .* from <ip>'
        retry: 3
        retryperiod: '6h'
        actions:
          ban:
            cmd: ['{nftb}', 'add', 'element', 'inet', '{self.table}', 'ban4', '{{ <ip> }}']
            ipv4only: true
          unban:
            cmd: ['{nftb}', 'delete', 'element', 'inet', '{self.table}', 'ban4', '{{ <ip> }}']
            after: '48h'
            ipv4only: true
""")
        os.chmod(conf, 0o600)
        b = find_bin("reaction")
        args = [b, "start", "-c", conf, "-l", "INFO"]
        self.spawn(args, "reaction", cwd=self.work)
        wait_for(lambda: run("nft", "list", "table", "inet", self.table, check=False, quiet=True).returncode == 0,
                 30, "reaction's table")
        time.sleep(1)

    def cleanup(self):
        run("nft", "delete", "table", "inet", self.table, check=False, quiet=True)


def ollama_models():
    """The models the local Ollama has, or [] when it isn't running."""
    import json
    import urllib.request
    try:
        with urllib.request.urlopen(OLLAMA + "/api/tags", timeout=3) as r:
            return [m["name"] for m in json.load(r).get("models", [])]
    except Exception:
        return []


class InnerWarden(Tool):
    key, name = "innerwarden", "Inner Warden"
    block_limit = 180  # an AI call per attack
    model = ""

    @staticmethod
    def available():
        return find_bin("innerwarden-sensor") and find_bin("innerwarden-agent") and ollama_models()

    def version(self):
        v = out(find_bin("innerwarden-agent"), "--version").splitlines()
        return (v[0] if v else "?") + f" (AI: Ollama {self.model}; nftables)"

    def helper_pids(self):
        o = out("pgrep", "-x", "ollama").split()
        return [int(x) for x in o if x.isdigit()]

    def pids(self):
        # Ollama does the deciding: its time and memory count too.
        return super().pids() + self.helper_pids()

    def note(self):
        """How many incidents its sensor raised and decisions its agent made."""
        data = os.path.join(self.work, "data")
        counts = {}
        for kind in ("incidents", "decisions"):
            n = 0
            for f in sorted(os.listdir(data)) if os.path.isdir(data) else []:
                if f.startswith(kind + "-") and f.endswith(".jsonl"):
                    with open(os.path.join(data, f), errors="replace") as fh:
                        n += sum(1 for line in fh if line.strip())
            counts[kind] = n
        return f"{counts['incidents']:,} incidents, {counts['decisions']:,} AI decisions over the whole run"

    def start(self):
        import json
        import urllib.request
        models = ollama_models()
        self.model = self.model or (models[0] if models else "")
        if not self.model:
            raise RuntimeError(f"no Ollama model at {OLLAMA}")
        # Its block-ip-nftables skill adds to the set blacklist of table inet
        # filter, which must exist and drop: made here, removed after.
        self.made_table = run("nft", "list", "table", "inet", "filter", check=False, quiet=True).returncode != 0
        if not self.made_table and run("nft", "list", "set", "inet", "filter", "blacklist", check=False,
                                       quiet=True).returncode == 0:
            raise RuntimeError("table inet filter already has a set blacklist (yours?); not touching it")
        must("nft", "add", "table", "inet", "filter")
        must("nft", "add", "set", "inet", "filter", "blacklist", "{ type ipv4_addr; }")
        must("nft", "add", "chain", "inet", "filter", "xe-cmp-iw",
             "{ type filter hook input priority -10; }")
        must("nft", "add", "rule", "inet", "filter", "xe-cmp-iw", "ip", "saddr", "@blacklist", "drop")
        data = os.path.join(self.work, "data")
        os.makedirs(data, exist_ok=True)
        sensor = os.path.join(self.work, "sensor.toml")
        with open(sensor, "w") as f:
            f.write(f"""[agent]
host_id = "xe-cmp"

[output]
data_dir = "{data}"
write_events = true

[collectors.auth_log]
enabled = true
path = "{self.log}"

[detectors.ssh_bruteforce]
enabled = true
threshold = 8
window_seconds = 300
""")
        agent = os.path.join(self.work, "agent.toml")
        with open(agent, "w") as f:
            f.write(f"""[ai]
enabled = true
provider = "ollama"
model = "{self.model}"
base_url = "{OLLAMA}"

[responder]
enabled = true
dry_run = false
block_backend = "nftables"
allowed_skills = ["block-ip-nftables"]
""")
        # Loaded into memory first, as the other tools are started first.
        req = urllib.request.Request(OLLAMA + "/api/generate", method="POST",
                                     data=json.dumps({"model": self.model, "prompt": "ok", "stream": False,
                                                      "keep_alive": "30m"}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            r.read()
        self.spawn([find_bin("innerwarden-sensor"), "--config", sensor], "sensor")
        self.spawn([find_bin("innerwarden-agent"), "--data-dir", data, "--config", agent], "agent",
                   {"OLLAMA_BASE_URL": OLLAMA})
        time.sleep(3)
        for p in self.procs:
            if p.poll() is not None:
                raise RuntimeError("Inner Warden stopped at start")

    def cleanup(self):
        if getattr(self, "made_table", False):
            run("nft", "delete", "table", "inet", "filter", check=False, quiet=True)
        else:
            run("nft", "delete", "chain", "inet", "filter", "xe-cmp-iw", check=False, quiet=True)
            run("nft", "delete", "set", "inet", "filter", "blacklist", check=False, quiet=True)


class CrowdSec(Tool):
    key, name = "crowdsec", "CrowdSec"
    port = 18086

    def __init__(self, work, update, key="crowdsec"):
        self.key = key
        super().__init__(work)
        self.update = update
        if key != "crowdsec":
            self.name = f"CrowdSec, bouncer every {update}"

    @staticmethod
    def available():
        return all(shutil.which(b) for b in ("crowdsec", "cscli", "crowdsec-firewall-bouncer")) and \
            os.path.exists("/etc/crowdsec/config.yaml")

    def version(self):
        v = [line for line in out("crowdsec", "-version").splitlines() if "version:" in line]
        b = [line for line in out("crowdsec-firewall-bouncer", "-V").splitlines() if "version" in line.lower()]
        cs = v[0].split("version:", 1)[1].strip() if v else "?"
        fw = b[0].split(":", 1)[-1].strip() if b else ""
        if fw in ("", "-"):  # some distribution builds don't carry it: ask the package manager
            for pkg in ("crowdsec-firewall-bouncer", "crowdsec-firewall-bouncer-nftables"):
                fw = out("dpkg-query", "-W", "-f", "${Version}", pkg) if shutil.which("dpkg-query") else \
                    out("rpm", "-q", "--qf", "%{VERSION}", pkg)
                if fw and "no packages" not in fw.lower() and "not installed" not in fw.lower():
                    break
                fw = "?"
        return f"{cs}, firewall bouncer {fw} (nftables, update_frequency {self.update})"

    def start(self):
        import yaml
        etc = os.path.join(self.work, "etc")
        for d in ("etc", "data", "log"):
            p = os.path.join(self.work, d)
            if os.path.exists(p):
                shutil.rmtree(p)
            os.makedirs(p)
        with open("/etc/crowdsec/config.yaml") as f:
            cfg = yaml.safe_load(f)
        hub = next(h for h in (cfg.get("config_paths", {}).get("hub_dir"), "/etc/crowdsec/hub",
                               "/var/lib/crowdsec/hub", "/usr/share/crowdsec/hub")
                   if h and os.path.exists(os.path.join(h, ".index.json")))
        for name in ("profiles.yaml", "simulation.yaml"):
            if os.path.exists(f"/etc/crowdsec/{name}"):
                shutil.copy(f"/etc/crowdsec/{name}", etc)
        if os.path.isdir("/etc/crowdsec/patterns"):
            shutil.copytree("/etc/crowdsec/patterns", os.path.join(etc, "patterns"))
        cfg["common"].update({"daemonize": False, "log_media": "file", "log_dir": os.path.join(self.work, "log")})
        cp = cfg["config_paths"]
        cp.update({"config_dir": etc, "data_dir": os.path.join(self.work, "data"), "hub_dir": hub,
                   "index_path": os.path.join(hub, ".index.json"),
                   "simulation_path": os.path.join(etc, "simulation.yaml")})
        cfg["crowdsec_service"]["acquisition_path"] = os.path.join(etc, "acquis.yaml")
        cfg["crowdsec_service"].pop("acquisition_dir", None)
        cfg["db_config"]["db_path"] = os.path.join(self.work, "data", "crowdsec.db")
        cfg["api"]["client"]["credentials_path"] = os.path.join(etc, "local_api_credentials.yaml")
        srv = cfg["api"]["server"]
        srv["listen_uri"] = f"127.0.0.1:{self.port}"
        srv["profiles_path"] = os.path.join(etc, "profiles.yaml")
        srv.pop("online_client", None)
        srv.pop("console_path", None)
        cfg.setdefault("prometheus", {})["enabled"] = False
        self.cfg = os.path.join(etc, "config.yaml")
        with open(self.cfg, "w") as f:
            yaml.safe_dump(cfg, f)
        with open(os.path.join(etc, "acquis.yaml"), "w") as f:
            f.write(f"filenames:\n  - {self.log}\nlabels:\n  type: syslog\n")
        cs = ["cscli", "-c", self.cfg]
        # Older cscli asks version.crowdsec.net which hub branch to use;
        # naming one skips that.
        probe_cs = subprocess.run(cs + ["parsers", "list"], capture_output=True, text=True)
        if "hub branch" in probe_cs.stdout + probe_cs.stderr:
            cs += ["--branch", "master"]
        # The sshd collection's parts: copied from the hub on disk when it
        # has them (CrowdSec loads every file in these folders), installed
        # (downloaded) with cscli otherwise.
        parts = {"parsers/s00-raw": ["syslog-logs"], "parsers/s01-parse": ["sshd-logs"],
                 "parsers/s02-enrich": ["dateparse-enrich"], "scenarios": ["ssh-bf", "ssh-slow-bf"]}
        missing = False
        for d, names in parts.items():
            os.makedirs(os.path.join(etc, d), exist_ok=True)
            for n in names:
                src = os.path.join(hub, d, "crowdsecurity", n + ".yaml")
                if os.path.exists(src):
                    shutil.copy(src, os.path.join(etc, d, n + ".yaml"))
                else:
                    missing = True
        if missing:
            must(*cs, "parsers", "install", "crowdsecurity/syslog-logs", "crowdsecurity/dateparse-enrich")
            must(*cs, "collections", "install", "crowdsecurity/sshd")
        must(*cs, "machines", "add", "cmp", "--auto", "--force")
        key = must(*cs, "bouncers", "add", "cmp-fw", "-o", "raw").strip().splitlines()[-1].strip()
        bcfg = os.path.join(self.work, "bouncer.yaml")
        with open(bcfg, "w") as f:
            f.write(f"""mode: nftables
pid_dir: {self.work}
update_frequency: {self.update}
daemonize: false
log_mode: file
log_dir: {self.work}/log
log_level: info
api_url: http://127.0.0.1:{self.port}/
api_key: {key}
disable_ipv6: false
deny_action: DROP
deny_log: false
supported_decisions_types:
  - ban
nftables:
  ipv4:
    enabled: true
    set-only: false
    table: crowdsec
    chain: crowdsec-chain
  ipv6:
    enabled: true
    set-only: false
    table: crowdsec6
    chain: crowdsec6-chain
""")
        self.spawn(["crowdsec", "-c", self.cfg], "crowdsec")
        wait_for(lambda: tcp_open("127.0.0.1", self.port), 60, "CrowdSec's local API")
        self.spawn(["crowdsec-firewall-bouncer", "-c", bcfg], "firewall-bouncer")
        wait_for(lambda: run("nft", "list", "table", "ip", "crowdsec", check=False, quiet=True).returncode == 0,
                 30, "the firewall bouncer's table")
        time.sleep(2)

    def cleanup(self):
        for fam, t in (("ip", "crowdsec"), ("ip6", "crowdsec6")):
            run("nft", "delete", "table", fam, t, check=False, quiet=True)


# ---- measuring ----------------------------------------------------------

def measure(tool, runs, lines, addr, work):
    result = {"name": tool.name, "version": "?"}
    try:
        tool.start()
        result["version"] = tool.version()
        times, lost = [], 0
        for _ in range(runs):
            time.sleep(random.uniform(0, 2))  # not in step with anything a tool polls
            src = next(addr)
            t = probe(tool.log, src, attack_lines(src), tool.block_limit, work)
            if isinstance(t, tuple):
                times.append(t[0])
            else:
                lost += 1
                if t not in (None,):
                    print(f"  {tool.name}: probe said {t}", file=sys.stderr)
        result["times"], result["lost"] = times, lost

        # The heavy log: under every threshold (reaction's README filter
        # bans at 3), then one attack.
        bulk, s = [], stamp()
        per_ip = 2
        for i in range(lines // per_ip):
            ip = f"198.19.{(i // 250) % 250 + 1}.{i % 250 + 1}" if i < 62500 else f"198.18.{200 + (i - 62500) // 250 % 50}.{i % 250 + 1}"
            user = f"u{i}"
            for j in range(per_ip):
                bulk.append(f"{s} cmp sshd[{1000 + i % 9000}]: Failed password for invalid user {user} from {ip} "
                            f"port {40000 + j} ssh2\n")
        src = next(addr)
        roots, helpers = tool.pids(), tool.helper_pids()
        sampler, hsampler = Sampler(roots), Sampler(helpers)
        sampler.peak = rss_mb(tree(roots))
        hsampler.peak = rss_mb(tree(helpers)) if helpers else 0.0
        sampler.start()
        if helpers:
            hsampler.start()
        cpu0 = cpu_seconds(tree(roots))
        hcpu0 = cpu_seconds(tree(helpers)) if helpers else 0.0
        t = probe(tool.log, src, bulk + attack_lines(src), 300, work)
        cpu = cpu_seconds(tree(roots)) - cpu0
        hcpu = cpu_seconds(tree(helpers)) - hcpu0 if helpers else 0.0
        for smp in (sampler, hsampler):
            smp.stop.set()
            if smp.is_alive():
                smp.join()
        result.update({"lines": len(bulk), "load_block": t[1] if isinstance(t, tuple) else None,
                       "cpu": cpu, "peak_mb": sampler.peak})
        if helpers:
            result.update({"helper_cpu": hcpu, "helper_mb": hsampler.peak})
        result["note"] = tool.note()
    except Exception as e:
        result["error"] = f"{e}\n{tool.tail()}"
    finally:
        tool.stop()
    return result


def fmt_s(x):
    if x is None:
        return "never"
    if x < 0.0001:
        return "under 0.1 ms"
    return f"{x * 1000:.1f} ms" if x < 0.01 else (f"{x * 1000:.0f} ms" if x < 1 else f"{x:.2f} s")


def report(results, runs):
    print(f"\n## Time to block, {runs} runs (burst of 10 failed SSH logins)\n")
    print("| Tool | Version | Min | Median | Max | Never blocked |")
    print("|---|---|---|---|---|---|")
    for r in results:
        t = sorted(r.get("times", []))
        cells = [fmt_s(t[0]), fmt_s(statistics.median(t)), fmt_s(t[-1])] if t else ["-", "-", "-"]
        print(f"| {r['name']} | {r['version']} | {' | '.join(cells)} | {r.get('lost', '-')} |")
    print("\n## A heavy log, then one attack\n")
    print("| Tool | Lines | Attacker blocked, from the first line written | CPU time | Lines per CPU second | "
          "Peak memory |")
    print("|---|---|---|---|---|---|")
    for r in results:
        if "cpu" not in r:
            print(f"| {r['name']} | - | - | - | - | - |")
            continue
        lps = r["lines"] / r["cpu"] if r["cpu"] > 0 else float("inf")
        print(f"| {r['name']} | {r['lines']:,} | {fmt_s(r['load_block'])} | {r['cpu']:.2f} s | "
              f"{lps:,.0f} | {r['peak_mb']:.0f} MB |")
    for r in results:
        if "helper_cpu" in r:
            print(f"\n{r['name']}: of that, Ollama used {r['helper_cpu']:.2f} s of CPU and {r['helper_mb']:.0f} MB "
                  f"at most; {r.get('note', '')}.")
        elif r.get("note"):
            print(f"\n{r['name']}: {r['note']}.")
    for r in results:
        if "error" in r:
            print(f"\n{r['name']} failed: {r['error']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--lines", type=int, default=100000)
    ap.add_argument("--tools", default="engine,fail2ban,fail2ban-rs,reaction,crowdsec,crowdsec-1s,innerwarden",
                    help="crowdsec runs its firewall bouncer with the default update_frequency (10s), "
                         "crowdsec-1s with 1s")
    ap.add_argument("--keep", action="store_true", help="keep the work folder (each tool's settings and output)")
    ap.add_argument("--ollama-model", default="", help="the model Inner Warden asks (default: Ollama's first)")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root")
    if os.path.exists(PIN):
        sys.exit("an XDP program is pinned (installed services?); stop them first")
    for t in ("ip", "nft"):
        if not shutil.which(t):
            sys.exit(f"needs {t}")
    if not os.path.ismount("/sys/fs/bpf"):
        run("mount", "-t", "bpf", "bpf", "/sys/fs/bpf")
    work = tempfile.mkdtemp(prefix="xe-cmp.")
    os.chmod(work, 0o755)
    wanted = [x.strip() for x in a.tools.split(",") if x.strip()]
    InnerWarden.model = a.ollama_model
    makers = {"engine": (Engine, lambda: Engine(work)), "fail2ban": (Fail2ban, lambda: Fail2ban(work)),
              "fail2ban-rs": (Fail2banRs, lambda: Fail2banRs(work)), "reaction": (Reaction, lambda: Reaction(work)),
              "innerwarden": (InnerWarden, lambda: InnerWarden(work)),
              "crowdsec": (CrowdSec, lambda: CrowdSec(work, "10s")),
              "crowdsec-1s": (CrowdSec, lambda: CrowdSec(work, "1s", "crowdsec-1s"))}
    tools = []
    for k in wanted:
        if k not in makers:
            sys.exit(f"unknown tool {k} (known: {', '.join(makers)})")
        cls, make = makers[k]
        if cls.available():
            tools.append(make())
        else:
            why = "Ollama isn't running or has no model" if cls is InnerWarden and find_bin("innerwarden-agent") \
                else "not installed (tools/install_rivals.sh)"
            print(f"skipping {cls.name}: {why}", file=sys.stderr)
    # A new attacker address for every measurement, each in its own /24
    # (xdp-engine caps automatic blocks per /24).
    n = len(tools) * (a.runs + 1)
    addresses = [f"198.18.{k}.2" for k in range(1, n + 1)]
    addr = iter(addresses)
    listener = None
    failed = True
    try:
        net_up(addresses)
        listener = subprocess.Popen([sys.executable, os.path.join(REPO, "tests/integration/net_probe.py"), "listen",
                                     HOST_IP, str(PROBE_PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        print(f"CPU: {out('sh', '-c', 'grep -m1 \"model name\" /proc/cpuinfo | cut -d: -f2').strip()}, "
              f"{os.cpu_count()} cores; kernel {os.uname().release}", flush=True)
        results = []
        for tool in tools:
            print(f"measuring {tool.name}...", file=sys.stderr, flush=True)
            results.append(measure(tool, a.runs, a.lines, addr, work))
        report(results, a.runs)
        failed = any("error" in r for r in results)
    finally:
        if listener:
            listener.kill()
        for tool in tools:
            tool.cleanup()
        net_down()
        if a.keep:
            print(f"kept {work}", file=sys.stderr)
        elif os.path.basename(work).startswith("xe-cmp."):
            shutil.rmtree(work, ignore_errors=True)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
