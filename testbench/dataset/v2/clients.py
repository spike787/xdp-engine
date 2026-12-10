# SPDX-License-Identifier: MIT
"""Client workers: real HTTP / SSH / DNS connections, benign and attack.

Each worker process runs one Scheduler:
  * benign traffic is produced continuously so that, at any moment t, the
    number of benign connections started tracks budget * F(t/D), where F is
    a gently varying rate curve (two busy/quiet cycles across the run);
  * attack incidents start at their planned times in their own threads,
    with their own pacing and concurrency, so they overlap benign traffic.

Every connection is recorded in sessions_<worker>.csv with its real source
port and real start/end time; finalize.py joins those to the pcap flows.
"""
import heapq
import math
import random
import socket
import struct
import subprocess
import threading
import time
import zlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from common import CsvSink, SESSION_FIELDS, WINDOW_FIELDS, special_char_count, SSH_SERVER
import payloads as P


def rate_cdf(x):
    x = min(max(x, 0.0), 1.0)
    return x - 0.3 / (4 * math.pi) * math.sin(4 * math.pi * x)


# --------------------------------------------------------------------------
# Single connections
# --------------------------------------------------------------------------
def _bound_socket(kind, src_ip, timeout):
    s = socket.socket(socket.AF_INET, kind)
    s.settimeout(timeout)
    s.bind((src_ip, 0))
    return s, s.getsockname()[1]


def http_request(src_ip, dst_ip, port, method, path, ua, body=None, timeout=6.0, hdrs=None):
    rec = {"proto": "TCP", "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": port,
           "http_method": method, "user_agent": ua, "service": "http"}
    s, sport = _bound_socket(socket.SOCK_STREAM, src_ip, timeout)
    rec["src_port"] = sport
    rec["t_start"] = time.time()
    status = 0
    try:
        s.connect((dst_ip, port))
        hdr = (f"{method} {path} HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: {ua}\r\n"
               f"Accept: */*\r\nConnection: close\r\n")
        for k, v in (hdrs or {}).items():
            hdr += f"{k}: {v}\r\n"
        data = b""
        if body is not None:
            data = body.encode()
            hdr += f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(data)}\r\n"
        s.sendall((hdr + "\r\n").encode() + data)
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            if not buf:
                buf = chunk[:64]
        if buf.startswith(b"HTTP/"):
            status = int(buf.split(b" ", 2)[1])
    except Exception as e:
        rec["error"] = type(e).__name__
    finally:
        s.close()
    rec["t_end"] = time.time()
    rec["http_status"] = status if status else "-"
    p, _, q = path.partition("?")
    rec["uri_path"] = p
    rec["query_string"] = q if q else "-"
    payload = path + (body or "")
    rec["payload_length"] = len(payload)
    rec["special_char_count"] = special_char_count(payload)
    return rec


SSH_COMMANDS = ["uptime", "df -h", "ls -la /var/www", "tail -n 200 /var/log/app.log", "systemctl status nginx",
                "git -C /srv/app pull", "docker ps", "free -m", "journalctl -u app --since today",
                "cat /etc/os-release", "./deploy.sh", "rsync --list-only /backup/", "top -bn1 | head -20"]


def ssh_attempt(src_ip, dst_ip, port, user, pw, timeout=12.0, run_command=False):
    import paramiko
    rec = {"proto": "TCP", "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": port,
           "service": "ssh", "username": user}
    s, sport = _bound_socket(socket.SOCK_STREAM, src_ip, timeout)
    rec["src_port"] = sport
    rec["t_start"] = time.time()
    t = None
    try:
        s.connect((dst_ip, port))
        t = paramiko.Transport(s)
        t.banner_timeout = timeout
        t.auth_timeout = timeout
        try:
            t.connect(username=user, password=pw)
            rec["auth_result"] = "SUCCESS"
            if run_command:
                # a real login does something: run a command, read its output
                ch = t.open_session(timeout=timeout)
                ch.settimeout(timeout)
                ch.exec_command(random.choice(SSH_COMMANDS))
                while ch.recv(65536):
                    pass
                ch.close()
        except paramiko.AuthenticationException:
            rec["auth_result"] = "FAILED"
    except Exception as e:
        rec["auth_result"] = "ERROR"
        rec["error"] = type(e).__name__
    finally:
        try:
            if t:
                t.close()
            s.close()
        except Exception:
            pass
    rec["t_end"] = time.time()
    return rec


def _qname(domain):
    out = b""
    for lab in domain.split("."):
        b = lab.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


QTYPE_NAME = {1: "A", 28: "AAAA", 16: "TXT", 10: "NULL", 5: "CNAME", 15: "MX", 12: "PTR", 65: "HTTPS"}


def _edns_opt(profile, rng):
    """EDNS0 OPT record, as most modern resolvers send. profile: 0 none,
    1 udp 1232 (DNS flag day), 2 udp 4096, 3 udp 1232 + client cookie."""
    if profile == 0:
        return b"", 0
    size = 4096 if profile == 2 else 1232
    rdata = b""
    if profile == 3:
        rdata = struct.pack(">HH", 10, 8) + rng.getrandbits(64).to_bytes(8, "big")
    return b"\x00" + struct.pack(">HHIH", 41, size, 0x8000 if rng.random() < 0.3 else 0, len(rdata)) + rdata, 1


def dns_query(src_ip, dst_ip, port, qname, qtype, rng, timeout=2.0, edns=0):
    rec = {"proto": "UDP", "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": port,
           "service": "dns", "dns_query": qname, "dns_record_type": QTYPE_NAME.get(qtype, str(qtype))}
    s, sport = _bound_socket(socket.SOCK_DGRAM, src_ip, timeout)
    rec["src_port"] = sport
    rec["t_start"] = time.time()
    opt, arcount = _edns_opt(edns, rng)
    flags = 0x0100 if rng.random() < 0.9 else 0x0120   # some stubs also set AD
    pkt = (struct.pack(">HHHHHH", rng.getrandbits(16), flags, 1, 0, 0, arcount) + _qname(qname)
           + struct.pack(">HH", qtype, 1) + opt)
    try:
        s.sendto(pkt, (dst_ip, port))
        s.recvfrom(4096)
    except Exception as e:
        rec["error"] = type(e).__name__
    finally:
        s.close()
    rec["t_end"] = time.time()
    rec["payload_length"] = len(qname)
    rec["special_char_count"] = special_char_count(qname)
    return rec


# --------------------------------------------------------------------------
# Scheduler shared by all workers
# --------------------------------------------------------------------------
class Scheduler:
    def __init__(self, name, plan, outdir, t0, stop_evt, pool_size=96):
        self.name = name
        self.plan = plan
        self.t0 = t0
        self.D = plan["duration_s"]
        self.stop_evt = stop_evt
        self.sessions = CsvSink(f"{outdir}/sessions_{name}.csv", SESSION_FIELDS)
        self.windows = CsvSink(f"{outdir}/windows_{name}.csv", WINDOW_FIELDS)
        self.pool = ThreadPoolExecutor(max_workers=pool_size)
        self.heap = []
        self.seq = 0
        self.lock = threading.Lock()
        self.incident_threads = []
        self.inflight = 0

    def record(self, rec, label="benign", variant="-", incident_id="-"):
        rec["label"] = label
        rec["attack_variant"] = variant
        rec["incident_id"] = incident_id
        self.sessions.write(rec)

    def submit_at(self, t, fn, *args):
        with self.lock:
            heapq.heappush(self.heap, (t, self.seq, fn, args))
            self.seq += 1

    def _dispatch_due(self):
        now = time.time()
        due = []
        with self.lock:
            while self.heap and self.heap[0][0] <= now:
                due.append(heapq.heappop(self.heap))
        for _, _, fn, args in due:
            self.pool.submit(self._safe, fn, *args)

    def _safe(self, fn, *args):
        try:
            fn(*args)
        except Exception as e:
            print(f"[{self.name}] task error: {type(e).__name__}: {e}", flush=True)

    def run(self, benign_budget, make_visit, incidents, run_incident):
        rng = random.Random(self.plan["seed"] * 1000 + zlib.crc32(self.name.encode()) % 1000)
        planned = 0
        pending = deque(sorted(incidents, key=lambda i: i["start"]))
        last_report = 0
        while True:
            now = time.time()
            rel = now - self.t0
            # start incidents whose time has come
            while pending and pending[0]["start"] <= rel:
                inc = pending.popleft()
                th = threading.Thread(target=self._safe, args=(run_incident, inc), daemon=True)
                th.start()
                self.incident_threads.append(th)
            # top up benign traffic to the target curve (1 s lookahead)
            target = benign_budget if rel >= self.D else int(benign_budget * rate_cdf((rel + 1.0) / self.D))
            while planned < target:
                start = now + rng.uniform(0, 1.0)
                n = make_visit(rng, start, max_rows=benign_budget - planned)
                planned += n
            self._dispatch_due()
            if rel - last_report >= 30:
                last_report = rel
                alive = sum(1 for t in self.incident_threads if t.is_alive())
                print(f"[{self.name}] t={rel:6.0f}s benign planned {planned}/{benign_budget}, "
                      f"sessions written {self.sessions.count}, incidents running {alive}, "
                      f"queued {len(self.heap)}", flush=True)
            done_benign = planned >= benign_budget and not self.heap
            if done_benign and not pending and not any(t.is_alive() for t in self.incident_threads):
                break
            if self.stop_evt.is_set():
                break
            time.sleep(0.02)
        self.pool.shutdown(wait=True)

    def close(self):
        self.sessions.close()
        self.windows.close()
        print(f"[{self.name}] finished: {self.sessions.count} sessions", flush=True)


def _run_pool(conc, items, fn):
    """Run fn(item) for every item with `conc` parallel threads."""
    q = deque(items)
    lock = threading.Lock()

    def loop():
        while True:
            with lock:
                if not q:
                    return
                it = q.popleft()
            fn(it)

    ths = [threading.Thread(target=loop, daemon=True) for _ in range(max(1, conc))]
    for t in ths:
        t.start()
    for t in ths:
        t.join()


def _zipf_pick(rng, items):
    """Skewed choice: a minority of users makes most of the traffic, as in
    real logs (the top 10% of users make roughly 40% of requests here)."""
    return items[min(int(len(items) * rng.random() ** 2.5), len(items) - 1)]


# --------------------------------------------------------------------------
# HTTP worker
# --------------------------------------------------------------------------
def run_http_worker(plan, ports, outdir, t0, stop_evt):
    sch = Scheduler("http", plan, outdir, t0, stop_evt, pool_size=256)
    srv, port = plan["servers"]["http"], ports["http"]
    pop = plan["population"]

    def make_visit(rng, start, max_rows):
        scen = P.weighted(rng, P.HTTP_BENIGN_MIX)
        if scen == "health_check":
            ip = rng.choice(pop["monitors"])
        elif scen == "crawler":
            ip = rng.choice(pop["crawlers"])
        else:
            ip = _zipf_pick(rng, pop["users"])
        reqs = P.http_benign(rng, scen, user_seed=zlib.crc32(ip.encode()))[:max_rows]
        t = start
        for r in reqs:
            t += r.get("think", 0) * 0.35  # think time compressed to fit the run
            sch.submit_at(t, lambda r=r, ip=ip, scen=scen: sch.record(
                http_request(ip, srv, port, r["method"], r["path"], r["ua"], r.get("body"), hdrs=r.get("hdrs")),
                variant=scen))
        return len(reqs)

    def run_incident(inc):
        rng = random.Random(inc["seed"])
        reqs = P.http_attack(rng, inc["label"], inc["attack_variant"], inc["size"])
        ips = inc["src_ips"]
        lo, hi = inc["interval"]
        lock = threading.Lock()
        counter = [0]

        def one(r):
            with lock:
                k = counter[0]
                counter[0] += 1
            ip = ips[k % len(ips)] if len(ips) > 1 else ips[0]
            rec = http_request(ip, srv, port, r["method"], r["path"], r["ua"], r.get("body"))
            sch.record(rec, inc["label"], inc["attack_variant"], inc["incident_id"])
            if hi > 0:
                time.sleep(rng.uniform(lo, hi))

        _run_pool(inc["concurrency"], reqs, one)

    incidents = [i for i in plan["incidents"] if i["worker"] == "http"]
    sch.run(plan["benign_budget"]["http"], make_visit, incidents, run_incident)
    sch.close()


# --------------------------------------------------------------------------
# SSH worker
# --------------------------------------------------------------------------
def run_ssh_worker(plan, ports, outdir, t0, stop_evt, iface="lo"):
    sch = Scheduler("ssh", plan, outdir, t0, stop_evt, pool_size=96)
    srv, port = plan["servers"]["ssh"], ports["ssh"]
    pop = plan["population"]
    mix = [("interactive_login", 61), ("password_typo", 18), ("automation", 17), ("office_nat", 4)]

    def make_visit(rng, start, max_rows):
        scen = P.weighted(rng, mix)
        attempts = []  # (delay, ip, user, pw)
        if scen == "interactive_login":
            u = rng.choice(P.USERNAMES)
            attempts.append((0, _zipf_pick(rng, pop["users"]), u, P.account_password(u)))
        elif scen == "password_typo":
            u = rng.choice(P.USERNAMES)
            ip = _zipf_pick(rng, pop["users"])
            for k in range(rng.randint(1, 2)):
                attempts.append((k * rng.uniform(2, 6), ip, u, P.account_password(u)[:-1] + "x"))
            attempts.append((len(attempts) * 5 + rng.uniform(1, 4), ip, u, P.account_password(u)))
        elif scen == "automation":
            u = rng.choice(["deploy", "ci", "backup", "monitor"])
            attempts.append((0, rng.choice(pop["automation"]), u, P.account_password(u)))
        else:  # office_nat: several people behind one shared address
            ip = rng.choice(pop["office_nat"])
            for k in range(rng.randint(2, 6)):
                u = rng.choice(P.USERNAMES)
                pw = P.account_password(u) if rng.random() > 0.12 else "wrong-" + u
                attempts.append((rng.uniform(0, 40), ip, u, pw))
        attempts = attempts[:max_rows]
        for d, ip, u, pw in attempts:
            sch.submit_at(start + d, lambda ip=ip, u=u, pw=pw, scen=scen: sch.record(
                ssh_attempt(ip, srv, port, u, pw, run_command=True), variant=scen))
        return len(attempts)

    def run_incident(inc):
        rng = random.Random(inc["seed"])
        v, n, ips = inc["attack_variant"], inc["size"], inc["src_ips"]
        lo, hi = inc["interval"]
        creds = []
        if inc["label"] == "credential_stuffing":
            pairs = P.leaked_pairs(rng, n)
            creds = [(ips[k % len(ips)], u, pw) for k, (u, pw) in enumerate(pairs)]
            rng.shuffle(creds)
        elif inc["label"] == "scan_then_brute":
            ip = ips[0]
            t_a = time.time()
            nports = 100
            cmd = ["nmap", "-sS", "-Pn", "-n", "--top-ports", str(nports), "--max-retries", "0",
                   "-T4", "-e", iface, "-S", ip, srv]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            sch.windows.write({"incident_id": inc["incident_id"], "label": inc["label"],
                               "attack_variant": v, "proto": "TCP", "src_ips": ip, "dst_ips": srv,
                               "t_start": t_a, "t_end": time.time(), "tool": "nmap",
                               "detail": " ".join(cmd)})
            time.sleep(rng.uniform(2, 8))
            creds = [(ip, rng.choice(["root", "admin"]), rng.choice(P.COMMON_PASSWORDS))
                     for _ in range(max(3, n - nports))]
        else:
            ip = ips[0]
            fixed_user = rng.choice(["root", "admin", "ubuntu"])
            spray_pw = rng.choice(P.COMMON_PASSWORDS)
            spray_users = P.USERNAMES + P.ATTACK_USERS
            for k in range(n):
                if v == "single_user_fast":
                    creds.append((ip, fixed_user, P.COMMON_PASSWORDS[k % len(P.COMMON_PASSWORDS)] + ("" if k < 20 else str(k))))
                elif v == "password_spray":
                    creds.append((ip, spray_users[k % len(spray_users)], spray_pw))
                else:  # user_rotation, low_and_slow
                    creds.append((ip, rng.choice(P.ATTACK_USERS), rng.choice(P.COMMON_PASSWORDS)))

        def one(c):
            ip, u, pw = c
            sch.record(ssh_attempt(ip, srv, port, u, pw), inc["label"], v, inc["incident_id"])
            time.sleep(rng.uniform(lo, hi))

        _run_pool(inc["concurrency"], creds, one)

    incidents = [i for i in plan["incidents"] if i["worker"] == "ssh"]
    sch.run(plan["benign_budget"]["ssh"], make_visit, incidents, run_incident)
    sch.close()


# --------------------------------------------------------------------------
# DNS worker
# --------------------------------------------------------------------------
def run_dns_worker(plan, ports, outdir, t0, stop_evt):
    sch = Scheduler("dns", plan, outdir, t0, stop_evt, pool_size=48)
    srv, port = plan["servers"]["dns"], ports["dns"]
    pop = plan["population"]

    def make_visit(rng, start, max_rows):
        scen = P.weighted(rng, P.DNS_BENIGN_MIX)
        ip = rng.choice(pop["mail_servers"]) if scen == "mail_auth_txt" else _zipf_pick(rng, pop["users"])
        k = min(rng.randint(1, 4), max_rows)  # a page load triggers a few lookups
        for j in range(k):
            q, qt = P.dns_benign(rng, scen)
            edns = zlib.crc32(ip.encode()) % 4   # each client keeps its resolver's behaviour
            sch.submit_at(start + j * rng.uniform(0.0, 0.2), lambda ip=ip, q=q, qt=qt, scen=scen, s=rng.getrandbits(32), e=edns:
                          sch.record(dns_query(ip, srv, port, q, qt, random.Random(s), edns=e), variant=scen))
        return k

    def run_incident(inc):
        rng = random.Random(inc["seed"])
        lo, hi = inc["interval"]
        ip = inc["src_ips"][0]
        for k in range(inc["size"]):
            if sch.stop_evt.is_set():
                return
            q, qt = P.dns_tunnel(rng, inc["attack_variant"], k)
            sch.record(dns_query(ip, srv, port, q, qt, rng), inc["label"], inc["attack_variant"], inc["incident_id"])
            time.sleep(rng.uniform(lo, hi))

    incidents = [i for i in plan["incidents"] if i["worker"] == "dns"]
    sch.run(plan["benign_budget"]["dns"], make_visit, incidents, run_incident)
    sch.close()
