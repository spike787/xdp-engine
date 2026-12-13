# SPDX-License-Identifier: MIT
"""The servers the generated traffic talks to (Python, not sshd or nginx).

- SSH: a paramiko server speaking the real SSH protocol (key exchange,
  password auth). It is not the system sshd; it writes sshd-format lines to
  the auth log the engine tails.
- HTTP: a threaded HTTP/1.1 server writing nginx "combined" access-log
  lines (raw, undecoded request path, as nginx logs it).
- DNS: answers real DNS wire-format queries (A/AAAA/TXT/NULL/CNAME/MX/...).
- NTP: answers 48-byte NTP client requests.

Each runs in its own process (started by generate.py) until stop_evt is set.
"""
import hashlib
import os
import random
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from payloads import USERNAMES, account_password, is_known


def open_append(path):
    """Append to a log file the engine is tailing. Opens an existing file
    WITHOUT O_CREAT: with fs.protected_regular=1 (Fedora's default), even
    root may not O_CREAT-open a file owned by another user in a sticky,
    world-writable directory like /tmp, and run_demo.sh hands its logs to
    the invoking user."""
    if os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        return os.fdopen(fd, "a", buffering=1)
    return open(path, "a", buffering=1)


def _syslog_ts():
    return time.strftime("%b %d %H:%M:%S", time.localtime())


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------
def run_ssh_server(ip, port, auth_log, server_log, stop_evt, ready_evt):
    import paramiko
    import logging
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    host_key = paramiko.ECDSAKey.generate(bits=256)
    accounts = {u: account_password(u) for u in USERNAMES}
    log_fh = open_append(auth_log)
    log_lock = threading.Lock()
    errlog = open(server_log, "a", buffering=1)

    class Srv(paramiko.ServerInterface):
        def __init__(self, peer):
            self.peer = peer
            self.pid = random.randint(2000, 65000)

        def check_auth_password(self, username, password):
            ok = accounts.get(username) == password
            if ok:
                msg = f"Accepted password for {username} from {self.peer[0]} port {self.peer[1]} ssh2"
            else:
                inv = "" if username in accounts else "invalid user "
                msg = f"Failed password for {inv}{username} from {self.peer[0]} port {self.peer[1]} ssh2"
            with log_lock:
                log_fh.write(f"{_syslog_ts()} host sshd[{self.pid}]: {msg}\n")
            return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password"

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED

        def check_channel_exec_request(self, channel, command):
            # A logged-in user runs a command; the output size varies like
            # real command output (ls, logs, deploy scripts...).
            def respond():
                try:
                    r = random.Random()
                    n = r.choice([r.randint(20, 400), r.randint(400, 8000), r.randint(8000, 120000)])
                    sent = 0
                    while sent < n:
                        chunk = min(4096, n - sent)
                        channel.sendall(os.urandom(chunk // 2).hex().encode()[:chunk])
                        sent += chunk
                        if r.random() < 0.1:
                            time.sleep(r.uniform(0.01, 0.2))
                    channel.send_exit_status(0)
                finally:
                    channel.close()
            threading.Thread(target=respond, daemon=True).start()
            return True

    def handle(sock, peer):
        t = None
        try:
            t = paramiko.Transport(sock)
            t.add_server_key(host_key)
            t.banner_timeout = 10
            t.start_server(server=Srv(peer))
            # Wait for the client to finish auth and disconnect.
            deadline = time.time() + 60
            while t.is_active() and time.time() < deadline:
                time.sleep(0.05)
        except Exception as e:
            errlog.write(f"{time.time():.3f} {peer} {type(e).__name__}: {e}\n")
        finally:
            try:
                if t:
                    t.close()
                sock.close()
            except Exception:
                pass

    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((ip, port))
    ls.listen(1024)
    ls.settimeout(0.5)
    ready_evt.set()
    while not stop_evt.is_set():
        try:
            s, peer = ls.accept()
        except socket.timeout:
            continue
        threading.Thread(target=handle, args=(s, peer), daemon=True).start()
    ls.close()
    log_fh.close()


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
_body_rng = random.Random()


def _body_for(path):
    """Response size like a real shop: static files have a fixed size per
    file (they are files); pages and API responses vary per request (user
    session, recommendations, timestamps, CSRF tokens)."""
    h = int(hashlib.md5(path.split("?", 1)[0].encode()).hexdigest()[:8], 16)
    if path.startswith("/static/"):
        n = 600 + h % 180000
    elif path.startswith("/api/"):
        n = int((250 + h % 5000) * _body_rng.uniform(0.6, 1.5))
    elif path in ("/healthz", "/readyz", "/status"):
        n = 2 + h % 40
    else:
        n = int((6000 + h % 60000) * _body_rng.uniform(0.85, 1.15)) + _body_rng.randint(0, 900)
    return b"x" * n


def run_http_server(ip, port, access_log, stop_evt, ready_evt):
    log_fh = open_append(access_log)
    log_lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self, method):
            raw = self.path
            path = raw.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            form = self.rfile.read(min(length, 65536)) if length else b""
            if method == "POST" and path == "/login":
                from urllib.parse import parse_qs
                f = parse_qs(form.decode("latin-1"))
                u, p = f.get("username", [""])[0], f.get("password", [""])[0]
                ok = u in USERNAMES and account_password(u) == p
                status, body = (302, b"") if ok else (401, b"Invalid credentials")
            elif is_known(path):
                status, body = 200, _body_for(path)
            else:
                status, body = 404, b"<html><body><h1>404 Not Found</h1></body></html>"
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if status == 200 and not path.startswith(("/static/", "/api/")) and _body_rng.random() < 0.4:
                self.send_header("Set-Cookie", f"sid={_body_rng.getrandbits(128):032x}; Path=/; HttpOnly")
            if status == 302:
                self.send_header("Location", "/account")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
            ts = time.strftime("%d/%b/%Y:%H:%M:%S %z", time.localtime())
            ua = (self.headers.get("User-Agent") or "-").replace('"', "\\x22")
            ref = (self.headers.get("Referer") or "-").replace('"', "\\x22")
            line = (f'{self.client_address[0]} - - [{ts}] "{method} {raw} HTTP/1.1" '
                    f'{status} {len(body)} "{ref}" "{ua}"\n')
            with log_lock:
                log_fh.write(line)

        def do_GET(self):
            self._serve("GET")

        def do_POST(self):
            self._serve("POST")

        def do_HEAD(self):
            self._serve("HEAD")

        def log_message(self, *a):
            pass

    class S(ThreadingMixIn, HTTPServer):
        daemon_threads = True
        request_queue_size = 1024
        allow_reuse_address = True

    srv = S((ip, port), H)
    srv.timeout = 0.5
    ready_evt.set()
    while not stop_evt.is_set():
        srv.handle_request()
    srv.server_close()
    log_fh.close()


# --------------------------------------------------------------------------
# DNS + NTP (UDP)
# --------------------------------------------------------------------------
def _parse_q(pkt):
    pos, labels = 12, []
    while pos < len(pkt):
        n = pkt[pos]
        if n == 0:
            pos += 1
            break
        labels.append(pkt[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    qtype = struct.unpack(">H", pkt[pos:pos + 2])[0] if pos + 2 <= len(pkt) else 0
    return ".".join(labels), qtype, pos + 4


def _rr(qtype, ttl, rdata, name=b"\xc0\x0c"):
    return name + struct.pack(">HHIH", qtype, 1, ttl, len(rdata)) + rdata


def _dns_answer(pkt, rng):
    """Answers vary like real ones: 1-4 addresses, a CNAME in front for
    CDN-hosted names, TTLs from 30 s to a day, EDNS echoed when asked."""
    qname, qtype, qend = _parse_q(pkt)
    qid = pkt[:2]
    arcount_q = struct.unpack(">H", pkt[10:12])[0] if len(pkt) >= 12 else 0
    ttl = rng.choice([30, 60, 60, 300, 300, 300, 600, 1800, 3600, 86400])
    answers = []
    if qtype in (1, 28):
        if rng.random() < 0.3:  # CDN: name -> CNAME -> addresses
            target = b"\x04edge" + bytes([4]) + b"cdn" + bytes([rng.randint(48, 57)]) + b"\x03net\x00"
            answers.append(_rr(5, ttl, target))
        for _ in range(rng.choice([1, 1, 1, 2, 2, 3, 4])):
            rdata = bytes([203, 0, 113, rng.randint(1, 254)]) if qtype == 1 else \
                bytes.fromhex("20010db8") + os.urandom(12)
            answers.append(_rr(qtype, rng.randint(max(1, ttl // 2), ttl), rdata))
    elif qtype == 16:
        for _ in range(rng.choice([1, 1, 2, 3])):
            txt = os.urandom(rng.randint(10, 90)).hex()[:rng.randint(20, 200)].encode()
            answers.append(_rr(16, ttl, bytes([len(txt)]) + txt))
    elif qtype == 10:
        answers.append(_rr(10, ttl, os.urandom(rng.randint(10, 160))))
    elif qtype == 5:
        answers.append(_rr(5, ttl, b"\x04edge\x07example\x03net\x00"))
    elif qtype == 15:
        for pref in rng.sample([10, 20, 30, 40, 50], rng.choice([1, 2, 2, 3])):
            answers.append(_rr(15, ttl, struct.pack(">H", pref) + b"\x03mx" + str(pref // 10).encode() + b"\x07example\x03com\x00"))
    elif qtype == 65:
        answers.append(_rr(65, ttl, b"\x00\x01\x00" + b"\x00\x01\x00\x06\x02h2\x02h3"))
    rcode = 3 if (qtype == 12 and rng.random() < 0.4) else 0   # some PTRs don't exist
    flags = struct.pack(">H", 0x8180 | rcode)
    opt = b""
    if arcount_q:
        opt = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)
    if rcode:
        answers = []
    hdr = qid + flags + struct.pack(">HHHH", 1, len(answers), 0, 1 if opt else 0)
    return hdr + pkt[12:qend] + b"".join(answers) + opt, qname, qtype


def run_udp_servers(dns_ip, dns_port, ntp_ip, ntp_port, dns_log, stop_evt, ready_evt):
    rng = random.Random(4242)
    log_fh = open(dns_log, "a", buffering=1)

    d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    d.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    d.bind((dns_ip, dns_port))
    d.settimeout(0.5)
    n = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    n.bind((ntp_ip, ntp_port))
    n.settimeout(0.5)

    def ntp_loop():
        while not stop_evt.is_set():
            try:
                data, addr = n.recvfrom(512)
            except socket.timeout:
                continue
            if len(data) >= 48:
                t = time.time() + 2208988800
                ts = struct.pack(">II", int(t), int((t % 1) * 2**32))
                resp = b"\x24\x02\x06\xe9" + b"\x00" * 8 + b"GPS\x00" + ts + data[40:48] + ts + ts
                n.sendto(resp, addr)

    threading.Thread(target=ntp_loop, daemon=True).start()
    ready_evt.set()
    while not stop_evt.is_set():
        try:
            data, addr = d.recvfrom(4096)
        except socket.timeout:
            continue
        try:
            resp, qname, qtype = _dns_answer(data, rng)
            d.sendto(resp, addr)
            log_fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} query[{qtype}] {qname} from {addr[0]}#{addr[1]}\n")
        except Exception:
            pass
    d.close()
    n.close()
    log_fh.close()
