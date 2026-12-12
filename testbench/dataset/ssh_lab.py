#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
ssh_lab.py - generates REAL, labeled SSH traffic for the detection-
evaluation dataset (replaces testbench/generate_logs.sh's hand-written
"Failed password for ..." strings with lines a real SSH server actually
wrote, in response to real SSH protocol exchanges from real clients).

A disposable paramiko-based SSH server listens on a real address
(ipspace.SSH_TARGET - a non-loopback-looking address aliased onto `lo`,
see ipspace.py for why). It is not the system's real sshd - nothing
about the host's real SSH service or real accounts is touched - but it
speaks the real SSH protocol (real TCP handshake, real key exchange,
real password auth negotiation) and logs every attempt in sshd's own
auth-log line format, which config/parsers/s01-parse/ssh-auth.yaml already
parses. Real client threads then actually perform:

  - benign:              successful logins with a handful of known
                          test accounts, ordinary pacing.
  - ssh_brute_force:      one source IP, many rapid failed attempts
                          against one target account (should trip
                          SSH_BRUTE_FORCE: threshold 5 / 60s window).
  - credential_stuffing:  many DISTINCT source IPs (real loopback
                          aliases, same technique run_demo.sh already
                          uses for the port-scan/flood scenarios), each
                          only 1-2 failed attempts - the documented,
                          intentional per-IP-threshold blind spot.

Every client binds its own real source address to a real alias on `lo`
(ipspace.py's address pools - benign traffic from a small
private-range pool, attackers from documentation/private ranges that
look like real external hosts, never literally 127.0.0.x), so the
server's recorded peer IP - and therefore every "from <ip>" the real
sshd-format log line names - is a real observed socket peer address,
not a placeholder string.

Usage:
  sudo python3 ssh_lab.py --out-dir OUT --port 2222 \
      --brute-force N --cred-stuffing N --benign N

(sudo needed: adding address aliases to `lo` requires it.)
"""
import argparse
import csv
import os
import socket
import sys
import threading
import time

import paramiko

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flowschema import FlowWriter, RollingWindow, new_row
from ipspace import (SSH_TARGET, BENIGN_POOL, SSH_BRUTE_FORCE_IP, many_ips,
                      ensure_alias, remove_alias)

HOST_KEY = None  # generated once in main()


# ---------------------------------------------------------------------------
# Real disposable SSH server
# ---------------------------------------------------------------------------

BENIGN_ACCOUNTS = {
    "deploy": "r3lease-2024",
    "svcmon": "m0nit0r!",
    "backup": "nightly-9",
    "ciuser": "pipeline-7",
    "analyst": "Qu4rterly!",
}

ATTACK_ACCOUNTS = ["root", "admin", "administrator", "ubuntu", "postgres", "guest",
                   "oracle", "test", "pi", "centos", "ec2-user", "git"]
ATTACK_PASSWORDS = ["123456", "password", "admin123", "letmein", "qwerty", "changeme",
                    "123456789", "P@ssw0rd", "root123", "12345678", "welcome1", "iloveyou"]
# ssh_brute_force used to hardcode username="root" for every single one of
# its attempts - real across 2000 real rows, but all 2000 identical in
# that one column, which reads as templated even though it isn't. Real
# brute-force tools commonly rotate a short target-username list against
# one discovered/guessed account set rather than trying exactly one
# username forever; a weighted rotation (mostly root, some admin/common
# accounts) is both more realistic and still trips SSH_BRUTE_FORCE
# identically, since that rule only cares about the per-source-IP rate,
# not which username was tried.
BRUTE_FORCE_USERNAMES = ["root"] * 5 + ["admin", "administrator", "ubuntu", "test", "pi"]


class LoggingServer(paramiko.ServerInterface):
    """check_auth_password is called once per real password auth attempt
    paramiko actually negotiates over the wire - this is the real SSH
    AUTH_PASSWORD message path, not a stand-in."""

    def __init__(self, log_fh, log_lock, peer_ip, peer_port):
        super().__init__()
        self.log_fh = log_fh
        self.log_lock = log_lock
        self.peer_ip = peer_ip
        self.peer_port = peer_port
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_auth_password(self, username, password):
        ok = BENIGN_ACCOUNTS.get(username) == password
        ts = time.strftime("%b %d %H:%M:%S", time.localtime())
        pid = os.getpid()
        if ok:
            line = (f"{ts} host sshd[{pid}]: Accepted password for {username} "
                    f"from {self.peer_ip} port {self.peer_port} ssh2\n")
        else:
            # Real sshd distinguishes "invalid user X" (no such system
            # account) from a wrong password for a real account - mirror
            # that: our server only "has" BENIGN_ACCOUNTS as real accounts.
            invalid = "invalid user " if username not in BENIGN_ACCOUNTS else ""
            line = (f"{ts} host sshd[{pid}]: Failed password for {invalid}{username} "
                    f"from {self.peer_ip} port {self.peer_port} ssh2\n")
        with self.log_lock:
            self.log_fh.write(line)
            self.log_fh.flush()
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"


def serve_forever(listen_sock, log_fh, log_lock, stop_event):
    listen_sock.settimeout(1.0)
    while not stop_event.is_set():
        try:
            client_sock, addr = listen_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        def handle(client_sock=client_sock, addr=addr):
            try:
                t = paramiko.Transport(client_sock)
                t.add_server_key(HOST_KEY)
                server = LoggingServer(log_fh, log_lock, addr[0], addr[1])
                try:
                    t.start_server(server=server)
                except Exception:
                    return
                chan = t.accept(5)
                if chan is not None:
                    chan.close()
            except Exception:
                pass
            finally:
                try:
                    t.close()
                except Exception:
                    pass

        threading.Thread(target=handle, daemon=True).start()


# ---------------------------------------------------------------------------
# Real client side: counts real bytes via a counting socket subclass
# ---------------------------------------------------------------------------

class CountingSocket(socket.socket):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.bytes_sent = 0
        self.bytes_recv = 0
        self.sends = 0
        self.recvs = 0

    def send(self, data, *a, **kw):
        n = super().send(data, *a, **kw)
        self.bytes_sent += n
        self.sends += 1
        return n

    def sendall(self, data, *a, **kw):
        self.bytes_sent += len(data)
        self.sends += 1
        return super().sendall(data, *a, **kw)

    def recv(self, bufsize, *a, **kw):
        data = super().recv(bufsize, *a, **kw)
        self.bytes_recv += len(data)
        self.recvs += 1
        return data


def attempt_login(src_ip, dst_ip, port, username, password, writer, prefix,
                   rolling, label):
    t0 = time.time()
    sock = CountingSocket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((src_ip, 0))
    src_port = sock.getsockname()[1]
    try:
        sock.settimeout(5)
        sock.connect((dst_ip, port))
        transport = paramiko.Transport(sock)
        auth_ok = False
        try:
            transport.connect(username=username, password=password)
            auth_ok = transport.is_authenticated()
        except paramiko.AuthenticationException:
            auth_ok = False
        except Exception:
            auth_ok = False
        finally:
            transport.close()
    finally:
        sock.close()

    duration_ms = (time.time() - t0) * 1000.0
    dst_ports, dst_ips, reqs_per_sec, inter_arrival_ms = rolling.record_and_compute(
        src_ip, t0, dst_ip, port)

    bytes_in, bytes_out = sock.bytes_recv, sock.bytes_sent
    packets_in, packets_out = sock.recvs, sock.sends
    total_pkts = packets_in + packets_out
    pps = total_pkts / (duration_ms / 1000.0) if duration_ms > 0 else 0
    bps = (bytes_in + bytes_out) / (duration_ms / 1000.0) if duration_ms > 0 else 0

    row = new_row(
        label,
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
        flow_id=writer.next_flow_id(),
        src_ip=src_ip, src_port=src_port,
        dst_ip=dst_ip, dst_port=port,
        protocol="TCP",
        duration_ms=round(duration_ms, 2),
        bytes_in=bytes_in, bytes_out=bytes_out,
        packets_in=packets_in, packets_out=packets_out,
        avg_packet_size=round((bytes_in + bytes_out) / max(total_pkts, 1), 2),
        conn_state="ESTABLISHED" if auth_ok else "REJECTED",
        packets_per_sec=round(pps, 3),
        bytes_per_sec=round(bps, 3),
        requests_per_sec=round(reqs_per_sec, 3),
        unique_dst_ports_10s=dst_ports,
        unique_dst_ips_10s=dst_ips,
        in_to_out_byte_ratio=round(bytes_in / max(bytes_out, 1), 3),
        inter_arrival_time_ms=(round(inter_arrival_ms, 2)
                                if inter_arrival_ms is not None else "-"),
        service="ssh",
        username=username,
        auth_result="SUCCESS" if auth_ok else "FAILED",
    )
    writer.write(row)


def main():
    global HOST_KEY
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--benign", type=int, default=300)
    ap.add_argument("--brute-force", type=int, default=300)
    ap.add_argument("--cred-stuffing", type=int, default=300)
    # The whole point of credential_stuffing (vs. ssh_brute_force) is
    # staying under SSH_BRUTE_FORCE's per-source-IP threshold (5/60s) -
    # that only holds if each IP gets a couple of attempts, however many
    # TOTAL attempts are requested. A fixed source count that doesn't
    # scale with --cred-stuffing silently turns this into brute force
    # again once attempts-per-IP creeps past the threshold (caught by
    # testing this script at 300 attempts / 50 sources = 6/IP, which
    # SSH_BRUTE_FORCE correctly fired on - a real finding, not a bug, but
    # one that would have mislabeled the dataset if left as-is). Default:
    # enough sources to guarantee <=2 attempts/IP; --cred-stuffing-sources
    # can only raise that floor, never lower it below the safe minimum.
    ap.add_argument("--cred-stuffing-sources", type=int, default=0,
                     help="0 = auto (ceil(cred_stuffing/2)); a higher value raises the source count further")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    log_path = os.path.join(args.out_dir, "ssh_auth.log")
    csv_path = os.path.join(args.out_dir, "ssh_ground_truth.csv")

    HOST_KEY = paramiko.RSAKey.generate(2048)
    log_fh = open(log_path, "w")
    log_lock = threading.Lock()

    ensure_alias(SSH_TARGET)
    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen_sock.bind((SSH_TARGET, args.port))
    listen_sock.listen(100)

    stop_event = threading.Event()
    server_thread = threading.Thread(
        target=serve_forever, args=(listen_sock, log_fh, log_lock, stop_event),
        daemon=True)
    server_thread.start()

    writer = FlowWriter(csv_path, "ssh")
    rolling = RollingWindow()

    import random
    rng = random.Random(1234)

    print(f"[ssh_lab] server up on {SSH_TARGET}:{args.port}, logging to {log_path}")

    # --- benign: real successful logins, from a small pool of "ordinary
    # internal user" addresses rather than one single source ---
    for ip in BENIGN_POOL:
        ensure_alias(ip)
    accounts = list(BENIGN_ACCOUNTS.items())
    for i in range(args.benign):
        user, pw = rng.choice(accounts)
        ip = rng.choice(BENIGN_POOL)
        attempt_login(ip, SSH_TARGET, args.port, user, pw, writer, "ssh", rolling, "benign")
        # mostly quick successive logins, occasionally a longer real gap -
        # closer to how real users actually space out sessions than a flat
        # uniform delay would look.
        time.sleep(rng.uniform(0.3, 1.2) if rng.random() < 0.1 else rng.uniform(0.01, 0.05))
    print(f"[ssh_lab] benign: {args.benign} real successful logins done")

    # --- ssh_brute_force: one real source IP, rapid real failed attempts ---
    bf_ip = SSH_BRUTE_FORCE_IP
    ensure_alias(bf_ip)
    for i in range(args.brute_force):
        user = rng.choice(BRUTE_FORCE_USERNAMES)
        pw = rng.choice(ATTACK_PASSWORDS)
        attempt_login(bf_ip, SSH_TARGET, args.port, user, pw, writer, "ssh", rolling, "ssh_brute_force")
        time.sleep(rng.uniform(0.01, 0.1))
    print(f"[ssh_lab] ssh_brute_force: {args.brute_force} real failed attempts from {bf_ip}")

    # --- credential_stuffing: many distinct real source IPs, 1-2 tries each ---
    safe_min_sources = max(1, -(-args.cred_stuffing // 2))  # ceil(n/2) -> <=2 attempts/IP
    n_sources = max(safe_min_sources, args.cred_stuffing_sources)
    cs_ips = many_ips(n_sources)
    for ip in cs_ips:
        ensure_alias(ip)
    i = 0
    while i < args.cred_stuffing:
        ip = cs_ips[i % n_sources]
        user = rng.choice(ATTACK_ACCOUNTS)
        pw = rng.choice(ATTACK_PASSWORDS)
        attempt_login(ip, SSH_TARGET, args.port, user, pw, writer, "ssh", rolling, "credential_stuffing")
        i += 1
        time.sleep(rng.uniform(0.02, 0.08))
    print(f"[ssh_lab] credential_stuffing: {args.cred_stuffing} real failed attempts "
          f"spread across {n_sources} source IPs")

    stop_event.set()
    writer.close()
    log_fh.close()
    for ip in cs_ips:
        remove_alias(ip)
    remove_alias(bf_ip)
    for ip in BENIGN_POOL:
        remove_alias(ip)
    remove_alias(SSH_TARGET)
    listen_sock.close()
    print(f"[ssh_lab] done. log={log_path} ground_truth={csv_path}")


if __name__ == "__main__":
    main()
