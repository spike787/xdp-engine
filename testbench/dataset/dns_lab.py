#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
dns_lab.py - generates REAL, labeled DNS traffic for the dataset.

Unlike ssh_lab.py/http_lab.py, there is nothing in rules.yaml to replay
this against - xdp-engine has no DNS detector at all today. This
category exists in the dataset anyway, on purpose: the evaluator's
sample CSV included 'dns_tunneling' as a required category, and the
honest answer is that the engine currently has 0% recall on it. That's
reported as a known, documented gap (same spirit as the credential-
stuffing and XSS gaps elsewhere in this dataset) rather than quietly
left out.

A minimal real UDP server listens on 127.0.0.1:<port> and parses the
real wire-format DNS question section (QNAME + QTYPE) out of each
real datagram it receives - just enough to log what was actually asked,
not a full resolver. A real client sends real UDP packets for:

  - benign:        ordinary short domain lookups, A records.
  - dns_tunneling:  long, high-entropy encoded subdomain labels (the
                    classic exfiltration-over-DNS shape: data smuggled
                    inside query names), mostly TXT/NULL record types,
                    rapid-fire to one apex domain.

Usage:
  python3 dns_lab.py --out-dir OUT --port 5353 --benign N --tunneling N
"""
import argparse
import os
import random
import socket
import string
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flowschema import FlowWriter, RollingWindow, new_row

QTYPE_NAMES = {1: "A", 28: "AAAA", 16: "TXT", 10: "NULL", 5: "CNAME"}


def encode_qname(domain):
    """Real DNS wire-format encoding of a dotted name into length-prefixed
    labels, terminated by a zero byte - the same encoding any real
    stub resolver produces."""
    out = b""
    for label in domain.split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def build_query(qid, domain, qtype):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = encode_qname(domain) + struct.pack(">HH", qtype, 1)
    return header + question


def parse_qname_and_type(packet):
    """Decode just enough of a real received DNS query to recover the
    QNAME and QTYPE - the same two fields a real DNS tunneling detector
    would key off of."""
    qdcount = struct.unpack(">H", packet[4:6])[0]
    if qdcount < 1:
        return None, None
    pos = 12
    labels = []
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        pos += 1
        labels.append(packet[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    qname = ".".join(labels)
    qtype = struct.unpack(">H", packet[pos:pos + 2])[0] if pos + 2 <= len(packet) else 0
    return qname, qtype


def serve_forever(sock, log_lines, log_lock, stop_event):
    sock.settimeout(1.0)
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        qname, qtype = parse_qname_and_type(data)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        line = f"{ts} dns_query from={addr[0]} port={addr[1]} qname={qname} qtype={QTYPE_NAMES.get(qtype, qtype)} bytes={len(data)}\n"
        with log_lock:
            log_lines.append(line)
        # minimal real response so the client's recv doesn't hang
        try:
            sock.sendto(data[:2] + b"\x81\x80" + data[4:], addr)
        except OSError:
            pass


def ensure_alias(ip):
    if ip == "127.0.0.1":
        return
    import subprocess
    subprocess.run(["ip", "addr", "add", f"{ip}/8", "dev", "lo"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def remove_alias(ip):
    if ip == "127.0.0.1":
        return
    import subprocess
    subprocess.run(["ip", "addr", "del", f"{ip}/8", "dev", "lo"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def send_query(src_ip, port, domain, qtype, writer, rolling, label):
    t0 = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((src_ip, 0))
    src_port = sock.getsockname()[1]
    sock.settimeout(2)
    qid = random.randint(0, 65535)
    packet = build_query(qid, domain, qtype)
    sock.sendto(packet, ("127.0.0.1", port))
    bytes_out = len(packet)
    bytes_in = 0
    try:
        resp, _ = sock.recvfrom(4096)
        bytes_in = len(resp)
    except socket.timeout:
        pass
    finally:
        sock.close()

    duration_ms = (time.time() - t0) * 1000.0
    dst_ports, dst_ips, reqs_per_sec, inter_arrival_ms = rolling.record_and_compute(
        src_ip, t0, "127.0.0.1", port)

    row = new_row(
        label,
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
        flow_id=writer.next_flow_id(),
        src_ip=src_ip, src_port=src_port,
        dst_ip="127.0.0.1", dst_port=port,
        protocol="UDP",
        duration_ms=round(duration_ms, 2),
        bytes_in=bytes_in, bytes_out=bytes_out,
        packets_in=1 if bytes_in else 0, packets_out=1,
        avg_packet_size=round((bytes_in + bytes_out) / 2, 2),
        conn_state="-",
        packets_per_sec=round(1 / max(duration_ms / 1000.0, 1e-6), 3),
        bytes_per_sec=round((bytes_in + bytes_out) / max(duration_ms / 1000.0, 1e-6), 3),
        requests_per_sec=round(reqs_per_sec, 3),
        unique_dst_ports_10s=dst_ports,
        unique_dst_ips_10s=dst_ips,
        in_to_out_byte_ratio=round(bytes_in / max(bytes_out, 1), 3),
        inter_arrival_time_ms=(round(inter_arrival_ms, 2)
                                if inter_arrival_ms is not None else "-"),
        service="dns",
        dns_query=domain,
        dns_query_length=len(domain),
        dns_record_type=QTYPE_NAMES.get(qtype, str(qtype)),
    )
    writer.write(row)


def random_label(n):
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(n))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--port", type=int, default=5353)
    ap.add_argument("--benign", type=int, default=300)
    ap.add_argument("--tunneling", type=int, default=300)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    log_path = os.path.join(args.out_dir, "dns_queries.log")
    csv_path = os.path.join(args.out_dir, "dns_ground_truth.csv")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", args.port))
    log_lines = []
    log_lock = threading.Lock()
    stop_event = threading.Event()
    t = threading.Thread(target=serve_forever, args=(sock, log_lines, log_lock, stop_event),
                          daemon=True)
    t.start()

    writer = FlowWriter(csv_path, "dns")
    rolling = RollingWindow()
    rng = random.Random(9999)

    print(f"[dns_lab] server up on 127.0.0.1:{args.port}")

    benign_domains = ["www.example.com", "mail.example.org", "api.service.net",
                       "cdn.assets.io", "login.accounts.com"]
    for i in range(args.benign):
        domain = rng.choice(benign_domains)
        send_query("127.0.0.1", args.port, domain, 1, writer, rolling, "benign")
        time.sleep(rng.uniform(0.01, 0.05))
    print(f"[dns_lab] benign: {args.benign} real lookups done")

    tun_ip = "127.0.3.1"
    ensure_alias(tun_ip)
    apex = "exfil.attacker-controlled.test"
    for i in range(args.tunneling):
        label = random_label(rng.randint(40, 62))
        domain = f"{label}.{apex}"
        qtype = rng.choice([16, 10, 16])  # mostly TXT/NULL - the real tunneling shape
        send_query(tun_ip, args.port, domain, qtype, writer, rolling, "dns_tunneling")
        time.sleep(rng.uniform(0.005, 0.02))
    print(f"[dns_lab] dns_tunneling: {args.tunneling} real queries from {tun_ip} "
          f"(expected 0% detection - no DNS rule exists in rules.yaml today)")

    stop_event.set()
    writer.close()
    with open(log_path, "w") as f:
        f.writelines(log_lines)
    remove_alias(tun_ip)
    sock.close()
    print(f"[dns_lab] done. log={log_path} ground_truth={csv_path}")


if __name__ == "__main__":
    main()
