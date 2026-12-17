#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Network helper for netns_e2e.sh.

  net_probe.py listen ADDR PORT        accept and close connections forever
  net_probe.py listen-hold ADDR PORT   accept connections and keep them open
  net_probe.py connect SRC DST PORT    exit 0 if a TCP connection from SRC works
  net_probe.py hold SRC DST PORT SECS  connect from SRC, keep the connection,
                                       then print what ended it: "reset",
                                       "closed", or "open" after SECS
  net_probe.py forged-syns SRC DST N   send N SYNs to ports 1000..1000+N-1 with
                                       source address SRC written into the
                                       header (needs root, raw socket)
"""
import socket
import struct
import sys


def listen(addr, port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, port))
    srv.listen(64)
    while True:
        conn, _ = srv.accept()
        conn.close()


def listen_hold(addr, port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, port))
    srv.listen(64)
    held = []
    while True:
        held.append(srv.accept()[0])


def hold(src, dst, port, secs):
    try:
        conn = socket.create_connection((dst, port), timeout=2, source_address=(src, 0))
    except OSError as e:
        print(f"failed {e}", flush=True)
        return 1
    print("connected", flush=True)
    conn.settimeout(secs)
    try:
        print("closed" if conn.recv(1) == b"" else "data", flush=True)
    except ConnectionResetError:
        print("reset", flush=True)
    except socket.timeout:
        print("open", flush=True)
    return 0


def connect(src, dst, port):
    try:
        socket.create_connection((dst, port), timeout=2, source_address=(src, 0)).close()
    except OSError:
        return 1
    return 0


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def forged_syns(src, dst, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    saddr, daddr = socket.inet_aton(src), socket.inet_aton(dst)
    for i in range(count):
        dport = 1000 + i
        tcp = struct.pack("!HHIIBBHHH", 40000 + i, dport, 1, 0, 5 << 4, 0x02, 64240, 0, 0)
        pseudo = saddr + daddr + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), i, 0, 64,
                         socket.IPPROTO_TCP, 0, saddr, daddr)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        s.sendto(ip + tcp, (dst, 0))
    return 0


def main(argv):
    if len(argv) == 4 and argv[1] == "listen":
        listen(argv[2], int(argv[3]))
    if len(argv) == 4 and argv[1] == "listen-hold":
        listen_hold(argv[2], int(argv[3]))
    if len(argv) == 6 and argv[1] == "hold":
        return hold(argv[2], argv[3], int(argv[4]), float(argv[5]))
    if len(argv) == 5 and argv[1] == "connect":
        return connect(argv[2], argv[3], int(argv[4]))
    if len(argv) == 5 and argv[1] == "forged-syns":
        return forged_syns(argv[2], argv[3], int(argv[4]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
