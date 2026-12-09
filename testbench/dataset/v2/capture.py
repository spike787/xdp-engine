# SPDX-License-Identifier: MIT
"""Packet capture on `lo` that sees traffic BEFORE the XDP firewall.

On loopback every packet passes the capture point twice: once when it is
sent (transmit side) and once when it is received. libpcap/tcpdump keep
only the receive-side copy on `lo`, and that copy comes after the XDP hook,
so packets the firewall drops (rate-limited SYNs, blocked sources) would
never appear. A dataset should see traffic the way a sensor upstream of
the firewall does, so this capture keeps the transmit-side copy instead.

The kernel filter is compiled by tcpdump itself (`tcpdump -dd`) and
attached to an AF_PACKET socket; timestamps are the kernel's
(SO_TIMESTAMPNS). Output is a standard nanosecond pcap file readable by
tcpdump/Wireshark.
"""
import ctypes
import os
import socket
import struct
import subprocess
import time

ETH_P_ALL = 0x0003
SO_ATTACH_FILTER = 26
SO_TIMESTAMPNS = 35
SO_RCVBUFFORCE = 33
PACKET_OUTGOING = 4
SOL_PACKET = 263
PACKET_STATISTICS = 6
SNAPLEN = 160


def compile_filter(expr, iface="lo"):
    out = subprocess.run(["tcpdump", "-i", iface, "-dd", expr], capture_output=True, text=True, check=True).stdout
    ins = []
    for line in out.splitlines():
        line = line.strip().strip("{},").strip()
        if not line:
            continue
        code, jt, jf, k = [int(x.strip(), 0) for x in line.split(",")]
        ins.append(struct.pack("HBBI", code, jt, jf, k))
    return b"".join(ins), len(ins)


def run_capture(path, expr, stop_evt, ready_evt, stats_q, iface="lo"):
    prog, n = compile_filter(expr, iface)
    buf = ctypes.create_string_buffer(prog)
    fprog = struct.pack("HxxxxxxQ", n, ctypes.addressof(buf))
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    try:
        s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 256 << 20)
    except OSError:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
    s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    s.bind((iface, 0))
    s.settimeout(0.5)
    f = open(path, "wb", buffering=8 << 20)
    # pcap global header, nanosecond resolution, Ethernet
    f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, SNAPLEN, 1))
    hdr = struct.Struct("<IIII")
    kept = seen = 0
    ready_evt.set()
    trunc = socket.MSG_TRUNC
    while not stop_evt.is_set():
        try:
            data, anc, flags, addr = s.recvmsg(SNAPLEN, socket.CMSG_SPACE(16), trunc)
        except socket.timeout:
            continue
        seen += 1
        if addr[2] != PACKET_OUTGOING:
            continue
        sec = nsec = None
        for lvl, typ, cd in anc:
            if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS and len(cd) >= 16:
                sec, nsec = struct.unpack("qq", cd[:16])
        if sec is None:
            t = time.time_ns()
            sec, nsec = divmod(t, 1_000_000_000)
        # with MSG_TRUNC, recvmsg returns the data truncated to SNAPLEN, so
        # the original length is taken from the IPv4 header instead.
        orig = len(data)
        if len(data) >= 18 and data[12:14] == b"\x08\x00":
            orig = 14 + ((data[16] << 8) | data[17])
        f.write(hdr.pack(sec, nsec, len(data), max(orig, len(data))))
        f.write(data)
        kept += 1
    try:
        st = s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
        packets, drops = struct.unpack("II", st)
    except OSError:
        packets, drops = -1, -1
    f.close()
    s.close()
    stats_q.put({"packets_written": kept, "socket_packets": packets, "socket_drops": drops})
