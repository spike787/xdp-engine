# SPDX-License-Identifier: MIT
"""Turn the captured pcap files into flows: one record per TCP connection,
UDP exchange or ICMP echo, with packet/byte counts, flags and a Zeek-style
connection state, all measured from real packets.

No third-party packages: a small pcap reader handles Ethernet (what Linux
uses on `lo`), IPv4, TCP, UDP and ICMP, including ICMP errors that quote
the UDP/TCP packet they answer (attached to that flow).

Direction: "orig" is whoever sent the first packet of the flow (the
client / attacker). bytes/packets_out = orig -> resp; *_in = resp -> orig.
Bytes are IP total length, so they are exact even though packets are
captured with a short snap length.
"""
import glob
import os
import struct

FLAG_CHARS = [(0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U")]
TCP_IDLE = 60.0
UDP_IDLE = 30.0


class Flow:
    __slots__ = ("proto", "o_ip", "o_port", "r_ip", "r_port", "start", "last",
                 "o_pkts", "o_bytes", "r_pkts", "r_bytes", "flags", "syn", "ack",
                 "o_syn", "r_synack", "o_rst", "r_rst", "o_fin", "r_fin", "icmp_err",
                 "o_data", "r_data")

    def __init__(self, proto, o_ip, o_port, r_ip, r_port, ts):
        self.proto, self.o_ip, self.o_port, self.r_ip, self.r_port = proto, o_ip, o_port, r_ip, r_port
        self.start = self.last = ts
        self.o_pkts = self.o_bytes = self.r_pkts = self.r_bytes = 0
        self.flags = 0
        self.syn = self.ack = 0
        self.o_syn = self.r_synack = self.o_rst = self.r_rst = self.o_fin = self.r_fin = False
        self.icmp_err = False
        self.o_data = self.r_data = False

    def conn_state(self):
        if self.proto == "TCP":
            if not self.o_syn:
                if self.r_rst:
                    return "REJ_NOSYN"   # FIN/XMAS/NULL-style probe answered by RST
                return "OTH"
            if not self.r_synack:
                if self.r_rst:
                    return "REJ"         # closed port
                return "S0"              # no answer (dropped / spoofed / filtered)
            if self.o_rst:
                return "RSTO"
            if self.r_rst:
                return "RSTR"
            if self.o_fin and self.r_fin:
                return "SF"
            return "S1"
        if self.icmp_err:
            return "REJ"
        return "SF" if self.r_pkts else "S0"

    def flag_str(self):
        if self.proto != "TCP":
            return "-"
        return "".join(c for b, c in FLAG_CHARS if self.flags & b) or "-"


def _ip(b):
    return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"


def iter_packets(path):
    import gzip
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
        else:
            endian = ">"
            magic = struct.unpack(">I", gh[:4])[0]
        nano = magic == 0xA1B23C4D
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        rec = struct.Struct(endian + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, orig = rec.unpack(h)
            data = f.read(incl)
            if len(data) < incl:
                return
            ts = sec + frac / (1e9 if nano else 1e6)
            if linktype == 1:      # Ethernet
                if len(data) < 14:
                    continue
                et = (data[12] << 8) | data[13]
                off = 14
                if et == 0x8100 and len(data) >= 18:
                    et = (data[16] << 8) | data[17]
                    off = 18
                if et != 0x0800:
                    continue
                yield ts, data[off:]
            elif linktype in (101, 228):  # raw IPv4
                yield ts, data
            elif linktype == 113:  # Linux cooked
                if len(data) >= 16 and ((data[14] << 8) | data[15]) == 0x0800:
                    yield ts, data[16:]


def build_flows(pcap_paths, on_flow, packets=iter_packets):
    """Stream flows to on_flow(flow) as they finish. Returns stats."""
    table = {}
    stats = {"packets": 0, "ipv4": 0, "flows": 0, "icmp_errors_attached": 0}

    def emit(fl):
        stats["flows"] += 1
        on_flow(fl)

    def key(proto, a, ap, b, bp):
        return (proto, a, ap, b, bp)

    last_sweep = 0.0
    for path in pcap_paths:
        for ts, ip in packets(path):
            stats["packets"] += 1
            if len(ip) < 20 or (ip[0] >> 4) != 4:
                continue
            stats["ipv4"] += 1
            ihl = (ip[0] & 0x0F) * 4
            total = (ip[2] << 8) | ip[3]
            proto = ip[9]
            frag = ((ip[6] << 8) | ip[7]) & 0x1FFF
            src, dst = _ip(ip[12:16]), _ip(ip[16:20])
            l4 = ip[ihl:]
            if frag:
                continue
            if proto == 6 and len(l4) >= 14:
                sp, dp = (l4[0] << 8) | l4[1], (l4[2] << 8) | l4[3]
                fl_bits = l4[13]
                k_o = key("TCP", src, sp, dst, dp)
                k_r = key("TCP", dst, dp, src, sp)
                fl = table.get(k_o)
                is_orig = True
                if fl is None:
                    fl = table.get(k_r)
                    is_orig = False
                pure_syn = (fl_bits & 0x12) == 0x02
                if fl is not None and is_orig and pure_syn:
                    # A new connection reusing the same 5-tuple: the old one
                    # is closed or idle (a SYN retransmit stays in the flow).
                    old_closed = fl.o_rst or fl.r_rst or (fl.o_fin and fl.r_fin) or fl.r_synack or fl.o_data
                    if old_closed or ts - fl.last > 3.0:
                        emit(table.pop(k_o))
                        fl = None
                if fl is not None and ts - fl.last > TCP_IDLE:
                    emit(table.pop(k_o if is_orig else k_r))
                    fl = None
                if fl is None:
                    fl = Flow("TCP", src, sp, dst, dp, ts)
                    table[k_o] = fl
                    is_orig = True
                fl.last = ts
                fl.flags |= fl_bits
                if fl_bits & 0x02:
                    fl.syn += 1
                if fl_bits & 0x10:
                    fl.ack += 1
                doff = (l4[12] >> 4) * 4
                payload = total - ihl - doff
                if is_orig:
                    fl.o_pkts += 1
                    fl.o_bytes += total
                    if pure_syn:
                        fl.o_syn = True
                    if fl_bits & 0x04:
                        fl.o_rst = True
                    if fl_bits & 0x01:
                        fl.o_fin = True
                    if payload > 0:
                        fl.o_data = True
                else:
                    fl.r_pkts += 1
                    fl.r_bytes += total
                    if (fl_bits & 0x12) == 0x12:
                        fl.r_synack = True
                    if fl_bits & 0x04:
                        fl.r_rst = True
                    if fl_bits & 0x01:
                        fl.r_fin = True
                    if payload > 0:
                        fl.r_data = True
            elif proto == 17 and len(l4) >= 8:
                sp, dp = (l4[0] << 8) | l4[1], (l4[2] << 8) | l4[3]
                k_o, k_r = key("UDP", src, sp, dst, dp), key("UDP", dst, dp, src, sp)
                fl = table.get(k_o)
                is_orig = True
                if fl is None and k_r in table:
                    fl, is_orig = table[k_r], False
                if fl is not None and ts - fl.last > UDP_IDLE:
                    emit(table.pop(k_o if is_orig else k_r))
                    fl, is_orig = None, True
                if fl is None:
                    fl = Flow("UDP", src, sp, dst, dp, ts)
                    table[k_o] = fl
                fl.last = ts
                if is_orig:
                    fl.o_pkts += 1
                    fl.o_bytes += total
                else:
                    fl.r_pkts += 1
                    fl.r_bytes += total
            elif proto == 1 and len(l4) >= 8:
                itype = l4[0]
                if itype in (8, 0):
                    ident = (l4[4] << 8) | l4[5]
                    if itype == 8:
                        k = key("ICMP", src, ident, dst, 0)
                        fl = table.get(k)
                        if fl is not None and ts - fl.last > UDP_IDLE:
                            emit(table.pop(k))
                            fl = None
                        if fl is None:
                            fl = Flow("ICMP", src, ident, dst, 0, ts)
                            table[k] = fl
                        fl.o_pkts += 1
                        fl.o_bytes += total
                        fl.last = ts
                    else:
                        fl = table.get(key("ICMP", dst, ident, src, 0))
                        if fl is not None:
                            fl.r_pkts += 1
                            fl.r_bytes += total
                            fl.last = ts
                elif itype in (3, 11) and len(l4) >= 8 + 20 + 4:
                    inner = l4[8:]
                    ihl2 = (inner[0] & 0x0F) * 4
                    if len(inner) >= ihl2 + 4:
                        p2 = {6: "TCP", 17: "UDP"}.get(inner[9])
                        isrc, idst = _ip(inner[12:16]), _ip(inner[16:20])
                        isp = (inner[ihl2] << 8) | inner[ihl2 + 1]
                        idp = (inner[ihl2 + 2] << 8) | inner[ihl2 + 3]
                        fl = table.get(key(p2, isrc, isp, idst, idp)) if p2 else None
                        if fl is not None:
                            fl.r_pkts += 1
                            fl.r_bytes += total
                            fl.icmp_err = True
                            fl.last = ts
                            stats["icmp_errors_attached"] += 1
            # periodically flush idle flows to bound memory
            if ts - last_sweep > 10.0:
                last_sweep = ts
                for k in [k for k, f in table.items() if ts - f.last > (TCP_IDLE if k[0] == "TCP" else UDP_IDLE)]:
                    emit(table.pop(k))
    for fl in list(table.values()):
        emit(fl)
    table.clear()
    return stats


def pcap_files(outdir):
    files = glob.glob(os.path.join(outdir, "capture.pcap*"))
    # prefer the compressed copy if both exist
    if any(f.endswith(".gz") for f in files):
        files = [f for f in files if f.endswith(".gz")]

    def order(p):
        suf = p.rsplit("capture.pcap", 1)[1].replace(".gz", "")
        return int(suf) if suf.isdigit() else 0
    return sorted(files, key=order)
