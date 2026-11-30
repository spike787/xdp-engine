#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
ipspace.py - address pools shared by ssh_lab.py/http_lab.py/dns_lab.py/
network_lab.sh, so every generator's recorded src_ip/dst_ip looks like
real network traffic instead of every row reading 127.0.0.x.

Everything still physically runs over the loopback interface (`lo`) -
these are aliases added to `lo`, not addresses on a real NIC - so
nothing here ever actually reaches a real network. Only the recorded
address *looks* different; the real-vs-synthetic argument for this
dataset was never about the address range, it's about whether real
packets/sessions produced these rows, which they still do.

Two address families are used, on purpose:

  - RFC 5737 "documentation" ranges (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) for the small number of distinctly-named single
    actors (the protected server itself, a single brute-force source,
    a single scanner source, ...). These are the SAME reserved blocks
    rules.yaml's own existing fixtures already use (203.0.113.9,
    198.51.100.x) - chosen for consistency with that established
    convention, not invented fresh here.
  - A private RFC 1918 block (10.50.0.0/16, ~65k addresses) for
    anything needing MORE distinct addresses than those three /24s can
    offer - credential-stuffing's many sources, the network-layer
    per-iteration spoofed IPs.

Loopback aliases are added as /32 (a single host address), not /8 -
unlike 127.0.0.0/8, these ranges aren't inherently local, so claiming
anything wider than the one address actually being aliased would be
wrong, even though it's confined to `lo` either way.
"""
import subprocess

SSH_TARGET = "203.0.113.10"
HTTP_TARGET = "203.0.113.20"
DNS_TARGET = "203.0.113.30"

BENIGN_POOL = [f"192.168.1.{i}" for i in range(10, 30)]

SSH_BRUTE_FORCE_IP = "198.51.100.23"
SQLI_IP = "198.51.100.50"
TRAVERSAL_IP = "198.51.100.51"
XSS_IP = "198.51.100.52"
HTTP_FLOOD_IP = "198.51.100.53"
SCANNER_IP = "198.51.100.54"
DNS_TUNNEL_IP = "198.51.100.60"


def many_ips(n, block="10.50"):
    """n distinct addresses inside block.0.0/16 (default 10.50.0.0/16,
    ~65k addresses) - for pools too large for the three /24 documentation
    blocks above (credential stuffing, network-layer iterations)."""
    return [f"{block}.{1 + (i - 1) // 254}.{1 + (i - 1) % 254}" for i in range(1, n + 1)]


def ensure_alias(ip):
    if ip == "127.0.0.1":
        return
    subprocess.run(["ip", "addr", "add", f"{ip}/32", "dev", "lo"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def remove_alias(ip):
    if ip == "127.0.0.1":
        return
    subprocess.run(["ip", "addr", "del", f"{ip}/32", "dev", "lo"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
