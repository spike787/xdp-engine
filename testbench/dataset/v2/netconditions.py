# SPDX-License-Identifier: MIT
"""Internet-like network conditions on loopback, for the length of a run.

Loopback is unrealistic in two ways that show up in every row:
  * MTU 65536 plus segmentation offload: a 30 KB page travels as one or two
    giant "packets". Real networks carry at most ~1500-byte packets.
  * Zero latency: every connection takes well under a millisecond.

During a run this module sets lo's MTU to 1500, turns segmentation offload
off (so TCP really sends MSS-sized packets), and adds delay / jitter / loss
with `tc netem`, by client group. The group is chosen by two bits of the
client address, so it is effectively random per client and the same client
always has the same kind of connection:

    group 0  home broadband   ~20 ms one-way, small jitter
    group 1  mobile           ~60 ms, high jitter, 0.5% loss
    group 2  far away         ~120 ms, moderate jitter
    group 3  nearby / cloud   ~2 ms

Delay applies in both directions (to and from the client), so round trips
are about twice the one-way figure. Only traffic to/from the generator's
client range (198.18.0.0/15) is affected; everything else on lo is not.
Everything is restored by teardown(), even after a crash (generate.py calls
it from a finally block).
"""
import json
import os
import subprocess

# `rate` keeps packets in order: netem with jitter but no rate lets packets
# overtake each other, which caused spurious retransmissions and a reset at
# the end of most connections (far more reordering than real paths show).
GROUPS = [
    # (name, netem args)
    ("home", "delay 20ms 6ms distribution normal rate 1gbit"),
    ("mobile", "delay 60ms 25ms distribution normal loss 0.5% rate 1gbit"),
    ("far", "delay 120ms 15ms distribution normal rate 1gbit"),
    ("near", "delay 2ms 1ms rate 1gbit"),
]


def _sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def _offload_state():
    out = _sh("ethtool -k lo").stdout
    st = {}
    for key in ("tcp-segmentation-offload", "generic-segmentation-offload", "generic-receive-offload"):
        for line in out.splitlines():
            if line.strip().startswith(key + ":"):
                st[key] = "on" in line.split(":", 1)[1]
    return st


def setup(state_path):
    """Apply conditions; write what was changed to state_path so teardown
    restores exactly that. Returns a dict describing what was applied."""
    state = {"mtu": None, "offload": {}, "qdisc": False}
    mtu = int(open("/sys/class/net/lo/mtu").read().strip())
    state["mtu"] = mtu
    applied = {}
    if _sh("ip link set dev lo mtu 1500").returncode == 0:
        applied["mtu"] = 1500
    if _sh("command -v ethtool").returncode == 0:
        state["offload"] = _offload_state()
        _sh("ethtool -K lo tso off gso off gro off")
        applied["offload"] = "tso/gso/gro off"
    else:
        applied["offload"] = "ethtool not found: segmentation offload left on"
    # prio with 5 bands: 1-4 = client groups (netem), 5 = everything else
    r = _sh("tc qdisc replace dev lo root handle 1: prio bands 5 priomap " + " ".join(["4"] * 16))
    if r.returncode == 0:
        state["qdisc"] = True
        for i, (_, args) in enumerate(GROUPS):
            _sh(f"tc qdisc add dev lo parent 1:{i + 1} handle {10 + i}: netem {args} limit 200000")
            # client as source: third octet of the src address at byte 14 of the IP header,
            # client as destination: third octet of the dst address at byte 18
            for off_addr, off_oct in ((12, 14), (16, 18)):
                _sh(f"tc filter add dev lo parent 1: protocol ip prio 1 u32 "
                    f"match u32 0xc6120000 0xfffe0000 at {off_addr} "
                    f"match u8 0x{i:02x} 0x03 at {off_oct} flowid 1:{i + 1}")
        applied["netem"] = {name: args for name, args in GROUPS}
    else:
        applied["netem"] = f"tc failed: {r.stderr.strip()}"
    with open(state_path, "w") as f:
        json.dump(state, f)
    return applied


def ensure_modules():
    """Load the qdisc modules. On Fedora, sch_netem ships in the
    kernel-modules-extra package, which is not installed by default."""
    for m in ("sch_prio", "sch_netem", "cls_u32"):
        _sh(f"modprobe {m}")
    t = _sh("tc qdisc add dev lo root handle 9: netem delay 0ms")
    if t.returncode == 0:
        _sh("tc qdisc del dev lo root")
        return True
    return False


def measure(dst="203.0.113.10"):
    """Ping from one address in each client group; returns group -> avg RTT (ms)."""
    out = {}
    for i, (name, _) in enumerate(GROUPS):
        r = _sh(f"ping -c 3 -i 0.2 -q -I 198.18.{i}.254 {dst}")
        avg = None
        for line in r.stdout.splitlines():
            if "min/avg/max" in line:
                avg = float(line.split("=")[1].split("/")[1])
        out[name] = avg
    return out


def teardown(state_path):
    try:
        state = json.load(open(state_path))
    except (OSError, ValueError):
        state = {"mtu": 65536, "offload": {}, "qdisc": True}
    if state.get("qdisc"):
        _sh("tc qdisc del dev lo root")
    if state.get("mtu"):
        _sh(f"ip link set dev lo mtu {state['mtu']}")
    off = state.get("offload") or {}
    if off:
        _sh("ethtool -K lo tso {} gso {} gro {}".format(
            "on" if off.get("tcp-segmentation-offload") else "off",
            "on" if off.get("generic-segmentation-offload") else "off",
            "on" if off.get("generic-receive-offload") else "off"))
    try:
        os.remove(state_path)
    except OSError:
        pass
