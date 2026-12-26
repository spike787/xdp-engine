# SPDX-License-Identifier: MIT
"""The lab's syslog: writes what sshd and PAM send to /dev/log to a file,
the way rsyslog writes /var/log/secure. The messages are theirs, unchanged."""
import os
import re
import signal
import socket
import sys

path, out_path = sys.argv[1], sys.argv[2]
AUTH = {4, 10}  # the auth and authpriv facilities
host = socket.gethostname().split(".")[0]
if os.path.exists(path):
    os.unlink(path)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.bind(path)
os.chmod(path, 0o666)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
with open(out_path, "a", buffering=1, encoding="utf-8", errors="replace") as out:
    while True:
        m = re.match(rb"<(\d+)>(\w{3} [ \d]\d \d\d:\d\d:\d\d) (.*)", s.recv(65536), re.S)
        if not m or int(m[1]) >> 3 not in AUTH:
            continue
        # rsyslog writes control characters as #ooo.
        text = "".join(c if c >= " " else f"#{ord(c):03o}" for c in m[3].decode("utf-8", "replace").rstrip("\n\0"))
        out.write(f"{m[2].decode()} {host} {text}\n")
