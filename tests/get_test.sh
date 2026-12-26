#!/bin/bash
# SPDX-License-Identifier: MIT
#
# get.sh picks the right package for each system from a release's files.
#   tests/get_test.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export XE_GET_LIB=1
# shellcheck source=get.sh
source get.sh

# As GitHub publishes them: "~" in a deb's name becomes ".".
base=https://github.com/spike787/xdp-engine/releases/download/v2.0.0
files=$(printf '%s\n' \
    "$base/SHA256SUMS" "$base/get.sh" \
    "$base/xdp-engine_2.0.0-1.ubuntu22.04_amd64.deb" "$base/xdp-engine_2.0.0-1.ubuntu24.04_amd64.deb" \
    "$base/xdp-engine_2.0.0-1.debian12_amd64.deb" "$base/xdp-engine_2.0.0-1.debian13_amd64.deb" \
    "$base/xdp-engine-2.0.0-1.fc44.src.rpm" "$base/xdp-engine-2.0.0-1.fc44.x86_64.rpm" \
    "$base/xdp-engine-2.0.0-1.fc45.x86_64.rpm")

failures=0
check() {
    local want=$1 got
    got=$(pick_package "$2" "$3" "$4" <<<"$files" || true)
    if [[ $got == "$want" ]]; then echo "PASS: $2 $3 $4"; else
        echo "FAIL: $2 $3 $4: want '$want', got '$got'"
        failures=$((failures + 1))
    fi
}
check "$base/xdp-engine_2.0.0-1.ubuntu24.04_amd64.deb" ubuntu 24.04 amd64
check "$base/xdp-engine_2.0.0-1.ubuntu22.04_amd64.deb" ubuntu 22.04 amd64
check "$base/xdp-engine_2.0.0-1.debian12_amd64.deb" debian 12 amd64
check "$base/xdp-engine-2.0.0-1.fc45.x86_64.rpm" fedora 45 x86_64
check "$base/xdp-engine-2.0.0-1.fc44.x86_64.rpm" fedora 44 x86_64
check "" ubuntu 24.04 arm64
check "" ubuntu 2404 amd64
check "" fedora 43 x86_64
check "" debian 1 amd64
# A "~" name, as a file renamed by hand might keep.
files="$base/xdp-engine_2.0.0-1~ubuntu24.04_amd64.deb"
check "$base/xdp-engine_2.0.0-1~ubuntu24.04_amd64.deb" ubuntu 24.04 amd64

# The checksum for a download, whether SHA256SUMS says "~" (v2.0.0) or ".".
sums=$(mktemp)
trap 'rm -f "$sums"' EXIT
printf '%s\n' "aaaa  xdp-engine_2.0.0-1~ubuntu24.04_amd64.deb" "bbbb  xdp-engine_2.0.1-1.ubuntu24.04_amd64.deb" \
    "cccc *xdp-engine-2.0.0-1.fc45.x86_64.rpm" >"$sums"
sum_is() {
    local got
    got=$(expected_sum "$1" "$sums")
    if [[ $got == "$2" ]]; then echo "PASS: sum of $1"; else
        echo "FAIL: sum of $1: want '$2', got '$got'"
        failures=$((failures + 1))
    fi
}
sum_is xdp-engine_2.0.0-1.ubuntu24.04_amd64.deb aaaa
sum_is xdp-engine_2.0.0-1~ubuntu24.04_amd64.deb aaaa
sum_is xdp-engine_2.0.1-1.ubuntu24.04_amd64.deb bbbb
sum_is xdp-engine-2.0.0-1.fc45.x86_64.rpm cccc
sum_is xdp-engine_2.0.0-1.debian12_amd64.deb ""

# --setup asks on the terminal, though stdin is the script (curl | bash).
work=$(mktemp -d)
trap 'rm -rf "$sums" "$work"' EXIT
mkdir "$work/bin"
cat >"$work/bin/xdp-engine" <<'EOF'
#!/bin/bash
echo "ran: $*"
if [[ -t 0 ]]; then read -r reply; echo "answer: $reply"; else echo "not asked"; fi
EOF
chmod +x "$work/bin/xdp-engine"
{ cat get.sh; echo 'start_setup "${1:-0}"'; } >"$work/piped.sh"
setup_is() {
    if [[ $2 == *"$3"* && $2 != *"$4"* ]]; then echo "PASS: $1"; else
        echo "FAIL: $1: got '$2'"
        failures=$((failures + 1))
    fi
}
export PATH="$work/bin:$PATH" WORK=$work
got=$(python3 - <<'EOF'
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", "-c", 'cat "$WORK/piped.sh" | bash'])
os.write(fd, b"n\n")
out = b""
while True:
    try:
        d = os.read(fd, 1024)
    except OSError:
        break
    if not d:
        break
    out += d
os.waitpid(pid, 0)
sys.stdout.write(out.decode())
EOF
)
setup_is "setup asks on the terminal when piped" "$got" "answer: n" "not asked"
got=$(setsid -w bash <"$work/piped.sh" 2>&1)
setup_is "setup doesn't run with no terminal" "$got" "not set up" "ran:"
got=$(setsid -w bash -s -- 1 <"$work/piped.sh" 2>&1)
setup_is "--yes runs setup unasked" "$got" "ran: setup --yes" "not set up"

((failures == 0)) && echo "all get.sh checks passed" || exit 1
