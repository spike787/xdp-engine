#!/bin/bash
# SPDX-License-Identifier: MIT
#
# A lab for measuring false alarms on real software, on one machine: real
# nginx, OpenSSH, WordPress, Gitea and Juice Shop, used by real browsers
# and clients, all inside private network namespaces that have no route to
# the internet. See README.md.
#
#   sudo ./testbench/lab/lab.sh setup             install what it needs (Fedora), once
#   sudo ./testbench/lab/lab.sh check             start it, try every kind of visit, stop
#   sudo ./testbench/lab/lab.sh run [--hours 4] [--visits 2000] [--seed N] [--enforce] [--pcap] [--out DIR]
#   sudo ./testbench/lab/lab.sh shell LABEL       during a run: a shell with an address of its
#                                                 own; LABEL, address and times go in the notes
#   sudo ./testbench/lab/lab.sh connections DIR [CAPTURE]   one row per connection, 41 columns
#   sudo ./testbench/lab/lab.sh score DIR         score a run again
#   sudo ./testbench/lab/lab.sh stop              remove a run whose terminal was closed
#
# LAB_NO_XDP=1 leaves the XDP program out (packet attacks can't be seen
# then); LAB_APPS=native runs the apps without containers (used to test the
# lab where no container images can be downloaded).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
CACHE=${LAB_CACHE:-/var/cache/xdp-engine-lab}
STATE=/run/xdp-engine-lab
APPS=${LAB_APPS:-containers}
OWNER=${SUDO_USER:-root}

GITEA_V=28.5.0 SHOP_V=20.5.0
WP_IMAGE=docker.io/library/wordpress:php8.3-apache
DB_IMAGE=docker.io/library/mariadb:11
NODE_IMAGE=docker.io/library/node:22-slim
GIT_IMAGE=docker.io/library/buildpack-deps:trixie-scm  # has git; Gitea itself is the release binary

say() { echo "lab: $*"; }
die() { echo "lab: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root: sudo $0 ${*:-setup}"

fetch() {  # fetch NAME SHA256 URL
    local f=$CACHE/dl/$1
    if [[ -f $f ]] && echo "$2  $f" | sha256sum -c --quiet 2>/dev/null; then return 0; fi
    say "downloading $1"
    curl -fL --retry 3 -sS -o "$f.part" "$3" || die "can't download $3"
    echo "$2  $f.part" | sha256sum -c --quiet || die "$1: wrong checksum"
    mv "$f.part" "$f"
}

setup() {
    if command -v dnf >/dev/null; then
        # A third-party repository that is down shouldn't stop the setup.
        dnf install -y --setopt=skip_if_unavailable=True nginx openssh-server openssh-clients sshpass tcpdump \
            wget2-wget git openssl iproute iproute-tc podman chromium \
            python3 python3-pip ||
            die "dnf failed (above)"
        dnf install -y --setopt=skip_if_unavailable=True "kernel-modules-extra-$(uname -r)" >/dev/null 2>&1 ||
            say "no kernel-modules-extra for this kernel: runs go without added network delay"
    else
        say "not Fedora: install the tools yourself (README.md)"
    fi
    mkdir -p "$CACHE/dl" "$CACHE/bin"
    local gh=https://github.com
    fetch gitea 0f42727ad4b1ead8183b4dc73e6c5163a8c95ecb4317e766e6548cd81dc2c78b \
        "$gh/go-gitea/gitea/releases/download/v$GITEA_V/gitea-$GITEA_V-linux-amd64"
    fetch shop.tgz 575002323d9b26d543d713f09998830ff540fe59c041acb66dad631b23f9c210 \
        "$gh/juice-shop/juice-shop/releases/download/v$SHOP_V/juice-shop-${SHOP_V}_node22_linux_x64.tgz"
    say "unpacking"
    rm -rf "${CACHE:?}/shop"
    mkdir -p "$CACHE/shop"
    tar xzf "$CACHE/dl/shop.tgz" -C "$CACHE/shop" --strip-components=1 --no-same-owner
    install -m 755 "$CACHE/dl/gitea" "$CACHE/bin/gitea"
    if ! python3 -c 'import playwright' 2>/dev/null; then
        [[ -x $CACHE/venv/bin/python ]] || python3 -m venv "$CACHE/venv"
        "$CACHE/venv/bin/pip" -q install 'playwright>=1.50' || die "can't install playwright (pip, above)"
    fi
    if [[ $APPS == containers ]]; then
        local i
        for i in "$WP_IMAGE" "$DB_IMAGE" "$NODE_IMAGE" "$GIT_IMAGE"; do
            podman image exists "$i" || podman pull -q "$i" || die "can't pull $i"
        done
    fi
    chmod -R a+rX "$CACHE"
    say "ready. Next: sudo $0 check"
}

lab_python() { if [[ -x $CACHE/venv/bin/python ]]; then echo "$CACHE/venv/bin/python"; else command -v python3; fi; }

stop() {
    local p u c
    if [[ -r $STATE/pids ]]; then
        while read -r p; do kill "$p" 2>/dev/null || true; done <"$STATE/pids"
        sleep 1
    fi
    if [[ $APPS == containers ]] && command -v podman >/dev/null; then
        for c in xl-wp xl-db xl-shop xl-git; do podman rm -f -t 2 "$c" >/dev/null 2>&1 || true; done
    fi
    while read -r c; do
        ip netns pids "$c" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$c" 2>/dev/null || true
    done < <(ip netns list 2>/dev/null | awk '$1 ~ /^xl-/ {print $1}')
    ip link del xl-you 2>/dev/null || true
    if [[ -r $STATE/users ]]; then
        while read -r u; do userdel -r "$u" >/dev/null 2>&1 || true; done <"$STATE/users"
    fi
    if [[ -r $STATE/work ]]; then
        c=$(cat "$STATE/work")
        if [[ $c == /var/tmp/xdp-engine-lab.* ]]; then rm -rf "$c" 2>/dev/null || { sleep 2; rm -rf "$c"; }; fi
    fi
    if [[ -e $STATE/dev-log ]]; then rm -f /dev/log; fi
    rm -rf "$STATE"
}

preflight() {
    local t miss=()
    for t in ip nginx sshd sshpass wget git curl openssl python3; do
        command -v "$t" >/dev/null || [[ -x /usr/sbin/$t ]] || miss+=("$t")
    done
    ((${#miss[@]} == 0)) || die "missing: ${miss[*]} (sudo $0 setup)"
    [[ -x $CACHE/bin/gitea ]] || die "run setup first: sudo $0 setup"
    "$(lab_python)" -c 'import playwright' 2>/dev/null || die "playwright is missing: sudo $0 setup"
    for t in engine engine-cli local-api bouncer-xdp; do
        [[ -x $REPO/build/$t ]] || die "build/$t is missing: run make first (as yourself, not root)"
    done
    if [[ -e $STATE ]]; then die "a lab is already running, or was cut off: sudo $0 stop"; fi
}

run_lab() {  # run_lab check|run ARGS...
    local what=$1
    shift
    preflight
    mkdir -p "$STATE"
    WORK=$(mktemp -d /var/tmp/xdp-engine-lab.XXXXXX)
    chmod 755 "$WORK"
    echo "$WORK" >"$STATE/work"
    : >"$STATE/pids"
    echo $$ >"$STATE/main"
    trap 'say "removing the lab"; stop' EXIT
    trap 'exit 130' INT TERM HUP
    export WORK STATE CACHE REPO HERE APPS OWNER WP_IMAGE DB_IMAGE NODE_IMAGE GIT_IMAGE
    export LAB_ENFORCE=0
    local a
    for a in "$@"; do [[ $a == --enforce ]] && LAB_ENFORCE=1; done
    export LAB_PCAP=0
    for a in "$@"; do [[ $a == --pcap ]] && LAB_PCAP=1; done
    if [[ $LAB_PCAP == 1 ]]; then command -v tcpdump >/dev/null || die "--pcap needs tcpdump"; fi

    say "starting the servers and the engine"
    bash "$HERE/servers.sh" network
    bash "$HERE/servers.sh" apps
    ip netns exec xl-srv bash "$HERE/servers.sh" inside >"$WORK/servers.log" 2>&1 &
    echo $! >>"$STATE/pids"
    disown  # no "Killed" line when it is removed
    local i
    for i in $(seq 240); do
        [[ -e $WORK/ready ]] && break
        kill -0 "$(tail -n 1 "$STATE/pids")" 2>/dev/null || break
        sleep 0.5
    done
    if [[ ! -e $WORK/ready ]]; then
        tail -n 25 "$WORK/servers.log" "$WORK"/logs/*.log >&2 || true
        if command -v ausearch >/dev/null; then
            echo "==> SELinux denials in the last 10 minutes <=="
            ausearch -m avc -ts recent 2>/dev/null | grep '^type=AVC' | tail -n 15 || true
        fi >&2
        die "the servers did not start (logs above)"
    fi
    bash "$HERE/servers.sh" content || die "the apps could not be filled with content"
    "$(lab_python)" "$HERE/runner.py" "$what" --work "$WORK" --cache "$CACHE" --owner "$OWNER" "$@"
}

# A shell with its own address, for whatever you want to try by hand. The
# notes are the answer key for score.py.
hand_shell() {
    local label=$1 work ns ip start
    [[ $label =~ ^[A-Za-z0-9_.-]+$ ]] || die "the label can have letters, digits and _ . - only"
    [[ -r $STATE/out ]] || die "no run is going: sudo $0 run, in another terminal"
    work=$(cat "$STATE/out")
    ns=xl-h$$
    ip=198.19.$((RANDOM % 200)).$((RANDOM % 250 + 1))
    bash "$HERE/servers.sh" client "$ns" "$ip"
    start=$(date +%s.%N)
    echo "You are $ip. Sites: http://192.0.2.10 (WordPress) .20 (Gitea) .30 (Juice Shop); SSH on 192.0.2.10."
    echo "This shell has no way out of the lab. Type exit when you're done."
    ip netns exec "$ns" bash || true
    printf '{"label":"%s","ip":"%s","start":%s,"end":%s}\n' "$label" "$ip" "$start" "$(date +%s.%N)" >>"$work/notes.jsonl"
    ip netns del "$ns"
    say "noted: $label from $ip"
}

case "${1:-}" in
    setup) setup ;;
    check) shift; run_lab check "$@" ;;
    run) shift; run_lab run "$@" ;;
    score) python3 "$HERE/score.py" "${2:?score needs the run folder}" ;;
    shell) hand_shell "${2:?shell needs a label, e.g. try-1}" ;;
    connections)
        shift
        python3 "$HERE/connections.py" "${@:?connections needs the run folder}"
        [[ $OWNER == root ]] || chown "$OWNER:" "$1/connections.csv"
        ;;
    stop)
        # A run that is still going removes itself when told to end.
        if [[ -r $STATE/main ]] && main=$(cat "$STATE/main") && grep -qs lab.sh "/proc/$main/cmdline"; then
            pkill -TERM -P "$main" -f runner.py 2>/dev/null || true
            kill "$main" 2>/dev/null || true
            for _ in $(seq 60); do [[ -e $STATE ]] || break; sleep 0.5; done
        fi
        stop
        say "removed"
        ;;
    *) die "usage: sudo $0 setup | check | run [options] | shell LABEL | score DIR | connections DIR [CAPTURE] | stop" ;;
esac
