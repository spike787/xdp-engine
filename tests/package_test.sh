#!/bin/bash
# SPDX-License-Identifier: MIT
#
# A built package through its life, in a container without systemd (CI's
# package jobs, one per distribution):
#   1. installs, creating the users, the settings file (private, random
#      tokens) and the data folder; the commands run; the settings pass
#      --check-config; setup --dry-run reads the host;
#   2. reinstalling keeps a settings file you edited and the tokens;
#   3. removing takes the programs away and keeps data and settings;
#   4. purging (deb) leaves nothing, users included.
#   tests/package_test.sh deb|rpm PACKAGE
set -euo pipefail
kind=${1:?deb or rpm}
pkg=$(realpath "${2:?the package file}")
cd "$(dirname "$0")/.."
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

failures=0
check() {
    if [[ $2 == "$3" ]]; then echo "PASS: $1"; else
        echo "FAIL: $1"
        echo "  want: $2"
        echo "  got:  $3"
        failures=$((failures + 1))
    fi
}

pkg_install() {
    if [[ $kind == deb ]]; then DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"; else dnf install -y "$@"; fi
}

pkg_install "$pkg" >/tmp/xe-pkg-install.log 2>&1 || { cat /tmp/xe-pkg-install.log; exit 1; }
check "the install says what to do next" "1" "$(grep -c 'sudo xdp-engine setup' /tmp/xe-pkg-install.log)"
check "engine --version" "xdp-engine $(cat VERSION)" "$(/opt/xdp-engine/engine --version)"
# (Fedora's /usr/sbin is /usr/bin, so `command -v` may name either.)
check "xdp-engine is on the PATH" "/opt/xdp-engine/xdp-engine" "$(readlink -f "$(command -v xdp-engine)")"
check "engine-cli is on the PATH" "/opt/xdp-engine/engine-cli" "$(readlink -f "$(command -v engine-cli)")"
check "the default settings pass --check-config" "config OK" \
    "$(/opt/xdp-engine/engine --check-config --config-dir /etc/xdp-engine | tail -n 1)"
check "the settings file is private" "640 root xdp-engine" "$(stat -c '%a %U %G' /etc/xdp-engine/xdp-engine.env)"
check "it has a token" "yes" "$(grep -q '^LOCAL_API_TOKEN=.\{20,\}' /etc/xdp-engine/xdp-engine.env && echo yes || echo no)"
check "the data folder" "2750 xdp-engine xdp-engine-data" "$(stat -c '%a %U %G' /var/lib/xdp-engine)"
for u in xdp-engine xdp-engine-api xdp-engine-bouncer; do
    check "user $u" "yes" "$(id "$u" >/dev/null 2>&1 && echo yes || echo no)"
done
check "units are installed" "4" "$(find /usr/lib/systemd/system -name 'xdp-engine*.service' | wc -l)"
# No web server, no sshd in the container: setup must still get through.
check "setup --dry-run reads the host" "Nothing changed (--dry-run)." "$(xdp-engine setup --dry-run --iface lo | tail -n 1)"
check "setup --dry-run with no web server says so" "1" "$(xdp-engine setup --dry-run --iface lo | grep -c '^Web:       no nginx or Apache log found')"

token=$(sed -n 's/^LOCAL_API_TOKEN=//p' /etc/xdp-engine/xdp-engine.env)
echo "# edited" >>/etc/xdp-engine/rules.yaml
if [[ $kind == deb ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall -o Dpkg::Options::=--force-confold "$pkg" >/dev/null 2>&1
else
    dnf reinstall -y "$pkg" >/dev/null 2>&1
fi
check "reinstalling keeps an edited settings file" "# edited" "$(tail -n 1 /etc/xdp-engine/rules.yaml)"
check "reinstalling keeps the tokens" "$token" "$(sed -n 's/^LOCAL_API_TOKEN=//p' /etc/xdp-engine/xdp-engine.env)"

if [[ $kind == deb ]]; then DEBIAN_FRONTEND=noninteractive apt-get remove -y xdp-engine >/dev/null 2>&1; else dnf remove -y xdp-engine >/dev/null 2>&1; fi
check "removing takes the programs" "no" "$([[ -e /opt/xdp-engine/engine ]] && echo yes || echo no)"
check "removing keeps the settings file and data" "yes yes" \
    "$([[ -f /etc/xdp-engine/xdp-engine.env ]] && echo yes || echo no) $([[ -d /var/lib/xdp-engine ]] && echo yes || echo no)"

if [[ $kind == deb ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y xdp-engine >/dev/null 2>&1
    check "purging leaves no settings, data or users" "no no no" \
        "$([[ -e /etc/xdp-engine ]] && echo yes || echo no) $([[ -e /var/lib/xdp-engine ]] && echo yes || echo no) $(id xdp-engine >/dev/null 2>&1 && echo yes || echo no)"
fi

echo
if ((failures > 0)); then echo "$failures check(s) failed"; exit 1; fi
echo "all package checks passed"
