#!/bin/bash
# SPDX-License-Identifier: MIT
#
# The deb package on a real host with systemd and nginx (CI only: it
# installs packages and edits nginx's settings):
#   1. installs; `xdp-engine setup --yes` finds sshd and nginx, adds the
#      inline check to nginx's server block (nginx -t passes), and starts
#      the services in detect mode;
#   2. detect mode: an SQL injection through nginx still gets 200, and the
#      engine records that it would have refused it;
#   3. enforce mode: the same request gets 403, an ordinary one 200;
#   4. xdp-engine status shows the services and both logs being read;
#   5. purging stops everything, takes the inline check out of nginx
#      (which still passes nginx -t and serves), and leaves no unit, pin,
#      user or settings.
# XDP goes on lo (--iface lo), not on the machine's own network card.
# Requests come from a network namespace (an attacker and an ordinary
# visitor at addresses of their own): the engine never refuses the host's
# own addresses, 127.0.0.1 included.
#   sudo tests/integration/package_e2e.sh PACKAGE.deb
set -euo pipefail
pkg=$(realpath "${1:?the .deb to test}")
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo "needs systemd" >&2; exit 1; }
[[ ! -e /opt/xdp-engine ]] || { echo "xdp-engine is installed here; this test would remove it" >&2; exit 1; }

failures=0
pass() { echo "PASS: $*"; }
fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}
logs() { for u in xdp-engine-api xdp-engine-bouncer xdp-engine nginx; do echo "--- $u"; journalctl -u "$u" -n 20 --no-pager; done; }

NS=xe-pkg
HOST_IP=10.204.0.1
ATTACKER=10.204.0.2
VISITOR=10.204.0.3
cleanup() { ip netns del "$NS" 2>/dev/null || true; ip link del xe-pkg-h 2>/dev/null || true; }
trap cleanup EXIT
cleanup
ip netns add "$NS"
ip link add xe-pkg-h type veth peer name xe-pkg-p
ip link set xe-pkg-p netns "$NS"
ip addr add "$HOST_IP/24" dev xe-pkg-h
ip link set xe-pkg-h up
ip -n "$NS" addr add "$ATTACKER/24" dev xe-pkg-p
ip -n "$NS" addr add "$VISITOR/24" dev xe-pkg-p
ip -n "$NS" link set xe-pkg-p up
ip -n "$NS" link set lo up
# http_code FROM PATH
http_code() {
    ip netns exec "$NS" curl -s -o /dev/null -w '%{http_code}' --max-time 5 --interface "$1" "http://$HOST_IP$2"
}

export DEBIAN_FRONTEND=noninteractive
apt-get install -y "$pkg" >/tmp/xe-e2e-install.log 2>&1 || { cat /tmp/xe-e2e-install.log; exit 1; }
systemctl start nginx
[[ $(http_code "$VISITOR" /) == 200 ]] || { echo "nginx doesn't serve / before the test" >&2; exit 1; }

xdp-engine setup --yes --iface lo | tee /tmp/xe-e2e-setup.log
grep -q "^Web:       nginx, /var/log/nginx/access.log" /tmp/xe-e2e-setup.log && pass "setup found nginx's access log" ||
    fail "setup didn't find nginx's access log"
grep -q "^SSH:       " /tmp/xe-e2e-setup.log && pass "setup looked for sshd" || fail "no SSH line"
for s in xdp-engine-api xdp-engine-bouncer xdp-engine; do
    systemctl is-active --quiet "$s" && pass "$s runs" || { fail "$s isn't running"; logs; }
done
systemctl is-enabled --quiet xdp-engine && pass "the engine starts at boot" || fail "the engine isn't enabled"
included=$(grep -rl "include /opt/xdp-engine/nginx/xdp-engine.conf;  # added by xdp-engine setup" /etc/nginx || true)
[[ -n $included ]] && pass "setup added the inline check to $included" || fail "no inline check in nginx"
nginx -t >/dev/null 2>&1 && pass "nginx -t passes" || fail "nginx -t fails"
engine-cli mode | grep -qi detect && pass "it starts in detect mode" || fail "not in detect mode: $(engine-cli mode)"

attack="/?id=1%27%20OR%20%271%27=%271"
[[ $(http_code "$VISITOR" /) == 200 ]] && pass "detect mode: an ordinary request gets 200" || fail "detect mode: / doesn't get 200"
[[ $(http_code "$ATTACKER" "$attack") == 200 ]] && pass "detect mode: an SQL injection still gets 200" || fail "detect mode: the attack was refused"
sleep 1
if journalctl -u xdp-engine --since "-1min" --no-pager | grep -qi "would refuse"; then
    pass "detect mode: the engine says it would have refused it"
else
    fail "detect mode: no 'would refuse' in the journal"
fi

engine-cli mode enforce >/dev/null
code=$(http_code "$ATTACKER" "$attack")
[[ $code == 403 ]] && pass "enforce mode: the SQL injection gets 403" || { fail "enforce mode: the attack got $code"; logs; }
[[ $(http_code "$VISITOR" /) == 200 ]] && pass "enforce mode: an ordinary visitor still gets 200" || fail "enforce mode: / doesn't get 200"
engine-cli mode detect >/dev/null

sleep 3
xdp-engine status | tee /tmp/xe-e2e-status.log
grep -q "^input: web .* ok " /tmp/xe-e2e-status.log && pass "status: the web log is being read" || fail "status: web log not ok"
grep -q "^input: ssh .* ok " /tmp/xe-e2e-status.log && pass "status: the SSH log is being read" || fail "status: ssh log not ok"

apt-get purge -y xdp-engine >/tmp/xe-e2e-purge.log 2>&1 || { cat /tmp/xe-e2e-purge.log; fail "purge failed"; }
grep -rqs "xdp-engine.conf" /etc/nginx && fail "nginx still includes the inline check" || pass "purge took the inline check out of nginx"
nginx -t >/dev/null 2>&1 && pass "nginx -t passes after purge" || fail "nginx -t fails after purge"
systemctl reload nginx
[[ $(http_code "$VISITOR" /) == 200 ]] && pass "nginx serves after purge" || fail "nginx doesn't serve after purge"
[[ -z $(systemctl list-unit-files 'xdp-engine*' --no-legend 2>/dev/null) ]] && pass "no units left" || fail "units left: $(systemctl list-unit-files 'xdp-engine*' --no-legend)"
[[ ! -e /sys/fs/bpf/xdp_engine ]] && pass "no pinned maps left" || fail "pins left in /sys/fs/bpf/xdp_engine"
ip link show lo | grep -q xdp && fail "an XDP program is still on lo" || pass "no XDP program left on lo"
id xdp-engine >/dev/null 2>&1 && fail "user xdp-engine is left" || pass "no users left"
[[ ! -e /etc/xdp-engine && ! -e /var/lib/xdp-engine ]] && pass "no settings or data left" || fail "settings or data left"

echo
if ((failures > 0)); then echo "$failures check(s) failed"; exit 1; fi
echo "all package end-to-end checks passed"
