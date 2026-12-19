#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Undoes what xdp-engine does to a running host, before its files go:
# installed as /opt/xdp-engine/preremove and run by uninstall.sh, and by
# the RPM and deb packages when they are removed (not on upgrade).
#
#   services     stopped and disabled
#   XDP          the program detached and its pinned maps removed
#   nftables     the xdp_engine table removed
#   nginx        the inline check taken out of every server block, so
#                nginx still reloads once the snippet is gone
#   sockets      removed
#   SELinux      the policy module removed
#   logrotate    /etc/logrotate.d/xdp-engine removed
#
# The database, settings, users and groups stay (uninstall.sh --purge, or
# removing the deb with --purge, removes those).
set -uo pipefail

PREFIX=${XE_PREFIX:-/opt/xdp-engine}
CONF=/etc/xdp-engine
PIN_DIR=/sys/fs/bpf/xdp_engine
SERVICES=(xdp-engine xdp-engine-bouncer xdp-engine-nft xdp-engine-api)

[[ $EUID -eq 0 ]] || { echo "preremove: run as root" >&2; exit 1; }

if [[ -d /run/systemd/system ]]; then
    for s in "${SERVICES[@]}"; do
        systemctl disable --now "$s.service" >/dev/null 2>&1 || true
    done
fi

iface=""
if [[ -r $CONF/xdp-engine.env ]]; then
    iface=$(sed -n 's/^IFACE=//p' "$CONF/xdp-engine.env" | tail -n 1)
fi
if [[ -x $PREFIX/bouncer-xdp && -e $PIN_DIR ]]; then
    # cleanup only touches the interface its pinned link is on
    "$PREFIX/bouncer-xdp" cleanup "${iface:-lo}" >/dev/null 2>&1 || true
fi
# Removing the pins drops the last reference to the link, which detaches
# the program wherever it is.
rm -rf "$PIN_DIR"
if [[ -x $PREFIX/bouncer-nft ]]; then
    "$PREFIX/bouncer-nft" cleanup >/dev/null 2>&1 || true
fi

# The setup command beside this script: in $PREFIX once installed, in
# deploy/ when uninstall.sh runs this from the source folder.
setup_cmd=$(dirname "$0")/xdp-engine
[[ -x $setup_cmd ]] || setup_cmd=$PREFIX/xdp-engine
if [[ -x $setup_cmd ]]; then
    XE_PREFIX=$PREFIX "$setup_cmd" nginx off || true
fi

rm -f /run/xdp_engine.sock /run/xdp_engine-inline.sock
# Logs in /var/log/xdp-engine stay.
rm -f /etc/logrotate.d/xdp-engine
if command -v semodule >/dev/null 2>&1 && semodule -l 2>/dev/null | grep -qx xdp_engine_nginx; then
    semodule -r xdp_engine_nginx >/dev/null 2>&1 || true
fi
exit 0
