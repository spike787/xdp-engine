#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Removes what install.sh put on this host:
#   sudo ./uninstall.sh          services, programs, the XDP program and its
#                                pinned maps, the nftables table; keeps the
#                                database (/var/lib/xdp-engine) and settings
#                                (/etc/xdp-engine) for a later install
#   sudo ./uninstall.sh --purge  also the database, settings, users and groups
set -euo pipefail

PREFIX=/opt/xdp-engine
DATA=/var/lib/xdp-engine
CONF=/etc/xdp-engine
PIN_DIR=/sys/fs/bpf/xdp_engine
SERVICES=(xdp-engine xdp-engine-bouncer xdp-engine-nft xdp-engine-api)

purge=no
case "${1:-}" in
    "") ;;
    --purge) purge=yes ;;
    *) echo "Usage: sudo $0 [--purge]" >&2; exit 2 ;;
esac
if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo $0 $*" >&2
    exit 1
fi

echo "Stopping services..."
for s in "${SERVICES[@]}"; do
    systemctl disable --now "$s.service" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$s.service"
done
systemctl daemon-reload || true

echo "Removing the XDP program and the nftables table..."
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

echo "Removing programs..."
rm -rf "$PREFIX"
[[ -L /usr/local/bin/engine-cli ]] && rm -f /usr/local/bin/engine-cli
rm -f /run/xdp_engine.sock /run/xdp_engine-inline.sock
if command -v semodule >/dev/null 2>&1 && semodule -l 2>/dev/null | grep -qx xdp_engine_nginx; then
    echo "Removing SELinux module xdp_engine_nginx..."
    semodule -r xdp_engine_nginx || true
fi
# nginx keeps working until its next reload, which fails on the missing file.
if included=$(grep -rls "$PREFIX/nginx/xdp-engine.conf" /etc/nginx 2>/dev/null) && [[ -n $included ]]; then
    echo "WARNING: nginx still includes $PREFIX/nginx/xdp-engine.conf, which is gone. Remove that line from:"
    echo "$included" | sed 's/^/           /'
fi

if [[ $purge == yes ]]; then
    echo "Removing data, settings, users and groups..."
    rm -rf "$DATA" "$CONF"
    for u in xdp-engine xdp-engine-api xdp-engine-bouncer; do
        id "$u" >/dev/null 2>&1 && userdel "$u" 2>/dev/null
    done
    for g in xdp-engine xdp-engine-data xdp-engine-api xdp-engine-bouncer; do
        getent group "$g" >/dev/null && groupdel "$g"
    done
    echo "Done. Nothing of xdp-engine is left."
else
    echo "Done. Kept $DATA (database) and $CONF (settings); sudo $0 --purge removes them too."
fi
