#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Removes what install.sh put on this host:
#   sudo ./uninstall.sh          services, programs, the XDP program and its
#                                pinned maps, the nftables table, nginx's
#                                inline check (deploy/preremove.sh); keeps
#                                the database (/var/lib/xdp-engine) and
#                                settings (/etc/xdp-engine) for a later install
#   sudo ./uninstall.sh --purge  also the database, settings, the JSON log, users and groups
set -euo pipefail

PREFIX=/opt/xdp-engine
DATA=/var/lib/xdp-engine
CONF=/etc/xdp-engine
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

cd "$(dirname "$0")"
echo "Stopping services, removing the XDP program, the nftables table and nginx's inline check..."
XE_PREFIX=$PREFIX bash deploy/preremove.sh
for s in "${SERVICES[@]}"; do
    rm -f "/etc/systemd/system/$s.service"
done
systemctl daemon-reload || true

echo "Removing programs..."
rm -rf "$PREFIX"
for c in engine-cli xdp-engine; do
    if [[ -L /usr/local/bin/$c ]]; then rm -f "/usr/local/bin/$c"; fi
done

if [[ $purge == yes ]]; then
    echo "Removing data, settings, users and groups..."
    rm -rf "$DATA" "$CONF" /var/log/xdp-engine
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
