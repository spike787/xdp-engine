#!/bin/bash
# SPDX-License-Identifier: MIT
#
# What a live host needs once the files are in place (make install):
# installed as /opt/xdp-engine/postinstall and run by install.sh, and by
# the RPM and deb packages after each install or upgrade. Safe to run
# again: it only adds what is missing, and never touches your settings
# beyond creating the settings file the first time.
#
#   users and groups  xdp-engine (the engine; owns the database),
#                     xdp-engine-api, xdp-engine-bouncer (one per service),
#                     group xdp-engine (people who may use engine-cli),
#                     group xdp-engine-data (may read the database)
#   folders           /var/lib/xdp-engine (data), /etc/xdp-engine (settings),
#                     /var/log/xdp-engine (the JSON log, if you turn it on)
#   logrotate         /etc/logrotate.d/xdp-engine, for that log
#   settings file     /etc/xdp-engine/xdp-engine.env with the interface of
#                     the default route and new random tokens
#   SELinux           the policy module that lets nginx ask the engine
#   systemd           daemon-reload (the units may be new)
set -euo pipefail

PREFIX=${XE_PREFIX:-/opt/xdp-engine}
DATA=/var/lib/xdp-engine
CONF=/etc/xdp-engine
SVC_USER=xdp-engine
API_USER=xdp-engine-api
BOUNCER_USER=xdp-engine-bouncer
ADMIN_GROUP=xdp-engine
DATA_GROUP=xdp-engine-data

[[ $EUID -eq 0 ]] || { echo "postinstall: run as root" >&2; exit 1; }

NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
getent group "$ADMIN_GROUP" >/dev/null || groupadd --system "$ADMIN_GROUP"
getent group "$DATA_GROUP" >/dev/null || groupadd --system "$DATA_GROUP"
# Adds USER to GROUP unless it is already in it.
join() { id -nG "$1" | tr ' ' '\n' | grep -qx "$2" || usermod -aG "$2" "$1"; }
if id "$SVC_USER" >/dev/null 2>&1; then
    [[ $(id -gn "$SVC_USER") == "$DATA_GROUP" ]] || usermod --gid "$DATA_GROUP" "$SVC_USER"
else
    useradd --system --gid "$DATA_GROUP" --home-dir "$DATA" --no-create-home --shell "$NOLOGIN" "$SVC_USER"
fi
# Older installs had the engine's user in the admin group.
gpasswd -d "$SVC_USER" "$ADMIN_GROUP" >/dev/null 2>&1 || true
for u in "$API_USER" "$BOUNCER_USER"; do
    id "$u" >/dev/null 2>&1 || useradd --system --user-group --home-dir / --no-create-home --shell "$NOLOGIN" "$u"
done
join "$API_USER" "$DATA_GROUP"
# The engine reads logs: the journal through systemd-journal, and on
# Debian-style systems auth.log and nginx logs through adm. With read
# access through groups it gives up CAP_DAC_READ_SEARCH at start.
for g in systemd-journal adm; do
    if getent group "$g" >/dev/null; then join "$SVC_USER" "$g"; fi
done

# Owned by the engine; group xdp-engine-data may read (setgid: new files
# get that group too). The engine's umask keeps them 0640.
install -d -m 2750 -o "$SVC_USER" -g "$DATA_GROUP" "$DATA"
chown -R "$SVC_USER:$DATA_GROUP" "$DATA"
chmod -R g-w,o-rwx "$DATA"
chmod 2750 "$DATA"
if [[ -d $DATA/exports ]]; then chmod 2750 "$DATA/exports"; fi
install -d -m 0700 -o "$SVC_USER" -g "$DATA_GROUP" "$DATA/state"

# The JSON log's folder (--json-log), and its rotation.
install -d -m 2750 -o "$SVC_USER" -g "$DATA_GROUP" /var/log/xdp-engine
if [[ -d /etc/logrotate.d && -f $PREFIX/logrotate.conf ]]; then
    install -m 0644 -o root -g root "$PREFIX/logrotate.conf" /etc/logrotate.d/xdp-engine
fi

# Settings anyone on the host may read (the engine reads them after
# switching user); only the .env file, which holds tokens, is private.
install -d -m 0755 -o root -g root "$CONF"
if [[ ! -f $CONF/xdp-engine.env ]]; then
    iface=$(ip route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }') || true
    random() { head -c 24 /dev/urandom | base64 | tr -d '/+='; }
    sed -e "s/^IFACE=.*/IFACE=${iface:-eth0}/" -e "s/^LOCAL_API_TOKEN=.*/LOCAL_API_TOKEN=$(random)/" \
        -e "s/^LOCAL_API_BOUNCER_TOKEN=.*/LOCAL_API_BOUNCER_TOKEN=$(random)/" \
        -e "s/^NOTIFY_WEBHOOK_SECRET=.*/NOTIFY_WEBHOOK_SECRET=$(random)/" \
        "$PREFIX/xdp-engine.env.template" >"$CONF/xdp-engine.env"
    echo "  wrote $CONF/xdp-engine.env (interface ${iface:-eth0}, new random tokens)"
fi
chown root:"$ADMIN_GROUP" "$CONF/xdp-engine.env"
chmod 0640 "$CONF/xdp-engine.env"

# With SELinux on, nginx may not connect to the engine's socket: one policy
# rule allows it (deploy/selinux/). Loaded once; semodule takes a while.
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && command -v semodule >/dev/null 2>&1; then
    if ! semodule -l 2>/dev/null | grep -qx xdp_engine_nginx; then
        echo "  loading SELinux module xdp_engine_nginx (lets nginx ask the engine; takes a moment)..."
        semodule -i "$PREFIX/selinux/xdp_engine_nginx.cil" ||
            echo "  could not load the SELinux module; nginx's requests will pass unchecked" >&2
    fi
fi

if [[ -d /run/systemd/system ]]; then systemctl daemon-reload; fi
