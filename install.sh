#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Installs xdp-engine as four systemd services that run as the unprivileged
# xdp-engine user:
#   xdp-engine-api      Local API (block list), never root
#   xdp-engine-bouncer  bouncer-xdp: root only to load XDP, then xdp-engine
#   xdp-engine          the engine: root only to start up, then xdp-engine
#   xdp-engine-nft      optional nftables bouncer instead of bouncer-xdp
#
# Run from the source folder:  sudo ./install.sh
# Programs come from build/ and settings from config/.
# The build runs as you (the user who ran sudo), never as root.
# Safe to run again to upgrade: settings and data are kept.
set -euo pipefail

PREFIX=/opt/xdp-engine
DATA=/var/lib/xdp-engine
CONF=/etc/xdp-engine
SVC_USER=xdp-engine

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo ./install.sh" >&2
    exit 1
fi
cd "$(dirname "$0")"

BINARIES=(engine engine-cli local-api bouncer-xdp bouncer-nft)

if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    echo "Building as $SUDO_USER..."
    runuser -u "$SUDO_USER" -- make all
else
    for b in "${BINARIES[@]}" xdp_prog.bpf.o; do
        if [[ ! -e build/$b ]]; then
            echo "$b is missing. Build first as a normal user (make all), then run sudo ./install.sh." >&2
            exit 1
        fi
    done
fi

echo "Creating the $SVC_USER user and group..."
getent group "$SVC_USER" >/dev/null || groupadd --system "$SVC_USER"
if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SVC_USER" --home-dir "$DATA" --no-create-home \
        --shell "$(command -v nologin || echo /usr/sbin/nologin)" "$SVC_USER"
fi

echo "Installing programs to $PREFIX..."
install -d -m 0755 -o root -g root "$PREFIX"
install -m 0755 -o root -g root "${BINARIES[@]/#/build/}" "$PREFIX/"
install -m 0644 -o root -g root build/xdp_prog.bpf.o "$PREFIX/"
# The web dashboard, served by local-api at /ui/.
rm -rf "$PREFIX/dashboard"
install -d -m 0755 -o root -g root "$PREFIX/dashboard"
# Only the page's own files: leftovers in dashboard/ (such as the old
# Python dashboard's __pycache__) are not part of it.
find dashboard -maxdepth 1 -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' \) \
    -exec install -m 0644 -o root -g root {} "$PREFIX/dashboard/" \;
install -d -m 0755 -o root -g root "$PREFIX/dashboard/fonts"
install -m 0644 -o root -g root dashboard/fonts/*.woff2 dashboard/fonts/*.txt "$PREFIX/dashboard/fonts/"
# Detection settings: rules, playbooks, parsers and the optional label
# lists (known_ips.txt, blocklist.txt), as in the source folder's config/.
rm -rf "$PREFIX/config.new"
cp -r config "$PREFIX/config.new"
for f in known_ips.txt blocklist.txt; do
    if [[ ! -f config/$f && -f $PREFIX/config/$f ]]; then
        cp "$PREFIX/config/$f" "$PREFIX/config.new/"
    elif [[ ! -f config/$f && -f $PREFIX/$f ]]; then
        mv "$PREFIX/$f" "$PREFIX/config.new/"
    fi
done
chown -R root:root "$PREFIX/config.new"
chmod -R u=rwX,go=rX "$PREFIX/config.new"
rm -rf "$PREFIX/config"
mv "$PREFIX/config.new" "$PREFIX/config"
# Older installs kept these next to the programs.
rm -rf "$PREFIX/parsers" "$PREFIX/rules.yaml" "$PREFIX/playbooks.yaml"
ln -sf "$PREFIX/engine-cli" /usr/local/bin/engine-cli

echo "Setting up $DATA (data) and $CONF (settings)..."
install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$DATA"
# Older installs kept the database next to the programs.
if [[ -f $PREFIX/engine.db && ! -e $DATA/engine.db ]]; then
    mv "$PREFIX"/engine.db* "$DATA/"
fi
[[ -d $PREFIX/state && ! -e $DATA/state ]] && mv "$PREFIX/state" "$DATA/state"
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$DATA/state"
chown -R "$SVC_USER:$SVC_USER" "$DATA"

install -d -m 0750 -o root -g "$SVC_USER" "$CONF"
if [[ ! -f $CONF/xdp-engine.env ]]; then
    iface=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
    token=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    bouncer_token=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    sed -e "s/^IFACE=.*/IFACE=${iface:-eth0}/" -e "s/^LOCAL_API_TOKEN=.*/LOCAL_API_TOKEN=$token/" \
        -e "s/^LOCAL_API_BOUNCER_TOKEN=.*/LOCAL_API_BOUNCER_TOKEN=$bouncer_token/" \
        deploy/xdp-engine.env >"$CONF/xdp-engine.env"
    echo "  wrote $CONF/xdp-engine.env (interface ${iface:-eth0}, new random tokens)"
fi
chown root:"$SVC_USER" "$CONF/xdp-engine.env"
chmod 0640 "$CONF/xdp-engine.env"

if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    usermod -aG "$SVC_USER" "$SUDO_USER"
    echo "  added $SUDO_USER to the $SVC_USER group (engine-cli without sudo after you log out and back in)"
fi

echo "Installing systemd services..."
install -m 0644 -o root -g root deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload

cat <<EOF

Done.
Settings: $CONF/xdp-engine.env (interface, engine options such as --enforce)
Start:    sudo systemctl enable --now xdp-engine-api xdp-engine-bouncer xdp-engine
Status:   systemctl status xdp-engine     Logs: journalctl -u xdp-engine -f
Dashboard: http://127.0.0.1:8088/ui/ (your LOCAL_API_PORT; sign in with LOCAL_API_TOKEN from $CONF/xdp-engine.env)
EOF
if systemctl is-active --quiet xdp-engine; then
    echo "The services are running; restart them to use what was just installed:"
    echo "          sudo systemctl restart xdp-engine-api xdp-engine-bouncer xdp-engine"
fi
