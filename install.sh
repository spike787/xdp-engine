#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Installs xdp-engine as four systemd services, each under its own
# unprivileged user:
#   xdp-engine-api      Local API (block list, dashboard): user xdp-engine-api,
#                       never root, reads the database through group
#                       xdp-engine-data
#   xdp-engine-bouncer  bouncer-xdp: root only to load XDP, then
#                       xdp-engine-bouncer
#   xdp-engine          the engine: root only to start up, then xdp-engine,
#                       which owns the database
#   xdp-engine-nft      optional nftables bouncer instead of bouncer-xdp
# Group xdp-engine is for people: it may use engine-cli and read the
# settings. No service user is in it, so a broken-into service can't
# command the firewall.
#
# Run from the source folder:  sudo ./install.sh
# Programs come from build/; the detection settings (config/) go to
# /etc/xdp-engine/, where you edit them.
# The build runs as you (the user who ran sudo), never as root.
# Safe to run again to upgrade: data and every settings file you changed
# are kept. Where a file you changed has a newer default, the default is
# put beside it as <file>.new for you to compare. Remove with
# sudo ./uninstall.sh.
set -euo pipefail

PREFIX=/opt/xdp-engine
DATA=/var/lib/xdp-engine
CONF=/etc/xdp-engine
SVC_USER=xdp-engine            # the engine; owns the database
API_USER=xdp-engine-api        # local-api
BOUNCER_USER=xdp-engine-bouncer
ADMIN_GROUP=xdp-engine         # people who may use engine-cli
DATA_GROUP=xdp-engine-data     # may read the database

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
    for b in "${BINARIES[@]}"; do
        if [[ ! -e build/$b ]]; then
            echo "$b is missing. Build first as a normal user (make all), then run sudo ./install.sh." >&2
            exit 1
        fi
    done
fi

echo "Creating users and groups..."
NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
getent group "$ADMIN_GROUP" >/dev/null || groupadd --system "$ADMIN_GROUP"
getent group "$DATA_GROUP" >/dev/null || groupadd --system "$DATA_GROUP"
if id "$SVC_USER" >/dev/null 2>&1; then
    usermod --gid "$DATA_GROUP" "$SVC_USER"
else
    useradd --system --gid "$DATA_GROUP" --home-dir "$DATA" --no-create-home --shell "$NOLOGIN" "$SVC_USER"
fi
# Older installs had the engine's user in the admin group.
gpasswd -d "$SVC_USER" "$ADMIN_GROUP" >/dev/null 2>&1 || true
for u in "$API_USER" "$BOUNCER_USER"; do
    if ! id "$u" >/dev/null 2>&1; then
        useradd --system --user-group --home-dir / --no-create-home --shell "$NOLOGIN" "$u"
    fi
done
usermod -aG "$DATA_GROUP" "$API_USER"
# The engine reads logs: the journal through systemd-journal, and on
# Debian-style systems auth.log and nginx logs through adm. With read
# access through groups it gives up CAP_DAC_READ_SEARCH at start.
for g in systemd-journal adm; do
    getent group "$g" >/dev/null && usermod -aG "$g" "$SVC_USER"
done

echo "Installing programs to $PREFIX..."
install -d -m 0755 -o root -g root "$PREFIX"
install -m 0755 -o root -g root "${BINARIES[@]/#/build/}" "$PREFIX/"
# bouncer-xdp carries the XDP program inside it now.
rm -f "$PREFIX/xdp_prog.bpf.o"
# The nginx snippet for the inline check (deploy/nginx/xdp-engine.conf).
install -d -m 0755 -o root -g root "$PREFIX/nginx"
install -m 0644 -o root -g root deploy/nginx/xdp-engine.conf "$PREFIX/nginx/"
# With SELinux on, nginx may not connect to the engine's socket: one policy
# rule allows it (deploy/selinux/). Loaded once; semodule takes a while.
SELINUX_NOTE=""
if command -v nginx >/dev/null 2>&1 || [[ -x /usr/sbin/nginx ]]; then
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && command -v semodule >/dev/null 2>&1; then
        if semodule -l 2>/dev/null | grep -qx xdp_engine_nginx; then
            SELINUX_NOTE="SELinux:  nginx may connect to the engine (policy module xdp_engine_nginx)"
        else
            echo "Loading SELinux module xdp_engine_nginx (lets nginx ask the engine; takes a moment)..."
            if semodule -i deploy/selinux/xdp_engine_nginx.cil; then
                SELINUX_NOTE="SELinux:  loaded module xdp_engine_nginx, so nginx may connect to the engine"
            else
                SELINUX_NOTE="SELinux:  could not load deploy/selinux/xdp_engine_nginx.cil; nginx's requests will pass unchecked"
            fi
        fi
    fi
fi
# The web dashboard, served by local-api at /ui/.
rm -rf "$PREFIX/dashboard"
install -d -m 0755 -o root -g root "$PREFIX/dashboard"
# Only the page's own files: leftovers in dashboard/ (such as the old
# Python dashboard's __pycache__) are not part of it.
find dashboard -maxdepth 1 -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' \) \
    -exec install -m 0644 -o root -g root {} "$PREFIX/dashboard/" \;
install -d -m 0755 -o root -g root "$PREFIX/dashboard/fonts"
install -m 0644 -o root -g root dashboard/fonts/*.woff2 dashboard/fonts/*.txt "$PREFIX/dashboard/fonts/"
# This version's default settings, never edited: install compares against
# them to tell which of your files you changed.
DEFAULTS=$PREFIX/config
# Older installs kept these next to the programs.
for f in known_ips.txt blocklist.txt; do
    [[ -f $PREFIX/$f && ! -f $DEFAULTS/$f ]] && mkdir -p "$DEFAULTS" && mv "$PREFIX/$f" "$DEFAULTS/"
done
rm -rf "$PREFIX/parsers" "$PREFIX/rules.yaml" "$PREFIX/playbooks.yaml"
ln -sf "$PREFIX/engine-cli" /usr/local/bin/engine-cli

echo "Setting up $DATA (data) and $CONF (settings)..."
# Owned by the engine; group xdp-engine-data may read (setgid: new files
# get that group too). The engine's umask keeps them 0640.
install -d -m 2750 -o "$SVC_USER" -g "$DATA_GROUP" "$DATA"
# Older installs kept the database next to the programs.
if [[ -f $PREFIX/engine.db && ! -e $DATA/engine.db ]]; then
    mv "$PREFIX"/engine.db* "$DATA/"
fi
[[ -d $PREFIX/state && ! -e $DATA/state ]] && mv "$PREFIX/state" "$DATA/state"
chown -R "$SVC_USER:$DATA_GROUP" "$DATA"
chmod -R g-w,o-rwx "$DATA"
chmod 2750 "$DATA"
[[ -d $DATA/exports ]] && chmod 2750 "$DATA/exports"
install -d -m 0700 -o "$SVC_USER" -g "$DATA_GROUP" "$DATA/state"

# Settings anyone on the host may read (the engine reads them after
# switching user); only the .env file, which holds tokens, is private.
install -d -m 0755 -o root -g root "$CONF"
chown root:root "$CONF"
chmod 0755 "$CONF"
if [[ -d $DEFAULTS && ! -e $CONF/rules.yaml ]]; then
    # Older installs ran from $DEFAULTS. Bring over the label lists, and
    # keep a copy in case rules were edited there.
    for f in known_ips.txt blocklist.txt; do
        [[ -f $DEFAULTS/$f ]] && install -m 0644 -o root -g root "$DEFAULTS/$f" "$CONF/$f"
    done
    if ! diff -rq -x known_ips.txt -x blocklist.txt config "$DEFAULTS" >/dev/null 2>&1; then
        rm -rf "$CONF/config-before-upgrade"
        cp -r "$DEFAULTS" "$CONF/config-before-upgrade"
        echo "  settings now live in $CONF; the old ones are in $CONF/config-before-upgrade"
    fi
    rm -rf "$DEFAULTS"
fi
kept_edits=()
while IFS= read -r -d '' src; do
    rel=${src#config/}
    dst=$CONF/$rel
    install -d -m 0755 -o root -g root "$(dirname "$dst")"
    if [[ ! -e $dst ]] || cmp -s "$dst" "$src" || { [[ -f $DEFAULTS/$rel ]] && cmp -s "$dst" "$DEFAULTS/$rel"; }; then
        # new, already current, or unchanged since the last install
        install -m 0644 -o root -g root "$src" "$dst"
        rm -f "$dst.new"
    else
        install -m 0644 -o root -g root "$src" "$dst.new"
        kept_edits+=("$dst")
    fi
done < <(find config -type f \( -name '*.yaml' -o -name '*.yml' \) -print0)
rm -rf "$DEFAULTS.new"
install -d -m 0755 -o root -g root "$DEFAULTS.new"
cp -r config/. "$DEFAULTS.new/"
rm -f "$DEFAULTS.new/known_ips.txt" "$DEFAULTS.new/blocklist.txt"
chown -R root:root "$DEFAULTS.new"
chmod -R u=rwX,go=rX "$DEFAULTS.new"
rm -rf "$DEFAULTS"
mv "$DEFAULTS.new" "$DEFAULTS"
for f in "${kept_edits[@]}"; do
    echo "  kept your $f; the new default is beside it as $f.new"
done

if [[ ! -f $CONF/xdp-engine.env ]]; then
    iface=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
    token=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    bouncer_token=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    webhook_secret=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    sed -e "s/^IFACE=.*/IFACE=${iface:-eth0}/" -e "s/^LOCAL_API_TOKEN=.*/LOCAL_API_TOKEN=$token/" \
        -e "s/^LOCAL_API_BOUNCER_TOKEN=.*/LOCAL_API_BOUNCER_TOKEN=$bouncer_token/" \
        -e "s/^NOTIFY_WEBHOOK_SECRET=.*/NOTIFY_WEBHOOK_SECRET=$webhook_secret/" \
        deploy/xdp-engine.env >"$CONF/xdp-engine.env"
    echo "  wrote $CONF/xdp-engine.env (interface ${iface:-eth0}, new random tokens)"
fi
chown root:"$ADMIN_GROUP" "$CONF/xdp-engine.env"
chmod 0640 "$CONF/xdp-engine.env"

if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    usermod -aG "$ADMIN_GROUP,$DATA_GROUP" "$SUDO_USER"
    echo "  added $SUDO_USER to groups $ADMIN_GROUP and $DATA_GROUP (engine-cli and exports without sudo, after you log out and back in)"
fi

echo "Installing systemd services..."
install -m 0644 -o root -g root deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload

cat <<EOF

Done.
Settings: $CONF/xdp-engine.env (interface, engine options such as --enforce)
          $CONF/rules.yaml, playbooks.yaml, parsers/ (check with: $PREFIX/engine --check-config --config-dir $CONF)
Start:    sudo systemctl enable --now xdp-engine-api xdp-engine-bouncer xdp-engine
Status:   systemctl status xdp-engine     Logs: journalctl -u xdp-engine -f
Dashboard: http://127.0.0.1:8088/ui/ (your LOCAL_API_PORT; sign in with LOCAL_API_TOKEN from $CONF/xdp-engine.env)
EOF
# Can this kernel run the XDP program? (bouncer-xdp check tries each BPF
# feature and the program itself, then unloads them.)
KERNEL_OK=1
CHECK=$("$PREFIX/bouncer-xdp" check 2>&1) || KERNEL_OK=0
echo "Kernel:   ${CHECK#\[bouncer-xdp\] }"
if [[ $KERNEL_OK == 0 ]]; then
    echo "          xdp-engine-bouncer won't start here: start xdp-engine-nft instead of it."
fi
if command -v nginx >/dev/null 2>&1 || [[ -x /usr/sbin/nginx ]]; then
    if grep -rqs "$PREFIX/nginx/xdp-engine.conf" /etc/nginx; then
        echo "nginx:    asks the engine before passing requests on (include found in /etc/nginx)"
    else
        echo "nginx:    to refuse attacks before they reach your app, add this line inside each server { }"
        echo "          block, then sudo systemctl reload nginx:"
        echo "          include $PREFIX/nginx/xdp-engine.conf;"
    fi
    if [[ -n $SELINUX_NOTE ]]; then echo "$SELINUX_NOTE"; fi
fi
if systemctl is-active --quiet xdp-engine; then
    echo "The services are running; restart them to use what was just installed:"
    echo "          sudo systemctl restart xdp-engine-api xdp-engine-bouncer xdp-engine"
fi
