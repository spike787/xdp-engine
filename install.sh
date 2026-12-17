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
# then:                         sudo xdp-engine setup
# Programs come from build/ (make install); the detection settings
# (config/) go to /etc/xdp-engine/, where you edit them. Users, folders,
# the settings file and SELinux: deploy/postinstall.sh, which the RPM and
# deb packages run too.
# The build runs as you (the user who ran sudo), never as root.
# Safe to run again to upgrade: data and every settings file you changed
# are kept. Where a file you changed has a newer default, the default is
# put beside it as <file>.new for you to compare. Remove with
# sudo ./uninstall.sh.
set -euo pipefail

PREFIX=/opt/xdp-engine
DATA=/var/lib/xdp-engine
CONF=/etc/xdp-engine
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

echo "Installing programs to $PREFIX..."
DEFAULTS=$PREFIX/config
# The previous version's default settings, to tell which of your files you
# changed (below). Older installs kept the label lists next to the
# programs, and before that ran with their settings in $DEFAULTS.
rm -rf "$DEFAULTS.old"
if [[ -d $DEFAULTS ]]; then mv "$DEFAULTS" "$DEFAULTS.old"; fi
for f in known_ips.txt blocklist.txt; do
    if [[ -f $PREFIX/$f ]]; then mkdir -p "$DEFAULTS.old" && mv "$PREFIX/$f" "$DEFAULTS.old/"; fi
done
# Files earlier versions had that this one doesn't.
rm -rf "$PREFIX/dashboard" "$PREFIX/parsers" "$PREFIX/rules.yaml" "$PREFIX/playbooks.yaml" "$PREFIX/xdp_prog.bpf.o"
make --no-print-directory install PREFIX="$PREFIX" UNITDIR=/etc/systemd/system BINDIR=/usr/local/bin >/dev/null
chown -R root:root "$PREFIX"

# Older installs kept the database next to the programs.
if [[ -f $PREFIX/engine.db && ! -e $DATA/engine.db ]]; then
    mkdir -p "$DATA"
    mv "$PREFIX"/engine.db* "$DATA/"
fi
if [[ -d $PREFIX/state && ! -e $DATA/state ]]; then mkdir -p "$DATA" && mv "$PREFIX/state" "$DATA/state"; fi

echo "Setting up users, $DATA (data) and $CONF (settings)..."
"$PREFIX/postinstall"

if [[ -d $DEFAULTS.old && ! -e $CONF/rules.yaml ]]; then
    # Older installs ran from $DEFAULTS. Bring over the label lists, and
    # keep a copy in case rules were edited there.
    for f in known_ips.txt blocklist.txt; do
        if [[ -f $DEFAULTS.old/$f ]]; then install -m 0644 -o root -g root "$DEFAULTS.old/$f" "$CONF/$f"; fi
    done
    if ! diff -rq -x known_ips.txt -x blocklist.txt config "$DEFAULTS.old" >/dev/null 2>&1; then
        rm -rf "$CONF/config-before-upgrade"
        cp -r "$DEFAULTS.old" "$CONF/config-before-upgrade"
        echo "  settings now live in $CONF; the old ones are in $CONF/config-before-upgrade"
    fi
fi
# Each settings file: new, already current, or unchanged since the last
# install gets this version's; one you changed is kept, with the new
# default beside it as <file>.new.
kept_edits=()
while IFS= read -r -d '' src; do
    rel=${src#config/}
    dst=$CONF/$rel
    install -d -m 0755 -o root -g root "$(dirname "$dst")"
    if [[ ! -e $dst ]] || cmp -s "$dst" "$src" || { [[ -f $DEFAULTS.old/$rel ]] && cmp -s "$dst" "$DEFAULTS.old/$rel"; }; then
        install -m 0644 -o root -g root "$src" "$dst"
        rm -f "$dst.new"
    else
        install -m 0644 -o root -g root "$src" "$dst.new"
        kept_edits+=("$dst")
    fi
done < <(find config -type f \( -name '*.yaml' -o -name '*.yml' \) -print0)
rm -rf "$DEFAULTS.old"
for f in "${kept_edits[@]}"; do
    echo "  kept your $f; the new default is beside it as $f.new"
done

if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    usermod -aG "$ADMIN_GROUP,$DATA_GROUP" "$SUDO_USER"
    echo "  added $SUDO_USER to groups $ADMIN_GROUP and $DATA_GROUP (engine-cli and exports without sudo, after you log out and back in)"
fi

cat <<EOF

Done: xdp-engine $(cat VERSION).
Set up:   sudo xdp-engine setup
          (finds your services and logs, adds the inline check to nginx after asking,
          and starts everything in detect mode; --dry-run shows the plan only)
Settings: $CONF/xdp-engine.env (interface, engine options such as --enforce)
          $CONF/rules.yaml, playbooks.yaml, parsers/ (check with: $PREFIX/engine --check-config --config-dir $CONF)
Status:   xdp-engine status     Logs: journalctl -u xdp-engine -f
EOF
# Can this kernel run the XDP program? (bouncer-xdp check tries each BPF
# feature and the program itself, then unloads them.)
KERNEL_OK=1
CHECK=$("$PREFIX/bouncer-xdp" check 2>&1) || KERNEL_OK=0
echo "Kernel:   ${CHECK#\[bouncer-xdp\] }"
if [[ $KERNEL_OK == 0 ]]; then
    echo "          setup will use xdp-engine-nft (nftables) instead of the XDP bouncer"
fi
if systemctl is-active --quiet xdp-engine 2>/dev/null; then
    echo "The services are running; restart them to use what was just installed:"
    echo "          sudo systemctl restart xdp-engine-api xdp-engine-bouncer xdp-engine"
fi
