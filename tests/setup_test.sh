#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Tests for deploy/xdp-engine (the setup command) that need no installed
# xdp-engine: finding nginx server blocks, adding and removing the inline
# check (checked by the real nginx -t when nginx is installed, and undone
# when nginx refuses it), and editing the settings file.
#   tests/setup_test.sh
set -euo pipefail
cd "$(dirname "$0")/.."

T=$(mktemp -d /tmp/xe-setup-test.XXXXXX)
trap 'rm -rf "$T"' EXIT
export XE_PREFIX=$T/opt XE_CONF=$T/etc XE_SETUP_LIB=1 XE_BACKUP_DIR=$T/backup
# shellcheck source=deploy/xdp-engine
source deploy/xdp-engine
mkdir -p "$XE_PREFIX/nginx" "$XE_CONF"
cp deploy/nginx/xdp-engine.conf "$XE_PREFIX/nginx/"

failures=0
check() {
    local what=$1 want=$2 got=$3
    if [[ $got == "$want" ]]; then
        echo "PASS: $what"
    else
        echo "FAIL: $what"
        echo "  want: $want"
        echo "  got:  $got"
        failures=$((failures + 1))
    fi
}

# --- nginx server blocks --------------------------------------------------
mkdir -p "$T/nginx/conf.d"
cat >"$T/nginx/nginx.conf" <<NGINX
pid $T/nginx.pid;
error_log $T/error.log;
events {}
http {
    access_log $T/access.log;
    access_log $T/access.log;
    access_log $T/other.log;
    include $T/nginx/conf.d/*;
    upstream app {
        server 127.0.0.1:9000;
    }
    server {
        listen 127.0.0.1:18080;
        location / { return 200 "ok"; }
    }
}
NGINX
# Not part of the configuration nginx -t sees (the stream module is often
# not built in): only for the block finder.
cat >"$T/stream.conf" <<NGINX
stream {
    server {
        listen 127.0.0.1:18443;
        proxy_pass 127.0.0.1:9000;
    }
}
mail {
    server { listen 127.0.0.1:18025; protocol smtp; }
}
NGINX
cat >"$T/nginx/conf.d/a.conf" <<NGINX
server { # a comment with a { brace
    listen 127.0.0.1:18081;
    server_name "a{b}.example";
    location /x {
        auth_request /auth;
    }
    location /auth { return 204; }
}
server {
    listen 127.0.0.1:18082;
    include $XE_PREFIX/nginx/xdp-engine.conf;
}
server { listen 127.0.0.1:18083; }
	server {
		listen 127.0.0.1:18084;
	}
NGINX
export XE_NGINX_CONF=$T/nginx/nginx.conf

check "server blocks in nginx.conf: the http one only (not upstream lines)" \
    "12|add|    " "$(nginx_server_blocks "$T/nginx/nginx.conf")"
check "server blocks in stream { } and mail { } are not web servers" "" "$(nginx_server_blocks "$T/stream.conf")"
check "server blocks in a.conf: own auth_request, has it, on one line, tab-indented" \
    "$(printf '1|own|\n9|has|\n13|hand|\n14|add|\t')" "$(nginx_server_blocks "$T/nginx/conf.d/a.conf")"

check "native XDP drivers" "yes no" \
    "$(native_xdp_driver virtio_net && echo yes || echo no) $(native_xdp_driver r8169 && echo yes || echo no)"

if command -v nginx >/dev/null 2>&1; then
    check "nginx accepts the sample configuration" "ok" "$(nginx_cmd -t >/dev/null 2>&1 && echo ok || nginx_cmd -t 2>&1 | tail -n 1)"
    check "nginx -T lists every file" "$T/nginx/conf.d/a.conf $T/nginx/nginx.conf" "$(nginx_files | paste -sd' ')"
    check "access logs, most used first" "$T/access.log" "$(nginx_access_logs | head -n 1)"

    before_a=$(cat "$T/nginx/conf.d/a.conf")
    nginx_on >/dev/null
    check "after nginx on: nginx accepts it" "ok" "$(nginx_cmd -t >/dev/null 2>&1 && echo ok || echo refused)"
    check "after nginx on: the http server block has the include, indented like its body" \
        "        include $XE_PREFIX/nginx/xdp-engine.conf;  $NGINX_MARK" "$(sed -n 13p "$T/nginx/nginx.conf")"
    check "after nginx on: the tab-indented block too, with tabs" \
        "		include $XE_PREFIX/nginx/xdp-engine.conf;  $NGINX_MARK" "$(sed -n 15p "$T/nginx/conf.d/a.conf")"
    check "after nginx on: every block that can has it (a.conf, then nginx.conf)" "own has hand has has" \
        "$(nginx_survey | cut -d'|' -f3 | paste -sd' ')"
    check "the snippet itself is never edited" "same" \
        "$(cmp -s deploy/nginx/xdp-engine.conf "$XE_PREFIX/nginx/xdp-engine.conf" && echo same || echo changed)"
    check "nginx on again changes nothing" "nginx: every server block already asks the engine (or none can)" \
        "$(nginx_on)"
    check "backups were made, outside nginx's folders (it includes conf.d/*)" "2 0" \
        "$(find "$T/backup" -type f | wc -l) $(find "$T/nginx" -type f | grep -vc -e 'nginx.conf$' -e 'a.conf$' || true)"
    check "the backup is the file as it was" "same" \
        "$(cmp -s <(cat "$(find "$T/backup" -path '*conf.d/a.conf')") <(echo "$before_a") && echo same || echo changed)"
    rm -rf "$T/backup"

    nginx_off >/dev/null
    check "after nginx off: no include left anywhere (also the one added by hand)" "0" \
        "$(cat "$T/nginx/nginx.conf" "$T/nginx/conf.d/a.conf" | grep -c xdp-engine.conf || true)"
    check "after nginx off: the snippet itself is untouched" "same" \
        "$(cmp -s deploy/nginx/xdp-engine.conf "$XE_PREFIX/nginx/xdp-engine.conf" && echo same || echo changed)"
    check "after nginx off: nginx accepts it" "ok" "$(nginx_cmd -t >/dev/null 2>&1 && echo ok || echo refused)"
    check "after nginx off: the rest of a.conf is as it was (minus the hand-added line)" \
        "$(grep -v xdp-engine.conf <<<"$before_a")" "$(cat "$T/nginx/conf.d/a.conf")"

    # A block nginx will refuse the include in (its own location of that
    # name): every file is put back as it was.
    cat >"$T/nginx/conf.d/b.conf" <<NGINX
server {
    listen 127.0.0.1:18085;
    location = /.xdp-engine-check { return 204; }
}
NGINX
    cp "$T/nginx/nginx.conf" "$T/nginx.conf.before"
    cp "$T/nginx/conf.d/b.conf" "$T/b.conf.before"
    nginx_on >/dev/null 2>&1 && result=applied || result=refused
    check "nginx refuses a clash: reported" "refused" "$result"
    check "nginx refuses a clash: nginx.conf put back" "same" \
        "$(cmp -s "$T/nginx/nginx.conf" "$T/nginx.conf.before" && echo same || echo changed)"
    check "nginx refuses a clash: b.conf put back" "same" \
        "$(cmp -s "$T/nginx/conf.d/b.conf" "$T/b.conf.before" && echo same || echo changed)"
    check "nginx refuses a clash: no backups or temporary files left behind" "0 3" \
        "$(find "$T/backup" -type f 2>/dev/null | wc -l) $(find "$T/nginx" -type f | wc -l)"
else
    echo "SKIP: nginx isn't installed; the nginx -t checks need it"
fi

# --- settings -------------------------------------------------------------
cat >"$XE_CONF/xdp-engine.env" <<'ENV'
# comment
IFACE=eth0
ENGINE_ARGS=--enforce --auth-log /var/log/secure --allow 10.0.0.0/8 --no-xdp
LOCAL_API_PORT=8088
ENV
env_set "$XE_CONF/xdp-engine.env" IFACE ens3
env_set "$XE_CONF/xdp-engine.env" NEW_KEY "a b"
# --- rule packs ------------------------------------------------------------
mkdir -p "$XE_PREFIX/config/packs" "$XE_CONF/packs"
cp config/packs/*.yaml "$XE_PREFIX/config/packs/"
check "pack files: every shipped pack" "$(find config/packs -name '*.yaml' | wc -l)" "$(pack_files | wc -l)"
printf 'name: sudo\nservice: local\n' >"$XE_CONF/packs/sudo.yaml"
check "a pack in the settings folder wins" "$XE_CONF/packs/sudo.yaml" "$(pack_file sudo)"
rm "$XE_CONF/packs/sudo.yaml"
check "pack description: its first sentence" "Gitea and Forgejo: password guessing on the web login." \
    "$(pack_description "$XE_PREFIX/config/packs/gitea.yaml")"
printf 'installed: [%s/nope, %s/here]\n' "$T" "$T" >"$T/p.yaml"
touch "$T/here"
check "pack installed: any path there" "yes" "$(pack_installed "$T/p.yaml" && echo yes || echo no)"
printf 'installed: [%s/nope]\n' "$T" >"$T/p.yaml"
check "pack installed: none there" "no" "$(pack_installed "$T/p.yaml" && echo yes || echo no)"
packs_write postfix on
packs_write caddy on /var/log/caddy/site.log
packs_write sudo on
packs_write postfix off
check "packs.yaml: on, with a log, off" $'caddy /var/log/caddy/site.log\nsudo' "$(packs_on)"
packs_write caddy on
check "packs.yaml: turning one on again replaces it" $'sudo\ncaddy' "$(packs_on)"
rm -f "$PACKS_FILE"

# --- blocklists and providers (lists.yaml) --------------------------------
lists_write list spamhaus-drop on
lists_write list mine on https://example.com/bad.txt
lists_write providers iptoasn on
lists_write list firehol-level1 on
lists_write list spamhaus-drop off
check "lists.yaml: on, your own, off" $'mine https://example.com/bad.txt\nfirehol-level1' "$(lists_on)"
check "lists.yaml: providers kept while lists change" "iptoasn" "$(providers_on)"
lists_write providers iptoasn off
check "lists.yaml: providers off" "" "$(providers_on)"
if [[ -x build/engine ]]; then
    check "the engine reads what the script writes" \
        $'ok: lists.yaml (mine, firehol-level1)' \
        "$(build/engine --check-config --config-dir "$XE_CONF" 2>/dev/null | grep '^ok: lists.yaml' || true)"
fi
rm -f "$LISTS_FILE"

check "env_set replaces a line and adds a missing one" \
    "$(printf '# comment\nIFACE=ens3\nENGINE_ARGS=--enforce --auth-log /var/log/secure --allow 10.0.0.0/8 --no-xdp\nLOCAL_API_PORT=8088\nNEW_KEY=a b')" \
    "$(cat "$XE_CONF/xdp-engine.env")"
check "env_get" "8088" "$(env_get "$XE_CONF/xdp-engine.env" LOCAL_API_PORT)"
check "ENGINE_ARGS: setup's options replaced, --enforce and --allow kept" \
    "--enforce --allow 10.0.0.0/8 --auth-log journald --access-log /var/log/nginx/access.log" \
    "$(engine_args_merge "$(env_get "$XE_CONF/xdp-engine.env" ENGINE_ARGS)" --auth-log journald --access-log /var/log/nginx/access.log)"
check "ENGINE_ARGS: from empty" "--auth-log journald --no-xdp" "$(engine_args_merge "" --auth-log journald --no-xdp)"
check "ENGINE_ARGS: running setup twice gives the same" "--auth-log journald" \
    "$(engine_args_merge "$(engine_args_merge "" --auth-log journald)" --auth-log journald)"

echo
if ((failures > 0)); then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all setup checks passed"
