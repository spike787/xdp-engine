#!/bin/bash
# SPDX-License-Identifier: MIT
#
# The lab's network, apps and servers; lab.sh calls it.
#
#   xl-net  a bridge: every visitor has a namespace of its own
#           plugged into it, with one address from 198.18.0.0/15
#   xl-srv  the server: nginx on 192.0.2.10, .20 and .30, sshd, the engine
#   xl-app  WordPress, Gitea and Juice Shop, reachable from xl-srv only
#
# No namespace has a default route, so nothing here can reach the internet.
set -euo pipefail
SRV_APP=10.211.0.1
APP=10.211.0.2
WP=192.0.2.10
GIT=192.0.2.20
SHOP=192.0.2.30

die() { echo "lab: $*" >&2; exit 1; }
keep() { echo "$1" >>"$STATE/pids"; }
wait_for() {  # wait_for SECONDS COMMAND...
    local tries=$(($1 * 2))
    shift
    for _ in $(seq "$tries"); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 0.5
    done
    return 1
}
in_app() { ip netns exec xl-app "$@"; }
in_srv() { ip netns exec xl-srv "$@"; }

network() {
    local ns
    for ns in xl-net xl-srv xl-app; do
        ip netns add "$ns"
        ip -n "$ns" link set lo up
    done
    ip -n xl-net link add br0 type bridge
    ip -n xl-net link set br0 up
    ip link add srv0 netns xl-srv type veth peer name srv0-br netns xl-net
    ip -n xl-net link set srv0-br master br0 up
    ip -n xl-srv addr add $WP/32 dev srv0
    ip -n xl-srv addr add $GIT/32 dev srv0
    ip -n xl-srv addr add $SHOP/32 dev srv0
    ip -n xl-srv link set srv0 up
    ip -n xl-srv route add 198.18.0.0/15 dev srv0 src $WP
    ip link add app1 netns xl-srv type veth peer name eth0 netns xl-app
    ip -n xl-srv addr add $SRV_APP/30 dev app1
    ip -n xl-srv link set app1 up
    ip -n xl-app addr add $APP/30 dev eth0
    ip -n xl-app link set eth0 up
    # You: this machine's own browser can open the three sites too.
    ip link add xl-you type veth peer name you-br netns xl-net
    ip -n xl-net link set you-br master br0 up
    ip addr add 198.19.255.254/32 dev xl-you
    ip link set xl-you up
    local a
    for a in $WP $GIT $SHOP; do ip route add $a/32 dev xl-you src 198.19.255.254; done
}

client() {  # client NAMESPACE ADDRESS: plug one visitor into the bridge
    local ns=$1 ip=$2
    ip netns add "$ns"
    ip link add eth0 netns "$ns" type veth peer name "p$ns" netns xl-net
    ip -n xl-net link set "p$ns" master br0 up
    ip -n "$ns" link set lo up
    ip -n "$ns" addr add "$ip/32" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add 192.0.2.0/24 dev eth0 src "$ip"
}

apps() {
    mkdir -p "$WORK/logs" "$WORK/apps/git" "$WORK/apps/shop"
    openssl rand -hex 12 >"$WORK/apps/secret"
    local secret
    secret=$(cat "$WORK/apps/secret")
    cp -r "$CACHE/shop/." "$WORK/apps/shop/"
    mkdir -p "$WORK/apps/git/conf"
    cat >"$WORK/apps/git/conf/app.ini" <<INI
APP_NAME = Team code
RUN_MODE = prod
RUN_USER = $([[ $APPS == containers ]] && echo nobody || echo xelab-app)
WORK_PATH = /data
[server]
HTTP_ADDR = 0.0.0.0
HTTP_PORT = 3000
ROOT_URL = http://$GIT/
DISABLE_SSH = true
OFFLINE_MODE = true
[database]
DB_TYPE = sqlite3
PATH = /data/gitea.db
[security]
INSTALL_LOCK = true
REVERSE_PROXY_TRUSTED_PROXIES = $SRV_APP/32
[service]
DISABLE_REGISTRATION = false
[repository]
ROOT = /data/repos
[log]
LEVEL = Warn
INI
    if [[ $APPS == containers ]]; then
        chown -R 65534:65534 "$WORK/apps/git" "$WORK/apps/shop"
        local run=(podman run -d --network "ns:/run/netns/xl-app" --cap-drop=all --security-opt no-new-privileges)
        "${run[@]}" --cap-add=CHOWN,SETUID,SETGID,DAC_OVERRIDE,FOWNER --name xl-db -e MARIADB_DATABASE=wordpress \
            -e MARIADB_USER=wordpress -e MARIADB_PASSWORD="$secret" -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
            "$DB_IMAGE" --bind-address=127.0.0.1 >/dev/null
        "${run[@]}" --cap-add=CHOWN,SETUID,SETGID,DAC_OVERRIDE,FOWNER,NET_BIND_SERVICE --name xl-wp \
            -e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wordpress -e WORDPRESS_DB_PASSWORD="$secret" \
            -e WORDPRESS_DB_NAME=wordpress \
            -e WORDPRESS_CONFIG_EXTRA="define('WP_HTTP_BLOCK_EXTERNAL', true); define('DISABLE_WP_CRON', true); define('AUTOMATIC_UPDATER_DISABLED', true);" \
            "$WP_IMAGE" >/dev/null
        "${run[@]}" --user 65534:65534 --name xl-shop -e PORT=3001 -e HOME=/tmp -w /shop \
            -v "$WORK/apps/shop:/shop:Z" "$NODE_IMAGE" node build/app >/dev/null
        "${run[@]}" --user 65534:65534 --name xl-git -e HOME=/tmp -e GITEA_WORK_DIR=/data \
            -v "$WORK/apps/git:/data:Z" -v "$CACHE/bin/gitea:/gitea:ro,z" "$GIT_IMAGE" \
            /gitea web -c /data/conf/app.ini >/dev/null
    else
        bash "$(dirname "$0")/native_apps.sh" "$secret"
    fi
}

inside() {  # in xl-srv, with this command's own mounts
    trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null' EXIT
    trap 'exit 0' TERM INT HUP
    mkdir -p "$WORK/logs" "$WORK/db" "$WORK/state" "$WORK/nginx-tmp" "$WORK/run"
    mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
    # syslog, as sshd and PAM send it, goes to the lab's own auth.log.
    python3 "$(dirname "$0")/syslog.py" "$WORK/run/log" "$WORK/logs/auth.log" &
    wait_for 10 test -S "$WORK/run/log" || die "syslog.py did not start"
    if [[ -S /run/systemd/journal/dev-log ]]; then
        mount --bind "$WORK/run/log" /run/systemd/journal/dev-log
    elif [[ ! -e /dev/log ]]; then
        ln -s "$WORK/run/log" /dev/log
        touch "$STATE/dev-log"
    else
        die "/dev/log is neither systemd's nor missing: the lab can't take sshd's log"
    fi

    local engine_args=(--auth-log "$WORK/logs/auth.log" --access-log "$WORK/logs/access.log"
        --inline-check "$WORK/run/inline.sock" --inline-user nobody --host-watch off
        --config-dir "$WORK/config" --db "$WORK/db/engine.db" --state-dir "$WORK/state" --user xelab-eng)
    [[ $LAB_ENFORCE == 1 ]] && engine_args+=(--enforce)
    [[ ${LAB_NO_XDP:-0} == 1 ]] && engine_args+=(--no-xdp)
    local u
    useradd -r -M -s /usr/sbin/nologin xelab-eng
    echo xelab-eng >>"$STATE/users"
    chown xelab-eng "$WORK/db" "$WORK/state"
    : >"$WORK/logs/access.log"
    chmod 644 "$WORK/logs/access.log"
    cp -r "$REPO/config" "$WORK/config"
    printf 'packs:\n  - wordpress\n' >"$WORK/config/packs.yaml"
    chmod -R a+rX "$WORK/config"

    # sshd, with PAM, as distributions ship it.
    ssh-keygen -q -t ed25519 -N '' -f "$WORK/ssh_host_key"
    mkdir -p /run/sshd
    cat >"$WORK/sshd_config" <<CFG
Port 22
ListenAddress $WP
HostKey $WORK/ssh_host_key
PidFile $WORK/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
PermitRootLogin prohibit-password
Subsystem sftp internal-sftp
CFG
    : >"$WORK/logins"
    chmod 600 "$WORK/logins"
    for u in xelab-asha xelab-ben xelab-chen; do
        local pw
        pw=$(openssl rand -base64 15)
        # Not chpasswd: Fedora's couldn't open /etc/passwd from in here.
        useradd -m -s /bin/bash -p "$(openssl passwd -6 "$pw")" "$u"
        echo "$u" >>"$STATE/users"
        echo "$u:$pw" >>"$WORK/logins"
    done
    "$(PATH=$PATH:/usr/sbin command -v sshd)" -D -f "$WORK/sshd_config" >"$WORK/logs/sshd.log" 2>&1 &

    sed "s|/run/xdp_engine-inline.sock|$WORK/run/inline.sock|" "$REPO/deploy/nginx/xdp-engine.conf" >"$WORK/xdp-engine-nginx.conf"
    {
        cat <<CFG
user nobody $(id -gn nobody);
worker_processes 4;
daemon off;
pid $WORK/nginx.pid;
error_log $WORK/logs/nginx-error.log;
events { worker_connections 4096; }
http {
    include /etc/nginx/mime.types;
    access_log $WORK/logs/access.log combined;
    # The same requests with the time to the millisecond and the site, for
    # the dataset; the engine doesn't read it.
    log_format lab escape=json '{"t":\$msec,"ip":"\$remote_addr","site":"\$server_addr","method":"\$request_method","uri":"\$request_uri","status":\$status,"bytes":\$body_bytes_sent,"referer":"\$http_referer","ua":"\$http_user_agent","took":\$request_time}';
    access_log $WORK/logs/requests.jsonl lab;
    client_body_temp_path $WORK/nginx-tmp/body;
    proxy_temp_path $WORK/nginx-tmp/proxy;
    fastcgi_temp_path $WORK/nginx-tmp/fcgi;
    uwsgi_temp_path $WORK/nginx-tmp/uwsgi;
    scgi_temp_path $WORK/nginx-tmp/scgi;
    client_max_body_size 64m;
    map \$http_upgrade \$conn { default upgrade; '' close; }
    proxy_http_version 1.1;
CFG
        local pair
        for pair in "$WP=$APP:80" "$GIT=$APP:3000" "$SHOP=$APP:3001"; do
            cat <<CFG
    server {
        listen ${pair%%=*}:80;
        include $WORK/xdp-engine-nginx.conf;
        location / {
            proxy_pass http://${pair#*=};
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \$conn;
        }
    }
CFG
        done
        echo "}"
    } >"$WORK/nginx.conf"
    "$(PATH=$PATH:/usr/sbin command -v nginx)" -c "$WORK/nginx.conf" >"$WORK/logs/nginx.log" 2>&1 &

    if [[ $LAB_PCAP == 1 ]]; then
        tcpdump -i srv0 -s 128 -U -Z root -w "$WORK/logs/capture.pcap" 2>"$WORK/logs/tcpdump.log" &
        wait_for 10 test -s "$WORK/logs/capture.pcap" || die "tcpdump did not start: $(cat "$WORK/logs/tcpdump.log")"
    fi

    export XDP_ENGINE_SOCKET=$WORK/run/control.sock
    LOCAL_API_TOKEN=$(openssl rand -hex 16)
    export LOCAL_API_TOKEN
    "$REPO/build/local-api" "$WORK/db/engine.db" 8088 >"$WORK/logs/local-api.log" 2>&1 &
    wait_for 15 curl -sf http://127.0.0.1:8088/healthz || die "local-api did not start"
    if [[ ${LAB_NO_XDP:-0} != 1 ]]; then
        "$REPO/build/bouncer-xdp" srv0 --lapi-url http://127.0.0.1:8088 --poll-interval 1 --filter "$WORK/filter.yaml" \
            >"$WORK/logs/bouncer.log" 2>&1 &
        wait_for 20 test -e /sys/fs/bpf/xdp_engine/link_xdp_firewall || die "bouncer-xdp did not attach: $(tail -n 5 "$WORK/logs/bouncer.log")"
    fi
    "$REPO/build/engine" srv0 "${engine_args[@]}" </dev/null >"$WORK/logs/engine.log" 2>&1 &
    local engine=$!
    wait_for 30 test -S "$XDP_ENGINE_SOCKET" || die "the engine did not start: $(tail -n 10 "$WORK/logs/engine.log")"
    wait_for 60 curl -s -o /dev/null "http://$APP:3000/" || die "Gitea did not start"
    wait_for 90 curl -s -o /dev/null "http://$APP:3001/" || die "Juice Shop did not start"
    wait_for 90 curl -s -o /dev/null "http://$APP:80/wp-admin/install.php" || die "WordPress did not start"
    touch "$WORK/ready"
    wait "$engine"
    echo "the engine stopped: $(tail -n 5 "$WORK/logs/engine.log")"
    touch "$WORK/engine-stopped"
}

content() {
    # Straight to the apps, not through nginx: it isn't part of the traffic.
    in_srv python3 "$(dirname "$0")/content.py" "$WORK" "$REPO" "$APP"
}

"$@"
