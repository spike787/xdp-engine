#!/bin/bash
# SPDX-License-Identifier: MIT
#
# The lab's apps without containers (LAB_APPS=native), for testing the lab
# on Ubuntu or Debian: packages wordpress, php-cli, php-mysql,
# mariadb-server and nodejs. servers.sh calls it.
set -euo pipefail
secret=$1
in_app() { ip netns exec xl-app "$@"; }
useradd -r -M -s /usr/sbin/nologin xelab-app
echo xelab-app >>"$STATE/users"
as_app=(setpriv --reuid xelab-app --regid xelab-app --clear-groups env -i "PATH=$PATH" HOME=/tmp)

mkdir -p "$WORK/apps/db" "$WORK/apps/wp"
cp -rL /usr/share/wordpress/. "$WORK/apps/wp/"
cat >"$WORK/apps/wp/wp-config.php" <<PHP
<?php
define('DB_NAME', 'wordpress'); define('DB_USER', 'wordpress'); define('DB_PASSWORD', '$secret');
define('DB_HOST', '127.0.0.1'); define('DB_CHARSET', 'utf8mb4'); define('DB_COLLATE', '');
define('AUTH_KEY', '$secret'); define('SECURE_AUTH_KEY', '$secret'); define('LOGGED_IN_KEY', '$secret'); define('NONCE_KEY', '$secret');
define('WP_HTTP_BLOCK_EXTERNAL', true); define('DISABLE_WP_CRON', true);
\$table_prefix = 'wp_';
if (!defined('ABSPATH')) define('ABSPATH', __DIR__ . '/');
require_once ABSPATH . 'wp-settings.php';
PHP
chown -R xelab-app: "$WORK/apps"
"${as_app[@]}" mariadb-install-db --no-defaults --datadir="$WORK/apps/db" --auth-root-authentication-method=normal >"$WORK/logs/db-install.log" 2>&1
in_app "${as_app[@]}" "$(PATH=$PATH:/usr/sbin command -v mariadbd)" --no-defaults --datadir="$WORK/apps/db" --socket="$WORK/apps/db/s" \
    --bind-address=127.0.0.1 --pid-file="$WORK/apps/db/pid" >"$WORK/logs/db.log" 2>&1 &
echo $! >>"$STATE/pids"
for _ in $(seq 60); do [[ -S $WORK/apps/db/s ]] && break; sleep 0.5; done
in_app mariadb --no-defaults --socket="$WORK/apps/db/s" -u root -e "CREATE DATABASE wordpress; CREATE USER wordpress@'%' IDENTIFIED BY '$secret'; GRANT ALL ON wordpress.* TO wordpress@'%'; CREATE USER wordpress@localhost IDENTIFIED BY '$secret'; GRANT ALL ON wordpress.* TO wordpress@localhost;"
in_app env PHP_CLI_SERVER_WORKERS=12 php -S 10.211.0.2:80 -t "$WORK/apps/wp" >"$WORK/logs/wp.log" 2>&1 &
echo $! >>"$STATE/pids"
(cd "$WORK/apps/shop" && exec ip netns exec xl-app "${as_app[@]}" PORT=3001 node build/app) >"$WORK/logs/shop.log" 2>&1 &
echo $! >>"$STATE/pids"
sed -i "s|/data|$WORK/apps/git|g" "$WORK/apps/git/conf/app.ini"
in_app "${as_app[@]}" "$CACHE/bin/gitea" web -c "$WORK/apps/git/conf/app.ini" >"$WORK/logs/git.log" 2>&1 &
echo $! >>"$STATE/pids"
