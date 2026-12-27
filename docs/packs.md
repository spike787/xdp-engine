# Rule packs

A rule pack adds detection for one more service. It knows where that service
logs, how to read the log, and what to look for, all in one file in
`config/packs/`. Packs are off until you turn them on.

```
xdp-engine pack list                     what there is, what's on, what's installed here
sudo xdp-engine pack on postfix          use the pack (its log found where it usually is)
sudo xdp-engine pack on caddy /srv/caddy/access.log   ... or from this log
sudo xdp-engine pack off postfix
```

`on` and `off` write `/etc/xdp-engine/packs.yaml`, check the settings
(nothing changes if they don't check out) and restart the engine.
`sudo xdp-engine setup` offers the packs for services it finds installed.
`engine-cli inputs` shows whether each pack's log is being read.

## The packs

| Pack | Watches | Rules (threshold, then block) | Log it reads |
|---|---|---|---|
| `caddy` | every web check, on Caddy's JSON access log | the web rules | `/var/log/caddy/access.log` (Caddy writes one only with `log { output file ... }`) |
| `traefik` | every web check, on Traefik's access log (default or JSON format) | the web rules | `/var/log/traefik/access.log` (`accessLog.filePath`) |
| `apache` | every web check, on Apache's `combined` or `vhost_combined` log | the web rules | `/var/log/apache2/access.log`, `/var/log/httpd/access_log` |
| `wordpress` | password guessing on `wp-login.php` (a failed login answers 200) and through `xmlrpc.php`; user names gathered with `?author=1`, `2`, `3` (redirected or not found) or the users API; plugin and theme scans | `WP_LOGIN_GUESSING` 8 in 10 min, `WP_XMLRPC_ABUSE` 20, `WP_AUTHOR_SCAN` 3, `WP_USERS_API` 3, `WP_PLUGIN_SCAN` 10 different missing files: 1 h | none of its own: the web server's (nginx's, or one of the packs above) |
| `postfix` | password guessing over SMTP AUTH; open-relay probing; what only bots do (talking before the greeting, pipelining too early, HTTP to the mail port) | `POSTFIX_AUTH_GUESSING` 5 in 10 min, `POSTFIX_RELAY_PROBE` 5 in an hour, `POSTFIX_PROBE` 2: 1 h. A login resets the first two | `/var/log/mail.log`, `/var/log/maillog`, or the journal |
| `dovecot` | password guessing over IMAP, POP3, submission, ManageSieve | `DOVECOT_AUTH_GUESSING` 5 in 10 min (a login resets it): 1 h | as Postfix, or `/var/log/dovecot.log` |
| `nextcloud` | password guessing (web, WebDAV, apps); what Nextcloud's own brute-force protection reports | `NEXTCLOUD_LOGIN_GUESSING` 5 in 10 min, `NEXTCLOUD_THROTTLED` 1: 1 h | `data/nextcloud.log` in the usual install folders |
| `gitea` | password guessing on Gitea or Forgejo | `GITEA_LOGIN_GUESSING` 5 in 10 min: 1 h | `/var/lib/gitea/log/gitea.log`, or the journal |
| `vaultwarden` | password and two-factor code guessing; guessing the admin token | `VAULTWARDEN_LOGIN_GUESSING` 5 in 10 min: 1 h; `VAULTWARDEN_ADMIN_GUESSING` 3: 24 h | its `LOG_FILE`, or the journal |
| `jellyfin` | password guessing | `JELLYFIN_LOGIN_GUESSING` 5 in 10 min: 1 h | the journal (Jellyfin's own files change name daily) |
| `mysql` | password guessing on MySQL or MariaDB | `MYSQL_LOGIN_GUESSING` 5 in 10 min: 1 h | the error log; MySQL 8 writes these only with `log_error_verbosity = 3` |
| `postgresql` | password guessing; connections from addresses `pg_hba.conf` doesn't allow | `POSTGRES_LOGIN_GUESSING` 5 in 10 min, `POSTGRES_NOT_ALLOWED` 3: 1 h | `/var/log/postgresql/postgresql-*-main.log` (the newest); failed passwords need `%h` right after `[%p]` in `log_line_prefix` |
| `sudo` | repeated wrong sudo or su passwords from one account; accounts not allowed to use sudo trying | `SUDO_PASSWORD_GUESSING` 5 in 10 min, `SUDO_NOT_ALLOWED` 1, `SU_PASSWORD_GUESSING` 5: alerts only (an account has no address to block) | `/var/log/auth.log`, `/var/log/secure`, or the journal |

Blocks escalate on a repeat, like every rule's (the ladder in
[detection](detection.md#rules-and-playbooks-what-each-setting-does)). Each alert also counts towards the
address's [risk across services](detection.md#risk-across-services): mail,
web applications and databases are services of their own, so an address
guessing SSH passwords and then mail passwords is blocked for a day.

### What to know

- **Behind a proxy.** Nextcloud, Gitea, Vaultwarden and Jellyfin log the
  address they see. Behind a reverse proxy, tell the application to trust
  it (Nextcloud's `trusted_proxies`, Gitea's `REVERSE_PROXY_TRUSTED_PROXIES`,
  Vaultwarden's `IP_HEADER`, Jellyfin's known proxies), or every failure
  looks like the proxy's. The proxy itself is never blocked if it runs on
  this host (its addresses are allow-listed).
- **Your own applications.** An application with a wrong database password
  trips `MYSQL_LOGIN_GUESSING` too; a phone or sync client with an old
  password trips the login rules. Allow the address (`engine-cli allow`),
  or ignore it for that rule (`engine-cli ignore`, [tuning](tuning.md)).
- **WordPress apps and Jetpack** use `xmlrpc.php`, far below 20 posts in 10
  minutes.
- **The journal.** A pack reading the journal takes entries only from the
  service's own programs, written by root or the service's account
  (journald records both; a program can't claim to be another). A log file
  can have lines from any local program that writes to syslog: see the
  [threat model](THREAT_MODEL.md).

## Who the parser blames

As with SSH, the client chooses part of most of these lines (a user name, a
login name in an e-mail address). Each pattern takes the address from a
place the client can't reach:

- before anything the client sent (Postfix's `name[address]`, Vaultwarden's
  `IP: address. Username: ...`, PostgreSQL's `log_line_prefix`, the
  `no pg_hba.conf entry for host` message);
- the end of the line, when the address is last and the line must end there
  (MySQL's `'user'@'address' (using password: YES)`, Jellyfin's
  `(IP: address).`);
- a structured field (Nextcloud's `remoteAddr`);
- where the user name comes first and more text follows, the user name must
  be one word (Gitea's `for USER from address:port: ...`; Dovecot's
  `user=<USER>, method=..., rip=address`), so it can't carry a fake address.
  A login under a name with spaces isn't counted.

## Writing a pack

A pack is one YAML file. Put it in `/etc/xdp-engine/packs/` (a file there
with the same name as a shipped pack replaces it) and turn it on.

```yaml
name: myapp                   # the file is myapp.yaml
description: >-
  My application: password guessing on its login.
service: app                  # web, mail, app, db or local
reads: log                    # log | web (an access log through the web checks) | none
logs: [/var/log/myapp/app.log, journald]   # first that exists; a * pattern takes the newest
journal: {programs: [myapp], users: [myapp]}
installed: [/usr/bin/myapp]   # how setup spots it
parser:                       # the parsers/ format
  name: myapp
  source: app_log
  patterns:
    - name: auth_failed
      emit_type: app_myapp_auth_failed     # starts with the service
      pattern: 'login failed for client ([0-9A-Fa-f.:]+): user (\S+)'
      fields:
        - {name: ip, group: 1}
        - {name: user, group: 2}
rules:                        # the rules.yaml format
  - name: MYAPP_LOGIN_GUESSING
    type: threshold
    match_type: app_myapp_auth_failed
    threshold: 5
    window_seconds: 600
    severity: high
    mitre: T1110
    action: block
    block_seconds: 3600
```

- A JSON log: `format: json` on the parser; fields take a `path:`
  (`request.headers.User-Agent.0`, or a list of paths, the first present),
  and a pattern's regex is tried on the value at its `match:` path.
- A rule without a playbook gets enrich, block (if its action is block),
  notify, record.
- A `local` pack's events have a user and no address: its rules group by
  user and only alert.
- A rule on a web server's requests (`reads: none`, `match_type:
  http_request`) can use `method:`, `path:` and `query:` (RE2 patterns,
  case-insensitive) and `status:`.
- Check it: `sudo /opt/xdp-engine/engine --check-config --config-dir
  /etc/xdp-engine` loads every pack. Try it on a log:
  `replay-cli --rules config/rules.yaml --pack myapp --log app.log --events`.
- Samples: `tests/rules/packs.yaml` has fires and quiet cases for every
  shipped pack rule; the tests fail for a rule without both.
