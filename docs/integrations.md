# Integrations: alerts to people, logs to a SIEM, metrics, countries

What the engine can send out, besides its own database and dashboard:

| To | How | Setting |
|---|---|---|
| A phone | Telegram messages | `NOTIFY_TELEGRAM_*` in `xdp-engine.env` |
| An inbox | email over SMTP with TLS | `NOTIFY_SMTP_*`, `NOTIFY_EMAIL_*` |
| Your own service, Slack, a SOAR | a signed JSON POST | `NOTIFY_WEBHOOK_URL` ([details](detection.md#rules-and-playbooks-what-each-setting-does)) |
| Elastic, Splunk, Loki, Graylog | a JSON-lines file with Elastic Common Schema fields | `--json-log FILE` |
| Prometheus, Grafana | `GET /metrics` on local-api | on already ([details](local-api.md#prometheus-metrics)) |

All are off until set. Alerts reach Telegram, email and the webhook
through a rule's playbook `notify` step. Every shipped playbook has one
except the noisy, forgeable ones (`PORT_SCAN`, `ICMP_SWEEP`,
`HTTP_SCANNER`, `HTTP_RECON`); those still go to the JSON log. After
changing `/etc/xdp-engine/xdp-engine.env`:

```bash
sudo systemctl restart xdp-engine
```

## Telegram

1. Talk to [@BotFather](https://t.me/BotFather) in Telegram, send
   `/newbot`, and keep the token it gives you.
2. Send your new bot any message (or add it to a group).
3. Find the chat id:
   `curl -s https://api.telegram.org/bot<TOKEN>/getUpdates` and look for
   `"chat":{"id":...}`. A group's id starts with `-`.
4. In `/etc/xdp-engine/xdp-engine.env`:

```bash
NOTIFY_TELEGRAM_TOKEN=123456:ABC...
NOTIFY_TELEGRAM_CHAT=987654321
```

| Setting | Default | |
|---|---|---|
| `NOTIFY_TELEGRAM_MIN_SEVERITY` | `high` | `low`, `medium`, `high` or `critical`: alerts below are not sent |
| `NOTIFY_TELEGRAM_PER_MINUTE` | `20` | at most this many messages a minute |

A message looks like this:

```
Blocked: SSH_BRUTE_FORCE
From: 203.0.113.5
Severity: high
Blocked for: 600 s
MITRE ATT&CK: T1110
Host: web-1
Time: 2026-12-20T10:00:00Z

More: engine-cli why 203.0.113.5
```

## Email

```bash
NOTIFY_SMTP_URL=smtps://smtp.example.com:465
NOTIFY_SMTP_USER=alerts@example.com
NOTIFY_SMTP_PASSWORD=app-password
NOTIFY_EMAIL_FROM=alerts@example.com
NOTIFY_EMAIL_TO=you@example.com,oncall@example.com
```

`smtps://` is TLS from the start (port 465). `smtp://` (port 587) must
switch to TLS with STARTTLS, or nothing is sent; only `smtp://127.0.0.1`
(a local relay such as Postfix) may stay in the clear. With Gmail or
Outlook, use an app password.

| Setting | Default | |
|---|---|---|
| `NOTIFY_EMAIL_MIN_SEVERITY` | `high` | as for Telegram |
| `NOTIFY_EMAIL_PER_HOUR` | `10` | at most this many mails an hour |

The subject is `[xdp-engine] RULE from ADDRESS (severity)`; the body is
the same as the Telegram message.

## How many messages

An attack can raise hundreds of alerts in a minute. Telegram and email
each send at most their limit per period, and count the rest
(`xdp_engine_telegram_held_total`, `xdp_engine_email_held_total`). The
next message that goes out says how many were held back, and
`engine-cli alerts` lists them all. Messages about the engine itself (a
log it stopped reading, and when it reads it again) skip the severity
floor, but not the limit. A message that fails is tried 3 times (1 s and
2 s apart); then it is counted in `..._failed_total` and the engine log
says why (the token never appears there).

## JSON log for a SIEM

```bash
ENGINE_ARGS=--json-log /var/log/xdp-engine/events.json
```

Every alert and every action (a block, what would have been blocked in
detect mode, a kill, a skipped block and why, mode changes) is one JSON
object per line, with
[Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
field names, so Filebeat, Elastic Agent, Splunk's Universal Forwarder,
Vector, Promtail or Fluent Bit read it with no parsing rules. Add
`--json-log-events` for every stored event too (each failed SSH login,
each web attack seen), which is a lot more.

```json
{"@timestamp":"2026-12-20T10:00:00Z","event":{"action":"SSH_BRUTE_FORCE","category":["intrusion_detection"],"dataset":"xdp_engine.alert","kind":"alert","module":"xdp-engine","severity":3,"type":["info"]},"message":"SSH_BRUTE_FORCE from 203.0.113.5 (high)","rule":{"name":"SSH_BRUTE_FORCE","ruleset":"xdp-engine"},"source":{"ip":"203.0.113.5"},"threat":{"framework":"MITRE ATT&CK","technique":{"id":["T1110"]}},"user":{"name":"root"},"xdp_engine":{"action":"block","block_seconds":600,"severity":"high"}}
```

| Field | Holds |
|---|---|
| `event.dataset` | `xdp_engine.alert`, `xdp_engine.action` or `xdp_engine.event` |
| `event.kind` | `alert` for alerts, `event` for the rest |
| `event.action` | the rule (alerts), what was done (actions: `block`, `alert`, `detected`, `killed`, `skipped: REASON`, `mode_change`), or the event type (`ssh_failed`, `http_sqli`, ...) |
| `event.severity` | 1 low, 2 medium, 3 high, 4 critical |
| `event.type` | `denied` on the action record of a real block or kill, otherwise `info` (an alert alone blocks nothing: in detect mode, or for a never-block address, no `denied` line follows) |
| `rule.name` | the rule |
| `source.ip` | the attacker; for IPv6 the start of its `/64`, with the range in `source.address` |
| `user.name`, `url.path`, `http.request.method` | when known |
| `threat.technique.id` | MITRE ATT&CK |
| `xdp_engine.*` | the rest: `action` (`block` or `alert`), `block_seconds`, `detail`, `service` |

The installer makes `/var/log/xdp-engine/` (owned by the engine, readable
by the `xdp-engine-data` group) and `/etc/logrotate.d/xdp-engine` (daily,
14 days kept). After logrotate moves the file the engine starts a new one
within a second. To let Filebeat read it, add its user to
`xdp-engine-data`, or run it as root as the packages do.

Filebeat:

```yaml
filebeat.inputs:
  - type: filestream
    id: xdp-engine
    paths: [/var/log/xdp-engine/events.json]
    parsers:
      - ndjson:
          target: ""
          overwrite_keys: true
```

Splunk (`inputs.conf` and `props.conf`):

```ini
[monitor:///var/log/xdp-engine/events.json]
sourcetype = xdp_engine

[xdp_engine]
INDEXED_EXTRACTIONS = json
TIMESTAMP_FIELDS = @timestamp
```

## Prometheus

local-api's `GET /metrics` has served the engine's numbers for a while
([the full list](local-api.md#prometheus-metrics)). New with this page:

| Metric | |
|---|---|
| `xdp_engine_alerts_by_severity_total{severity="high"}` | alerts by severity since the engine started |
| `xdp_engine_list_ranges{list="spamhaus-drop"}` | ranges from each public blocklist being blocked (enforce mode) |
| `xdp_engine_telegram_sent_total`, `_failed_total`, `_held_total` | Telegram messages |
| `xdp_engine_email_sent_total`, `_failed_total`, `_held_total` | emails |
| `xdp_engine_json_log_lines_total`, `xdp_engine_json_log_failed_total` | the JSON log |

### Grafana

A ready dashboard is in `deploy/grafana/xdp-engine.json` (installed in
`/opt/xdp-engine/grafana/`): mode, blocks, alerts by severity, packets
dropped and passed in XDP, each log input, notifications. A **Host**
selector at the top shows one server or all of them.

- **Import it by hand:** Grafana, Dashboards, New, Import, upload the
  file, pick your Prometheus.
- **Or provision it:** copy `provisioning/datasources/xdp-engine.yaml`
  and `provisioning/dashboards/xdp-engine.yaml` into Grafana's
  provisioning folder (`/etc/grafana/provisioning/`), and
  `xdp-engine.json` into `/var/lib/grafana/dashboards/xdp-engine/`.
- **Prometheus:** `prometheus.yml` there is a scrape job for local-api;
  `/metrics` takes the main token (`LOCAL_API_TOKEN`).

CI checks it (`tests/integration/grafana_check.sh`, Prometheus 3.17 and
Grafana 13.0): Prometheus scrapes a live engine and local-api, Grafana
loads the dashboard from those files, and every panel's query is run
through Grafana and must return data.

Two alerting rules worth having:

```yaml
- alert: XdpEngineInputDown
  expr: xdp_engine_input_ok == 0
  for: 10m
- alert: XdpEngineNotificationsFailing
  expr: increase(xdp_engine_telegram_failed_total[1h]) + increase(xdp_engine_email_failed_total[1h]) > 0
```

## Rules for some countries

With the [provider database](lists.md#the-provider-database) on, a
threshold rule can count only sources from some countries, or from all
but some:

```yaml
# A stricter SSH rule for networks outside your own country.
- name: SSH_GUESSING_FOREIGN
  match_type: ssh_failed
  threshold: 3
  window_seconds: 600
  severity: high
  mitre: T1110
  action: block
  block_seconds: 3600
  not_country: [DE]
```

`country: [..]` counts only those; `not_country: [..]` counts all others.
Codes are ISO 3166 (`US`, `DE`, `IN`, ...); use one option, not both.
Add a playbook entry for the new rule (copy `SSH_BRUTE_FORCE`'s) and
check with `engine --check-config`.

Read this before relying on it:

- The country is the one the **network is registered in**, from
  IPtoASN's table, not where the address is. A cloud provider registered
  in the US has servers in every country, and a VPN puts anyone anywhere.
  It is a weak signal: good for a stricter threshold, not as the only
  reason to block.
- Addresses whose country isn't known (private ranges, networks not
  announced on the internet, the provider database off) never count for
  either option. So a `not_country` rule does nothing until the database
  is on: `sudo xdp-engine providers on`.
- `engine-cli why ADDRESS` shows the provider and its country.

No shipped rule uses countries.
