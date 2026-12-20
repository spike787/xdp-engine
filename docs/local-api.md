# Local API

`local-api` is the shared control plane described in
[ADR-0001](adr/0001-architecture.md). It reads the same `engine.db`
SQLite file `engine` writes to and exposes it over HTTP, so that bouncers,
dashboards, and external tooling all have one place to read decisions and
telemetry from, instead of touching the database directly.

```bash
make local-api
LOCAL_API_TOKEN=your-secret ./build/local-api engine.db 8088
```

Installed as a service (`xdp-engine-api`), it runs as the `xdp-engine`
user with no privileges, reads `/var/lib/xdp-engine/engine.db`, and takes
its token and port from `/etc/xdp-engine/xdp-engine.env`
(`LOCAL_API_TOKEN`, `LOCAL_API_PORT`). The bouncers' units read the same
file, so they share the token.

It opens the database read-only and never creates or changes it. If the
file is missing or the engine hasn't set it up yet, `/decisions`,
`/export` and `/metrics` answer `503` (and `local-api` retries on the next
request), so a wrong path can never look like "nothing is blocked":
bouncers treat any error as "keep what you enforce". `/healthz` answers
regardless. To set up an empty database without running the engine (labs,
tests): `./build/engine init-db FILE`.

`/decisions` returns each decision's address, which may be an IPv4 or
IPv6 address or a range (`198.51.100.0/24`, `2001:db8:bad::/48`), and its
expiry.

Only one `local-api` can listen on a port: a second one fails to start
and says so.

## Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness check, no auth required. Always 200 while local-api runs. When the engine is running, the body also lists its log inputs: `{"status": "ok", "engine": "running", "inputs": {"ssh": "ok", "web": "ok"}}`. `"status": "degraded"` when an input isn't being read (`missing`, `unreadable`, `stalled`, `not understood`; see `engine-cli inputs`); `"engine": "not running"` when it hasn't written its counters for 30 s |
| `GET /decisions` | Active block decisions, as served to bouncers. With `?scoped=1` also port blocks (`"action": "block_ports"`, `"ports": ["tcp/22"]`) and slow-downs (`"action": "throttle"`, `"rate": N`), for bouncer-xdp ([details](port-blocks-and-filter.md)) |
| `GET /lists` | The blocklists the engine keeps ([lists](lists.md)), `{"version": N, "lists": {"NAME": [ranges]}}`, empty in detect mode. `ETag` is the version: with `If-None-Match` an unchanged answer is a 304. The bouncer token can read it |
| `GET /export?type=alerts\|events&format=csv\|json&since=&until=&after_id=&limit=` | Evidence export, oldest first, filterable by ISO-8601 timestamp range; paged (see below) |
| `GET /metrics` | Prometheus exposition format — see below |
| `GET /ui/` | The web dashboard's files (no data in them, no token needed); `/` redirects here |
| `GET /api/dashboard/overview` | Health, totals, active blocks, alerts per minute, busiest sources and rules, packet counters |
| `GET /api/dashboard/feed?limit=N` | The newest events, alerts and actions, newest first (N up to 500) |
| `GET /api/dashboard/alerts/<id>` | One alert, the events from its source in the 5 minutes before, and what the engine did |

Every request other than `/healthz` and `/ui/` requires `Authorization: Bearer <token>`
matching `LOCAL_API_TOKEN`. If that variable is unset, the API logs a
warning and runs unauthenticated, which it only allows on loopback.

`LOCAL_API_BOUNCER_TOKEN`, if set, is a second token that works only for
`/decisions`. The bouncers use it instead of `LOCAL_API_TOKEN` when it is
in their environment. Give bouncers on other hosts only this one: if such
a host is broken into, the event history and dashboard stay closed.

`/export` returns at most `limit` rows (default 10,000, at most 100,000)
with an id above `after_id` (default 0). When a page is full, the
response has an `X-Next-After-Id` header; pass its value as `after_id` to
get the next page.

`local-api` listens on `127.0.0.1` by default. Bouncers on other hosts need
`LOCAL_API_BIND` set to `0.0.0.0` or a specific interface address; with a
non-loopback bind, `LOCAL_API_TOKEN` is required and startup fails without
it.

| Variable | Purpose |
|---|---|
| `LOCAL_API_BIND` | Listen address. Default `127.0.0.1`. |
| `LOCAL_API_TOKEN` | Bearer token. Required unless the bind address is loopback. |
| `LOCAL_API_ALLOWED_HOSTS` | On loopback, requests must name `localhost`, `127.x.x.x` or `::1` in their `Host` header (DNS rebinding protection); this comma-separated list adds names, for a tunnel or proxy that keeps its own. |
| `LOCAL_API_BOUNCER_TOKEN` | Optional token that can only read `/decisions` and `/lists` (for bouncers). Must differ from `LOCAL_API_TOKEN`. |
| `LOCAL_API_DASHBOARD_DIR` | Where the dashboard's files are. Default: the first of `./dashboard`, `<program folder>/../dashboard` and `<program folder>/dashboard` (installed: `/opt/xdp-engine/dashboard`) that has `index.html`. Without one, `/ui/` isn't served. |

The dashboard pages are sent with a strict Content-Security-Policy (only
this server's own scripts and styles, no framing), and the page asks for
the token, keeping it for the browser tab unless you tick "Keep me signed
in on this browser".

```bash
curl -H "Authorization: Bearer your-secret" \
  "http://127.0.0.1:8088/export?type=alerts&format=csv" -o alerts.csv
```

## TLS and mTLS (ADR-0012)

Off by default — every command above keeps working exactly as shown,
in plaintext. Set these environment variables to turn TLS on:

| Variable | Purpose |
|---|---|
| `LOCAL_API_TLS_CERT` / `LOCAL_API_TLS_KEY` | Server certificate/key (PEM). Both or neither — setting one alone is a startup error. |
| `LOCAL_API_TLS_CLIENT_CA` | Optional. Require and verify a client certificate against this CA on every connection (mTLS), on top of — not instead of — the bearer token. |

Generate a throwaway dev CA + server cert + client cert:

```bash
tools/gen_dev_certs.sh dev-certs
```

TLS only:

```bash
LOCAL_API_TOKEN=your-secret \
LOCAL_API_TLS_CERT=dev-certs/server.pem LOCAL_API_TLS_KEY=dev-certs/server-key.pem \
./build/local-api engine.db 8088
```

...or require a client cert too (mTLS):

```bash
LOCAL_API_TOKEN=your-secret \
LOCAL_API_TLS_CERT=dev-certs/server.pem LOCAL_API_TLS_KEY=dev-certs/server-key.pem \
LOCAL_API_TLS_CLIENT_CA=dev-certs/ca.pem \
./build/local-api engine.db 8088
```

```bash
curl --cacert dev-certs/ca.pem -H "Authorization: Bearer your-secret" \
  https://127.0.0.1:8088/healthz
```

With mTLS also required:

```bash
curl --cacert dev-certs/ca.pem --cert dev-certs/client.pem --key dev-certs/client-key.pem \
  -H "Authorization: Bearer your-secret" https://127.0.0.1:8088/healthz
```

See [Enforcement (bouncers)](enforcement.md) for the matching client-side
flags (`--lapi-ca-cert`, `--lapi-client-cert`/`--lapi-client-key`), and
[ADR-0012](adr/0012-tls-local-api.md) for the full design and what was
directly verified (both TLS directions, both mTLS directions).

## Prometheus metrics

`GET /metrics` reports the same numbers the dashboard shows, from the
same database (see [ADR-0005](adr/0005-prometheus-metrics.md)), in
Prometheus's text format. A ready Grafana dashboard:
[integrations](integrations.md#grafana).

```bash
curl -H "Authorization: Bearer your-secret" http://127.0.0.1:8088/metrics
```

```
xdp_engine_alerts_total 42
xdp_engine_events_total 318
xdp_engine_decisions_active 2
xdp_engine_events_processed_total 5120
xdp_engine_kernel_events_lost_total 0
xdp_engine_counters_timestamp_seconds 1795847265
xdp_engine_packets_dropped_total 1204
xdp_engine_packets_passed_total 88213
xdp_engine_packets_by_protocol_total{protocol="tcp"} 70211
xdp_engine_packets_by_protocol_total{protocol="udp"} 15902
xdp_engine_packets_by_protocol_total{protocol="icmp"} 1800
xdp_engine_packets_by_protocol_total{protocol="other"} 300
xdp_engine_syn_rate_limit 200
xdp_engine_mode{mode="enforce"} 1
xdp_engine_mode{mode="detect"} 0
xdp_engine_last_metrics_timestamp_seconds 1795847268
```

The packet-counter metrics (everything from `xdp_engine_packets_dropped_total`
onward) are **omitted entirely** — not reported as zero — until `engine` has
run at least once against this database; `xdp_engine_alerts_total`,
`xdp_engine_events_total`, and `xdp_engine_decisions_active` are always
present, since a real zero is a meaningful answer for those.

`xdp_engine_alerts_total` and `xdp_engine_events_total` count rows ever
written, so they don't go down when old rows are pruned. The engine also
writes its own counters every 5 seconds. They start again from zero when it
restarts, as Prometheus counters may:

| Metric (`xdp_engine_..._total`) | Counts |
|---|---|
| `events_processed` | events handled (matched log lines, kernel events) |
| `alerts_raised` | alerts the rules raised |
| `rule_eval_microseconds` | time spent in the rules |
| `kernel_events_suppressed` | kernel events held back by the XDP program's per-second budget |
| `kernel_events_lost` | kernel events lost to a full ring buffer |
| `storage_rows_dropped` | database rows dropped because the write queue was full |
| `rule_state_overflow` | times the rules had no room to track another source |
| `http_lines_oversized`, `http_lines_unparsed`, `http_lines_proxy_unattributed` | web log lines skipped, and why |
| `webhooks_sent`, `webhooks_failed`, `webhooks_dropped` | webhook notifications |
| `telegram_sent`, `telegram_failed`, `telegram_held` | Telegram messages (held: over the per-minute limit) |
| `email_sent`, `email_failed`, `email_held` | alert emails (held: over the per-hour limit) |
| `json_log_lines`, `json_log_failed` | lines written to the JSON log (`--json-log`) |

Alerts are also counted by severity,
`xdp_engine_alerts_by_severity_total{severity="low|medium|high|critical"}`,
and `xdp_engine_list_ranges{list="..."}` is how many ranges of each
public blocklist the bouncers are blocking (enforce mode;
[lists](lists.md)).

`xdp_engine_counters_timestamp_seconds` says when they were last written.

Each log input (`ssh`, `web`, `dns`) also has a labelled series:
`xdp_engine_input_ok{input="ssh"}` is 1 while it is being read and 0 when
it is missing, unreadable, stalled or not understood (an alert on
`xdp_engine_input_ok == 0` catches a log the engine has stopped seeing);
`xdp_engine_input_lines_total` and
`xdp_engine_input_last_line_timestamp_seconds` say how much it has read
and when.

Sample `prometheus.yml` scrape config:

```yaml
scrape_configs:
  - job_name: xdp-engine
    static_configs:
      - targets: ["127.0.0.1:8088"]
    authorization:
      credentials: your-secret
```

---

See also: [Enforcement (bouncers)](enforcement.md) for who consumes
`/decisions`, and the [main README](../README.md) for how `local-api` fits
into the overall startup sequence.
