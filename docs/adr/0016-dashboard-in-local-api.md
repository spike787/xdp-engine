# ADR 0016: Serve the dashboard from local-api

## Status
Accepted. Replaces the Python/Flask dashboard (`dashboard/app.py`).

## Context

The dashboard was a separate Flask application. It opened the SQLite
database itself and repeated queries local-api already had (the active
block rule was written twice), even though [Local API](../local-api.md)
says dashboards should read through it. It ran Flask's development
server as one more process and port (5000), needed Python and Flask on
the host, and had no login. Its two pages, the main one and the
"showcase", had different designs, and the activity feed listed every
failed login and every block twice.

## Decision

local-api serves the dashboard.

- **Files.** `dashboard/` holds one HTML page, one stylesheet, one
  script and the IBM Plex Mono font (`dashboard/fonts/`, SIL Open Font
  License, licence file alongside), with no build step and nothing
  fetched from the internet.
  local-api serves them at `/ui/` (installed copy in
  `/opt/xdp-engine/dashboard`) with a strict Content-Security-Policy:
  only its own scripts and styles, no inline code, no framing.
- **Data.** Read-only JSON under `/api/dashboard/` (`dashboard_api.cpp`),
  behind the same bearer token as `/decisions`. Queries go through
  `Storage::query_rows`, which refuses any statement that could write.
- **Sign-in.** The page asks for the token and keeps it for the tab
  (sessionStorage), or in the browser if the user asks.
- **One design.** A sentence saying what the engine is doing, alerts per
  minute for the last hour, a feed that groups repeats and shows each
  alert's outcome, and `?view=wall` for a big screen instead of a second
  page. Everything attacker-controlled is set as text, never as HTML.

## Consequences

- One program and port fewer; no Python needed to run the stack.
- The dashboard works on an installed system as soon as local-api runs,
  for anyone with the token, and through the same TLS when it's enabled.
- The dashboard still can't change anything. Unblocking or approving
  from the page would need write endpoints and separate admin tokens.
