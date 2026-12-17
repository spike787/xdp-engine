# ADR-0019: Request bodies through nginx's mirror, and who may report

## Status

Accepted.

## Context

The inline check (nginx `auth_request` to a unix socket) saw only the URL.
Cookies, most headers and request bodies are in no access log, so attacks
sent there were never seen: a SQL injection in a login form, Log4Shell in
`X-Api-Version`, a serialized Java object in a cookie.

`auth_request` sends no body: nginx's subrequest for it is made before the
body is read. Two other ways were considered:

- **njs or Lua in nginx** to read the body and send it. Needs a module that
  stock nginx packages don't all ship, and runs inside nginx's workers.
- **Buffer the whole body before asking** (`proxy_request_buffering` plus a
  second proxy hop). Adds a hop for every request with a body, and holds
  uploads in memory or on disk before the app gets them.

The socket is mode `0666`, so any web server account can reach it. Until
now that was harmless: the answer was all the check did, and blocks came
from nginx's log. Once findings from headers and bodies become events, any
local user could forge requests on the socket and get an address blocked.

## Decision

- Headers and cookies go with the `auth_request` question, as before for the
  URL. A finding there is refused at once and stored as an event.
- Bodies go through nginx's `mirror` with `mirror_request_body on`: nginx
  sends a copy of each request with a body to the engine, alongside passing
  it to the app. Requests without a body skip the mirror (`return 204` in
  its location). The engine keeps the first 64 KB, discards the rest unread
  up to 16 MB, and hangs up on larger bodies.
- Each request is counted once, by nginx's `$request_id`, because nginx
  asks again after an internal redirect.
- Findings become events only when the peer is root, a usual web server
  account (`nginx`, `www-data`, `http`, `apache`, `_www`) or one named with
  `--inline-user`. The engine reads the peer's uid with `SO_PEERCRED` when
  the connection opens. Anyone else still gets answers, so nothing breaks,
  but nothing they send is stored.
- `Authorization` and `Proxy-Authorization` are cleared in the snippet and
  ignored by the engine.

## Consequences

- Bodies are checked after the fact, like log lines: the first body attack
  reaches the app, and the address is blocked and its connections reset a
  moment later. URLs, headers and cookies are still refused before the app
  sees them.
- Works with stock nginx, no modules. A request with a body costs one more
  local connection; the app isn't delayed by it.
- A body over 64 KB is checked only in its first 64 KB.
- If nginx's workers run as an account the engine doesn't know, header and
  body findings are not stored until `--inline-user` names it. The engine
  says so in its log, once per account. The URL check works either way.
