// SPDX-License-Identifier: MIT
// xdp-engine dashboard. Reads local-api's /api/dashboard/* every few
// seconds. Everything shown can come from an attacker (addresses, user
// names, URLs), so text is only ever set with textContent, never as HTML.
"use strict";

const POLL_MS = 3000;
const TOKEN_KEY = "xdpEngineToken";
const WALL = new URLSearchParams(location.search).get("view") === "wall";

// ---- Names people read ------------------------------------------------------

const RULE_NAMES = {
    SSH_BRUTE_FORCE: "SSH brute force",
    SSH_CREDENTIAL_STUFFING: "SSH credential stuffing",
    HTTP_SQLI: "SQL injection",
    HTTP_XSS: "Cross-site scripting",
    HTTP_TRAVERSAL: "Path traversal",
    HTTP_SCANNER: "Vulnerability scanner",
    HTTP_RECON: "Web reconnaissance",
    HTTP_FLOOD: "HTTP flood",
    HTTP_FLOOD_DISTRIBUTED: "Distributed HTTP flood",
    HTTP_ANOMALY: "Unusual web requests",
    DNS_TUNNEL: "DNS tunnelling",
    PORT_SCAN: "Port scan",
    ICMP_SWEEP: "Ping sweep",
    SYN_FLOOD: "SYN flood",
    UDP_FLOOD: "UDP flood",
    TRAFFIC_SURGE: "Traffic surge",
    SCAN_THEN_BRUTE: "Port scan, then SSH brute force",
};

const EVENT_NAMES = {
    ssh_failed: "Failed SSH login",
    ssh_invalid_user: "SSH login for an unknown user",
    ssh_max_auth: "Too many SSH attempts on one connection",
    ssh_pam_failure: "SSH password rejected",
    ssh_preauth_close: "SSH connection closed before login",
    ssh_success: "Successful SSH login",
    http_sqli: "SQL injection attempt",
    http_xss: "Cross-site scripting attempt",
    http_traversal: "Path traversal attempt",
    http_scanner: "Vulnerability scanner",
    http_anomaly: "Unusual web request",
    dns_query: "Suspicious DNS query",
    port_scan: "Port scan",
    icmp_sweep: "Ping sweep",
    rate_limit_exceeded: "Over the SYN rate limit",
    udp_flood: "UDP flood",
    traffic_surge: "Traffic surge",
    xdp_drop: "Packets dropped",
};

const SKIP_REASONS = {
    "never-block": "on the never-block list",
    "allowlisted/dry-run": "allowlisted",
    ratecap: "block limit reached",
    "spoof ratecap": "block limit for forgeable signals reached",
    "subnet cap": "too many blocks in that network",
    "action=alert": "the rule only alerts",
};

function plain(code) {
    const s = String(code || "").replace(/_/g, " ").toLowerCase();
    return s.charAt(0).toUpperCase() + s.slice(1);
}
const ruleName = (r) => RULE_NAMES[r] || plain(r);
const eventName = (t) => EVENT_NAMES[t] || plain(t);

// ---- Small helpers ------------------------------------------------------------

function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
}
const svgEl = (tag, attrs) => {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
    return e;
};
const $ = (id) => document.getElementById(id);
const fmt = new Intl.NumberFormat();

function timeText(ms) {
    if (!ms) return "";
    const d = new Date(ms);
    const today = new Date();
    const sameDay = d.toDateString() === today.toDateString();
    return sameDay
        ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
        : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
function timeTitle(ms) {
    const d = new Date(ms);
    return d.toLocaleString() + " (" + d.toISOString().replace(".000", "") + ")";
}
function timeNode(ms) {
    const t = el("time", null, timeText(ms));
    if (ms) {
        t.dateTime = new Date(ms).toISOString();
        t.title = timeTitle(ms);
    }
    return t;
}
function durationText(s) {
    if (s < 90) return s + " s";
    if (s < 5400) return Math.round(s / 60) + " min";
    if (s < 172800) return Math.round(s / 3600) + " h";
    return Math.round(s / 86400) + " days";
}
function bytesText(n) {
    if (n < 1024 * 1024) return Math.max(1, Math.round(n / 1024)) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
}
const severityClass = (s) => (["critical", "high", "medium", "low"].includes(s) ? "sev-" + s : "sev-low");

// ---- Talking to local-api -----------------------------------------------------

const token = () => sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY) || "";

class Unauthorized extends Error {}

async function getJson(path) {
    const headers = {};
    if (token()) headers.Authorization = "Bearer " + token();
    let res;
    try {
        res = await fetch(path, { headers, cache: "no-store" });
    } catch (e) {
        throw new Error("Can't reach local-api at " + location.host + ". Is the xdp-engine-api service running?");
    }
    if (res.status === 401) throw new Unauthorized();
    let body = null;
    try {
        body = await res.json();
    } catch (e) {
        /* not JSON */
    }
    if (!res.ok) {
        const why = (body && body.error) || "HTTP " + res.status;
        if (res.status === 503) throw new Error("The database can't be read yet (" + why + "). The engine creates it when it first starts.");
        throw new Error(path + " failed: " + why);
    }
    return body;
}

function showNotice(text) {
    const n = $("notice");
    n.hidden = !text;
    n.textContent = text || "";
}

function askForToken(refused) {
    const d = $("signin");
    $("signin-error").hidden = !refused;
    if (!d.open) d.showModal();
    $("token").focus();
}

$("signin-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const value = $("token").value.trim();
    if (!value) return;
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
    ($("remember").checked ? localStorage : sessionStorage).setItem(TOKEN_KEY, value);
    $("token").value = "";
    $("signin").close();
    signInTried = true;
    refresh();
});
$("sign-out").addEventListener("click", () => {
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
    location.reload();
});
let signInTried = false;

// ---- Status sentence ------------------------------------------------------------

function renderStatus(o) {
    const h = o.health;
    const t = o.totals;
    const line = $("status-line");
    line.replaceChildren();
    const add = (text, cls) => line.appendChild(cls ? el("span", cls, text) : document.createTextNode(text));
    const plural = (n, one, many) => fmt.format(n) + " " + (n === 1 ? one : many);

    if (!h.running) {
        add("The engine isn't running.", "state-down");
        if (t.active_blocks > 0) {
            add(" ");
            add(plural(t.active_blocks, "address stays", "addresses stay"), "n");
            add(" blocked by bouncer-xdp.");
        }
    } else if (h.engine_mode === "ENFORCE") {
        add("Enforcing on this host.", "state-enforce");
        add(" ");
        add(plural(t.active_blocks, "address", "addresses"), "n");
        add(" blocked, ");
        add(plural(t.alerts_24h, "alert", "alerts"), "n");
        add(" in the last 24 hours.");
    } else {
        add("Watching only (detect mode).", "state-detect");
        add(" ");
        add(plural(t.alerts_24h, "alert", "alerts"), "n");
        add(" in the last 24 hours");
        if (t.active_blocks > 0) {
            add(", ");
            add(plural(t.active_blocks, "address", "addresses"), "n");
            add(" blocked by hand.");
        } else {
            add("; nothing is blocked automatically.");
        }
    }

    const sub = h.running
        ? "Updated " + timeText(o.now_ms) + "."
        : h.last_metrics_ts
          ? "Last heard from it at " + timeText(h.last_metrics_ts * 1000) + ". Start it with: sudo systemctl start xdp-engine"
          : "It hasn't written anything to this database yet.";
    $("status-sub").textContent = sub;
}

// ---- The 60-minute strip ----------------------------------------------------------

const SEV_ORDER = ["low", "medium", "high", "critical"];

function renderStrip(o) {
    const svg = $("strip");
    svg.replaceChildren();
    const end = Math.floor(o.now_ms / 60000) * 60000;
    const start = end - 59 * 60000;
    const minutes = new Map();
    for (const r of o.alert_timeline) {
        if (r.minute_ms < start) continue;
        const m = minutes.get(r.minute_ms) || {};
        const sev = SEV_ORDER.includes(r.severity) ? r.severity : "low";
        m[sev] = (m[sev] || 0) + r.n;
        minutes.set(r.minute_ms, m);
    }
    let max = 4;
    for (const m of minutes.values()) max = Math.max(max, Object.values(m).reduce((a, b) => a + b, 0));

    for (let i = 0; i < 60; i++) {
        const minute = start + i * 60000;
        const m = minutes.get(minute) || {};
        const x = i * 10 + 1;
        const total = Object.values(m).reduce((a, b) => a + b, 0);
        if (!total) {
            svg.appendChild(svgEl("rect", { x, y: 62, width: 8, height: 2, class: "tick" }));
            continue;
        }
        const g = svgEl("g");
        const title = svgEl("title");
        title.textContent = timeText(minute) + ": " + total + (total === 1 ? " alert" : " alerts");
        g.appendChild(title);
        let y = 64;
        for (const sev of SEV_ORDER) {
            if (!m[sev]) continue;
            const hgt = Math.max(3, (m[sev] / max) * 60);
            y -= hgt;
            g.appendChild(svgEl("rect", { x, y, width: 8, height: hgt, class: "sev-" + sev }));
        }
        svg.appendChild(g);
    }
}

// ---- Side column -----------------------------------------------------------------------

function renderBlocks(o) {
    const list = $("blocks");
    list.replaceChildren();
    const now = o.now_ms / 1000;
    for (const b of o.blocks) {
        const li = el("li");
        li.appendChild(el("span", "ip", b.ip));
        const left = b.expires_at_unix === 0 ? "permanent" : durationText(Math.max(0, Math.round(b.expires_at_unix - now))) + " left";
        li.appendChild(el("span", "left", left));
        let why = b.rule === "manual" || b.reason === "manual" ? "Blocked by hand" : ruleName(b.rule || b.reason);
        if (b.offenses > 1) why += ", offence " + b.offenses;
        li.appendChild(el("span", "why", why));
        list.appendChild(li);
    }
    $("blocks-empty").hidden = o.blocks.length > 0;
}

function renderRanks(o) {
    const sources = $("sources");
    const rules = $("rules");
    sources.replaceChildren();
    rules.replaceChildren();
    const maxS = Math.max(1, ...o.top_sources.map((s) => s.n));
    for (const s of o.top_sources) {
        const li = el("li");
        li.appendChild(el("span", "ip", s.src_ip));
        li.appendChild(el("span", "n", fmt.format(s.n)));
        const bar = el("span", "bar");
        const fill = el("span", "proto-other");
        fill.style.width = (100 * s.n) / maxS + "%";
        bar.appendChild(fill);
        li.appendChild(bar);
        sources.appendChild(li);
    }
    const maxR = Math.max(1, ...o.top_rules.map((r) => r.n));
    for (const r of o.top_rules) {
        const li = el("li");
        li.appendChild(el("span", null, ruleName(r.rule)));
        li.appendChild(el("span", "n", fmt.format(r.n)));
        const bar = el("span", "bar");
        const fill = el("span", severityClass(r.severity));
        fill.style.width = (100 * r.n) / maxR + "%";
        bar.appendChild(fill);
        li.appendChild(bar);
        rules.appendChild(li);
    }
    $("ranks-empty").hidden = o.top_sources.length + o.top_rules.length > 0;
}

function renderEngine(o) {
    // Drop rate from the cumulative counter, over the last 10 minutes.
    const svg = $("spark");
    svg.replaceChildren();
    const rows = o.traffic;
    const rates = [];
    for (let i = 1; i < rows.length; i++) {
        const dt = rows[i].ts - rows[i - 1].ts;
        const d = rows[i].dropped - rows[i - 1].dropped;
        if (dt > 0) rates.push({ ts: rows[i].ts, v: Math.max(0, d / dt) });
    }
    const t0 = o.now_ms / 1000 - 600;
    const maxV = Math.max(1, ...rates.map((r) => r.v));
    svg.appendChild(svgEl("line", { x1: 0, y1: 47, x2: 300, y2: 47, class: "base" }));
    const peak = rates.reduce((m, r) => Math.max(m, r.v), 0);
    if (rates.length > 1 && peak > 0) {
        const pts = rates.map((r) => ((r.ts - t0) / 600) * 300 + "," + (46 - (r.v / maxV) * 42)).join(" ");
        svg.appendChild(svgEl("polyline", { points: pts }));
    }
    const nowRate = rates.length ? rates[rates.length - 1].v : 0;
    const since = fmt.format(o.totals.packets_dropped) + " dropped since bouncer-xdp started.";
    $("traffic-label").textContent = peak > 0
        ? "Dropping " + fmt.format(Math.round(nowRate)) + " packets/s now, peak " + fmt.format(Math.round(peak)) +
          " in the last 10 minutes. " + since
        : "No packets dropped in the last 10 minutes. " + since;

    const p = o.protocols;
    const total = p.tcp + p.udp + p.icmp + p.other;
    const bar = $("protocols");
    bar.replaceChildren();
    for (const k of ["tcp", "udp", "icmp", "other"]) {
        if (!total || !p[k]) continue;
        const s = el("span", "proto-" + k);
        s.style.width = (100 * p[k]) / total + "%";
        s.title = k.toUpperCase() + ": " + fmt.format(p[k]) + " packets (" + Math.round((100 * p[k]) / total) + "%)";
        bar.appendChild(s);
    }
    const mix = total
        ? ["tcp", "udp", "icmp", "other"].filter((k) => p[k]).map((k) => k.toUpperCase() + " " + Math.max(1, Math.round((100 * p[k]) / total)) + "%").join(", ")
        : "";
    bar.hidden = !total;
    bar.setAttribute("aria-label", "Packets by protocol: " + mix);
    $("proto-label").textContent = total ? "Packets seen: " + mix + "." : "No packets counted yet.";

    const facts = $("facts");
    facts.replaceChildren();
    const c = o.health.counters || {};
    const fact = (k, v, warn) => {
        facts.appendChild(el("dt", null, k));
        facts.appendChild(el("dd", warn ? "warn" : null, v));
    };
    fact("Mode", o.health.engine_mode === "ENFORCE" ? "Enforce (blocks)" : o.health.engine_mode === "DETECT" ? "Detect (alerts only)" : plain(o.health.engine_mode));
    if (o.health.syn_limit) fact("SYN limit", fmt.format(o.health.syn_limit) + " per second per address");
    if (c.events_processed !== undefined) fact("Events handled", fmt.format(c.events_processed) + " since it started");
    const lost = (c.kernel_events_lost || 0) + (c.kernel_events_suppressed || 0);
    if (lost) fact("Kernel events missed", fmt.format(lost), true);
    if (c.storage_rows_dropped) fact("Rows not saved", fmt.format(c.storage_rows_dropped), true);
    if (c.http_lines_unparsed) fact("Unreadable web log lines", fmt.format(c.http_lines_unparsed), true);
    if (c.webhooks_sent || c.webhooks_failed || c.webhooks_dropped) {
        fact("Webhooks", fmt.format(c.webhooks_sent || 0) + " sent" + (c.webhooks_failed ? ", " + fmt.format(c.webhooks_failed) + " failed" : ""), !!c.webhooks_failed);
    }
    fact("Database", bytesText(o.health.db_size_bytes));
}

// ---- Activity feed -------------------------------------------------------------------------

let feedFilter = "all";
let paused = false;
let lastFeed = [];
const seen = new Set();
let firstFeed = true;

// What happened after an alert: the playbook's action rows for the same
// address and rule, written within a few seconds of it.
function outcomeOf(alert, actions) {
    const mine = actions.filter((a) => a.src_ip === alert.src_ip && a.detail === alert.type && Math.abs(a.ts_ms - alert.ts_ms) <= 5000);
    const has = (fn) => mine.find((a) => fn(a.type));
    let a;
    if ((a = has((t) => t === "block"))) return { cls: "blocked", text: "Blocked", used: mine };
    if ((a = has((t) => t === "detected"))) return { cls: "would", text: "Would block (detect mode)", used: mine };
    if ((a = has((t) => t === "pending" || t.startsWith("pending")))) return { cls: "would", text: "Waiting for approval", used: mine };
    if ((a = has((t) => t === "failed"))) return { cls: "not", text: "Block failed", used: mine };
    if ((a = has((t) => t === "deny" || t === "auto-deny"))) return { cls: "not", text: "Block denied", used: mine };
    if ((a = has((t) => t.startsWith("skipped: ")))) {
        const why = a.type.slice(9);
        const scored = /^scored \((\d+)\/(\d+)\)$/.exec(why);
        return { cls: "not", text: scored ? "Watching (" + scored[1] + " of " + scored[2] + ")" : "Not blocked: " + (SKIP_REASONS[why] || why), used: mine };
    }
    if (alert.action !== "block") return { cls: "not", text: "Alert only", used: mine };
    return { cls: "not", text: "", used: mine };
}

function systemText(a) {
    if (a.type === "mode_change") return a.detail === "ENFORCE" ? "Switched to enforce mode" : "Switched to detect mode";
    if (a.type === "engine_stop") return "Engine stopped";
    if (a.type === "block") return "Blocked " + (a.detail === "manual" ? "by hand" : "(" + ruleName(a.detail) + ")");
    return plain(a.type) + (a.detail ? " (" + a.detail + ")" : "");
}

function buildRows(rows) {
    const actions = rows.filter((r) => r.kind === "action");
    const used = new Set();
    const items = [];
    for (const r of rows) {
        if (r.kind === "alert") {
            const out = outcomeOf(r, actions);
            out.used.forEach((a) => used.add(a.id));
            items.push({ key: "a" + r.id, kind: "alert", ts: r.ts_ms, ip: r.src_ip, title: ruleName(r.type), detail: r.detail, sev: r.severity, outcome: out, id: r.id, group: "alert|" + r.type + "|" + r.src_ip + "|" + out.text });
        } else if (r.kind === "event") {
            items.push({ key: "e" + r.id, kind: "event", ts: r.ts_ms, ip: r.src_ip, title: eventName(r.type), detail: r.detail, group: "event|" + r.type + "|" + r.src_ip + "|" + r.detail });
        }
    }
    for (const a of actions) {
        if (used.has(a.id) || a.type === "alert" || a.type === "detected" || a.type.startsWith("skipped")) continue;
        items.push({ key: "x" + a.id, kind: "system", ts: a.ts_ms, ip: a.src_ip, title: systemText(a), detail: "", group: "x" + a.id });
    }
    // Newest first; in the same second, an alert above the events behind it.
    const rank = { alert: 0, system: 1, event: 2 };
    items.sort((x, y) => y.ts - x.ts || rank[x.kind] - rank[y.kind]);

    // The same thing from the same address within 2 minutes becomes one
    // row with a count, even with other rows in between.
    const grouped = [];
    const open = new Map();
    for (const it of items) {
        const g = open.get(it.group);
        if (g && g.firstTs - it.ts <= 120000) {
            g.count++;
            g.keys.push(it.key);
            continue;
        }
        const row = Object.assign({ count: 1, keys: [it.key], firstTs: it.ts }, it);
        open.set(it.group, row);
        grouped.push(row);
    }
    return grouped;
}

function renderFeed(rows) {
    lastFeed = rows;
    const q = $("search").value.trim().toLowerCase();
    const items = buildRows(rows).filter((it) => {
        if (WALL && it.kind !== "alert") return false;
        if (feedFilter !== "all" && it.kind !== feedFilter) return false;
        if (q && !(it.ip + " " + it.title + " " + it.detail).toLowerCase().includes(q)) return false;
        return true;
    });

    const list = $("feed");
    list.replaceChildren();
    for (const it of items.slice(0, WALL ? 25 : 120)) {
        const li = el("li", "row kind-" + it.kind + (it.kind === "alert" ? " " + severityClass(it.sev) : ""));
        if (!firstFeed && it.keys.some((k) => !seen.has(k))) li.classList.add("fresh");
        li.appendChild(timeNode(it.ts));
        const what = el("div", "what");
        const title = el("span", "title", it.title);
        what.appendChild(title);
        if (it.count > 1) what.appendChild(el("span", "count", "×" + it.count));
        if (it.ip) {
            what.appendChild(document.createTextNode(" from "));
            what.appendChild(el("span", "ip", it.ip));
        }
        if (it.detail) {
            const detail = it.kind === "alert" ? (it.detail.startsWith("T") ? "MITRE " + it.detail : it.detail) : it.detail;
            what.appendChild(el("div", "detail", detail));
        }
        li.appendChild(what);
        li.appendChild(it.kind === "alert" && it.outcome.text ? el("span", "outcome " + it.outcome.cls, it.outcome.text) : el("span"));
        if (it.kind === "alert") {
            li.tabIndex = 0;
            li.setAttribute("role", "button");
            li.setAttribute("aria-label", it.title + " from " + it.ip + ", show details");
            li.addEventListener("click", () => openAlert(it.id));
            li.addEventListener("keydown", (ev) => {
                if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    openAlert(it.id);
                }
            });
        }
        list.appendChild(li);
    }
    for (const it of items) it.keys.forEach((k) => seen.add(k));
    firstFeed = false;
    const empty = $("feed-empty");
    empty.hidden = items.length > 0;
    empty.textContent = rows.length && (q || feedFilter !== "all")
        ? "Nothing matches this filter."
        : "Nothing yet. Failed logins, web attacks and scans appear here as the engine sees them.";
}

for (const b of document.querySelectorAll(".filters button")) {
    b.addEventListener("click", () => {
        feedFilter = b.dataset.filter;
        for (const o of document.querySelectorAll(".filters button")) o.setAttribute("aria-pressed", String(o === b));
        renderFeed(lastFeed);
    });
}
$("search").addEventListener("input", () => renderFeed(lastFeed));
$("pause").addEventListener("click", () => {
    paused = !paused;
    $("pause").setAttribute("aria-pressed", String(paused));
    $("pause").textContent = paused ? "Resume" : "Pause";
    if (!paused) refresh();
});

// ---- Alert detail ------------------------------------------------------------------------------

async function openAlert(id) {
    const body = $("detail-body");
    body.replaceChildren(el("p", "empty", "Loading…"));
    $("detail").showModal();
    let d;
    try {
        d = await getJson("/api/dashboard/alerts/" + encodeURIComponent(id));
    } catch (e) {
        body.replaceChildren(el("p", "error", e instanceof Unauthorized ? "Sign in again to see this." : e.message));
        return;
    }
    const a = d.alert;
    body.replaceChildren();
    const h = el("h2", null, ruleName(a.rule));
    h.id = "detail-title";
    body.appendChild(h);
    const sub = el("p", "empty");
    sub.appendChild(el("span", "ip", a.src_ip));
    sub.appendChild(document.createTextNode(", " + timeTitle(a.ts_ms)));
    body.appendChild(sub);

    const table = el("table");
    const row = (k, v) => {
        const tr = el("tr");
        tr.appendChild(el("th", null, k));
        const td = el("td");
        if (v instanceof Node) td.appendChild(v);
        else td.textContent = v;
        tr.appendChild(td);
        table.appendChild(tr);
    };
    row("Severity", plain(a.severity));
    if (a.mitre) {
        const link = el("a", null, a.mitre);
        link.href = "https://attack.mitre.org/techniques/" + encodeURIComponent(a.mitre.replace(".", "/")) + "/";
        link.rel = "noopener noreferrer";
        link.target = "_blank";
        row("MITRE ATT&CK", link);
    }
    row("The rule", a.action === "block" ? "Blocks, for " + durationText(a.block_seconds) + " at first" : "Alerts only");
    row("Offences from this address", fmt.format(a.offenses));
    if (a.label && a.label !== "unknown") row("Known as", a.label);
    if (a.host) row("Seen on host", a.host);
    body.appendChild(table);

    body.appendChild(el("h3", null, "What led to it (5 minutes before)"));
    if (!d.events.length) {
        body.appendChild(el("p", "empty", "No stored events from this address. Kernel-side alerts and per-request web rules don't keep one."));
    } else {
        const ev = el("table");
        for (const e of d.events) {
            const tr = el("tr");
            const td0 = el("td");
            td0.appendChild(timeNode(e.ts_ms));
            tr.appendChild(td0);
            tr.appendChild(el("td", null, eventName(e.type)));
            tr.appendChild(el("td", null, e.detail || e.user || ""));
            ev.appendChild(tr);
        }
        body.appendChild(ev);
    }

    body.appendChild(el("h3", null, "What the engine did"));
    if (!d.actions.length) {
        body.appendChild(el("p", "empty", "Nothing recorded."));
    } else {
        const ul = el("ul");
        for (const x of d.actions) ul.appendChild(el("li", null, timeText(x.ts_ms) + ": " + plain(x.action)));
        body.appendChild(ul);
    }
}

// ---- Refresh loop ---------------------------------------------------------------------------

let busy = false;
async function refresh() {
    if (busy || document.hidden) return;
    busy = true;
    try {
        const [overview, feed] = await Promise.all([
            getJson("/api/dashboard/overview"),
            paused ? Promise.resolve(null) : getJson("/api/dashboard/feed?limit=" + (WALL ? 150 : 300)),
        ]);
        showNotice("");
        renderStatus(overview);
        renderStrip(overview);
        renderBlocks(overview);
        renderRanks(overview);
        renderEngine(overview);
        if (feed) renderFeed(feed);
        $("sign-out").hidden = !token();
    } catch (e) {
        if (e instanceof Unauthorized) {
            $("status-line").textContent = "Sign in to see the dashboard.";
            askForToken(signInTried || !!token());
        } else {
            showNotice(e.message);
        }
    } finally {
        busy = false;
    }
}

if (WALL) {
    document.body.classList.add("wall");
    $("view-switch").textContent = "Normal view";
    $("view-switch").href = "./";
}
document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refresh();
});
refresh();
setInterval(refresh, POLL_MS);
