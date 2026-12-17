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
    HTTP_CMD_INJECTION: "Command injection",
    SSH_BRUTE_FORCE_ACCOUNT: "SSH guessing one account",
    SSH_LOGIN_AFTER_FAILURES: "SSH login after many failures",
    HTTP_JNDI: "Log4Shell (JNDI lookup)",
    HTTP_SHELLSHOCK: "Shellshock",
    HTTP_METADATA_SSRF: "Cloud metadata theft",
    HTTP_RECON: "Web reconnaissance",
    HTTP_FLOOD: "HTTP flood",
    HTTP_FLOOD_DISTRIBUTED: "Distributed HTTP flood",
    HTTP_ANOMALY: "Unusual web requests",
    DNS_TUNNEL: "DNS tunnelling",
    DNS_TUNNEL_SLOW: "Slow DNS tunnelling",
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
    http_jndi: "Log4Shell attempt",
    http_shellshock: "Shellshock attempt",
    http_ssrf: "Cloud metadata request",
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
        ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" })
        : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
}
function timeTitle(ms) {
    const d = new Date(ms);
    return d.toLocaleString([], { dateStyle: "medium", timeStyle: "medium", hourCycle: "h23" }) +
        " (" + d.toISOString().replace(".000", "") + ")";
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
    if (s < 90) return s + "s";
    if (s < 5400) return Math.round(s / 60) + "m";
    if (s < 172800) return Math.round(s / 3600) + "h";
    return Math.round(s / 86400) + "d";
}
function bytesText(n) {
    if (n < 1024 * 1024) return Math.max(1, Math.round(n / 1024)) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
}
const severityClass = (s) => (["critical", "high", "medium", "low"].includes(s) ? "sev-" + s : "sev-low");

// ---- Talking to local-api -----------------------------------------------------

// The token lives for this tab only (sessionStorage), never on disk.
const token = () => sessionStorage.getItem(TOKEN_KEY) || "";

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
    localStorage.removeItem(TOKEN_KEY);  // older versions could keep it there
    sessionStorage.setItem(TOKEN_KEY, value);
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
    const [word, cls, tip] = !h.running
        ? ["stopped", "state-down", h.last_metrics_ts ? "Last seen " + timeTitle(h.last_metrics_ts * 1000) + ". sudo systemctl start xdp-engine" : "No data from the engine yet"]
        : h.engine_mode === "ENFORCE"
          ? ["enforcing", "state-enforce", "Alerts that call for a block are blocked"]
          : ["detect only", "state-detect", "Alerts only; nothing is blocked automatically"];
    const state = el("span", "state " + cls, word);
    state.title = tip;
    line.appendChild(state);
    const stat = (n, label, title) => {
        const s = el("span", "stat");
        s.appendChild(el("b", null, fmt.format(n)));
        s.appendChild(document.createTextNode(" " + label));
        s.title = title;
        line.appendChild(s);
    };
    stat(t.alerts_24h, t.alerts_24h === 1 ? "alert" : "alerts", "Alerts in the last 24 hours");
    stat(t.active_blocks, "blocked", "Addresses blocked now");
    $("status-sub").textContent = h.running ? timeText(o.now_ms) : "";
    $("status-sub").title = "Last update";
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
        const manual = b.rule === "manual" || b.reason === "manual";
        li.appendChild(el("span", "why", manual ? "manual" : ruleName(b.rule || b.reason)));
        li.appendChild(el("span", "left", b.expires_at_unix === 0 ? "∞" : durationText(Math.max(0, Math.round(b.expires_at_unix - now)))));
        li.title = (manual ? "Blocked by hand" : ruleName(b.rule || b.reason)) +
            (b.offenses > 1 ? ", offence " + b.offenses : "") +
            (b.expires_at_unix ? ", until " + timeTitle(b.expires_at_unix * 1000) : ", permanent");
        list.appendChild(li);
    }
    $("blocks-empty").hidden = o.blocks.length > 0;
}

function renderRanks(o) {
    const fill = (list, rows, label, cls) => {
        list.replaceChildren();
        for (const r of rows) {
            const li = el("li");
            const name = el("span", cls(r), label(r));
            li.appendChild(name);
            li.appendChild(el("span", "n", fmt.format(r.n)));
            list.appendChild(li);
        }
    };
    fill($("sources"), o.top_sources, (r) => r.src_ip, () => "ip");
    fill($("rules"), o.top_rules, (r) => ruleName(r.rule), (r) => "dot dot-" + (["critical", "high", "medium", "low"].includes(r.severity) ? r.severity : "low"));
    const none = o.top_sources.length + o.top_rules.length === 0;
    $("ranks-empty").hidden = !none;
    for (const d of document.querySelectorAll(".tops > div")) d.hidden = none;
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
    const showSpark = rates.length > 1 && peak > 0;
    svg.toggleAttribute("hidden", !showSpark);  // an SVG element has no .hidden property
    if (showSpark) {
        const pts = rates.map((r) => ((r.ts - t0) / 600) * 300 + "," + (46 - (r.v / maxV) * 42)).join(" ");
        svg.appendChild(svgEl("polyline", { points: pts }));
    }
    const nowRate = rates.length ? rates[rates.length - 1].v : 0;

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
        ? ["tcp", "udp", "icmp", "other"].filter((k) => p[k]).map((k) => k.toUpperCase() + " " + Math.max(1, Math.round((100 * p[k]) / total)) + "%").join("  ")
        : "";
    bar.hidden = !total;
    bar.setAttribute("aria-label", "Packets by protocol: " + mix);
    $("proto-label").textContent = mix;

    const facts = $("facts");
    facts.replaceChildren();
    const c = o.health.counters || {};
    const fact = (k, v, title, warn) => {
        const dt = el("dt", null, k);
        const dd = el("dd", warn ? "warn" : null, v);
        if (title) dt.title = dd.title = title;
        facts.appendChild(dt);
        facts.appendChild(dd);
    };
    fact("drops", fmt.format(Math.round(nowRate)) + "/s", "Packets dropped per second now; peak " + fmt.format(Math.round(peak)) + "/s in the last 10 minutes");
    fact("dropped", fmt.format(o.totals.packets_dropped), "Since bouncer-xdp started");
    if (o.health.syn_limit) fact("syn limit", fmt.format(o.health.syn_limit) + "/s", "Per address; more SYNs per second are dropped");
    if (c.events_processed !== undefined) fact("events", fmt.format(c.events_processed), "Handled since the engine started");
    const lost = (c.kernel_events_lost || 0) + (c.kernel_events_suppressed || 0);
    if (lost) fact("missed", fmt.format(lost), "Kernel events lost or held back", true);
    if (c.storage_rows_dropped) fact("not saved", fmt.format(c.storage_rows_dropped), "Database rows dropped: write queue full", true);
    // Log inputs (input_health.h): a fault means attacks in that log go unseen.
    const INPUT_STATES = ["ok", "missing", "unreadable", "stalled", "not understood"];
    const INPUT_HELP = {
        missing: "The log file doesn't exist; nothing from it is being checked",
        unreadable: "The log can't be read; nothing from it is being checked",
        stalled: "The reader has stopped moving; nothing new is being checked",
        "not understood": "Lines arrive but match no known format (has the log format changed?)",
    };
    for (const k of Object.keys(c).filter((k) => /^input_.+_state$/.test(k)).sort()) {
        const name = k.slice(6, -6);
        const state = INPUT_STATES[c[k]] || "unknown";
        const last = c["input_" + name + "_last_line_unix"];
        const tip = state === "ok"
            ? fmt.format(c["input_" + name + "_lines"] || 0) + " lines read" + (last ? "; last " + new Date(last * 1000).toLocaleString() : "")
            : INPUT_HELP[state] || "";
        fact(name + " log", state === "ok" ? "reading" : state, tip, state !== "ok");
    }
    if (c.http_lines_unparsed) fact("bad log lines", fmt.format(c.http_lines_unparsed), "Web log lines in no known format", true);
    if (c.webhooks_sent || c.webhooks_failed || c.webhooks_dropped) {
        fact("webhooks", fmt.format(c.webhooks_sent || 0) + (c.webhooks_failed ? " / " + fmt.format(c.webhooks_failed) + " failed" : ""), "Sent / failed", !!c.webhooks_failed);
    }
    fact("database", bytesText(o.health.db_size_bytes));
}

// ---- Activity feed -------------------------------------------------------------------------

let feedFilter = "alert";
let paused = false;
let lastFeed = [];
const seen = new Set();
let firstFeed = true;

// What happened after an alert: the playbook's action rows for the same
// address and rule, written within a few seconds of it.
function outcomeOf(alert, actions) {
    const mine = actions.filter((a) => a.src_ip === alert.src_ip && a.detail === alert.type && Math.abs(a.ts_ms - alert.ts_ms) <= 5000);
    const has = (fn) => mine.find((a) => fn(a.type));
    const out = (cls, text, tip) => ({ cls, text, tip, used: mine });
    let a;
    if ((a = has((t) => t === "block"))) return out("blocked", "blocked", "Blocked in the kernel");
    if ((a = has((t) => t.startsWith("block ")))) {
        return out("blocked", "blocked /48", "Too many blocks in this network: blocked all of " + a.type.slice(6));
    }
    if ((a = has((t) => t === "detected"))) return out("would", "would block", "Detect mode: not blocked");
    if ((a = has((t) => t === "simulated"))) return out("would", "would block", "This rule is in simulate mode: not blocked");
    if ((a = has((t) => t.startsWith("pending")))) return out("would", "pending", "Waiting for approval (engine-cli approve)");
    if ((a = has((t) => t === "failed" || t === "block_failed"))) return out("not", "failed", "The block could not be recorded");
    if ((a = has((t) => t === "deny" || t === "auto-deny"))) return out("not", "denied", "Block denied");
    if ((a = has((t) => t.startsWith("skipped: ")))) {
        const why = a.type.slice(9);
        const scored = /^scored \((\d+)\/(\d+)\)$/.exec(why);
        if (scored) return out("not", scored[1] + "/" + scored[2], "Forgeable signal: blocks after " + scored[2] + " in a row");
        return out("not", "skipped", "Not blocked: " + (SKIP_REASONS[why] || why));
    }
    return out("not", alert.action === "block" ? "" : "alert", alert.action === "block" ? "" : "This rule only alerts");
}

function systemText(a) {
    if (a.type === "mode_change") return a.detail === "ENFORCE" ? "mode: enforce" : "mode: detect";
    if (a.type === "engine_stop") return "engine stopped";
    if (a.type === "block") return a.detail === "manual" ? "blocked by hand" : "blocked: " + ruleName(a.detail);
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
            items.push({ key: "a" + r.id, kind: "alert", ts: r.ts_ms, ip: r.src_ip || "many sources", title: ruleName(r.type), detail: r.detail, sev: r.severity, outcome: out, id: r.id, group: "alert|" + r.type + "|" + r.src_ip + "|" + out.text });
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
        const what = el("span", "what");
        what.appendChild(el("span", "title", it.title));
        if (it.count > 1) what.appendChild(el("span", "count", "×" + it.count));
        if (it.kind === "event" && it.detail) what.appendChild(el("span", "detail", it.detail));
        if (it.detail) what.title = it.kind === "alert" && it.detail.startsWith("T") ? "MITRE " + it.detail : it.detail;
        li.appendChild(what);
        li.appendChild(el("span", "ip", it.ip || ""));
        const oc = it.kind === "alert" ? el("span", "outcome " + it.outcome.cls, it.outcome.text) : el("span", "outcome");
        if (it.kind === "alert" && it.outcome.tip) oc.title = it.outcome.tip;
        li.appendChild(oc);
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
    empty.textContent = q ? "no match" : feedFilter === "alert" ? "no alerts" : "nothing yet";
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
    $("pause-label").textContent = paused ? "resume" : "pause";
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
    sub.appendChild(el("span", "ip", a.src_ip || "many sources"));
    sub.appendChild(document.createTextNode("  " + timeTitle(a.ts_ms)));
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
    row("severity", a.severity);
    if (a.mitre) {
        const link = el("a", null, a.mitre);
        link.href = "https://attack.mitre.org/techniques/" + encodeURIComponent(a.mitre.replace(".", "/")) + "/";
        link.rel = "noopener noreferrer";
        link.target = "_blank";
        row("mitre att&ck", link);
    }
    row("rule action", a.action === "block" ? "block, " + durationText(a.block_seconds) + " first time" : "alert only");
    row("offences", fmt.format(a.offenses));
    if (a.label && a.label !== "unknown") row("known as", a.label);
    if (a.host) row("host", a.host);
    body.appendChild(table);

    body.appendChild(el("h3", null, "evidence, 5 min before"));
    if (!d.events.length) {
        body.appendChild(el("p", "empty", "none stored"));
    } else {
        // Identical events in a row become one line with a count.
        const runs = [];
        for (const e of d.events) {
            const what = eventName(e.type);
            const detail = e.detail || e.user || "";
            const last = runs[runs.length - 1];
            if (last && last.what === what && last.detail === detail) {
                last.n++;
                last.first = e.ts_ms;
            } else {
                runs.push({ what, detail, n: 1, first: e.ts_ms, latest: e.ts_ms });
            }
        }
        const ev = el("table");
        for (const r of runs) {
            const tr = el("tr");
            const td0 = el("td");
            td0.appendChild(timeNode(r.latest));
            tr.appendChild(td0);
            const what = el("td", null, r.what);
            if (r.n > 1) what.appendChild(el("span", "count", " ×" + r.n));
            tr.appendChild(what);
            tr.appendChild(el("td", "muted", r.detail));
            ev.appendChild(tr);
        }
        body.appendChild(ev);
    }

    body.appendChild(el("h3", null, "actions"));
    if (!d.actions.length) {
        body.appendChild(el("p", "empty", "none"));
    } else {
        const ev = el("table");
        for (const x of d.actions) {
            const tr = el("tr");
            const td0 = el("td");
            td0.appendChild(timeNode(x.ts_ms));
            tr.appendChild(td0);
            tr.appendChild(el("td", null, x.action));
            ev.appendChild(tr);
        }
        body.appendChild(ev);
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
            $("status-line").textContent = "signed out";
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
    const key = el("kbd", null, "w");
    $("view-switch").replaceChildren(key, document.createTextNode("normal view"));
    $("view-switch").href = "./";
}

// Keys, as in a terminal app: 1-4 pick what the feed shows, / filters,
// p pauses, w switches view, Esc leaves the filter box.
document.addEventListener("keydown", (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (document.querySelector("dialog[open]")) return;  // dialogs handle their own keys
    const typing = ev.target instanceof HTMLInputElement;
    if (typing) {
        if (ev.key === "Escape") {
            ev.target.value = "";
            ev.target.blur();
            renderFeed(lastFeed);
        }
        return;
    }
    const tabs = { 1: "alert", 2: "event", 3: "system", 4: "all" };
    if (tabs[ev.key] && !WALL) {
        document.querySelector('.filters button[data-filter="' + tabs[ev.key] + '"]').click();
    } else if (ev.key === "/" && !WALL) {
        ev.preventDefault();
        $("search").focus();
    } else if (ev.key === "p" && !WALL) {
        $("pause").click();
    } else if (ev.key === "w") {
        $("view-switch").click();
    } else {
        return;
    }
    ev.preventDefault();
});
document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refresh();
});
refresh();
setInterval(refresh, POLL_MS);
