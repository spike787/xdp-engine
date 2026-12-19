// SPDX-License-Identifier: MIT
// options.h - the engine's command line.
#pragma once

#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "logger.h"

struct Options {
    std::string iface;
    std::vector<std::string> allow_extra;        // --allow, added to the kernel allowlist
    std::vector<std::string> never_block_extra;  // --never-block
    std::vector<std::string> trusted_proxies;    // --trusted-proxy: web requests from these are credited to
                                                 // X-Forwarded-For's client, and they are never blocked
    bool enforce = false;
    // --no-xdp: no bouncer-xdp on this host (bouncer-nft enforces). No
    // kernel maps: no packet-level detection, the allowlist kept here.
    bool no_xdp = false;
    std::string auth_log;  // file, or "journald"; default picked by parse_options
    std::string access_log = "/var/log/nginx/access.log";
    std::string dns_log;   // optional: --dns-log
    // --inline-check: the socket nginx asks before passing a request on
    // (inline_check.h). "auto": next to the control socket; "off": none.
    std::string inline_check = "auto";
    // --inline-user: accounts besides root and the usual web server ones
    // (nginx, www-data, http, apache) whose connections to the inline socket
    // may report findings (and so get addresses blocked).
    std::vector<std::string> inline_users;
    // --host-watch on|off: the break-in watch (host_watch.h). --web-root:
    // folders whose scripts it watches (default: the usual ones that exist).
    bool host_watch = true;
    std::vector<std::string> web_roots;
    std::string state_dir = "state";  // where log read positions survive restarts
    std::string db_path = "engine.db";
    std::string config_dir;  // --config-dir; empty: see paths.h
    std::string run_as;      // --user: switch to this user once set up
    // Floor for a flood from many sources to count (packets/s, all sources).
    double surge_min_syn_pps = 300, surge_min_udp_pps = 250;
    double db_max_mb = 1024;
    double ipv6_prefix = 64;  // rules see an IPv6 source as this prefix (48 to 128)
    xlog::Level log_level = xlog::Level::Info;
    bool log_json = false;
    // --json-log FILE: alerts and actions as ECS JSON lines (json_log.h);
    // --json-log-events: every stored event too.
    std::string json_log;
    bool json_log_events = false;
};

// `args` is everything after the program name, starting with the
// interface. Warnings about ignored options go to `warn`. On a bad option
// returns nullopt and sets `error`.
std::optional<Options> parse_options(const std::vector<std::string>& args, std::ostream& warn, std::string& error);

void print_usage(const char* argv0);
