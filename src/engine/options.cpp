// SPDX-License-Identifier: MIT
#include "options.h"

#include <unistd.h>

#include <iostream>

#include "addr_prefix.h"

std::optional<Options> parse_options(const std::vector<std::string>& args, std::ostream& warn, std::string& error) {
    if (args.empty()) {
        error = "no interface given";
        return std::nullopt;
    }
    Options o;
    o.iface = args[0];
    auto number = [&](const std::string& opt, const std::string& value, double& out) {
        try {
            std::size_t used = 0;
            out = std::stod(value, &used);
            if (used != value.size() || out < 0) throw std::invalid_argument(value);
            return true;
        } catch (const std::exception&) {
            error = opt + " needs a number, got '" + value + "'";
            return false;
        }
    };
    for (std::size_t i = 1; i < args.size(); i++) {
        const std::string& arg = args[i];
        const bool has_value = i + 1 < args.size();
        if (arg == "--allow" && has_value) {
            const std::string& a = args[++i];
            if (addrpfx::parse(a)) o.allow_extra.push_back(a);
            else warn << "WARN: --allow " << a << " is not an address or range, ignored\n";
        } else if (arg == "--never-block" && has_value) {
            const std::string& a = args[++i];
            if (addrpfx::parse(a)) o.never_block_extra.push_back(a);
            else warn << "WARN: --never-block " << a << " is not an address or range, ignored\n";
        } else if (arg == "--trusted-proxy" && has_value) {
            // An error, not a warning: a mistyped proxy range means blocking
            // the proxy, which is blocking everyone behind it.
            const std::string& a = args[++i];
            if (!addrpfx::parse(a)) {
                error = "--trusted-proxy " + a + " is not an address or range";
                return std::nullopt;
            }
            o.trusted_proxies.push_back(a);
        } else if (arg == "--enforce") {
            o.enforce = true;
        } else if (arg == "--no-xdp") {
            o.no_xdp = true;
        } else if ((arg == "--ttl" || arg == "--threshold" || arg == "--window") && has_value) {
            // Never had an effect: thresholds, windows and block lengths
            // come from rules.yaml (see ./build/engine --check-config).
            warn << "WARN: " << arg << " is ignored; set it per rule in rules.yaml\n";
            ++i;
        } else if (arg == "--log-level" && has_value) {
            if (!xlog::parse_level(args[++i], o.log_level)) {
                error = "--log-level must be debug, info, warn or error";
                return std::nullopt;
            }
        } else if (arg == "--log-format" && has_value) {
            const std::string& f = args[++i];
            if (f != "text" && f != "json") {
                error = "--log-format must be text or json";
                return std::nullopt;
            }
            o.log_json = (f == "json");
        } else if (arg == "--auth-log" && has_value) {
            o.auth_log = args[++i];
        } else if (arg == "--state-dir" && has_value) {
            o.state_dir = args[++i];
        } else if (arg == "--access-log" && has_value) {
            o.access_log = args[++i];
        } else if (arg == "--inline-user" && has_value) {
            o.inline_users.push_back(args[++i]);
        } else if (arg == "--inline-check" && has_value) {
            o.inline_check = args[++i];
            if (o.inline_check != "off" && o.inline_check != "auto" && o.inline_check.front() != '/') {
                error = "--inline-check takes a socket path (starting with /), auto or off";
                return std::nullopt;
            }
        } else if (arg == "--host-watch" && has_value) {
            const std::string v = args[++i];
            if (v != "on" && v != "off") {
                error = "--host-watch must be on or off";
                return std::nullopt;
            }
            o.host_watch = v == "on";
        } else if (arg == "--web-root" && has_value) {
            o.web_roots.push_back(args[++i]);
            if (o.web_roots.back().empty() || o.web_roots.back().front() != '/') {
                error = "--web-root takes a folder path starting with /";
                return std::nullopt;
            }
        } else if (arg == "--dns-log" && has_value) {
            o.dns_log = args[++i];
        } else if (arg == "--db" && has_value) {
            o.db_path = args[++i];
        } else if (arg == "--json-log" && has_value) {
            o.json_log = args[++i];
        } else if (arg == "--json-log-events") {
            o.json_log_events = true;
        } else if (arg == "--config-dir" && has_value) {
            o.config_dir = args[++i];
        } else if (arg == "--user" && has_value) {
            o.run_as = args[++i];
        } else if (arg == "--surge-min-syn" && has_value) {
            if (!number(arg, args[++i], o.surge_min_syn_pps)) return std::nullopt;
        } else if (arg == "--surge-min-udp" && has_value) {
            if (!number(arg, args[++i], o.surge_min_udp_pps)) return std::nullopt;
        } else if (arg == "--ipv6-prefix" && has_value) {
            if (!number(arg, args[++i], o.ipv6_prefix)) return std::nullopt;
            if (o.ipv6_prefix < 48 || o.ipv6_prefix > 128 || o.ipv6_prefix != static_cast<int>(o.ipv6_prefix)) {
                error = "--ipv6-prefix must be a whole number from 48 to 128";
                return std::nullopt;
            }
        } else if (arg == "--db-max-mb" && has_value) {
            if (!number(arg, args[++i], o.db_max_mb)) return std::nullopt;
            if (o.db_max_mb < 16) {
                error = "--db-max-mb must be at least 16";
                return std::nullopt;
            }
        } else {
            error = "unknown option " + arg + " (run without arguments for usage)";
            return std::nullopt;
        }
    }
    if (o.auth_log.empty()) {
        if (access("/var/log/secure", R_OK) == 0) o.auth_log = "/var/log/secure";
        else if (access("/var/log/auth.log", R_OK) == 0) o.auth_log = "/var/log/auth.log";
        else o.auth_log = "journald";  // sshd logging only to the systemd journal
    }
    return o;
}

void print_usage(const char* argv0) {
    std::cerr << "Usage: sudo " << argv0
              << " <iface> [--enforce] [--no-xdp] [--allow IP|RANGE]... [--never-block IP|RANGE]... [--trusted-proxy IP|RANGE]... "
                 "[--auth-log P|journald] "
                 "[--access-log P] [--inline-check SOCKET|auto|off] [--inline-user NAME]... [--host-watch on|off] [--web-root DIR]... [--dns-log P] [--surge-min-syn N] [--surge-min-udp N] [--state-dir D] [--db FILE] [--db-max-mb N] [--ipv6-prefix N] "
                 "[--config-dir D] [--user NAME] [--log-level L] [--log-format text|json] [--json-log FILE [--json-log-events]]\n";
    std::cerr << "       sudo " << argv0 << " cleanup <iface>\n";
    std::cerr << "       sudo " << argv0 << " report [DB]   (report.md next to the database)\n";
    std::cerr << "       " << argv0 << " init-db [FILE]\n";
    std::cerr << "       " << argv0 << " --check-config [--config-dir DIR | rules.yaml [playbooks.yaml]]\n";
}
