// SPDX-License-Identifier: MIT
// The detection engine's entry point: reads the options, checks the host,
// opens the database, rules and bouncer-xdp's maps as root, switches user,
// then starts the log readers and kernel monitors and answers engine-cli
// until stopped. Each step lives in its own file:
//
//   options.cpp        command line
//   preflight.cpp      start-up checks and the banner
//   host_info.cpp      own addresses, gateways, never-block discovery
//   xdp_maps.cpp       bouncer-xdp's pinned maps
//   blocklist.cpp      block decisions and the kernel allowlist
//   event_sink.cpp     log, store, run rules and playbooks for each event
//   log_detectors.h    SSH and DNS log readers (web: http_detector.cpp)
//   kernel_events.cpp  ring buffer events, surge and metrics monitors
//   commands.cpp       engine-cli commands
//   control.cpp        control socket and console
//   check_config.cpp   --check-config
#include <signal.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <filesystem>

#include <atomic>
#include <ctime>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "blocklist.h"
#include "capdrop.h"
#include "check_config.h"
#include "commands.h"
#include "conn_reset.h"
#include "control.h"
#include "engine_log.h"
#include "event_sink.h"
#include "host_info.h"
#include "host_watch.h"
#include "list_manager.h"
#include "http_detector.h"
#include "inline_check.h"
#include "kernel_events.h"
#include "input_health.h"
#include "log_detectors.h"
#include "login_trust.h"
#include "logger.h"
#include "json_log.h"
#include "service_ports.h"
#include "notifier.h"
#include "options.h"
#include "packs.h"
#include "tuning.h"
#include "paths.h"
#include "playbook_runner.h"
#include "preflight.h"
#include "privdrop.h"
#include "rule_engine.h"
#include "sd_notify.h"
#include "storage.h"
#include "syscall_filter.h"
#include "xdp_maps.h"

namespace {

std::atomic<bool> g_running{true};
std::atomic<bool> g_reload{false};  // SIGHUP

// The folder a database file is in.
std::string db_folder(const std::string& db_path) {
    const auto slash = db_path.rfind('/');
    return slash == std::string::npos ? std::string(".") : db_path.substr(0, slash == 0 ? 1 : slash);
}

// exports/ in the database's folder: a private place the engine can write
// (the service's /var/lib/xdp-engine), unlike the current folder or /tmp.
std::string export_dir_for(const std::string& db_path) { return db_folder(db_path) + "/exports"; }

#ifndef XDP_ENGINE_VERSION
#define XDP_ENGINE_VERSION "unknown"
#endif

// `engine cleanup|report|init-db|lists-catalog|--check-config|--version`. nullopt if argv[1] isn't one
// of them (it's then the interface to run on).
std::optional<int> run_subcommand(int argc, char** argv) {
    const std::string cmd = argv[1];
    if (cmd == "--version" || cmd == "version") {
        std::cout << "xdp-engine " << XDP_ENGINE_VERSION << "\n";
        return 0;
    }
    if (cmd == "--check-config" || cmd == "check-config") {
        // [--config-dir DIR | DIR] or [rules.yaml [playbooks.yaml]]
        std::vector<std::string> rest(argv + 2, argv + argc);
        if (rest.size() >= 2 && rest[0] == "--config-dir") {
            paths::init_config_dir(rest[1]);
            rest.erase(rest.begin(), rest.begin() + 2);
        } else if (!rest.empty() && std::filesystem::is_directory(rest[0])) {
            paths::init_config_dir(rest[0]);
            rest.erase(rest.begin());
        }
        return check_config(!rest.empty() ? rest[0] : paths::config("rules.yaml"),
                            rest.size() > 1 ? rest[1] : paths::config("playbooks.yaml"));
    }
    if (cmd == "lists-catalog") {
        // The blocklists and provider databases known by name, one per
        // line: KIND<TAB>NAME<TAB>DESCRIPTION<TAB>URL (xdp-engine list).
        for (const auto& s : lists::catalog()) {
            std::cout << "list\t" << s.name << "\t" << s.description << "\t" << s.url << "\n";
        }
        for (const auto& s : lists::provider_catalog()) {
            std::cout << "providers\t" << s.name << "\t" << s.description << "\t" << s.url << "\n";
        }
        return 0;
    }
    if (cmd == "cleanup") {
        // ADR-0002: bouncer-xdp attaches the XDP program and detaches it.
        std::cerr << "engine no longer attaches the XDP program (see docs/adr/0002-bouncer-xdp-separation.md).\n";
        std::cerr << "Use: sudo ./build/bouncer-xdp cleanup " << (argc >= 3 ? argv[2] : "<iface>") << "\n";
        return 1;
    }
    if (cmd == "init-db") {
        // An empty, ready database, for local-api before the engine has run
        // (labs, tests). The engine does the same on start.
        const std::string path = argc > 2 ? argv[2] : "engine.db";
        try {
            Storage storage{path};
        } catch (const std::exception& e) {
            std::cerr << "init-db: " << e.what() << "\n";
            return 1;
        }
        std::cout << path << " is ready\n";
        return 0;
    }
    if (cmd == "report") {
        // engine report [DB]: report.md next to the database
        const std::string db = argc > 2 ? argv[2] : "engine.db";
        if (access(db.c_str(), R_OK) != 0) {
            std::cerr << "report: no database at " << std::filesystem::absolute(db).string()
                      << " (as a service: engine report /var/lib/xdp-engine/engine.db)\n";
            return 1;
        }
        Storage storage{db};
        const std::string out = db_folder(db) + "/report.md";
        storage.generate_report(out);
        std::cout << "Report written to " << std::filesystem::absolute(out).string() << "\n";
        std::cout << "=== Last 10 Alerts ===\n";
        storage.print_last_alerts(10, [](const std::string& msg) { std::cout << msg << "\n"; });
        return 0;
    }
    return std::nullopt;
}


// Kernel allowlist: loopback, this interface's addresses, the default
// gateways, then --allow.
std::vector<std::string> build_allowlist(const Options& o) {
    std::vector<std::string> allow{"127.0.0.1", "::1"};
    add_iface_ips(allow, o.iface);
    add_gateway_ips(allow);
    allow.insert(allow.end(), o.allow_extra.begin(), o.allow_extra.end());
    return allow;
}

// Never-block: everything on the allowlist, --never-block, and what a
// spoofed packet would most like to get blocked (resolvers, logged-in
// peers). Not added to the kernel allowlist itself, which would also exempt
// them from XDP rate limiting.
std::vector<std::string> build_never_block(const Options& o, const std::vector<std::string>& allow) {
    std::vector<std::string> nb = allow;
    nb.insert(nb.end(), o.never_block_extra.begin(), o.never_block_extra.end());
    nb.insert(nb.end(), o.trusted_proxies.begin(), o.trusted_proxies.end());
    for (auto& a : discover_never_block()) nb.push_back(a);
    return nb;
}

// ADR-0006/0015: after setup the engine keeps no capabilities, or with
// --user switches to that user keeping only CAP_DAC_READ_SEARCH (auth and
// web logs are usually root-only; it can read them without being able to
// change anything). Files a root run left behind go to that user first.
//
// The break-in watch adds CAP_KILL while it watches processes: its kill
// step stops another account's process. It never keeps
// CAP_DAC_READ_SEARCH for itself; files it then can't read are reported as
// changed without the details.
bool drop_privileges(const Options& o, const PreflightResult& pre, const std::vector<packs::Pack>& enabled_packs,
                     const HostWatch* host) {
    const bool kill = host && host->processes_watched();
    if (!pre.drop_target) {
        if (kill) {
            capdrop::drop_bounding_except({CAP_KILL});
            capdrop::drop_capabilities_to({CAP_KILL}, "[engine]");
        } else {
            capdrop::drop_bounding_except({});
            capdrop::drop_all_capabilities("[engine]");
        }
        return true;
    }
    for (const std::string& p : {o.db_path, o.db_path + "-wal", o.db_path + "-shm", o.state_dir}) {
        if (p.empty()) continue;
        if (auto e = privdrop::chown_tree(p, *pre.drop_target); !e.empty()) log_warn("chown " + e);
    }
    if (auto e = privdrop::drop_to(*pre.drop_target, {CAP_DAC_READ_SEARCH, CAP_KILL}, "[engine]"); !e.empty()) {
        std::cerr << "FAIL: could not switch to user " << o.run_as << ": " << e << "\n";
        return false;
    }
    capdrop::drop_if_not_needed(CAP_KILL, [kill] { return !kill; });
    // CAP_DAC_READ_SEARCH lets the engine read any file. Keep it only if the
    // user can't read a log without it (each log, and its folder, which is
    // listed to follow rotation).
    std::vector<std::string> unreadable;
    const bool dropped = capdrop::drop_if_not_needed(CAP_DAC_READ_SEARCH, [&] {
        std::vector<std::string> logs{o.auth_log, o.access_log, o.dns_log};
        for (const auto& pk : enabled_packs) logs.push_back(pk.log);
        for (const std::string& p : logs) {
            if (p.empty() || p == "journald") continue;
            const auto slash = p.rfind('/');
            const std::string dir = slash == std::string::npos ? "." : p.substr(0, slash == 0 ? 1 : slash);
            const int fd = open(p.c_str(), O_RDONLY | O_CLOEXEC);
            const bool file_ok = fd >= 0 || errno == ENOENT;
            if (fd >= 0) close(fd);
            DIR* d = opendir(dir.c_str());
            if (d) closedir(d);
            if (!file_ok || !d) unreadable.push_back(p);
        }
        return unreadable.empty();
    });
    if (dropped) {
        log_info("all logs readable as " + o.run_as + ": " +
                 (kill ? "only CAP_KILL kept (the break-in watch's kill step)" : "no capabilities kept"));
    } else {
        std::string list;
        for (const auto& p : unreadable) list += (list.empty() ? "" : ", ") + p;
        log_warn("keeping CAP_DAC_READ_SEARCH (read any file) to read " + list + "; give user " + o.run_as +
                 " read access (group adm, or an ACL) and it is dropped at the next start");
    }
    const bool journal = o.auth_log == "journald" ||
                         std::any_of(enabled_packs.begin(), enabled_packs.end(),
                                     [](const packs::Pack& pk) { return pk.log == "journald"; });
    if (journal && !privdrop::in_any_group({"systemd-journal", "adm", "wheel"})) {
        log_warn("user " + o.run_as + " is in none of systemd-journal, adm, wheel: journalctl will not show sshd's "
                 "entries (sudo usermod -aG systemd-journal " + o.run_as + ")");
    }
    return true;
}

// A playbook's block step: in detect mode, log and record what would have
// been blocked; in enforce mode, record the decision. 0 blocked, 1 skipped,
// -1 failed.
PlaybookRunner::BlockCallback make_block_step(BlockList& blocklist, Storage& storage, const std::atomic<bool>& enforce) {
    return [&blocklist, &storage, &enforce](const std::string& ip, const std::string& rule, int seconds) -> int {
        if (!addrpfx::parse(ip)) return -1;
        if (blocklist.allowlist_overlap(ip)) return 1;
        if (!enforce) {
            print_log("[DETECTED]", "would block " + ip + " for " + std::to_string(seconds) + "s (detect mode)",
                      "\x1b[34m", {{"ip", ip}, {"rule", rule}, {"ttl", std::to_string(seconds)}});
            storage.insert_action({get_iso_time_str(), ip, "detected", rule});
            return 1;
        }
        return blocklist.block(ip, rule, std::chrono::seconds(seconds), false, false) ? 0 : -1;
    };
}

// Block steps with `ports:` or `throttle:` (playbook_runner.h). Without
// bouncer-xdp's scoped_ips map (bouncer-nft, or an older bouncer-xdp) a
// port block blocks every port, and a slow-down is skipped: nothing else
// would enforce them.
PlaybookRunner::ScopedBlockCallback make_scoped_block_step(BlockList& blocklist, Storage& storage,
                                                          const std::atomic<bool>& enforce) {
    return [&blocklist, &storage, &enforce](const std::string& ip, const Alert& alert, int seconds,
                                            const BlockScope& sc, std::string& what) -> int {
        if (!addrpfx::parse(ip)) return -1;
        if (blocklist.allowlist_overlap(ip)) return 1;
        std::vector<scope::Port> ports = sc.service ? svcports::for_service(alert.service) : sc.ports;
        bool every_port = !sc.rate && ports.empty();  // a service with no known ports
        if (!every_port && !blocklist.scoped_available()) {
            if (sc.rate) {
                what = "slow-down needs bouncer-xdp";
                return 2;
            }
            every_port = true;
        }
        const std::string desc = every_port ? "block"
                                 : sc.rate  ? "throttle " + std::to_string(sc.rate) + "/s" +
                                                 (ports.empty() ? "" : " " + scope::format_ports(ports))
                                            : "block " + scope::format_ports(ports);
        if (!enforce) {
            print_log("[DETECTED]", "would " + desc + " " + ip + " for " + std::to_string(seconds) + "s (detect mode)",
                      "\x1b[34m", {{"ip", ip}, {"rule", alert.rule}, {"ttl", std::to_string(seconds)}});
            storage.insert_action({get_iso_time_str(), ip, "detected", alert.rule});
            return 1;
        }
        if (every_port) return blocklist.block(ip, alert.rule, std::chrono::seconds(seconds), false, false) ? 0 : -1;
        switch (blocklist.block_scoped(ip, ports, sc.rate, alert.rule, std::chrono::seconds(seconds), &what)) {
            case BlockList::Scoped::Recorded:
            case BlockList::Scoped::AlreadyBlocked:
            case BlockList::Scoped::KeptPortBlock:
                return 0;
            case BlockList::Scoped::Refused:
                return 1;
            case BlockList::Scoped::Failed:
                return -1;
        }
        return -1;
    };
}

int run_engine(const Options& o) {
    // Startup checks and the banner are for a person at a terminal; with
    // JSON logs they go to stderr so stdout stays one JSON object per line.
    std::ostream& diag = o.log_json ? std::cerr : std::cout;
    // Opened now, as root; "ready" goes once engine-cli can connect.
    const sdnotify::Notifier systemd;

    // Before anything that can take a while (the preflight waits for the
    // bouncer): SIGHUP's default action would end the engine. A reload asked
    // for this early runs once the engine is up.
    struct sigaction hup{};
    hup.sa_handler = [](int) { g_reload = true; };
    sigemptyset(&hup.sa_mask);
    sigaction(SIGHUP, &hup, nullptr);

    std::vector<std::string> allow = build_allowlist(o);
    const PreflightResult pre = run_preflight(o, diag);
    if (!pre.ok) return 1;
    // Forked now: still root, and no other thread yet.
    std::string reset_err;
    const auto conn_reset = connreset::Helper::start(pre.drop_target, reset_err);
    if (!conn_reset) log_warn("cannot start the connection reset helper (" + reset_err +
                              "): blocked addresses' open connections will stall instead of being reset");
    std::vector<std::string> never_block = build_never_block(o, allow);
    dedupe_addresses(allow);
    dedupe_addresses(never_block);
    print_banner(o, allow, never_block, diag);

    struct sigaction sa{};
    sa.sa_handler = [](int) { g_running = false; };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    std::atomic<bool> enforce_mode{o.enforce};
    const char* mode_str = o.enforce ? "ENFORCE" : "DETECT";
    try {
        // --- Setup, as root -------------------------------------------------
        // Before storage: it's told of every action until it closes.
        std::unique_ptr<jsonlog::Writer> json_log;
        Storage storage{o.db_path};
        {
            RetentionPolicy retention;
            retention.max_bytes = static_cast<int64_t>(o.db_max_mb * 1024 * 1024);
            storage.set_retention(retention);
        }
        // --json-log: alerts and actions as ECS JSON lines.
        if (!o.json_log.empty()) {
            json_log = std::make_unique<jsonlog::Writer>(o.json_log, o.json_log_events);
            if (const std::string why = json_log->open_now(); !why.empty()) {
                throw std::runtime_error("--json-log: can't open " + why);
            }
            storage.set_action_observer([j = json_log.get()](const ActionRecord& a) { j->action(a); });
            log_info("JSON log: " + o.json_log + (o.json_log_events ? " (alerts, actions and events)" : " (alerts and actions)"));
        }
        storage.insert_action({get_iso_time_str(), "", "mode_change", mode_str});
        struct timespec init_ts;
        clock_gettime(CLOCK_REALTIME, &init_ts);
        storage.insert_metrics(init_ts.tv_sec, 0, 0, 0, 0, 0, 0, 200, mode_str);

        // Rule packs (packs.h): their rules join rules.yaml's, their logs are
        // read below.
        const std::vector<packs::Pack> enabled_packs = packs::enabled();
        RuleEngine rules{paths::config("rules.yaml"), 0, packs::rule_sources(enabled_packs)};
        if (!enabled_packs.empty()) {
            diag << "Packs:     ";
            for (std::size_t i = 0; i < enabled_packs.size(); i++) {
                const auto& pk = enabled_packs[i];
                diag << (i ? ", " : "") << pk.name << (pk.reads == "none" ? "" : " (" + pk.log + ")");
            }
            diag << "\n";
        }
        rules.set_ipv6_prefix(static_cast<unsigned>(o.ipv6_prefix));
        XdpMaps maps = o.no_xdp ? XdpMaps::none(o.iface) : XdpMaps{o.iface};

        gid_t control_gid = static_cast<gid_t>(-1);
        std::string control_note;
        const int control_fd = open_control_socket(control_gid, control_note);
        if (control_fd < 0) log_warn("control socket unavailable, engine-cli won't work: " + control_note);
        else diag << "Control:   " << control_note << "\n";
        int inline_fd = -1;
        if (o.inline_check != "off") {
            const std::string path =
                o.inline_check == "auto" ? inlinecheck::default_path(control_socket_path()) : o.inline_check;
            std::string err;
            inline_fd = inlinecheck::open_socket(path, err);
            if (inline_fd < 0) log_warn("inline check unavailable, nginx can't ask before passing requests on: " + err);
            else {
                const std::string selinux = inlinecheck::label_for_nginx(path);
                diag << "Inline:    " << path << " (nginx auth_request; see deploy/nginx/)"
                     << (selinux.empty() ? "" : "; " + selinux) << "\n";
            }
        }

        // The break-in watch (host_watch.h): its process-event socket and
        // file watches need root, so they are opened now. Events go to the
        // rules once they are set up (host_events, below).
        std::function<void(const Event&)> host_events;
        std::unique_ptr<HostWatch> host;
        if (o.host_watch) {
            HostWatch::Options ho;
            ho.web_users = o.inline_users;
            ho.web_roots = o.web_roots.empty() ? HostWatch::default_web_roots() : o.web_roots;
            host = std::make_unique<HostWatch>(ho, [&host_events](const Event& e) {
                if (host_events) host_events(e);
            });
            diag << "Break-in:  " << host->describe() << "\n";
        }

        if (!drop_privileges(o, pre, enabled_packs, host.get())) return 1;
        if (auto e = syscall_filter::install(); !e.empty()) log_warn("system call filter not installed: " + e);

        // --- Detection and response ----------------------------------------
        BlockList blocklist{maps.allowed_fd(), maps.blocked_fd(), maps.stats_fd(), maps.proto_stats_fd(), allow,
                            &storage};
        blocklist.set_direct_prefix_limits([&maps] { return maps.bouncer_prefix_limits(); });
        blocklist.set_scoped_map(maps.scoped_fd(), maps.limits_fd());
        if (conn_reset) blocklist.set_on_block([&conn_reset](const lpm_key& k) { conn_reset->reset(k); });
        Notifier notifier;
        PlaybookRunner runner{
            paths::config("playbooks.yaml"),
            paths::config("known_ips.txt"),
            paths::config("blocklist.txt"),
            make_block_step(blocklist, storage, enforce_mode),
            [&storage](const ActionRecord& act) { storage.insert_action(act); },
            [&notifier](const Alert& a) { notifier.notify(a); },
            [&storage](const std::string& ip) { return storage.get_offense_count(ip); },
            [&storage](const std::string& ip) { storage.record_offense(ip); },
            packs::playbook_sources(enabled_packs)};
        {
            auto report = cross_check_config(rules, runner);
            for (const auto& w : report.warnings) xlog::warn("CONFIG", w);
            if (!report.errors.empty()) {
                std::string msg = "config cross-check failed (run ./build/engine --check-config):";
                for (const auto& e : report.errors) msg += "\n  " + e;
                throw std::runtime_error(msg);
            }
        }
        // Handed over before any reader thread starts.
        for (const auto& a : never_block) runner.ban_guard().add_never_block(a);

        EventSink sink{rules, runner, storage};
        // Each address's risk across services, remembered for weeks.
        RiskBook risk{[&storage](const RiskRow& r) { storage.save_risk(r); }};
        risk.load(storage.load_risk(evtime::now_ms() - RetentionPolicy{}.offenders_ms, RiskBook::kMaxTracked));
        sink.set_risk(&risk);
        sink.set_json_log(json_log.get());
        // Blocklists and the provider database (lists.h): downloaded once a
        // day by their own thread; in enforce mode the lists go to the
        // bouncers through local-api's /lists. Never what is allowlisted
        // or on the never-block list.
        ListManager list_mgr{o.state_dir.empty() ? "." : o.state_dir, &storage, enforce_mode,
                             [&blocklist, &runner](const std::string& r) -> std::optional<std::string> {
                                 if (auto a = blocklist.allowlist_overlap(r)) return "allowlist: " + *a;
                                 if (std::string p = runner.protection(r); !p.empty()) return p;
                                 return std::nullopt;
                             }};
        list_mgr.on_providers([&rules](std::shared_ptr<const AsnDb> db) { rules.set_providers(std::move(db)); });
        list_mgr.configure(lists::load_config());
        list_mgr.preload_providers();
        runner.set_listed([&list_mgr](const std::string& a) { return list_mgr.listed(a); });
        std::jthread lists_thread{[&list_mgr](std::stop_token st) { list_mgr.run(st); }};

        // Rules with long windows (a day of slow SSH guessing) pick up the
        // counts they had before this start, from the stored events.
        if (const int64_t window = rules.warm_window_ms(); window > 0) {
            const auto stored = storage.recent_events(evtime::now_ms() - window, rules.warm_types(), 500000);
            const std::size_t used = rules.warm_up(stored);
            if (used > 0) {
                xlog::info("RULES", std::to_string(used) + " stored event(s) from the last " +
                                        std::to_string(window / 3600000) + " h picked up by the rules",
                           {{"events", std::to_string(used)}});
            }
        }
        // A successful SSH login protects its address from automatic
        // blocks for a day (login_trust.h), before any rule sees it.
        LoginTrust login_trust;
        EventCallback on_event = [&sink, &login_trust, &runner, &host](const Event& e) {
            if (auto who = login_trust.observe(e)) {
                runner.trust(*who, LoginTrust::kTrustFor);
                xlog::info("TRUST", *who + " logged in over SSH: no automatic blocks for it for 24 h",
                           {{"ip", *who}});
            }
            sink(e);
            // A web request for a webshell the break-in watch found: the
            // address using it (HOST_WEBSHELL_USED).
            if (host && e.type.rfind("http_", 0) == 0 && !e.src_ip.empty() && host->any_webshells()) {
                if (const std::string file = host->webshell_for(e.target); !file.empty()) {
                    Event used = e;
                    used.type = "host_webshell_used";
                    used.source = "host";
                    used.detail = "requested " + file;
                    used.severity = 5;
                    used.persist = true;
                    used.score = 1;
                    sink(used);
                }
            }
        };
        // The break-in watch's kill step: in detect mode only says what it
        // would kill.
        runner.set_scoped_block(make_scoped_block_step(blocklist, storage, enforce_mode));
        runner.set_kill([&enforce_mode, &storage](const Alert& a) -> std::string {
            if (!enforce_mode) {
                print_log("[DETECTED]", "would kill process " + std::to_string(a.pid) + " (" + a.rule + ", detect mode)",
                          "\x1b[34m", {{"rule", a.rule}, {"pid", std::to_string(a.pid)}});
                storage.insert_action({get_iso_time_str(), "", "detected", a.rule + " kill " + std::to_string(a.pid)});
                return "detected: would kill " + std::to_string(a.pid);
            }
            const std::string r = HostWatch::kill_process(a.pid, a.pid_start);
            print_log(r.rfind("killed", 0) == 0 ? "[KILLED]" : "[KILL]", r + " (" + a.rule + ")", "\x1b[31m",
                      {{"rule", a.rule}, {"pid", std::to_string(a.pid)}, {"result", r}});
            return r;
        });
        std::jthread host_procs, host_files, host_socks, host_mods;
        if (host) {
            host_events = on_event;
            host_procs = std::jthread{[&host](std::stop_token st) { host->run_processes(st); }};
            host_files = std::jthread{[&host](std::stop_token st) { host->run_files(st); }};
            host_socks = std::jthread{[&host](std::stop_token st) { host->run_sockets(st); }};
            host_mods = std::jthread{[&host](std::stop_token st) { host->run_modules(st); }};
        }

        // --- Readers and monitors (each on its own thread) -------------------
        SshDetector ssh{o.auth_log, on_event, o.state_dir};
        std::jthread ssh_thread{[&ssh](std::stop_token st) { ssh.run(st); }};
        TrustedProxies trusted_proxies;
        for (const auto& p : o.trusted_proxies) trusted_proxies.add(p);
        HttpDetector http{o.access_log, rules, on_event, o.state_dir, trusted_proxies};  // starts its own thread
        std::unique_ptr<inlinecheck::Server> inline_check;
        if (inline_fd >= 0) {
            inline_check = std::make_unique<inlinecheck::Server>(
                inline_fd, std::make_shared<const inlinecheck::Rules>(inlinecheck::rules_for(rules, runner.playbooks())),
                [&http] { return http.classifier(); }, blocklist, enforce_mode, on_event, o.inline_users);
        }
        std::unique_ptr<DnsDetector> dns;
        std::jthread dns_thread;
        if (!o.dns_log.empty()) {
            dns = std::make_unique<DnsDetector>(o.dns_log, on_event, o.state_dir);
            dns_thread = std::jthread{[&dns](std::stop_token st) { dns->run(st); }};
        }
        // Is each log still being read? (input_health.h)
        InputHealth inputs;
        inputs.add("ssh", o.auth_log, false, ssh.status());
        // The web log is optional when it doesn't exist at start (the
        // default path on a host with no web server).
        inputs.add("web", o.access_log, true, http.status(), ::access(o.access_log.c_str(), F_OK) == 0);
        if (dns) inputs.add("dns", o.dns_log, false, dns->status());
        // Each rule pack's log: lines through the pack's parser, or (web
        // packs) through the web checks like nginx's access log.
        std::vector<std::unique_ptr<PackDetector>> pack_logs;
        std::vector<std::jthread> pack_threads;
        std::vector<std::unique_ptr<HttpDetector>> pack_webs;
        for (const auto& pk : enabled_packs) {
            if (pk.reads == "log") {
                pack_logs.push_back(std::make_unique<PackDetector>(pk, on_event, o.state_dir));
                PackDetector* d = pack_logs.back().get();
                pack_threads.emplace_back([d](std::stop_token st) { d->run(st); });
                inputs.add(pk.name, pk.log, false, d->status());
            } else if (pk.reads == "web") {
                if (pk.log == o.access_log) {
                    log_warn("pack " + pk.name + ": " + pk.log + " is already read as the web log (--access-log)");
                    continue;
                }
                auto parser = pk.parser ? std::make_shared<const LogParser>(pk.parser, pk.file) : nullptr;
                pack_webs.push_back(
                    std::make_unique<HttpDetector>(pk.log, rules, on_event, o.state_dir, trusted_proxies, parser));
                inputs.add(pk.name, pk.log, false, pack_webs.back()->status());
            }
        }
        inputs.set_on_change([&notifier](const std::string& input, InputState state, const std::string& text) {
            notifier.notify_text("input", text, {{"input", input}, {"state", input_state_name(state)}});
        });
        std::unique_ptr<KernelEventReader> kernel_events;
        std::unique_ptr<SurgeMonitor> surges;
        if (maps.present()) {
            kernel_events = std::make_unique<KernelEventReader>(maps.events_fd(), on_event, runner);
            surges = std::make_unique<SurgeMonitor>(maps.surge_fd(), o.surge_min_syn_pps, o.surge_min_udp_pps, on_event);
        }
        MetricsMonitor metrics{blocklist, storage, maps, enforce_mode, [&] {
            const auto losses = maps.event_losses();
            auto all = std::vector<std::pair<std::string, std::uint64_t>>{
                {"events_processed", sink.events_processed()},
                {"alerts_raised", sink.alerts_raised()},
                {"rule_eval_microseconds", sink.rule_eval_microseconds()},
                {"kernel_events_suppressed", losses.suppressed},
                {"kernel_events_lost", losses.lost},
                {"storage_rows_dropped", storage.dropped_rows()},
                {"storage_rows_skipped_low_disk", storage.skipped_rows()},
                {"forged_events_not_stored", sink.events_not_stored()},
                {"forged_alerts_not_stored", sink.alerts_not_stored()},
                {"rule_state_overflow", rules.tracking_overflow()},
                {"http_lines_oversized", http.oversized_dropped()},
                {"http_lines_unparsed", http.unparsed_lines()},
                {"http_lines_proxy_unattributed", http.proxy_unattributed()},
                {"inline_allowed", inline_check ? inline_check->allowed() : 0},
                {"inline_refused", inline_check ? inline_check->denied() : 0},
                {"inline_would_refuse", inline_check ? inline_check->would_deny() : 0},
                {"inline_decide_microseconds", inline_check ? inline_check->decide_nanoseconds() / 1000 : 0},
                {"inline_bodies_checked", inline_check ? inline_check->bodies_checked() : 0},
                {"webhooks_sent", notifier.sent()},
                {"webhooks_failed", notifier.failed()},
                {"webhooks_dropped", notifier.dropped()},
                {"alerts_severity_low", sink.alerts_of_severity(1)},
                {"alerts_severity_medium", sink.alerts_of_severity(2)},
                {"alerts_severity_high", sink.alerts_of_severity(3)},
                {"alerts_severity_critical", sink.alerts_of_severity(4)},
                {"json_log_lines", json_log ? json_log->lines() : 0},
                {"json_log_failed", json_log ? json_log->failed() : 0},
            };
            for (const auto& c : notifier.channel_stats()) {
                all.push_back({c.name + "_sent", c.sent});
                all.push_back({c.name + "_failed", c.failed});
                all.push_back({c.name + "_held", c.held});
            }
            for (auto& c : inputs.counters()) all.push_back(std::move(c));
            return all;
        }};

        log_info("watching " + o.iface +
                 (maps.present() ? " (XDP is attached by bouncer-xdp)" : " (no XDP: logs only, bouncer-nft enforces)") +
                 ". Commands: mode [detect|enforce|show] | allow <ip> | unallow <ip> | block <ip> | unblock <ip> | "
                 "list | stats | alerts | export [events|alerts|all] | approve <id> | deny <id> | reload | shutdown (help lists all)");

        // --- Commands, until stopped ----------------------------------------
        CommandHandler commands{storage, blocklist, runner, enforce_mode, g_running,
                                [&maps] { return maps.syn_limit(); }, export_dir_for(o.db_path)};
        commands.set_risk(&risk);
        commands.set_lists(&list_mgr);
        // engine-cli's changes to the rules (rule disable, ignore, ...),
        // kept in the state folder.
        const std::string tuning_file = o.state_dir.empty() ? "" : o.state_dir + "/tuning.yaml";
        commands.set_tuning(&rules, tuning_file);
        if (!tuning_file.empty()) {
            try {
                auto t = std::make_shared<const Tuning>(Tuning::load(tuning_file));
                if (!t->disabled.empty() || !t->simulate.empty() || !t->ignores.empty()) {
                    xlog::info("TUNING", std::to_string(t->disabled.size()) + " rule(s) off, " +
                                             std::to_string(t->simulate.size()) + " simulated, " +
                                             std::to_string(t->ignores.size()) + " ignore(s) (engine-cli rules)");
                }
                rules.set_tuning(std::move(t));
            } catch (const std::exception& e) {
                log_warn(std::string("rule changes not applied, the file is broken: ") + e.what());
            }
        }
        // Re-read rules.yaml, playbooks.yaml and the label lists (engine-cli
        // reload, or SIGHUP). All checked first; nothing changes on an error.
        std::mutex reload_mutex;
        auto reload = [&]() -> std::string {
            std::lock_guard<std::mutex> lock(reload_mutex);
            try {
                // Pack rules are read again; a pack turned on or off, or a
                // different log, takes a restart (the readers start then).
                const auto fresh_packs = packs::enabled();
                RuleEngine fresh_rules{paths::config("rules.yaml"), 0, packs::rule_sources(fresh_packs)};
                PlaybookRunner fresh_runner{paths::config("playbooks.yaml"), paths::config("known_ips.txt"),
                                            paths::config("blocklist.txt"), nullptr, nullptr, nullptr, nullptr, nullptr,
                                            packs::playbook_sources(fresh_packs)};
                auto report = cross_check_config(fresh_rules, fresh_runner);
                if (!report.errors.empty()) {
                    std::string msg = "reload refused, nothing changed:";
                    for (const auto& e : report.errors) msg += "\n  " + e;
                    return msg;
                }
                for (const auto& w : report.warnings) xlog::warn("CONFIG", w);
                auto classifier = std::make_shared<const HttpClassifier>(fresh_rules);
                http.set_classifier(classifier);
                for (auto& w : pack_webs) w->set_classifier(classifier);
                lists::Config fresh_lists = lists::load_config();
                const std::size_t fresh = rules.adopt_rules(fresh_rules);
                list_mgr.configure(std::move(fresh_lists));
                runner.adopt_config(fresh_runner);
                if (inline_check) {
                    inline_check->set_rules(std::make_shared<const inlinecheck::Rules>(
                        inlinecheck::rules_for(fresh_rules, fresh_runner.playbooks())));
                }
                const std::size_t n = fresh_rules.get_rules().size();
                std::string msg = "reloaded " + std::to_string(n) + " rules and " +
                                  std::to_string(fresh_runner.playbooks().size()) + " playbooks; " +
                                  (fresh == 0 ? std::string("every rule kept its counts")
                                              : std::to_string(fresh) + " new or changed rule(s) start counting afresh");
                auto pack_set = [](const std::vector<packs::Pack>& ps) {
                    std::string s;
                    for (const auto& pk : ps) s += pk.name + "=" + pk.log + ";";
                    return s;
                };
                if (pack_set(fresh_packs) != pack_set(enabled_packs)) {
                    msg += "; packs.yaml changed: restart the engine to read the logs of packs turned on or moved";
                }
                xlog::info("CONFIG", msg);
                return msg;
            } catch (const std::exception& e) {
                std::string msg = std::string("reload refused, nothing changed: ") + e.what();
                xlog::warn("CONFIG", msg);
                return msg;
            }
        };
        commands.set_reload(reload);
        commands.set_inputs([&inputs] { return inputs.describe(); });
        if (maps.present()) {
            commands.set_filter_status([&maps] {
                const std::uint32_t mode = maps.filter_mode();
                std::string out = std::string("Port filter: ") +
                                  (mode == FILTER_ON     ? "on (new connections to closed ports are dropped)"
                                   : mode == FILTER_TEST ? "test (nothing dropped; counting what would be)"
                                                         : "off") +
                                  "  [settings: /etc/xdp-engine/filter.yaml, check: xdp-engine filter]";
                const auto hits = maps.filter_hits();
                if (hits.empty()) return out + "\n  nothing " + (mode == FILTER_ON ? "dropped" : "counted") + " yet";
                out += std::string("\n  ") + (mode == FILTER_TEST ? "would have dropped" : "dropped") +
                       ", by port:";
                for (std::size_t i = 0; i < hits.size() && i < 20; i++) {
                    out += "\n    " + std::string(hits[i].proto == IPPROTO_UDP ? "udp/" : "tcp/") +
                           std::to_string(hits[i].port) + "  " + std::to_string(hits[i].count);
                }
                if (hits.size() > 20) out += "\n    (" + std::to_string(hits.size() - 20) + " more ports)";
                return out;
            });
        }
        // Never-block discovery again every minute: an admin who logs in
        // over SSH later, or a resolver from a new DHCP lease or VPN, is
        // covered too. Entries are only added.
        std::jthread never_block_thread{[&runner](std::stop_token st) {
            while (!st.stop_requested()) {
                for (int i = 0; i < 300 && !st.stop_requested(); i++) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(200));
                }
                if (st.stop_requested()) break;
                for (const auto& a : discover_never_block()) {
                    if (runner.add_never_block(a)) log_info("never-block: added " + a + " (seen since start)");
                }
            }
        }};
        std::jthread hup_thread{[&reload, &commands, &inputs](std::stop_token st) {
            for (unsigned n = 0; !st.stop_requested(); n++) {
                if (g_reload.exchange(false)) reload();
                commands.tick([](const std::string& s) { xlog::warn("MODE", s); });
                if (n % 10 == 0) inputs.check();  // every 2 s
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        }};
        ControlServer control{control_fd, control_gid, commands};
        systemd.send("READY=1");
        run_until_stopped(commands, g_running);
        systemd.send("STOPPING=1");

        log_info(maps.present() ? "shutting down (the XDP program and its blocks stay: bouncer-xdp owns them)"
                                : "shutting down (blocks stay: the bouncer owns them)");
        metrics.stop();
        storage.mark_offline(static_cast<uint64_t>(time(nullptr)));
        storage.insert_action({get_iso_time_str(), "", "engine_stop", "shutdown"});
        storage.flush();
        if (storage.dropped_rows() > 0) {
            xlog::warn("STORAGE",
                       "queue was full " + std::to_string(storage.dropped_rows()) +
                           " times; those events/alerts/actions were not saved",
                       {{"dropped", std::to_string(storage.dropped_rows())}});
        }
        // Threads stop and join here, in reverse order of creation.
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    // Everything the engine creates (engine.db, report.md, exports) holds
    // attacker IPs, usernames and block decisions: owner read/write, group
    // read, nothing for "other". (The control socket is tightened further.)
    umask(027);
    // Anything written with std::cout (CLI replies) leaves at once.
    std::cout << std::unitbuf;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    if (auto rc = run_subcommand(argc, argv)) return *rc;

    std::string error;
    auto opt = parse_options(std::vector<std::string>(argv + 1, argv + argc), std::cerr, error);
    if (!opt) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (!opt->config_dir.empty()) paths::init_config_dir(opt->config_dir);
    xlog::Logger::get().configure(opt->log_level, opt->log_json, isatty(STDOUT_FILENO));
    return run_engine(*opt);
}
