// SPDX-License-Identifier: MIT
#include <algorithm>
#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>
#include <regex>
#include <fstream>
#include <csignal>
#include <unordered_set>
#include <map>
#include <mutex>
#include <optional>
#include <filesystem>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/un.h>
#include <utmpx.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <bpf/bpf.h>
#include <sys/file.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <sys/socket.h>
#include <cstdint>
#include <cstring>
#include <deque>
#include <stdexcept>
#include <stop_token>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <numeric>

#include "common.h"
#include "capdrop.h"
#include "event.h"
#include "rule_engine.h"
#include "storage.h"
#include "playbook_runner.h"
#include "ban_guard.h"
#include "notifier.h"
#include "http_detector.h"
#include "log_tailer.h"
#include "journal_tailer.h"
#include "config_check.h"
#include "logger.h"
#include "http_events.h"
#include "dns_events.h"
#include "surge_detector.h"
#include "log_parser.h"
#include "event_time.h"
#include "text_util.h"
#include "utils.h"

using namespace std::chrono_literals;

static bool use_color = true;
static std::atomic<bool> g_running{true};
extern "C" void on_signal(int) { g_running = false; }

std::string get_iso_time_str() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", gmtime(&ts.tv_sec));
    return std::string(buf);
}

// All runtime output goes through logger.h: one flushed line per call,
// levels, and --log-format json (review F39).
void print_log(std::string tag, const std::string& msg, const std::string& color_code = "", xlog::Fields fields = {}) {
    if (tag.size() >= 2 && tag.front() == '[' && tag.back() == ']') tag = tag.substr(1, tag.size() - 2);
    xlog::Logger::get().write(xlog::Level::Info, tag, msg, fields, color_code);
}
void log_info(const std::string& msg) { xlog::info("INFO", msg); }
void log_warn(const std::string& msg) { xlog::warn("WARN", msg); }
void log(const std::string& msg) { log_info(msg); } // Compatibility

std::string ip_to_string(std::uint32_t ip_net) {
    char buf[INET_ADDRSTRLEN]{};
    in_addr addr{.s_addr = ip_net};
    inet_ntop(AF_INET, &addr, buf, sizeof buf);
    return buf;
}

std::optional<std::uint32_t> parse_ipv4_local(const std::string& text) {
    in_addr addr{};
    if (inet_pton(AF_INET, text.c_str(), &addr) != 1) return std::nullopt;
    return addr.s_addr;
}

void add_iface_ips(std::unordered_set<std::uint32_t>& allow, const std::string& ifname) {
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) {
        // Silent failure here means the engine's own interface IP never gets
        // auto-allowlisted, which can look like an unexplained self-lockout
        // later - worth a log line even though getifaddrs rarely fails.
        log_warn("getifaddrs() failed: " + std::string(std::strerror(errno)) +
                  " - this interface's own IP will not be auto-allowlisted");
        return;
    }
    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        if (ifa->ifa_addr->sa_family == AF_INET && std::string(ifa->ifa_name) == ifname) {
            auto* sa = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
            allow.insert(sa->sin_addr.s_addr);
        }
    }
    freeifaddrs(ifaddr);
}

void add_gateway_ips(std::unordered_set<std::uint32_t>& allow) {
    std::ifstream in("/proc/net/route");
    std::string line;
    std::getline(in, line);
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string iface, dest, gw;
        if (iss >> iface >> dest >> gw) {
            if (dest == "00000000") {
                unsigned int gw_ip;
                if (std::sscanf(gw.c_str(), "%X", &gw_ip) == 1 && gw_ip != 0) {
                    allow.insert(gw_ip);
                }
            }
        }
    }
}

bool check_process(const std::string& name) {
    DIR* dir = opendir("/proc");
    if (!dir) {
        log_warn("opendir(/proc) failed: " + std::string(std::strerror(errno)));
        return false;
    }
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_type == DT_DIR && std::isdigit(ent->d_name[0])) {
            std::string comm_path = std::string("/proc/") + ent->d_name + "/comm";
            std::ifstream comm_file(comm_path);
            if (comm_file.is_open()) {
                std::string comm;
                if (std::getline(comm_file, comm) && comm == name) {
                    closedir(dir);
                    return true;
                }
            }
        }
    }
    closedir(dir);
    return false;
}

template <typename K, typename V>
bool map_update(int fd, const K& key, const V& value, __u64 flags = BPF_ANY) {
    return bpf_map_update_elem(fd, &key, &value, flags) == 0;
}

struct RingBufDeleter {
    void operator()(struct ring_buffer* rb) const { ring_buffer__free(rb); }
};
using RingBufPtr = std::unique_ptr<struct ring_buffer, RingBufDeleter>;

class BlockList {
public:
    // ADR-0002: blocked_fd here is opened read-only in spirit (engine never
    // writes to it anymore) - it's only used by print_blocked() to report
    // whether bouncer-xdp has actually applied a decision yet. allowed_fd is
    // still writable: the allowlist isn't an enforcement decision, it's a
    // safety rail engine itself needs to consult before even proposing a
    // block (see block() below), so engine keeps owning it.
    BlockList(int allowed_fd, int blocked_fd, int stats_fd, int proto_stats_fd, const std::unordered_set<std::uint32_t>& allow, Storage* storage = nullptr)
    : allowed_fd_{allowed_fd}, blocked_fd_{blocked_fd}, stats_fd_{stats_fd}, proto_stats_fd_{proto_stats_fd}, storage_{storage},
      host_{[]{ char buf[256]; return gethostname(buf, sizeof(buf)) == 0 ? std::string(buf) : std::string("local"); }()} {
        for (std::uint32_t ip : allow) {
            allow_ip(ip);
        }
    }

    bool allow_ip(std::uint32_t ip) {
        std::uint8_t dummy = 1;
        if (map_update(allowed_fd_, ip, dummy)) {
            print_log("[ALLOWED]", ip_to_string(ip));
            return true;
        }
        return false;
    }

    bool unallow_ip(std::uint32_t ip) {
        return bpf_map_delete_elem(allowed_fd_, &ip) == 0;
    }

    bool is_allowed(std::uint32_t ip) const {
        std::uint8_t dummy = 0;
        return (bpf_map_lookup_elem(allowed_fd_, &ip, &dummy) == 0);
    }

    // ADR-0002: this no longer touches the kernel map directly. It only
    // writes the decision to storage - bouncer-xdp picks it up on its next
    // poll of GET /decisions and applies it. Actual enforcement therefore
    // lags this call by up to bouncer-xdp's poll interval (default 2s).
    bool block(std::uint32_t ip, std::string_view reason, std::chrono::seconds duration = std::chrono::seconds(600), bool detect_only = false, bool manual = false) {
        if (detect_only) return false;
        if (is_allowed(ip)) {
            log_warn("refusing to block allow-listed " + ip_to_string(ip));
            return false;
        }
        if (!storage_) {
            log_warn("no storage attached - cannot persist block decision for " + ip_to_string(ip));
            return false;
        }

        std::string label = manual ? "manual" : "automatic";
        print_log("[BLOCKED]", ip_to_string(ip) + " ttl=" + std::to_string(duration.count()) + "s " + label +
                   " (decision recorded, bouncer-xdp will enforce)", "\x1b[31m",
                  {{"ip", ip_to_string(ip)}, {"ttl", std::to_string(duration.count())}, {"kind", label}});

        long long expires_unix = (duration.count() > 0)
            ? static_cast<long long>(std::time(nullptr)) + duration.count()
            : 0;
        storage_->insert_decision({ip_to_string(ip), "block", std::string(reason), std::string(reason), expires_unix, static_cast<int>(duration.count()), host_});
        return true;
    }

    void unblock(std::uint32_t ip) {
        print_log("[RELEASE]", ip_to_string(ip) + " (manual unblock, decision recorded)");
        if (storage_) {
            storage_->insert_decision({ip_to_string(ip), "unblock", "manual unblock", "", 0, 0, host_});
        }
    }

    // Manual IPv6 decisions (docs/adr/0013-ipv6-proxy-blocking.md). Storage-
    // only, same as block()/unblock() above once ADR-0002 stopped engine
    // touching blocked_ips directly - but with no equivalent of
    // is_allowed() to consult first: allowed_fd_ is a kernel BPF map keyed
    // by a 32-bit IPv4 address (ADR-0008's Known gap - "allowed_ips...
    // remain IPv4-only"), so there's no way to check an IPv6 address
    // against it at all. This skips that safety rail entirely rather than
    // silently treating "can't check" as either answer - a real, stated
    // limitation of a manual IPv6 block, not an oversight. ip must already
    // be a canonical IPv6 string (utils.h's canonicalize_ip()) - this
    // class doesn't parse, the caller already had to in order to route
    // here instead of to block()/unblock() above.
    bool block_ipv6(const std::string& ip, std::string_view reason,
                    std::chrono::seconds duration = std::chrono::seconds(600)) {
        if (!storage_) {
            log_warn("no storage attached - cannot persist block decision for " + ip);
            return false;
        }
        print_log("[BLOCKED]", ip + " ttl=" + std::to_string(duration.count()) +
                   "s manual (IPv6 - decision recorded; bouncer-proxy can enforce it, "
                   "bouncer-xdp/bouncer-nft cannot, and it was not checked against the "
                   "IPv4-only allowlist - see docs/adr/0013-ipv6-proxy-blocking.md)",
                   "\x1b[31m");
        long long expires_unix = (duration.count() > 0)
            ? static_cast<long long>(std::time(nullptr)) + duration.count()
            : 0;
        storage_->insert_decision({ip, "block", std::string(reason), std::string(reason),
                                    expires_unix, static_cast<int>(duration.count()), host_});
        return true;
    }

    void unblock_ipv6(const std::string& ip) {
        print_log("[RELEASE]", ip + " (manual unblock, decision recorded)");
        if (storage_) {
            storage_->insert_decision({ip, "unblock", "manual unblock", "", 0, 0, host_});
        }
    }

    // ADR-0002: the authoritative "should this IP be blocked" answer now
    // lives in storage's decisions, not the kernel map (bouncer-xdp owns
    // that and only mirrors it there). This reads the decisions and, for
    // each, does a read-only lookup against the pinned blocked_ips map to
    // show whether bouncer-xdp has actually caught up yet.
    void print_blocked(std::function<void(const std::string&)> out) {
        if (!storage_) { out("Active Blocks: <storage unavailable>"); return; }
        auto decisions = storage_->get_active_decisions();
        long long now_unix = static_cast<long long>(std::time(nullptr));

        out("Active Blocks (decisions; bouncer-xdp enforces within its poll interval):");
        if (decisions.empty()) { out("  <none>"); return; }

        for (const auto& d : decisions) {
            long long left = d.expires_at_unix - now_unix;
            if (left < 0) left = 0;
            std::string exp = (d.expires_at_unix == 0) ? "permanent" : std::to_string(left) + "s left";

            std::string enforced = "[pending]";
            if (auto ip = parse_ipv4_local(d.ip)) {
                struct block_record rec;
                if (bpf_map_lookup_elem(blocked_fd_, &*ip, &rec) == 0) enforced = "[enforced]";
            } else if (d.ip.find(':') != std::string::npos) {
                // An IPv6 decision (docs/adr/0013-ipv6-proxy-blocking.md):
                // "[pending]" would wrongly imply bouncer-xdp will catch up
                // to it eventually - it never will, blocked_ips is a
                // 32-bit-keyed BPF map (ADR-0008's Known gap). Only
                // bouncer-proxy can enforce this one.
                enforced = "[IPv6 - bouncer-proxy only, not bouncer-xdp/bouncer-nft]";
            }
            out("  " + d.ip + " (" + exp + ", " + d.reason + ") " + enforced);
        }
    }

    std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t> get_stats() {
        // A per-CPU map lookup writes one u64 per possible CPU: the buffer
        // must be that big or the kernel writes past it (it used to be a
        // fixed 256-slot array).
        int ncpus = libbpf_num_possible_cpus();
        if (ncpus < 1) ncpus = 1;
        std::vector<std::uint64_t> vals(static_cast<std::size_t>(ncpus), 0);
        auto sum_key = [&](int fd, std::uint32_t key) -> std::uint64_t {
            std::fill(vals.begin(), vals.end(), 0);
            if (bpf_map_lookup_elem(fd, &key, vals.data()) != 0) return 0;
            std::uint64_t total = 0;
            for (auto v : vals) total += v;
            return total;
        };
        std::uint64_t dropped = sum_key(stats_fd_, 0), passed = sum_key(stats_fd_, 1);
        std::uint64_t tcp = sum_key(proto_stats_fd_, 0), udp = sum_key(proto_stats_fd_, 1);
        std::uint64_t icmp = sum_key(proto_stats_fd_, 2), other = sum_key(proto_stats_fd_, 3);
        return {dropped, passed, tcp, udp, icmp, other};
    }

    void print_stats(std::function<void(const std::string&)> out) {
        auto [dropped, passed, tcp, udp, icmp, other] = get_stats();
        std::ostringstream oss;
        oss << "Stats: dropped=" << dropped << " passed=" << passed 
            << " | Proto: TCP=" << tcp << " UDP=" << udp << " ICMP=" << icmp << " Other=" << other;
        out(oss.str());
    }

private:
    // No sweep_loop anymore: expiry is decided by the Local API's SQL query
    // (get_active_decisions filters to non-expired rows) and enforced by
    // bouncer-xdp simply no longer finding an expired IP in the next poll's
    // result set, so it deletes it from blocked_ips itself. Nothing in this
    // process needs to touch the kernel map's expiry on a timer anymore.

    int allowed_fd_;
    int blocked_fd_;
    int stats_fd_;
    int proto_stats_fd_;
    Storage* storage_;
    std::string host_;
};

class XdpEngine {
public:
    // ADR-0002: engine no longer loads xdp_prog.bpf.c or attaches it itself.
    // bouncer-xdp owns the attach and pins every map it defines under
    // XDP_ENGINE_PIN_DIR; engine just opens what it needs from there. This
    // means bouncer-xdp must be started (on this interface) before engine -
    // see README.md.
    XdpEngine(const std::string& /*obj_path*/, const std::string& ifname) : ifname_{ifname} {
        const unsigned ifindex = if_nametoindex(ifname.c_str());
        if (ifindex == 0) throw std::runtime_error("no such interface: " + ifname);

        auto open_pinned = [](const char* name) {
            std::string path = std::string(XDP_ENGINE_PIN_DIR) + "/" + name;
            return bpf_obj_get(path.c_str());
        };

        allowed_fd_ = open_pinned("allowed_ips");
        blocked_fd_ = open_pinned("blocked_ips");
        if (allowed_fd_ < 0 || blocked_fd_ < 0) {
            throw std::runtime_error(
                "could not open pinned maps under " + std::string(XDP_ENGINE_PIN_DIR) +
                " - is bouncer-xdp running on " + ifname + "? Start it first: sudo ./bouncer-xdp " + ifname);
        }

        stats_fd_       = open_pinned("stats");
        events_fd_      = open_pinned("events");
        limits_fd_      = open_pinned("limits");
        proto_stats_fd_ = open_pinned("proto_stats");
        surge_fd_       = open_pinned("surge");
        if (surge_fd_ < 0) {
            log_warn("the loaded XDP program has no 'surge' map - it is older than this engine. "
                     "Flood totals, UDP scans and ICMP sweeps need the new one: sudo ./bouncer-xdp cleanup " +
                     ifname + ", then start bouncer-xdp again");
        }

        set_limit(200);
    }

    int allowed_fd() const { return allowed_fd_; }
    int blocked_fd() const { return blocked_fd_; }
    int stats_fd() const { return stats_fd_; }
    int events_fd() const { return events_fd_; }
    int proto_stats_fd() const { return proto_stats_fd_; }
    int surge_fd() const { return surge_fd_; }
    std::string get_ifname() const { return ifname_; }
    int get_limit() const { return limit_; }

    void set_limit(std::uint32_t limit) {
        if (limits_fd_ >= 0) {
            std::uint32_t zero = 0;
            if (!map_update(limits_fd_, zero, limit)) {
                log_warn("Failed to set limit");
            } else {
                limit_ = limit;
                log_info("SYN rate limit set to " + std::to_string(limit) + "/s");
            }
        }
    }

private:
    std::string ifname_;
    // No bpf_object/bpf_link members anymore: all fds below come from
    // bpf_obj_get() on bouncer-xdp's pins, which outlive this process
    // regardless of whether engine holds them open.
    int allowed_fd_{-1}, blocked_fd_{-1}, stats_fd_{-1}, events_fd_{-1}, limits_fd_{-1}, proto_stats_fd_{-1}, surge_fd_{-1};
    int limit_{200};
};

using EventCallback = std::function<void(const Event&)>;

class SshDetector {
public:
    // The envelope regex used to be hardcoded right here; it now lives in
    // parsers/s01-parse/ssh-auth.yaml (see docs/adr/0003-staged-parser-
    // pipeline.md) and is loaded through LogParser instead.
    // `path` is a log file, or "journald" to read sshd's journal entries.
    // `state_dir` (may be empty) keeps the read position across restarts.
    SshDetector(std::string path, EventCallback cb, std::string state_dir = "")
        : cb_(std::move(cb)),
          parser_("parsers/s01-parse/ssh-auth.yaml") {
        auto on_line = [this](const std::string& line) { handle_line(line); };
        if (path == "journald") journal_ = std::make_unique<JournalTailer>(on_line, state_dir);
        else tailer_ = std::make_unique<LogTailer>(std::move(path), on_line, state_dir);
    }

    void run(std::stop_token st) {
        if (journal_) journal_->run(st);
        else tailer_->run(st);
    }

private:
    void handle_line(const std::string& line) {
        ParsedLine p;
        if (!parser_.parse_line(line, p)) return;

        auto ip_it = p.fields.find("ip");
        // IPv4 only for now (IPv6 parity is a later phase): v6 sources parse
        // but are not turned into events.
        if (ip_it == p.fields.end() || !parse_ipv4_local(ip_it->second)) return;

        // Same construction as replay-cli (http_events.h).
        Event e = event_from_typed_line(p, parser_.source(), evtime::now_ms());
        if (cb_) cb_(e);
    }
    EventCallback cb_;
    LogParser parser_;
    std::unique_ptr<LogTailer> tailer_;
    std::unique_ptr<JournalTailer> journal_;
};

// --dns-log: a dnsmasq-style query log, tailed like the others.
class DnsDetector {
public:
    DnsDetector(std::string path, EventCallback cb, std::string state_dir)
        : cb_(std::move(cb)), parser_("parsers/s01-parse/dns-query.yaml"),
          tailer_(std::move(path), [this](const std::string& line) { handle_line(line); }, std::move(state_dir)) {}
    void run(std::stop_token st) { tailer_.run(st); }

private:
    void handle_line(const std::string& line) {
        ParsedLine p;
        if (!parser_.parse_line(line, p)) return;
        auto ip_it = p.fields.find("ip");
        if (ip_it == p.fields.end() || !parse_ipv4_local(ip_it->second)) return;
        if (cb_) cb_(dns_event_from_line(p, parser_.source(), evtime::now_ms()));
    }
    EventCallback cb_;
    LogParser parser_;
    LogTailer tailer_;
};

// `engine --check-config [rules.yaml] [playbooks.yaml]`: loads and checks
// everything the engine would load, without root, BPF or the database.
static int check_config(const std::string& rules_path, const std::string& playbooks_path) {
    int problems = 0;
    auto fail = [&](const std::string& m) {
        std::cout << "ERROR: " << m << "\n";
        std::size_t listed = 0;
        for (std::size_t pos = m.find("\n  "); pos != std::string::npos; pos = m.find("\n  ", pos + 1)) listed++;
        problems += listed ? static_cast<int>(listed) : 1;
    };
    std::unique_ptr<RuleEngine> rules;
    std::unique_ptr<PlaybookRunner> playbooks;
    try {
        rules = std::make_unique<RuleEngine>(rules_path);
        std::cout << "ok: " << rules_path << " (" << rules->get_rules().size() << " rules)\n";
    } catch (const std::exception& e) { fail(e.what()); }
    try {
        playbooks = std::make_unique<PlaybookRunner>(playbooks_path, "/dev/null", "/dev/null", nullptr, nullptr,
                                                     nullptr, nullptr, nullptr);
        std::cout << "ok: " << playbooks_path << " (" << playbooks->playbooks().size() << " playbooks)\n";
    } catch (const std::exception& e) { fail(e.what()); }
    for (const char* parser : {"parsers/s01-parse/ssh-auth.yaml", "parsers/s01-parse/nginx-access.yaml",
                               "parsers/s01-parse/dns-query.yaml"}) {
        try {
            LogParser p(parser);
            std::cout << "ok: " << parser << " (" << p.pattern_count() << " patterns)\n";
            if (std::string(parser).find("ssh") != std::string::npos) {
                const auto& known = known_event_types();
                for (const auto& t : p.emit_types()) {
                    if (std::find(known.begin(), known.end(), t) == known.end()) {
                        fail(std::string(parser) + ": emit_type '" + t + "' is not a known event type");
                    }
                }
            }
        } catch (const std::exception& e) { fail(std::string(parser) + ": " + e.what()); }
    }
    if (rules && playbooks) {
        auto report = cross_check_config(*rules, *playbooks);
        for (const auto& w : report.warnings) std::cout << "warning: " << w << "\n";
        for (const auto& e : report.errors) fail(e);
        for (const auto& r : rules->get_rules()) {
            std::cout << "  " << r.name << ": " << r.action;
            if (r.action == "block" && r.spoofable) {
                std::cout << ", scored first (source can be forged), then at most "
                          << playbooks->ban_guard().config().spoofable_max_block_seconds << "s, never escalated";
            } else if (r.action == "block") {
                Alert a;
                a.rule = r.name;
                a.block_seconds = r.block_seconds;
                std::cout << " " << playbooks->ladder_seconds(a, 0) << "s, then " << playbooks->ladder_seconds(a, 1)
                          << "s, then " << playbooks->ladder_seconds(a, 2) << "s";
            }
            std::cout << "\n";
        }
    }
    std::cout << (problems ? "config has " + std::to_string(problems) + " problem(s)\n" : std::string("config OK\n"));
    return problems ? 1 : 0;
}

int main(int argc, char** argv) {
    // Everything the engine creates (engine.db, report.md, exports) holds
    // attacker IPs, usernames and block decisions: owner read/write, group
    // read, nothing for "other". (The control socket is tightened further below.)
    umask(027);
    // Anything still written with std::cout (CLI replies) leaves at once.
    std::cout << std::unitbuf;

    if (argc < 2) {
        std::cerr << "Usage: sudo " << argv[0] << " <iface> [--enforce] [--allow IP]... [--never-block IP]... [--auth-log P|journald] [--access-log P] [--dns-log P] [--surge-min-syn N] [--surge-min-udp N] [--state-dir D] [--log-level L] [--log-format text|json]\n";
        std::cerr << "       sudo " << argv[0] << " cleanup <iface>\n";
        std::cerr << "       sudo " << argv[0] << " reset\n";
        std::cerr << "       sudo " << argv[0] << " report\n";
        std::cerr << "       " << argv[0] << " --check-config [rules.yaml] [playbooks.yaml]\n";
        return 1;
    }

    std::string cmd_or_iface = argv[1];

    if (cmd_or_iface == "--check-config" || cmd_or_iface == "check-config") {
        return check_config(argc > 2 ? argv[2] : "rules.yaml", argc > 3 ? argv[3] : "playbooks.yaml");
    }

    if (cmd_or_iface == "cleanup") {
        // ADR-0002: engine no longer loads/attaches the XDP program - bouncer-xdp
        // does, and owns detaching it too.
        std::cerr << "engine no longer attaches the XDP program (see docs/adr/0002-bouncer-xdp-separation.md).\n";
        std::cerr << "Use: sudo ./bouncer-xdp cleanup " << (argc >= 3 ? argv[2] : "<iface>") << "\n";
        return 1;
    }

    if (cmd_or_iface == "reset") {
        // Only engine's own control socket is engine's to clean up now; the
        // pinned maps/link under XDP_ENGINE_PIN_DIR belong to bouncer-xdp.
        std::cout << "Note: pinned maps/link are owned by bouncer-xdp now - use "
                     "'sudo ./bouncer-xdp cleanup <iface>' to remove those.\n";
        unlink("/run/xdp_engine.sock");
        return 0;
    }

    if (cmd_or_iface == "report") {
        Storage storage{"engine.db"};
        storage.generate_report("report.md");
        std::cout << "Report written to report.md\n";
        
        auto print = [](const std::string& msg) { std::cout << msg << "\n"; };
        std::cout << "=== Last 10 Alerts ===\n";
        storage.print_last_alerts(10, print);
        return 0;
    }

    // Normal Start
    std::string iface = cmd_or_iface;
    std::unordered_set<std::uint32_t> allow{*parse_ipv4_local("127.0.0.1")};
    add_iface_ips(allow, iface);
    add_gateway_ips(allow);

    std::unordered_set<std::uint32_t> extra_never_block;
    std::atomic<bool> enforce_mode{false};
    std::string auth_log;
    if (access("/var/log/secure", R_OK) == 0) auth_log = "/var/log/secure";
    else if (access("/var/log/auth.log", R_OK) == 0) auth_log = "/var/log/auth.log";
    else auth_log = "journald";  // sshd logging only to the systemd journal
    // Where log read positions are kept across restarts (review F23).
    std::string state_dir = "state";
    std::string access_log = "/var/log/nginx/access.log";
    std::string dns_log;  // optional: --dns-log
    // Floor for a flood from many sources to count (packets/s, all sources).
    double surge_min_syn_pps = 500, surge_min_udp_pps = 250;

    use_color = isatty(STDOUT_FILENO);
    xlog::Level log_level = xlog::Level::Info;
    bool log_json = false;

    for (int i = 2; i < argc; i++) {
        std::string_view arg{argv[i]};
        if (arg == "--allow" && i + 1 < argc) {
            if (auto ip = parse_ipv4_local(argv[++i])) allow.insert(*ip);
        } else if (arg == "--never-block" && i + 1 < argc) {
            if (auto ip = parse_ipv4_local(argv[++i])) extra_never_block.insert(*ip);
            else std::cerr << "WARN: --never-block ignoring invalid IPv4 address " << argv[i] << "\n";
        } else if (arg == "--enforce") {
            enforce_mode = true;
        } else if ((arg == "--ttl" || arg == "--threshold" || arg == "--window") && i + 1 < argc) {
            // Never had an effect: thresholds, windows and block lengths
            // come from rules.yaml (see ./engine --check-config).
            std::cerr << "WARN: " << arg << " is ignored; set it per rule in rules.yaml\n";
            ++i;
        } else if (arg == "--log-level" && i + 1 < argc) {
            if (!xlog::parse_level(argv[++i], log_level)) {
                std::cerr << "error: --log-level must be debug, info, warn or error\n";
                return 1;
            }
        } else if (arg == "--log-format" && i + 1 < argc) {
            std::string f = argv[++i];
            if (f != "text" && f != "json") {
                std::cerr << "error: --log-format must be text or json\n";
                return 1;
            }
            log_json = (f == "json");
        } else if (arg == "--auth-log" && i + 1 < argc) {
            auth_log = argv[++i];
        } else if (arg == "--state-dir" && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (arg == "--access-log" && i + 1 < argc) {
            access_log = argv[++i];
        } else if (arg == "--dns-log" && i + 1 < argc) {
            dns_log = argv[++i];
        } else if (arg == "--surge-min-syn" && i + 1 < argc) {
            surge_min_syn_pps = std::stod(argv[++i]);
        } else if (arg == "--surge-min-udp" && i + 1 < argc) {
            surge_min_udp_pps = std::stod(argv[++i]);
        } else {
            std::cerr << "error: unknown option " << arg << " (run without arguments for usage)\n";
            return 1;
        }
    }

    xlog::Logger::get().configure(log_level, log_json, use_color);
    // Startup checks and the banner are for a person at a terminal; with
    // JSON logs they go to stderr so stdout stays one JSON object per line.
    std::ostream& diag = log_json ? std::cerr : std::cout;

    bool all_pass = true;
    auto check_fail = [&](const std::string& msg) {
        std::cerr << "FAIL: " << msg << "\n";
        all_pass = false;
    };

    if (getuid() != 0) check_fail("Not running as root. Fix: use sudo");
    else diag << "PASS: Running as root\n";

    struct utsname buffer;
    if (uname(&buffer) == 0) diag << "PASS: Kernel " << buffer.release << "\n";
    else check_fail("uname failed");
    
    if (access("/sys/kernel/btf/vmlinux", R_OK) == 0) diag << "PASS: BTF file found\n";
    else check_fail("BTF file missing. Fix: install kernel headers");

    unsigned int ifindex = if_nametoindex(iface.c_str());
    if (ifindex > 0) diag << "PASS: Interface " << iface << " exists\n";
    else check_fail("Interface " + iface + " not found");

    if (check_process("sshd")) diag << "PASS: sshd is running\n";
    else check_fail("sshd not running. Fix: sudo systemctl start sshd");

    if (check_process("rsyslogd")) diag << "PASS: rsyslogd is running\n";
    else diag << "WARN: rsyslogd not running (journal-only setups do not populate /var/log by default)\n";

    if (auth_log == "journald") {
        if (system("command -v journalctl >/dev/null 2>&1") == 0) diag << "PASS: reading sshd from journald\n";
        else check_fail("--auth-log journald but journalctl is not installed");
    } else if (access(auth_log.c_str(), R_OK) == 0) {
        diag << "PASS: " << auth_log << " readable\n";
    } else {
        check_fail(auth_log + " not readable. Fix: ensure rsyslog is logging auth authpriv to it, or use --auth-log journald");
    }
    if (!state_dir.empty()) {
        if (mkdir(state_dir.c_str(), 0700) != 0 && errno != EEXIST) {
            check_fail("cannot create state dir " + state_dir + " (log positions won't survive restarts)");
        }
    }

    if (access(access_log.c_str(), R_OK) == 0) diag << "PASS: " << access_log << " readable\n";
    else diag << "WARN: " << access_log << " not readable\n";
    if (!dns_log.empty()) {
        if (access(dns_log.c_str(), R_OK) == 0) diag << "PASS: " << dns_log << " readable\n";
        else diag << "WARN: " << dns_log << " not readable (DNS_TUNNEL will see nothing until it is)\n";
    }

    auto check_ssh_conf = [&](const std::string& p) {
        std::ifstream f(p);
        std::string line;
        while (std::getline(f, line)) {
            if (line.find("PasswordAuthentication") != std::string::npos && line[0] != '#') return line;
        }
        return std::string("");
    };
    std::string pwd_auth = check_ssh_conf("/etc/ssh/sshd_config");
    if (pwd_auth.empty()) {
        std::error_code ec;
        if (std::filesystem::exists("/etc/ssh/sshd_config.d", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/etc/ssh/sshd_config.d", ec)) {
            pwd_auth = check_ssh_conf(entry.path());
            if (!pwd_auth.empty()) break;
        }
        }
    }
    if (pwd_auth.find("yes") != std::string::npos) diag << "PASS: " << pwd_auth << "\n";
    else diag << "WARN: PasswordAuth not explicitly 'yes'. Failed password lines will not appear in logs if disabled!\n";

    if (ifindex > 0) {
        // Post-ADR-0002, bouncer-xdp - not engine - owns attaching the XDP
        // program, and it stays attached across restarts by design (that's
        // the whole point of pinning the link). So an attached program here
        // is the *expected*, healthy state, not a conflict: this used to
        // check for "no existing XDP program" (back when engine attached
        // its own), which would now spuriously fail on every normal
        // startup. What engine actually needs is for bouncer-xdp's pinned
        // maps to exist - XdpEngine's constructor will bpf_obj_get() them
        // and throw if they're missing - so check for that instead, which
        // gives a much more actionable failure than "XDP already attached"
        // ever did.
        std::string link_pin = std::string(XDP_ENGINE_PIN_DIR) + "/link_xdp_firewall";
        if (access(link_pin.c_str(), F_OK) == 0) {
            diag << "PASS: bouncer-xdp is attached to " << iface
                      << " (pinned maps found under " << XDP_ENGINE_PIN_DIR << ")\n";
        } else {
            check_fail("bouncer-xdp is not attached to " + iface + " yet - no pinned link found under " +
                       std::string(XDP_ENGINE_PIN_DIR) + ". Fix: start it first: sudo ./bouncer-xdp " + iface);
        }
    }

    if (!all_pass) return 1;

    // Never-block: everything on the kernel allowlist, plus addresses a
    // spoofed packet would most like to get us to block. These are not
    // added to the kernel allowlist itself, which would also exempt them
    // from XDP rate limiting.
    std::unordered_set<std::uint32_t> never_block = allow;
    never_block.insert(extra_never_block.begin(), extra_never_block.end());
    {
        // systemd-resolved points /etc/resolv.conf at its 127.0.0.53 stub;
        // the real upstream resolvers are in its own resolv.conf.
        for (const char* path : {"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"}) {
            std::ifstream resolv(path);
            for (auto ip : parse_resolv_conf_nameservers(resolv)) never_block.insert(ip);
        }
        // Remote hosts of logged-in sessions (usually the operator starting
        // the engine over SSH). utmp only lists sessions that passed
        // authentication, unlike /proc/net/tcp, which would also hand an
        // attacker mid-brute-force a free pass.
        setutxent();
        while (struct utmpx* u = getutxent()) {
            if (u->ut_type != USER_PROCESS || u->ut_addr_v6[0] == 0) continue;
            // IPv4 sessions keep the address in the first word; IPv6 ones
            // fill the rest, and are out of scope here (ADR-0008).
            if (u->ut_addr_v6[1] || u->ut_addr_v6[2] || u->ut_addr_v6[3]) continue;
            never_block.insert(static_cast<std::uint32_t>(u->ut_addr_v6[0]));
        }
        endutxent();
        for (const char* var : {"SSH_CONNECTION", "SSH_CLIENT"}) {
            if (auto ip = parse_ssh_connection_env(std::getenv(var))) never_block.insert(*ip);
        }
    }

    std::string mode_str = enforce_mode ? "ENFORCE" : "DETECT";

    diag << "=== ENGINE STARTUP BANNER ===\n";
    diag << "Interface: " << iface << "\n";
    diag << "XDP Mode:  Auto\n";
    diag << "Mode:      " << mode_str << "\n";
    diag << "Rules:     rules.yaml (thresholds, windows and block lengths; see --check-config)\n";
    diag << "State dir: " << state_dir << "\n";
    diag << "Logging:   " << xlog::level_name(log_level) << ", " << (log_json ? "json" : "text") << "\n";
    diag << "Auth Log:  " << auth_log << "\n";
    diag << "Access Log:" << access_log << "\n";
    diag << "DNS Log:   " << (dns_log.empty() ? "(none; --dns-log enables DNS_TUNNEL)" : dns_log) << "\n";
    diag << "Allowed:   ";
    for (auto ip : allow) diag << ip_to_string(ip) << " ";
    diag << "\nNeverBlock:";
    for (auto ip : never_block) diag << " " << ip_to_string(ip);
    diag << "\nDashboard: http://127.0.0.1:5000/?showcase=1\n";
    diag << "=============================\n";
    
    struct sigaction sa{};
    sa.sa_handler = [](int) { g_running = false; };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    try {
        Storage storage{"engine.db"};
        storage.insert_action({get_iso_time_str(), "", "mode_change", mode_str});
        struct timespec init_ts;
        clock_gettime(CLOCK_REALTIME, &init_ts);
        storage.insert_metrics(init_ts.tv_sec, 0, 0, 0, 0, 0, 0, 200, enforce_mode ? "ENFORCE" : "DETECT");

        RuleEngine rule_engine{"rules.yaml"};
        // override_rules removed to respect rules.yaml

        std::string bpf_obj = "xdp_prog.bpf.o";
        char proc_exe[256];
        ssize_t len = readlink("/proc/self/exe", proc_exe, sizeof(proc_exe)-1);
        if (len != -1) {
            proc_exe[len] = '\0';
            std::string exe_path(proc_exe);
            size_t last_slash = exe_path.find_last_of('/');
            if (last_slash != std::string::npos) {
                std::string bpf_path = exe_path.substr(0, last_slash) + "/xdp_prog.bpf.o";
                if (access(bpf_path.c_str(), R_OK) == 0) bpf_obj = bpf_path;
            }
        }

        XdpEngine engine{bpf_obj, iface};

        // ADR-0006: engine never needs any Linux capability at all, even when
        // started via sudo. The fds above came from bpf_obj_get() on pinned
        // *maps* (not programs/links), which the kernel gates with ordinary
        // file permissions on the bpffs pin, not a capability - and every
        // bpf_map_*_elem() call that follows is permitted purely by virtue of
        // already holding that fd. Dropping everything here, right after the
        // fds are in hand, means a bug or compromise in the rest of engine's
        // long-running life (parsing logs, running rules, talking to
        // storage/playbooks) can't be leveraged into anything BPF/root can do.
        capdrop::drop_bounding_except({});
        capdrop::drop_all_capabilities("[engine]");

        BlockList blocklist{engine.allowed_fd(), engine.blocked_fd(), engine.stats_fd(), engine.proto_stats_fd(), allow, &storage};
        
        PlaybookRunner::BlockCallback block_cb = [&](const std::string& ip_str, const std::string& rule, int seconds) -> int {
            auto ip = parse_ipv4_local(ip_str);
            if (!ip) return -1;
            if (blocklist.is_allowed(*ip)) return 1;
            
            if (!enforce_mode) {
                print_log("[DETECTED]", "would block " + ip_str + " for " + std::to_string(seconds) + "s (detect mode)",
                          "\x1b[34m", {{"ip", ip_str}, {"rule", rule}, {"ttl", std::to_string(seconds)}});
                storage.insert_action({get_iso_time_str(), ip_str, "detected", rule});
                return 1;
            }
            return blocklist.block(*ip, rule, std::chrono::seconds(seconds), false, false) ? 0 : -1;
        };
        
        PlaybookRunner::RecordCallback record_cb = [&](const ActionRecord& act) {
            storage.insert_action(act);
        };
        
        Notifier notifier;
        PlaybookRunner::NotifyCallback notify_cb = [&](const Alert& a) {
            notifier.notify(a);
        };
        
        PlaybookRunner::OffenseCallback off_cb = [&](const std::string& ip) {
            return storage.get_offense_count(ip);
        };
        PlaybookRunner::RecordOffenseCallback rec_off_cb = [&](const std::string& ip) {
            storage.record_offense(ip);
        };
        
        PlaybookRunner runner{"playbooks.yaml", "known_ips.txt", "blocklist.txt", block_cb, record_cb, notify_cb, off_cb, rec_off_cb};
        {
            auto report = cross_check_config(rule_engine, runner);
            for (const auto& w : report.warnings) xlog::warn("CONFIG", w);
            if (!report.errors.empty()) {
                std::string msg = "config cross-check failed (run ./engine --check-config):";
                for (const auto& e : report.errors) msg += "\n  " + e;
                throw std::runtime_error(msg);
            }
        }

        // Never-block list (ban_guard.h), handed over before any watcher
        // thread starts.
        for (std::uint32_t ip : never_block) runner.ban_guard().add_never_block(ip);
        
        EventCallback on_event = [&](const Event& e) {
            auto run_rules = [&] {
                for (auto a : rule_engine.process(e)) {
                    print_log("[ALERT]", a.rule + " from " + a.src_ip + " (" + a.severity + ", action " + a.action + ")",
                              "\x1b[35m",
                              {{"rule", a.rule}, {"ip", a.src_ip}, {"severity", a.severity}, {"action", a.action},
                               {"mitre", a.mitre}, {"event_ts", a.ts_iso}});
                    runner.execute(a);
                    storage.insert_alert(a);
                }
            };
            if (!e.persist) {
                run_rules();  // feeds rules only (e.g. one event per HTTP request)
                return;
            }
            xlog::Fields ef = {{"ip", e.src_ip}, {"type", e.type}, {"user", e.user}, {"detail", e.detail},
                               {"event_ts", e.ts_iso}};
            if (e.type == "ssh_failed") {
                print_log("[AUTH]", "SSH failure from " + e.src_ip + " (" + e.user + (e.detail.empty() ? "" : ", " + e.detail) + ")",
                          "\x1b[33m", ef);
            } else if (e.type == "ssh_invalid_user" || e.type == "ssh_max_auth") {
                print_log("[AUTH]", e.type + " from " + e.src_ip + " (" + e.user + ")", "\x1b[33m", ef);
            } else if (e.type == "port_scan") {
                print_log("[SCAN]", "Port scan from " + e.src_ip + (e.detail.empty() ? "" : " (" + e.detail + ")"),
                          "\x1b[33m", ef);
            } else if (e.type == "icmp_sweep") {
                print_log("[SCAN]", "ICMP sweep from " + e.src_ip + " (" + e.detail + ")", "\x1b[33m", ef);
            } else if (e.type == "udp_flood" || e.type == "traffic_surge") {
                print_log("[FLOOD]", (e.type == "udp_flood" ? "UDP flood from " : "Traffic surge, e.g. from ") +
                                         e.src_ip + " (" + e.detail + ")",
                          "\x1b[33m", ef);
            } else if (e.type.find("http_") == 0) {
                print_log("[WEB]", e.type + " from " + e.src_ip + (e.detail.empty() ? "" : " (" + e.detail + ")"),
                          "\x1b[33m", ef);
            } else if (e.type == "rate_limit_exceeded") {
                print_log("[FLOOD]", "SYN rate limit exceeded from " + e.src_ip + (e.detail.empty() ? "" : " (" + e.detail + ")"),
                          "\x1b[33m", ef);
            } else {
                xlog::debug("EVENT", e.type + " from " + e.src_ip, ef);
            }
            storage.insert_event(e);
            run_rules();
        };

        SshDetector detector{auth_log, on_event, state_dir};
        std::jthread watcher{[&detector](std::stop_token st) { detector.run(st); }};
        
        // HttpDetector's own constructor already starts its watch_loop() on an
        // internal jthread (see HttpDetector::watcher_) - do not spawn a second
        // one here. An earlier version of this code spawned an explicit thread
        // at this call site too, which meant every HTTP access-log line was
        // tailed and processed twice concurrently, by two separate LogTailer
        // instances racing on the same file, doubling every HTTP-driven alert.
        HttpDetector http_detector{access_log, rule_engine, on_event, state_dir};
        std::unique_ptr<DnsDetector> dns_detector;
        std::jthread dns_watcher;
        if (!dns_log.empty()) {
            dns_detector = std::make_unique<DnsDetector>(dns_log, on_event, state_dir);
            dns_watcher = std::jthread{[&dns_detector](std::stop_token st) { dns_detector->run(st); }};
        }

        auto handle_event = [](void* ctx, void* data, size_t size) -> int {
            if (size < offsetof(drop_event, detail)) return 0;
            auto* d = static_cast<const drop_event*>(data);
            if (d->reason == REASON_BLOCKLIST || d->reason == REASON_RATELIMIT) {
                static std::unordered_map<uint64_t, uint64_t> last_emit_ns;
                uint64_t key = (static_cast<uint64_t>(d->src_ip) << 32) | d->reason;
                auto it = last_emit_ns.find(key);
                if (it != last_emit_ns.end() && d->ts_ns >= it->second && (d->ts_ns - it->second) < 2000000000ULL) {
                    return 0;
                }
                if (last_emit_ns.size() > 10000) last_emit_ns.clear();
                last_emit_ns[key] = d->ts_ns;
            }
            auto* on_event_ptr = static_cast<EventCallback*>(ctx);
            Event e;
            // Kernel timestamps are monotonic (bpf_ktime_get_ns); the ring
            // buffer is drained within milliseconds, so wall-clock now is
            // the event time to well within rule resolution.
            e.event_time_ms = evtime::now_ms();
            e.ts_iso = evtime::to_iso(e.event_time_ms);
            e.source = "xdp";
            const uint32_t detail = size >= sizeof(drop_event) ? d->detail : 0;
            if (d->reason == REASON_RATELIMIT) {
                e.type = "rate_limit_exceeded";
                e.detail = "SYN " + std::to_string(d->total_hits) + "/s";
            } else if (d->reason == REASON_PORTSCAN) {
                e.type = "port_scan";
                std::string kinds;
                auto add = [&](const char* k) { kinds += (kinds.empty() ? "" : "+") + std::string(k); };
                if (detail & SCAN_KIND_SYN) add("SYN");
                if (detail & SCAN_KIND_STEALTH) add("FIN/NULL/XMAS");
                if (detail & SCAN_KIND_UDP) add("UDP");
                e.detail = kinds + ", " + std::to_string(d->total_hits) + " ports" +
                           ((detail & SCAN_SLOW) ? " in 60 s (slow)" : " in 5 s");
            } else if (d->reason == REASON_UDPFLOOD) {
                e.type = "udp_flood";
                e.detail = "UDP " + std::to_string(d->total_hits) + "/s";
            } else if (d->reason == REASON_ICMPSWEEP) {
                e.type = "icmp_sweep";
                e.detail = std::to_string(d->total_hits) + " addresses pinged";
            } else if (d->reason == REASON_ICMP) {
                e.type = "icmp_seen";
            } else {
                e.type = "xdp_drop";
            }
            e.src_ip = ip_to_string(d->src_ip);
            e.severity = 4;
            (*on_event_ptr)(e);
            return 0;
        };

        RingBufPtr rb{ring_buffer__new(engine.events_fd(), handle_event, &on_event, nullptr)};
        if (!rb) throw std::runtime_error("failed to create ring buffer");
        std::jthread rb_poller{[&rb, &runner](std::stop_token st) {
            while (!st.stop_requested()) {
                ring_buffer__poll(rb.get(), 100);
                runner.check_expiries();
            }
        }};
        
        auto get_xdp_mode = [](const std::string& ifname) -> std::string {
            int ifindex = if_nametoindex(ifname.c_str());
            if (ifindex == 0) return "none";
            DECLARE_LIBBPF_OPTS(bpf_xdp_query_opts, opts);
            if (bpf_xdp_query(ifindex, 0, &opts) < 0) return "none";
            switch (opts.attach_mode) {
                case XDP_ATTACHED_DRV: return "native";
                case XDP_ATTACHED_SKB: return "skb";
                case XDP_ATTACHED_HW: return "offload";
                default: return "none";
            }
        };

        uint64_t last_dropped = 0;
        
        // Flood totals (struct surge_counter per CPU), once a second: floods
        // from many forged sources that no per-source counter can see.
        std::jthread surge_poller{[&](std::stop_token st) {
            const int fd = engine.surge_fd();
            if (fd < 0) return;
            const int ncpu = libbpf_num_possible_cpus();
            if (ncpu <= 0) return;
            std::vector<surge_counter> now_vals(static_cast<std::size_t>(ncpu)), prev(static_cast<std::size_t>(ncpu));
            SurgeDetector syn_surge({surge_min_syn_pps, 4.0, 0.05, 30}), udp_surge({surge_min_udp_pps, 4.0, 0.05, 30});
            std::uint32_t zero = 0;
            bool have_prev = false;
            auto last = std::chrono::steady_clock::now();
            while (!st.stop_requested()) {
                std::mutex m;
                std::unique_lock lk(m);
                if (std::condition_variable_any().wait_for(lk, st, 1s, [] { return false; })) break;
                if (bpf_map_lookup_elem(fd, &zero, now_vals.data()) != 0) continue;
                auto t = std::chrono::steady_clock::now();
                double secs = std::chrono::duration<double>(t - last).count();
                last = t;
                if (have_prev && secs > 0.2) {
                    std::uint64_t dsyn = 0, dudp = 0, best_syn = 0, best_udp = 0;
                    std::uint32_t syn_src = 0, udp_src = 0;
                    for (int c = 0; c < ncpu; c++) {
                        std::uint64_t s = now_vals[c].syn - prev[c].syn, u = now_vals[c].udp - prev[c].udp;
                        dsyn += s;
                        dudp += u;
                        if (s > best_syn) { best_syn = s; syn_src = now_vals[c].last_syn_src; }
                        if (u > best_udp) { best_udp = u; udp_src = now_vals[c].last_udp_src; }
                    }
                    auto report = [&](const char* what, double pps, double usual, std::uint32_t src) {
                        Event e;
                        e.event_time_ms = evtime::now_ms();
                        e.ts_iso = evtime::to_iso(e.event_time_ms);
                        e.source = "xdp";
                        e.type = "traffic_surge";
                        e.src_ip = ip_to_string(src);  // one recent source, to have something to name
                        e.detail = std::string(what) + " " + std::to_string(static_cast<long>(pps)) + "/s (usual " +
                                   std::to_string(static_cast<long>(usual)) + "/s)";
                        e.severity = 4;
                        on_event(e);
                    };
                    double syn_pps = dsyn / secs, udp_pps = dudp / secs;
                    if (auto usual = syn_surge.update(syn_pps); usual && syn_src) report("SYN", syn_pps, *usual, syn_src);
                    if (auto usual = udp_surge.update(udp_pps); usual && udp_src) report("UDP", udp_pps, *usual, udp_src);
                }
                prev.swap(now_vals);
                have_prev = true;
            }
        }};

        std::jthread metrics_poller{[&](std::stop_token st) {
            while (!st.stop_requested()) {
                std::mutex m; std::unique_lock lk(m);
                if (std::condition_variable_any().wait_for(lk, st, 1s, []{return false;})) {
                    break;
                }
                
                auto [dropped, passed, tcp, udp, icmp, other] = blocklist.get_stats();
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                
                std::string xdp_mode = get_xdp_mode(engine.get_ifname());
                storage.insert_metrics(ts.tv_sec, dropped, passed, tcp, udp, icmp, other, engine.get_limit(), enforce_mode ? "ENFORCE" : "DETECT");
                
                uint64_t delta = (dropped >= last_dropped) ? (dropped - last_dropped) : 0;
                if (delta > 0) {
                    std::string rate_str = std::to_string(delta) + "/s";
                    if (delta >= 1'000'000) {
                        double m = static_cast<double>(delta) / 1'000'000.0;
                        char buf[32];
                        std::snprintf(buf, sizeof(buf), " (%.2fM/s)", m);
                        rate_str += buf;
                    }
                    print_log("[DROPPING]", "total=" + std::to_string(dropped) + " rate=" + rate_str, "\x1b[31m");
                }
                last_dropped = dropped;
            }
        }};

        log_info("XDP attached to " + iface + ". Commands: mode [detect|enforce|show] | allow <ip> | unallow <ip> | block <ip> | unblock <ip> | list | stats | alerts | export [events|alerts|all] | approve <id> | deny <id> | quit");

        auto process_command = [&](const std::string& line, std::function<void(const std::string&)> out) {
            std::istringstream iss{line};
            std::string cmd, arg, arg2;
            iss >> cmd >> arg >> arg2;
            if (cmd == "quit") {
                g_running = false;
                out("shutting down engine");
            }
            else if (cmd == "mode") {
                if (arg == "enforce") {
                    enforce_mode = true;
                    storage.insert_action({get_iso_time_str(), "", "mode_change", "ENFORCE"});
                    auto [d, p, t, u, ic, o] = blocklist.get_stats();
                    struct timespec ts;
                    clock_gettime(CLOCK_REALTIME, &ts);
                    storage.insert_metrics(ts.tv_sec, d, p, t, u, ic, o, engine.get_limit(), "ENFORCE");
                    out("Mode switched to: ENFORCE");
                } else if (arg == "detect") {
                    enforce_mode = false;
                    storage.insert_action({get_iso_time_str(), "", "mode_change", "DETECT"});
                    auto [d, p, t, u, ic, o] = blocklist.get_stats();
                    struct timespec ts;
                    clock_gettime(CLOCK_REALTIME, &ts);
                    storage.insert_metrics(ts.tv_sec, d, p, t, u, ic, o, engine.get_limit(), "DETECT");
                    out("Mode switched to: DETECT");
                } else if (arg == "show" || arg.empty()) {
                    out(std::string("Current mode: ") + (enforce_mode ? "ENFORCE" : "DETECT"));
                } else {
                    out("Usage: mode [detect|enforce|show]");
                }
            }
            else if (cmd == "enforce") {
                enforce_mode = true;
                storage.insert_action({get_iso_time_str(), "", "mode_change", "ENFORCE"});
                auto [d, p, t, u, ic, o] = blocklist.get_stats();
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                storage.insert_metrics(ts.tv_sec, d, p, t, u, ic, o, engine.get_limit(), "ENFORCE");
                out("Mode switched to: ENFORCE");
            }
            else if (cmd == "detect") {
                enforce_mode = false;
                storage.insert_action({get_iso_time_str(), "", "mode_change", "DETECT"});
                auto [d, p, t, u, ic, o] = blocklist.get_stats();
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                storage.insert_metrics(ts.tv_sec, d, p, t, u, ic, o, engine.get_limit(), "DETECT");
                out("Mode switched to: DETECT");
            }
            else if (cmd == "allow") {
                if (auto ip = parse_ipv4_local(arg)) {
                    if (blocklist.allow_ip(*ip)) out("allowed " + arg);
                    else out("failed to allow " + arg);
                } else out("invalid IPv4 address");
            }
            else if (cmd == "unallow") {
                if (auto ip = parse_ipv4_local(arg)) {
                    if (blocklist.unallow_ip(*ip)) out("unallowed " + arg);
                    else out("failed to unallow " + arg);
                } else out("invalid IPv4 address");
            }
            else if (cmd == "alerts") {
                storage.print_last_alerts(10, out);
            }
            else if (cmd == "export") {
                // engine-cli convenience wrapper around local-api's GET
                // /export (docs/local-api.md) - writes the CSV straight to
                // disk instead of making the caller pipe curl's output
                // themselves. Exports the whole database; use local-api's
                // GET /export directly when a --since/--until range is needed.
                std::string type = arg.empty() ? "events" : arg;
                if (type != "events" && type != "alerts" && type != "all") {
                    out("Usage: export [events|alerts|all] [output-prefix]");
                } else {
                    struct timespec ts;
                    clock_gettime(CLOCK_REALTIME, &ts);
                    char tag[32];
                    strftime(tag, sizeof(tag), "%Y%m%d_%H%M%S", gmtime(&ts.tv_sec));
                    std::string prefix = arg2.empty() ? (std::string("export_") + tag) : arg2;
                    // capdrop::drop_all_capabilities() (above, right after
                    // startup) strips CAP_DAC_OVERRIDE, so this process -
                    // still uid 0, but with no capabilities at all - gets
                    // ordinary DAC permission checks like any other user.
                    // Writing a NEW file into engine's current working
                    // directory then only works if that directory happens
                    // to be owned by uid 0 or group-writable to it - false
                    // whenever engine runs from a normal user's checkout
                    // (confirmed live: "FAILED to write ...", reproducible
                    // even with SELinux set permissive, ruling that out -
                    // this is a plain DAC check, no MAC policy involved).
                    // /tmp is 1777 (world-writable, sticky), so it works
                    // regardless of capability state or cwd. An explicit
                    // absolute prefix is still honored as-is, for a caller
                    // that knows its target directory is writable.
                    if (!prefix.empty() && prefix.front() != '/') {
                        prefix = "/tmp/" + prefix;
                    }

                    auto write_one = [&](const std::string& kind) -> std::string {
                        std::string csv = (kind == "alerts") ? storage.export_alerts("csv", "", "")
                                                               : storage.export_events("csv", "", "");
                        std::string filename = prefix + "_" + kind + ".csv";
                        std::ofstream f(filename, std::ios::binary | std::ios::trunc);
                        if (!f) return "FAILED to write " + filename;
                        f << csv;
                        f.close();
                        long rows = std::count(csv.begin(), csv.end(), '\n');
                        if (rows > 0) rows -= 1; // header line
                        return filename + " (" + std::to_string(rows) + " rows)";
                    };

                    std::vector<std::string> written;
                    if (type == "events" || type == "all") written.push_back(write_one("events"));
                    if (type == "alerts" || type == "all") written.push_back(write_one("alerts"));

                    std::string msg = "exported ";
                    for (size_t i = 0; i < written.size(); ++i) {
                        if (i) msg += ", ";
                        msg += written[i];
                    }
                    out(msg);
                }
            }
            else if (cmd == "list")  blocklist.print_blocked(out);
            else if (cmd == "stats") blocklist.print_stats(out);
            else if (cmd == "block" || cmd == "unblock") {
                if (auto ip = parse_ipv4_local(arg)) {
                    if (cmd == "block") {
                        try {
                            int seconds = arg2.empty() ? 600 : std::stoi(arg2);
                            blocklist.block(*ip, "manual", std::chrono::seconds(seconds), false, true);
                            out("ok");
                        } catch (...) {
                            out("error: invalid ttl");
                        }
                    }
                    else if (cmd == "unblock") { blocklist.unblock(*ip); out("ok"); }
                } else if (auto canon = canonicalize_ip(arg); canon && is_canonical_ipv6(*canon)) {
                    // docs/adr/0013-ipv6-proxy-blocking.md: parse_ipv4_local
                    // above already ruled out IPv4 - this is the IPv6 path,
                    // storage-only (see block_ipv6()'s own comment for why
                    // it skips the kernel allowlist check entirely).
                    if (cmd == "block") {
                        try {
                            int seconds = arg2.empty() ? 600 : std::stoi(arg2);
                            blocklist.block_ipv6(*canon, "manual", std::chrono::seconds(seconds));
                            out("ok");
                        } catch (...) {
                            out("error: invalid ttl");
                        }
                    }
                    else { blocklist.unblock_ipv6(*canon); out("ok"); }
                } else out("invalid IPv4/IPv6 address");
            }
            else if (cmd == "approve" || cmd == "deny") {
                try {
                    int id = std::stoi(arg);
                    if (cmd == "approve") runner.approve(id);
                    else runner.deny(id);
                    out("ok");
                } catch (...) {
                    out("error: invalid approval id");
                }
            } else if (!cmd.empty()) out("unknown command");
        };

        std::jthread socket_listener{[&](std::stop_token st) {
            const char* sock_path = "/run/xdp_engine.sock";
            unlink(sock_path);
            int server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (server_fd < 0) return;
            
            struct sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
            
            // Create the socket owner-only from the start (no window where it
            // exists with looser permissions before the chmod below).
            mode_t old_umask = umask(077);
            int bind_rc = bind(server_fd, (struct sockaddr*)&addr, sizeof(addr));
            umask(old_umask);
            if (bind_rc == 0) {
                chmod(sock_path, 0600);
                listen(server_fd, 5);
                
                struct timeval tv{1, 0};
                setsockopt(server_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                
                while (!st.stop_requested()) {
                    int client_fd = accept(server_fd, nullptr, nullptr);
                    if (client_fd >= 0) {
                        struct ucred ucred{};
                        socklen_t len = sizeof(struct ucred);
                        if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &ucred, &len) == 0 && ucred.uid == 0) {
                            char buf[257];
                            int n = read(client_fd, buf, 256);
                            if (n > 0) {
                                buf[n] = '\0';
                                std::string req(buf);
                                req.erase(req.find_last_not_of(" \t\r\n") + 1);
                                process_command(req, [client_fd](const std::string& msg) {
                                    std::string out = msg + "\n";
                                    write(client_fd, out.c_str(), out.length());
                                });
                            }
                        }
                        close(client_fd);
                    }
                }
            }
            close(server_fd);
            unlink(sock_path);
        }};

        std::string line;
        if (isatty(STDIN_FILENO)) {
            while (g_running && std::getline(std::cin, line)) {
                process_command(line, [](const std::string& msg) { log_info(msg); });
            }
        }
        
        if (g_running) {
            log_info("running in daemon mode, control via engine-cli");
            while (g_running) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        }
        log_info("shutting down, detaching XDP");
        storage.insert_metrics(0, 0, 0, 0, 0, 0, 0, 0, "OFFLINE");
        storage.insert_action({get_iso_time_str(), "", "engine_stop", "shutdown"});
        storage.flush();
        if (storage.dropped_rows() > 0) {
            xlog::warn("STORAGE", "queue was full " + std::to_string(storage.dropped_rows()) +
                                      " times; those events/alerts/actions were not saved",
                       {{"dropped", std::to_string(storage.dropped_rows())}});
        }
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
