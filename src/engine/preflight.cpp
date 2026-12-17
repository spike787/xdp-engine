// SPDX-License-Identifier: MIT
#include "preflight.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

#include "common.h"
#include "host_info.h"
#include "logger.h"
#include "paths.h"

namespace {

// The PasswordAuthentication line of an sshd config file, or "".
std::string password_auth_line(const std::string& path) {
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        if (line.find("PasswordAuthentication") != std::string::npos && line[0] != '#') return line;
    }
    return "";
}

// The engine runs on top of bouncer-xdp's pinned maps. Under systemd both
// start together and the bouncer needs a moment to load and pin, so wait for
// it rather than failing and being restarted. It pins the link last, after
// every map, so the link pin means "ready". Returns "" when it's attached to
// `iface`, or the reason it isn't.
std::string wait_for_bouncer(const std::string& iface, std::ostream& diag) {
    const std::string link_pin = std::string(XDP_ENGINE_PIN_DIR) + "/link_xdp_firewall";
    constexpr int kBouncerWaitSeconds = 20;
    int waited_ms = 0;
    while (access(link_pin.c_str(), F_OK) != 0 && waited_ms < kBouncerWaitSeconds * 1000) {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        waited_ms += 250;
    }
    long pinned_if = -1;
    if (int fd = bpf_obj_get(link_pin.c_str()); fd >= 0) {
        struct bpf_link_info info{};
        __u32 len = sizeof info;
        if (bpf_link_get_info_by_fd(fd, &info, &len) == 0 && info.type == BPF_LINK_TYPE_XDP) {
            pinned_if = info.xdp.ifindex;
        }
        close(fd);
    }
    const long want_if = static_cast<long>(if_nametoindex(iface.c_str()));
    if (access(link_pin.c_str(), F_OK) != 0) {
        return "bouncer-xdp is not attached to " + iface + " (waited " + std::to_string(kBouncerWaitSeconds) +
               " s for " + link_pin + "). Fix: start it first: sudo ./build/bouncer-xdp " + iface;
    }
    if (pinned_if != want_if) {
        char other[IF_NAMESIZE] = "?";
        if (pinned_if > 0) if_indextoname(static_cast<unsigned>(pinned_if), other);
        return "bouncer-xdp is attached to " +
               std::string(pinned_if > 0 ? other : "an interface that no longer exists") + ", not " + iface +
               ". Fix: sudo ./build/bouncer-xdp cleanup " + (pinned_if > 0 ? other : iface) + ", then start it on " +
               iface;
    }
    diag << "PASS: bouncer-xdp is attached to " << iface;
    if (waited_ms > 0) diag << " (waited " << waited_ms / 1000.0 << " s for it)";
    diag << "\n";
    return "";
}

}  // namespace

PreflightResult run_preflight(const Options& o, std::ostream& diag) {
    PreflightResult r;
    auto check_fail = [&](const std::string& msg) {
        std::cerr << "FAIL: " << msg << "\n";
        r.ok = false;
    };

    if (getuid() != 0) check_fail("Not running as root. Fix: use sudo");
    else diag << "PASS: Running as root\n";

    struct utsname buffer;
    if (uname(&buffer) == 0) diag << "PASS: Kernel " << buffer.release << "\n";
    else check_fail("uname failed");

    const unsigned int ifindex = if_nametoindex(o.iface.c_str());
    if (ifindex > 0) diag << "PASS: Interface " << o.iface << " exists\n";
    else check_fail("Interface " + o.iface + " not found");

    // A web-only host is fine: SSH rules just see nothing.
    if (check_process("sshd")) diag << "PASS: sshd is running\n";
    else diag << "WARN: sshd not running (SSH rules will see nothing)\n";

    if (check_process("rsyslogd")) diag << "PASS: rsyslogd is running\n";
    else diag << "WARN: rsyslogd not running (journal-only setups do not populate /var/log by default)\n";

    if (o.auth_log == "journald") {
        if (system("command -v journalctl >/dev/null 2>&1") == 0) diag << "PASS: reading sshd from journald\n";
        else check_fail("--auth-log journald but journalctl is not installed");
    } else if (access(o.auth_log.c_str(), R_OK) == 0) {
        diag << "PASS: " << o.auth_log << " readable\n";
    } else {
        check_fail(o.auth_log +
                   " not readable. Fix: ensure rsyslog is logging auth authpriv to it, or use --auth-log journald");
    }
    if (!o.state_dir.empty()) {
        if (mkdir(o.state_dir.c_str(), 0700) != 0 && errno != EEXIST) {
            check_fail("cannot create state dir " + o.state_dir + " (log positions won't survive restarts)");
        }
    }
    if (!o.run_as.empty()) {
        std::string err;
        r.drop_target = privdrop::lookup(o.run_as, err);
        if (!r.drop_target) {
            check_fail("--user: " + err);
        } else if (!dir_writable_by(o.db_path, *r.drop_target)) {
            check_fail("--user " + o.run_as + " cannot write the folder holding " + o.db_path +
                       ". Fix: put --db in a folder that user owns (install.sh uses /var/lib/xdp-engine)");
        } else {
            diag << "PASS: will run as user " << o.run_as << " after setup\n";
        }
    }

    if (access(o.access_log.c_str(), R_OK) == 0) diag << "PASS: " << o.access_log << " readable\n";
    else diag << "WARN: " << o.access_log << " not readable\n";
    if (!o.dns_log.empty()) {
        if (access(o.dns_log.c_str(), R_OK) == 0) diag << "PASS: " << o.dns_log << " readable\n";
        else diag << "WARN: " << o.dns_log << " not readable (DNS_TUNNEL will see nothing until it is)\n";
    }

    std::string pwd_auth = password_auth_line("/etc/ssh/sshd_config");
    if (pwd_auth.empty()) {
        std::error_code ec;
        if (std::filesystem::exists("/etc/ssh/sshd_config.d", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/etc/ssh/sshd_config.d", ec)) {
                pwd_auth = password_auth_line(entry.path());
                if (!pwd_auth.empty()) break;
            }
        }
    }
    if (pwd_auth.find("yes") != std::string::npos) diag << "PASS: " << pwd_auth << "\n";
    else diag << "WARN: PasswordAuth not explicitly 'yes'. Failed password lines will not appear in logs if disabled!\n";

    if (o.no_xdp) {
        diag << "INFO: --no-xdp: no kernel maps; packet-level detection (scans, sweeps, floods) is off, "
                "and blocks are enforced by bouncer-nft\n";
    } else if (ifindex > 0) {
        if (auto why = wait_for_bouncer(o.iface, diag); !why.empty()) check_fail(why);
    }
    return r;
}

std::string xdp_attach_mode(const std::string& iface) {
    const unsigned ifindex = if_nametoindex(iface.c_str());
    if (ifindex == 0) return "unknown (no interface " + iface + ")";
    struct bpf_xdp_query_opts q{};  // LIBBPF_OPTS warns in C++
    q.sz = sizeof q;
    if (bpf_xdp_query(static_cast<int>(ifindex), 0, &q) != 0) return "unknown (cannot query " + iface + ")";
    switch (q.attach_mode) {
        case XDP_ATTACHED_DRV: return "native (in the driver)";
        case XDP_ATTACHED_SKB: return "generic (slower; the driver has no XDP support)";
        case XDP_ATTACHED_HW: return "offloaded to the NIC";
        case XDP_ATTACHED_MULTI: return "several programs attached";
        default: return "not attached";
    }
}

// The full path of `p`, for showing only: the files are opened by the path
// as given. After the capability drop, root can't pass through a home
// folder only its owner may enter (/home/you is 0700), but a path relative
// to a working folder inside it still opens.
static std::string full_path(const std::string& p) {
    if (p.empty()) return p;
    std::error_code ec;
    auto a = std::filesystem::absolute(p, ec);
    return ec ? p : a.lexically_normal().string();
}

void print_banner(const Options& o, const std::vector<std::string>& allow, const std::vector<std::string>& never_block,
                  std::ostream& diag) {
    diag << "=== ENGINE STARTUP BANNER ===\n";
    diag << "Interface: " << o.iface << "\n";
    diag << "XDP:       " << (o.no_xdp ? std::string("not used (--no-xdp; bouncer-nft enforces)") : xdp_attach_mode(o.iface))
         << "\n";
    diag << "Mode:      " << (o.enforce ? "ENFORCE" : "DETECT") << "\n";
    paths::config("");  // picks the folder if nothing has yet
    diag << "Config:    " << full_path(paths::config_dir_ref()) << " (rules.yaml, playbooks.yaml, parsers/; see --check-config)\n";
    diag << "State dir: " << full_path(o.state_dir) << "\n";
    diag << "Database:  " << full_path(o.db_path) << "\n";
    diag << "Runs as:   " << (o.run_as.empty() ? "root, no capabilities (use --user to switch user)" : o.run_as) << "\n";
    diag << "Logging:   " << xlog::level_name(o.log_level) << ", " << (o.log_json ? "json" : "text") << "\n";
    diag << "Auth Log:  " << (o.auth_log == "journald" ? o.auth_log : full_path(o.auth_log)) << "\n";
    diag << "Access Log:" << full_path(o.access_log) << "\n";
    diag << "DNS Log:   " << (o.dns_log.empty() ? "(none; --dns-log enables DNS_TUNNEL)" : o.dns_log) << "\n";
    diag << "Allowed:   ";
    for (const auto& a : allow) diag << a << " ";
    diag << "\nNeverBlock:";
    for (const auto& a : never_block) diag << " " << a;
    diag << "\nDashboard: http://127.0.0.1:8088/ui/ (served by local-api from this database)\n";
    diag << "=============================\n";
}
