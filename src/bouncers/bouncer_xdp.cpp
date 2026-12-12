// SPDX-License-Identifier: MIT
// bouncer-xdp.cpp - the enforcement component (ADR-0002).
//
// This is the only process that loads xdp_prog.bpf.c, attaches it to a
// NIC, and writes to blocked_ips. It has no rule engine, no log tailers,
// no SQLite writes of its own - it just polls Local API's GET /decisions
// and reconciles the kernel's blocked_ips map to match, the same way a
// CrowdSec "remediation component" (bouncer) consumes CAPI/LAPI decisions
// without knowing anything about how they were decided.
//
// Every map the BPF object defines is pinned under XDP_ENGINE_PIN_DIR so
// other processes (engine, future tools) can open them read-mostly with
// bpf_obj_get() instead of loading the object themselves. The XDP link
// itself is pinned too, so enforcement survives this process restarting -
// on startup we check for that pin first and, if present, just resume
// polling against the existing attachment rather than re-attaching.
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <grp.h>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <ctime>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include "bouncer_diff.h"
#include "capdrop.h"
#include "privdrop.h"
#include "common.h"
#include "addr_prefix.h"

namespace {

volatile sig_atomic_t g_running = 1;

std::string pin_path(const std::string& name) {
    return std::string(XDP_ENGINE_PIN_DIR) + "/" + name;
}

std::string getenv_or(const char* name, const std::string& fallback) {
    const char* v = std::getenv(name);
    return v ? std::string(v) : fallback;
}

// --- Local API client -------------------------------------------------

size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* out = static_cast<std::string*>(userdata);
    out->append(ptr, size * nmemb);
    return size * nmemb;
}

// TLS options for the Local API connection (ADR-0012). A self-contained
// copy, same reasoning as fetch_decisions() itself not being shared
// across bouncers (see ADR-0004): no shared TLS config header either.
struct LapiTlsConfig {
    std::string ca_cert;     // --lapi-ca-cert / LAPI_CA_CERT
    std::string client_cert; // --lapi-client-cert / LAPI_CLIENT_CERT (mTLS)
    std::string client_key;  // --lapi-client-key / LAPI_CLIENT_KEY (mTLS)
    bool insecure_skip_verify = false; // --lapi-insecure-skip-verify / LAPI_TLS_INSECURE_SKIP_VERIFY=1
};

void apply_tls_options(CURL* curl, const LapiTlsConfig& tls) {
    if (!tls.ca_cert.empty()) curl_easy_setopt(curl, CURLOPT_CAINFO, tls.ca_cert.c_str());
    if (!tls.client_cert.empty()) curl_easy_setopt(curl, CURLOPT_SSLCERT, tls.client_cert.c_str());
    if (!tls.client_key.empty()) curl_easy_setopt(curl, CURLOPT_SSLKEY, tls.client_key.c_str());
    if (tls.insecure_skip_verify) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    }
}

// Fetches GET {lapi_url}/decisions and fills `out` with what should be
// blocked right now: canonical address or range (addr_prefix.h) ->
// expiry (Unix seconds, 0 = permanent). IPv4 and IPv6 alike. Returns
// false on any network/auth/parse failure, in which case the caller
// leaves the previous enforced state untouched rather than blocking
// everyone or no one.
bool fetch_decisions(const std::string& lapi_url, const std::string& token,
                     const LapiTlsConfig& tls,
                     std::unordered_map<std::string, long long>& out) {
    CURL* curl = curl_easy_init();
    if (!curl) return false;

    std::string url = lapi_url + "/decisions";
    std::string response;
    struct curl_slist* headers = nullptr;
    std::string auth_header = "Authorization: Bearer " + token;
    headers = curl_slist_append(headers, auth_header.c_str());

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    apply_tls_options(curl, tls);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        std::cerr << "[bouncer-xdp] Local API unreachable: " << curl_easy_strerror(res) << "\n";
        return false;
    }
    if (http_code != 200) {
        std::cerr << "[bouncer-xdp] Local API returned HTTP " << http_code << "\n";
        return false;
    }

    try {
        auto arr = nlohmann::json::parse(response);
        out.clear();
        for (const auto& d : arr) {
            auto canon = addrpfx::canonical(d.value("ip", ""));
            if (!canon) continue;
            long long exp = d.value("expires_at_unix", 0LL);
            auto it = out.find(*canon);
            // the same address twice: the later expiry (or permanent) wins
            if (it == out.end()) out[*canon] = exp;
            else if (it->second != 0 && (exp == 0 || exp > it->second)) it->second = exp;
        }
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[bouncer-xdp] failed to parse decisions JSON: " << e.what() << "\n";
        return false;
    }
}

// --- map/link pinning ---------------------------------------------------

// Pins every map the loaded object defines under XDP_ENGINE_PIN_DIR, one
// file per map, named after the map. Generic over whatever maps
// xdp_prog.bpf.c currently defines so a future map doesn't need this file
// touched.
bool pin_all_maps(struct bpf_object* obj) {
    struct bpf_map* map;
    bpf_object__for_each_map(map, obj) {
        std::string path = pin_path(bpf_map__name(map));
        if (bpf_map__pin(map, path.c_str()) != 0 && errno != EEXIST) {
            std::cerr << "[bouncer-xdp] failed to pin map " << bpf_map__name(map)
                      << ": " << std::strerror(errno) << "\n";
            return false;
        }
    }
    return true;
}

int open_pinned_map(const char* name) {
    return bpf_obj_get(pin_path(name).c_str());
}

// ADR-0006 (optional, opt-in): chgrp+chmod every pin under XDP_ENGINE_PIN_DIR
// to a shared group so engine - which never holds any capability at all,
// see capdrop.h - can open and read/write them as a genuinely non-root user,
// rather than needing to stay root (or hold CAP_BPF) just to get past the
// bpffs directory's default root:root 0700 permissions. Off by default
// (XDP_ENGINE_GROUP unset): existing deployments that run everything as
// root are unaffected. Only runs on a fresh cold-start attach, since an
// existing resumed-from pin's ownership was already handled the first time
// it was created.
void maybe_chgrp_pins(struct bpf_object* obj) {
    const char* group_name = std::getenv("XDP_ENGINE_GROUP");
    if (!group_name || !*group_name) return;

    struct group* gr = getgrnam(group_name);
    if (!gr) {
        std::cerr << "[bouncer-xdp] XDP_ENGINE_GROUP=" << group_name
                  << " does not name a real group - leaving pins root-owned ("
                  << std::strerror(errno) << ")\n";
        return;
    }

    auto chgrp_one = [&](const std::string& path, mode_t mode) {
        if (chown(path.c_str(), static_cast<uid_t>(-1), gr->gr_gid) != 0) {
            std::cerr << "[bouncer-xdp] chown " << path << " to group " << group_name
                      << " failed: " << std::strerror(errno) << "\n";
            return;
        }
        if (chmod(path.c_str(), mode) != 0) {
            std::cerr << "[bouncer-xdp] chmod " << path << " failed: " << std::strerror(errno) << "\n";
        }
    };

    chgrp_one(XDP_ENGINE_PIN_DIR, 0750); // dir: group can traverse + list, not write new pins
    struct bpf_map* map;
    bpf_object__for_each_map(map, obj) {
        chgrp_one(pin_path(bpf_map__name(map)), 0660); // engine both reads and updates these
    }
    std::cout << "[bouncer-xdp] pinned maps now group-readable/writable by '" << group_name
              << "' - engine can run as a non-root member of that group\n";
}

bool already_attached() {
    return access(pin_path("link_xdp_firewall").c_str(), F_OK) == 0;
}

// The interface the pinned link is attached to, 0 if it no longer is
// (interface gone), -1 if the link can't be read.
long pinned_link_ifindex() {
    int fd = bpf_obj_get(pin_path("link_xdp_firewall").c_str());
    if (fd < 0) return -1;
    struct bpf_link_info info{};
    __u32 len = sizeof info;
    long out = -1;
    if (bpf_link_get_info_by_fd(fd, &info, &len) == 0 && info.type == BPF_LINK_TYPE_XDP) out = info.xdp.ifindex;
    close(fd);
    return out;
}

// Walks the kernel's blocked_ips trie and returns every entry in it
// (canonical text -> its record). Needed on resume: some other (now-dead)
// bouncer-xdp may have left entries that Local API no longer lists, and
// only seeding from the real map lets the first poll release them.
std::unordered_map<std::string, block_record> read_enforced(int blocked_fd) {
    std::unordered_map<std::string, block_record> out;
    lpm_key key{}, next{};
    bool have_key = false;
    while (bpf_map_get_next_key(blocked_fd, have_key ? &key : nullptr, &next) == 0) {
        block_record rec{};
        if (bpf_map_lookup_elem(blocked_fd, &next, &rec) == 0) out[addrpfx::format(next)] = rec;
        key = next;
        have_key = true;
    }
    return out;
}

// Unix expiry -> CLOCK_MONOTONIC nanoseconds, the clock bpf_ktime_get_ns()
// reads, so the kernel stops dropping at the right time even if nothing
// in user space is running then (review F29). 0 stays 0 (permanent);
// an expiry already past returns 1 (expired).
std::uint64_t unix_to_mono_ns(long long expires_unix) {
    if (expires_unix == 0) return 0;
    timespec mono{};
    clock_gettime(CLOCK_MONOTONIC, &mono);
    long long left = expires_unix - static_cast<long long>(time(nullptr));
    if (left <= 0) return 1;
    return static_cast<std::uint64_t>(mono.tv_sec + left) * 1000000000ULL + static_cast<std::uint64_t>(mono.tv_nsec);
}

std::uint64_t mono_now_ns() {
    timespec mono{};
    clock_gettime(CLOCK_MONOTONIC, &mono);
    return static_cast<std::uint64_t>(mono.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(mono.tv_nsec);
}

// --- cleanup subcommand --------------------------------------------------

int run_cleanup(const std::string& iface) {
    // All bouncer-xdp runs share one pin folder. If its link is attached to
    // another interface (the installed service on wlp8s0 while the demo
    // cleans up lo, say), it isn't ours to remove.
    const long pinned_if = pinned_link_ifindex();
    const long want_if = static_cast<long>(if_nametoindex(iface.c_str()));
    if (pinned_if > 0 && want_if > 0 && pinned_if != want_if) {
        char other[IF_NAMESIZE] = "?";
        if_indextoname(static_cast<unsigned>(pinned_if), other);
        std::cerr << "The XDP program pinned under " << XDP_ENGINE_PIN_DIR << " is attached to " << other
                  << ", not " << iface << ": leaving it alone. To remove it: cleanup " << other << "\n";
        return 1;
    }
    // The program is attached through a pinned bpf_link: detach the link
    // itself (review F30). bpf_xdp_detach() can't remove a link-based
    // attachment and is only the fallback for an old netlink attachment.
    int link_fd = bpf_obj_get(pin_path("link_xdp_firewall").c_str());
    if (link_fd >= 0) {
        if (bpf_link_detach(link_fd) == 0) std::cout << "Detached the XDP link from " << iface << "\n";
        else std::cerr << "Failed to detach the XDP link: " << std::strerror(errno) << "\n";
        close(link_fd);
    }
    unsigned int ifindex = if_nametoindex(iface.c_str());
    if (ifindex == 0) {
        std::cerr << "Interface " << iface << " not found.\n";
    } else {
        __u32 prog_id = 0;
        if (link_fd < 0 && bpf_xdp_query_id(ifindex, 0, &prog_id) == 0 && prog_id > 0) {
            DECLARE_LIBBPF_OPTS(bpf_xdp_attach_opts, attach_opts);
            if (bpf_xdp_detach(ifindex, 0, &attach_opts) == 0) {
                std::cout << "Detached XDP program (ID: " << prog_id << ") from " << iface << "\n";
            } else {
                std::cerr << "Failed to detach XDP program.\n";
            }
        } else if (link_fd < 0) {
            std::cout << "No XDP program attached to " << iface << ".\n";
        }
    }
    std::error_code ec;
    std::filesystem::remove_all(XDP_ENGINE_PIN_DIR, ec);
    std::cout << "Removed pinned maps/link under " << XDP_ENGINE_PIN_DIR << "\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: sudo " << argv[0]
                  << " <iface> [--lapi-url URL] [--lapi-token TOKEN] [--poll-interval SEC]\n"
                     "       [--lapi-ca-cert FILE] [--lapi-client-cert FILE] "
                     "[--lapi-client-key FILE] [--lapi-insecure-skip-verify] [--user NAME]\n";
        std::cerr << "       sudo " << argv[0] << " cleanup <iface>\n";
        return 1;
    }

    std::string first_arg = argv[1];
    if (first_arg == "cleanup") {
        if (argc < 3) {
            std::cerr << "Usage: sudo " << argv[0] << " cleanup <iface>\n";
            return 1;
        }
        return run_cleanup(argv[2]);
    }

    const std::string iface = first_arg;
    std::string lapi_url = getenv_or("LOCAL_API_URL", "http://127.0.0.1:8088");
    std::string lapi_token = getenv_or("LOCAL_API_TOKEN", "");
    int poll_interval_s = 2;
    std::string run_as;  // --user: switch to this user once attached
    LapiTlsConfig tls;
    tls.ca_cert = getenv_or("LAPI_CA_CERT", "");
    tls.client_cert = getenv_or("LAPI_CLIENT_CERT", "");
    tls.client_key = getenv_or("LAPI_CLIENT_KEY", "");
    tls.insecure_skip_verify = getenv_or("LAPI_TLS_INSECURE_SKIP_VERIFY", "") == "1";

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--lapi-url" && i + 1 < argc) lapi_url = argv[++i];
        else if (arg == "--lapi-token" && i + 1 < argc) lapi_token = argv[++i];
        else if (arg == "--poll-interval" && i + 1 < argc) poll_interval_s = std::atoi(argv[++i]);
        else if (arg == "--lapi-ca-cert" && i + 1 < argc) tls.ca_cert = argv[++i];
        else if (arg == "--lapi-client-cert" && i + 1 < argc) tls.client_cert = argv[++i];
        else if (arg == "--lapi-client-key" && i + 1 < argc) tls.client_key = argv[++i];
        else if (arg == "--lapi-insecure-skip-verify") tls.insecure_skip_verify = true;
        else if (arg == "--user" && i + 1 < argc) run_as = argv[++i];
        else {
            std::cerr << "[bouncer-xdp] unknown option " << arg << " (run without arguments for usage)\n";
            return 1;
        }
    }
    std::optional<privdrop::Target> drop_target;
    if (!run_as.empty()) {
        std::string err;
        drop_target = privdrop::lookup(run_as, err);
        if (!drop_target) {
            std::cerr << "[bouncer-xdp] --user: " << err << "\n";
            return 1;
        }
    }

    if (lapi_token.empty()) {
        std::cerr << "[warn] LOCAL_API_TOKEN is not set; requests to Local API will be "
                     "unauthenticated and will fail unless local-api was also started "
                     "without a token.\n";
    }
    if (tls.client_cert.empty() != tls.client_key.empty()) {
        std::cerr << "[bouncer-xdp] --lapi-client-cert and --lapi-client-key must both be "
                     "set for mTLS, or both left unset.\n";
        return 1;
    }
    if (tls.insecure_skip_verify) {
        std::cerr << "[bouncer-xdp] [warn] --lapi-insecure-skip-verify is set - Local API's "
                     "TLS certificate will NOT be verified. Dev/lab use only.\n";
    }

    unsigned int ifindex = if_nametoindex(iface.c_str());
    if (ifindex == 0) {
        std::cerr << "no such interface: " << iface << "\n";
        return 1;
    }

    struct sigaction sa{};
    sa.sa_handler = [](int) { g_running = 0; };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    int blocked_fd = -1;
    struct bpf_object* obj = nullptr;

    if (already_attached()) {
        // Pins are shared by every bouncer-xdp on this host (one pin
        // folder). Taking over one attached elsewhere - say a demo run on
        // lo - would leave this interface unprotected while saying
        // otherwise.
        const long pinned_if = pinned_link_ifindex();
        if (pinned_if != static_cast<long>(ifindex)) {
            char other[IF_NAMESIZE] = "?";
            if (pinned_if > 0) if_indextoname(static_cast<unsigned>(pinned_if), other);
            std::cerr << "[bouncer-xdp] " << XDP_ENGINE_PIN_DIR << " already holds an XDP attachment "
                      << (pinned_if > 0 ? std::string("on ") + other
                                        : std::string("whose interface is gone"))
                      << ", not on " << iface << ".\n"
                      << "[bouncer-xdp] Stop whatever started it (for example the demo: "
                         "sudo ./testbench/run_demo.sh stop), then run: sudo " << argv[0]
                      << " cleanup " << (pinned_if > 0 ? other : iface.c_str()) << "\n";
            return 1;
        }
        std::cout << "[bouncer-xdp] Found an existing pinned attachment under "
                  << XDP_ENGINE_PIN_DIR << " - resuming against it instead of re-attaching.\n";
        std::cout << "[bouncer-xdp] (run 'sudo " << argv[0] << " cleanup " << iface
                  << "' first for a clean restart)\n";
        blocked_fd = open_pinned_map("blocked_ips");
        if (blocked_fd < 0) {
            std::cerr << "[bouncer-xdp] pin dir exists but blocked_ips map is missing/unreadable: "
                      << std::strerror(errno) << "\n";
            return 1;
        }
    } else {
        std::string bpf_obj_path = "xdp_prog.bpf.o";
        char proc_exe[256];
        ssize_t len = readlink("/proc/self/exe", proc_exe, sizeof(proc_exe) - 1);
        if (len != -1) {
            proc_exe[len] = '\0';
            std::string exe_path(proc_exe);
            size_t last_slash = exe_path.find_last_of('/');
            if (last_slash != std::string::npos) {
                std::string candidate = exe_path.substr(0, last_slash) + "/xdp_prog.bpf.o";
                if (access(candidate.c_str(), R_OK) == 0) bpf_obj_path = candidate;
            }
        }

        obj = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
        if (!obj) {
            std::cerr << "open failed: " << std::strerror(errno) << "\n";
            return 1;
        }
        if (int err = bpf_object__load(obj)) {
            std::cerr << "load failed: " << std::strerror(-err) << "\n";
            return 1;
        }

        struct bpf_program* prog = bpf_object__find_program_by_name(obj, "xdp_firewall");
        if (!prog) {
            std::cerr << "program xdp_firewall not found\n";
            return 1;
        }
        struct bpf_link* link = bpf_program__attach_xdp(prog, static_cast<int>(ifindex));
        if (!link) {
            std::cerr << "attach failed: " << std::strerror(errno) << "\n";
            return 1;
        }

        std::error_code ec;
        std::filesystem::create_directories(XDP_ENGINE_PIN_DIR, ec);

        if (!pin_all_maps(obj)) return 1;
        if (bpf_link__pin(link, pin_path("link_xdp_firewall").c_str()) != 0) {
            std::cerr << "[bouncer-xdp] failed to pin XDP link: " << std::strerror(errno) << "\n";
            return 1;
        }

        struct bpf_map* blocked_map = bpf_object__find_map_by_name(obj, "blocked_ips");
        blocked_fd = bpf_map__fd(blocked_map);
        std::cout << "[bouncer-xdp] attached xdp_firewall to " << iface
                  << " and pinned all maps + link under " << XDP_ENGINE_PIN_DIR << "\n";

        maybe_chgrp_pins(obj);
    }

    // ADR-0006: everything above this line - loading+verifying the XDP
    // program, attaching it to the interface, and pinning the result - is
    // the only part of bouncer-xdp's life that genuinely needs CAP_BPF and
    // CAP_NET_ADMIN (or, on the resume path above, nothing privileged at
    // all: open_pinned_map()/read_enforced_ips() open and walk an existing
    // pinned *map*, which the kernel gates with ordinary bpffs file
    // permissions, not a capability). From here on the poll loop only ever
    // calls bpf_map_update_elem()/delete_elem() on the fd already in hand,
    // which needs no capability either - so we drop everything now rather
    // than carrying full root privilege for a process that polls an HTTP
    // endpoint in a loop for the rest of its life.
    if (drop_target) {
        if (auto e = privdrop::drop_to(*drop_target, {}, "[bouncer-xdp]"); !e.empty()) {
            std::cerr << "[bouncer-xdp] could not switch to user " << run_as << ": " << e << "\n";
            return 1;
        }
    } else {
        capdrop::drop_bounding_except({});
        capdrop::drop_all_capabilities("[bouncer-xdp]");
    }

    std::cout << "[bouncer-xdp] polling " << lapi_url << "/decisions every "
              << poll_interval_s << "s\n";

    // Seed from the real map contents. On a fresh attach the map is empty;
    // on resume this lets the first poll release anything that should no
    // longer be blocked (see read_enforced's comment).
    std::unordered_map<std::string, long long> enforced;   // canonical -> expiry (Unix s, 0 = permanent)
    {
        auto existing = read_enforced(blocked_fd);
        const std::uint64_t mono = mono_now_ns();
        const long long unix_now = static_cast<long long>(time(nullptr));
        for (const auto& [k, rec] : existing) {
            enforced[k] = rec.expires_at_ns == 0 ? 0
                        : unix_now + static_cast<long long>((rec.expires_at_ns > mono ? rec.expires_at_ns - mono : 0) / 1000000000ULL);
        }
        if (!enforced.empty()) {
            std::cout << "[bouncer-xdp] resuming with " << enforced.size()
                      << " address(es)/range(s) already enforced in the kernel map\n";
        }
    }

    auto remove_entry = [&](const std::string& k, const char* why) {
        if (auto key = addrpfx::parse(k)) bpf_map_delete_elem(blocked_fd, &*key);
        std::cout << "[bouncer-xdp] [RELEASE] " << k << " (" << why << ")\n";
        enforced.erase(k);
    };

    while (g_running) {
        std::unordered_map<std::string, long long> desired;
        if (fetch_decisions(lapi_url, lapi_token, tls, desired)) {
            for (const auto& [k, exp] : desired) {
                auto have = enforced.find(k);
                if (have != enforced.end() && have->second == exp) continue;   // unchanged
                auto key = addrpfx::parse(k);
                if (!key) continue;
                block_record rec{};
                rec.expires_at_ns = unix_to_mono_ns(exp);
                if (rec.expires_at_ns == 1) continue;   // already expired
                if (have != enforced.end()) {
                    block_record old{};   // keep the hit count across an extension
                    if (bpf_map_lookup_elem(blocked_fd, &*key, &old) == 0) rec.hits = old.hits;
                }
                if (bpf_map_update_elem(blocked_fd, &*key, &rec, BPF_ANY) == 0) {
                    std::cout << "[bouncer-xdp] [ENFORCE] " << (have == enforced.end() ? "blocking " : "updating ") << k
                              << (exp ? " until " + std::to_string(exp) : std::string(" permanently")) << "\n";
                    enforced[k] = exp;
                } else {
                    std::cerr << "[bouncer-xdp] failed to block " << k << ": " << std::strerror(errno) << "\n";
                }
            }
            std::vector<std::string> gone;
            for (const auto& [k, exp] : enforced) {
                if (!desired.count(k)) gone.push_back(k);
            }
            for (const auto& k : gone) remove_entry(k, "no longer listed");
        }
        // Whether or not Local API answered: delete what has expired. If it
        // is down, blocks still end on time instead of lasting until it
        // comes back (fail static for live blocks, not forever).
        {
            const long long unix_now = static_cast<long long>(time(nullptr));
            std::vector<std::string> expired;
            for (const auto& [k, exp] : enforced) {
                if (exp != 0 && exp <= unix_now) expired.push_back(k);
            }
            for (const auto& k : expired) remove_entry(k, "expired");
        }

        for (int i = 0; i < poll_interval_s * 10 && g_running; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    std::cout << "\n[bouncer-xdp] shutting down (enforcement stays attached - "
                 "run 'cleanup' to detach and unpin)\n";
    if (obj) bpf_object__close(obj); // does NOT detach: the link and maps are pinned
    return 0;
}
