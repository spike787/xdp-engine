// SPDX-License-Identifier: MIT
// bouncer-xdp.cpp - the enforcement component (ADR-0002).
//
// This is the only process that loads xdp_prog.bpf.c and attaches it to a
// NIC. It has no rule engine, no log tailers, no SQLite writes of its own:
// it polls Local API's GET /decisions and reconciles the kernel's
// blocked_ips map to match, the same way a CrowdSec "remediation
// component" (bouncer) consumes CAPI/LAPI decisions without knowing
// anything about how they were decided. An engine on the same host also
// writes its blocks straight into blocked_ips, so they apply at once
// (ADR-0017); the poll then finds them there already.
//
// Every map the BPF object defines is pinned under XDP_ENGINE_PIN_DIR so
// other processes (engine, future tools) can open them read-mostly with
// bpf_obj_get() instead of loading the object themselves. The XDP link
// itself is pinned too, so enforcement survives this process stopping or
// restarting. On start, the program is loaded again and swapped into the
// pinned link in one step (bpf_link_update): no moment without a program.
// Pinned maps the new program can use as they are are kept, so blocks and
// counters carry over; a map whose layout changed in an upgrade is created
// new and its entries copied across where the key and value still fit.
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <cstdio>
#include <string>
#include <thread>
#include <ctime>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

#include "bpf_program.h"
#include "bpf_support.h"
#include "bouncer_diff.h"
#include "capdrop.h"
#include "privdrop.h"
#include "syscall_filter.h"
#include "common.h"
#include "addr_prefix.h"
#include "lapi_client.h"
#include "port_filter.h"
#include "scoped_sync.h"
#include "kernel_time.h"
#include "map_sizes.h"
#include "sd_notify.h"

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

// --- map/link pinning ---------------------------------------------------

// Pins every map the loaded object defines under XDP_ENGINE_PIN_DIR, one
// file per map, named after the map. Generic over whatever maps
// xdp_prog.bpf.c currently defines so a future map doesn't need this file
// touched.
// Maps reused from the pin folder are pinned already; the rest replace
// whatever pin is there.
bool pin_all_maps(struct bpf_object* obj, const std::unordered_set<std::string>& reused) {
    struct bpf_map* map;
    bpf_object__for_each_map(map, obj) {
        const std::string name = bpf_map__name(map);
        if (reused.count(name)) continue;
        std::string path = pin_path(name);
        unlink(path.c_str());
        if (bpf_map__pin(map, path.c_str()) != 0) {
            std::cerr << "[bouncer-xdp] failed to pin map " << name << ": " << std::strerror(errno) << "\n";
            return false;
        }
    }
    return true;
}

int open_pinned_map(const char* name) {
    return bpf_obj_get(pin_path(name).c_str());
}

// The pinned map of this name if the new object can use it as it is:
// same type, key and value size, size and flags. -1 otherwise.
int compatible_pinned_map(struct bpf_map* m) {
    int fd = open_pinned_map(bpf_map__name(m));
    if (fd < 0) return -1;
    struct bpf_map_info info{};
    __u32 len = sizeof info;
    if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0 || info.type != static_cast<__u32>(bpf_map__type(m)) ||
        info.key_size != bpf_map__key_size(m) || info.value_size != bpf_map__value_size(m) ||
        info.max_entries != bpf_map__max_entries(m) || info.map_flags != bpf_map__map_flags(m)) {
        close(fd);
        return -1;
    }
    return fd;
}

// Copies the entries of an old pinned map into its new, differently sized
// or flagged, version when keys and values still have the same size (block
// and allow lists across an upgrade). Per-CPU maps and the ring buffer
// aren't copied: they hold counters and in-flight events. Returns entries
// copied.
std::size_t copy_entries(int old_fd, struct bpf_map* m) {
    struct bpf_map_info info{};
    __u32 len = sizeof info;
    if (bpf_obj_get_info_by_fd(old_fd, &info, &len) != 0) return 0;
    const auto type = bpf_map__type(m);
    if (info.key_size != bpf_map__key_size(m) || info.value_size != bpf_map__value_size(m) || info.key_size == 0 ||
        type == BPF_MAP_TYPE_RINGBUF || type == BPF_MAP_TYPE_PERCPU_ARRAY || type == BPF_MAP_TYPE_PERCPU_HASH ||
        type == BPF_MAP_TYPE_LRU_PERCPU_HASH) {
        return 0;
    }
    std::vector<unsigned char> key(info.key_size), next(info.key_size), value(info.value_size);
    std::size_t copied = 0;
    bool have = false;
    const int new_fd = bpf_map__fd(m);
    while (bpf_map_get_next_key(old_fd, have ? key.data() : nullptr, next.data()) == 0) {
        if (bpf_map_lookup_elem(old_fd, next.data(), value.data()) == 0 &&
            bpf_map_update_elem(new_fd, next.data(), value.data(), BPF_ANY) == 0) {
            copied++;
        }
        key = next;
        have = true;
    }
    return copied;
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
    if (bpf_obj_get_info_by_fd(fd, &info, &len) == 0 && info.type == BPF_LINK_TYPE_XDP) out = info.xdp.ifindex;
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
    // itself. bpf_xdp_detach() can't remove a link-based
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
            struct bpf_xdp_attach_opts attach_opts{};  // LIBBPF_OPTS warns in C++
            attach_opts.sz = sizeof attach_opts;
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
    // One line at a time, so the journal shows each message when it happens
    // (stdout to a pipe is otherwise held until a buffer fills).
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    if (argc < 2) {
        std::cerr << "Usage: sudo " << argv[0]
                  << " <iface> [--lapi-url URL] [--lapi-token TOKEN] [--poll-interval SEC]\n"
                     "       [--lapi-ca-cert FILE] [--lapi-client-cert FILE] "
                     "[--lapi-client-key FILE] [--lapi-insecure-skip-verify] [--user NAME]\n"
                     "       [--state-entries N] [--min-prefix4 N] [--min-prefix6 N] [--udp-count-below PORT]\n"
                     "       [--lists-interval SEC] [--filter FILE]\n";
        std::cerr << "       sudo " << argv[0] << " cleanup <iface>\n";
        std::cerr << "       sudo " << argv[0] << " check    (can this kernel run the XDP program?)\n";
        std::cerr << "       " << argv[0] << " check-filter [FILE]    (the port filter's settings, against what listens here)\n";
        std::cerr << "       " << argv[0] << " suggest-filter         (a starting filter.yaml from what listens here)\n";
        return 1;
    }

    std::string first_arg = argv[1];
    if (first_arg == "check") {
        // Loads nothing that stays: tries each BPF feature the program
        // uses, then the program itself (verifier included), and unloads.
        const auto missing = bpfsupport::missing();
        if (!missing.empty()) {
            std::cerr << "[bouncer-xdp] " << bpfsupport::explain(missing) << "\n";
            return 1;
        }
        std::string from;
        struct bpf_object* probe = bpfprog::open(from);
        const int err = probe ? bpf_object__load(probe) : -errno;
        bpf_object__close(probe);
        if (err) {
            std::cerr << "[bouncer-xdp] Linux " << bpfsupport::kernel_release()
                      << " has every BPF feature the program uses, but refused the program (" << from
                      << "): " << std::strerror(-err) << ". Please report this with the kernel version.\n";
            return 1;
        }
        std::cout << "[bouncer-xdp] Linux " << bpfsupport::kernel_release()
                  << " can run the XDP program (" << from << ", " << bpfprog::embedded_size() << " bytes)\n";
        return 0;
    }
    if (first_arg == "suggest-filter") {
        // A starting filter.yaml (test mode) from what listens here.
        unsigned line = 32768;
        if (const char* v = std::getenv("UDP_COUNT_BELOW")) line = static_cast<unsigned>(std::strtoul(v, nullptr, 10));
        if (line == 0) line = 32768;
        std::cout << portfilter::suggest(portfilter::listeners("/proc", line));
        return 0;
    }
    if (first_arg == "check-filter") {
        // The port filter's settings, and any service listening here that
        // they would close: 0 fine, 1 the file is wrong, 2 a service would
        // be closed.
        const std::string path = argc > 2 ? argv[2] : "/etc/xdp-engine/filter.yaml";
        std::string error;
        auto c = portfilter::load(path, error);
        if (!c) {
            std::cerr << error << "\n";
            return 1;
        }
        unsigned line = 32768;
        if (const char* v = std::getenv("UDP_COUNT_BELOW")) line = static_cast<unsigned>(std::strtoul(v, nullptr, 10));
        if (line == 0) line = 32768;
        std::cout << "mode: " << portfilter::mode_name(c->mode) << "\n";
        const auto l = portfilter::listeners("/proc", line);
        int closed = 0;
        for (const auto& x : l) {
            const auto r = portfilter::reach(*c, x.port);
            const char* how = r == portfilter::Reach::Open ? "open" : r == portfilter::Reach::Some ? "only_from" : "CLOSED";
            if (r == portfilter::Reach::Closed) closed++;
            std::cout << "  " << scope::proto_name(x.port.proto) << "/" << x.port.port << " listening: " << how << "\n";
        }
        if (closed) {
            std::cout << closed << " listening port(s) would be closed to everyone (add them to open: or only_from:)\n";
            return 2;
        }
        return 0;
    }
    if (first_arg == "cleanup") {
        if (argc < 3) {
            std::cerr << "Usage: sudo " << argv[0] << " cleanup <iface>\n";
            return 1;
        }
        return run_cleanup(argv[2]);
    }

    const std::string iface = first_arg;
    std::string lapi_url = getenv_or("LOCAL_API_URL", "http://127.0.0.1:8088");
    // The read-only bouncer token when there is one (local-api.md).
    std::string lapi_token = getenv_or("LOCAL_API_BOUNCER_TOKEN", "");
    if (lapi_token.empty()) lapi_token = getenv_or("LOCAL_API_TOKEN", "");
    int poll_interval_s = 2;
    std::string run_as;  // --user: switch to this user once attached
    std::uint32_t state_entries = 0;  // --state-entries; 0: from the machine's memory (map_sizes.h)
    PrefixLimits prefix_limits;       // --min-prefix4 / --min-prefix6
    unsigned udp_count_below = 0;     // --udp-count-below; 0 = the program's default
    int lists_interval_s = 60;        // --lists-interval: how often to ask for the engine's blocklists
    std::string filter_path = "/etc/xdp-engine/filter.yaml";  // --filter: the port filter's settings
    LapiTlsConfig tls;
    tls.ca_cert = getenv_or("LAPI_CA_CERT", "");
    tls.client_cert = getenv_or("LAPI_CLIENT_CERT", "");
    tls.client_key = getenv_or("LAPI_CLIENT_KEY", "");
    tls.insecure_skip_verify = getenv_or("LAPI_TLS_INSECURE_SKIP_VERIFY", "") == "1";

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--lapi-url" && i + 1 < argc) lapi_url = argv[++i];
        else if (arg == "--lapi-token" && i + 1 < argc) lapi_token = argv[++i];
        else if (arg == "--poll-interval" && i + 1 < argc) {
            const auto v = parse_poll_interval(argv[++i]);
            if (!v) {
                std::cerr << "[bouncer-xdp] --poll-interval must be a whole number of seconds from 1 to 3600\n";
                return 1;
            }
            poll_interval_s = *v;
        }
        else if (arg == "--lapi-ca-cert" && i + 1 < argc) tls.ca_cert = argv[++i];
        else if (arg == "--lapi-client-cert" && i + 1 < argc) tls.client_cert = argv[++i];
        else if (arg == "--lapi-client-key" && i + 1 < argc) tls.client_key = argv[++i];
        else if (arg == "--lapi-insecure-skip-verify") tls.insecure_skip_verify = true;
        else if (arg == "--user" && i + 1 < argc) run_as = argv[++i];
        else if ((arg == "--min-prefix4" || arg == "--min-prefix6") && i + 1 < argc) {
            const bool v4 = arg == "--min-prefix4";
            const auto v = parse_prefix_limit(argv[++i], v4 ? 32 : 128);
            if (!v) {
                std::cerr << "[bouncer-xdp] " << arg << " must be a whole number up to " << (v4 ? 32 : 128) << "\n";
                return 1;
            }
            (v4 ? prefix_limits.v4 : prefix_limits.v6) = *v;
        }
        else if (arg == "--filter" && i + 1 < argc) filter_path = argv[++i];
        else if (arg == "--lists-interval" && i + 1 < argc) {
            const auto v = parse_lists_interval(argv[++i]);
            if (!v) {
                std::cerr << "[bouncer-xdp] --lists-interval must be a whole number of seconds from 5 to 3600\n";
                return 1;
            }
            lists_interval_s = *v;
        }
        else if (arg == "--udp-count-below" && i + 1 < argc) {
            // UDP flood and scan detection only count ports below this
            // (default 32768: higher ports are mostly replies to this host)
            const std::string t = argv[++i];
            std::optional<unsigned> v;
            if (!t.empty() && t.size() <= 5 && t.find_first_not_of("0123456789") == std::string::npos) {
                v = static_cast<unsigned>(std::stoul(t));
            }
            if (!v || *v < 1024 || *v > 65536) {
                std::cerr << "[bouncer-xdp] --udp-count-below must be a port from 1024 to 65536 (65536 counts all)\n";
                return 1;
            }
            udp_count_below = *v;
        }
        else if (arg == "--state-entries" && i + 1 < argc) {
            const auto v = map_sizes::parse_entries(argv[++i]);
            if (!v) {
                std::cerr << "[bouncer-xdp] --state-entries must be a whole number from 1024 to 4194304\n";
                return 1;
            }
            state_entries = *v;
        }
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
    int scoped_fd = -1;                 // port blocks and slow-downs
    portfilter::Maps filter_maps;       // the port filter
    struct bpf_object* obj = nullptr;
    const sdnotify::Notifier systemd;  // opened as root; "ready" once attached

    const bool attached = already_attached();
    if (attached) {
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
                      << "[bouncer-xdp] Stop whatever started it, then run: sudo " << argv[0]
                      << " cleanup " << (pinned_if > 0 ? other : iface.c_str()) << "\n";
            return 1;
        }
    }
    {
        if (const auto missing = bpfsupport::missing(); !missing.empty()) {
            std::cerr << "[bouncer-xdp] " << bpfsupport::explain(missing) << "\n";
            return 1;
        }
        std::string bpf_from;
        obj = bpfprog::open(bpf_from);
        if (!obj) {
            std::cerr << "[bouncer-xdp] cannot open the XDP program (" << bpf_from << "): " << std::strerror(errno)
                      << "\n";
            return 1;
        }
        if (bpf_from != "built in") std::cout << "[bouncer-xdp] using the XDP program in " << bpf_from << "\n";
        if (state_entries == 0) state_entries = map_sizes::entries_for_ram(map_sizes::total_ram());
        for (const char* name : {"rate_state", "udp_rate_state", "probe_state", "icmp_sweep_state"}) {
            struct bpf_map* m = bpf_object__find_map_by_name(obj, name);
            const std::uint32_t n = std::string(name) == "icmp_sweep_state" ? map_sizes::icmp_entries(state_entries)
                                                                              : state_entries;
            if (!m || bpf_map__set_max_entries(m, n) != 0) {
                std::cerr << "[bouncer-xdp] cannot size map " << name << "\n";
                return 1;
            }
        }
        std::cout << "[bouncer-xdp] tracking up to " << state_entries << " sources per detector (about "
                  << (static_cast<std::uint64_t>(state_entries) * map_sizes::kBytesPerEntry >> 20)
                  << " MB of kernel memory)\n";

        // Keep what is pinned already where the new program can use it.
        std::unordered_set<std::string> reused;
        std::unordered_map<std::string, int> old_fds;  // pinned maps that can't be reused
        struct bpf_map* m;
        bpf_object__for_each_map(m, obj) {
            int fd = compatible_pinned_map(m);
            if (fd >= 0) {
                if (bpf_map__reuse_fd(m, fd) == 0) reused.insert(bpf_map__name(m));
                close(fd);
            } else if ((fd = open_pinned_map(bpf_map__name(m))) >= 0) {
                old_fds[bpf_map__name(m)] = fd;
            }
        }
        if (int err = bpf_object__load(obj)) {
            std::cerr << "[bouncer-xdp] the kernel refused the XDP program: " << std::strerror(-err)
                      << " (Linux " << bpfsupport::kernel_release() << "; the lines above are the verifier's)\n";
            return 1;
        }
        std::size_t copied = 0;
        for (auto& [name, fd] : old_fds) {
            if (struct bpf_map* nm = bpf_object__find_map_by_name(obj, name.c_str())) copied += copy_entries(fd, nm);
            close(fd);
        }

        struct bpf_program* prog = bpf_object__find_program_by_name(obj, "xdp_firewall");
        if (!prog) {
            std::cerr << "program xdp_firewall not found\n";
            return 1;
        }
        std::error_code ec;
        std::filesystem::create_directories(XDP_ENGINE_PIN_DIR, ec);
        if (!pin_all_maps(obj, reused)) return 1;

        bool swapped = false;
        if (attached) {
            int link_fd = bpf_obj_get(pin_path("link_xdp_firewall").c_str());
            if (link_fd >= 0 && bpf_link_update(link_fd, bpf_program__fd(prog), nullptr) == 0) swapped = true;
            else std::cerr << "[bouncer-xdp] could not swap the program in place (" << std::strerror(errno)
                           << "); attaching again\n";
            if (link_fd >= 0) {
                if (!swapped) bpf_link_detach(link_fd);
                close(link_fd);
            }
            if (!swapped) unlink(pin_path("link_xdp_firewall").c_str());
        }
        if (!swapped) {
            struct bpf_link* link = bpf_program__attach_xdp(prog, static_cast<int>(ifindex));
            if (!link) {
                std::cerr << "attach failed: " << std::strerror(errno) << "\n";
                return 1;
            }
            if (bpf_link__pin(link, pin_path("link_xdp_firewall").c_str()) != 0) {
                std::cerr << "[bouncer-xdp] failed to pin XDP link: " << std::strerror(errno) << "\n";
                return 1;
            }
        }

        // Set on every start, so dropping the option goes back to the default.
        // The prefix limits go there too, for the engine (common.h).
        if (struct bpf_map* lm = bpf_object__find_map_by_name(obj, "limits")) {
            const std::pair<__u32, __u32> set[] = {{LIMIT_UDP_COUNT_BELOW, udp_count_below},
                                                   {LIMIT_MIN_PREFIX4, prefix_limits.v4 + 1},
                                                   {LIMIT_MIN_PREFIX6, prefix_limits.v6 + 1}};
            for (const auto& [idx, val] : set) bpf_map_update_elem(bpf_map__fd(lm), &idx, &val, BPF_ANY);
        }

        struct bpf_map* blocked_map = bpf_object__find_map_by_name(obj, "blocked_ips");
        blocked_fd = bpf_map__fd(blocked_map);
        scoped_fd = bpf_object__find_map_fd_by_name(obj, "scoped_ips");
        filter_maps = {bpf_object__find_map_fd_by_name(obj, "port_filter"),
                       bpf_object__find_map_fd_by_name(obj, "port_sources"),
                       bpf_object__find_map_fd_by_name(obj, "limits")};
        if (swapped) {
            std::cout << "[bouncer-xdp] replaced the program on " << iface << " in place; kept " << reused.size()
                      << " maps" << (old_fds.empty() ? std::string()
                                                     : ", rebuilt " + std::to_string(old_fds.size()) + " (" +
                                                           std::to_string(copied) + " entries copied)")
                      << "\n";
        } else {
            std::cout << "[bouncer-xdp] attached xdp_firewall to " << iface
                      << " and pinned all maps + link under " << XDP_ENGINE_PIN_DIR << "\n";
        }
    }

    // Loading, attaching and pinning (above) need CAP_BPF and
    // CAP_NET_ADMIN. From here on the poll loop only updates maps through
    // the fds already open, which needs no capability, so all are dropped.
    if (drop_target) {
        if (auto e = privdrop::drop_to(*drop_target, {}, "[bouncer-xdp]"); !e.empty()) {
            std::cerr << "[bouncer-xdp] could not switch to user " << run_as << ": " << e << "\n";
            return 1;
        }
    } else {
        capdrop::drop_bounding_except({});
        capdrop::drop_all_capabilities("[bouncer-xdp]");
    }
    if (auto e = syscall_filter::install(); !e.empty()) {
        std::cerr << "[bouncer-xdp] warning: system call filter not installed: " << e << "\n";
    }

    systemd.send("READY=1");
    LapiClient lapi{lapi_url, lapi_token, tls};
    std::mt19937 rng{std::random_device{}()};
    std::cout << "[bouncer-xdp] polling " << lapi_url << "/decisions about every "
              << poll_interval_s << "s\n";

    std::unordered_map<std::string, long long> enforced;   // canonical -> expiry (Unix s, 0 = permanent)
    std::unordered_set<std::string> refused_seen;          // too-wide decisions already reported
    // The engine writes blocks into the same map the moment it decides
    // (ADR-0017), so this cache can fall behind the kernel. Rebuilt from
    // the map now and about once a minute, after which the poll releases
    // anything Local API doesn't list. The engine records a decision before
    // writing it, and the map is read before Local API is asked, so a block
    // being written in between is never taken for a stale one.
    auto resync = [&] {
        enforced.clear();
        for (const auto& [k, rec] : read_enforced(blocked_fd)) enforced[k] = ktime::mono_ns_to_unix(rec.expires_at_ns);
    };
    resync();
    if (!enforced.empty()) {
        std::cout << "[bouncer-xdp] resuming with " << enforced.size()
                  << " address(es)/range(s) already enforced in the kernel map\n";
    }
    const int resync_every = std::max(1, 60 / poll_interval_s);
    int polls = 0;

    // The engine's blocklists (lists.h), merged into every poll's
    // decisions; their ranges come and go without a line each.
    ListsPoller lists("bouncer-xdp", std::chrono::seconds(lists_interval_s));
    auto remove_entry = [&](const std::string& k, const char* why, bool quiet = false) {
        if (auto key = addrpfx::parse(k)) bpf_map_delete_elem(blocked_fd, &*key);
        if (!quiet) std::cout << "[bouncer-xdp] [RELEASE] " << k << " (" << why << ")\n";
        enforced.erase(k);
    };
    std::unordered_set<std::string> from_lists;  // what the lists put in the kernel

    // The port filter: (re)read when the file changes. A file that doesn't
    // parse leaves the filter as it was.
    std::string filter_stamp;
    auto check_filter = [&] {
        const std::string st = portfilter::stamp(filter_path);
        if (st == filter_stamp) return;
        filter_stamp = st;
        std::string error;
        auto c = portfilter::load(filter_path, error);
        if (!c) {
            std::cerr << "[bouncer-xdp] port filter not changed: " << error << "\n";
            return;
        }
        if (const std::string e = portfilter::apply(filter_maps, *c); !e.empty()) {
            std::cerr << "[bouncer-xdp] could not set the port filter: " << e << "\n";
            return;
        }
        std::size_t open_ports = 0;
        for (const auto& r : c->open) open_ports += static_cast<std::size_t>(r.last - r.first) + 1;
        std::cout << "[bouncer-xdp] port filter " << portfilter::mode_name(c->mode)
                  << (c->mode == FILTER_OFF ? std::string()
                                            : " (" + std::to_string(open_ports) + " open port(s), " +
                                                  std::to_string(c->only_from.size()) + " for some sources only)")
                  << (st == "missing" ? " (no " + filter_path + ")" : std::string()) << "\n";
    };
    check_filter();
    auto scoped_log = [](const std::string& m) { std::cout << "[bouncer-xdp] " << m << "\n"; };

    while (g_running) {
        if (++polls % resync_every == 0) resync();
        check_filter();
        std::unordered_map<std::string, long long> desired;
        std::unordered_map<std::string, ScopedWant> scoped_want;
        std::string fetch_error;
        std::vector<std::string> refused;
        const bool fetched = fetch_decisions(lapi, desired, fetch_error, prefix_limits, &refused, &scoped_want);
        scoped::sync(scoped_fd, filter_maps.limits, fetched ? &scoped_want : nullptr, scoped_log);
        for (const auto& r : refused) {
            if (refused_seen.insert(r).second) {
                std::cerr << "[bouncer-xdp] refusing to block " << r << ": wider than /" << prefix_limits.v4
                          << " (IPv4) or /" << prefix_limits.v6 << " (IPv6); see --min-prefix4/6\n";
            }
        }
        if (fetched) {
            lists.poll(lapi, prefix_limits, std::chrono::steady_clock::now());
            for (const auto& k : lists.ranges()) {
                if (!desired.count(k)) from_lists.insert(k);
            }
            lists.merge_into(desired);
            for (const auto& [k, exp] : desired) {
                auto have = enforced.find(k);
                if (have != enforced.end() && ktime::same_expiry(have->second, exp)) continue;   // unchanged
                auto key = addrpfx::parse(k);
                if (!key) continue;
                block_record rec{};
                rec.expires_at_ns = ktime::unix_to_mono_ns(exp);
                if (rec.expires_at_ns == 1) continue;   // already expired
                block_record old{};
                if (bpf_map_lookup_elem(blocked_fd, &*key, &old) == 0) {
                    if (ktime::same_expiry(ktime::mono_ns_to_unix(old.expires_at_ns), exp)) {
                        enforced[k] = exp;   // the engine wrote it already
                        continue;
                    }
                    rec.hits = old.hits;   // keep the hit count across an extension
                }
                if (bpf_map_update_elem(blocked_fd, &*key, &rec, BPF_ANY) == 0) {
                    if (!lists.has(k)) {
                        std::cout << "[bouncer-xdp] [ENFORCE] " << (have == enforced.end() ? "blocking " : "updating ")
                                  << k << (exp ? " until " + std::to_string(exp) : std::string(" permanently")) << "\n";
                    }
                    enforced[k] = exp;
                } else {
                    std::cerr << "[bouncer-xdp] failed to block " << k << ": " << std::strerror(errno) << "\n";
                }
            }
            std::vector<std::string> gone;
            for (const auto& [k, exp] : enforced) {
                if (!desired.count(k)) gone.push_back(k);
            }
            for (const auto& k : gone) {
                remove_entry(k, "no longer listed", from_lists.erase(k) > 0);
            }
        } else {
            std::cerr << "[bouncer-xdp] " << fetch_error << "\n";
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

        sleep_until_next_poll(jittered_interval(poll_interval_s, rng), [] { return g_running != 0; });
    }

    std::cout << "\n[bouncer-xdp] shutting down (enforcement stays attached - "
                 "run 'cleanup' to detach and unpin)\n";
    if (obj) bpf_object__close(obj); // does NOT detach: the link and maps are pinned
    return 0;
}
