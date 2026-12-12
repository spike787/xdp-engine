// SPDX-License-Identifier: MIT
// bouncer-nft.cpp - the second Remediation Component (ADR-0004).
//
// Same role as bouncer-xdp (ADR-0002): poll Local API's GET /decisions
// and reconcile an enforcement surface to match, independent of whatever
// decided those decisions. Where bouncer-xdp drops packets in the NIC
// driver via an XDP program, bouncer-nft drops them with an nftables
// `input` hook rule matching against a named set - no BPF/XDP-capable
// NIC or kernel required, just nf_tables + CAP_NET_ADMIN. See ADR-0004
// for the full tradeoff and why both exist.
//
// The actual `nft` invocation (posix_spawn, no shell) lives here, since
// that's the part that needs root and a real nftables-capable kernel.
// Everything else - script text, JSON parsing, the add/remove diff - is
// pure logic in nft_bouncer_core.h / bouncer_diff.h, unit-tested there.
#include <fcntl.h>
#include <net/if.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include "bouncer_diff.h"
#include "capdrop.h"
#include "privdrop.h"
#include "nft_bouncer_core.h"

namespace {

volatile sig_atomic_t g_running = 1;

std::string getenv_or(const char* name, const std::string& fallback) {
    const char* v = std::getenv(name);
    return v ? std::string(v) : fallback;
}

// --- nft subprocess helpers ----------------------------------------------

// nft is run directly with posix_spawn - no shell, an absolute path found
// once at startup - so nothing in PATH or in an argument can change what
// runs. Its stderr is inherited, so nft's own error text shows up in our
// log (the journal, under systemd).
std::string g_nft_path;

bool find_nft() {
    for (const char* p : {"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"}) {
        if (access(p, X_OK) == 0) {
            g_nft_path = p;
            return true;
        }
    }
    return false;
}

// Runs nft with `args`. If `input` is set it is written to nft's stdin;
// if `output` is set nft's stdout is collected into it. `quiet` sends
// nft's stderr to /dev/null (for probes whose failure is expected, such
// as listing a table that doesn't exist yet). True iff nft exited 0.
bool run_nft(const std::vector<std::string>& args, const std::string* input, std::string* output,
             bool quiet = false) {
    int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1};
    if ((input && pipe2(in_pipe, O_CLOEXEC) != 0) || (output && pipe2(out_pipe, O_CLOEXEC) != 0)) {
        std::cerr << "[bouncer-nft] pipe: " << std::strerror(errno) << "\n";
        return false;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (input) posix_spawn_file_actions_adddup2(&fa, in_pipe[0], STDIN_FILENO);
    else posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (output) posix_spawn_file_actions_adddup2(&fa, out_pipe[1], STDOUT_FILENO);
    if (quiet) posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(g_nft_path.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    char* const envp[] = {nullptr};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, g_nft_path.c_str(), &fa, nullptr, argv.data(), envp);
    posix_spawn_file_actions_destroy(&fa);
    if (input) close(in_pipe[0]);
    if (output) close(out_pipe[1]);
    if (rc != 0) {
        std::cerr << "[bouncer-nft] failed to run " << g_nft_path << ": " << std::strerror(rc) << "\n";
        if (input) close(in_pipe[1]);
        if (output) close(out_pipe[0]);
        return false;
    }
    if (input) {
        // SIGPIPE is ignored (see main), so an nft that exits early gives
        // EPIPE here instead of killing the bouncer.
        const char* p = input->data();
        std::size_t left = input->size();
        while (left > 0) {
            ssize_t n = write(in_pipe[1], p, left);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            p += n;
            left -= static_cast<std::size_t>(n);
        }
        close(in_pipe[1]);
    }
    if (output) {
        std::string result;
        std::array<char, 4096> buf;
        ssize_t n;
        while ((n = read(out_pipe[0], buf.data(), buf.size())) != 0) {
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            result.append(buf.data(), static_cast<std::size_t>(n));
        }
        close(out_pipe[0]);
        *output = std::move(result);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// Runs `nft -f -` with `script` on stdin: one atomic transaction.
bool run_nft_script(const std::string& script) {
    if (script.empty()) return true; // nothing to do, same as bouncer_diff.h's no-op diff
    return run_nft({"-f", "-"}, &script, nullptr);
}

// --- Local API client (self-contained copy - see ADR-0004 on why this
// isn't shared with bouncer-xdp's identical-looking version) -----------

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

bool fetch_decisions(const std::string& lapi_url, const std::string& token,
                     const LapiTlsConfig& tls,
                     std::unordered_set<std::string>& out_ips) {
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
        std::cerr << "[bouncer-nft] Local API unreachable: " << curl_easy_strerror(res) << "\n";
        return false;
    }
    if (http_code != 200) {
        std::cerr << "[bouncer-nft] Local API returned HTTP " << http_code << "\n";
        return false;
    }

    try {
        auto arr = nlohmann::json::parse(response);
        out_ips.clear();
        for (const auto& d : arr) {
            // Address or range, either family (canonical text).
            if (auto c = addrpfx::canonical(d.value("ip", ""))) out_ips.insert(*c);
        }
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[bouncer-nft] failed to parse decisions JSON: " << e.what() << "\n";
        return false;
    }
}

// --- setup / resume / cleanup --------------------------------------------

// Lists our table. False if nft fails (no table, nft missing, ...) or
// prints something that isn't a listing.
bool read_state(NftTableState& st, bool quiet = false) {
    std::string json;
    return run_nft({"-j", "list", "table", "inet", NFT_TABLE}, nullptr, &json, quiet) &&
           parse_table_state(json, NFT_SET, NFT_SET6, NFT_CHAIN, st);
}

// Creates whatever of table/sets/chain/rules is missing. Safe to call any
// time: on startup, and again whenever a poll finds the table gone or
// incomplete. Returns false on any nft failure.
bool setup(const std::string& iface) {
    NftTableState st;
    const bool existed = read_state(st, /*quiet=*/true);
    // A set made by an older bouncer-nft lacks the interval flag ranges
    // need, and nft can't change a set's flags in place. The table is
    // ours alone: drop it and rebuild; the next poll puts every current
    // decision back.
    if (existed && ((st.set4 && !st.interval4) || (st.set6 && !st.interval6))) {
        std::cout << "[bouncer-nft] rebuilding table inet " << NFT_TABLE
                  << " (set made by an older version, no range support)\n";
        if (!run_nft_script(std::string("destroy table inet ") + NFT_TABLE + "\n")) {
            std::cerr << "[bouncer-nft] failed to remove the old table\n";
            return false;
        }
        st = NftTableState{};
    }
    if (!run_nft_script(build_setup_script(NFT_TABLE, NFT_SET, NFT_SET6, NFT_CHAIN))) {
        std::cerr << "[bouncer-nft] failed to create table/set/chain\n";
        return false;
    }
    if (!read_state(st)) {
        std::cerr << "[bouncer-nft] could not list table inet " << NFT_TABLE << " after creating it\n";
        return false;
    }
    if (st.rule4 && st.rule6) {
        std::cout << "[bouncer-nft] enforcement rules already present (resuming)\n";
        return true;
    }
    struct Want { const char* family; const char* set; const char* comment; bool have; };
    for (const Want& w : {Want{"ip", NFT_SET, NFT_RULE_COMMENT, st.rule4},
                          Want{"ip6", NFT_SET6, NFT_RULE_COMMENT6, st.rule6}}) {
        if (w.have) continue;
        if (!run_nft_script(build_rule_script(NFT_TABLE, w.family, w.set, NFT_CHAIN, iface, w.comment))) {
            std::cerr << "[bouncer-nft] failed to add the " << w.family << " enforcement rule\n";
            return false;
        }
    }
    std::cout << "[bouncer-nft] added enforcement rules"
              << (iface.empty() ? " (all interfaces)" : " (iface=" + iface + ")") << "\n";
    return true;
}

int run_cleanup() {
    if (run_nft_script(std::string("destroy table inet ") + NFT_TABLE + "\n")) {
        std::cout << "[bouncer-nft] removed table inet " << NFT_TABLE << " (if it existed)\n";
        return 0;
    }
    std::cerr << "[bouncer-nft] failed to remove table inet " << NFT_TABLE << "\n";
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    // A write to an nft that already exited must be an error we handle,
    // not a signal that kills the bouncer. (libcurl wants this too.)
    std::signal(SIGPIPE, SIG_IGN);
    if (!find_nft()) {
        std::cerr << "[bouncer-nft] nft not found in /usr/sbin, /sbin, /usr/bin or /bin - "
                     "install nftables\n";
        return 1;
    }
    if (argc >= 2 && std::string(argv[1]) == "cleanup") {
        return run_cleanup();
    }

    std::string lapi_url = getenv_or("LOCAL_API_URL", "http://127.0.0.1:8088");
    std::string lapi_token = getenv_or("LOCAL_API_TOKEN", "");
    int poll_interval_s = 2;
    std::string iface;
    std::string run_as;  // --user: switch to this user, keeping CAP_NET_ADMIN
    LapiTlsConfig tls;
    tls.ca_cert = getenv_or("LAPI_CA_CERT", "");
    tls.client_cert = getenv_or("LAPI_CLIENT_CERT", "");
    tls.client_key = getenv_or("LAPI_CLIENT_KEY", "");
    tls.insecure_skip_verify = getenv_or("LAPI_TLS_INSECURE_SKIP_VERIFY", "") == "1";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--lapi-url" && i + 1 < argc) lapi_url = argv[++i];
        else if (arg == "--lapi-token" && i + 1 < argc) lapi_token = argv[++i];
        else if (arg == "--poll-interval" && i + 1 < argc) poll_interval_s = std::atoi(argv[++i]);
        else if (arg == "--iface" && i + 1 < argc) iface = argv[++i];
        else if (arg == "--lapi-ca-cert" && i + 1 < argc) tls.ca_cert = argv[++i];
        else if (arg == "--lapi-client-cert" && i + 1 < argc) tls.client_cert = argv[++i];
        else if (arg == "--lapi-client-key" && i + 1 < argc) tls.client_key = argv[++i];
        else if (arg == "--lapi-insecure-skip-verify") tls.insecure_skip_verify = true;
        else if (arg == "--user" && i + 1 < argc) run_as = argv[++i];
        else {
            std::cerr << "Usage: sudo " << argv[0]
                      << " [--iface IFACE] [--lapi-url URL] [--lapi-token TOKEN] "
                         "[--poll-interval SEC]\n"
                         "       [--lapi-ca-cert FILE] [--lapi-client-cert FILE] "
                         "[--lapi-client-key FILE] [--lapi-insecure-skip-verify] [--user NAME]\n";
            std::cerr << "       sudo " << argv[0] << " cleanup\n";
            return 1;
        }
    }

    if (!iface.empty() && if_nametoindex(iface.c_str()) == 0) {
        std::cerr << "no such interface: " << iface << "\n";
        return 1;
    }
    if (lapi_token.empty()) {
        std::cerr << "[warn] LOCAL_API_TOKEN is not set; requests to Local API will be "
                     "unauthenticated and will fail unless local-api was also started "
                     "without a token.\n";
    }
    if (tls.client_cert.empty() != tls.client_key.empty()) {
        std::cerr << "[bouncer-nft] --lapi-client-cert and --lapi-client-key must both be "
                     "set for mTLS, or both left unset.\n";
        return 1;
    }
    if (tls.insecure_skip_verify) {
        std::cerr << "[bouncer-nft] [warn] --lapi-insecure-skip-verify is set - Local API's "
                     "TLS certificate will NOT be verified. Dev/lab use only.\n";
    }

    // ADR-0006: unlike bouncer-xdp/engine, bouncer-nft needs CAP_NET_ADMIN for
    // its entire life, not just a one-time setup step - every poll iteration
    // execs `nft` again (run_nft_script(), above) to apply that round's diff.
    // So we drop everything else now, keep CAP_NET_ADMIN, and push it into
    // the *ambient* set: that's what makes a plain, non-file-capability
    // child binary like `nft` inherit exactly that one capability across
    // execve regardless of bouncer-nft's own uid (root via sudo today, or a
    // dedicated non-root service user under systemd's AmbientCapabilities=
    // in the future) - see docs/adr/0006-capability-drop.md for the sandbox
    // verification of this exact ambient-capability + execve pattern.
    if (!run_as.empty()) {
        std::string err;
        auto t = privdrop::lookup(run_as, err);
        if (!t) {
            std::cerr << "[bouncer-nft] --user: " << err << "\n";
            return 1;
        }
        if (auto e = privdrop::drop_to(*t, {CAP_NET_ADMIN}, "[bouncer-nft]"); !e.empty()) {
            std::cerr << "[bouncer-nft] could not switch to user " << run_as << ": " << e << "\n";
            return 1;
        }
    } else {
        capdrop::drop_bounding_except({CAP_NET_ADMIN});
        capdrop::drop_capabilities_to({CAP_NET_ADMIN}, "[bouncer-nft]");
    }
    if (!capdrop::raise_ambient(CAP_NET_ADMIN)) {
        std::cerr << "[bouncer-nft] warning: could not raise CAP_NET_ADMIN into the ambient "
                     "set (" << std::strerror(errno) << ") - nft invocations below may fail "
                     "if this process isn't running as plain root\n";
    }

    struct sigaction sa{};
    sa.sa_handler = [](int) { g_running = 0; };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    if (!setup(iface)) return 1;

    // The kernel's sets, re-read on every poll, are the record of what's
    // enforced. Starting from them also lets a restart release blocks a
    // previous run left that Local API no longer lists.
    NftTableState state;
    if (!read_state(state) || !state.complete()) {
        std::cerr << "[bouncer-nft] could not read table inet " << NFT_TABLE << " after setup - "
                     "refusing to start with an unknown baseline (a previous run's stale "
                     "blocks could otherwise never be released)\n";
        return 1;
    }
    if (!state.elements.empty()) {
        std::cout << "[bouncer-nft] resuming with " << state.elements.size()
                  << " address(es)/range(s) already enforced in the nftables sets\n";
    }

    std::cout << "[bouncer-nft] polling " << lapi_url << "/decisions every "
              << poll_interval_s << "s\n";

    while (g_running) {
        // Someone else may have flushed nftables (`nft flush ruleset`, a
        // firewall reload) or deleted our rules: put them back.
        if (!read_state(state, /*quiet=*/true) || !state.complete()) {
            std::cerr << "[bouncer-nft] table inet " << NFT_TABLE
                      << " is missing or incomplete (flushed by something else?) - setting it up again\n";
            if (!setup(iface) || !read_state(state)) {
                std::cerr << "[bouncer-nft] setup failed, retrying next poll\n";
                state = NftTableState{};
            }
        }

        std::unordered_set<std::string> desired;
        if (state.complete() && fetch_decisions(lapi_url, lapi_token, tls, desired)) {
            auto diff = diff_decisions(state.elements, drop_covered(desired));
            std::string script = build_diff_script(NFT_TABLE, NFT_SET, NFT_SET6, diff);
            if (run_nft_script(script)) {
                for (const auto& ip : diff.to_remove) std::cout << "[bouncer-nft] [RELEASE] unblocking " << ip << "\n";
                for (const auto& ip : diff.to_add) std::cout << "[bouncer-nft] [ENFORCE] blocking " << ip << "\n";
            } else {
                // nft transactions are all-or-nothing (see
                // nft_bouncer_core.h): nothing changed, and the next poll
                // re-reads the sets and tries again.
                std::cerr << "[bouncer-nft] failed to apply diff (" << diff.to_add.size() << " add, "
                          << diff.to_remove.size() << " remove), will retry next poll\n";
            }
        }
        // On fetch failure: the sets stay as they are (fail static, not
        // fail open), same as bouncer-xdp.

        for (int i = 0; i < poll_interval_s * 10 && g_running; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    std::cout << "\n[bouncer-nft] shutting down (enforcement stays in place - "
                 "run 'cleanup' to remove the table)\n";
    return 0;
}
