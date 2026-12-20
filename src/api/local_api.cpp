// SPDX-License-Identifier: MIT
// Local API: the shared control plane (docs/adr/0001-architecture.md).
//
// Bouncers (bouncer-xdp and bouncer-nft) poll GET /decisions to learn which
// addresses and ranges to block. GET /export gives alerts and raw events as
// CSV or JSON. /metrics serves Prometheus, /ui/ the dashboard.
//
// This binary opens the SAME SQLite file the agent writes to (WAL mode,
// safe for concurrent readers) rather than owning its own copy of the
// data, so it can run on the same host as the agent today and, once the
// storage layer gains a networked backend, on a separate host later
// without changing this file's logic. It opens it read-only and never
// creates it: until the engine has set the database up, every data
// endpoint answers 503, which bouncers treat as "keep what you enforce",
// never as "nothing is blocked".
//
// TLS/mTLS (ADR-0012): optional, off by default so existing plaintext
// deployments keep working unchanged. Set LOCAL_API_TLS_CERT/_KEY to turn
// on TLS; additionally set LOCAL_API_TLS_CLIENT_CA to require and verify
// a client certificate from every caller (mTLS) on top of the existing
// bearer-token check, not instead of it - the two are independent layers
// (a stolen token alone, or a stolen cert alone, still isn't enough).
#include <httplib.h>
#include <sstream>
#include <nlohmann/json.hpp>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <ctime>
#include <string>

#include <chrono>
#include <filesystem>
#include <unistd.h>

#include "dashboard_api.h"
#include "healthz.h"
#include "paths.h"
#include "scope.h"
#include "storage.h"
#include "syscall_filter.h"
#include "utils.h"

namespace {

// Constant-time-ish compare to avoid the most obvious timing side channel
// on the bearer token check. TLS/mTLS (see the file header above and
// ADR-0012) is the independent, separate control for the connection
// itself; this is just about the token comparison not leaking its own
// length/content via timing.
//
// Deliberately does NOT short-circuit on a.size() != b.size(): an early
// return there would still run in time proportional to whether the
// lengths matched, letting a remote attacker binary-search the real
// token's length (by timing requests with Authorization headers of
// different lengths) before attacking its content. Instead, the length
// mismatch is folded into the same accumulator as the byte comparison,
// and the loop always runs max(a.size(), b.size()) iterations.
bool tokens_match(const std::string& a, const std::string& b) {
    unsigned char diff = static_cast<unsigned char>(a.size() != b.size());
    size_t n = a.size() > b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
        unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
        diff |= ca ^ cb;
    }
    return diff == 0;
}

std::string require_env(const char* name, const std::string& fallback) {
    const char* v = std::getenv(name);
    return v ? std::string(v) : fallback;
}

bool file_readable(const std::string& path) {
    if (path.empty()) return false;
    std::ifstream f(path);
    return f.good();
}

// The database, opened read-only on first use and retried on each request
// until that works (the engine may start after local-api).
class ReadOnlyDb {
public:
    explicit ReadOnlyDb(std::string path) : path_(std::move(path)) {}

    Storage* get(std::string& why) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!storage_) {
            try {
                storage_ = std::make_unique<Storage>(path_, Storage::ReadOnly{});
                std::cout << "[local-api] opened " << path_ << " read-only" << std::endl;
            } catch (const std::exception& e) {
                why = e.what();
                if (why != last_error_) std::cerr << "[local-api] database not available: " << why << std::endl;
                last_error_ = why;
                return nullptr;
            }
        }
        return storage_.get();
    }

private:
    std::string path_;
    std::mutex mutex_;
    std::unique_ptr<Storage> storage_;
    std::string last_error_;
};

// The web dashboard's files: LOCAL_API_DASHBOARD_DIR, else the first of
// ./dashboard (source folder), <program>/../dashboard (build/local-api) and
// <program>/dashboard (installed in /opt/xdp-engine) that has index.html.
// Empty if none does.
std::string find_dashboard_dir() {
    auto has_index = [](const std::string& d) { return access((d + "/index.html").c_str(), R_OK) == 0; };
    if (const char* env = std::getenv("LOCAL_API_DASHBOARD_DIR")) return has_index(env) ? env : "";
    const std::string prog = paths::program_dir();
    for (const std::string& d : {std::string("dashboard"), prog + "/../dashboard", prog + "/dashboard"}) {
        if (has_index(d)) return d;
    }
    return "";
}

// Attacker-controlled text (usernames, URLs) may not be valid UTF-8; never
// let that make a response fail.
std::string to_json_text(const nlohmann::json& j) {
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

std::string healthz_body(ReadOnlyDb& db) {
    std::string why;
    nlohmann::json rows = nlohmann::json::array();
    if (Storage* s = db.get(why)) {
        try {
            rows = s->query_rows("SELECT name, value, ts FROM engine_counters");
        } catch (const std::exception&) {
            // an older database without the table: nothing to add
        }
    }
    return healthz_from_counters(rows, static_cast<std::int64_t>(std::time(nullptr))).dump();
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <path-to-engine.db> [port]\n";
        return 1;
    }
    const std::string db_path = argv[1];
    int port = 8088;
    if (argc >= 3) {
        const std::string p = argv[2];
        port = (!p.empty() && p.size() <= 5 && p.find_first_not_of("0123456789") == std::string::npos) ? std::stoi(p) : 0;
        if (port < 1 || port > 65535) {
            std::cerr << "[local-api] port must be 1 to 65535, not \"" << p << "\"\n";
            return 1;
        }
    }

    // Loopback by default: /decisions tells anyone who can reach it which
    // IPs are blocked, and /export hands out the whole event history. Bouncers
    // on other hosts (docs/multihost-lab.md) need LOCAL_API_BIND=0.0.0.0 or
    // a specific interface address, and then a token is mandatory.
    const std::string bind_addr = require_env("LOCAL_API_BIND", "127.0.0.1");
    const bool loopback_only = is_loopback_bind_address(bind_addr);

    const std::string token = require_env("LOCAL_API_TOKEN", "");
    if (token.empty()) {
        if (!loopback_only) {
            std::cerr << "[local-api] refusing to listen on " << bind_addr
                      << " without LOCAL_API_TOKEN: a non-loopback bind would expose "
                         "/decisions and /export unauthenticated. Set LOCAL_API_TOKEN, "
                         "or leave LOCAL_API_BIND unset to listen on 127.0.0.1 only.\n";
            return 1;
        }
        std::cerr << "[warn] LOCAL_API_TOKEN is not set; the API is unauthenticated "
                     "(listening on loopback only).\n";
    }
    // Optional second token that can only read /decisions, for bouncers:
    // a bouncer host that is broken into then can't export the event
    // history (usernames, URLs) or read the dashboard.
    const std::string bouncer_token = token.empty() ? "" : require_env("LOCAL_API_BOUNCER_TOKEN", "");
    if (!bouncer_token.empty() && tokens_match(bouncer_token, token)) {
        std::cerr << "[local-api] LOCAL_API_BOUNCER_TOKEN must differ from LOCAL_API_TOKEN\n";
        return 1;
    }

    // TLS (ADR-0012): both cert and key must be given together, or neither.
    // A single one set is almost certainly a typo'd env var, not an
    // intentional half-configuration, so this fails loudly at startup
    // rather than silently falling back to plaintext.
    const std::string tls_cert = require_env("LOCAL_API_TLS_CERT", "");
    const std::string tls_key = require_env("LOCAL_API_TLS_KEY", "");
    const std::string tls_client_ca = require_env("LOCAL_API_TLS_CLIENT_CA", "");
    if (tls_cert.empty() != tls_key.empty()) {
        std::cerr << "[local-api] LOCAL_API_TLS_CERT and LOCAL_API_TLS_KEY must both be set "
                     "to enable TLS, or both left unset to run plaintext. Only one was given.\n";
        return 1;
    }
    const bool tls_enabled = !tls_cert.empty();
    if (!tls_enabled && !tls_client_ca.empty()) {
        std::cerr << "[local-api] LOCAL_API_TLS_CLIENT_CA was set without LOCAL_API_TLS_CERT/"
                     "_KEY - mTLS needs TLS itself enabled first.\n";
        return 1;
    }
    if (tls_enabled && (!file_readable(tls_cert) || !file_readable(tls_key))) {
        std::cerr << "[local-api] could not read LOCAL_API_TLS_CERT (" << tls_cert
                  << ") or LOCAL_API_TLS_KEY (" << tls_key << ")\n";
        return 1;
    }
    if (!tls_client_ca.empty() && !file_readable(tls_client_ca)) {
        std::cerr << "[local-api] could not read LOCAL_API_TLS_CLIENT_CA (" << tls_client_ca << ")\n";
        return 1;
    }

    ReadOnlyDb db{db_path};
    {
        std::string why;
        db.get(why);  // say at startup whether the database is there yet
    }
    // 503 and false when the database can't be read yet.
    auto open_db = [&db](httplib::Response& res) -> Storage* {
        std::string why;
        Storage* s = db.get(why);
        if (!s) {
            res.status = 503;
            res.set_content(nlohmann::json{{"error", "database not available: " + why}}.dump(), "application/json");
        }
        return s;
    };

    // A plain httplib::Server when TLS is off (unchanged default behavior
    // for every existing deployment); an SSLServer, constructed through the
    // same base-class pointer, when it's on. If LOCAL_API_TLS_CLIENT_CA is
    // also set, passing it as SSLServer's third constructor argument makes
    // cpp-httplib require *and verify* a client certificate against that CA
    // on every connection (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
    // under the hood) - a handshake with no cert, or a cert signed by some
    // other CA, is rejected before any request handler (including the
    // bearer-token check below) ever runs.
    std::unique_ptr<httplib::Server> svr_owner;
    if (tls_enabled) {
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
        auto* ssl_svr = new httplib::SSLServer(
            tls_cert.c_str(), tls_key.c_str(),
            tls_client_ca.empty() ? nullptr : tls_client_ca.c_str());
        if (!ssl_svr->is_valid()) {
            std::cerr << "[local-api] failed to initialize TLS - check that "
                         "LOCAL_API_TLS_CERT/_KEY (and _CLIENT_CA, if set) are valid PEM files\n";
            delete ssl_svr;
            return 1;
        }
        svr_owner.reset(ssl_svr);
#else
        std::cerr << "[local-api] built without CPPHTTPLIB_OPENSSL_SUPPORT - cannot enable "
                     "TLS. Rebuild against a cpp-httplib with OpenSSL support.\n";
        return 1;
#endif
    } else {
        svr_owner = std::make_unique<httplib::Server>();
    }
    httplib::Server& svr = *svr_owner;

    // On loopback, a request naming any other host was sent by a browser to
    // a name an attacker controls that now resolves to 127.0.0.1 (DNS
    // rebinding): a web page on this machine reading the API. Refuse it.
    // LOCAL_API_ALLOWED_HOSTS adds names (an SSH tunnel's, say).
    if (loopback_only) {
        std::vector<std::string> allowed_hosts = {"localhost", "127.0.0.1", "::1"};
        std::stringstream extra(require_env("LOCAL_API_ALLOWED_HOSTS", ""));
        for (std::string h; std::getline(extra, h, ',');) {
            if (!h.empty()) allowed_hosts.push_back(h);
        }
        svr.set_pre_routing_handler([allowed_hosts](const httplib::Request& req, httplib::Response& res) {
            if (host_header_allowed(req.get_header_value("Host"), allowed_hosts)) {
                return httplib::Server::HandlerResponse::Unhandled;
            }
            res.status = 403;
            res.set_content(R"({"error":"unexpected Host header"})", "application/json");
            return httplib::Server::HandlerResponse::Handled;
        });
    }

    // allow_bouncer: the bouncer token is good here too (only /decisions
    // and /lists).
    auto check_auth = [&](const httplib::Request& req, httplib::Response& res, bool allow_bouncer = false) -> bool {
        if (token.empty()) return true; // explicitly opted out above
        auto it = req.headers.find("Authorization");
        const std::string given = it == req.headers.end() ? "" : it->second;
        const bool full = tokens_match(given, "Bearer " + token);
        const bool bouncer = !bouncer_token.empty() && tokens_match(given, "Bearer " + bouncer_token);
        if (!full && !(allow_bouncer && bouncer)) {
            res.status = 401;
            res.set_content(R"({"error":"unauthorized"})", "application/json");
            return false;
        }
        return true;
    };

    // Always 200 while local-api runs (it is its liveness check). The body
    // also says whether the engine's log inputs are being read
    // (input_health.h): "degraded" when one isn't. Only state names, no
    // paths, so it needs no token.
    svr.Get("/healthz", [&db](const httplib::Request&, httplib::Response& res) {
        res.set_content(healthz_body(db), "application/json");
    });

    svr.Get("/decisions", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res, true)) return;
        Storage* storage = open_db(res);
        if (!storage) return;
        auto decisions = storage->get_active_decisions();
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& d : decisions) {
            arr.push_back({
                {"ip", d.ip},
                {"action", d.action},
                {"reason", d.reason},
                {"rule", d.rule},
                {"expires_at_unix", d.expires_at_unix},
                {"ttl_seconds", d.ttl_seconds},
                {"host", d.host},
            });
        }
        // ?scoped=1: port blocks and slow-downs too. Only bouncers that
        // ask get them: an older one, ignoring "action", would block the
        // address on every port.
        if (req.get_param_value("scoped") == "1") {
            for (const auto& d : storage->get_active_scoped()) {
                nlohmann::json ports = nlohmann::json::array();
                for (const auto& p : scope::parse_ports(d.ports).value_or(std::vector<scope::Port>{})) {
                    ports.push_back(std::string(scope::proto_name(p.proto)) + "/" + std::to_string(p.port));
                }
                nlohmann::json j{{"ip", d.ip},
                                 {"action", d.action},
                                 {"ports", ports},
                                 {"reason", d.reason},
                                 {"rule", d.rule},
                                 {"expires_at_unix", d.expires_at_unix},
                                 {"ttl_seconds", d.ttl_seconds},
                                 {"host", d.host}};
                if (d.action == scope::kThrottle) j["rate"] = d.rate;
                arr.push_back(std::move(j));
            }
        }
        res.set_content(arr.dump(), "application/json");
    });

    // The blocklists the engine keeps (lists.h), for bouncers: version and
    // ranges by list. ETag is the version, so a bouncer asking again with
    // If-None-Match gets 304 until the lists change. The body for the
    // current version is kept, not rebuilt for every bouncer.
    struct ListsCache {
        std::mutex m;
        int64_t version = -1;
        std::string body;
    };
    auto lists_cache = std::make_shared<ListsCache>();
    svr.Get("/lists", [&, lists_cache](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res, true)) return;
        Storage* storage = open_db(res);
        if (!storage) return;
        const int64_t version = storage->lists_version();
        const std::string etag = "\"" + std::to_string(version) + "\"";
        res.set_header("ETag", etag);
        if (req.get_header_value("If-None-Match") == etag) {
            res.status = 304;
            return;
        }
        std::lock_guard<std::mutex> l(lists_cache->m);
        if (lists_cache->version != version) {
            nlohmann::json j{{"version", version}, {"lists", nlohmann::json::object()}};
            for (const auto& [name, ranges] : storage->list_entries()) j["lists"][name] = ranges;
            lists_cache->body = j.dump();
            lists_cache->version = version;
        }
        res.set_content(lists_cache->body, "application/json");
    });

    svr.Get("/export", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res)) return;
        const std::string type = req.has_param("type") ? req.get_param_value("type") : "alerts";
        const std::string format = req.has_param("format") ? req.get_param_value("format") : "json";
        const std::string since = req.has_param("since") ? req.get_param_value("since") : "";
        const std::string until = req.has_param("until") ? req.get_param_value("until") : "";
        // Paged: at most `limit` rows (default 10,000, at most 100,000) with
        // id greater than `after_id`. A full page carries X-Next-After-Id,
        // the value to pass for the next one.
        long long limit = 10000;
        long long after_id = 0;
        try {
            if (req.has_param("limit")) limit = std::stoll(req.get_param_value("limit"));
            if (req.has_param("after_id")) after_id = std::stoll(req.get_param_value("after_id"));
        } catch (const std::exception&) {
            limit = -1;
        }
        if (limit < 1 || limit > 100000 || after_id < 0) {
            res.status = 400;
            res.set_content(R"({"error":"limit must be 1 to 100000 and after_id a whole number"})", "application/json");
            return;
        }

        if (format != "csv" && format != "json") {
            res.status = 400;
            res.set_content(R"({"error":"format must be csv or json"})", "application/json");
            return;
        }

        std::string body;
        if (type != "alerts" && type != "events") {
            res.status = 400;
            res.set_content(R"({"error":"type must be alerts or events"})", "application/json");
            return;
        }
        Storage* storage = open_db(res);
        if (!storage) return;
        ExportPage page;
        try {
            body = (type == "alerts") ? storage->export_alerts(format, since, until, after_id, limit, &page)
                                      : storage->export_events(format, since, until, after_id, limit, &page);
        } catch (const std::invalid_argument& e) {
            res.status = 400;
            res.set_content(nlohmann::json{{"error", e.what()}}.dump(), "application/json");
            return;
        }

        const std::string content_type = (format == "csv") ? "text/csv" : "application/json";
        res.set_header("Content-Disposition", "attachment; filename=\"" + type + "." + format + "\"");
        if (page.rows == limit) res.set_header("X-Next-After-Id", std::to_string(page.last_id));
        res.set_content(body, content_type.c_str());  // cpp-httplib 0.10 (Ubuntu 22.04) takes a C string
    });

    // Prometheus metrics. Auth-gated the same as
    // /decisions and /export - a scrape config authenticates with
    // `authorization: {credentials: "<token>"}`, the standard way
    // Prometheus sends a static bearer token.
    svr.Get("/metrics", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res)) return;
        Storage* storage = open_db(res);
        if (!storage) return;
        auto summary = storage->get_metrics_summary();
        res.set_content(format_prometheus_metrics(summary), "text/plain; version=0.0.4; charset=utf-8");
    });

    // --- Web dashboard (dashboard/): its files, and read-only JSON for it.
    // The pages hold no data; every /api/dashboard/ call needs the token.
    const std::string dashboard_dir = find_dashboard_dir();
    if (!dashboard_dir.empty()) {
        svr.set_mount_point("/ui", dashboard_dir);
        // Only this server's own files: no inline or third-party script or
        // style, no framing, no referrer.
        svr.set_file_request_handler([](const httplib::Request&, httplib::Response& res) {
            res.set_header("Content-Security-Policy",
                           "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                           "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
            res.set_header("X-Content-Type-Options", "nosniff");
            res.set_header("Referrer-Policy", "no-referrer");
            res.set_header("Cache-Control", "no-cache");
        });
        svr.Get("/", [](const httplib::Request&, httplib::Response& res) { res.set_redirect("/ui/"); });
        svr.Get("/ui", [](const httplib::Request&, httplib::Response& res) { res.set_redirect("/ui/"); });
    } else {
        svr.Get("/", [](const httplib::Request&, httplib::Response& res) {
            res.set_content("local-api is running. The web dashboard's files were not found "
                            "(set LOCAL_API_DASHBOARD_DIR to the dashboard/ folder).\n",
                            "text/plain; charset=utf-8");
        });
    }

    auto json_reply = [](httplib::Response& res, const nlohmann::json& body) {
        res.set_header("Cache-Control", "no-store");
        res.set_header("X-Content-Type-Options", "nosniff");
        res.set_content(to_json_text(body), "application/json");
    };

    svr.Get("/api/dashboard/overview", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res)) return;
        Storage* storage = open_db(res);
        if (!storage) return;
        std::error_code ec;
        const auto size = std::filesystem::file_size(db_path, ec);
        const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
        try {
            json_reply(res, dashboard::overview(*storage, now_ms, ec ? 0 : size));
        } catch (const std::exception& e) {
            res.status = 500;
            json_reply(res, {{"error", e.what()}});
        }
    });

    svr.Get("/api/dashboard/feed", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res)) return;
        Storage* storage = open_db(res);
        if (!storage) return;
        int limit = 150;
        if (req.has_param("limit")) {
            try {
                limit = std::stoi(req.get_param_value("limit"));
            } catch (...) {
                res.status = 400;
                json_reply(res, {{"error", "limit must be a number"}});
                return;
            }
        }
        try {
            json_reply(res, dashboard::feed(*storage, limit));
        } catch (const std::exception& e) {
            res.status = 500;
            json_reply(res, {{"error", e.what()}});
        }
    });

    svr.Get(R"(/api/dashboard/alerts/(\d{1,18}))", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_auth(req, res)) return;
        Storage* storage = open_db(res);
        if (!storage) return;
        try {
            auto detail = dashboard::alert_detail(*storage, std::stoll(req.matches[1].str()));
            if (detail.is_null()) {
                res.status = 404;
                json_reply(res, {{"error", "no such alert"}});
                return;
            }
            json_reply(res, detail);
        } catch (const std::exception& e) {
            res.status = 500;
            json_reply(res, {{"error", e.what()}});
        }
    });

    // httplib's default also sets SO_REUSEPORT, which lets a second
    // local-api (same user) silently share the port with an old one and
    // answer half the requests. Plain SO_REUSEADDR only: quick restarts
    // still work, a second copy fails loudly.
    svr.set_socket_options([](socket_t sock) {
        int yes = 1;
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    });
    if (!svr.bind_to_port(bind_addr.c_str(), port)) {  // C string: cpp-httplib 0.10
        std::cerr << "[local-api] cannot listen on " << bind_addr << ":" << port
                  << " - most likely another program (an older local-api?) already uses that port. "
                     "Check with: sudo ss -ltnp 'sport = :" << port << "'\n";
        return 1;
    }
    if (!dashboard_dir.empty()) {
        std::cout << "[local-api] web dashboard: http" << (tls_enabled ? "s" : "") << "://"
                  << (bind_addr == "0.0.0.0" ? "127.0.0.1" : bind_addr) << ":" << port << "/ui/ (files in "
                  << dashboard_dir << ")" << std::endl;
    }
    if (auto e = syscall_filter::install(/*allow_bpf=*/false); !e.empty()) {
        std::cerr << "[local-api] warning: system call filter not installed: " << e << "\n";
    }
    std::error_code abs_ec;
    const auto db_shown = std::filesystem::absolute(db_path, abs_ec).lexically_normal().string();
    std::cout << "[local-api] listening on " << bind_addr << ":" << port << " (db=" << (abs_ec ? db_path : db_shown) << ", tls="
              << (tls_enabled ? (tls_client_ca.empty() ? "server-only" : "mutual") : "off")
              << ")" << std::endl;
    return svr.listen_after_bind() ? 0 : 1;
}
