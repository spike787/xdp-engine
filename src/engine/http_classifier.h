// SPDX-License-Identifier: MIT
#ifndef HTTP_CLASSIFIER_H
#define HTTP_CLASSIFIER_H

// Decides which attack types an HTTP request shows, on the decoded request
// (http_request.h), not on the raw log text.
//
//   http_sqli       libinjection on each argument name and value, the
//                   User-Agent and the Referer
//   http_xss        libinjection on each argument, the path and the Referer
//   http_traversal  the path climbs above the web root once decoded and
//                   resolved; or an argument holds a multi-level "../", a
//                   "../" to a known system file, or an absolute path into
//                   system directories
//   http_scanner    the User-Agent matches the HTTP_SCANNER rule's patterns
//
// `patterns:` on an http_* rule in rules.yaml add matches on top of the
// built-in checks (RE2, case-insensitive, on the decoded path, query and
// User-Agent). A type is only checked if some rule uses it.

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "http_request.h"
#include "rule_engine.h"

extern "C" {
#include "third_party/libinjection/libinjection.h"
}

struct HttpFinding {
    std::string type;    // http_sqli, http_xss, http_traversal, http_scanner
    std::string where;   // "arg id", "path", "user-agent", ...
    std::string detail;  // libinjection fingerprint or what matched
};

class HttpClassifier {
public:
    explicit HttpClassifier(const RuleEngine& rule_engine) {
        RE2::Options opt;
        opt.set_case_sensitive(false);
        opt.set_log_errors(false);
        for (const auto& r : rule_engine.get_rules()) {
            if (r.match_type.rfind("http_", 0) != 0) continue;
            enabled_.insert(r.match_type);
            for (const auto& pat : r.patterns) {
                auto re = std::make_shared<RE2>(pat, opt);
                if (re->ok()) extra_.push_back({r.match_type, pat, re});
            }
        }
    }

    bool enabled(const std::string& type) const { return enabled_.count(type) > 0; }

    std::vector<HttpFinding> classify(const HttpRequest& req) const {
        std::vector<HttpFinding> out;
        auto add = [&](const std::string& type, std::string where, std::string detail) {
            for (const auto& f : out) {
                if (f.type == type) return;  // one finding per type is enough
            }
            out.push_back({type, std::move(where), std::move(detail)});
        };

        if (enabled("http_traversal")) {
            if (req.path_escapes_root) add("http_traversal", "path", "climbs above the web root");
            for (const auto& [name, value] : req.args) {
                std::string why = traversal_in_value(value);
                if (!why.empty()) add("http_traversal", "arg " + name, why);
            }
        }
        if (enabled("http_sqli")) {
            for (const auto& [name, value] : req.args) {
                std::string fp;
                if (is_sqli(value, fp)) add("http_sqli", "arg " + name, fp);
                else if (is_sqli(name, fp)) add("http_sqli", "arg name", fp);
            }
            std::string fp;
            if (is_sqli(req.user_agent, fp)) add("http_sqli", "user-agent", fp);
            else if (is_sqli(req.referer, fp)) add("http_sqli", "referer", fp);
        }
        if (enabled("http_xss")) {
            for (const auto& [name, value] : req.args) {
                if (is_xss(value)) add("http_xss", "arg " + name, "");
                else if (is_xss(name)) add("http_xss", "arg name", "");
            }
            if (is_xss(req.path_decoded)) add("http_xss", "path", "");
            if (is_xss(req.referer)) add("http_xss", "referer", "");
        }
        // extra patterns from rules.yaml
        for (const auto& x : extra_) {
            if (x.type == "http_scanner") {
                if (RE2::PartialMatch(req.user_agent, *x.re)) add(x.type, "user-agent", x.pattern);
            } else if (RE2::PartialMatch(req.path_decoded, *x.re) || RE2::PartialMatch(req.query, *x.re) ||
                       (x.type == "http_sqli" && RE2::PartialMatch(req.user_agent, *x.re))) {
                add(x.type, "pattern", x.pattern);
            }
        }
        return out;
    }

    // Older interface: `target` is a request path (with any query string),
    // `user_agent` the User-Agent. Returns the first finding's type in the
    // order traversal, sqli, xss, scanner, or "".
    std::string classify(const std::string& target, const std::string& user_agent) const {
        auto found = classify(make_http_request("GET", target, 0, user_agent, ""));
        for (const char* t : {"http_traversal", "http_sqli", "http_xss", "http_scanner"}) {
            for (const auto& f : found) {
                if (f.type == t) return f.type;
            }
        }
        return "";
    }

    // --- the checks, public for tests ---

    static bool is_sqli(const std::string& s, std::string& fingerprint) {
        if (s.size() < 2) return false;
        // Plain words ("credit union select savings") can't change a query's
        // meaning: an injection needs a digit or a quote, bracket, comma,
        // operator or comment. libinjection flags some such phrases.
        bool words_only = true;
        for (unsigned char c : s) {
            if (!(std::isalpha(c) || c == ' ' || c >= 0x80)) {
                words_only = false;
                break;
            }
        }
        if (words_only) return false;
        char fp[8] = {0};
        bool hit = libinjection_sqli(s.data(), s.size(), fp) == LIBINJECTION_RESULT_TRUE;
        fingerprint = fp;
        return hit;
    }

    static bool is_xss(const std::string& s) {
        if (s.size() < 3) return false;
        if (libinjection_xss(s.data(), s.size()) == LIBINJECTION_RESULT_TRUE) return true;
        return is_script_url(s);
    }

    // A value that is itself a script URL ("javascript:...", also with
    // tabs/newlines/entities inside the scheme, which browsers ignore).
    // libinjection only flags these inside an HTML attribute.
    static bool is_script_url(const std::string& s) {
        std::string scheme;
        for (std::size_t i = 0; i < s.size() && scheme.size() < 16; i++) {
            unsigned char c = static_cast<unsigned char>(s[i]);
            if (c == ':') break;
            if (c <= 0x20) continue;  // browsers drop these inside a scheme
            if (c == '&') {           // &#x09; / &#9; style entities
                auto semi = s.find(';', i);
                if (semi != std::string::npos && semi - i < 10) {
                    i = semi;
                    continue;
                }
            }
            scheme += static_cast<char>(std::tolower(c));
        }
        return scheme == "javascript" || scheme == "vbscript" || scheme == "livescript" ||
               (scheme == "data" && s.find("text/html") != std::string::npos);
    }

    // Why an argument value looks like a path-traversal / file-inclusion
    // attempt, or "" if it doesn't. A single "../" is common in legitimate
    // relative links and redirects, so on its own it is not enough.
    static std::string traversal_in_value(const std::string& raw) {
        std::string v;
        v.reserve(raw.size());
        for (char c : raw) v += (c == '\\') ? '/' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        // ignore anything after a NUL, like the C code it targets would
        std::string upto_nul = v.substr(0, v.find('\0'));
        int climbs = 0;
        for (std::size_t p = upto_nul.find("../"); p != std::string::npos; p = upto_nul.find("../", p + 3)) climbs++;
        if (upto_nul.size() >= 2 && upto_nul.compare(upto_nul.size() - 2, 2, "..") == 0) climbs++;
        // Relative links in redirects ("../../cart") are normal; climbing
        // three or more levels, or two levels to a config/key/log-type file,
        // is how a traversal reaches files outside the web root.
        if (climbs >= 3) return "climbs " + std::to_string(climbs) + " directories";
        if (climbs >= 2) {
            auto dot = upto_nul.rfind('.');
            std::string ext = (dot == std::string::npos || upto_nul.find('/', dot) != std::string::npos) ? "" : upto_nul.substr(dot);
            for (const char* x : kSensitiveExtensions) {
                if (ext == x) return "climbs " + std::to_string(climbs) + " directories to a " + ext + " file";
            }
        }
        for (const char* f : kSensitiveFiles) {
            if (upto_nul.find(f) != std::string::npos) {
                if (climbs >= 1) return std::string("../ to ") + f;
                if (upto_nul.rfind("/", 0) == 0 || upto_nul.rfind("file:", 0) == 0) return std::string("absolute path to ") + f;
            }
        }
        if (upto_nul.rfind("file://", 0) == 0) return "file:// URL";
        if (upto_nul.size() >= 3 && std::isalpha(static_cast<unsigned char>(upto_nul[0])) && upto_nul[1] == ':' &&
            upto_nul[2] == '/') {
            return "absolute Windows path";
        }
        for (const char* d : kSystemDirs) {
            if (upto_nul.rfind(d, 0) == 0) return std::string("absolute path into ") + d;
        }
        if (v.find('\0') != std::string::npos && (climbs >= 1 || upto_nul.find('/') != std::string::npos)) {
            return "NUL byte after a path";
        }
        return "";
    }

private:
    static constexpr const char* kSensitiveFiles[] = {
        "etc/passwd", "etc/shadow", "etc/group", "etc/hosts", "etc/issue", "proc/self/", "proc/version",
        "win.ini", "boot.ini", "system32/", ".ssh/", "id_rsa", ".htpasswd", "web.config", "wp-config.php",
    };
    static constexpr const char* kSensitiveExtensions[] = {
        ".conf", ".cfg", ".ini", ".env", ".php", ".log", ".xml", ".yml", ".yaml", ".json", ".key", ".pem",
        ".bak", ".sql", ".db", ".sqlite", ".passwd", ".htaccess", ".properties",
    };
    static constexpr const char* kSystemDirs[] = {
        "/etc/", "/proc/", "/root/", "/boot/", "/sys/", "/dev/", "/bin/", "/sbin/", "/usr/", "/var/",
        "/lib/", "/windows/", "/winnt/",
    };

    struct Extra {
        std::string type;
        std::string pattern;
        std::shared_ptr<RE2> re;
    };
    std::set<std::string> enabled_;
    std::vector<Extra> extra_;
};

#endif  // HTTP_CLASSIFIER_H
