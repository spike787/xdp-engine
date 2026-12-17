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
//   http_jndi       a Log4j JNDI lookup ("${jndi:", also nested or
//                   obfuscated) in the path, an argument, the User-Agent or
//                   the Referer
//   http_shellshock a function definition "() {" opening the User-Agent,
//                   the Referer or an argument (CVE-2014-6271)
//   http_ssrf       a URL or host in an argument or the path points at a
//                   cloud metadata service (169.254.169.254 in any numeric
//                   or IPv4-mapped spelling, metadata.google.internal, ...)
//   http_cmdi       an argument runs a shell command: a separator (; | &
//                   newline ` $( ) followed by a command ("|id", "$(whoami)",
//                   ";cat /etc/passwd")
//   http_ssti, http_xxe, http_nosqli, http_php, http_deserialization,
//   http_redirect, http_smuggling (CR/LF injection)
//                   see http_checks.h
//   http_sensitive_file  the path asks for a file no site serves: .git/,
//                   .env, .aws/ (strong); backups and config files answered
//                   4xx (weak: config.xml can be a real download)
//   http_exploit    the path of a web vulnerability exploited in the wild
//                   (config/data/exploit-paths.txt), answered 4xx: a
//                   scanner looking for software that isn't here (weak)
//
// "Arguments" are the query string's, and, where the inline check sees
// them (inline_check.h), the body's fields and the cookies. Cookies score
// at most weak for SQL injection and XSS: they carry encoded blobs that
// look like code more often than query values do.
//
// Each finding has a score. 10 is enough on its own to block (the rules
// sum scores per source over a minute and block at 10); 5 needs a second
// sign; 3 is what any finding is worth in a free-text argument (a search
// box, a comment), where people type SQL, paths and code as text. A
// request whose findings add up to 10 or more counts as 10.
//
// `patterns:` on an http_* rule in rules.yaml add matches on top of the
// built-in checks (RE2, case-insensitive, on the decoded path, query and
// User-Agent). A type is only checked if some rule uses it.

#include <re2/re2.h>

#include <arpa/inet.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "http_checks.h"
#include "http_request.h"
#include "rule_engine.h"
#include "paths.h"
#include "web_data.h"

extern "C" {
#include "third_party/libinjection/libinjection.h"
}

struct HttpFinding {
    std::string type;    // http_sqli, http_xss, ... (see the list above)
    std::string where;   // "arg id", "path", "user-agent", ...
    std::string detail;  // libinjection fingerprint or what matched
    int score = 10;      // see above
};

class HttpClassifier {
public:
    // The word lists come from the rules file's data/ folder, then the
    // program's (web_data.h); `data` gives them directly instead.
    explicit HttpClassifier(const RuleEngine& rule_engine, std::shared_ptr<const WebData> data = nullptr)
        : data_(std::move(data)) {
        if (!data_) {
            const std::string& src = rule_engine.source();
            const auto slash = src.rfind('/');
            const std::string dir = slash == std::string::npos ? "." : src.substr(0, slash);
            std::string problems;
            data_ = WebData::load({dir + "/data", paths::program_dir() + "/data"}, &problems);
            static std::atomic<bool> told{false};
            if (!problems.empty() && !told.exchange(true)) {
                std::fprintf(stderr, "web checks run without some lists (looked in %s/data and %s/data):\n%s",
                             dir.c_str(), paths::program_dir().c_str(), problems.c_str());
            }
        }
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
    const WebData& data() const { return *data_; }

    std::vector<HttpFinding> classify(const HttpRequest& req) const {
        std::vector<HttpFinding> out;
        // One finding per type, the highest-scoring.
        auto add = [&](const std::string& type, std::string where, std::string detail, int score = httpscore::kStrong) {
            if (detail.size() > 120) detail.resize(120);
            for (auto& f : out) {
                if (f.type != type) continue;
                if (score > f.score) f = {type, std::move(where), std::move(detail), score};
                return;
            }
            out.push_back({type, std::move(where), std::move(detail), score});
        };
        // Every name=value the request carries: query, body fields, cookies.
        enum class Kind { Query, Body, Cookie };
        struct Input {
            Kind kind;
            const std::string* name;
            const std::string* value;
            std::string where;
            bool free_text;
        };
        std::vector<Input> inputs;
        inputs.reserve(req.args.size() + req.body_args.size() + req.cookies.size());
        if (!req.skip_url) {
            for (const auto& [n, v] : req.args) inputs.push_back({Kind::Query, &n, &v, "arg " + n, is_free_text_arg(n)});
        }
        for (const auto& [n, v] : req.body_args) inputs.push_back({Kind::Body, &n, &v, "body " + n, is_free_text_arg(n)});
        for (const auto& [n, v] : req.cookies) inputs.push_back({Kind::Cookie, &n, &v, "cookie " + n, false});
        auto score_for = [](const Input& in, int score) { return in.free_text ? std::min(score, httpscore::kFreeText) : score; };
        // Cookies carry encoded session blobs; libinjection's SQL and XSS
        // verdicts on them are worth less.
        auto blob_score = [&](const Input& in, int score) {
            return in.kind == Kind::Cookie ? std::min(score, httpscore::kWeak) : score_for(in, score);
        };
        const bool url = !req.skip_url;
        const WebData* data = data_.get();

        if (enabled("http_traversal")) {
            if (url && req.path_escapes_root) add("http_traversal", "path", "climbs above the web root");
            if (url && req.path_decoded.find("/..;") != std::string::npos) {
                add("http_traversal", "path", "..; (read as .. by Tomcat)");
            }
            for (const auto& in : inputs) {
                int score = 0;
                std::string why = traversal_in_value(*in.value, &score, data);
                if (!why.empty()) add("http_traversal", in.where, why, score_for(in, score));
            }
        }
        if (enabled("http_cmdi")) {
            for (const auto& in : inputs) {
                std::string why = command_injection(*in.value, data);
                if (!why.empty()) add("http_cmdi", in.where, why, score_for(in, httpscore::kStrong));
            }
        }
        if (enabled("http_sqli")) {
            std::string fp;
            for (const auto& in : inputs) {
                if (is_sqli(*in.value, fp)) add("http_sqli", in.where, fp, blob_score(in, httpscore::kStrong));
                else if (in.kind != Kind::Cookie && is_sqli(*in.name, fp)) add("http_sqli", "arg name", fp);
                else if (std::string why = httpcheck::sql_extra(*in.value); !why.empty()) {
                    add("http_sqli", in.where, why, blob_score(in, httpscore::kStrong));
                }
            }
            if (url && is_sqli(req.user_agent, fp)) add("http_sqli", "user-agent", fp);
            else if (url && is_sqli(req.referer, fp)) add("http_sqli", "referer", fp);
            // Headers that should hold an address
            for (const auto& [n, v] : req.headers) {
                if (is_address_header(n) && is_sqli(v, fp)) add("http_sqli", "header " + n, fp);
            }
        }
        if (enabled("http_xss")) {
            for (const auto& in : inputs) {
                if (is_xss(*in.value)) add("http_xss", in.where, "", blob_score(in, httpscore::kStrong));
                else if (in.kind != Kind::Cookie && is_xss(*in.name)) add("http_xss", "arg name", "");
                else if (std::string why = httpcheck::xss_extra(*in.value); !why.empty()) {
                    add("http_xss", in.where, why, blob_score(in, httpscore::kStrong));
                }
            }
            if (url && is_xss(req.path_decoded)) add("http_xss", "path", "");
            if (url && is_xss(req.referer)) add("http_xss", "referer", "");
        }
        if (enabled("http_jndi")) {
            if (url && has_jndi(req.user_agent)) add("http_jndi", "user-agent", "${jndi:");
            else if (url && has_jndi(req.referer)) add("http_jndi", "referer", "${jndi:");
            else if (url && has_jndi(req.path_decoded)) add("http_jndi", "path", "${jndi:");
            // Log4j evaluates it wherever it is logged, search box or not.
            for (const auto& in : inputs) {
                if (has_jndi(*in.value) || has_jndi(*in.name)) {
                    add("http_jndi", in.where, "${jndi:");
                    break;
                }
            }
            for (const auto& [n, v] : req.headers) {
                if (has_jndi(v)) {
                    add("http_jndi", "header " + n, "${jndi:");
                    break;
                }
            }
        }
        if (enabled("http_shellshock")) {
            if (url && is_shellshock(req.user_agent)) add("http_shellshock", "user-agent", "() {");
            else if (url && is_shellshock(req.referer)) add("http_shellshock", "referer", "() {");
            for (const auto& in : inputs) {
                if (is_shellshock(*in.value)) {
                    add("http_shellshock", in.where, "() {");
                    break;
                }
            }
            for (const auto& [n, v] : req.headers) {
                if (is_shellshock(v)) {
                    add("http_shellshock", "header " + n, "() {");
                    break;
                }
            }
        }
        if (enabled("http_ssrf")) {
            std::string what = url ? metadata_address(req.path_decoded) : "";
            if (!what.empty()) add("http_ssrf", "path", what);
            for (const auto& in : inputs) {
                what = metadata_address(*in.value);
                if (!what.empty()) add("http_ssrf", in.where, what, score_for(in, httpscore::kStrong));
            }
        }
        if (enabled("http_ssti")) {
            int score = 0;
            if (url) {
                std::string why = httpcheck::ssti(req.path_decoded, score, data);
                if (!why.empty()) add("http_ssti", "path", why, score);
            }
            for (const auto& in : inputs) {
                std::string why = httpcheck::ssti(*in.value, score, data);
                if (!why.empty()) add("http_ssti", in.where, why, score_for(in, score));
            }
        }
        if (enabled("http_xxe")) {
            int score = 0;
            for (const auto& in : inputs) {
                std::string why = httpcheck::xxe(*in.value, score);
                if (!why.empty()) add("http_xxe", in.where, why, score);
            }
            if (!req.body.empty()) {
                std::string why = httpcheck::xxe(req.body, score);
                if (!why.empty()) add("http_xxe", "body", why, score);
            }
        }
        if (enabled("http_nosqli")) {
            for (const auto& in : inputs) {
                if (in.kind == Kind::Cookie) continue;
                std::string why = httpcheck::nosqli_name(*in.name);
                if (!why.empty()) add("http_nosqli", in.where, why);
                why = httpcheck::nosqli_value(*in.value);
                if (!why.empty()) add("http_nosqli", in.where, why, score_for(in, httpscore::kStrong));
            }
            for (const auto& k : req.body_keys) {
                int score = 0;
                std::string why = httpcheck::nosqli_key(k, score);
                if (!why.empty()) add("http_nosqli", "body", why, score);
            }
        }
        if (enabled("http_php")) {
            int score = 0;
            for (const auto& in : inputs) {
                std::string why = httpcheck::php(*in.value, score, data);
                if (!why.empty()) add("http_php", in.where, why, score_for(in, score));
            }
            for (const auto& f : req.uploads) {
                std::string why = httpcheck::php_upload(f);
                if (!why.empty()) add("http_php", "upload", why, httpscore::kWeak);
            }
        }
        if (enabled("http_deserialization")) {
            int score = 0;
            for (const auto& in : inputs) {
                std::string why = httpcheck::deserialization(*in.value, score);
                if (!why.empty()) add("http_deserialization", in.where, why, score);
            }
            for (const auto& [n, v] : req.headers) {
                std::string why = httpcheck::deserialization(v, score);
                if (!why.empty()) add("http_deserialization", "header " + n, why, score);
            }
            if (!req.body.empty() && req.body_args.empty()) {
                std::string why = httpcheck::deserialization(req.body, score);
                if (!why.empty()) add("http_deserialization", "body", why, score);
            }
        }
        if (enabled("http_redirect")) {
            for (const auto& in : inputs) {
                if (in.kind == Kind::Cookie) continue;
                int score = 0;
                std::string why = httpcheck::open_redirect(*in.name, *in.value, req.host, score);
                if (!why.empty()) add("http_redirect", in.where, why, score);
            }
        }
        if (enabled("http_smuggling")) {
            if (url) {
                std::string why = httpcheck::crlf(req.path_decoded);
                if (!why.empty()) add("http_smuggling", "path", why);
            }
            for (const auto& in : inputs) {
                if (in.kind == Kind::Body) continue;  // forms send line breaks as CR LF
                std::string why = httpcheck::crlf(*in.value);
                if (!why.empty()) add("http_smuggling", in.where, why, score_for(in, httpscore::kStrong));
            }
            for (const auto& [n, v] : req.headers) {
                // nginx passes the original Transfer-Encoding as X-Original-TE
                // (deploy/nginx/xdp-engine.conf)
                if (n == "x-original-te" && !v.empty()) {
                    std::string te = httpcheck::lower(v);
                    if (te != "chunked") add("http_smuggling", "transfer-encoding", "Transfer-Encoding: " + v);
                }
            }
        }
        if (url && enabled("http_sensitive_file") && data) {
            bool dot = false;
            std::string f = data->restricted_file(httpcheck::lower(req.path), dot);
            if (f.empty() && req.path_decoded != req.path) f = data->restricted_file(httpcheck::lower(req.path_decoded), dot);
            // A dotfile (.git/, .env) is never part of a site. A name like
            // config.xml can be a real file people download: only a 4xx
            // (someone guessing) counts, weakly.
            if (!f.empty() && dot) add("http_sensitive_file", "path", f, httpscore::kStrong);
            else if (!f.empty() && req.status >= 400) {
                add("http_sensitive_file", "path", f + " (answered " + std::to_string(req.status) + ")", httpscore::kWeak);
            }
        }
        if (url && enabled("http_exploit") && data && req.status >= 400) {
            const std::string q = httpcheck::lower(req.query);
            std::string cves = data->exploit(httpcheck::lower(req.path_decoded), q);
            if (cves.empty()) cves = data->exploit(httpcheck::lower(req.path), q);
            if (!cves.empty()) add("http_exploit", "path", cves + " (answered " + std::to_string(req.status) + ")", httpscore::kWeak);
        }
        // extra patterns from rules.yaml, and the Core Rule Set's scanners
        if (url) {
            bool scanner = false;
            for (const auto& x : extra_) {
                if (x.type == "http_scanner") {
                    if (!scanner && RE2::PartialMatch(req.user_agent, *x.re)) {
                        add(x.type, "user-agent", x.pattern);
                        scanner = true;
                    }
                } else if (RE2::PartialMatch(req.path_decoded, *x.re) || RE2::PartialMatch(req.query, *x.re) ||
                           (x.type == "http_sqli" && RE2::PartialMatch(req.user_agent, *x.re))) {
                    add(x.type, "pattern", x.pattern);
                }
            }
            std::string agent;
            if (!scanner && enabled("http_scanner") && data && data->scanner_agents &&
                RE2::PartialMatch(req.user_agent, *data->scanner_agents, &agent)) {
                add("http_scanner", "user-agent", agent.empty() ? "scanner list" : agent);
            }
        }
        // Several weaker signs in one request add up.
        int total = 0;
        for (const auto& f : out) total += f.score;
        if (total >= httpscore::kStrong) {
            auto top = std::max_element(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.score < b.score; });
            top->score = std::max(top->score, httpscore::kStrong);
        }
        return out;
    }

    // Headers that should hold an address; anything else in them is
    // someone feeding them to a query.
    static bool is_address_header(const std::string& name) {
        return name == "x-forwarded-for" || name == "x-real-ip" || name == "client-ip" || name == "x-client-ip" ||
               name == "true-client-ip" || name == "x-originating-ip" || name == "x-remote-ip" ||
               name == "x-remote-addr" || name == "cf-connecting-ip" || name == "forwarded";
    }

    // Older interface: `target` is a request path (with any query string),
    // `user_agent` the User-Agent. Returns the first finding's type in the
    // order traversal, sqli, xss, jndi, shellshock, ssrf, scanner, or "".
    std::string classify(const std::string& target, const std::string& user_agent) const {
        auto found = classify(make_http_request("GET", target, 0, user_agent, ""));
        for (const char* t : {"http_traversal", "http_sqli", "http_xss", "http_jndi", "http_shellshock",
                              "http_ssrf", "http_cmdi", "http_scanner"}) {
            for (const auto& f : found) {
                if (f.type == t) return f.type;
            }
        }
        return "";
    }

    // --- the checks, public for tests ---

    // Arguments that carry what people type as text (search boxes,
    // comments, titles): SQL, code and paths in them are usually someone
    // asking about SQL, code or paths. Findings there only add a little.
    static bool is_free_text_arg(const std::string& name) {
        std::string n;
        for (unsigned char c : name) n += static_cast<char>(std::tolower(c));
        for (const char* f : kFreeTextArgs) {
            if (n == f) return true;
        }
        return false;
    }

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
    // `score` (optional) gets how strong the sign is: a "../" chain or a
    // known system file is strong; an absolute path that names no known
    // file, or one level up to a config-type file, is weak.
    static std::string traversal_in_value(const std::string& raw, int* score = nullptr, const WebData* data = nullptr) {
        int ignored = 0;
        int& sc = score ? *score : ignored;
        sc = httpscore::kStrong;
        std::string v;
        v.reserve(raw.size());
        for (std::size_t i = 0; i < raw.size(); i++) {
            const auto b = static_cast<unsigned char>(raw[i]);
            // Characters some servers and frameworks fold to '/' or '.'
            // (IIS, NFKC normalisation): U+2215 U+2044 U+FF0F U+29F8 and
            // the backslash-like U+2216 U+FF3C U+FE68 as '/'; U+FF0E
            // U+2024 as '.'.
            if (b == 0xE2 || b == 0xEF) {
                static const std::pair<const char*, char> kFold[] = {
                    {"\xE2\x88\x95", '/'}, {"\xE2\x81\x84", '/'}, {"\xEF\xBC\x8F", '/'}, {"\xE2\xA7\xB8", '/'},
                    {"\xE2\x88\x96", '/'}, {"\xEF\xBC\xBC", '/'}, {"\xEF\xB9\xA8", '/'}, {"\xEF\xBC\x8E", '.'},
                    {"\xE2\x80\xA4", '.'}};
                bool folded = false;
                for (const auto& [seq, to] : kFold) {
                    if (raw.compare(i, 3, seq) == 0) {
                        v += to;
                        i += 2;
                        folded = true;
                        break;
                    }
                }
                if (folded) continue;
            }
            // A lone C0 or C1, the start of an invalid overlong form: IIS 4
            // and 5 read "..%c0%2f", "..%c1%pc" and kin as "../". Taken as a
            // separator, with the "/" or the undecodable "%xx" after it.
            if ((b == 0xC0 || b == 0xC1) && (i + 1 >= raw.size() || (static_cast<unsigned char>(raw[i + 1]) & 0xC0) != 0x80)) {
                v += '/';
                if (i + 1 < raw.size() && (raw[i + 1] == '/' || raw[i + 1] == '\\')) i += 1;
                else if (i + 3 < raw.size() && raw[i + 1] == '%') i += 3;
                continue;
            }
            v += (b == '\\') ? '/' : static_cast<char>(std::tolower(b));
        }
        // Tomcat reads "..;" as ".."
        for (std::size_t p = v.find("..;"); p != std::string::npos; p = v.find("..;", p + 2)) v.erase(p + 2, 1);
        // ignore anything after a NUL, like the C code it targets would
        std::string upto_nul = v.substr(0, v.find('\0'));
        std::size_t lead = upto_nul.find_first_not_of(" \t");
        const std::string start = lead == std::string::npos ? "" : upto_nul.substr(lead);
        for (const char* w : kFileWrappers) {
            if (start.rfind(w, 0) == 0) return std::string(w) + " wrapper";
        }
        int climbs = 0;
        for (std::size_t p = upto_nul.find("../"); p != std::string::npos; p = upto_nul.find("../", p + 3)) climbs++;
        if (upto_nul.size() >= 2 && upto_nul.compare(upto_nul.size() - 2, 2, "..") == 0) climbs++;
        // Relative links in redirects ("../../cart") are normal; climbing
        // three or more levels, or two levels to a config/key/log-type file,
        // is how a traversal reaches files outside the web root.
        if (climbs >= 3) return "climbs " + std::to_string(climbs) + " directories";
        const bool absolute = upto_nul.rfind("/", 0) == 0 || upto_nul.rfind("file:", 0) == 0;
        for (const char* f : kSensitiveFiles) {
            if (upto_nul.find(f) != std::string::npos) {
                if (climbs >= 1) return std::string("../ to ") + f;
                if (absolute) return std::string("absolute path to ") + f;
            }
        }
        // The Core Rule Set's operating-system files (.bash_history,
        // etc/ssh/, .aws/credentials), reached by "../" or named outright.
        // A path named outright counts only when it ends at the file
        // (/etc/shadow) or reaches a dot-name (/home/x/.aws/): passing
        // through a folder in the list (/var/www/uploads/a.png) is normal.
        if (data && (climbs >= 1 || absolute)) {
            for (const auto& f : data->os_files) {
                const auto at = upto_nul.find(f);
                if (at == std::string::npos) continue;
                if (climbs >= 1) return "../ to " + f;
                if (f[0] == '.' || at + f.size() == upto_nul.size()) return "absolute path to " + f;
            }
        }
        if (upto_nul.rfind("file://", 0) == 0) return "file:// URL";
        if (v.find('\0') != std::string::npos && (climbs >= 1 || upto_nul.find('/') != std::string::npos)) {
            return "NUL byte after a path";
        }
        if (climbs >= 1) {
            auto dot = upto_nul.rfind('.');
            std::string ext = (dot == std::string::npos || upto_nul.find('/', dot) != std::string::npos) ? "" : upto_nul.substr(dot);
            for (const char* x : kSensitiveExtensions) {
                if (ext != x) continue;
                if (climbs == 1) sc = httpscore::kWeak;
                return "climbs " + std::to_string(climbs) + " director" + (climbs == 1 ? "y" : "ies") + " to a " + ext + " file";
            }
        }
        // An absolute path alone is weak: "/usr/share/doc" and "C:/Program
        // Files/" are ordinary text on many sites.
        sc = httpscore::kWeak;
        if (upto_nul.size() >= 3 && std::isalpha(static_cast<unsigned char>(upto_nul[0])) && upto_nul[1] == ':' &&
            upto_nul[2] == '/') {
            return "absolute Windows path";
        }
        for (const char* d : kSystemDirs) {
            if (upto_nul.rfind(d, 0) == 0) return std::string("absolute path into ") + d;
        }
        sc = httpscore::kStrong;
        return "";
    }

    // Log4j lookups: "${jndi:ldap://...}", and the same hidden with nested
    // lookups that Log4j evaluates first: "${${lower:j}ndi:", "${${::-j}ndi:",
    // "${j${env:X:-n}di:", "${${date:'j'}ndi:". Innermost lookups are
    // replaced by what Log4j would turn them into until none are left.
    static bool has_jndi(const std::string& s) {
        if (s.find("${") == std::string::npos) return false;
        std::string v;
        v.reserve(s.size());
        for (unsigned char c : s) v += static_cast<char>(std::tolower(c));
        // Each round replaces a "${...}" with less than it, so the string
        // shrinks every time and this ends; no round limit to hide behind.
        while (true) {
            // innermost "${...}": a "${" with no other "${" before its "}"
            std::size_t open = std::string::npos;
            std::size_t close = std::string::npos;
            for (std::size_t i = 0; i < v.size(); i++) {
                if (v[i] == '$' && i + 1 < v.size() && v[i + 1] == '{') open = i;
                else if (v[i] == '}' && open != std::string::npos) {
                    close = i;
                    break;
                }
            }
            if (open == std::string::npos || close == std::string::npos) return false;
            const std::string inner = v.substr(open + 2, close - open - 2);
            if (inner.rfind("jndi:", 0) == 0) return true;
            std::string value;  // what the lookup becomes
            auto dflt = inner.find(":-");
            if (inner.rfind("lower:", 0) == 0 || inner.rfind("upper:", 0) == 0) {
                value = inner.substr(6);
            } else if (dflt != std::string::npos) {
                value = inner.substr(dflt + 2);
            } else if (inner.rfind("date:", 0) == 0) {
                value = inner.substr(5);
                value.erase(std::remove(value.begin(), value.end(), '\''), value.end());
            }
            // any other lookup (${env:USER}, ${hostname}) becomes text an
            // attacker doesn't control; drop it
            v.replace(open, close - open + 1, value);
        }
        return false;
    }

    // Shellshock: bash imports an environment variable whose value starts
    // with "() {" as a function and runs what follows it. CGI copies headers
    // and arguments into the environment.
    static bool is_shellshock(const std::string& s) {
        std::size_t i = 0;
        auto skip_space = [&] {
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
        };
        skip_space();
        if (i >= s.size() || s[i] != '(') return false;
        i++;
        skip_space();
        if (i >= s.size() || s[i] != ')') return false;
        i++;
        skip_space();
        return i < s.size() && s[i] == '{';
    }

    // Which shell command a value runs, or "". On the decoded value; the
    // separators are what lets text from a request become a second command
    // in a shell line the application builds.
    static std::string command_injection(const std::string& s, const WebData* data = nullptr) {
        auto describe = [](char sep, const std::string& word) {
            if (sep == '\n' || sep == '\r') return "newline then " + word;
            if (sep == '$') return "$(" + word;
            return std::string(1, sep) + word;
        };
        if (s.size() < 2) return "";
        std::string v;
        v.reserve(s.size());
        for (unsigned char c : s) v += static_cast<char>(c == '\t' ? ' ' : std::tolower(c));
        // ${IFS} and $IFS are a space to the shell
        for (const char* ifs : {"${ifs}", "$ifs"}) {
            const std::size_t n = std::strlen(ifs);
            for (std::size_t p = v.find(ifs); p != std::string::npos; p = v.find(ifs, p)) v.replace(p, n, " ");
        }
        auto is_word = [](char c) {
            return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '-';
        };
        for (std::size_t i = 0; i < v.size(); i++) {
            const char c = v[i];
            std::size_t j;
            if (c == ';' || c == '|' || c == '&' || c == '\n' || c == '\r' || c == '`') j = i + 1;
            else if (c == '$' && i + 1 < v.size() && v[i + 1] == '(') j = i + 2;
            else continue;
            while (j < v.size() && (v[j] == ' ' || v[j] == '&' || v[j] == '|' || v[j] == '\'' || v[j] == '"' ||
                                    v[j] == '(' || v[j] == '{')) {
                j++;
            }
            std::size_t k = j;
            while (k < v.size() && (is_word(v[k]) || v[k] == '/')) k++;
            std::string word = v.substr(j, k - j);
            bool from_bin = false;  // /bin/x, /usr/bin/x, /sbin/x
            if (auto slash = word.rfind('/'); slash != std::string::npos) {
                const std::string dir = word.substr(0, slash + 1);
                from_bin = dir.size() >= 5 && dir.compare(dir.size() - 5, 5, "/bin/") == 0;
                word = word.substr(slash + 1);
            }
            if (word.empty()) continue;
            const std::string after = v.substr(k, 2);
            for (const char* cmd : kCommands) {
                if (word == cmd) return describe(c, word);
            }
            // A command named by its path ("; /usr/bin/netstat"), or any of
            // the Core Rule Set's Unix commands with a shell-style argument.
            const bool known = data && data->shell_commands.count(word);
            if (from_bin && (known || word.size() >= 2)) return describe(c, "/bin/" + word);
            if (known && after.size() == 2 && after[0] == ' ' &&
                (after[1] == '/' || after[1] == '-' || after[1] == '$' || after[1] == '.' || after[1] == '~')) {
                return describe(c, word);
            }
            // "cat /x", "sleep 5", "echo $x", "ls -la"
            if (after.size() == 2 && after[0] == ' ' &&
                (after[1] == '/' || after[1] == '-' || after[1] == '$' || after[1] == '.' || after[1] == '~' ||
                 std::isdigit(static_cast<unsigned char>(after[1])))) {
                for (const char* cmd : kCommandsWithArgs) {
                    if (word == cmd) return describe(c, word);
                }
            }
        }
        return "";
    }

    // Which cloud metadata service a value points at, or "". Requests that
    // make a server fetch one of these steal the machine's cloud
    // credentials. Looks at the host of every URL in the value, and at the
    // value itself when it starts with a host ("169.254.169.254/latest").
    // The host is read the way a URL library would: any numeric IPv4 form
    // (2852039166, 0xa9.254.169.254, 169.254.43518), IPv4-mapped IPv6.
    static std::string metadata_address(const std::string& s) {
        if (s.size() < 5) return "";
        std::string v;
        v.reserve(s.size());
        for (unsigned char c : s) v += static_cast<char>(std::tolower(c));
        std::vector<std::pair<std::size_t, bool>> starts;  // where a host starts; in a URL?
        std::size_t lead = v.find_first_not_of(" \t");
        if (lead != std::string::npos) {
            const bool slashes = v.compare(lead, 2, "//") == 0;
            starts.push_back({slashes ? lead + 2 : lead, slashes});
        }
        for (std::size_t p = v.find("://"); p != std::string::npos; p = v.find("://", p + 3)) starts.push_back({p + 3, true});
        for (auto [st, in_url] : starts) {
            std::size_t end = v.find_first_of("/?#\\ ", st);
            std::string auth = v.substr(st, end == std::string::npos ? std::string::npos : end - st);
            if (auto at = auth.rfind('@'); at != std::string::npos) auth = auth.substr(at + 1);  // user:pass@
            std::string host;
            if (!auth.empty() && auth[0] == '[') {
                auto close = auth.find(']');
                if (close == std::string::npos) continue;
                host = auth.substr(1, close - 1);
                if (auto pct = host.find('%'); pct != std::string::npos) host.resize(pct);  // zone id
            } else {
                host = auth.substr(0, auth.find(':'));
            }
            while (!host.empty() && host.back() == '.') host.pop_back();
            // Outside a URL only something that looks like an address
            // counts: "metadata" or "2852039166" alone are ordinary values.
            if (!in_url && host.find('.') == std::string::npos && auth.rfind('[', 0) != 0) continue;
            if (!in_url && (host == "metadata" || host == "instance-data")) continue;
            std::string what = metadata_host(host);
            if (!what.empty()) return what;
        }
        return "";
    }

    // "" or the metadata service `host` (a URL's host part) names.
    static std::string metadata_host(const std::string& host) {
        if (host.empty()) return "";
        for (const char* n : kMetadataNames) {
            if (host == n) return n;
        }
        uint32_t v4 = 0;
        if (parse_ipv4_any(host, v4)) return metadata_v4(v4);
        in6_addr a6{};
        if (host.find(':') != std::string::npos && inet_pton(AF_INET6, host.c_str(), &a6) == 1) {
            static const uint8_t kAwsV6[16] = {0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54};
            if (std::memcmp(a6.s6_addr, kAwsV6, 16) == 0) return "fd00:ec2::254";
            // ::ffff:a.b.c.d and ::a.b.c.d carry an IPv4 address
            const uint8_t* b = a6.s6_addr;
            bool zero10 = std::all_of(b, b + 10, [](uint8_t x) { return x == 0; });
            if (zero10 && ((b[10] == 0xff && b[11] == 0xff) || (b[10] == 0 && b[11] == 0))) {
                uint32_t x = (uint32_t{b[12]} << 24) | (uint32_t{b[13]} << 16) | (uint32_t{b[14]} << 8) | b[15];
                return metadata_v4(x);
            }
        }
        return "";
    }

    // inet_aton's rules, which URL libraries and curl follow: 1 to 4 parts,
    // each decimal, octal (leading 0) or hex (0x); the last part fills the
    // remaining bytes.
    static bool parse_ipv4_any(const std::string& h, uint32_t& out) {
        if (h.empty() || h.size() > 64) return false;
        std::vector<uint64_t> parts;
        std::size_t i = 0;
        while (i <= h.size()) {
            std::size_t dot = h.find('.', i);
            std::string p = h.substr(i, dot == std::string::npos ? std::string::npos : dot - i);
            if (p.empty()) return false;
            int base = 10;
            std::size_t k = 0;
            if (p.size() > 2 && p[0] == '0' && p[1] == 'x') { base = 16; k = 2; }
            else if (p.size() > 1 && p[0] == '0') { base = 8; k = 1; }
            uint64_t n = 0;
            for (; k < p.size(); k++) {
                int d = std::isdigit(static_cast<unsigned char>(p[k])) ? p[k] - '0'
                        : (base == 16 && p[k] >= 'a' && p[k] <= 'f') ? p[k] - 'a' + 10 : 99;
                if (d >= base) return false;
                n = n * base + static_cast<uint64_t>(d);
                if (n > 0xffffffffULL) return false;
            }
            parts.push_back(n);
            if (parts.size() > 4) return false;
            if (dot == std::string::npos) break;
            i = dot + 1;
        }
        uint64_t v = 0;
        for (std::size_t j = 0; j + 1 < parts.size(); j++) {
            if (parts[j] > 255) return false;
            v |= parts[j] << (8 * (3 - j));
        }
        const unsigned rest_bits = 8 * (5 - static_cast<unsigned>(parts.size()));
        if (rest_bits < 32 && parts.back() >= (1ULL << rest_bits)) return false;
        v |= parts.back();
        out = static_cast<uint32_t>(v);
        return true;
    }

    static std::string metadata_v4(uint32_t a) {
        // 169.254.169.254 (AWS, Azure, GCP, OpenStack, DigitalOcean,
        // Oracle), 169.254.170.2 and .23 (AWS ECS and EKS), 100.100.100.200
        // (Alibaba Cloud)
        if (a == 0xa9fea9fe || a == 0xa9feaa02 || a == 0xa9feaa17 || a == 0x646464c8) {
            char buf[INET_ADDRSTRLEN];
            in_addr in{htonl(a)};
            inet_ntop(AF_INET, &in, buf, sizeof buf);
            return buf;
        }
        return "";
    }

private:
    // Host names of metadata services. The addresses (169.254.169.254,
    // 169.254.170.2 for AWS ECS, 100.100.100.200 for Alibaba,
    // fd00:ec2::254) are matched numerically in metadata_host().
    static constexpr const char* kMetadataNames[] = {
        "metadata.google.internal", "metadata", "instance-data", "instance-data.ec2.internal",
        "metadata.azure.com", "metadata.tencentyun.com", "metadata.platformequinix.com",
    };
    static constexpr const char* kSensitiveFiles[] = {
        "etc/passwd", "etc/shadow", "etc/group", "etc/hosts", "etc/issue", "proc/self/", "proc/version",
        "win.ini", "boot.ini", "system32/", ".ssh/", "id_rsa", ".htpasswd", "web.config", "wp-config.php",
    };
    static constexpr const char* kSensitiveExtensions[] = {
        ".conf", ".cfg", ".ini", ".env", ".php", ".log", ".xml", ".yml", ".yaml", ".json", ".key", ".pem",
        ".bak", ".sql", ".db", ".sqlite", ".passwd", ".htaccess", ".properties",
    };
    // Absolute paths that only system files live under (a weak sign).
    // /usr/, /var/, /dev/, /lib/ also appear in ordinary links and docs.
    static constexpr const char* kSystemDirs[] = {"/etc/", "/proc/", "/root/", "/boot/", "/windows/", "/winnt/"};
    // PHP stream wrappers: read source code (php://filter), run the request
    // body (php://input), or open archives and commands.
    static constexpr const char* kFileWrappers[] = {"php://", "phar://", "zip://", "expect://", "glob://",
                                                    "data://", "compress.zlib://", "jar:"};
    static constexpr const char* kFreeTextArgs[] = {
        "q", "s", "query", "search", "keyword", "keywords", "term", "text", "comment", "message", "msg",
        "body", "content", "description", "title", "subject", "feedback", "note", "notes",
    };
    // Commands that mean "shell" wherever they follow a separator.
    static constexpr const char* kCommands[] = {
        "id", "whoami", "uname", "wget", "curl", "nc", "ncat", "netcat", "socat", "bash", "sh", "zsh", "ksh",
        "python", "python2", "python3", "perl", "ruby", "php", "node", "powershell", "pwsh", "cmd", "cmd.exe",
        "busybox", "nslookup", "ifconfig", "ipconfig", "systeminfo", "tftp", "telnet", "base64", "chmod",
        "chown", "rm", "printenv", "pwd", "hostname", "net", "certutil", "bitsadmin",
    };
    // Ordinary words too: only with a shell-style argument after them
    // ("; cat /etc/passwd", "; sleep 5"), not "; cat videos".
    static constexpr const char* kCommandsWithArgs[] = {
        "cat", "echo", "sleep", "ping", "ls", "dir", "head", "tail", "more", "less", "type", "find", "dig",
        "touch", "mkdir", "cp", "mv", "kill", "env", "set", "ps", "who",
    };

    struct Extra {
        std::string type;
        std::string pattern;
        std::shared_ptr<RE2> re;
    };
    std::shared_ptr<const WebData> data_;
    std::set<std::string> enabled_;
    std::vector<Extra> extra_;
};

#endif  // HTTP_CLASSIFIER_H
