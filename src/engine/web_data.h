// SPDX-License-Identifier: MIT
#ifndef WEB_DATA_H
#define WEB_DATA_H

// Word lists the web checks use, read at start and on reload. Each file is
// looked for in the folders given, first one wins: the settings folder's
// data/ (/etc/xdp-engine/data/, for a list of your own), then the
// programs' (/opt/xdp-engine/data/, replaced by upgrades); config/data/
// when running from the source.
//
//   crs/restricted-files.data     files that must never be served (.git/,
//                                 .env, .aws/, config.php.bak): http_sensitive_file
//   crs/lfi-os-files.data         operating-system files a traversal reaches
//                                 for (.bash_history, etc/shadow): http_traversal
//   crs/unix-shell.data           Unix commands, as bin/NAME: http_cmdi
//   crs/php-function-names-933150.data
//                                 PHP functions called in injected code: http_php
//   crs/java-classes.data         Java classes in injected expressions
//                                 (java.lang.Runtime): http_ssti
//   crs/scanner-user-agents.regex User-Agents of security scanners
//                                 (rule 913100's pattern): http_scanner
//   exploit-paths.txt             URL paths of web vulnerabilities exploited
//                                 in the wild (tools/exploit_paths.py): http_exploit
//
// The crs/ files are the OWASP Core Rule Set's (Apache-2.0; see
// config/data/crs/README.md). A missing file leaves its list empty: the
// built-in checks still run.

#include <algorithm>
#include <cctype>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <re2/re2.h>

#include "http_request.h"

struct WebData {
    struct ExploitPath {
        std::string query;  // lowercase; "" = the path alone is the exploit
        std::string cves;
    };
    // restricted-files, split: entries that start with '.' (dotfiles and
    // folders, never part of a site) and the rest (config.php, which some
    // sites do serve). Lowercase. Indexed by their first two characters.
    std::unordered_map<std::string, std::vector<std::string>> restricted_dot, restricted_other;
    std::vector<std::string> os_files;                 // lowercase
    std::unordered_set<std::string> shell_commands;    // command names (the NAME of bin/NAME)
    std::unordered_set<std::string> php_functions;     // lowercase
    std::vector<std::string> java_classes;             // lowercase
    std::shared_ptr<const RE2> scanner_agents;         // one group (the name); null if missing or invalid
    std::unordered_map<std::string, std::vector<ExploitPath>> exploit_paths;  // decoded lowercase path ->
    std::size_t exploit_path_count = 0;
    std::size_t restricted_count = 0;

    // Reads each file from the first of `dirs` that has it. `problems` gets
    // a line per file none has.
    static std::shared_ptr<const WebData> load(const std::vector<std::string>& dirs, std::string* problems = nullptr) {
        auto d = std::make_shared<WebData>();
        auto lines = [&](const std::string& name, auto&& each) {
            std::ifstream in;
            for (const auto& dir : dirs) {
                in.open(dir + "/" + name);
                if (in) break;
                in.clear();
            }
            if (!in.is_open()) {
                if (problems) *problems += "no " + name + " in the data folders\n";
                return;
            }
            std::string line;
            while (std::getline(in, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
                const auto start = line.find_first_not_of(" \t");
                if (start == std::string::npos || line[start] == '#') continue;
                each(line.substr(start));
            }
        };
        auto lower = [](std::string s) {
            for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return s;
        };
        lines("crs/restricted-files.data", [&](const std::string& l) {
            std::string e = lower(l);
            while (!e.empty() && e.front() == '/') e.erase(0, 1);  // "/proc/" -> "proc/"
            if (e.size() < 2 || e.rfind(".well-known", 0) == 0) return;
            (e[0] == '.' ? d->restricted_dot : d->restricted_other)[e.substr(0, 2)].push_back(e);
            d->restricted_count++;
        });
        lines("crs/lfi-os-files.data", [&](const std::string& l) {
            std::string e = lower(l);
            // Bare short names ("cpu", ".exrc") would match ordinary words;
            // keep paths and dotfiles of some length.
            if (e.size() >= 5 && (e.find('/') != std::string::npos || e[0] == '.')) d->os_files.push_back(e);
        });
        lines("crs/unix-shell.data", [&](const std::string& l) {
            const auto slash = l.rfind('/');
            if (slash == std::string::npos || l.compare(0, 4, "bin/") != 0) return;  // bin/NAME only
            std::string name = lower(l.substr(slash + 1));
            if (name.size() >= 2) d->shell_commands.insert(name);
        });
        lines("crs/php-function-names-933150.data", [&](const std::string& l) { d->php_functions.insert(lower(l)); });
        lines("crs/java-classes.data", [&](const std::string& l) {
            if (l.size() >= 8) d->java_classes.push_back(lower(l));
        });
        lines("crs/scanner-user-agents.regex", [&](const std::string& l) {
            RE2::Options o;
            o.set_log_errors(false);
            auto re = std::make_shared<RE2>("(" + l + ")", o);  // one group: the matched name
            if (re->ok()) d->scanner_agents = std::move(re);
            else if (problems) *problems += "crs/scanner-user-agents.regex: " + re->error() + "\n";
        });
        lines("exploit-paths.txt", [&](const std::string& l) {
            const auto tab = l.find('\t');
            std::string target = l.substr(0, tab);
            const std::string cves = tab == std::string::npos ? "" : l.substr(tab + 1);
            std::string query;
            if (auto q = target.find('?'); q != std::string::npos) {
                query = target.substr(q + 1);
                target.resize(q);
            }
            // Compared with the decoded request, so decode the entry the same way.
            int layers = 0;
            bool bad = false, overlong = false;
            std::string path = lower(httpnorm::decode_full(target, false, layers, bad, overlong));
            query = lower(httpnorm::decode_full(query, true, layers, bad, overlong));
            while (path.size() > 1 && path.back() == '/') path.pop_back();
            d->exploit_paths[path].push_back({query, cves});
            d->exploit_path_count++;
        });
        return d;
    }

    // Files that say what to leave out or where parts come from.
    static bool no_secret(const std::string& name) {
        static const std::unordered_set<std::string> names = {
            ".gitignore", ".gitattributes", ".gitmodules", ".gitkeep", ".hgignore",
            ".dockerignore", ".eslintignore", ".aiignore", ".cursorignore"};
        return names.count(name) > 0;
    }

    // Whether what follows this start of a path is a file name shown by a
    // code site, not a file of the web server: Gitea and Forgejo's
    // /owner/repo/src/branch/main/, GitLab's /group/repo/-/blob/main/.
    static bool in_code_page(std::string_view start) {
        static const RE2 page(
            "^/[^/]+/[^/]+/(?:(?:src|raw|media|blame|commits|render|rss)/(?:branch|commit|tag)|_(?:edit|new|delete|upload))/[^/]+/"
            "|^/[^/]+/.*/-/(?:blob|raw|tree|blame|commits|edit)/[^/]+/");
        return RE2::PartialMatch(re2::StringPiece(start.data(), start.size()), page);
    }

    // The restricted file a decoded, resolved, lowercase path asks for, or
    // "". `dot`: it is a dotfile or dot-folder (.git/, .env).
    std::string restricted_file(const std::string& path, bool& dot) const {
        for (std::size_t i = 0; i + 2 < path.size(); i++) {  // a '/' and two characters after it
            if (path[i] != '/') continue;
            const std::string key = path.substr(i + 1, 2);
            for (const auto* table : {&restricted_dot, &restricted_other}) {
                auto it = table->find(key);
                if (it == table->end()) continue;
                for (const auto& e : it->second) {
                    if (path.compare(i + 1, e.size(), e) != 0) continue;
                    // ".env" is .env, .env.local or .env~, not .env-tips; an
                    // entry ending in "/", ".", "-" or "_" (".git/",
                    // "wp-config.", ".bash_") is written as a prefix.
                    const std::size_t after = i + 1 + e.size();
                    const char last = e.back();
                    if (std::string_view("/.-_").find(last) == std::string_view::npos && after < path.size() &&
                        std::string_view("/.~#;?,").find(path[after]) == std::string_view::npos) {
                        continue;
                    }
                    dot = table == &restricted_dot;
                    if (in_code_page(std::string_view(path).substr(0, i + 1))) continue;
                    // No secret in these, and real pages and downloads have
                    // them in their address: like the files without a dot.
                    if (dot && no_secret(e)) dot = false;
                    return e;
                }
            }
        }
        return "";
    }

    // The CVEs of a known exploit path a decoded lowercase request asks
    // for, or "". Matches the whole path or a leading part of it ending at
    // a "/" (or ";", as in Tomcat's "/a;x/b"), and the entry's query, if it
    // has one, inside the request's.
    std::string exploit(const std::string& path, const std::string& query) const {
        if (exploit_paths.empty()) return "";
        auto check = [&](const std::string& prefix) -> std::string {
            auto it = exploit_paths.find(prefix);
            if (it == exploit_paths.end()) return "";
            for (const auto& e : it->second) {
                if (e.query.empty() || query.find(e.query) != std::string::npos) return e.cves;
            }
            return "";
        };
        std::string p = path;
        while (p.size() > 1 && p.back() == '/') p.pop_back();
        if (auto c = check(p); !c.empty()) return c;
        for (std::size_t i = p.size(); i-- > 1;) {
            if (p[i] == '/' || p[i] == ';') {
                if (auto c = check(p.substr(0, i)); !c.empty()) return c;
            }
        }
        return "";
    }
};

#endif  // WEB_DATA_H
