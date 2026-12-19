// SPDX-License-Identifier: MIT
// packs.h - rule packs: detection for one more service, in one file.
//
// A pack (config/packs/NAME.yaml) says what it reads and how to read it,
// and brings its rules:
//
//   name: postfix
//   description: Postfix mail server: password guessing over SMTP AUTH, ...
//   service: mail          # web, mail, app, db or local (see below)
//   reads: log             # log: lines through `parser:` become events
//                          # web: an access log through the web checks
//                          # none: rules only, on what other inputs see
//   logs: [/var/log/mail.log, /var/log/maillog]   # first that exists; a
//                          # pattern (postgresql-*-main.log) takes its newest
//                          # file; journald: the journal
//   journal: {programs: [smtpd], users: [postfix]}  # when the log is "journald"
//   installed: [/usr/sbin/postfix]   # how `xdp-engine setup` spots the service
//   parser: {...}          # parsers/ format (log: required; web: default nginx's)
//   rules: [...]           # rules.yaml format
//   playbooks: {...}       # optional; a rule without one gets enrich, block
//                          # (if its action is block), notify, record
//
// Which packs are on, and from which log, is /etc/xdp-engine/packs.yaml
// (`xdp-engine pack on NAME [LOG]` writes it):
//
//   packs:
//     - postfix
//     - caddy: /var/log/caddy/access.log
//
// Event types a log pack's parser makes start with its service: mail_,
// app_ (web applications' own logs), db_, local_ (local accounts, no
// address: rules group by user and only alert). The service also feeds the
// risk score across services (risk.h).
#pragma once

#include <dirent.h>
#include <glob.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "log_parser.h"
#include "paths.h"
#include "rule_engine.h"

namespace packs {

struct Pack {
    std::string name, description, service, reads, file;
    std::vector<std::string> logs;            // candidates, in order
    std::vector<std::string> journal_programs, journal_users;
    std::vector<std::string> installed;       // paths that show the service is here
    YAML::Node parser, rules, playbooks;      // playbooks: with the defaults filled in
    std::vector<std::string> event_types;     // what its parser makes
    std::string log;                          // the one in use (set by enabled())
};

inline const std::set<std::string>& services() {
    static const std::set<std::string> s{"web", "mail", "app", "db", "local"};
    return s;
}

inline bool exists(const std::string& p) {
    struct stat st{};
    return ::stat(p.c_str(), &st) == 0;
}

inline std::vector<std::string> strings(const YAML::Node& n) {
    if (!n) return {};
    if (n.IsSequence()) return n.as<std::vector<std::string>>();
    return {n.as<std::string>()};
}

// The most recently changed file matching `pattern` (a log whose name has
// its version or date in it), or "" if none does. Read from then on.
inline std::string newest(const std::string& pattern) {
    glob_t g{};
    std::string best;
    time_t best_time = 0;
    if (::glob(pattern.c_str(), GLOB_NOSORT, nullptr, &g) == 0) {
        for (std::size_t i = 0; i < g.gl_pathc; i++) {
            struct stat st{};
            if (::stat(g.gl_pathv[i], &st) == 0 && S_ISREG(st.st_mode) && st.st_mtime >= best_time) {
                best = g.gl_pathv[i];
                best_time = st.st_mtime;
            }
        }
    }
    globfree(&g);
    return best;
}

// Reads and checks one pack file. Throws with every problem listed.
inline Pack load(const std::string& file) {
    YAML::Node y;
    try {
        y = YAML::LoadFile(file);
    } catch (const YAML::Exception& e) {
        throw std::runtime_error(file + ": " + e.what());
    }
    std::vector<std::string> errors;
    auto err = [&](const std::string& m) { errors.push_back(file + ": " + m); };
    Pack p;
    p.file = file;
    if (!y.IsMap()) throw std::runtime_error(file + ": expected a map");
    static const std::set<std::string> keys{"name",    "description", "service", "reads", "logs",
                                            "journal", "installed",   "parser",  "rules", "playbooks"};
    for (const auto& kv : y) {
        if (!keys.count(kv.first.as<std::string>())) err("unknown key '" + kv.first.as<std::string>() + "'");
    }
    try {
        p.name = y["name"] ? y["name"].as<std::string>() : "";
        p.description = y["description"] ? y["description"].as<std::string>() : "";
        p.service = y["service"] ? y["service"].as<std::string>() : "";
        p.reads = y["reads"] ? y["reads"].as<std::string>() : "log";
        p.logs = strings(y["logs"]);
        p.installed = strings(y["installed"]);
        if (y["journal"]) {
            p.journal_programs = strings(y["journal"]["programs"]);
            p.journal_users = strings(y["journal"]["users"]);
        }
    } catch (const YAML::Exception& e) {
        err(std::string("bad value: ") + e.what());
    }
    const auto slash = file.rfind('/');
    const std::string stem = file.substr(slash == std::string::npos ? 0 : slash + 1);
    if (p.name.empty()) err("needs a name");
    else if (stem != p.name + ".yaml") err("its name must match the file name (" + p.name + ".yaml)");
    if (!services().count(p.service)) err("service must be web, mail, app, db or local");
    if (p.reads != "log" && p.reads != "web" && p.reads != "none") err("reads must be log, web or none");
    if (p.reads != "none" && p.logs.empty() && p.journal_programs.empty()) err("needs logs: (or journal:)");
    p.parser = y["parser"];
    p.rules = y["rules"];
    if (p.reads == "log" && !p.parser) err("reads: log needs a parser");
    if (p.reads == "none" && p.parser) err("reads: none can't have a parser");
    // A web server's pack only adds an input (the web checks apply to it);
    // every other pack is there for its rules.
    if (p.rules && !p.rules.IsSequence()) err("rules must be a list");
    if (p.reads != "web" && (!p.rules || p.rules.size() == 0)) err("needs a list of rules");
    if (p.parser) {
        try {
            LogParser parser(p.parser, file);
            p.event_types = parser.emit_types();
            for (const auto& t : p.event_types) {
                if (p.reads == "web") {
                    if (!t.empty()) err("a web pack's parser only splits lines (no emit_type)");
                } else if (t.rfind(p.service + "_", 0) != 0) {
                    err("event type '" + t + "' must start with " + p.service + "_");
                }
            }
        } catch (const std::exception& e) {
            err(e.what());
        }
    }
    // Playbooks: the pack's, then the default for each rule without one.
    YAML::Node pb = y["playbooks"] ? YAML::Clone(y["playbooks"]) : YAML::Node(YAML::NodeType::Map);
    if (!pb.IsMap()) err("playbooks must be a map of rule name -> steps");
    if (p.rules && p.rules.IsSequence() && pb.IsMap()) {
        for (const auto& r : p.rules) {
            if (!r.IsMap() || !r["name"]) continue;
            const std::string rule = r["name"].as<std::string>();
            if (pb[rule]) continue;
            YAML::Node steps(YAML::NodeType::Sequence);
            std::vector<std::string> names{"enrich"};
            if (r["action"] && r["action"].as<std::string>() == "block") names.push_back("block");
            names.push_back("notify");
            names.push_back("record");
            for (const auto& s : names) {
                YAML::Node step;
                step["step"] = s;
                steps.push_back(step);
            }
            pb[rule] = steps;
        }
    }
    p.playbooks = pb;
    if (!errors.empty()) {
        std::string msg = "invalid rule pack:";
        for (const auto& e : errors) msg += "\n  " + e;
        throw std::runtime_error(msg);
    }
    return p;
}

// The folders packs are read from: the config folder's packs/, then the
// installed program's (a file in the first wins).
inline std::vector<std::string> dirs() {
    std::vector<std::string> d{paths::config("packs")};
    const std::string prog = paths::program_dir() + "/config/packs";
    if (prog != d.front()) d.push_back(prog);
    return d;
}

// Every pack there is, by name (bad ones are skipped; `problems` gets why).
inline std::map<std::string, Pack> available(std::vector<std::string>* problems = nullptr) {
    std::map<std::string, Pack> out;
    for (const auto& dir : dirs()) {
        std::vector<std::string> files;
        if (DIR* d = opendir(dir.c_str())) {
            while (dirent* e = readdir(d)) {
                const std::string n = e->d_name;
                if (n.size() > 5 && n.compare(n.size() - 5, 5, ".yaml") == 0) files.push_back(n);
            }
            closedir(d);
        }
        std::sort(files.begin(), files.end());
        for (const auto& f : files) {
            const std::string name = f.substr(0, f.size() - 5);
            if (out.count(name)) continue;
            try {
                out.emplace(name, load(dir + "/" + f));
            } catch (const std::exception& e) {
                if (problems) problems->push_back(e.what());
            }
        }
    }
    return out;
}

// The packs packs.yaml turns on, each with the log it reads. Throws if the
// file names a pack that doesn't exist or is broken. No file: none.
inline std::vector<Pack> enabled(const std::string& packs_yaml = paths::config("packs.yaml")) {
    if (!exists(packs_yaml)) return {};
    YAML::Node y;
    try {
        y = YAML::LoadFile(packs_yaml);
    } catch (const YAML::Exception& e) {
        throw std::runtime_error(packs_yaml + ": " + e.what());
    }
    if (!y || y.IsNull() || !y["packs"] || y["packs"].IsNull()) return {};
    if (!y["packs"].IsSequence()) throw std::runtime_error(packs_yaml + ": packs must be a list");
    std::vector<std::string> problems;
    const auto all = available(&problems);
    std::vector<Pack> out;
    std::set<std::string> seen;
    for (const auto& item : y["packs"]) {
        std::string name, log;
        if (item.IsScalar()) {
            name = item.as<std::string>();
        } else if (item.IsMap() && item.size() == 1) {
            name = item.begin()->first.as<std::string>();
            log = item.begin()->second.IsNull() ? "" : item.begin()->second.as<std::string>();
        } else {
            throw std::runtime_error(packs_yaml + ": each entry is NAME or NAME: LOG");
        }
        if (!seen.insert(name).second) throw std::runtime_error(packs_yaml + ": " + name + " is listed twice");
        auto it = all.find(name);
        if (it == all.end()) {
            std::string msg = packs_yaml + ": no rule pack named " + name;
            for (const auto& p : problems) {
                if (p.find("/" + name + ".yaml") != std::string::npos) msg += "\n  " + p;
            }
            throw std::runtime_error(msg);
        }
        Pack p = it->second;
        if (p.reads != "none") {
            p.log = log;
            for (const auto& candidate : p.logs) {
                if (!p.log.empty()) break;
                if (candidate == "journald") p.log = candidate;
                else if (candidate.find('*') != std::string::npos) p.log = newest(candidate);
                else if (exists(candidate)) p.log = candidate;
            }
            if (p.log.empty()) p.log = p.logs.empty() ? "journald" : p.logs.front();
            if (p.log == "journald" && p.journal_programs.empty()) {
                throw std::runtime_error(packs_yaml + ": " + name + " can't read the journal (it names no programs)");
            }
        }
        out.push_back(std::move(p));
    }
    return out;
}

inline std::vector<RuleEngine::RuleSource> rule_sources(const std::vector<Pack>& ps) {
    std::vector<RuleEngine::RuleSource> out;
    for (const auto& p : ps) out.push_back({p.file, p.rules, p.event_types});
    return out;
}

inline std::vector<std::pair<std::string, YAML::Node>> playbook_sources(const std::vector<Pack>& ps) {
    std::vector<std::pair<std::string, YAML::Node>> out;
    for (const auto& p : ps) out.emplace_back(p.file, p.playbooks);
    return out;
}

}  // namespace packs
