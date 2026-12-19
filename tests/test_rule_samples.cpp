// SPDX-License-Identifier: MIT
// Every rule in config/rules.yaml against samples it must fire on and
// near-misses it must not (tests/rules/*.yaml), through the same parsers,
// classifier and rule engine the live engine uses (replay_core.h).
//
// A sample file holds a list of rules:
//
//   - rule: SSH_BRUTE_FORCE
//     parser: ssh-auth            # config/parsers/s01-parse/<parser>.yaml
//     fires:                      # each case must raise the rule
//       - name: eight failed passwords
//         ip: 203.0.113.9         # the alert's address ("any": rules over many sources)
//         repeat: 8               # `line` repeated, {i} counting from 0
//         line: "{iso} h sshd[1]: Failed password for root from 203.0.113.9 port {port} ssh2"
//     quiet:                      # each case must not
//       - ...
//
// A block may name a rule pack (`pack: postfix`, config/packs/): its rules
// join rules.yaml's and its parser reads the lines. `providers: FILE` loads
// a provider database (asn_db.h) for rules that count per provider.
// A case may instead list `lines`, and/or `events` the kernel side would
// send (type, ip, user, detail, target, count), which come first; the
// break-in watch's events (host_*) are given this way too. Times: lines
// and events are `step` seconds apart (default 1), from `start` seconds
// after a fixed base time. In a line, {iso}, {syslog} and {nginx} are its
// time in those formats, {i} its number, {port} 40000 + {i} and {ip} an
// address of its own (198.18.x.y). IPv6 alerts name the /64.
#include <gtest/gtest.h>

#include <dirent.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cmath>
#include <ctime>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "http_classifier.h"
#include "log_parser.h"
#include "replay_core.h"
#include "packs.h"
#include "rule_engine.h"

namespace {

constexpr std::int64_t kBaseMs = 1797501600000;  // 2026-12-17T10:00:00Z

struct Case {
    std::string file, rule, parser, pack, name, ip, providers;
    bool fires = true;
    YAML::Node node;
};

std::string format_time(std::int64_t ms, const char* fmt) {
    const time_t s = static_cast<time_t>(ms / 1000);
    struct tm t{};
    gmtime_r(&s, &t);
    char buf[64];
    strftime(buf, sizeof buf, fmt, &t);
    return buf;
}

std::string fill(std::string s, int i, std::int64_t ms) {
    const std::map<std::string, std::string> vars = {
        {"{i}", std::to_string(i)},
        {"{port}", std::to_string(40000 + i)},
        {"{ip}", "198.18." + std::to_string(i / 250) + "." + std::to_string(1 + i % 250)},
        {"{iso}", format_time(ms, "%Y-%m-%dT%H:%M:%S") + "." + std::to_string(1000 + ms % 1000).substr(1) + "Z"},
        {"{syslog}", format_time(ms, "%b %e %H:%M:%S")},
        {"{nginx}", format_time(ms, "%d/%b/%Y:%H:%M:%S +0000")},
        {"{unix}", std::to_string(ms / 1000) + "." + std::to_string(1000 + ms % 1000).substr(1)},
    };
    for (const auto& [k, v] : vars) {
        for (std::size_t p = s.find(k); p != std::string::npos; p = s.find(k, p + v.size())) s.replace(p, k.size(), v);
    }
    return s;
}

// The list under `key`, or an empty one when there is none.
YAML::Node seq(const YAML::Node& n, const char* key) {
    return n[key] ? n[key] : YAML::Node(YAML::NodeType::Sequence);
}

std::vector<Case> load_cases() {
    std::vector<Case> out;
    DIR* d = opendir("tests/rules");
    if (!d) return out;
    std::vector<std::string> files;
    while (dirent* e = readdir(d)) {
        std::string n = e->d_name;
        if (n.size() > 5 && n.compare(n.size() - 5, 5, ".yaml") == 0) files.push_back("tests/rules/" + n);
    }
    closedir(d);
    std::sort(files.begin(), files.end());
    for (const auto& f : files) {
        const YAML::Node doc = YAML::LoadFile(f);
        for (std::size_t b = 0; b < doc.size(); b++) {
            const YAML::Node block = doc[b];
            for (const char* kind : {"fires", "quiet"}) {
                const YAML::Node list = seq(block, kind);
                for (std::size_t ci = 0; ci < list.size(); ci++) {
                    const YAML::Node c = list[ci];
                    Case k;
                    k.file = f;
                    k.rule = block["rule"].as<std::string>();
                    k.parser = c["parser"] ? c["parser"].as<std::string>()
                                           : (block["parser"] ? block["parser"].as<std::string>() : "");
                    k.pack = block["pack"] ? block["pack"].as<std::string>() : "";
                    k.providers = block["providers"] ? block["providers"].as<std::string>() : "";
                    k.name = c["name"].as<std::string>();
                    k.ip = c["ip"] ? c["ip"].as<std::string>() : "any";
                    k.fires = std::string(kind) == "fires";
                    k.node = c;
                    out.push_back(k);
                }
            }
        }
    }
    return out;
}

const std::map<std::string, packs::Pack>& all_packs() {
    static const auto all = [] {
        std::vector<std::string> problems;
        auto a = packs::available(&problems);
        for (const auto& p : problems) ADD_FAILURE() << p;
        return a;
    }();
    return all;
}

std::vector<RuleEngine::RuleSource> sources_for(const std::string& pack) {
    if (pack.empty()) return {};
    auto it = all_packs().find(pack);
    if (it == all_packs().end()) {
        ADD_FAILURE() << "no rule pack " << pack;
        return {};
    }
    return packs::rule_sources({it->second});
}

// The alerts a case raises.
std::vector<Alert> run(const Case& c) {
    RuleEngine engine("config/rules.yaml", 0, sources_for(c.pack));
    if (!c.providers.empty()) {
        auto db = std::make_shared<AsnDb>();
        std::string err;
        EXPECT_TRUE(db->load(c.providers, err)) << err;
        engine.set_providers(db);
    }
    const packs::Pack* pk = nullptr;
    if (!c.pack.empty() && all_packs().count(c.pack)) pk = &all_packs().at(c.pack);
    const bool local = pk && pk->service == "local";
    const YAML::Node& n = c.node;
    const double step = n["step"] ? n["step"].as<double>() : 1.0;
    const double start = n["start"] ? n["start"].as<double>() : 0.0;
    std::vector<Alert> alerts;
    int k = 0;
    const YAML::Node events = seq(n, "events");
    for (std::size_t ei = 0; ei < events.size(); ei++) {
        const YAML::Node ev = events[ei];
        const int count = ev["count"] ? ev["count"].as<int>() : 1;
        auto str = [&](const char* key) { return ev[key] ? ev[key].as<std::string>() : std::string(); };
        for (int j = 0; j < count; j++, k++) {
            Event e;
            e.type = ev["type"].as<std::string>();
            e.source = e.type.rfind("host_", 0) == 0 ? "host" : "xdp";
            e.src_ip = fill(str("ip"), j, 0);
            e.user = str("user");
            e.detail = str("detail");
            e.target = fill(str("target"), j, 0);
            e.event_time_ms = kBaseMs + static_cast<std::int64_t>(std::llround(1000 * (start + k * step)));
            for (auto& a : engine.process(e)) alerts.push_back(std::move(a));
        }
    }
    std::vector<std::string> lines;
    const double lines_start = start + k * step;
    auto add = [&](const std::string& tmpl) {
        const int i = static_cast<int>(lines.size());
        lines.push_back(fill(tmpl, i, kBaseMs + static_cast<std::int64_t>(std::llround(1000 * (lines_start + i * step)))));
    };
    const YAML::Node given = seq(n, "lines");
    for (std::size_t li = 0; li < given.size(); li++) add(given[li].as<std::string>());
    const int reps = n["repeat"] ? n["repeat"].as<int>() : (n["line"] ? 1 : 0);
    for (int r = 0; r < reps; r++) add(n["line"].as<std::string>());
    if (!lines.empty()) {
        // The block's parser, else the pack's (nginx's for a web pack without one).
        const LogParser parser =
            !c.parser.empty()           ? LogParser("config/parsers/s01-parse/" + c.parser + ".yaml")
            : (pk && pk->parser)        ? LogParser(pk->parser, pk->file)
                                        : LogParser("config/parsers/s01-parse/nginx-access.yaml");
        HttpClassifier classifier(engine);
        ReplayResult r = replay_lines(lines, parser, parser.emit_type().empty() ? &classifier : nullptr, engine,
                                      /*keep_events=*/true, local);
        EXPECT_EQ(r.lines_matched, static_cast<int>(lines.size()))
            << c.file << ": " << c.rule << " / " << c.name << ": a sample line matched no parser pattern";
        // Every line must become an event with an address, or a quiet case
        // could pass only because its lines were thrown away.
        std::set<int> seen;
        for (const auto& [line, e] : r.events) {
            if (!e.src_ip.empty() || (local && !e.user.empty())) seen.insert(line);
        }
        for (int i = 1; i <= static_cast<int>(lines.size()); i++) {
            EXPECT_TRUE(seen.count(i)) << c.file << ": " << c.rule << " / " << c.name << ": line " << i
                                       << " became no event: " << lines[i - 1];
        }
        for (auto& a : r.alerts) alerts.push_back(std::move(a));
    }
    return alerts;
}

}  // namespace

TEST(RuleSamples, EveryCaseBehaves) {
    const auto cases = load_cases();
    ASSERT_FALSE(cases.empty()) << "no samples in tests/rules";
    for (const auto& c : cases) {
        SCOPED_TRACE(c.file + ": " + c.rule + (c.fires ? " fires: " : " quiet: ") + c.name);
        const auto alerts = run(c);
        const bool fired = std::any_of(alerts.begin(), alerts.end(), [&](const Alert& a) {
            return a.rule == c.rule && (c.ip == "any" || a.src_ip == c.ip);
        });
        if (c.fires) {
            EXPECT_TRUE(fired) << "expected " << c.rule << (c.ip == "any" ? "" : " for " + c.ip);
        } else {
            EXPECT_FALSE(fired) << "expected no " << c.rule << (c.ip == "any" ? "" : " for " + c.ip);
        }
    }
}

// A rule nobody wrote samples for fails here, so a new rule can't skip them.
TEST(RuleSamples, EveryRuleHasBoth) {
    std::map<std::string, std::pair<int, int>> have;
    for (const auto& c : load_cases()) (c.fires ? have[c.rule].first : have[c.rule].second)++;
    std::vector<packs::Pack> every;
    for (const auto& [_, p] : all_packs()) every.push_back(p);
    RuleEngine engine("config/rules.yaml", 0, packs::rule_sources(every));
    for (const auto& r : engine.get_rules()) {
        EXPECT_GE(have[r.name].first, 1) << r.name << " has no sample it must fire on (tests/rules/)";
        EXPECT_GE(have[r.name].second, 1) << r.name << " has no near-miss it must stay quiet on (tests/rules/)";
    }
    std::set<std::string> known;
    for (const auto& r : engine.get_rules()) known.insert(r.name);
    for (const auto& [name, counts] : have) EXPECT_TRUE(known.count(name)) << "samples for unknown rule " << name;
}
