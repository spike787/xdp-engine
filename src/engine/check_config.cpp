// SPDX-License-Identifier: MIT
#include "check_config.h"

#include <algorithm>
#include <iostream>
#include <memory>

#include "event.h"
#include "log_parser.h"
#include "lists.h"
#include "packs.h"
#include "paths.h"
#include "playbook_runner.h"
#include "rule_engine.h"

int check_config(const std::string& rules_path, const std::string& playbooks_path) {
    int problems = 0;
    auto fail = [&](const std::string& m) {
        std::cout << "ERROR: " << m << "\n";
        std::size_t listed = 0;
        for (std::size_t pos = m.find("\n  "); pos != std::string::npos; pos = m.find("\n  ", pos + 1)) listed++;
        problems += listed ? static_cast<int>(listed) : 1;
    };
    std::unique_ptr<RuleEngine> rules;
    std::unique_ptr<PlaybookRunner> playbooks;
    // Every pack there is must load, with rules.yaml (each alone, so one
    // pack's problem is reported as its own); then the ones packs.yaml turns on.
    std::vector<std::string> pack_problems;
    const auto all_packs = packs::available(&pack_problems);
    for (const auto& p : pack_problems) fail(p);
    for (const auto& [name, pk] : all_packs) {
        try {
            RuleEngine with(rules_path, 0, packs::rule_sources({pk}));
            PlaybookRunner pb(playbooks_path, "/dev/null", "/dev/null", nullptr, nullptr, nullptr, nullptr, nullptr,
                              packs::playbook_sources({pk}));
            auto report = cross_check_config(with, pb);
            for (const auto& e : report.errors) fail(pk.file + ": " + e);
            std::cout << "ok: pack " << name << " (" << pk.rules.size() << " rules"
                      << (pk.reads == "none" ? "" : ", reads " + (pk.logs.empty() ? "the journal" : pk.logs.front()))
                      << ")\n";
        } catch (const std::exception& e) {
            fail(pk.file + ": " + e.what());
        }
    }
    std::vector<packs::Pack> on;
    try {
        on = packs::enabled();
        if (!on.empty()) {
            std::cout << "ok: packs.yaml (";
            for (std::size_t i = 0; i < on.size(); i++) std::cout << (i ? ", " : "") << on[i].name;
            std::cout << ")\n";
        }
    } catch (const std::exception& e) {
        fail(e.what());
    }
    // Blocklists and the provider database turned on (lists.yaml).
    try {
        const auto lc = lists::load_config();
        if (!lc.lists.empty() || lc.provider) {
            std::cout << "ok: lists.yaml (";
            for (std::size_t i = 0; i < lc.lists.size(); i++) std::cout << (i ? ", " : "") << lc.lists[i].name;
            if (lc.provider) std::cout << (lc.lists.empty() ? "" : "; ") << "providers: " << lc.provider->name;
            std::cout << ")\n";
        }
    } catch (const std::exception& e) {
        fail(e.what());
    }
    try {
        rules = std::make_unique<RuleEngine>(rules_path, 0, packs::rule_sources(on));
        std::cout << "ok: " << rules_path << " (" << rules->get_rules().size() << " rules"
                  << (on.empty() ? "" : " with the packs turned on") << ")\n";
    } catch (const std::exception& e) {
        fail(e.what());
    }
    try {
        playbooks = std::make_unique<PlaybookRunner>(playbooks_path, "/dev/null", "/dev/null", nullptr, nullptr,
                                                     nullptr, nullptr, nullptr, packs::playbook_sources(on));
        std::cout << "ok: " << playbooks_path << " (" << playbooks->playbooks().size() << " playbooks)\n";
    } catch (const std::exception& e) {
        fail(e.what());
    }
    for (const std::string& parser : {paths::config("parsers/s01-parse/ssh-auth.yaml"),
                                      paths::config("parsers/s01-parse/nginx-access.yaml"),
                                      paths::config("parsers/s01-parse/dns-query.yaml")}) {
        try {
            LogParser p(parser);
            std::cout << "ok: " << parser << " (" << p.pattern_count() << " patterns)\n";
            if (parser.find("ssh") != std::string::npos) {
                const auto& known = known_event_types();
                for (const auto& t : p.emit_types()) {
                    if (std::find(known.begin(), known.end(), t) == known.end()) {
                        fail(parser + ": emit_type '" + t + "' is not a known event type");
                    }
                }
            }
        } catch (const std::exception& e) {
            fail(parser + ": " + e.what());
        }
    }
    if (rules && playbooks) {
        auto report = cross_check_config(*rules, *playbooks);
        for (const auto& w : report.warnings) std::cout << "warning: " << w << "\n";
        for (const auto& e : report.errors) fail(e);
        for (const auto& r : rules->get_rules()) {
            std::cout << "  " << r.name << ": " << r.action;
            if (r.action == "block" && r.spoofable) {
                std::cout << ", scored first (source can be forged), then at most "
                          << playbooks->ban_guard().config().spoofable_max_block_seconds << "s, never escalated";
            } else if (r.action == "block") {
                Alert a;
                a.rule = r.name;
                a.block_seconds = r.block_seconds;
                std::cout << " " << playbooks->ladder_seconds(a, 0) << "s, then " << playbooks->ladder_seconds(a, 1)
                          << "s, then " << playbooks->ladder_seconds(a, 2) << "s";
            }
            std::cout << "\n";
        }
    }
    std::cout << (problems ? "config has " + std::to_string(problems) + " problem(s)\n" : std::string("config OK\n"));
    return problems ? 1 : 0;
}
