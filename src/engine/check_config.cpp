// SPDX-License-Identifier: MIT
#include "check_config.h"

#include <algorithm>
#include <iostream>
#include <memory>

#include "config_check.h"
#include "event.h"
#include "log_parser.h"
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
    try {
        rules = std::make_unique<RuleEngine>(rules_path);
        std::cout << "ok: " << rules_path << " (" << rules->get_rules().size() << " rules)\n";
    } catch (const std::exception& e) {
        fail(e.what());
    }
    try {
        playbooks = std::make_unique<PlaybookRunner>(playbooks_path, "/dev/null", "/dev/null", nullptr, nullptr,
                                                     nullptr, nullptr, nullptr);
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
