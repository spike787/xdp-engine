// SPDX-License-Identifier: MIT
// check_config.h - checking rules.yaml and playbooks.yaml together.
//
// Each file is validated on load by RuleEngine and PlaybookRunner;
// cross_check_config() catches what neither can see alone, such as a rule
// that says `action: block` but has no playbook with a block step, so it
// would never block. The engine runs it at start; check_config() is
// `engine --check-config [rules.yaml] [playbooks.yaml]`, which loads and
// checks everything the engine would load (rules, playbooks, parsers)
// without root, BPF or the database, and prints each blocking rule's block
// lengths.
#pragma once

#include <algorithm>
#include <string>
#include <unordered_set>
#include <vector>

#include "playbook_runner.h"
#include "rule_engine.h"

struct ConfigReport {
    std::vector<std::string> errors;    // engine refuses to start
    std::vector<std::string> warnings;  // printed, not fatal
};

inline ConfigReport cross_check_config(const RuleEngine& rules, const PlaybookRunner& playbooks) {
    ConfigReport r;
    std::unordered_set<std::string> rule_names;
    for (const auto& rule : rules.get_rules()) {
        rule_names.insert(rule.name);
        auto pb = playbooks.playbooks().find(rule.name);
        const bool has_block = pb != playbooks.playbooks().end() &&
                               std::find(pb->second.begin(), pb->second.end(), "block") != pb->second.end();
        if (rule.action == "block" && !has_block) {
            r.errors.push_back("rule " + rule.name + " has action: block but " +
                               (pb == playbooks.playbooks().end() ? std::string("no playbook")
                                                                  : std::string("its playbook has no block step")) +
                               ", so it would never block");
        }
        if (rule.action == "alert" && has_block) {
            r.warnings.push_back("rule " + rule.name + " has action: alert, so its playbook's block step is skipped");
        }
    }
    for (const auto& [name, steps] : playbooks.playbooks()) {
        if (!rule_names.count(name)) r.errors.push_back("playbook " + name + " does not match any rule in rules.yaml");
    }
    return r;
}

// `engine --check-config`. Returns the exit code.
int check_config(const std::string& rules_path, const std::string& playbooks_path);
