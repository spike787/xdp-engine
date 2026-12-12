// SPDX-License-Identifier: MIT
// check_config.h - `engine --check-config [rules.yaml] [playbooks.yaml]`:
// loads and checks everything the engine would load (rules, playbooks,
// parsers, and how they fit together), without root, BPF or the database,
// and prints each blocking rule's block lengths. Returns the exit code.
#pragma once

#include <string>

int check_config(const std::string& rules_path, const std::string& playbooks_path);
