// SPDX-License-Identifier: MIT
// paths.h - where the engine finds its settings (rules, playbooks, parsers,
// optional label lists).
//
// They live in one folder, `config/`. The first of these that holds
// rules.yaml is used:
//   1. --config-dir DIR, if given;
//   2. ./config, for running from the source folder (./build/engine);
//   3. <program folder>/../config, for build/engine started elsewhere;
//   4. <program folder>/config, the installed layout (/opt/xdp-engine).
// If none does, ./config is used, so the error names the usual place.
#pragma once

#include <unistd.h>

#include <string>

namespace paths {

inline std::string& config_dir_ref() {
    static std::string dir;
    return dir;
}

inline std::string program_dir() {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n <= 0) return ".";
    buf[n] = '\0';
    std::string p(buf);
    auto slash = p.find_last_of('/');
    return slash == std::string::npos ? "." : p.substr(0, slash);
}

// Picks the config folder. `explicit_dir` is --config-dir, or empty.
inline const std::string& init_config_dir(const std::string& explicit_dir = "") {
    auto has_rules = [](const std::string& d) { return access((d + "/rules.yaml").c_str(), R_OK) == 0; };
    std::string& dir = config_dir_ref();
    if (!explicit_dir.empty()) {
        dir = explicit_dir;
        return dir;
    }
    const std::string prog = program_dir();
    for (const std::string& d : {std::string("config"), prog + "/../config", prog + "/config"}) {
        if (has_rules(d)) {
            dir = d;
            return dir;
        }
    }
    dir = "config";
    return dir;
}

// A file in the config folder, e.g. config("rules.yaml") or
// config("parsers/s01-parse/ssh-auth.yaml").
inline std::string config(const std::string& name) {
    if (config_dir_ref().empty()) init_config_dir();
    return config_dir_ref() + "/" + name;
}

}  // namespace paths
