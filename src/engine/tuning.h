// SPDX-License-Identifier: MIT
// tuning.h - changes to the rules made from engine-cli while the engine
// runs, kept in the state folder (tuning.yaml) so they last:
//
//   engine-cli rule disable NAME     the rule stops counting and alerting
//   engine-cli rule simulate NAME    it alerts, but its block step only
//                                    records what it would have done
//   engine-cli ignore RULE|* [ADDR] [path=/x] [user=NAME] [for=7d] [note=...]
//                                    events matching all of these don't
//                                    count for that rule (or any, with *)
//
// rules.yaml and the packs stay as they are: tuning is a layer on top, and
// `engine-cli rule enable/enforce NAME` and `unignore ID` take it off.
#pragma once

#include <cstdint>
#include <fstream>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "addr_prefix.h"
#include "event.h"

struct Tuning {
    struct Ignore {
        int id = 0;
        std::string rule;     // a rule name, or "*" for all
        std::string address;  // canonical address or range; empty: any
        std::string path;     // web request path prefix; empty: any
        std::string user;     // exact user name; empty: any
        int64_t until_ms = 0; // 0: until removed
        int64_t added_ms = 0;
        std::string note;
    };

    std::set<std::string> disabled, simulate;
    std::vector<Ignore> ignores;
    int next_id = 1;

    // "30m", "24h", "7d", "2w" -> milliseconds.
    static std::optional<int64_t> duration_ms(const std::string& s) {
        if (s.size() < 2 || s.size() > 8) return std::nullopt;
        const char unit = s.back();
        const std::string num = s.substr(0, s.size() - 1);
        if (num.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
        const int64_t n = std::stoll(num);
        const int64_t per = unit == 'm' ? 60000 : unit == 'h' ? 3600000 : unit == 'd' ? 86400000
                          : unit == 'w' ? 7 * 86400000LL : 0;
        if (per == 0 || n <= 0 || n > 3650) return std::nullopt;
        return n * per;
    }

    bool ignored(const std::string& rule, const Event& e, int64_t now_ms) const {
        for (const auto& i : ignores) {
            if (i.until_ms && now_ms > i.until_ms) continue;
            if (i.rule != "*" && i.rule != rule) continue;
            if (!i.address.empty()) {
                const auto range = addrpfx::parse(i.address);
                const auto addr = addrpfx::parse(e.src_ip);
                if (!range || !addr || !addrpfx::contains(*range, *addr)) continue;
            }
            if (!i.path.empty() && e.target.compare(0, i.path.size(), i.path) != 0) continue;
            if (!i.user.empty() && e.user != i.user) continue;
            return true;
        }
        return false;
    }

    // Drops ignores that have run out; true if any did.
    bool expire(int64_t now_ms) {
        const auto before = ignores.size();
        std::erase_if(ignores, [now_ms](const Ignore& i) { return i.until_ms && now_ms > i.until_ms; });
        return ignores.size() != before;
    }

    // A missing file is no tuning. A broken one throws (with the reason).
    static Tuning load(const std::string& file) {
        Tuning t;
        std::ifstream probe(file);
        if (!probe) return t;
        YAML::Node y;
        try {
            y = YAML::LoadFile(file);
            if (!y || y.IsNull()) return t;
            for (const auto& n : y["disabled"]) t.disabled.insert(n.as<std::string>());
            for (const auto& n : y["simulate"]) t.simulate.insert(n.as<std::string>());
            for (const auto& n : y["ignore"]) {
                Ignore i;
                i.id = n["id"].as<int>();
                i.rule = n["rule"].as<std::string>();
                if (n["address"]) i.address = n["address"].as<std::string>();
                if (n["path"]) i.path = n["path"].as<std::string>();
                if (n["user"]) i.user = n["user"].as<std::string>();
                if (n["until_ms"]) i.until_ms = n["until_ms"].as<int64_t>();
                if (n["added_ms"]) i.added_ms = n["added_ms"].as<int64_t>();
                if (n["note"]) i.note = n["note"].as<std::string>();
                if (!i.address.empty() && !addrpfx::parse(i.address)) {
                    throw std::runtime_error("ignore " + std::to_string(i.id) + ": bad address " + i.address);
                }
                t.next_id = std::max(t.next_id, i.id + 1);
                t.ignores.push_back(std::move(i));
            }
        } catch (const YAML::Exception& e) {
            throw std::runtime_error(file + ": " + e.what());
        }
        return t;
    }

    // Written to a temporary file, then renamed over the old one.
    bool save(const std::string& file, std::string& err) const {
        YAML::Emitter out;
        out << YAML::Comment("Changes to the rules made with engine-cli (rule, ignore); see docs/tuning.md.");
        out << YAML::BeginMap;
        out << YAML::Key << "disabled" << YAML::Value << YAML::Flow
            << std::vector<std::string>(disabled.begin(), disabled.end());
        out << YAML::Key << "simulate" << YAML::Value << YAML::Flow
            << std::vector<std::string>(simulate.begin(), simulate.end());
        out << YAML::Key << "ignore" << YAML::Value << YAML::BeginSeq;
        for (const auto& i : ignores) {
            out << YAML::BeginMap << YAML::Key << "id" << YAML::Value << i.id << YAML::Key << "rule" << YAML::Value
                << i.rule;
            if (!i.address.empty()) out << YAML::Key << "address" << YAML::Value << i.address;
            if (!i.path.empty()) out << YAML::Key << "path" << YAML::Value << i.path;
            if (!i.user.empty()) out << YAML::Key << "user" << YAML::Value << i.user;
            if (i.until_ms) out << YAML::Key << "until_ms" << YAML::Value << i.until_ms;
            out << YAML::Key << "added_ms" << YAML::Value << i.added_ms;
            if (!i.note.empty()) out << YAML::Key << "note" << YAML::Value << i.note;
            out << YAML::EndMap;
        }
        out << YAML::EndSeq << YAML::EndMap;
        const std::string tmp = file + ".tmp";
        {
            std::ofstream f(tmp, std::ios::trunc);
            if (!f) {
                err = "can't write " + tmp;
                return false;
            }
            f << out.c_str() << "\n";
            if (!f) {
                err = "can't write " + tmp;
                return false;
            }
        }
        if (std::rename(tmp.c_str(), file.c_str()) != 0) {
            err = "can't replace " + file;
            return false;
        }
        return true;
    }
};
