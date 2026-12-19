// SPDX-License-Identifier: MIT
#ifndef LOG_PARSER_H
#define LOG_PARSER_H

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>
#include <re2/re2.h>
#include <yaml-cpp/yaml.h>

#include "event_time.h"
#include "text_util.h"

// LogParser: raw log line in, event type + named fields + event time out.
// The line formats live in YAML files under parsers/ instead of C++ (see
// docs/adr/0003-staged-parser-pipeline.md).
//
// A parser file holds either one pattern (the original format):
//
//   name: ...  source: ...  emit_type: ssh_failed  severity: 3
//   pattern: '...'
//   fields: [{name: ip, group: 2}, ...]
//
// or several, tried in order, each emitting its own event type:
//
//   name: ...  source: ...  severity: 3
//   timestamp: {field: ts, format: auto}     # optional, see event_time.h
//   patterns:
//     - name: failed
//       emit_type: ssh_failed
//       pattern: '...'
//       fields: [...]
//
// If a `ts` field (or the field named under `timestamp:`) is captured, it is
// parsed into event_time_ms so rule windows run on the time the log line
// says the event happened, not the time it was read.
//
// `format: json` reads one JSON object per line (Caddy, Traefik, Nextcloud).
// A field then takes its value from a `path` (dotted keys, a number for an
// array element; a list of paths for "the first one present"), and a
// pattern's regex, if it has one, is tried on the value at its `match`
// path, its groups usable as fields too:
//
//   format: json
//   patterns:
//     - name: login_failed
//       emit_type: app_auth_failed
//       match: message
//       pattern: '^Login failed: (.*) \(Remote IP: '
//       fields: [{name: ip, path: remoteAddr}, {name: user, group: 1}]

struct FieldCapture {
    std::string name;
    int group = 0;        // 1-based capture group index (0: from `path`)
    // JSON format: where the value is, alternatives in order; each a list
    // of keys (array indices as numbers in text).
    std::vector<std::vector<std::string>> paths;
    bool url_decode = false;
};

struct ParsedLine {
    std::string pattern_name;
    std::string emit_type;     // empty: the caller classifies (HTTP)
    int severity = 3;
    int score = 1;             // the pattern's `score:`, for rules with `sum: score`
    int64_t event_time_ms = 0; // 0 if the line carried no parseable time
    std::unordered_map<std::string, std::string> fields;
};

class LogParser {
public:
    explicit LogParser(const std::string& yaml_path) : LogParser(YAML::LoadFile(yaml_path), yaml_path) {}

    // From an already loaded node (a rule pack's `parser:`); `yaml_path` is
    // only for messages.
    LogParser(const YAML::Node& config, const std::string& yaml_path) {
        if (!config.IsMap() || !config["name"] || !config["source"]) {
            throw std::runtime_error(yaml_path + ": a parser needs 'name' and 'source'");
        }
        name_ = config["name"].as<std::string>();
        if (config["format"]) {
            const auto f = config["format"].as<std::string>();
            if (f != "json" && f != "text") throw std::runtime_error(yaml_path + ": format must be text or json");
            json_ = f == "json";
        }
        source_ = config["source"].as<std::string>();
        if (config["severity"]) severity_ = config["severity"].as<int>();
        if (config["timestamp"]) {
            if (config["timestamp"]["field"]) ts_field_ = config["timestamp"]["field"].as<std::string>();
            if (config["timestamp"]["format"]) ts_format_ = config["timestamp"]["format"].as<std::string>();
        }

        if (config["patterns"]) {
            if (!config["patterns"].IsSequence() || config["patterns"].size() == 0) {
                throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path +
                                         "): 'patterns' must be a non-empty list");
            }
            for (const auto& p : config["patterns"]) {
                patterns_.push_back(load_pattern(p, yaml_path));
            }
        } else {
            patterns_.push_back(load_pattern(config, yaml_path));
        }
    }

    // nginx writes each non-printable byte as \xHH, so one request with
    // ordinary header limits can log a line of 100 KB; this leaves room.
    static constexpr std::size_t kMaxLineLength = kMaxLogLine;

    // Tries each pattern in order; on the first match fills `out`. Field
    // values are url-decoded if asked, then always passed through
    // sanitize_utf8 (every value here is attacker-reachable). `ref_ms`
    // anchors the year for syslog timestamps (0 = now).
    bool parse_line(const std::string& line, ParsedLine& out, int64_t ref_ms = 0) const {
        if (line.size() > kMaxLineLength) return false;
        if (json_) return parse_json_line(line, out, ref_ms);
        // RE2: linear time and no recursion, so a hostile or huge line
        // can't make matching slow or overflow the stack.
        for (const auto& p : patterns_) {
            const int ngroups = p.re->NumberOfCapturingGroups();
            std::vector<re2::StringPiece> m(static_cast<std::size_t>(ngroups) + 1);
            if (!p.re->Match(line, 0, line.size(), RE2::UNANCHORED, m.data(), ngroups + 1)) continue;
            ParsedLine r;
            r.pattern_name = p.name;
            r.emit_type = p.emit_type;
            r.severity = p.severity;
            r.score = p.score;
            for (const auto& f : p.fields) {
                if (f.group > ngroups || m[static_cast<std::size_t>(f.group)].data() == nullptr) continue;
                std::string value(m[static_cast<std::size_t>(f.group)]);
                if (f.url_decode) value = url_decode(value);
                r.fields[f.name] = sanitize_utf8(value, kDetectionFieldCap);
            }
            if (!p.detail.empty() && !r.fields.count("detail")) r.fields["detail"] = p.detail;
            auto ts = r.fields.find(ts_field_);
            if (ts != r.fields.end()) r.event_time_ms = evtime::parse(ts->second, ts_format_, ref_ms);
            out = std::move(r);
            return true;
        }
        return false;
    }

    // Original interface: fields of the first matching pattern.
    bool parse(const std::string& line, std::unordered_map<std::string, std::string>& out) const {
        ParsedLine r;
        if (!parse_line(line, r)) return false;
        out = std::move(r.fields);
        return true;
    }

    bool json() const { return json_; }
    const std::string& name() const { return name_; }
    const std::string& source() const { return source_; }
    // Event type of the first pattern (the only one for single-pattern files).
    const std::string& emit_type() const { return patterns_.front().emit_type; }
    int severity() const { return severity_; }
    std::size_t pattern_count() const { return patterns_.size(); }
    std::vector<std::string> emit_types() const {
        std::vector<std::string> out;
        for (const auto& p : patterns_) out.push_back(p.emit_type);
        return out;
    }

private:
    struct Pattern {
        std::string name;
        std::string emit_type;
        int severity = 3;
        int score = 1;
        std::string detail;  // `detail:` text, when no field captures one
        std::shared_ptr<RE2> re;  // JSON format: may be null (every object)
        std::vector<std::string> match;  // JSON format: the path `re` is tried on
        std::vector<FieldCapture> fields;
    };

    static std::vector<std::string> split_path(const std::string& p) {
        std::vector<std::string> keys;
        std::size_t start = 0;
        while (true) {
            const auto dot = p.find('.', start);
            keys.push_back(p.substr(start, dot == std::string::npos ? std::string::npos : dot - start));
            if (dot == std::string::npos) break;
            start = dot + 1;
        }
        return keys;
    }

    // The value at `keys` as text (numbers and booleans written out); false
    // if missing, null, an object or an array.
    static bool json_value(const nlohmann::json& j, const std::vector<std::string>& keys, std::string& out) {
        const nlohmann::json* cur = &j;
        for (const auto& k : keys) {
            if (cur->is_object()) {
                auto it = cur->find(k);
                if (it == cur->end()) return false;
                cur = &*it;
            } else if (cur->is_array()) {
                if (k.empty() || k.size() > 4 || k.find_first_not_of("0123456789") != std::string::npos) return false;
                const std::size_t i = std::stoul(k);
                if (i >= cur->size()) return false;
                cur = &(*cur)[i];
            } else {
                return false;
            }
        }
        if (cur->is_string()) out = cur->get<std::string>();
        else if (cur->is_number_integer()) out = std::to_string(cur->get<int64_t>());
        else if (cur->is_number_unsigned()) out = std::to_string(cur->get<uint64_t>());
        else if (cur->is_number_float()) out = cur->dump();
        else if (cur->is_boolean()) out = cur->get<bool>() ? "true" : "false";
        else return false;
        return true;
    }

    // Nesting deeper than any log format needs is refused before parsing
    // (each level costs stack when the parsed value is destroyed).
    static bool shallow(const std::string& line, int max_depth = 32) {
        int depth = 0;
        bool in_string = false, escaped = false;
        for (char c : line) {
            if (in_string) {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') in_string = false;
            } else if (c == '"') {
                in_string = true;
            } else if (c == '{' || c == '[') {
                if (++depth > max_depth) return false;
            } else if (c == '}' || c == ']') {
                depth--;
            }
        }
        return true;
    }

    bool parse_json_line(const std::string& line, ParsedLine& out, int64_t ref_ms) const {
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos || line[first] != '{' || !shallow(line)) return false;
        const auto j = nlohmann::json::parse(line, nullptr, false);
        if (j.is_discarded() || !j.is_object()) return false;
        for (const auto& p : patterns_) {
            std::vector<re2::StringPiece> m;
            std::string subject;
            if (p.re) {
                if (!json_value(j, p.match, subject)) continue;
                const int ngroups = p.re->NumberOfCapturingGroups();
                m.resize(static_cast<std::size_t>(ngroups) + 1);
                if (!p.re->Match(subject, 0, subject.size(), RE2::UNANCHORED, m.data(), ngroups + 1)) continue;
            }
            ParsedLine r;
            r.pattern_name = p.name;
            r.emit_type = p.emit_type;
            r.severity = p.severity;
            r.score = p.score;
            for (const auto& f : p.fields) {
                std::string value;
                bool found = false;
                if (f.group > 0) {
                    const auto g = static_cast<std::size_t>(f.group);
                    if (g < m.size() && m[g].data() != nullptr) {
                        value = std::string(m[g]);
                        found = true;
                    }
                } else {
                    for (const auto& path : f.paths) {
                        if (json_value(j, path, value)) {
                            found = true;
                            break;
                        }
                    }
                }
                if (!found) continue;
                if (f.url_decode) value = url_decode(value);
                r.fields[f.name] = sanitize_utf8(value, kDetectionFieldCap);
            }
            if (!p.detail.empty() && !r.fields.count("detail")) r.fields["detail"] = p.detail;
            auto ts = r.fields.find(ts_field_);
            if (ts != r.fields.end()) r.event_time_ms = evtime::parse(ts->second, ts_format_, ref_ms);
            out = std::move(r);
            return true;
        }
        return false;
    }

    Pattern load_pattern(const YAML::Node& node, const std::string& yaml_path) const {
        Pattern p;
        p.name = node["name"] ? node["name"].as<std::string>() : name_;
        if (node["emit_type"]) p.emit_type = node["emit_type"].as<std::string>();
        p.severity = node["severity"] ? node["severity"].as<int>() : severity_;
        if (node["detail"]) p.detail = node["detail"].as<std::string>();
        if (node["score"]) {
            p.score = node["score"].as<int>();
            if (p.score < 0 || p.score > 1000) {
                throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path + "): pattern '" + p.name +
                                         "': score must be 0 to 1000");
            }
        }
        if (!node["pattern"] && !json_) {
            throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path + "): pattern '" +
                                     p.name + "' has no 'pattern'");
        }
        if (node["pattern"]) {
            RE2::Options opt;
            opt.set_log_errors(false);
            p.re = std::make_shared<RE2>(node["pattern"].as<std::string>(), opt);
            if (!p.re->ok()) {
                throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path + "): pattern '" + p.name +
                                         "' is not a valid RE2 regex: " + p.re->error());
            }
            if (json_) {
                if (!node["match"]) {
                    throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path + "): pattern '" + p.name +
                                             "' needs 'match' (the JSON path its pattern is tried on)");
                }
                p.match = split_path(node["match"].as<std::string>());
            }
        }
        const int ngroups = p.re ? p.re->NumberOfCapturingGroups() : 0;
        if (!node["fields"] || !node["fields"].IsSequence() || node["fields"].size() == 0) {
            throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path +
                                     "): 'fields' must be a non-empty list");
        }
        for (const auto& f : node["fields"]) {
            FieldCapture fc;
            fc.name = f["name"].as<std::string>();
            if (f["url_decode"]) fc.url_decode = f["url_decode"].as<bool>();
            if (f["path"]) {
                if (!json_) {
                    throw std::runtime_error("log parser '" + name_ + "': field '" + fc.name +
                                             "' has a path, which only a json format parser can use");
                }
                if (f["path"].IsSequence()) {
                    for (const auto& one : f["path"]) fc.paths.push_back(split_path(one.as<std::string>()));
                } else {
                    fc.paths.push_back(split_path(f["path"].as<std::string>()));
                }
                p.fields.push_back(std::move(fc));
                continue;
            }
            if (!f["group"]) {
                throw std::runtime_error("log parser '" + name_ + "': field '" + fc.name + "' needs 'group'" +
                                         (json_ ? " or 'path'" : ""));
            }
            fc.group = f["group"].as<int>();
            if (fc.group < 1 || fc.group > ngroups) {
                throw std::runtime_error("log parser '" + name_ + "': field '" + fc.name +
                                         "' has group " + std::to_string(fc.group) + " but the pattern has " +
                                         std::to_string(ngroups) + " capture groups (1-based)");
            }
            p.fields.push_back(std::move(fc));
        }
        return p;
    }

    bool json_ = false;
    std::string name_;
    std::string source_;
    int severity_ = 3;
    std::string ts_field_ = "ts";
    std::string ts_format_ = "auto";
    std::vector<Pattern> patterns_;
};

#endif // LOG_PARSER_H
