// SPDX-License-Identifier: MIT
#ifndef LOG_PARSER_H
#define LOG_PARSER_H

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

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

struct FieldCapture {
    std::string name;
    int group = 0;        // 1-based capture group index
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
    explicit LogParser(const std::string& yaml_path) {
        YAML::Node config = YAML::LoadFile(yaml_path);

        name_ = config["name"].as<std::string>();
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
        std::shared_ptr<RE2> re;
        std::vector<FieldCapture> fields;
    };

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
        if (!node["pattern"]) {
            throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path + "): pattern '" +
                                     p.name + "' has no 'pattern'");
        }
        RE2::Options opt;
        opt.set_log_errors(false);
        p.re = std::make_shared<RE2>(node["pattern"].as<std::string>(), opt);
        if (!p.re->ok()) {
            throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path + "): pattern '" + p.name +
                                     "' is not a valid RE2 regex: " + p.re->error());
        }
        if (!node["fields"] || !node["fields"].IsSequence() || node["fields"].size() == 0) {
            throw std::runtime_error("log parser '" + name_ + "' (" + yaml_path +
                                     "): 'fields' must be a non-empty list");
        }
        for (const auto& f : node["fields"]) {
            FieldCapture fc;
            fc.name = f["name"].as<std::string>();
            fc.group = f["group"].as<int>();
            if (f["url_decode"]) fc.url_decode = f["url_decode"].as<bool>();
            if (fc.group < 1 || fc.group > p.re->NumberOfCapturingGroups()) {
                throw std::runtime_error("log parser '" + name_ + "': field '" + fc.name +
                                         "' has group " + std::to_string(fc.group) + " but the pattern has " +
                                         std::to_string(p.re->NumberOfCapturingGroups()) +
                                         " capture groups (1-based)");
            }
            p.fields.push_back(std::move(fc));
        }
        return p;
    }

    std::string name_;
    std::string source_;
    int severity_ = 3;
    std::string ts_field_ = "ts";
    std::string ts_format_ = "auto";
    std::vector<Pattern> patterns_;
};

#endif // LOG_PARSER_H
