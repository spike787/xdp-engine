// SPDX-License-Identifier: MIT
#ifndef XDP_ENGINE_LOGGER_H
#define XDP_ENGINE_LOGGER_H

// One log line per call, written and flushed whole, so output reaches
// journald or a redirected file right away (review F39). Levels filter
// noise; --log-format json gives one JSON object per line for log shippers.
//
//   xlog::info("BLOCKED", "203.0.113.9 ttl=600s", {{"ip", "203.0.113.9"}, {"ttl", "600"}});
//
// Text:  2026-12-10T15:00:33Z [BLOCKED]  203.0.113.9 ttl=600s
// JSON:  {"ts":"2026-12-10T15:00:33.123Z","level":"info","tag":"BLOCKED","msg":"...","ip":"203.0.113.9","ttl":"600"}

#include <unistd.h>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <initializer_list>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace xlog {

enum class Level { Debug = 0, Info = 1, Warn = 2, Error = 3 };
using Fields = std::initializer_list<std::pair<std::string_view, std::string>>;

inline const char* level_name(Level l) {
    switch (l) {
        case Level::Debug: return "debug";
        case Level::Info: return "info";
        case Level::Warn: return "warn";
        case Level::Error: return "error";
    }
    return "info";
}

inline bool parse_level(std::string_view s, Level& out) {
    if (s == "debug") out = Level::Debug;
    else if (s == "info") out = Level::Info;
    else if (s == "warn" || s == "warning") out = Level::Warn;
    else if (s == "error") out = Level::Error;
    else return false;
    return true;
}

inline void json_escape(std::string& out, std::string_view s) {
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
}

class Logger {
public:
    static Logger& get() {
        static Logger instance;
        return instance;
    }

    void configure(Level min, bool json, bool color) {
        std::lock_guard<std::mutex> l(mu_);
        min_ = min;
        json_ = json;
        color_ = color && !json;
    }
    // Where lines go; stdout by default. Tests point this at a tmpfile.
    void set_stream(std::FILE* f) {
        std::lock_guard<std::mutex> l(mu_);
        out_ = f;
    }
    bool json() const { return json_; }
    bool enabled(Level l) const { return static_cast<int>(l) >= static_cast<int>(min_); }

    void write(Level level, std::string_view tag, std::string_view msg, Fields fields = {},
               std::string_view color_code = "") {
        if (!enabled(level)) return;
        using namespace std::chrono;
        const auto now = system_clock::now();
        const std::time_t secs = system_clock::to_time_t(now);
        const int ms = static_cast<int>(duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000);
        std::tm tm{};
        gmtime_r(&secs, &tm);
        char ts[40];
        std::strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%S", &tm);

        std::string line;
        line.reserve(96 + msg.size());
        if (json_) {
            char frac[8];
            std::snprintf(frac, sizeof frac, ".%03dZ", ms);
            line += "{\"ts\":\"";
            line += ts;
            line += frac;
            line += "\",\"level\":\"";
            line += level_name(level);
            line += "\",\"tag\":\"";
            json_escape(line, tag);
            line += "\",\"msg\":\"";
            json_escape(line, msg);
            line += '"';
            for (const auto& [k, v] : fields) {
                line += ",\"";
                json_escape(line, k);
                line += "\":\"";
                json_escape(line, v);
                line += '"';
            }
            line += "}\n";
        } else {
            line += ts;
            line += "Z ";
            std::string t = "[" + std::string(tag) + "]";
            while (t.size() < 10) t += ' ';
            if (color_ && level == Level::Warn && color_code.empty()) color_code = "\x1b[33m";
            if (color_ && level == Level::Error && color_code.empty()) color_code = "\x1b[31m";
            if (color_ && !color_code.empty()) {
                line += color_code;
                line += t;
                line += "\x1b[0m";
            } else {
                line += t;
            }
            line += ' ';
            line += msg;
            line += '\n';
        }
        std::lock_guard<std::mutex> l(mu_);
        std::fwrite(line.data(), 1, line.size(), out_);
        std::fflush(out_);
    }

private:
    Logger() : color_(isatty(STDOUT_FILENO) != 0) {}
    std::mutex mu_;
    std::FILE* out_ = stdout;
    Level min_ = Level::Info;
    bool json_ = false;
    bool color_;
};

inline void debug(std::string_view tag, std::string_view msg, Fields f = {}) { Logger::get().write(Level::Debug, tag, msg, f); }
inline void info(std::string_view tag, std::string_view msg, Fields f = {}) { Logger::get().write(Level::Info, tag, msg, f); }
inline void warn(std::string_view tag, std::string_view msg, Fields f = {}) { Logger::get().write(Level::Warn, tag, msg, f); }
inline void error(std::string_view tag, std::string_view msg, Fields f = {}) { Logger::get().write(Level::Error, tag, msg, f); }

}  // namespace xlog

#endif  // XDP_ENGINE_LOGGER_H
