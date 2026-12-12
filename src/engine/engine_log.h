// SPDX-License-Identifier: MIT
// engine_log.h - the engine's console/log lines. Everything goes through
// logger.h: one flushed line per call, levels, and --log-format json.
#pragma once

#include <ctime>
#include <string>

#include "logger.h"

inline std::string get_iso_time_str() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", gmtime(&ts.tv_sec));
    return std::string(buf);
}

// `tag` may be written "[BLOCKED]" or "BLOCKED"; `color_code` applies only
// to text output on a terminal.
inline void print_log(std::string tag, const std::string& msg, const std::string& color_code = "",
                      xlog::Fields fields = {}) {
    if (tag.size() >= 2 && tag.front() == '[' && tag.back() == ']') tag = tag.substr(1, tag.size() - 2);
    xlog::Logger::get().write(xlog::Level::Info, tag, msg, fields, color_code);
}
inline void log_info(const std::string& msg) { xlog::info("INFO", msg); }
inline void log_warn(const std::string& msg) { xlog::warn("WARN", msg); }
