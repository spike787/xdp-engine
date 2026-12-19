// SPDX-License-Identifier: MIT
#ifndef EVENT_TIME_H
#define EVENT_TIME_H

// Event time: when something happened according to the log line itself,
// as Unix milliseconds. Rule windows are measured in event time, so a log
// replayed offline produces the same alerts as it did live, and a backlog
// processed in a burst doesn't look like an attack burst.
//
// Formats understood:
//   syslog     "Dec  9 17:23:01"                      (local time, no year)
//   iso8601    "2026-12-09T17:23:01.123456+05:30", "...Z", "...+0000"
//   nginx      "09/Dec/2026:17:23:01 +0530"
// 0 means "unknown"; callers then fall back to the wall clock.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>

namespace evtime {

inline int64_t now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

inline int month_index(std::string_view m) {
    static const char* names[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (m.size() < 3) return -1;
    for (int i = 0; i < 12; i++) {
        if (std::strncmp(m.data(), names[i], 3) == 0) return i;
    }
    return -1;
}

// timegm() for a broken-down UTC time (portable, no TZ games).
inline int64_t utc_seconds(int year, int mon0, int day, int h, int m, int s) {
    int y = year - (mon0 < 2 ? 1 : 0);
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = static_cast<unsigned>(y - era * 400);
    unsigned mp = static_cast<unsigned>((mon0 + 10) % 12);  // March-based month (formula wants 1-based m: (m + 9) % 12)
    unsigned doy = (153 * mp + 2) / 5 + static_cast<unsigned>(day) - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
    return days * 86400 + h * 3600 + m * 60 + s;
}

// "Dec  9 17:23:01" in local time. syslog omits the year: use the current
// one, or the previous one if that would put the event more than two days
// in the future (a December log read in January).
inline int64_t parse_syslog(std::string_view s, int64_t ref_ms = 0) {
    if (s.size() < 15) return 0;
    int mon = month_index(s.substr(0, 3));
    int day = 0, h = 0, m = 0, sec = 0;
    std::string buf(s.substr(3, 13));
    if (mon < 0 || std::sscanf(buf.c_str(), "%d %d:%d:%d", &day, &h, &m, &sec) != 4) return 0;
    if (day < 1 || day > 31 || h > 23 || m > 59 || sec > 60) return 0;
    if (ref_ms == 0) ref_ms = now_ms();
    time_t ref = static_cast<time_t>(ref_ms / 1000);
    struct tm lt{};
    localtime_r(&ref, &lt);
    for (int year_off : {0, -1}) {
        struct tm t{};
        t.tm_year = lt.tm_year + year_off;
        t.tm_mon = mon;
        t.tm_mday = day;
        t.tm_hour = h;
        t.tm_min = m;
        t.tm_sec = sec;
        t.tm_isdst = -1;
        time_t v = mktime(&t);
        if (v == static_cast<time_t>(-1)) return 0;
        if (static_cast<int64_t>(v) * 1000 <= ref_ms + 2LL * 86400 * 1000 || year_off == -1) {
            return static_cast<int64_t>(v) * 1000;
        }
    }
    return 0;
}

// Parses "+05:30", "+0530", "Z"; returns offset seconds east of UTC.
inline bool parse_tz(std::string_view z, int& off) {
    off = 0;
    if (z.empty()) return true;  // no zone: treat as UTC
    if (z[0] == 'Z' || z[0] == 'z') return true;
    if (z[0] != '+' && z[0] != '-') return false;
    int sign = z[0] == '-' ? -1 : 1;
    std::string digits;
    for (char c : z.substr(1)) {
        if (std::isdigit(static_cast<unsigned char>(c))) digits += c;
        else if (c != ':') break;
    }
    if (digits.size() != 4) return false;
    off = sign * (std::stoi(digits.substr(0, 2)) * 3600 + std::stoi(digits.substr(2, 2)) * 60);
    return true;
}

inline int64_t parse_iso8601(std::string_view s) {
    int y, mo, d, h, mi, se;
    std::string buf(s.substr(0, std::min<size_t>(s.size(), 64)));
    int n = 0;
    if (std::sscanf(buf.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &se, &n) != 6) {
        if (std::sscanf(buf.c_str(), "%4d-%2d-%2d %2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &se, &n) != 6) return 0;
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60) return 0;
    std::string_view rest = std::string_view(buf).substr(static_cast<size_t>(n));
    int ms = 0;
    if (!rest.empty() && rest[0] == '.') {
        size_t i = 1;
        int scale = 100;
        while (i < rest.size() && std::isdigit(static_cast<unsigned char>(rest[i]))) {
            if (scale >= 1) ms += (rest[i] - '0') * scale;
            scale /= 10;
            i++;
        }
        rest = rest.substr(i);
    }
    // a trailing space ends the timestamp
    size_t sp = rest.find(' ');
    if (sp != std::string_view::npos) rest = rest.substr(0, sp);
    int off = 0;
    if (!parse_tz(rest, off)) return 0;
    return (utc_seconds(y, mo - 1, d, h, mi, se) - off) * 1000 + ms;
}

// nginx $time_local: "09/Dec/2026:17:23:01 +0530"
inline int64_t parse_nginx(std::string_view s) {
    if (s.size() < 20) return 0;
    int d, y, h, mi, se;
    char mon[4] = {0};
    std::string buf(s.substr(0, std::min<size_t>(s.size(), 40)));
    int n = 0;
    if (std::sscanf(buf.c_str(), "%2d/%3c/%4d:%2d:%2d:%2d%n", &d, mon, &y, &h, &mi, &se, &n) != 6) return 0;
    int m0 = month_index(mon);
    if (m0 < 0) return 0;
    std::string_view rest = std::string_view(buf).substr(static_cast<size_t>(n));
    while (!rest.empty() && rest[0] == ' ') rest.remove_prefix(1);
    int off = 0;
    if (!parse_tz(rest, off)) return 0;
    return (utc_seconds(y, m0, d, h, mi, se) - off) * 1000;
}

// "1693840791.7564995": Unix seconds with an optional fraction (Caddy).
inline int64_t parse_unix(std::string_view s) {
    int64_t secs = 0, frac_ms = 0;
    std::size_t i = 0;
    for (; i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])); i++) {
        if (secs > 100000000000LL) return 0;
        secs = secs * 10 + (s[i] - '0');
    }
    if (i == 0) return 0;
    if (i < s.size() && s[i] == '.') {
        int scale = 100;
        for (i++; i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])); i++) {
            frac_ms += (s[i] - '0') * scale;
            scale /= 10;
        }
    }
    return i == s.size() ? secs * 1000 + frac_ms : 0;
}

// "auto": ISO 8601 if it starts with a year, else syslog, else nginx.
inline int64_t parse(std::string_view s, std::string_view format = "auto", int64_t ref_ms = 0) {
    if (format == "unix") return parse_unix(s);
    if (format == "syslog") return parse_syslog(s, ref_ms);
    if (format == "iso8601") return parse_iso8601(s);
    if (format == "nginx") return parse_nginx(s);
    if (s.size() >= 10 && std::isdigit(static_cast<unsigned char>(s[0])) && s[4] == '-') return parse_iso8601(s);
    if (s.size() >= 3 && month_index(s.substr(0, 3)) >= 0) return parse_syslog(s, ref_ms);
    if (s.size() >= 3 && s[2] == '/') return parse_nginx(s);
    return 0;
}

inline std::string to_iso(int64_t ms) {
    time_t secs = static_cast<time_t>(ms / 1000);
    struct tm t{};
    gmtime_r(&secs, &t);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &t);
    return buf;
}

}  // namespace evtime

#endif  // EVENT_TIME_H
