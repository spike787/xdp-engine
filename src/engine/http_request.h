// SPDX-License-Identifier: MIT
#ifndef HTTP_REQUEST_H
#define HTTP_REQUEST_H

// An HTTP request from an access-log line, decoded the way a server or
// application would see it before anything is matched against it.
//
// Attackers hide payloads behind encodings that a single URL decode does
// not undo: %252e (double encoding), %c0%ae (overlong UTF-8 for '.'),
// %u002e (IIS-style), '\' for '/', or a %00 that ends the string early in C
// code. Matching on the raw or once-decoded text misses all of these, so
// every component is decoded until it stops changing, and the path is
// resolved like a filesystem path. What had to be undone is recorded too
// (double encoding, overlong UTF-8, ...): benign clients rarely need it.

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct HttpRequest {
    std::string method;
    std::string target;          // request target as logged (still encoded)
    std::string path;            // decoded and resolved: "/a/b/../c" -> "/a/c"
    std::string path_decoded;    // decoded, not resolved
    std::string query;           // decoded query string, for whole-string patterns
    std::vector<std::pair<std::string, std::string>> args;  // decoded name, value
    int status = 0;
    std::string user_agent;
    std::string referer;

    // What decoding had to undo, over all components.
    int extra_decode_layers = 0;   // decodes needed beyond the first
    bool overlong_utf8 = false;
    bool null_byte = false;
    bool backslash = false;
    bool bad_encoding = false;     // '%' not followed by two hex digits
    bool path_escapes_root = false; // more ".." than directories
};

namespace httpnorm {

inline int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

// nginx writes bytes it won't print in $request as \xHH.
inline std::string unescape_nginx(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 3 < s.size() && s[i + 1] == 'x' &&
            hexval(s[i + 2]) >= 0 && hexval(s[i + 3]) >= 0) {
            out += static_cast<char>(hexval(s[i + 2]) * 16 + hexval(s[i + 3]));
            i += 3;
        } else {
            out += s[i];
        }
    }
    return out;
}

// One pass of %HH / %uHHHH decoding.
inline std::string percent_decode_once(std::string_view s, bool plus_is_space, bool& bad) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '%') {
            if (i + 2 < s.size() && hexval(s[i + 1]) >= 0 && hexval(s[i + 2]) >= 0) {
                out += static_cast<char>(hexval(s[i + 1]) * 16 + hexval(s[i + 2]));
                i += 2;
                continue;
            }
            if (i + 5 < s.size() && (s[i + 1] == 'u' || s[i + 1] == 'U') && hexval(s[i + 2]) >= 0 &&
                hexval(s[i + 3]) >= 0 && hexval(s[i + 4]) >= 0 && hexval(s[i + 5]) >= 0) {
                uint32_t cp = static_cast<uint32_t>((hexval(s[i + 2]) << 12) | (hexval(s[i + 3]) << 8) |
                                                    (hexval(s[i + 4]) << 4) | hexval(s[i + 5]));
                append_utf8(out, cp);
                i += 5;
                continue;
            }
            bad = true;
            out += c;
        } else if (c == '+' && plus_is_space) {
            out += ' ';
        } else {
            out += c;
        }
    }
    return out;
}

// Overlong UTF-8 forms of ASCII (C0 AE = '.', E0 80 AF = '/') -> ASCII.
// Valid UTF-8 is left alone.
inline std::string fold_overlong(std::string_view s, bool& found) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); i++) {
        auto b0 = static_cast<unsigned char>(s[i]);
        if ((b0 == 0xC0 || b0 == 0xC1) && i + 1 < s.size() && (static_cast<unsigned char>(s[i + 1]) & 0xC0) == 0x80) {
            out += static_cast<char>(((b0 & 0x1F) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3F));
            found = true;
            i += 1;
            continue;
        }
        if (b0 == 0xE0 && i + 2 < s.size() && (static_cast<unsigned char>(s[i + 1]) & 0xE0) == 0x80 &&
            (static_cast<unsigned char>(s[i + 2]) & 0xC0) == 0x80) {
            uint32_t cp = ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 6) | (static_cast<unsigned char>(s[i + 2]) & 0x3F);
            if (cp < 0x80) {
                out += static_cast<char>(cp);
                found = true;
                i += 2;
                continue;
            }
        }
        out += s[i];
    }
    return out;
}

// Decode until nothing changes (at most 4 passes). `layers` counts the
// passes that changed something.
inline std::string decode_full(std::string_view s, bool plus_is_space, int& layers, bool& bad, bool& overlong) {
    std::string cur(s);
    layers = 0;
    for (int pass = 0; pass < 4; pass++) {
        std::string next = percent_decode_once(cur, plus_is_space && pass == 0, bad);
        next = fold_overlong(next, overlong);
        if (next == cur) break;
        layers++;
        cur = std::move(next);
    }
    return cur;
}

// Resolve "." and ".." like a filesystem path. '\' counts as '/'.
inline std::string resolve_path(std::string_view p, bool& escapes_root) {
    std::vector<std::string> parts;
    std::string seg;
    auto flush = [&] {
        if (seg == "..") {
            if (parts.empty()) escapes_root = true;
            else parts.pop_back();
        } else if (!seg.empty() && seg != ".") {
            parts.push_back(seg);
        }
        seg.clear();
    };
    for (char c : p) {
        if (c == '/' || c == '\\') flush();
        else seg += c;
    }
    flush();
    std::string out;
    for (const auto& x : parts) out += "/" + x;
    if (out.empty()) out = "/";
    if (!p.empty() && (p.back() == '/' || p.back() == '\\') && out != "/") out += "/";
    return out;
}

}  // namespace httpnorm

// Build an HttpRequest from the parser's fields: method, target, status,
// user_agent, referer.
inline HttpRequest make_http_request(const std::string& method, const std::string& raw_target, int status,
                                     const std::string& user_agent, const std::string& referer) {
    using namespace httpnorm;
    HttpRequest r;
    r.method = method;
    r.target = raw_target;
    r.status = status;
    r.user_agent = unescape_nginx(user_agent);
    r.referer = unescape_nginx(referer);

    std::string t = unescape_nginx(raw_target);
    // absolute-form "http://host/path" -> "/path"
    if (t.rfind("http://", 0) == 0 || t.rfind("https://", 0) == 0) {
        auto slash = t.find('/', t.find("//") + 2);
        t = slash == std::string::npos ? "/" : t.substr(slash);
    }
    std::string raw_path = t, raw_query;
    auto q = t.find('?');
    if (q != std::string::npos) {
        raw_path = t.substr(0, q);
        raw_query = t.substr(q + 1);
    }
    auto frag = raw_query.find('#');
    if (frag != std::string::npos) raw_query.resize(frag);

    int layers = 0;
    r.path_decoded = decode_full(raw_path, false, layers, r.bad_encoding, r.overlong_utf8);
    r.extra_decode_layers = std::max(0, layers - 1);
    r.backslash = r.path_decoded.find('\\') != std::string::npos;
    r.null_byte = r.path_decoded.find('\0') != std::string::npos;
    r.path = resolve_path(r.path_decoded, r.path_escapes_root);

    r.query = decode_full(raw_query, true, layers, r.bad_encoding, r.overlong_utf8);
    r.extra_decode_layers = std::max(r.extra_decode_layers, layers - 1);
    std::size_t start = 0;
    while (start <= raw_query.size() && !raw_query.empty()) {
        auto end = raw_query.find('&', start);
        std::string part = raw_query.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!part.empty()) {
            auto eq = part.find('=');
            int l1 = 0, l2 = 0;
            std::string name = decode_full(part.substr(0, eq), true, l1, r.bad_encoding, r.overlong_utf8);
            std::string value = eq == std::string::npos
                                    ? std::string()
                                    : decode_full(part.substr(eq + 1), true, l2, r.bad_encoding, r.overlong_utf8);
            r.extra_decode_layers = std::max({r.extra_decode_layers, l1 - 1, l2 - 1});
            if (value.find('\0') != std::string::npos || name.find('\0') != std::string::npos) r.null_byte = true;
            if (value.find('\\') != std::string::npos) r.backslash = true;
            r.args.emplace_back(std::move(name), std::move(value));
        }
        if (end == std::string::npos || r.args.size() >= 256) break;
        start = end + 1;
    }
    return r;
}

#endif  // HTTP_REQUEST_H
