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

    // Only the inline check sees these (nginx passes them; a log line
    // doesn't have them): add_cookies(), add_headers(), add_body().
    std::vector<std::pair<std::string, std::string>> cookies;    // decoded name, value
    std::vector<std::pair<std::string, std::string>> headers;    // lowercase name, value (not cookie,
                                                                 // user-agent, referer: those have their own)
    std::string host;                                            // Host, lowercase, no port
    std::string content_type;                                    // lowercase, no parameters
    std::vector<std::pair<std::string, std::string>> body_args;  // form and multipart fields; JSON strings by key
    std::vector<std::string> body_keys;                          // JSON object keys
    std::vector<std::string> uploads;                            // multipart file names
    std::string body;                                            // as received, at most kMaxBody bytes
    // The path, query, User-Agent and Referer are checked from the access
    // log already: the body copy (mirror) skips them.
    bool skip_url = false;

    // The bytes bound the work, not a count of fields: a limit on fields
    // would let an attack hide behind enough harmless ones.
    static constexpr std::size_t kMaxBody = 64 * 1024;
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

// "a=1&b=2" (a query string or a form body) -> decoded name/value pairs
// in `out`; notes oddities in `r`.
inline void parse_form_into(std::string_view raw, std::vector<std::pair<std::string, std::string>>& out,
                            HttpRequest& r) {
    using namespace httpnorm;
    std::size_t start = 0;
    while (start <= raw.size() && !raw.empty()) {
        auto end = raw.find('&', start);
        std::string_view part = raw.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
        if (!part.empty()) {
            auto eq = part.find('=');
            int l1 = 0, l2 = 0;
            std::string name = decode_full(part.substr(0, eq), true, l1, r.bad_encoding, r.overlong_utf8);
            std::string value = eq == std::string_view::npos
                                    ? std::string()
                                    : decode_full(part.substr(eq + 1), true, l2, r.bad_encoding, r.overlong_utf8);
            r.extra_decode_layers = std::max({r.extra_decode_layers, l1 - 1, l2 - 1});
            if (value.find('\0') != std::string::npos || name.find('\0') != std::string::npos) r.null_byte = true;
            if (value.find('\\') != std::string::npos) r.backslash = true;
            out.emplace_back(std::move(name), std::move(value));
        }
        if (end == std::string_view::npos) break;
        start = end + 1;
    }
}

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
    parse_form_into(raw_query, r.args, r);
    return r;
}

// The Cookie header -> r.cookies (decoded).
inline void add_cookies(HttpRequest& r, std::string_view header) {
    using namespace httpnorm;
    std::size_t start = 0;
    while (start < header.size()) {
        auto end = header.find(';', start);
        std::string_view part = header.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
        while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
        if (!part.empty()) {
            auto eq = part.find('=');
            int layers = 0;
            std::string name(part.substr(0, eq));
            std::string value = eq == std::string_view::npos
                                    ? std::string()
                                    : decode_full(part.substr(eq + 1), false, layers, r.bad_encoding, r.overlong_utf8);
            if (value.size() >= 2 && value.front() == '"' && value.back() == '"') value = value.substr(1, value.size() - 2);
            r.cookies.emplace_back(std::move(name), std::move(value));
        }
        if (end == std::string_view::npos) break;
        start = end + 1;
    }
}

// Request headers (name, value) -> r.cookies, r.host, r.headers; the
// User-Agent and Referer go to their own fields if not set yet.
inline void add_headers(HttpRequest& r, const std::vector<std::pair<std::string, std::string>>& hs) {
    for (const auto& [n, v] : hs) {
        std::string name = n;
        for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (name == "cookie") add_cookies(r, v);
        else if (name == "user-agent") { if (r.user_agent.empty()) r.user_agent = v; }
        else if (name == "referer") { if (r.referer.empty()) r.referer = v; }
        else if (name == "host") {
            // "example.com:8080" -> "example.com"; "[2001:db8::1]:443" -> "[2001:db8::1]"
            const auto close = v.find(']');
            const auto colon = v.find(':', close == std::string::npos ? 0 : close);
            r.host = v.substr(0, colon);
            for (auto& c : r.host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        } else {
            r.headers.emplace_back(std::move(name), v);
        }
    }
}

namespace httpbody {

// The strings of a JSON document: object keys into `keys`, string values
// into `values` (named by the key before them). No recursion, so nesting
// depth can't exhaust the stack. Invalid JSON gives whatever strings were
// read before the error.
inline void json_strings(std::string_view s, std::vector<std::string>& keys,
                         std::vector<std::pair<std::string, std::string>>& values) {
    std::string last_key;
    std::size_t i = 0;
    auto read_string = [&](std::string& out) -> bool {  // s[i] == '"'
        i++;
        while (i < s.size()) {
            char c = s[i++];
            if (c == '"') return true;
            if (c != '\\') {
                out += c;
                continue;
            }
            if (i >= s.size()) return false;
            char e = s[i++];
            switch (e) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'u': {
                    if (i + 4 > s.size()) return false;
                    uint32_t cp = 0;
                    for (int k = 0; k < 4; k++) {
                        int h = httpnorm::hexval(s[i + k]);
                        if (h < 0) return false;
                        cp = cp * 16 + static_cast<uint32_t>(h);
                    }
                    i += 4;
                    httpnorm::append_utf8(out, cp);
                    break;
                }
                default: out += e;  // \" \\ \/
            }
        }
        return false;
    };
    while (i < s.size()) {
        if (s[i] != '"') {
            i++;
            continue;
        }
        std::string str;
        if (!read_string(str)) return;
        std::size_t j = i;
        while (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r')) j++;
        if (j < s.size() && s[j] == ':') {
            last_key = str;
            keys.push_back(std::move(str));
        } else {
            values.emplace_back(last_key, std::move(str));
        }
    }
}

// The value of parameter `name` in a header like
// 'multipart/form-data; boundary="x"', or "".
inline std::string header_param(std::string_view h, std::string_view name) {
    std::string lower(h);
    for (auto& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    std::size_t p = 0;
    while ((p = lower.find(name, p)) != std::string::npos) {
        const bool starts = p == 0 || lower[p - 1] == ';' || lower[p - 1] == ' ' || lower[p - 1] == '\t';
        std::size_t eq = p + name.size();
        while (eq < lower.size() && lower[eq] == ' ') eq++;
        if (starts && eq < lower.size() && lower[eq] == '=') {
            std::size_t v = eq + 1;
            while (v < h.size() && h[v] == ' ') v++;
            if (v < h.size() && h[v] == '"') {
                auto close = h.find('"', v + 1);
                return std::string(h.substr(v + 1, close == std::string_view::npos ? std::string_view::npos : close - v - 1));
            }
            auto end = h.find(';', v);
            std::string out(h.substr(v, end == std::string_view::npos ? std::string_view::npos : end - v));
            while (!out.empty() && (out.back() == ' ' || out.back() == '\t')) out.pop_back();
            return out;
        }
        p += name.size();
    }
    return "";
}

// multipart/form-data parts: fields into `fields`, file names into
// `uploads` (a file's content is skipped: anything can be in a file).
inline void multipart(std::string_view body, const std::string& boundary,
                      std::vector<std::pair<std::string, std::string>>& fields, std::vector<std::string>& uploads) {
    if (boundary.empty()) return;
    const std::string delim = "--" + boundary;
    std::size_t p = body.find(delim);
    while (p != std::string_view::npos) {
        p += delim.size();
        if (body.compare(p, 2, "--") == 0) return;  // the closing delimiter
        if (body.compare(p, 2, "\r\n") == 0) p += 2;
        else if (p < body.size() && body[p] == '\n') p += 1;
        const std::size_t head_end = body.find("\r\n\r\n", p);
        if (head_end == std::string_view::npos) return;
        const std::string_view head = body.substr(p, head_end - p);
        const std::size_t data = head_end + 4;
        std::size_t next = body.find(delim, data);
        std::size_t data_end = next == std::string_view::npos ? body.size() : next;
        if (data_end >= data + 2 && body.compare(data_end - 2, 2, "\r\n") == 0) data_end -= 2;
        std::string name, filename;
        bool has_filename = false;
        for (std::size_t ls = 0; ls < head.size();) {
            auto le = head.find("\r\n", ls);
            std::string_view line = head.substr(ls, le == std::string_view::npos ? std::string_view::npos : le - ls);
            std::string lower(line.substr(0, 20));
            for (auto& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (lower.rfind("content-disposition:", 0) == 0) {
                name = header_param(line, "name");
                filename = header_param(line, "filename");
                has_filename = line.find("filename") != std::string_view::npos;
            }
            if (le == std::string_view::npos) break;
            ls = le + 2;
        }
        if (has_filename) uploads.push_back(filename);
        else fields.emplace_back(name, std::string(body.substr(data, data_end > data ? data_end - data : 0)));
        p = next;
    }
}

}  // namespace httpbody

// A request body -> r.body, r.content_type and, by content type, r.body_args
// (form, multipart, JSON strings), r.body_keys (JSON keys) and r.uploads.
// Anything else (XML, text) is checked as r.body itself.
inline void add_body(HttpRequest& r, const std::string& content_type_header, std::string_view body) {
    if (body.size() > HttpRequest::kMaxBody) body = body.substr(0, HttpRequest::kMaxBody);
    r.body.assign(body);
    std::string ct = content_type_header.substr(0, content_type_header.find(';'));
    for (auto& c : ct) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while (!ct.empty() && ct.back() == ' ') ct.pop_back();
    r.content_type = ct;
    const auto first = body.find_first_not_of(" \t\r\n");
    const char lead = first == std::string_view::npos ? '\0' : body[first];
    if (ct == "application/x-www-form-urlencoded") {
        parse_form_into(body, r.body_args, r);
    } else if (ct == "multipart/form-data") {
        httpbody::multipart(body, httpbody::header_param(content_type_header, "boundary"), r.body_args, r.uploads);
    } else if (ct.find("json") != std::string::npos || (ct.empty() && (lead == '{' || lead == '['))) {
        httpbody::json_strings(body, r.body_keys, r.body_args);
    } else if (ct.empty() && lead != '<' && body.find('=') != std::string_view::npos) {
        parse_form_into(body, r.body_args, r);  // no type given, but it reads as a form
    }
}

#endif  // HTTP_REQUEST_H
