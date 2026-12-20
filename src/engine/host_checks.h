// SPDX-License-Identifier: MIT
// host_checks.h - what the break-in watch (host_watch.h) treats as a sign
// that an attack worked, as plain functions the tests call directly:
//
//   - a shell, network tool or interpreter started by the web server's
//     account under a web server process (a webshell or an injected
//     command running);
//   - a crypto miner starting, under any account;
//   - a script under the web root holding webshell code, or any script in
//     an uploads folder;
//   - a socket of the web server's account listening on a public address
//     (a bind shell), or connected out to an unusual port (a reverse
//     shell, a download);
//   - lines in /proc/net/tcp and tcp6.
#pragma once

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <re2/re2.h>

namespace hostcheck {

// Process names (comm, at most 15 characters) of web servers and the
// application servers behind them.
inline bool is_web_server(std::string_view comm) {
    static const std::set<std::string, std::less<>> exact{"nginx",  "apache2", "httpd",   "lighttpd", "caddy",
                                                          "uwsgi",  "gunicorn", "unicorn", "puma",     "hhvm",
                                                          "lsphp",  "litespeed", "openlitespeed"};
    if (exact.count(comm)) return true;
    // php-fpm, php-fpm8.3, php8.3-fpm, php-cgi, php-cgi8.2
    return comm.rfind("php", 0) == 0 && (comm.find("fpm") != std::string_view::npos ||
                                        comm.find("cgi") != std::string_view::npos);
}

// What a web application has no business starting: shells, network tools,
// interpreters, and the first commands of anyone who just got a shell.
inline bool is_attacker_tool(std::string_view comm) {
    static const std::set<std::string, std::less<>> tools{
        "sh",     "bash",   "dash",    "zsh",      "ksh",     "ash",    "csh",      "tcsh",     "fish",
        "busybox", "nc",    "ncat",    "netcat",   "nc.openbsd", "nc.traditional", "socat", "telnet",
        "curl",   "wget",   "perl",    "ruby",     "lua",     "node",   "id",       "whoami",   "uname",
        "hostname", "ifconfig", "netstat", "ss",   "ps",      "nmap",   "masscan",  "base64"};
    if (tools.count(comm)) return true;
    return comm.rfind("python", 0) == 0;  // python, python3, python3.12
}

// Known miners by name, or a miner's command line.
inline bool is_miner(std::string_view comm, std::string_view cmdline) {
    static const std::set<std::string, std::less<>> names{
        "xmrig", "xmr-stak", "xmr-stak-rx", "minerd", "cpuminer", "cpuminer-multi", "ccminer", "nanominer",
        "t-rex", "lolminer", "phoenixminer", "nbminer", "teamredminer", "srbminer-multi", "kdevtmpfsi", "kinsing"};
    std::string lower(comm);
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (names.count(lower)) return true;
    return cmdline.find("stratum+tcp://") != std::string_view::npos ||
           cmdline.find("stratum+ssl://") != std::string_view::npos ||
           cmdline.find("stratum2+tcp://") != std::string_view::npos ||
           (cmdline.find("--donate-level") != std::string_view::npos && cmdline.find(" -o ") != std::string_view::npos);
}

// One process and its ancestors, nearest first, as /proc tells them.
struct Proc {
    int pid = 0;
    unsigned uid = 0;
    std::string comm, cmdline;
};

// A shell or tool run by a web account (not root) with a web server among
// its first four ancestors. Root's children of a web server (Apache's
// piped logs, an nginx binary upgrade) and an admin's `sudo -u www-data`
// (whose parent is sudo) don't count. Returns the web server's name.
inline std::optional<std::string> web_shell(const Proc& p, const std::vector<Proc>& ancestors,
                                            const std::set<unsigned>& web_uids) {
    if (p.uid == 0 || !web_uids.count(p.uid) || !is_attacker_tool(p.comm)) return std::nullopt;
    for (std::size_t i = 0; i < ancestors.size() && i < 4; i++) {
        if (is_web_server(ancestors[i].comm)) return ancestors[i].comm;
    }
    return std::nullopt;
}

// A program run from memory (fileless): fexecve() of a memfd shows as
// "memfd:NAME", execve("/proc/self/fd/N") as just the number.
inline bool ran_from_memory(std::string_view comm) {
    if (comm.rfind("memfd:", 0) == 0) return true;
    return !comm.empty() && comm.size() <= 4 && comm.find_first_not_of("0123456789") == std::string_view::npos;
}

// Set-user-ID helpers a web account may run as root without that meaning
// anything (PAM's password check, ping on old systems, FUSE mounts).
inline bool harmless_setuid_helper(std::string_view comm) {
    for (const char* h : {"unix_chkpwd", "ping", "ping6", "fusermount", "fusermount3"}) {
        if (comm == h) return true;
    }
    return false;
}

// Kernel module taint letters (/sys/module/NAME/taint) that matter: built
// outside the kernel tree (O), unsigned (E), forced in (F), proprietary (P).
// Returns them as words, "" if none.
inline std::string module_taint(std::string_view taint) {
    std::string out;
    auto add = [&](const char* w) { out += (out.empty() ? "" : ", ") + std::string(w); };
    if (taint.find('O') != std::string_view::npos) add("out of tree");
    if (taint.find('E') != std::string_view::npos) add("unsigned");
    if (taint.find('F') != std::string_view::npos) add("forced");
    if (taint.find('P') != std::string_view::npos) add("proprietary");
    return out;
}

// Script files a web server would run.
inline bool is_script(std::string_view path) {
    const auto dot = path.rfind('.');
    if (dot == std::string_view::npos || path.find('/', dot) != std::string_view::npos) return false;
    std::string ext(path.substr(dot + 1));
    for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    static const std::set<std::string> exts{"php",  "php3", "php4", "php5", "php7", "php8", "phtml", "phar",
                                            "pht",  "phps", "shtml", "jsp",  "jspx", "asp",  "aspx", "cgi"};
    return exts.count(ext) > 0;
}

// A folder for uploads: no script belongs there. `rel` is the path under
// the web root (so a web root under /srv/files doesn't count itself).
inline bool in_upload_folder(std::string_view rel) {
    for (const char* d : {"/uploads/", "/upload/", "/files/", "/images/"}) {
        if (rel.find(d) != std::string_view::npos) return true;
    }
    return false;
}

// A script that does nothing: only PHP tags, comments and blanks
// (plugins put "<?php // Silence is golden." in folders to hide listings).
inline bool does_nothing(std::string_view content) {
    std::size_t i = 0;
    while (i < content.size()) {
        if (std::isspace(static_cast<unsigned char>(content[i]))) {
            i++;
        } else if (content.compare(i, 5, "<?php") == 0) {
            i += 5;
        } else if (content.compare(i, 2, "?>") == 0) {
            i += 2;
        } else if (content.compare(i, 2, "//") == 0 || content[i] == '#') {
            const auto nl = content.find('\n', i);
            i = nl == std::string_view::npos ? content.size() : nl + 1;
        } else if (content.compare(i, 2, "/*") == 0) {
            const auto end = content.find("*/", i + 2);
            if (end == std::string_view::npos) return false;
            i = end + 2;
        } else {
            return false;
        }
    }
    return true;
}

// Code that runs what a request sends, or the names of well-known shells.
// Returns what was found, or "".
inline std::string webshell_code(std::string_view content) {
    struct Marker {
        const char* what;
        const char* re;
    };
    static const Marker markers[] = {
        {"eval of decoded or request data",
         R"((?i)\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|rawurldecode|\$_(?:POST|GET|REQUEST|COOKIE|SERVER)))"},
        {"a command from the request",
         R"((?i)\b(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:@\s*)?\$_(?:GET|POST|REQUEST|COOKIE|SERVER))"},
        {"a function named by the request", R"((?i)\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{0,40}\]\s*\()"},
        {"preg_replace /e", R"((?i)preg_replace\s*\(\s*['"].{0,80}/[a-z]*e[a-z]*['"])"},
        {"create_function from the request", R"((?i)create_function\s*\(.{0,80}\$_(?:GET|POST|REQUEST))"},
        {"a known webshell", R"((?i)c99shell|r57shell|b374k|FilesMan|wso_version|php-reverse-shell|phpspy)"},
        {"a JSP shell", R"(Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter)"},
        {"an ASP shell", R"((?i)eval\s*\(\s*Request(?:\.Item)?\s*[\[(])"},
    };
    static const std::vector<std::unique_ptr<RE2>> compiled = [] {
        std::vector<std::unique_ptr<RE2>> v;
        for (const auto& m : markers) v.push_back(std::make_unique<RE2>(m.re));
        return v;
    }();
    for (std::size_t i = 0; i < compiled.size(); i++) {
        if (RE2::PartialMatch(re2::StringPiece(content.data(), content.size()), *compiled[i])) return markers[i].what;
    }
    return "";
}

// One line of /proc/net/tcp or tcp6.
struct Socket {
    std::string local, remote;  // canonical addresses
    unsigned local_port = 0, remote_port = 0;
    int state = 0;  // 1 established, 10 listen
    unsigned uid = 0;
    unsigned long inode = 0;
};

// "0100007F:0050" (IPv4, each 32-bit word in host order) or the IPv6 form
// with 32 hex digits.
inline bool parse_endpoint(std::string_view s, std::string& addr, unsigned& port) {
    const auto colon = s.find(':');
    if (colon == std::string_view::npos) return false;
    const std::string_view hex = s.substr(0, colon);
    if (hex.size() != 8 && hex.size() != 32) return false;
    unsigned char bytes[16];
    for (std::size_t w = 0; w < hex.size() / 8; w++) {
        uint32_t v = 0;
        for (std::size_t i = 0; i < 8; i++) {
            const char c = hex[w * 8 + i];
            const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10
                        : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) return false;
            v = (v << 4) | static_cast<uint32_t>(d);
        }
        // The kernel prints each 32-bit word as a number in host order.
        std::memcpy(bytes + 4 * w, &v, 4);
    }
    char buf[INET6_ADDRSTRLEN];
    if (hex.size() == 8) {
        if (!inet_ntop(AF_INET, bytes, buf, sizeof buf)) return false;
    } else {
        // An IPv4-mapped address (::ffff:a.b.c.d) is the IPv4 address.
        static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (std::memcmp(bytes, mapped, 12) == 0) {
            if (!inet_ntop(AF_INET, bytes + 12, buf, sizeof buf)) return false;
        } else if (!inet_ntop(AF_INET6, bytes, buf, sizeof buf)) {
            return false;
        }
    }
    addr = buf;
    unsigned p = 0;
    for (char c : s.substr(colon + 1)) {
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10
                    : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (d < 0 || p > 0xFFF) return false;
        p = (p << 4) | static_cast<unsigned>(d);
    }
    port = p;
    return true;
}

inline std::vector<Socket> parse_proc_net(std::string_view text) {
    std::vector<Socket> out;
    std::size_t pos = text.find('\n');  // the header
    while (pos != std::string_view::npos && pos + 1 < text.size()) {
        const std::size_t end = text.find('\n', pos + 1);
        std::string_view line = text.substr(pos + 1, end == std::string_view::npos ? std::string_view::npos
                                                                                   : end - pos - 1);
        pos = end;
        std::vector<std::string_view> f;
        for (std::size_t i = 0; i < line.size();) {
            while (i < line.size() && line[i] == ' ') i++;
            std::size_t j = i;
            while (j < line.size() && line[j] != ' ') j++;
            if (j > i) f.push_back(line.substr(i, j - i));
            i = j;
        }
        // sl local rem st tx:rx tr:when retrnsmt uid timeout inode
        if (f.size() < 10) continue;
        Socket s;
        if (!parse_endpoint(f[1], s.local, s.local_port) || !parse_endpoint(f[2], s.remote, s.remote_port)) continue;
        s.state = static_cast<int>(std::strtol(std::string(f[3]).c_str(), nullptr, 16));
        s.uid = static_cast<unsigned>(std::strtoul(std::string(f[7]).c_str(), nullptr, 10));
        s.inode = std::strtoul(std::string(f[9]).c_str(), nullptr, 10);
        out.push_back(std::move(s));
    }
    return out;
}

// Loopback, private, link-local, CGNAT, unspecified: not "the internet".
inline bool is_local_address(const std::string& a) {
    in_addr v4{};
    if (inet_pton(AF_INET, a.c_str(), &v4) == 1) {
        const uint32_t h = ntohl(v4.s_addr);
        return (h >> 24) == 127 || (h >> 24) == 10 || (h >> 24) == 0 || (h >> 20) == (172u << 4 | 1) ||
               (h >> 16) == (192u << 8 | 168) || (h >> 16) == (169u << 8 | 254) || (h >> 22) == (100u << 2 | 1);
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, a.c_str(), &v6) != 1) return true;
    static const in6_addr any = IN6ADDR_ANY_INIT;
    if (IN6_IS_ADDR_LOOPBACK(&v6) || std::memcmp(&v6, &any, sizeof any) == 0) return true;
    return (v6.s6_addr[0] & 0xfe) == 0xfc || (v6.s6_addr[0] == 0xfe && (v6.s6_addr[1] & 0xc0) == 0x80);
}

// Ports a web application talks to on its own: web APIs, DNS, mail,
// databases and caches, NTP, LDAP.
inline bool usual_outbound_port(unsigned port) {
    static const std::set<unsigned> ports{80,   443,  53,   853,  25,    465,   587,   993,  995, 110, 143,
                                          123,  389,  636,  3306, 5432,  6379,  11211, 9200, 27017, 8080, 8443};
    return ports.count(port) > 0;
}

}  // namespace hostcheck
