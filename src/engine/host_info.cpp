// SPDX-License-Identifier: MIT
#include "host_info.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <utmpx.h>

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

#include "addr_prefix.h"
#include "ban_guard.h"
#include "engine_log.h"

std::string ip_to_string(std::uint32_t ip_net) {
    char buf[INET_ADDRSTRLEN]{};
    in_addr addr{.s_addr = ip_net};
    inet_ntop(AF_INET, &addr, buf, sizeof buf);
    return buf;
}

void add_iface_ips(std::vector<std::string>& allow, const std::string& ifname) {
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) {
        // Silent failure here means the engine's own interface IP never gets
        // auto-allowlisted, which can look like an unexplained self-lockout
        // later - worth a log line even though getifaddrs rarely fails.
        log_warn("getifaddrs() failed: " + std::string(std::strerror(errno)) +
                 " - this interface's own IP will not be auto-allowlisted");
        return;
    }
    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr || std::string(ifa->ifa_name) != ifname) continue;
        char buf[INET6_ADDRSTRLEN]{};
        if (ifa->ifa_addr->sa_family == AF_INET) {
            auto* sa = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
            inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof buf);
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            auto* sa = reinterpret_cast<struct sockaddr_in6*>(ifa->ifa_addr);
            inet_ntop(AF_INET6, &sa->sin6_addr, buf, sizeof buf);
        } else {
            continue;
        }
        allow.emplace_back(buf);
    }
    freeifaddrs(ifaddr);
}

void add_gateway_ips(std::vector<std::string>& allow) {
    std::ifstream in("/proc/net/route");
    std::string line;
    std::getline(in, line);
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string iface, dest, gw;
        if (iss >> iface >> dest >> gw) {
            if (dest == "00000000") {
                unsigned int gw_ip;
                if (std::sscanf(gw.c_str(), "%X", &gw_ip) == 1 && gw_ip != 0) {
                    allow.push_back(ip_to_string(gw_ip));
                }
            }
        }
    }
    // dest dest_len src src_len next_hop metric refcnt use flags iface,
    // addresses as 32 hex digits.
    std::ifstream in6("/proc/net/ipv6_route");
    while (std::getline(in6, line)) {
        std::istringstream iss(line);
        std::string dest, dlen, src, slen, hop;
        if (!(iss >> dest >> dlen >> src >> slen >> hop)) continue;
        if (dlen != "00" || hop.size() != 32 || hop == std::string(32, '0')) continue;
        in6_addr a{};
        for (int i = 0; i < 16; ++i) a.s6_addr[i] = static_cast<std::uint8_t>(std::stoi(hop.substr(i * 2, 2), nullptr, 16));
        char buf[INET6_ADDRSTRLEN]{};
        inet_ntop(AF_INET6, &a, buf, sizeof buf);
        allow.emplace_back(buf);
    }
}

std::vector<std::string> discover_never_block() {
    std::vector<std::string> out;
    // systemd-resolved points /etc/resolv.conf at its 127.0.0.53 stub;
    // the real upstream resolvers are in its own resolv.conf.
    for (const char* path : {"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"}) {
        std::ifstream resolv(path);
        for (auto& ip : parse_resolv_conf_nameservers(resolv)) out.push_back(ip);
    }
    // Remote hosts of logged-in sessions (usually the operator starting the
    // engine over SSH). utmp only lists sessions that passed authentication,
    // unlike /proc/net/tcp, which would also hand an attacker
    // mid-brute-force a free pass.
    setutxent();
    while (struct utmpx* u = getutxent()) {
        if (u->ut_type != USER_PROCESS) continue;
        const auto* w = u->ut_addr_v6;
        if (!w[0] && !w[1] && !w[2] && !w[3]) continue;
        char buf[INET6_ADDRSTRLEN]{};
        // IPv4 sessions keep the address in the first word only.
        if (!w[1] && !w[2] && !w[3]) inet_ntop(AF_INET, w, buf, sizeof buf);
        else inet_ntop(AF_INET6, w, buf, sizeof buf);
        out.emplace_back(buf);
    }
    endutxent();
    for (const char* var : {"SSH_CONNECTION", "SSH_CLIENT"}) {
        if (auto ip = parse_ssh_connection_env(std::getenv(var))) out.push_back(*ip);
    }
    return out;
}

void dedupe_addresses(std::vector<std::string>& v) {
    std::unordered_set<std::string> seen;
    std::vector<std::string> out;
    for (auto& a : v) {
        std::string c = addrpfx::canonical(a).value_or(a);
        if (seen.insert(c).second) out.push_back(c);
    }
    v = std::move(out);
}

bool check_process(const std::string& name) {
    DIR* dir = opendir("/proc");
    if (!dir) {
        log_warn("opendir(/proc) failed: " + std::string(std::strerror(errno)));
        return false;
    }
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_type == DT_DIR && std::isdigit(static_cast<unsigned char>(ent->d_name[0]))) {
            std::string comm_path = std::string("/proc/") + ent->d_name + "/comm";
            std::ifstream comm_file(comm_path);
            if (comm_file.is_open()) {
                std::string comm;
                if (std::getline(comm_file, comm) && comm == name) {
                    closedir(dir);
                    return true;
                }
            }
        }
    }
    closedir(dir);
    return false;
}

bool dir_writable_by(const std::string& path, const privdrop::Target& t) {
    std::filesystem::path dir = std::filesystem::path(path).parent_path();
    if (dir.empty()) dir = ".";
    struct stat st{};
    if (stat(dir.c_str(), &st) != 0) return false;
    if (st.st_uid == t.uid) return st.st_mode & S_IWUSR;
    bool in_group = st.st_gid == t.gid;
    for (gid_t g : t.groups) in_group = in_group || g == st.st_gid;
    if (in_group) return st.st_mode & S_IWGRP;
    return st.st_mode & S_IWOTH;
}
