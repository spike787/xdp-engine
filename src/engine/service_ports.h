// SPDX-License-Identifier: MIT
// service_ports.h - the ports of the service an alert is about, for
// playbook block steps with `ports: service` (block only what was
// attacked).
//
//   ssh    the Port lines of sshd_config (and sshd_config.d/*.conf), else 22
//   web    tcp/80, tcp/443, udp/443 (HTTP/3); also rule packs' app rules
//   mail   SMTP, submission, POP3 and IMAP, plain and TLS
//   dns    tcp/53, udp/53
//
// Anything else: none, and the step blocks every port instead.
#pragma once

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "scope.h"

namespace svcports {

// Port lines from one sshd config file (Port 22, Port 2222; case-insensitive
// keyword; comments ignored). Match blocks can't change the port.
inline void ssh_ports_from(const std::string& path, std::vector<scope::Port>& out) {
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        const auto hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        std::string key, value;
        std::size_t i = line.find_first_not_of(" \t");
        if (i == std::string::npos) continue;
        std::size_t j = line.find_first_of(" \t=", i);
        if (j == std::string::npos) continue;
        key = line.substr(i, j - i);
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (key == "match") return;  // what follows is conditional
        if (key != "port") continue;
        i = line.find_first_not_of(" \t=", j);
        if (i == std::string::npos) continue;
        value = line.substr(i, line.find_first_of(" \t", i) - i);
        if (auto p = scope::parse_one(value, false)) out.push_back({IPPROTO_TCP, p->first});
    }
}

// sshd's ports: sshd_config.d/*.conf (read first, as sshd does: the first
// value of a keyword wins, but every Port line counts), then sshd_config.
inline std::vector<scope::Port> ssh_ports(const std::string& etc_ssh = "/etc/ssh") {
    std::vector<scope::Port> out;
    std::error_code ec;
    std::vector<std::string> drop_ins;
    for (const auto& e : std::filesystem::directory_iterator(etc_ssh + "/sshd_config.d", ec)) {
        if (e.path().extension() == ".conf") drop_ins.push_back(e.path().string());
    }
    std::sort(drop_ins.begin(), drop_ins.end());
    for (const auto& f : drop_ins) ssh_ports_from(f, out);
    ssh_ports_from(etc_ssh + "/sshd_config", out);
    if (out.empty()) out.push_back({IPPROTO_TCP, 22});
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    if (out.size() > scope::kMaxPorts) out.resize(scope::kMaxPorts);
    return out;
}

inline std::vector<scope::Port> for_service(const std::string& service, const std::string& etc_ssh = "/etc/ssh") {
    const auto t = [](std::uint16_t p) { return scope::Port{IPPROTO_TCP, p}; };
    const auto u = [](std::uint16_t p) { return scope::Port{IPPROTO_UDP, p}; };
    if (service == "ssh") return ssh_ports(etc_ssh);
    if (service == "web" || service == "app") return {t(80), t(443), u(443)};
    if (service == "mail") return {t(25), t(110), t(143), t(465), t(587), t(993), t(995)};
    if (service == "dns") return {t(53), u(53)};
    return {};
}

}  // namespace svcports
