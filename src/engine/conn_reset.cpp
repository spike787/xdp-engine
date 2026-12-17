// SPDX-License-Identifier: MIT
#include "conn_reset.h"

#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <vector>

#include "addr_prefix.h"
#include "capdrop.h"
#include "logger.h"
#include "syscall_filter.h"

namespace connreset {
namespace {

// TCP states (include/net/tcp_states.h) worth aborting: everything but
// LISTEN, TIME_WAIT and CLOSE, which have no live peer.
constexpr unsigned kEstablished = 1, kSynSent = 2, kSynRecv = 3, kFinWait1 = 4, kFinWait2 = 5, kCloseWait = 8,
                   kLastAck = 9, kClosing = 11, kNewSynRecv = 12;
constexpr std::uint32_t kStates = (1u << kEstablished) | (1u << kSynSent) | (1u << kSynRecv) | (1u << kFinWait1) |
                                  (1u << kFinWait2) | (1u << kCloseWait) | (1u << kLastAck) | (1u << kClosing) |
                                  (1u << kNewSynRecv);

struct Request {
    nlmsghdr nlh;
    inet_diag_req_v2 r;
};

struct Found {
    std::uint8_t family;
    inet_diag_sockid id;
};

bool in_prefix(const lpm_key& key, std::uint8_t family, const __be32 dst[4]) {
    addr16 a{}, k{};
    if (family == AF_INET) {
        a.w[2] = htonl(0x0000ffff);  // ::ffff:a.b.c.d, as lpm_key holds IPv4
        a.w[3] = dst[0];
    } else {
        std::memcpy(a.w, dst, 16);
    }
    std::memcpy(k.w, key.addr, 16);
    addrpfx::mask(a, key.prefixlen);
    addrpfx::mask(k, key.prefixlen);
    return std::memcmp(a.w, k.w, 16) == 0;
}

// Every TCP socket of `family` whose peer is in `key`. -errno on failure.
int dump(int fd, std::uint8_t family, const lpm_key& key, std::uint32_t seq, std::vector<Found>& out) {
    Request req{};
    req.nlh.nlmsg_len = sizeof req;
    req.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = seq;
    req.r.sdiag_family = family;
    req.r.sdiag_protocol = IPPROTO_TCP;
    req.r.idiag_states = kStates;
    if (send(fd, &req, sizeof req, 0) < 0) return -errno;
    alignas(nlmsghdr) char buf[32768];
    for (;;) {
        const ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        int len = static_cast<int>(n);
        for (auto* h = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_seq != seq) continue;
            if (h->nlmsg_type == NLMSG_DONE) return 0;
            if (h->nlmsg_type == NLMSG_ERROR) {
                const auto* e = static_cast<const nlmsgerr*>(NLMSG_DATA(h));
                return e->error;
            }
            const auto* m = static_cast<const inet_diag_msg*>(NLMSG_DATA(h));
            if (in_prefix(key, m->idiag_family, m->id.idiag_dst)) out.push_back({m->idiag_family, m->id});
        }
    }
}

// Aborts one socket. 0, or -errno (-ENOENT: it closed meanwhile).
int destroy(int fd, const Found& s, std::uint32_t seq) {
    Request req{};
    req.nlh.nlmsg_len = sizeof req;
    req.nlh.nlmsg_type = SOCK_DESTROY;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nlh.nlmsg_seq = seq;
    req.r.sdiag_family = s.family;
    req.r.sdiag_protocol = IPPROTO_TCP;
    req.r.idiag_states = kStates;
    req.r.id = s.id;
    if (send(fd, &req, sizeof req, 0) < 0) return -errno;
    alignas(nlmsghdr) char buf[4096];
    for (;;) {
        const ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        int len = static_cast<int>(n);
        for (auto* h = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_seq == seq && h->nlmsg_type == NLMSG_ERROR) {
                return static_cast<const nlmsgerr*>(NLMSG_DATA(h))->error;
            }
        }
    }
}

// It also ends when the engine's end of `fd` closes (recv returns 0), which
// happens however the engine stops.
[[noreturn]] void helper_main(int fd, pid_t parent, const std::optional<privdrop::Target>& target) {
    for (int sig : {SIGHUP, SIGINT, SIGTERM}) signal(sig, SIG_DFL);
    prctl(PR_SET_NAME, "engine-reset");
    if (target) {
        if (auto e = privdrop::drop_to(*target, {CAP_NET_ADMIN}); !e.empty()) {
            xlog::warn("BLOCK", "connection reset helper could not switch user (" + e +
                                    "): blocked addresses' open connections will not be reset");
            _exit(1);
        }
    } else {
        capdrop::drop_bounding_except({CAP_NET_ADMIN});
        capdrop::drop_capabilities_to({CAP_NET_ADMIN});
    }
    // Set after the switch of user, which clears it.
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent) _exit(0);
    syscall_filter::install();
    bool warned = false;
    for (;;) {
        lpm_key key{};
        const ssize_t n = recv(fd, &key, sizeof key, 0);
        if (n == 0) _exit(0);  // the engine closed its end
        if (n < 0) {
            if (errno == EINTR) continue;
            _exit(0);
        }
        if (n != sizeof key || key.prefixlen > 128) continue;
        const Result r = reset_connections(key);
        const std::string who = addrpfx::format(key);
        if (r.error != 0) {
            if (!warned) {
                xlog::warn("BLOCK", "cannot reset open connections (" + std::string(std::strerror(r.error)) +
                                        (r.error == EOPNOTSUPP ? ": the kernel lacks CONFIG_INET_DIAG_DESTROY" : "") +
                                        "); blocked addresses' existing connections stall until they time out");
                warned = true;
            }
            continue;
        }
        if (r.reset > 0 || r.failed > 0) {
            xlog::info("BLOCK", "reset " + std::to_string(r.reset) + " open connection(s) with " + who +
                                    (r.failed ? " (" + std::to_string(r.failed) + " could not be reset)" : ""),
                       {{"ip", who}, {"reset", std::to_string(r.reset)}});
        }
    }
}

}  // namespace

Result reset_connections(const lpm_key& key) {
    Result res;
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) {
        res.error = errno;
        return res;
    }
    std::uint32_t seq = 1;
    std::vector<Found> found;
    for (std::uint8_t family : {std::uint8_t{AF_INET}, std::uint8_t{AF_INET6}}) {
        if (const int e = dump(fd, family, key, seq++, found); e < 0 && !(family == AF_INET6 && e == -ENOENT)) {
            res.error = -e;
            close(fd);
            return res;
        }
    }
    for (const auto& s : found) {
        const int e = destroy(fd, s, seq++);
        if (e == 0) res.reset++;
        else if (e == -ENOENT) continue;  // closed meanwhile
        else if (e == -EOPNOTSUPP || e == -EPERM) {
            res.error = -e;
            break;
        } else {
            res.failed++;
        }
    }
    close(fd);
    return res;
}

std::unique_ptr<Helper> Helper::start(const std::optional<privdrop::Target>& target, std::string& err) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
        err = std::strerror(errno);
        return nullptr;
    }
    const pid_t parent = getpid();
    const pid_t pid = fork();
    if (pid < 0) {
        err = std::strerror(errno);
        close(sv[0]);
        close(sv[1]);
        return nullptr;
    }
    if (pid == 0) {
        close(sv[0]);
        helper_main(sv[1], parent, target);
    }
    close(sv[1]);
    return std::unique_ptr<Helper>(new Helper(sv[0], pid));
}

Helper::~Helper() {
    close(fd_);
    waitpid(pid_, nullptr, 0);
}

bool Helper::reset(const lpm_key& key) {
    return send(fd_, &key, sizeof key, MSG_DONTWAIT | MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof key);
}

}  // namespace connreset
