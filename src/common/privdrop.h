// privdrop.h - switch a root-started daemon to an unprivileged service user.
//
// capdrop.h already sheds every capability a binary doesn't need once its
// privileged setup is done. That leaves the process as uid 0 with no
// capabilities, which still owns every root-owned file on the system:
// ordinary permission checks let it rewrite /etc or /opt as the file owner.
// This header finishes the job: after setup, move to a dedicated user
// (`xdp-engine` in the shipped systemd units) so a bug in log parsing or
// HTTP handling can only touch what that user can.
//
// Order matters:
//   1. drop the bounding set (needs CAP_SETPCAP, so while still root),
//   2. keep permitted capabilities across the uid change (PR_SET_KEEPCAPS),
//   3. supplementary groups, then gid, then uid - all three of real,
//      effective and saved, so nothing can switch back,
//   4. shrink capabilities to exactly `keep` (the uid change cleared the
//      effective set; this restores just those),
//   5. PR_SET_NO_NEW_PRIVS, so no later execve can gain anything through a
//      setuid binary or file capabilities.
// Each step is checked; on any failure the caller should exit rather than
// carry on half-dropped.
#pragma once

#include <grp.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <optional>
#include <string>
#include <algorithm>
#include <vector>

#include "capdrop.h"

namespace privdrop {

struct Target {
    std::string name;
    uid_t uid = 0;
    gid_t gid = 0;
    std::vector<gid_t> groups;  // supplementary, from /etc/group
};

// Looks up `user` and its group memberships. nullopt (with `err` set) if
// the user doesn't exist or is root - dropping "to root" would be a
// configuration mistake, not a no-op worth allowing silently.
inline std::optional<Target> lookup(const std::string& user, std::string& err) {
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd* res = nullptr;
    int rc = getpwnam_r(user.c_str(), &pw, buf.data(), buf.size(), &res);
    if (rc != 0 || !res) {
        err = "no such user '" + user + "'" + (rc ? std::string(": ") + std::strerror(rc) : "");
        return std::nullopt;
    }
    if (pw.pw_uid == 0) {
        err = "user '" + user + "' is root; pick an unprivileged service user";
        return std::nullopt;
    }
    Target t;
    t.name = user;
    t.uid = pw.pw_uid;
    t.gid = pw.pw_gid;
    int n = 64;
    std::vector<gid_t> groups(n);
    if (getgrouplist(user.c_str(), pw.pw_gid, groups.data(), &n) == -1) {
        groups.resize(n);
        getgrouplist(user.c_str(), pw.pw_gid, groups.data(), &n);
    }
    groups.resize(n > 0 ? n : 0);
    t.groups = std::move(groups);
    return t;
}

// gid of a group by name, or nullopt if it doesn't exist.
inline std::optional<gid_t> group_id(const std::string& name) {
    std::vector<char> buf(16384);
    struct group gr{};
    struct group* res = nullptr;
    if (getgrnam_r(name.c_str(), &gr, buf.data(), buf.size(), &res) != 0 || !res) return std::nullopt;
    return gr.gr_gid;
}

// Hands `path` (and, for a directory, everything under it) to the target
// user, so state written by an earlier root run stays usable. Missing paths
// are skipped. Returns the first error, if any.
inline std::string chown_tree(const std::string& path, const Target& t) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(path, ec)) return "";
    auto one = [&](const fs::path& p) -> std::string {
        if (lchown(p.c_str(), t.uid, t.gid) != 0) return p.string() + ": " + std::strerror(errno);
        return "";
    };
    if (auto e = one(path); !e.empty()) return e;
    if (fs::is_directory(path, ec)) {
        for (auto it = fs::recursive_directory_iterator(path, ec); !ec && it != fs::recursive_directory_iterator();
             it.increment(ec)) {
            if (auto e = one(it->path()); !e.empty()) return e;
        }
    }
    return "";
}

// Switches to `t`, keeping only the capabilities in `keep`. Returns "" on
// success or a description of the step that failed.
inline std::string drop_to(const Target& t, std::initializer_list<int> keep, const char* log_prefix = nullptr) {
    if (geteuid() != 0) {
        if (geteuid() == t.uid) return "";  // already running as the service user
        return "not running as root, cannot switch to user '" + t.name + "'";
    }
    capdrop::drop_bounding_except(keep);
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) return std::string("PR_SET_KEEPCAPS: ") + std::strerror(errno);
    if (setgroups(t.groups.size(), t.groups.data()) != 0) return std::string("setgroups: ") + std::strerror(errno);
    if (setresgid(t.gid, t.gid, t.gid) != 0) return std::string("setresgid: ") + std::strerror(errno);
    if (setresuid(t.uid, t.uid, t.uid) != 0) return std::string("setresuid: ") + std::strerror(errno);
    prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0);

    uid_t ru, eu, su;
    gid_t rg, eg, sg;
    if (getresuid(&ru, &eu, &su) != 0 || ru != t.uid || eu != t.uid || su != t.uid) return "uid did not change";
    if (getresgid(&rg, &eg, &sg) != 0 || rg != t.gid || eg != t.gid || sg != t.gid) return "gid did not change";

    if (!capdrop::drop_capabilities_to(keep, nullptr)) return std::string("capset: ") + std::strerror(errno);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return std::string("PR_SET_NO_NEW_PRIVS: ") + std::strerror(errno);
    // The point of all this: there must be no way back.
    if (setuid(0) == 0 || seteuid(0) == 0) return "could switch back to root after dropping";

    if (log_prefix) {
        std::fprintf(stderr, "%s running as user %s (uid %u), capabilities: %s\n", log_prefix, t.name.c_str(),
                     static_cast<unsigned>(t.uid), capdrop::mask_to_names(capdrop::current_effective_caps()).c_str());
    }
    return "";
}

// Whether this process is in any of these groups (by name).
inline bool in_any_group(std::initializer_list<const char*> names) {
    std::vector<gid_t> gids(static_cast<std::size_t>(std::max(getgroups(0, nullptr), 0)) + 1);
    const int n = getgroups(static_cast<int>(gids.size()), gids.data());
    if (n < 0) return false;
    gids.resize(static_cast<std::size_t>(n));
    gids.push_back(getegid());
    for (const char* name : names) {
        auto g = group_id(name);
        if (g && std::find(gids.begin(), gids.end(), *g) != gids.end()) return true;
    }
    return false;
}

}  // namespace privdrop
