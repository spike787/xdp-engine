// SPDX-License-Identifier: MIT
// asn_db.h - which network (autonomous system, "AS") an address belongs
// to, from IPtoASN's table (iptoasn.com, public domain):
//
//   range_start <TAB> range_end <TAB> AS number <TAB> country <TAB> description
//
// gzipped or not, IPv4 and IPv6 in one file. Kept in memory as sorted
// ranges (about 10 MB for the whole internet) and looked up by binary
// search. AS 0 ("Not routed") counts as unknown.
#pragma once

#include <arpa/inet.h>
#include <zlib.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

class AsnDb {
public:
    struct Provider {
        std::uint32_t asn = 0;
        std::string name, country;
        // "AS14061 DIGITALOCEAN-ASN (US)"
        std::string label() const {
            return "AS" + std::to_string(asn) + (name.empty() ? "" : " " + name) +
                   (country.empty() || country == "None" ? "" : " (" + country + ")");
        }
    };

    // Reads the table; false with `error` set if nothing usable was in it.
    bool load(const std::string& path, std::string& error) {
        gzFile f = gzopen(path.c_str(), "rb");
        if (!f) {
            error = "cannot open " + path;
            return false;
        }
        gzbuffer(f, 1 << 16);
        std::vector<char> buf(4096);
        std::size_t bad = 0, lines = 0;
        while (gzgets(f, buf.data(), static_cast<int>(buf.size()))) {
            lines++;
            if (!add_line(buf.data())) bad++;
        }
        int err = 0;
        const char* msg = gzerror(f, &err);
        const bool broken = err != Z_OK && err != Z_STREAM_END;
        const std::string why = broken && msg ? msg : "";
        gzclose(f);
        if (broken) {
            error = path + ": " + why;
            return false;
        }
        if (v4_.empty() && v6_.empty()) {
            error = path + ": no ranges in " + std::to_string(lines) + " line(s)";
            return false;
        }
        std::sort(v4_.begin(), v4_.end(), [](const R4& a, const R4& b) { return a.start < b.start; });
        std::sort(v6_.begin(), v6_.end(), [](const R6& a, const R6& b) { return a.start < b.start; });
        bad_ = bad;
        return true;
    }

    // The provider an address (text) belongs to, or nullopt.
    std::optional<Provider> lookup(const std::string& addr) const {
        const std::uint32_t asn = asn_of(addr);
        if (!asn) return std::nullopt;
        auto it = names_.find(asn);
        if (it == names_.end()) return Provider{asn, "", ""};
        return Provider{asn, it->second.first, it->second.second};
    }

    // Just the number, 0 if unknown (the rule engine's group_by: asn). A
    // range ("2001:db8:1:2::/64", how rules see IPv6 sources) is looked up
    // by its first address.
    std::uint32_t asn_of(const std::string& text) const {
        const std::string addr = text.substr(0, text.find('/'));
        in_addr a4{};
        if (inet_pton(AF_INET, addr.c_str(), &a4) == 1) {
            const std::uint32_t x = ntohl(a4.s_addr);
            auto it = std::upper_bound(v4_.begin(), v4_.end(), x, [](std::uint32_t v, const R4& r) { return v < r.start; });
            if (it == v4_.begin()) return 0;
            --it;
            return x <= it->end ? it->asn : 0;
        }
        in6_addr a6{};
        if (inet_pton(AF_INET6, addr.c_str(), &a6) == 1) {
            if (IN6_IS_ADDR_V4MAPPED(&a6)) {
                char v4[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, a6.s6_addr + 12, v4, sizeof v4);
                return asn_of(v4);
            }
            const U128 x = to128(a6);
            auto it = std::upper_bound(v6_.begin(), v6_.end(), x, [](const U128& v, const R6& r) { return v < r.start; });
            if (it == v6_.begin()) return 0;
            --it;
            return x <= it->end ? it->asn : 0;
        }
        return 0;
    }

    std::size_t ranges() const { return v4_.size() + v6_.size(); }
    std::size_t ranges4() const { return v4_.size(); }
    std::size_t ranges6() const { return v6_.size(); }
    std::size_t providers() const { return names_.size(); }
    std::size_t bad_lines() const { return bad_; }

private:
    using U128 = unsigned __int128;
    struct R4 {
        std::uint32_t start, end, asn;
    };
    struct R6 {
        U128 start, end;
        std::uint32_t asn;
    };

    static U128 to128(const in6_addr& a) {
        U128 v = 0;
        for (int i = 0; i < 16; i++) v = (v << 8) | a.s6_addr[i];
        return v;
    }

    bool add_line(char* line) {
        std::size_t n = std::strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        char* field[5] = {};
        int nf = 0;
        char* p = line;
        while (nf < 5) {
            field[nf++] = p;
            char* tab = std::strchr(p, '\t');
            if (!tab) break;
            *tab = '\0';
            p = tab + 1;
        }
        if (nf < 3) return false;
        char* endp = nullptr;
        const unsigned long asn = std::strtoul(field[2], &endp, 10);
        if (endp == field[2] || *endp || asn > 0xFFFFFFFFul) return false;
        if (asn == 0) return true;  // "Not routed": a valid line, no provider
        in_addr s4{}, e4{};
        in6_addr s6{}, e6{};
        if (inet_pton(AF_INET, field[0], &s4) == 1 && inet_pton(AF_INET, field[1], &e4) == 1) {
            const std::uint32_t s = ntohl(s4.s_addr), e = ntohl(e4.s_addr);
            if (e < s) return false;
            v4_.push_back({s, e, static_cast<std::uint32_t>(asn)});
        } else if (inet_pton(AF_INET6, field[0], &s6) == 1 && inet_pton(AF_INET6, field[1], &e6) == 1) {
            // IPv4 written the IPv6 way (::ffff:1.2.3.0) is IPv4.
            if (IN6_IS_ADDR_V4MAPPED(&s6) && IN6_IS_ADDR_V4MAPPED(&e6)) {
                std::uint32_t s = 0, e = 0;
                std::memcpy(&s, s6.s6_addr + 12, 4);
                std::memcpy(&e, e6.s6_addr + 12, 4);
                s = ntohl(s);
                e = ntohl(e);
                if (e < s) return false;
                v4_.push_back({s, e, static_cast<std::uint32_t>(asn)});
                name(asn, field, nf);
                return true;
            }
            const U128 s = to128(s6), e = to128(e6);
            if (e < s) return false;
            v6_.push_back({s, e, static_cast<std::uint32_t>(asn)});
        } else {
            return false;
        }
        name(asn, field, nf);
        return true;
    }

    void name(unsigned long asn, char* const* field, int nf) {
        auto& nm = names_[static_cast<std::uint32_t>(asn)];
        if (nm.first.empty() && nf >= 5) {
            nm.first = std::string(field[4]).substr(0, 60);
            nm.second = std::string(field[3]).substr(0, 8);
        }
    }

    std::vector<R4> v4_;
    std::vector<R6> v6_;
    std::unordered_map<std::uint32_t, std::pair<std::string, std::string>> names_;
    std::size_t bad_ = 0;
};
