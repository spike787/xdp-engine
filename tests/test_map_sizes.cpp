// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include "map_sizes.h"

TEST(MapSizes, FollowTheMachinesMemory) {
    const std::uint64_t gib = 1ull << 30;
    EXPECT_EQ(map_sizes::entries_for_ram(64 * gib), 262144u);
    EXPECT_EQ(map_sizes::entries_for_ram(16 * gib), 262144u);  // about 98 MB
    EXPECT_EQ(map_sizes::entries_for_ram(4 * gib), 65536u);
    EXPECT_EQ(map_sizes::entries_for_ram(2 * gib), 32768u);
    EXPECT_EQ(map_sizes::entries_for_ram(512ull << 20), 16384u);  // never below the floor
    EXPECT_EQ(map_sizes::entries_for_ram(0), 16384u);
    // The chosen size stays within 1% of memory wherever the floor allows.
    for (std::uint64_t ram : {2 * gib, 3 * gib, 8 * gib, 12 * gib}) {
        EXPECT_LE(map_sizes::entries_for_ram(ram) * map_sizes::kBytesPerEntry, ram / 100) << ram;
    }
}

TEST(MapSizes, OptionIsChecked) {
    EXPECT_EQ(map_sizes::parse_entries("65536"), 65536u);
    EXPECT_EQ(map_sizes::parse_entries("1024"), 1024u);
    EXPECT_EQ(map_sizes::parse_entries("4194304"), 4194304u);
    for (const char* bad : {"", "1023", "4194305", "-5", "64k", "99999999999", "1e5"}) {
        EXPECT_FALSE(map_sizes::parse_entries(bad).has_value()) << bad;
    }
    EXPECT_EQ(map_sizes::icmp_entries(262144), 65536u);
    EXPECT_EQ(map_sizes::icmp_entries(16384), 4096u);
}
