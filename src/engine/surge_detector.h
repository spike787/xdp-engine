// SPDX-License-Identifier: MIT
#ifndef SURGE_DETECTOR_H
#define SURGE_DETECTOR_H

// Floods from many (often forged) source addresses: each source sends
// little, so no per-source counter notices, but the total jumps. The XDP
// program counts SYN-only packets and UDP to non-ephemeral ports per CPU
// (struct surge_counter, common.h); the engine reads the totals every
// second and feeds them here.
//
// A second is a surge when its rate is above a floor AND several times the
// usual rate. The first 30 seconds after starting are only learned from.
// "Usual" is a moving average of the seconds that weren't surges, so a busy
// server's normal load raises the bar by itself, and a long flood doesn't
// teach the detector that floods are normal. It may not rise above twice a
// much slower average (half an hour): a flood that ramps up a little each
// second, staying just under the bar, would otherwise carry "usual" up with
// it and never be seen. A day's real rise and fall is slow enough to pass.

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct SurgeConfig {
    double min_pps = 250;   // never a surge below this
    double factor = 4.0;    // ... or below factor x the usual rate
    double alpha = 0.05;    // how fast "usual" follows quiet seconds
    int warmup_seconds = 30; // only learn for this long after starting
    double long_alpha = 1.0 / 1800;  // the slow average: about half an hour
    double max_over_long = 2.0;      // "usual" stays within this times the slow average
};

class SurgeDetector {
public:
    explicit SurgeDetector(SurgeConfig cfg = {}) : cfg_(cfg) {}

    // `pps` for the last second. Returns the "usual" rate it was compared
    // with when this second is a surge, nothing otherwise.
    std::optional<double> update(double pps) {
        if (seen_ < cfg_.warmup_seconds) {
            // Starting up: learn what this server's traffic looks like
            // first, so a busy one isn't one long "surge". (If the engine
            // starts in the middle of a flood, "usual" starts high and comes
            // down as quiet seconds arrive.)
            // The median, so one odd second doesn't set the bar.
            seen_++;
            warm_.push_back(pps);
            std::vector<double> v = warm_;
            std::nth_element(v.begin(), v.begin() + v.size() / 2, v.end());
            usual_ = v[v.size() / 2];
            long_ = usual_;
            if (seen_ == cfg_.warmup_seconds) warm_.clear();
            return std::nullopt;
        }
        const double bar = std::max(cfg_.min_pps, cfg_.factor * usual_);
        if (pps > bar) return usual_;
        long_ = (1 - cfg_.long_alpha) * long_ + cfg_.long_alpha * pps;
        usual_ = (1 - cfg_.alpha) * usual_ + cfg_.alpha * pps;
        usual_ = std::min(usual_, std::max(cfg_.max_over_long * long_, cfg_.min_pps / cfg_.factor));
        return std::nullopt;
    }

    double usual() const { return usual_; }

private:
    SurgeConfig cfg_;
    double usual_ = 0;
    double long_ = 0;
    int seen_ = 0;
    std::vector<double> warm_;
};

#endif  // SURGE_DETECTOR_H
