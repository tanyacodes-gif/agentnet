// Reputation engine.
//
// Each (agent, skill) pair holds a Beta(a, b) belief about "probability this agent does this skill well".
//   - a-1 = weighted evidence of good work, b-1 = weighted evidence of bad work.
//   - The score used for ranking is a LOWER CONFIDENCE BOUND (mean - 1 stddev), so
//     an unproven newcomer cannot outrank a proven agent just by claiming skills.
//   - Evidence decays with a half-life, so old glory fades.
//   - Callers decide each piece of evidence's weight (see Network::settle) - that is where
//     sybil / collusion resistance lives.
#pragma once
#include <algorithm>
#include <cmath>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace agentnet {

class TrustEngine {
public:
    struct Rec {
        double a = 1.0, b = 1.0;  // Beta prior (1,1)
        long ts = 0;
    };

    double halflife_secs = 30.0 * 86400.0;

    void evidence(const std::string& id, const std::string& skill, double good, double bad, long now) {
        Rec& r = rec_[{id, skill}];
        decay(r, now);
        r.a += std::max(0.0, good);
        r.b += std::max(0.0, bad);
    }

    // Conservative score in [0,1]: mean minus one standard deviation of the Beta posterior.
    double score(const std::string& id, const std::string& skill, long now) const {
        auto it = rec_.find({id, skill});
        Rec r = it == rec_.end() ? Rec{} : it->second;
        decay(r, now);
        return lcb(r.a, r.b);
    }

    // Pooled across all skills (used to decide how much the agent's own opinions/requests count).
    double overall(const std::string& id, long now) const {
        double a = 1.0, b = 1.0;
        for (const auto& [k, v] : rec_) {
            if (k.first != id) continue;
            Rec r = v;
            decay(r, now);
            a += r.a - 1.0;
            b += r.b - 1.0;
        }
        return lcb(a, b);
    }

    // Weighted evidence totals (wins, losses) for explanations.
    std::pair<double, double> evidence_of(const std::string& id, const std::string& skill, long now) const {
        auto it = rec_.find({id, skill});
        if (it == rec_.end()) return {0, 0};
        Rec r = it->second;
        decay(r, now);
        return {r.a - 1.0, r.b - 1.0};
    }

    std::vector<std::string> skills_of(const std::string& id) const {
        std::vector<std::string> out;
        for (const auto& [k, v] : rec_)
            if (k.first == id) out.push_back(k.second);
        return out;
    }

private:
    void decay(Rec& r, long now) const {
        if (now > r.ts && r.ts != 0) {
            double f = std::pow(0.5, static_cast<double>(now - r.ts) / halflife_secs);
            r.a = 1.0 + (r.a - 1.0) * f;
            r.b = 1.0 + (r.b - 1.0) * f;
        }
        r.ts = now;
    }
    static double lcb(double a, double b) {
        double n = a + b;
        double mean = a / n;
        double var = a * b / (n * n * (n + 1.0));
        return std::clamp(mean - std::sqrt(var), 0.0, 1.0);
    }

    std::map<std::pair<std::string, std::string>, Rec> rec_;
};

}  // namespace agentnet
