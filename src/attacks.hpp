// The three required attacks. Each one builds its own bad agent(s), runs against a live network,
// and returns a structured report: what was tried, how the network responded, what happened to
// the bad agent's reputation, and where the defence is NOT airtight.
#pragma once
#include <string>
#include <vector>

#include "workflow.hpp"

namespace agentnet {

struct AttackReport {
    std::string name;
    std::string bad_agent;
    // each row: {what the bad agent tried, how the network responded, outcome}
    std::vector<std::vector<std::string>> rows;
    double bad_before = 0, bad_after = 0;  // bad agent's reputation (skill or overall, see rep_label)
    std::string rep_label;
    std::vector<std::string> honest_limits;
    bool attacker_gained = false;  // did the attack achieve its goal?
    std::string summary;
    std::string verdict;  // one-line honest result, coloured for the terminal
    std::vector<RunResult> runs;  // team-task runs that happened during the attack (for the dashboard)
};

AttackReport attack_impersonation(World& w, bool verbose);
AttackReport attack_fake_reviews(World& w, bool verbose);
AttackReport attack_bad_work(World& w, bool verbose);

void print_attack_report(const AttackReport& r);

}  // namespace agentnet
