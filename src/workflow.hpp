// The teamwork pipeline (Analyst -> Writer -> Verifier), canary audits, and shared display helpers.
#pragma once
#include <set>
#include <string>
#include <vector>

#include "world.hpp"

namespace agentnet {

struct RunOptions {
    Agent* pin_analyst = nullptr;  // force a specific agent (used only for onboarding history)
    Agent* pin_writer = nullptr;
    Agent* pin_verifier = nullptr;
    std::set<std::string> exclude;  // agent ids that must not be used
    bool verbose = false;
    bool peer_reviews = false;
};

// What the dashboard needs to show how a task was staffed and how messages flowed.
struct DiscoveryView {
    std::string skill;
    std::string chosen;  // agent name, empty if nobody eligible
    std::vector<Candidate> candidates;
};
struct MsgView {
    std::string from, to, type, sig, reason;
    bool ok = false;
};

struct RunResult {
    bool started = false;     // all three roles found and every message delivered
    bool delivered = false;   // verifier said PASS
    bool analysis_ok = false, report_ok = false;
    std::string analyst, writer, verifier;  // agent ids
    std::string report, detail, dataset, task_id, error;
    std::vector<EvidenceLine> evidence;
    std::string verdict;  // "PASS" / "FAIL" / "" if the task never reached verification
    std::vector<DiscoveryView> discovery;
    std::vector<MsgView> messages;
};

RunResult run_team_task(World& w, const RunOptions& opt);

// The network quietly sends a known-answer task (from an ordinary-looking customer) to an agent.
// Agents cannot tell a canary from real work, so lazy or dishonest behaviour shows up.
bool run_canary(World& w, Agent* target, bool verbose, std::string* detail = nullptr);

void print_candidates(const Network& net, const std::string& skill, const std::vector<Candidate>& c,
                      const std::string& chosen_id = "");
void print_trust_board(const World& w);
std::string status_of(const Network& net, const Network::Entry& e);

}  // namespace agentnet
