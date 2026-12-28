// The network: registry, authenticated messaging, discovery, task receipts, reviews,
// reputation settlement, collusion detection and human control. All decisions are logged.
#pragma once
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "agent.hpp"
#include "audit.hpp"
#include "trust.hpp"

namespace agentnet {

struct Config {
    long max_skew_secs = 300;       // accepted clock difference on message timestamps
    double fail_mult = 4.0;         // bad work hurts this many times more than good work helps
    double review_weight = 0.25;    // a peer review counts at most this much of an outcome
    double quarantine_below = 0.30; // discovery floor after bad work
    int ring_min_members = 3;       // isolated accounts needed to call something a ring
};

struct Candidate {
    std::string id, name;
    double score = 0, trust = 0, declared = 0;
    double wins = 0, losses = 0;
    bool eligible = true;
    std::string note;  // explanation / reason for exclusion
};

struct EvidenceLine {
    std::string agent, skill;
    bool passed = false;
    double weight = 0, before = 0, after = 0;
    std::string note;
};

struct ReviewResult {
    Verdict v;
    double weight = 0;
};

struct RingFinding {
    std::string subject;
    std::vector<std::string> members;
};

class Network {
public:
    struct Entry {
        Certificate cert;
        Agent* impl = nullptr;
        bool hidden = false;  // infrastructure / canary accounts are not listed in the public directory
        bool stopped = false;
        bool quarantined = false;
        std::string q_reason;
    };

    explicit Network(Config cfg = {});

    // ---- time (simulated, so demos and tests are deterministic)
    long now() const { return now_; }
    void tick(long secs = 1) { now_ += secs; }

    // ---- identity & registry
    Verdict register_agent(const Certificate& cert, Agent* impl, bool hidden = false);
    void register_human(const std::string& id) { humans_.insert(id); }
    bool is_human(const std::string& id) const { return humans_.count(id) > 0; }
    const Entry* find(const std::string& id) const;
    const Entry* find_by_name(const std::string& name) const;
    std::vector<const Entry*> directory(bool include_hidden = false) const;
    std::string label(const std::string& id) const;  // friendly name for logs

    // ---- authenticated messaging
    struct SendResult {
        Verdict v;
        std::optional<Envelope> reply;
    };
    Verdict verify_envelope(const Envelope& e);  // signature, freshness, replay, human stop
    SendResult send(const Envelope& e);
    Verdict authorize(const std::string& agent_id, const std::string& action);  // permission check

    // ---- discovery
    std::vector<Candidate> discover(const std::string& skill, const std::set<std::string>& exclude = {},
                                    double min_trust = 0.0) const;

    // ---- tasks, evidence, reviews
    Receipt open_receipt(const std::string& requester, std::vector<Receipt::Result> results);
    std::vector<EvidenceLine> settle(const Receipt& r, const std::set<std::string>& severe = {});
    ReviewResult submit_review(const Review& rv, const Receipt* attached);
    std::vector<RingFinding> detect_rings();
    void conduct_strike(const std::string& agent_id, double weight, const std::string& why);

    // ---- trust views
    double credibility(const std::string& id) const;  // how much this party's testimony counts, 0..1
    double trust(const std::string& id, const std::string& skill) const { return trust_.score(id, skill, now_); }
    double trust_overall(const std::string& id) const { return trust_.overall(id, now_); }
    const TrustEngine& engine() const { return trust_; }

    // ---- human control
    void stop(const std::string& id, const std::string& by, const std::string& why);
    void resume(const std::string& id, const std::string& by);
    void stop_all(const std::string& by, const std::string& why);
    void resume_all(const std::string& by);
    bool is_stopped(const std::string& id) const;
    bool is_quarantined(const std::string& id) const;
    void quarantine(const std::string& id, const std::string& why);
    void release(const std::string& id, const std::string& by);

    AuditLog& audit() { return audit_; }
    const AuditLog& audit() const { return audit_; }
    const Config& config() const { return cfg_; }
    const std::string& network_pub() const { return net_keys_.pub_hex; }

private:
    void log(const std::string& actor, const std::string& action, const std::string& detail,
             const std::string& why = "") {
        audit_.append(now_, actor, action, detail, why);
    }
    std::string owner_of(const std::string& id) const;

    Config cfg_;
    long now_ = 1'000'000;
    crypto::KeyPair net_keys_;
    TrustEngine trust_;
    AuditLog audit_;

    std::map<std::string, Entry> agents_;
    std::map<std::string, std::string> owner_keys_;  // owner name -> pub key it is bound to
    std::set<std::string> humans_;
    std::set<std::string> seen_nonces_;
    std::map<std::string, Receipt> ledger_;
    std::map<std::pair<std::string, std::string>, int> pair_evidence_, pair_reviews_;
    std::set<std::pair<std::string, std::string>> review_done_;
    std::map<std::string, std::set<std::string>> counterparties_;
    std::set<std::string> flagged_rings_;
    bool halted_ = false;
    int challenge_ctr_ = 0, task_ctr_ = 0;
};

}  // namespace agentnet
