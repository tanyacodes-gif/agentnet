// Wire-level data types: profiles, certificates, signed envelopes, receipts, reviews.
// Everything that is signed is turned into a canonical string with length-prefixed fields,
// so no choice of field contents can make two different messages produce the same bytes.
#pragma once
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "crypto.hpp"

namespace agentnet {

inline std::string field(const std::string& s) { return std::to_string(s.size()) + ":" + s; }
inline std::string num(double v) {
    char b[64];
    std::snprintf(b, sizeof(b), "%.3f", v);
    return b;
}

// A real-world organisation / person that owns agents. Owners sign agent certificates.
struct Owner {
    std::string name;
    crypto::KeyPair keys;
    static Owner make(const std::string& n) { return {n, crypto::from_seed("owner:" + n)}; }
};

// What an agent can do (self-declared skills), who owns it, and what it is allowed to do.
struct Profile {
    std::string name;
    std::string agent_pub;
    std::string owner_name;
    std::string owner_pub;
    std::map<std::string, double> skills;  // self-declared proficiency 0..1 (NOT trusted)
    std::set<std::string> permissions;     // e.g. "read:dataset", "spend:money"

    std::string canonical() const {
        std::string s = "PROFILE/1|" + field(name) + field(agent_pub) + field(owner_name) + field(owner_pub);
        for (const auto& [k, v] : skills) s += "S" + field(k) + field(num(v));
        for (const auto& p : permissions) s += "P" + field(p);
        return s;
    }
};

// Owner vouches for the profile; agent signs it too (proves it holds the key).
struct Certificate {
    Profile profile;
    std::string owner_sig;
    std::string agent_sig;
};

struct Envelope {
    std::string from, to, type, body, nonce, sig;
    long ts = 0;

    std::string signing_string() const {
        return "ENVELOPE/1|" + field(from) + field(to) + field(type) + field(std::to_string(ts)) + field(nonce) +
               field(crypto::sha256_hex(body));
    }
};

// Issued only by the network when a task really completed. Reviews must point at one.
struct Receipt {
    struct Result {
        std::string agent;
        std::string skill;
        bool passed = false;
    };
    std::string task_id;
    std::string requester;  // "human:<name>" or an agent id
    std::vector<Result> results;
    long ts = 0;
    std::string sig;  // network signature

    std::string canonical() const {
        std::string s = "RECEIPT/1|" + field(task_id) + field(requester);
        for (const auto& r : results) s += "R" + field(r.agent) + field(r.skill) + (r.passed ? "1" : "0");
        s += field(std::to_string(ts));
        return s;
    }
};

// A signed peer rating about another participant of a completed task.
struct Review {
    std::string receipt_id;
    std::string reviewer, subject;  // agent ids
    double rating = 0;              // 0..1
    long ts = 0;
    std::string sig;

    std::string canonical() const {
        return "REVIEW/1|" + field(receipt_id) + field(reviewer) + field(subject) + field(num(rating)) +
               field(std::to_string(ts));
    }
};

struct Verdict {
    bool ok = false;
    std::string reason;
};

}  // namespace agentnet
