// Append-only, hash-chained audit log. Every entry commits to the previous one,
// so editing or deleting any past entry is detectable with verify().
#pragma once
#include <string>
#include <vector>

#include "crypto.hpp"
#include "protocol.hpp"

namespace agentnet {

struct AuditEntry {
    size_t seq = 0;
    long ts = 0;
    std::string actor;   // who did it
    std::string action;  // short code, e.g. DELIVER, REJECT, STOP
    std::string detail;  // what happened
    std::string why;     // the reason / decision basis
    std::string prev, hash;
};

class AuditLog {
public:
    const AuditEntry& append(long ts, const std::string& actor, const std::string& action, const std::string& detail,
                             const std::string& why = "") {
        AuditEntry e;
        e.seq = entries_.size();
        e.ts = ts;
        e.actor = actor;
        e.action = action;
        e.detail = detail;
        e.why = why;
        e.prev = entries_.empty() ? std::string(64, '0') : entries_.back().hash;
        e.hash = compute(e);
        entries_.push_back(e);
        return entries_.back();
    }

    // Returns -1 if the chain is intact, otherwise the index of the first broken entry.
    long verify() const {
        std::string prev(64, '0');
        for (size_t i = 0; i < entries_.size(); ++i) {
            const auto& e = entries_[i];
            if (e.prev != prev || e.hash != compute(e)) return static_cast<long>(i);
            prev = e.hash;
        }
        return -1;
    }

    const std::vector<AuditEntry>& entries() const { return entries_; }
    // For the tamper-evidence demo/tests only: lets a caller edit history in place.
    std::vector<AuditEntry>& unsafe_entries() { return entries_; }

private:
    static std::string compute(const AuditEntry& e) {
        return crypto::sha256_hex(field(e.prev) + field(std::to_string(e.seq)) + field(std::to_string(e.ts)) +
                                  field(e.actor) + field(e.action) + field(e.detail) + field(e.why));
    }
    std::vector<AuditEntry> entries_;
};

}  // namespace agentnet
