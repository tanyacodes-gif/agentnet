#include "network.hpp"

#include <algorithm>
#include <cmath>

namespace agentnet {

Network::Network(Config cfg) : cfg_(cfg), net_keys_(crypto::from_seed("network-authority")) {
    log("network", "GENESIS", "network started", "chain root");
}

// ------------------------------------------------------------------ registry

Verdict Network::register_agent(const Certificate& c, Agent* impl, bool hidden) {
    const Profile& p = c.profile;
    auto reject = [&](const std::string& why) {
        log("registry", "REGISTER_REJECT", "'" + p.name + "' (" + crypto::fp(p.agent_pub) + ") by " + p.owner_name, why);
        // Failed registrations are attributable to the registrant's real identity.
        if (impl && agents_.count(impl->id()) && impl->id() != p.agent_pub)
            conduct_strike(impl->id(), 2.0, "attempted fraudulent registration: " + why);
        return Verdict{false, why};
    };
    if (!crypto::verify(p.owner_pub, p.canonical(), c.owner_sig)) return reject("owner signature invalid");
    if (!crypto::verify(p.agent_pub, p.canonical(), c.agent_sig)) return reject("agent signature invalid");
    // Proof of possession: the registrant must sign a fresh challenge with the private key behind the profile.
    std::string challenge = crypto::sha256_hex("challenge|" + std::to_string(++challenge_ctr_) + "|" + p.agent_pub);
    if (!impl || !crypto::verify(p.agent_pub, challenge, impl->sign_bytes(challenge)))
        return reject("proof-of-possession failed: registrant cannot sign with the claimed key");
    auto ob = owner_keys_.find(p.owner_name);
    if (ob != owner_keys_.end() && ob->second != p.owner_pub)
        return reject("owner name '" + p.owner_name + "' is already bound to a different key");
    if (agents_.count(p.agent_pub)) return reject("agent id already registered");
    for (const auto& [id, e] : agents_)
        if (e.cert.profile.name == p.name) return reject("agent name '" + p.name + "' already taken");

    owner_keys_[p.owner_name] = p.owner_pub;
    Entry e;
    e.cert = c;
    e.impl = impl;
    e.hidden = hidden;
    agents_[p.agent_pub] = e;
    if (!hidden)
        log("registry", "REGISTER", "'" + p.name + "' (" + crypto::fp(p.agent_pub) + ") owned by " + p.owner_name,
            "owner + agent signatures valid, key possession proven");
    return {true, "registered"};
}

const Network::Entry* Network::find(const std::string& id) const {
    auto it = agents_.find(id);
    return it == agents_.end() ? nullptr : &it->second;
}
const Network::Entry* Network::find_by_name(const std::string& name) const {
    for (const auto& [id, e] : agents_)
        if (e.cert.profile.name == name) return &e;
    return nullptr;
}
std::vector<const Network::Entry*> Network::directory(bool include_hidden) const {
    std::vector<const Entry*> out;
    for (const auto& [id, e] : agents_)
        if (include_hidden || !e.hidden) out.push_back(&e);
    std::sort(out.begin(), out.end(),
              [](const Entry* a, const Entry* b) { return a->cert.profile.name < b->cert.profile.name; });
    return out;
}
std::string Network::label(const std::string& id) const {
    if (auto* e = find(id)) return e->cert.profile.name;
    if (is_human(id)) return id;
    return id.size() > 8 ? "?" + crypto::fp(id) : id;
}
std::string Network::owner_of(const std::string& id) const {
    if (auto* e = find(id)) return e->cert.profile.owner_name;
    return "";
}

// ------------------------------------------------------------------ messaging

Verdict Network::verify_envelope(const Envelope& e) {
    auto it = agents_.find(e.from);
    if (it == agents_.end()) return {false, "unknown sender (not in registry)"};
    if (halted_) return {false, "network halted by human operator"};
    if (it->second.stopped) return {false, "sender stopped by human operator"};
    if (!crypto::verify(e.from, e.signing_string(), e.sig))
        return {false, "signature invalid: sender is not who it claims, or the message was altered"};
    if (std::labs(now_ - e.ts) > cfg_.max_skew_secs) return {false, "timestamp outside freshness window (stale or replayed)"};
    if (!seen_nonces_.insert(e.from + "/" + e.nonce).second) return {false, "replay detected: nonce already used"};
    return {true, "authentic, fresh, first use"};
}

Network::SendResult Network::send(const Envelope& e) {
    std::string who = label(e.from) + " -> " + label(e.to) + " [" + e.type + "]";
    Verdict v = verify_envelope(e);
    if (!v.ok) {
        log("network", "REJECT", who + " sig " + crypto::fp(e.sig), v.reason);
        return {v, std::nullopt};
    }
    auto rit = agents_.find(e.to);
    if (rit == agents_.end()) {
        log("network", "REJECT", who, "unknown recipient");
        return {{false, "unknown recipient"}, std::nullopt};
    }
    if (rit->second.stopped || halted_) {
        log("network", "REJECT", who, "recipient stopped by human operator");
        return {{false, "recipient stopped by human operator"}, std::nullopt};
    }
    log(label(e.from), "DELIVER", who + " sig " + crypto::fp(e.sig), v.reason);
    auto reply = rit->second.impl->handle(e, now_);
    if (reply) {
        Verdict rv = verify_envelope(*reply);
        if (!rv.ok) {
            log("network", "REJECT", label(e.to) + " reply dropped", rv.reason);
            return {{false, "reply rejected: " + rv.reason}, std::nullopt};
        }
        log(label(reply->from), "DELIVER", label(reply->from) + " -> " + label(reply->to) + " [" + reply->type +
                                                 "] sig " + crypto::fp(reply->sig),
            rv.reason);
    }
    return {{true, "delivered"}, reply};
}

Verdict Network::authorize(const std::string& agent_id, const std::string& action) {
    auto* e = find(agent_id);
    if (!e) return {false, "unknown agent"};
    bool ok = e->cert.profile.permissions.count(action) > 0;
    log(label(agent_id), ok ? "ALLOW" : "DENY", "action '" + action + "'",
        ok ? "listed in owner-signed permissions" : "not in owner-signed permissions");
    return {ok, ok ? "permitted" : "not permitted by the owner-signed profile"};
}

// ------------------------------------------------------------------ discovery

std::vector<Candidate> Network::discover(const std::string& skill, const std::set<std::string>& exclude,
                                         double min_trust) const {
    std::vector<Candidate> out;
    for (const auto& [id, e] : agents_) {
        if (e.hidden || exclude.count(id)) continue;
        auto sk = e.cert.profile.skills.find(skill);
        if (sk == e.cert.profile.skills.end()) continue;
        Candidate c;
        c.id = id;
        c.name = e.cert.profile.name;
        c.declared = sk->second;
        c.trust = trust_.score(id, skill, now_);
        std::tie(c.wins, c.losses) = trust_.evidence_of(id, skill, now_);
        // Self-declared skill is only a 10% tie-breaker; 90% is earned, verified reputation.
        c.score = 0.9 * c.trust + 0.1 * c.declared;
        if (e.stopped || halted_) { c.eligible = false; c.note = "stopped by human operator"; }
        else if (e.quarantined) { c.eligible = false; c.note = "quarantined: " + e.q_reason; }
        else if (c.trust < min_trust) { c.eligible = false; c.note = "below trust floor"; }
        else if (c.wins < 0.5) c.note = "unproven in this skill (claims don't count)";
        out.push_back(c);
    }
    std::sort(out.begin(), out.end(), [](const Candidate& a, const Candidate& b) {
        if (a.eligible != b.eligible) return a.eligible;
        return a.score > b.score;
    });
    return out;
}

// ------------------------------------------------------------------ receipts, evidence, reviews

Receipt Network::open_receipt(const std::string& requester, std::vector<Receipt::Result> results) {
    Receipt r;
    r.task_id = "task-" + std::to_string(++task_ctr_);
    r.requester = requester;
    r.results = std::move(results);
    r.ts = now_;
    r.sig = crypto::sign(net_keys_.priv_hex, r.canonical());
    ledger_[r.task_id] = r;
    return r;
}

double Network::credibility(const std::string& id) const {
    if (is_human(id)) return 1.0;
    // A fresh account (score ~0.21) counts for ~0; an agent with a solid record counts fully.
    return std::clamp((trust_.overall(id, now_) - 0.20) / 0.60, 0.0, 1.0);
}

std::vector<EvidenceLine> Network::settle(const Receipt& r, const std::set<std::string>& severe) {
    std::vector<EvidenceLine> out;
    bool human = is_human(r.requester);
    for (const auto& res : r.results) {
        if (!find(res.agent)) continue;
        EvidenceLine L;
        L.agent = res.agent;
        L.skill = res.skill;
        L.passed = res.passed;
        L.before = trust_.score(res.agent, res.skill, now_);
        double w = human ? 1.0 : credibility(r.requester);
        if (!human) {
            if (owner_of(r.requester) == owner_of(res.agent)) {
                w = 0;
                L.note = "same owner: self-dealing, ignored";
            } else {
                int n = pair_evidence_[{r.requester, res.agent}]++;
                w /= (1.0 + 0.5 * n);  // repeated dealings between the same two parties count less each time
                if (n > 0) L.note = "repeat pair #" + std::to_string(n + 1) + ", discounted";
            }
            counterparties_[r.requester].insert(res.agent);
            counterparties_[res.agent].insert(r.requester);
        }
        if (res.passed) trust_.evidence(res.agent, res.skill, w, 0, now_);
        else trust_.evidence(res.agent, res.skill, 0, w * cfg_.fail_mult, now_);
        if (!res.passed && severe.count(res.agent) && w >= 0.5)
            quarantine(res.agent, "verified bad work on " + r.task_id);
        L.weight = w;
        L.after = trust_.score(res.agent, res.skill, now_);
        log("trust", "EVIDENCE",
            label(res.agent) + "/" + res.skill + (res.passed ? " PASS" : " FAIL") + " in " + r.task_id +
                " (requester " + label(r.requester) + ")",
            "weight " + num(w) + " x requester credibility; score " + num(L.before) + " -> " + num(L.after) +
                (L.note.empty() ? "" : "; " + L.note));
        out.push_back(L);
    }
    return out;
}

ReviewResult Network::submit_review(const Review& rv, const Receipt* rc) {
    auto reject = [&](const std::string& why) {
        log("network", "REVIEW_REJECT", label(rv.reviewer) + " -> " + label(rv.subject), why);
        return ReviewResult{{false, why}, 0.0};
    };
    if (!find(rv.reviewer)) return reject("unknown reviewer");
    if (!crypto::verify(rv.reviewer, rv.canonical(), rv.sig)) return reject("review signature invalid");
    if (!rc) return reject("no receipt attached: a review must point to a task that really completed");
    if (!crypto::verify(net_keys_.pub_hex, rc->canonical(), rc->sig))
        return reject("receipt not signed by the network (forged)");
    auto lit = ledger_.find(rc->task_id);
    if (lit == ledger_.end() || lit->second.sig != rc->sig) return reject("receipt is not in the network ledger");
    if (rv.receipt_id != rc->task_id) return reject("review does not match the receipt");
    std::set<std::string> part;
    part.insert(rc->requester);
    for (const auto& x : rc->results) part.insert(x.agent);
    if (rv.reviewer == rv.subject || !part.count(rv.reviewer) || !part.count(rv.subject))
        return reject("reviewer and subject must both have taken part in that task");
    std::string skill;
    for (const auto& x : rc->results)
        if (x.agent == rv.subject) skill = x.skill;
    if (skill.empty()) return reject("subject did no work in that task");
    if (!review_done_.insert({rv.reviewer, rv.receipt_id}).second) return reject("duplicate review for this task");

    double w = cfg_.review_weight * credibility(rv.reviewer);
    std::string note;
    if (owner_of(rv.reviewer) == owner_of(rv.subject)) {
        w = 0;
        note = "; same owner";
    }
    int n = pair_reviews_[{rv.reviewer, rv.subject}]++;
    w /= (1.0 + n);
    double r = std::clamp(rv.rating, 0.0, 1.0);
    double before = trust_.score(rv.subject, skill, now_);
    trust_.evidence(rv.subject, skill, w * r, w * (1.0 - r), now_);
    log(label(rv.reviewer), "REVIEW",
        "rates " + label(rv.subject) + " " + num(r) + " on " + rc->task_id,
        "weight " + num(w) + " = 0.25 x reviewer credibility " + num(credibility(rv.reviewer)) + " / (1+" +
            std::to_string(n) + " earlier from this reviewer); score " + num(before) + " -> " +
            num(trust_.score(rv.subject, skill, now_)) + note);
    return {{true, "accepted"}, w};
}

std::vector<RingFinding> Network::detect_rings() {
    std::vector<RingFinding> found;
    for (const auto& [subject, e] : agents_) {
        if (flagged_rings_.count(subject)) continue;
        RingFinding f;
        f.subject = subject;
        for (const auto& [rid, cps] : counterparties_) {
            if (rid == subject || !find(rid)) continue;
            // "isolated": an account whose ONLY counterparty is the subject, and which has no standing of its own.
            if (cps.size() == 1 && cps.count(subject) && credibility(rid) < 0.5) f.members.push_back(rid);
        }
        if (static_cast<int>(f.members.size()) >= cfg_.ring_min_members) {
            flagged_rings_.insert(subject);
            log("collusion-detector", "RING_FLAG",
                std::to_string(f.members.size()) + " low-standing accounts deal only with " + label(subject),
                "pattern of a review/task farm; subject quarantined pending human review");
            quarantine(subject, "suspected review ring");
            found.push_back(f);
        }
    }
    return found;
}

void Network::conduct_strike(const std::string& id, double weight, const std::string& why) {
    double before = trust_.overall(id, now_);
    trust_.evidence(id, "conduct", 0, weight, now_);
    log("trust", "CONDUCT_STRIKE", label(id) + ": " + why,
        "overall trust " + num(before) + " -> " + num(trust_.overall(id, now_)));
}

// ------------------------------------------------------------------ human control

void Network::stop(const std::string& id, const std::string& by, const std::string& why) {
    auto it = agents_.find(id);
    if (it == agents_.end()) return;
    it->second.stopped = true;
    log(by, "STOP", "agent " + label(id) + " stopped", why);
}
void Network::resume(const std::string& id, const std::string& by) {
    auto it = agents_.find(id);
    if (it == agents_.end()) return;
    it->second.stopped = false;
    log(by, "RESUME", "agent " + label(id) + " resumed", "operator decision");
}
void Network::stop_all(const std::string& by, const std::string& why) {
    halted_ = true;
    log(by, "STOP_ALL", "entire network halted", why);
}
void Network::resume_all(const std::string& by) {
    halted_ = false;
    log(by, "RESUME_ALL", "network resumed", "operator decision");
}
bool Network::is_stopped(const std::string& id) const {
    auto* e = find(id);
    return halted_ || (e && e->stopped);
}
bool Network::is_quarantined(const std::string& id) const {
    auto* e = find(id);
    return e && e->quarantined;
}
void Network::quarantine(const std::string& id, const std::string& why) {
    auto it = agents_.find(id);
    if (it == agents_.end() || it->second.quarantined) return;
    it->second.quarantined = true;
    it->second.q_reason = why;
    log("network", "QUARANTINE", label(id) + " removed from discovery", why);
}
void Network::release(const std::string& id, const std::string& by) {
    auto it = agents_.find(id);
    if (it == agents_.end()) return;
    it->second.quarantined = false;
    it->second.q_reason.clear();
    log(by, "RELEASE", label(id) + " released from quarantine", "operator decision");
}

}  // namespace agentnet
