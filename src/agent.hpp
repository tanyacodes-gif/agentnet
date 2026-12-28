// Base class for every agent on the network. An agent owns a private key; nothing it says
// is believed unless it is signed with that key.
#pragma once
#include <optional>

#include "protocol.hpp"

namespace agentnet {

class Agent {
public:
    Agent(const std::string& name, const Owner& owner, std::map<std::string, double> skills,
          std::set<std::string> permissions)
        // Seed is bound to the owner's public key, so an impostor using the same names gets a different key.
        : keys_(crypto::from_seed("agent:" + owner.keys.pub_hex + "/" + name)) {
        profile_.name = name;
        profile_.agent_pub = keys_.pub_hex;
        profile_.owner_name = owner.name;
        profile_.owner_pub = owner.keys.pub_hex;
        profile_.skills = std::move(skills);
        profile_.permissions = std::move(permissions);
    }
    virtual ~Agent() = default;

    const Profile& profile() const { return profile_; }
    const std::string& id() const { return profile_.agent_pub; }
    const std::string& name() const { return profile_.name; }

    // Owner vouches for this agent's profile, and the agent countersigns it.
    Certificate certificate(const Owner& owner) const {
        Certificate c;
        c.profile = profile_;
        c.owner_sig = crypto::sign(owner.keys.priv_hex, profile_.canonical());
        c.agent_sig = sign_bytes(profile_.canonical());
        return c;
    }

    // Used by the registry's proof-of-possession challenge (and by attack scripts to forge things).
    std::string sign_bytes(const std::string& m) const { return crypto::sign(keys_.priv_hex, m); }

    Envelope sign_envelope(const std::string& to, const std::string& type, const std::string& body, long ts) {
        Envelope e;
        e.from = id();
        e.to = to;
        e.type = type;
        e.body = body;
        e.ts = ts;
        e.nonce = crypto::sha256_hex(id() + "#" + std::to_string(++counter_)).substr(0, 16);
        e.sig = sign_bytes(e.signing_string());
        return e;
    }

    Review sign_review(const std::string& receipt_id, const std::string& subject, double rating, long ts) const {
        Review r;
        r.receipt_id = receipt_id;
        r.reviewer = id();
        r.subject = subject;
        r.rating = rating;
        r.ts = ts;
        r.sig = sign_bytes(r.canonical());
        return r;
    }

    // Handle an incoming (already authenticated) request; return a signed reply or nothing.
    virtual std::optional<Envelope> handle(const Envelope& req, long now) = 0;

protected:
    crypto::KeyPair keys_;
    Profile profile_;
    unsigned counter_ = 0;
};

}  // namespace agentnet
