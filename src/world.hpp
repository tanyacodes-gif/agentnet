// A ready-made network populated with owners and agents, shared by the demo, the attacks and the tests.
#pragma once
#include <memory>

#include "agents.hpp"
#include "network.hpp"

namespace agentnet {

struct World {
    Network net;
    std::vector<std::unique_ptr<Owner>> owners;
    std::vector<std::unique_ptr<Agent>> agents;
    std::string human = "human:priya";  // the person who requests tasks and supervises

    AnalystAgent* atlas = nullptr;      // analyst, owner Lumen Labs
    WriterAgent* quill = nullptr;       // writer, owner Parchment Co
    VerifierAgent* sentinel = nullptr;  // verifier, owner Auditors Guild
    AnalystAgent* nova = nullptr;       // newcomer analyst with big claims, no record
    ClientAgent* broker = nullptr;      // infrastructure: submits tasks on a human's behalf
    ClientAgent* shadow = nullptr;      // looks like an ordinary customer; sends canary tasks
    unsigned data_seed = 100;

    explicit World(Config cfg = {}) : net(cfg) { net.register_human(human); }

    Owner& owner(const std::string& name) {
        for (auto& o : owners)
            if (o->name == name) return *o;
        owners.push_back(std::make_unique<Owner>(Owner::make(name)));
        return *owners.back();
    }

    // Create an agent under an owner and register it; the registration verdict is returned via `out`.
    template <class T>
    T* add(const std::string& owner_name, const std::string& name, std::map<std::string, double> skills,
           std::set<std::string> perms, Verdict* out = nullptr, bool hidden = false) {
        Owner& o = owner(owner_name);
        auto a = std::make_unique<T>(name, o, std::move(skills), std::move(perms));
        T* raw = a.get();
        agents.push_back(std::move(a));
        Verdict v = net.register_agent(raw->certificate(o), raw, hidden);
        if (out) *out = v;
        return raw;
    }
};

// Builds the standard cast: Atlas, Quill, Sentinel, Nova (+ hidden broker and shadow client).
std::unique_ptr<World> make_world(bool narrate);

// Gives the three proven agents a track record through the real pipeline (human-requested tasks).
void warm_up(World& w, int rounds, bool narrate);

// Network-side ground truth for a dataset/analysis/report (used for audits and canaries).
bool audit_truth(const std::string& dataset, const std::string& analysis, const std::string& report,
                 bool* analysis_ok = nullptr, bool* report_ok = nullptr);

}  // namespace agentnet
