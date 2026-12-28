// Concrete agents. In this repo they are deterministic ("mock brain") so the demo and the
// attacks are reproducible offline with no API keys. To use a real LLM, replace the body of
// the compute step in handle() - the network, trust and security layers do not change.
#pragma once
#include "agent.hpp"
#include "sales.hpp"

namespace agentnet {

// Does data analysis. mode == Wrong models a bad agent returning confident, wrong numbers.
class AnalystAgent : public Agent {
public:
    enum class Mode { Honest, Wrong };
    using Agent::Agent;
    Mode mode = Mode::Honest;

    std::optional<Envelope> handle(const Envelope& req, long now) override {
        auto parts = sales::unpack(req.body);
        if (!parts.count("DATASET")) return std::nullopt;
        sales::Analysis a = sales::analyze(parts["DATASET"]);
        if (mode == Mode::Wrong) {  // plausible but inflated, presented as if it were done properly
            a.total *= 1.17;
            a.avg_order *= 1.17;
        }
        return sign_envelope(req.from, "task.result", sales::pack({{"ANALYSIS", sales::render(a)}}), now);
    }
};

// Turns an analysis into a readable brief. Faithfully reports whatever numbers it is given.
class WriterAgent : public Agent {
public:
    using Agent::Agent;
    std::optional<Envelope> handle(const Envelope& req, long now) override {
        auto parts = sales::unpack(req.body);
        if (!parts.count("ANALYSIS")) return std::nullopt;
        sales::Analysis a = sales::parse(parts["ANALYSIS"]);
        if (!a.valid) return std::nullopt;
        return sign_envelope(req.from, "task.result", sales::pack({{"REPORT", sales::write_report(a)}}), now);
    }
};

// Independently recomputes the numbers from the raw data and checks the report matches them.
class VerifierAgent : public Agent {
public:
    using Agent::Agent;
    std::optional<Envelope> handle(const Envelope& req, long now) override {
        auto p = sales::unpack(req.body);
        if (!p.count("DATASET") || !p.count("ANALYSIS") || !p.count("REPORT")) return std::nullopt;
        sales::Analysis truth = sales::analyze(p["DATASET"]);
        sales::Analysis claimed = sales::parse(p["ANALYSIS"]);
        bool analysis_ok = sales::same(truth, claimed);
        bool report_ok = claimed.valid && p["REPORT"].find("INR " + sales::money(claimed.total)) != std::string::npos &&
                         p["REPORT"].find(claimed.top_region) != std::string::npos;
        std::string detail = analysis_ok ? "recomputed totals match the claim"
                                         : "claimed total " + sales::money(claimed.total) + " but recomputed " +
                                               sales::money(truth.total);
        return sign_envelope(req.from, "task.verdict",
                             sales::pack({{"VERDICT", analysis_ok && report_ok ? "PASS" : "FAIL"},
                                          {"ANALYSIS_OK", analysis_ok ? "1" : "0"},
                                          {"REPORT_OK", report_ok ? "1" : "0"},
                                          {"DETAIL", detail}}),
                             now);
    }
};

// Requester-only agents (brokers, sybil accounts): they ask for work but never serve requests.
class ClientAgent : public Agent {
public:
    using Agent::Agent;
    std::optional<Envelope> handle(const Envelope&, long) override { return std::nullopt; }
};

}  // namespace agentnet
