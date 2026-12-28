#include "world.hpp"

#include "ui.hpp"
#include "workflow.hpp"

namespace agentnet {

std::unique_ptr<World> make_world(bool narrate) {
    auto w = std::make_unique<World>();
    w->net.register_human("human:audit");  // the operator's own audit identity (canaries, spot checks)
    Verdict v;
    w->atlas = w->add<AnalystAgent>("Lumen Labs", "Atlas", {{"data-analysis", 0.95}, {"report-writing", 0.90}},
                                    {"read:dataset", "send:message"}, &v);
    if (narrate) ui::ok("registered Atlas      owner Lumen Labs     " + v.reason);
    w->quill = w->add<WriterAgent>("Parchment Co", "Quill", {{"report-writing", 0.92}},
                                   {"read:analysis", "send:message"}, &v);
    if (narrate) ui::ok("registered Quill      owner Parchment Co   " + v.reason);
    w->sentinel = w->add<VerifierAgent>("Auditors Guild", "Sentinel", {{"verification", 0.95}},
                                        {"read:dataset", "read:analysis", "send:message"}, &v);
    if (narrate) ui::ok("registered Sentinel   owner Auditors Guild " + v.reason);
    w->nova = w->add<AnalystAgent>("NovaWorks", "Nova", {{"data-analysis", 0.99}}, {"read:dataset"}, &v);
    if (narrate) ui::ok("registered Nova       owner NovaWorks      " + v.reason);
    w->broker = w->add<ClientAgent>("AgentNet Operator", "Broker", {}, {"send:message"}, nullptr, true);
    w->shadow = w->add<ClientAgent>("Meridian Retail", "ClientCorp-7", {}, {"send:message"}, nullptr, true);
    return w;
}

bool audit_truth(const std::string& dataset, const std::string& analysis, const std::string& report,
                 bool* analysis_ok, bool* report_ok) {
    sales::Analysis truth = sales::analyze(dataset), claimed = sales::parse(analysis);
    bool a = sales::same(truth, claimed);
    bool r = claimed.valid && report.find("INR " + sales::money(claimed.total)) != std::string::npos &&
             report.find(claimed.top_region) != std::string::npos;
    if (analysis_ok) *analysis_ok = a;
    if (report_ok) *report_ok = r;
    return a && r;
}

void warm_up(World& w, int rounds, bool narrate) {
    for (int i = 0; i < rounds; ++i) {
        RunOptions o;
        o.pin_analyst = w.atlas;
        o.pin_writer = w.quill;
        o.pin_verifier = w.sentinel;
        RunResult r = run_team_task(w, o);
        if (narrate) ui::out(ui::dim("     onboarding task " + std::to_string(i + 1) + "/" + std::to_string(rounds) +
                                     (r.delivered ? "  verified PASS" : "  FAILED")));
        ui::beat(250);
    }
}

}  // namespace agentnet
