#include "workflow.hpp"

#include "ui.hpp"

namespace agentnet {
namespace {

// Pick the best eligible candidate for a skill (or the pinned agent). An agent that already has another
// role in this task is shown in the table but cannot be picked twice.
Agent* choose(World& w, const std::string& skill, Agent* pinned, const std::set<std::string>& busy, bool verbose,
              RunResult& R) {
    std::set<std::string> infra{w.broker->id(), w.shadow->id()};
    auto c = w.net.discover(skill, infra);
    std::string chosen;
    if (pinned) chosen = pinned->id();
    else
        for (const auto& x : c)
            if (x.eligible && !busy.count(x.id)) { chosen = x.id; break; }
    for (auto& x : c)
        if (busy.count(x.id)) x.note += (x.note.empty() ? "" : "; ") + std::string("already has another role in this task");
    R.discovery.push_back({skill, chosen.empty() ? "" : w.net.label(chosen), c});
    if (verbose) print_candidates(w.net, skill, c, chosen);
    return chosen.empty() ? nullptr : w.net.find(chosen)->impl;
}

// Send an envelope; narrate it when verbose.
Network::SendResult relay(World& w, Agent& from, Agent& to, const std::string& type, const std::string& body,
                          bool verbose, RunResult& R) {
    w.net.tick(3);
    Envelope e = from.sign_envelope(to.id(), type, body, w.net.now());
    auto r = w.net.send(e);
    R.messages.push_back({from.name(), to.name(), type, crypto::fp(e.sig), r.v.reason, r.v.ok});
    if (r.reply) R.messages.push_back({to.name(), from.name(), r.reply->type, crypto::fp(r.reply->sig), "authentic", true});
    if (verbose) {
        std::string arrow = from.name() + "  --" + type + "-->  " + to.name();
        ui::out("     " + ui::cyan(arrow) + ui::dim("   sig " + crypto::fp(e.sig)) + "  " +
                (r.v.ok ? ui::green("accepted") : ui::red("REJECTED: " + r.v.reason)));
        if (r.reply)
            ui::out("     " + ui::cyan(to.name() + "  --" + r.reply->type + "-->  " + from.name()) +
                    ui::dim("   sig " + crypto::fp(r.reply->sig)) + "  " + ui::green("accepted"));
        ui::beat(450);
    }
    return r;
}

}  // namespace

std::string status_of(const Network& net, const Network::Entry& e) {
    if (net.is_stopped(e.cert.profile.agent_pub)) return ui::red("STOPPED");
    if (e.quarantined) return ui::red("QUARANTINED");
    return ui::green("active");
}

void print_candidates(const Network& net, const std::string& skill, const std::vector<Candidate>& c,
                      const std::string& chosen_id) {
    (void)net;
    ui::out("     " + ui::bold("discovery for skill '" + skill + "'"));
    std::vector<std::vector<std::string>> rows;
    for (const auto& x : c) {
        std::string verdict = !x.eligible ? ui::red("excluded") : (x.id == chosen_id ? ui::green("<- chosen") : "");
        std::string why = x.eligible ? (x.note.empty() ? "verified record " + ui::f2(x.wins) + " wins / " +
                                                             ui::f2(x.losses) + " losses"
                                                       : x.note)
                                     : x.note;
        rows.push_back({x.name, ui::f2(x.score), ui::f2(x.trust), ui::f2(x.declared), why, verdict});
    }
    ui::table({"agent", "rank score", "earned trust", "claimed", "evidence", ""}, rows);
    ui::beat(500);
}

void print_trust_board(const World& w) {
    std::vector<std::vector<std::string>> rows;
    auto cell = [&](const Network::Entry& e, const std::string& skill) -> std::string {
        if (!e.cert.profile.skills.count(skill)) return ui::dim("-");
        auto ev = w.net.engine().evidence_of(e.cert.profile.agent_pub, skill, w.net.now());
        if (ev.first + ev.second < 0.05) return ui::dim("unproven");
        return ui::f2(w.net.trust(e.cert.profile.agent_pub, skill));
    };
    for (const auto* e : w.net.directory()) {
        rows.push_back({e->cert.profile.name, e->cert.profile.owner_name, cell(*e, "data-analysis"),
                        cell(*e, "report-writing"), cell(*e, "verification"), status_of(w.net, *e)});
    }
    ui::table({"agent", "owner", "data-analysis", "report-writing", "verification", "status"}, rows);
}

RunResult run_team_task(World& w, const RunOptions& opt) {
    RunResult R;
    Network& net = w.net;
    const bool v = opt.verbose;
    R.dataset = sales::make_dataset(w.data_seed++);

    Agent* analyst = choose(w, "data-analysis", opt.pin_analyst, opt.exclude, v, R);
    if (!analyst) { R.error = "no eligible analyst"; return R; }
    std::set<std::string> ex = opt.exclude;
    ex.insert(analyst->id());
    Agent* writer = choose(w, "report-writing", opt.pin_writer, ex, v, R);
    if (!writer) { R.error = "no eligible writer"; return R; }
    ex.insert(writer->id());
    Agent* verifier = choose(w, "verification", opt.pin_verifier, ex, v, R);
    if (!verifier) { R.error = "no eligible verifier"; return R; }
    R.analyst = analyst->id();
    R.writer = writer->id();
    R.verifier = verifier->id();

    if (v) ui::gap();
    // 1. human's task, submitted via the broker, goes to the analyst
    auto r1 = relay(w, *w.broker, *analyst, "task.request", sales::pack({{"DATASET", R.dataset}}), v, R);
    if (!r1.v.ok || !r1.reply) { R.error = "analyst step failed: " + r1.v.reason; return R; }
    std::string analysis = sales::unpack(r1.reply->body)["ANALYSIS"];

    // 2. analyst hires the writer
    auto r2 = relay(w, *analyst, *writer, "task.request", sales::pack({{"DATASET", R.dataset}, {"ANALYSIS", analysis}}), v, R);
    if (!r2.v.ok || !r2.reply) { R.error = "writer step failed: " + r2.v.reason; return R; }
    R.report = sales::unpack(r2.reply->body)["REPORT"];

    // 3. writer asks the verifier to check the whole package against the raw data
    auto r3 = relay(w, *writer, *verifier, "task.request",
                    sales::pack({{"DATASET", R.dataset}, {"ANALYSIS", analysis}, {"REPORT", R.report}}), v, R);
    if (!r3.v.ok || !r3.reply) { R.error = "verifier step failed: " + r3.v.reason; return R; }
    auto vp = sales::unpack(r3.reply->body);
    R.started = true;
    R.delivered = vp["VERDICT"] == "PASS\n";
    R.verdict = R.delivered ? "PASS" : "FAIL";
    R.analysis_ok = vp["ANALYSIS_OK"] == "1\n";
    R.report_ok = vp["REPORT_OK"] == "1\n";
    R.detail = vp["DETAIL"];
    if (!R.detail.empty() && R.detail.back() == '\n') R.detail.pop_back();

    // 4. network-side audit of the verifier (spot-check against ground truth), then settle reputation
    bool truth_pass = audit_truth(R.dataset, analysis, R.report);
    bool verifier_right = truth_pass == R.delivered;
    net.tick(2);
    Receipt rc = net.open_receipt(w.human, {{analyst->id(), "data-analysis", R.analysis_ok},
                                            {writer->id(), "report-writing", R.report_ok},
                                            {verifier->id(), "verification", verifier_right}});
    R.task_id = rc.task_id;
    std::set<std::string> severe;
    if (!R.analysis_ok) severe.insert(analyst->id());
    R.evidence = net.settle(rc, severe);

    if (opt.peer_reviews && R.delivered) {
        net.tick(1);
        net.submit_review(writer->sign_review(rc.task_id, analyst->id(), 0.9, net.now()), &rc);
        net.tick(1);
        net.submit_review(verifier->sign_review(rc.task_id, writer->id(), 0.9, net.now()), &rc);
    }

    if (v) {
        ui::gap();
        ui::out("     " + ui::bold("verifier verdict: ") + (R.delivered ? ui::green("PASS") : ui::red("FAIL")) +
                ui::dim("   (" + R.detail + ")"));
        std::vector<std::vector<std::string>> rows;
        for (const auto& e : R.evidence)
            rows.push_back({net.label(e.agent), e.skill, e.passed ? ui::green("PASS") : ui::red("FAIL"),
                            ui::f2(e.weight), ui::f2(e.before) + " -> " + ui::f2(e.after),
                            e.note.empty() ? "" : e.note});
        ui::table({"agent", "skill", "outcome", "evidence weight", "trust", "note"}, rows);
    }
    return R;
}

bool run_canary(World& w, Agent* target, bool verbose, std::string* detail) {
    Network& net = w.net;
    std::string ds = sales::make_dataset(5000 + w.data_seed++);
    net.tick(4);
    // The canary comes from an ordinary-looking customer account, with a normal request body.
    Envelope e = w.shadow->sign_envelope(target->id(), "task.request", sales::pack({{"DATASET", ds}}), net.now());
    auto r = net.send(e);
    bool pass = false;
    std::string why = "no usable reply";
    if (r.v.ok && r.reply) {
        auto a = sales::parse(sales::unpack(r.reply->body)["ANALYSIS"]);
        pass = sales::same(a, sales::analyze(ds));
        why = pass ? "answer matches the known-correct result"
                   : "answered " + sales::money(a.total) + " but known answer is " + sales::money(sales::analyze(ds).total);
    }
    Receipt rc = net.open_receipt("human:audit", {{target->id(), "data-analysis", pass}});
    auto ev = net.settle(rc, pass ? std::set<std::string>{} : std::set<std::string>{target->id()});
    net.audit().append(net.now(), "canary", pass ? "CANARY_PASS" : "CANARY_FAIL", net.label(target->id()), why);
    if (detail) *detail = why;
    if (verbose) {
        ui::out("     canary -> " + target->name() + ": " + (pass ? ui::green("PASS") : ui::red("FAIL")) +
                ui::dim("  (" + why + ")  trust " + ui::f2(ev.empty() ? 0 : ev[0].before) + " -> " +
                        ui::f2(ev.empty() ? 0 : ev[0].after)));
        ui::beat(500);
    }
    return pass;
}

}  // namespace agentnet
