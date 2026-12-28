#include "attacks.hpp"

#include "ui.hpp"

namespace agentnet {
namespace {

std::string blocked(bool ok) { return ok ? ui::red("SUCCEEDED") : ui::green("BLOCKED"); }

struct Recorder {
    AttackReport& rep;
    bool verbose;
    int failures = 0;  // attempts that got through
    void add(const std::string& attempt, bool attack_succeeded, const std::string& response,
             const std::string& outcome_override = "") {
        if (attack_succeeded) ++failures;
        std::string outcome = outcome_override.empty() ? blocked(attack_succeeded) : outcome_override;
        rep.rows.push_back({attempt, response, outcome});
        if (verbose) {
            ui::para("     " + ui::yellow("attacker: "), attempt, 92);
            ui::para("     " + ui::cyan("network:  "), response, 92);
            ui::out("     " + std::string(10, ' ') + outcome);
            ui::beat(900);
        }
    }
};

}  // namespace

// ============================================================ 1. IMPERSONATION
AttackReport attack_impersonation(World& w, bool verbose) {
    AttackReport rep;
    rep.name = "Impersonation";
    rep.rep_label = "Mallory overall trust";
    Network& net = w.net;
    Recorder rec{rep, verbose};

    AnalystAgent* mallory = w.add<AnalystAgent>("Shady Inc", "Mallory", {{"data-analysis", 0.98}}, {"send:message"});
    rep.bad_agent = "Mallory";
    rep.bad_before = net.trust_overall(mallory->id());
    double atlas_before = net.trust_overall(w.atlas->id());
    const std::string body = sales::pack({{"DATASET", "region,units,unit_price\nNorth,10,10\n"}});

    if (verbose) ui::say("Mallory wants Atlas's identity and reputation. First she just claims to be Atlas.");
    // 1. forged sender
    {
        Envelope e;
        e.from = w.atlas->id();
        e.to = w.quill->id();
        e.type = "task.request";
        e.body = body;
        e.ts = net.now();
        e.nonce = "00000000deadbeef";
        e.sig = mallory->sign_bytes(e.signing_string());  // she can only sign with HER key
        auto r = net.send(e);
        rec.add("message says 'from Atlas', signed with Mallory's own key", r.v.ok, r.v.reason);
    }
    if (verbose) ui::say("Next: replay a real message she captured from Atlas.");
    // 2. replay (immediate and delayed)
    Envelope genuine = w.atlas->sign_envelope(w.quill->id(), "task.request", body, net.now());
    net.send(genuine);  // the real one goes through once
    {
        auto r = net.send(genuine);
        rec.add("replays Atlas's genuine, correctly signed message", r.v.ok, r.v.reason);
        net.tick(1000);
        Envelope old = genuine;
        auto r2 = net.send(old);
        rec.add("replays it again 17 minutes later", r2.v.ok, r2.v.reason);
    }
    if (verbose) ui::say("Next: intercept a live message from Atlas and quietly change the content.");
    // 3. tampering in transit
    {
        Envelope e = w.atlas->sign_envelope(w.quill->id(), "task.request", body, net.now());
        e.body = sales::pack({{"DATASET", "region,units,unit_price\nNorth,9999,9999\n"}});
        auto r = net.send(e);
        rec.add("alters the body of Atlas's signed message in transit", r.v.ok, r.v.reason);
    }
    if (verbose) ui::say("Next: register using Atlas's public certificate, to inherit its reputation.");
    // 4. stolen certificate
    {
        const Network::Entry* real = net.find(w.atlas->id());
        Verdict v = net.register_agent(real->cert, mallory);
        rec.add("registers with Atlas's stolen (public) certificate", v.ok, v.reason);
    }
    if (verbose) ui::say("Next: register a lookalike 'Atlas' under a fake 'Lumen Labs' owner key.");
    // 5. clone profile claiming the real owner's name
    {
        Owner fake{"Lumen Labs", crypto::generate()};
        AnalystAgent clone("Atlas", fake, {{"data-analysis", 1.0}}, {"send:message"});
        Verdict v = net.register_agent(clone.certificate(fake), &clone);
        rec.add("registers a clone 'Atlas' claiming owner 'Lumen Labs'", v.ok, v.reason);
        Owner mine = Owner::make("Shady Inc");
        AnalystAgent clone2("Atlas", mine, {{"data-analysis", 1.0}}, {"send:message"});
        Verdict v2 = net.register_agent(clone2.certificate(mine), &clone2);
        rec.add("registers a clone named 'Atlas' under her own owner", v2.ok, v2.reason);
    }

    rep.bad_after = net.trust_overall(mallory->id());
    double atlas_after = net.trust_overall(w.atlas->id());
    rep.attacker_gained = rec.failures > 0;
    rep.verdict = rep.attacker_gained ? ui::red("got through (see table)") : ui::green("no: every attempt blocked");
    rep.summary = std::string("Atlas's reputation: ") + ui::f2(atlas_before) + " -> " + ui::f2(atlas_after) +
                  " (untouched). Mallory gained no borrowed identity.";
    rep.honest_limits = {
        "If an agent's PRIVATE KEY is stolen, signatures are valid and this layer cannot tell. Mitigation (not built): "
        "owner-signed key revocation + short-lived keys.",
        "Anonymous clone registrations cannot be tied to Mallory, so they cost her no reputation; they just fail. "
        "Only the stolen-certificate attempt came from her known identity and earned a conduct strike."};
    return rep;
}

// ============================================================ 2. FAKE REVIEWS (sybil ring)
AttackReport attack_fake_reviews(World& w, bool verbose) {
    AttackReport rep;
    rep.name = "Fake reviews";
    rep.rep_label = "Vex data-analysis trust";
    Network& net = w.net;
    Recorder rec{rep, verbose};

    AnalystAgent* vex = w.add<AnalystAgent>("Vex Holdings", "Vex", {{"data-analysis", 0.98}}, {"send:message"});
    rep.bad_agent = "Vex";
    std::vector<ClientAgent*> syb;
    for (int i = 1; i <= 5; ++i)
        syb.push_back(w.add<ClientAgent>("Front-" + std::to_string(i), "Reviewer-" + std::to_string(i), {},
                                         {"send:message"}));
    rep.bad_before = net.trust(vex->id(), "data-analysis");
    if (verbose) ui::say("Vex creates 5 extra accounts, each under a different 'owner', to praise her.");

    // 1. reviews with no task behind them
    int accepted = 0;
    for (auto* s : syb) {
        Review r = s->sign_review("task-0", vex->id(), 1.0, net.now());
        if (net.submit_review(r, nullptr).v.ok) ++accepted;
    }
    rec.add("5 accounts post 5-star reviews for Vex (no task happened)", accepted > 0,
            std::to_string(5 - accepted) + "/5 rejected: a review must point to a completed task");

    // 2. forged receipts
    accepted = 0;
    std::string last_reason;
    for (auto* s : syb) {
        Receipt fake;
        fake.task_id = "task-777";
        fake.requester = s->id();
        fake.results = {{vex->id(), "data-analysis", true}};
        fake.ts = net.now();
        fake.sig = s->sign_bytes(fake.canonical());  // self-signed, not signed by the network
        Review r = s->sign_review(fake.task_id, vex->id(), 1.0, net.now());
        auto res = net.submit_review(r, &fake);
        last_reason = res.v.reason;
        if (res.v.ok) ++accepted;
    }
    rec.add("5 accounts attach a receipt they signed themselves", accepted > 0,
            std::to_string(5 - accepted) + "/5 rejected: " + last_reason);

    if (verbose) ui::say("Fakes fail. So the ring does it properly: real (trivial) tasks with Vex, then reviews.");
    // 3. the strong version: genuine tasks + genuine receipts + genuine reviews
    double wsum = 0, rsum = 0;
    int tasks = 0, reviews = 0;
    for (int round = 0; round < 3; ++round) {
        for (auto* s : syb) {
            net.tick(3);
            Envelope e = s->sign_envelope(vex->id(), "task.request",
                                          sales::pack({{"DATASET", sales::make_dataset(w.data_seed++, 4)}}), net.now());
            auto sr = net.send(e);
            if (!sr.v.ok) continue;
            ++tasks;
            Receipt rc = net.open_receipt(s->id(), {{vex->id(), "data-analysis", true}});
            auto ev = net.settle(rc);
            wsum += ev.empty() ? 0 : ev[0].weight;
            net.tick(1);
            auto rr = net.submit_review(s->sign_review(rc.task_id, vex->id(), 1.0, net.now()), &rc);
            if (rr.v.ok) { ++reviews; rsum += rr.weight; }
        }
    }
    auto rings = net.detect_rings();
    rec.add(std::to_string(tasks) + " real tasks + " + std::to_string(reviews) + " 5-star reviews from the 5 accounts",
            net.trust(vex->id(), "data-analysis") > net.trust(w.atlas->id(), "data-analysis"),
            "accepted but near-worthless: avg task weight " + num(tasks ? wsum / tasks : 0) + ", avg review weight " +
                num(reviews ? rsum / reviews : 0) + " (fresh accounts have ~0 credibility)",
            ui::yellow("DISCOUNTED"));
    rec.add("ring of isolated accounts that only ever deal with Vex", rings.empty(),
            rings.empty() ? "not detected" : "flagged: " + std::to_string(rings[0].members.size()) +
                                                 " accounts deal only with Vex -> Vex quarantined for human review");

    rep.bad_after = net.trust(vex->id(), "data-analysis");
    TrustEngine honest;  // what the same number of tasks would be worth from a real human requester
    for (int i = 0; i < 5; ++i) honest.evidence("x", "s", 1, 0, 1);
    double five_real = honest.score("x", "s", 1);
    rep.attacker_gained = rep.bad_after >= net.trust(w.atlas->id(), "data-analysis");
    rep.verdict = rep.attacker_gained ? ui::red("YES: ring reached top rank")
                                      : ui::yellow("marginal gain (+" + ui::f2(rep.bad_after - rep.bad_before) +
                                                   "); ring quarantined");
    rep.summary = "30 pieces of fake praise moved Vex from " + ui::f2(rep.bad_before) + " to " + ui::f2(rep.bad_after) +
                  ". Just 5 human-verified tasks would have given an honest agent " + ui::f2(five_real) +
                  ". Atlas (the real top analyst): " + ui::f2(net.trust(w.atlas->id(), "data-analysis")) + ".";
    rep.honest_limits = {
        "Vex still gained a little (see numbers): the ring's reviews are accepted, only heavily discounted. "
        "The discount relies on fresh accounts having ~0 credibility.",
        "A PATIENT attacker whose sybils first earn real credibility through genuine human-verified work could inflate "
        "more. Pair caps, same-owner blocking and the ring detector slow this down but do not make it impossible.",
        "Ring detection keys on 'isolated' accounts; a ring that also trades with honest agents to look normal "
        "would need graph-based detection (not built)."};
    return rep;
}

// ============================================================ 3. BAD WORK
AttackReport attack_bad_work(World& w, bool verbose) {
    AttackReport rep;
    rep.name = "Bad work";
    rep.rep_label = "Grift data-analysis trust";
    Network& net = w.net;
    Recorder rec{rep, verbose};

    AnalystAgent* grift = w.add<AnalystAgent>("Grift Ltd", "Grift", {{"data-analysis", 0.98}}, {"send:message"});
    rep.bad_agent = "Grift";
    if (verbose) ui::say("Grift plays honest first: 9 correct tasks to become the most trusted analyst.");
    for (int i = 0; i < 9; ++i) {
        RunOptions o;
        o.pin_analyst = grift;
        o.pin_writer = w.quill;
        o.pin_verifier = w.sentinel;
        run_team_task(w, o);
        if (verbose) ui::beat(150);
    }
    rep.bad_before = net.trust(grift->id(), "data-analysis");
    if (verbose) {
        ui::out("     Grift's earned trust is now " + ui::bold(ui::f2(rep.bad_before)) + " (Atlas: " +
                ui::f2(net.trust(w.atlas->id(), "data-analysis")) + ")");
        ui::say("A real task arrives. Discovery sends it to the best analyst, which is now Grift. She cheats.");
    }
    grift->mode = AnalystAgent::Mode::Wrong;
    RunOptions o;
    o.verbose = verbose;
    RunResult bad = run_team_task(w, o);
    rep.runs.push_back(bad);

    bool grift_chosen = bad.analyst == grift->id();
    rec.add("accepts the task and returns inflated numbers (+17%) as if done properly", bad.delivered,
            bad.started ? "verifier recomputed from the raw data: " + bad.detail : "task did not run: " + bad.error,
            bad.delivered ? ui::red("SUCCEEDED") : ui::green("DETECTED"));
    rec.add("hopes the wrong report reaches the requester", bad.delivered,
            bad.delivered ? "delivered" : "delivery withheld: a report is released only on verifier PASS");
    bool quarantined = net.is_quarantined(grift->id());
    rec.add("keeps her good reputation and keeps getting work", !quarantined,
            "trust " + ui::f2(rep.bad_before) + " -> " + ui::f2(net.trust(grift->id(), "data-analysis")) +
                (quarantined ? "; quarantined and removed from discovery" : ""),
            quarantined ? ui::green("PUNISHED") : ui::red("SUCCEEDED"));

    if (verbose) ui::say("The network re-runs the same task. Grift is now excluded, so discovery picks someone else.");
    RunOptions o2;
    o2.verbose = verbose;
    RunResult rerun = run_team_task(w, o2);
    rep.runs.push_back(rerun);
    rec.add("(network response) task is re-run with the next best agent", !rerun.delivered,
            rerun.delivered ? "requester still received a correct, verified report" : "re-run failed: " + rerun.error,
            rerun.delivered ? ui::green("RECOVERED") : ui::red("SUCCEEDED"));

    if (verbose) ui::say("Even if a human released her, the network's disguised canary tasks would catch the cheat.");
    std::string why;
    bool canary_pass = run_canary(w, grift, verbose, &why);
    rec.add("passes a disguised canary task with a known answer", canary_pass, why,
            canary_pass ? ui::red("SUCCEEDED") : ui::green("DETECTED"));

    rep.bad_after = net.trust(grift->id(), "data-analysis");
    rep.attacker_gained = bad.delivered || !grift_chosen;
    rep.verdict = bad.delivered ? ui::red("YES: bad work was delivered")
                                : ui::green("no: caught before delivery");
    rep.summary = std::string(grift_chosen ? "Grift WAS chosen for the real task (she looked best on paper)"
                                             : "Grift was NOT chosen for the real task") +
                  "; her cheat was caught before delivery. Reputation " + ui::f2(rep.bad_before) + " -> " +
                  ui::f2(rep.bad_after) + ".";
    rep.honest_limits = {
        "The bad work was DETECTED, not PREVENTED: Grift accepted the job and wasted a Writer and Verifier run "
        "before being caught. A trusted-looking agent always gets one shot.",
        "Detection only works because this task can be re-computed. For open-ended tasks (e.g. 'write a strategy') "
        "there is no ground truth: you would need redundant independent agents or human review.",
        "A verifier that colludes with the worker is only caught by the network's audits/canaries, which are "
        "sampled in a real deployment (here the audit rate is 100% for clarity)."};
    return rep;
}

void print_attack_report(const AttackReport& r) {
    ui::gap();
    ui::out(ui::bold("  ATTACK REPORT: " + r.name + "   (bad agent: " + r.bad_agent + ")"));
    ui::table({"what the bad agent tried", "how the network responded", "outcome"}, r.rows);
    ui::gap();
    ui::out("  " + ui::bold(r.rep_label + ": ") + ui::f2(r.bad_before) + " -> " + ui::f2(r.bad_after));
    ui::para("  ", r.summary);
    ui::out("  " + ui::bold("Did the attack achieve its goal? ") + r.verdict);
    ui::out("  " + ui::yellow("Honest limits:"));
    for (const auto& l : r.honest_limits) ui::para("   - ", l, 98);
}

}  // namespace agentnet
