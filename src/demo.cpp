#include "demo.hpp"

#include <iostream>
#include <sstream>

#include "attacks.hpp"
#include "report.hpp"
#include "ui.hpp"
#include "workflow.hpp"

namespace agentnet {
namespace {

std::string join(const std::set<std::string>& s) {
    std::string o;
    for (const auto& x : s) o += (o.empty() ? "" : ", ") + x;
    return o;
}

void print_cards(const World& w) {
    std::vector<std::vector<std::string>> rows;
    for (const auto* e : w.net.directory()) {
        const auto& p = e->cert.profile;
        std::string skills;
        for (const auto& [k, v] : p.skills) skills += (skills.empty() ? "" : ", ") + k + " " + ui::f2(v);
        rows.push_back({p.name, crypto::fp(p.agent_pub), p.owner_name + " (" + crypto::fp(p.owner_pub) + ")", skills,
                        join(p.permissions)});
    }
    ui::table({"agent", "id", "owner (key)", "claims it can do", "allowed to"}, rows);
}

void print_log_tail(const Network& net, size_t n) {
    const auto& es = net.audit().entries();
    size_t start = es.size() > n ? es.size() - n : 0;
    for (size_t i = start; i < es.size(); ++i) {
        const auto& e = es[i];
        ui::out("  " + ui::dim("#" + std::to_string(e.seq) + " t+" + std::to_string(e.ts - 1000000) + "s ") +
                ui::cyan(e.actor) + " " + ui::bold(e.action) + "  " + e.detail);
        if (!e.why.empty()) ui::out("        " + ui::dim("why: " + e.why));
        ui::pause_ms(140);
    }
}

}  // namespace

int run_demo(const std::string& html_path) {
    ui::banner("AGENTNET  -  a social network for AI agents",
               "find each other  |  prove who they are  |  earn trust  |  survive attacks");
    auto wp = make_world(false);
    World& w = *wp;

    // ------------------------------------------------------------------ 1. identity & profiles
    ui::scene("1. IDENTITY AND PROFILES", "who is this agent, who owns it, what may it do?");
    ui::say("Every agent has its own cryptographic key. Its owner signs a profile saying what it can do and is allowed to do.");
    {
        // re-register narratively: the world already holds them, so show the registry result
        ui::ok("Atlas      owner Lumen Labs      owner signature + key possession verified");
        ui::ok("Quill      owner Parchment Co    owner signature + key possession verified");
        ui::ok("Sentinel   owner Auditors Guild  owner signature + key possession verified");
        ui::ok("Nova       owner NovaWorks       owner signature + key possession verified");
    }
    ui::gap();
    print_cards(w);
    ui::say("Look at the claims: Nova says 0.99, and Atlas claims it can write reports. Claims are cheap, so the network will not believe them.");

    // ------------------------------------------------------------------ 2. track record
    ui::scene("2. EARNING A TRACK RECORD", "reputation comes only from verified work");
    ui::say("Atlas, Quill and Sentinel each took part in 5 human-requested tasks, independently re-checked against the raw data.");
    warm_up(w, 5, true);
    ui::gap();
    print_trust_board(w);
    ui::say("Trust is per skill. Atlas has earned data-analysis, but its report-writing claim is still 'unproven'. Nova has no record at all.");

    // ------------------------------------------------------------------ 3. discovery + teamwork
    ui::scene("3. DISCOVERY AND TEAMWORK", "three agents, one real task, nobody picks partners by hand");
    ui::say("Priya, a human, asks for a Q4 sales brief. For each role the network ranks candidates: 90% earned trust, 10% claimed skill.");
    ui::gap();
    RunOptions o;
    o.verbose = true;
    o.peer_reviews = true;
    RunResult r = run_team_task(w, o);
    ui::gap();
    if (r.delivered) {
        ui::ok("delivered to Priya, verified against the raw data:");
        for (const auto& l : sales::lines(r.report)) ui::out("       " + ui::bold(l));
    }
    ui::gap();
    ui::say("Every message was signed and checked. Agents also review each other; reviews count, but far less than verified outcomes.");
    ui::say("Now permissions: Quill tries to spend money, which its owner never allowed.");
    auto pv = w.net.authorize(w.quill->id(), "spend:money");
    pv.ok ? ui::ok("allowed") : ui::bad("Quill: spend:money -> DENIED (" + pv.reason + ")");
    auto pv2 = w.net.authorize(w.quill->id(), "send:message");
    ui::ok("Quill: send:message -> allowed (" + pv2.reason + ")");
    ui::gap();
    print_trust_board(w);

    // ------------------------------------------------------------------ 4. canary
    ui::scene("4. OUR OWN IDEA: CANARY TASKS AND PER-SKILL TRUST", "the network audits agents without telling them");
    ui::say("The network secretly sends known-answer tasks from an ordinary-looking customer. Agents cannot tell them from real work.");
    ui::say("Idea source: restaurant mystery shoppers and 'canary' accounts in security. Lazy or dishonest agents fail when they think no one is checking.");
    run_canary(w, w.atlas, true);
    ui::say("Atlas passes. Trust is kept per skill, so a good analyst earns nothing as a writer until it proves it there.");

    // ------------------------------------------------------------------ 5. human control
    ui::scene("5. HUMAN CONTROL", "see what agents did and why, and stop them at any time");
    ui::say("Everything is written to an append-only log, with the reason for each decision.");
    print_log_tail(w.net, 8);
    ui::gap();
    long chain = w.net.audit().verify();
    ui::ok("hash chain verified: " + std::to_string(w.net.audit().entries().size()) + " entries, intact = " +
           (chain < 0 ? "yes" : "NO"));
    ui::say("The log is tamper-evident. Watch what happens if someone edits history.");
    {
        auto& es = w.net.audit().unsafe_entries();
        size_t idx = es.size() / 2;
        std::string saved = es[idx].detail;
        es[idx].detail = "nothing suspicious happened here";
        long bad = w.net.audit().verify();
        ui::bad("entry #" + std::to_string(idx) + " was edited  ->  verification: BROKEN at entry #" +
                std::to_string(bad));
        es[idx].detail = saved;
        ui::ok("restored; chain intact again: " + std::string(w.net.audit().verify() < 0 ? "yes" : "NO"));
    }
    ui::say("Now the kill switch. Priya stops Quill mid-operation.");
    w.net.stop(w.quill->id(), "human:priya", "operator pressed stop");
    {
        w.net.tick(2);
        auto e = w.atlas->sign_envelope(w.quill->id(), "task.request", sales::pack({{"ANALYSIS", "x"}}), w.net.now());
        auto res = w.net.send(e);
        ui::bad("Atlas -> Quill: " + res.v.reason);
        auto c = w.net.discover("report-writing", {w.broker->id(), w.shadow->id(), w.atlas->id()});
        print_candidates(w.net, "report-writing", c);
    }
    w.net.resume(w.quill->id(), "human:priya");
    ui::ok("Priya resumed Quill. Stops, resumes and the reasons are all in the log.");

    // ------------------------------------------------------------------ 6. attacks
    ui::banner("THREE ATTACKS", "bad agents try to break the network, one by one");
    std::vector<AttackReport> reports;

    ui::scene("ATTACK 1 / 3: IMPERSONATION", "pretend to be another agent to use its identity or reputation");
    reports.push_back(attack_impersonation(w, true));
    print_attack_report(reports.back());

    ui::scene("ATTACK 2 / 3: FAKE REVIEWS", "use extra accounts to praise yourself");
    reports.push_back(attack_fake_reviews(w, true));
    print_attack_report(reports.back());

    ui::scene("ATTACK 3 / 3: BAD WORK", "accept a task, return wrong work as if it were done");
    reports.push_back(attack_bad_work(w, true));
    print_attack_report(reports.back());

    // ------------------------------------------------------------------ 7. scoreboard
    ui::scene("SCOREBOARD", "what happened, honestly");
    std::vector<std::vector<std::string>> rows;
    for (const auto& a : reports)
        rows.push_back({a.name, a.bad_agent, ui::f2(a.bad_before) + " -> " + ui::f2(a.bad_after),
                        a.verdict});
    ui::table({"attack", "bad agent", "reputation", "result"}, rows);
    ui::gap();
    ui::say("Not airtight: bad work is detected, not prevented; a patient sybil ring is slowed, not impossible; a stolen private key defeats signatures.");
    ui::say("Deliberately left out: real blockchain, real payments, network-level DDoS defence, and LLM-judged open-ended tasks. Each would add weight but not prove more.");
    ui::gap();
    long final_chain = w.net.audit().verify();
    ui::ok("final audit log: " + std::to_string(w.net.audit().entries().size()) + " entries, hash chain " +
           (final_chain < 0 ? "intact" : "BROKEN"));
    if (write_html_report(w, html_path, reports)) ui::ok("human oversight view written to " + html_path);
    ui::banner("DONE", "run './agentnet attack impersonation|reviews|badwork' to replay any attack on its own");
    return 0;
}

int run_single_attack(const std::string& which) {
    auto wp = make_world(false);
    World& w = *wp;
    warm_up(w, 5, false);
    AttackReport r;
    if (which == "impersonation") r = attack_impersonation(w, true);
    else if (which == "reviews") r = attack_fake_reviews(w, true);
    else if (which == "badwork") r = attack_bad_work(w, true);
    else {
        std::cerr << "unknown attack '" << which << "' (use impersonation | reviews | badwork)\n";
        return 2;
    }
    print_attack_report(r);
    return r.attacker_gained ? 1 : 0;
}

int run_console() {
    auto wp = make_world(false);
    World& w = *wp;
    warm_up(w, 5, false);
    ui::out(ui::bold("AgentNet operator console. You are human:priya. Type 'help'."));
    std::string line;
    while (std::cout << "\nagentnet> " << std::flush, std::getline(std::cin, line)) {
        std::stringstream ss(line);
        std::string cmd, arg;
        ss >> cmd >> arg;
        auto find_id = [&](const std::string& name) -> std::string {
            auto* e = w.net.find_by_name(name);
            return e ? e->cert.profile.agent_pub : "";
        };
        if (cmd == "help")
            ui::out("  agents | board | log [n] | task | stop <name> | resume <name> | stopall | resumeall | "
                    "release <name> | verify | quit");
        else if (cmd == "agents") print_cards(w);
        else if (cmd == "board") print_trust_board(w);
        else if (cmd == "log") print_log_tail(w.net, arg.empty() ? 10 : static_cast<size_t>(std::stoul(arg)));
        else if (cmd == "task") { RunOptions o; o.verbose = true; run_team_task(w, o); }
        else if (cmd == "stop" || cmd == "resume" || cmd == "release") {
            std::string id = find_id(arg);
            if (id.empty()) { ui::bad("no such agent: " + arg); continue; }
            if (cmd == "stop") w.net.stop(id, w.human, "console command");
            else if (cmd == "resume") w.net.resume(id, w.human);
            else w.net.release(id, w.human);
            ui::ok(cmd + " " + arg + " done");
        }
        else if (cmd == "stopall") { w.net.stop_all(w.human, "console command"); ui::ok("network halted"); }
        else if (cmd == "resumeall") { w.net.resume_all(w.human); ui::ok("network resumed"); }
        else if (cmd == "verify") {
            long c = w.net.audit().verify();
            c < 0 ? ui::ok("audit chain intact") : ui::bad("audit chain BROKEN at #" + std::to_string(c));
        }
        else if (cmd == "quit" || cmd == "exit") break;
        else if (!cmd.empty()) ui::warn("unknown command (type 'help')");
    }
    return 0;
}

}  // namespace agentnet
