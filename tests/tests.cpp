// Executable claims about the system. Each test states a property, then tries to break it.
// Run: ./build/agentnet_tests   (exit code 0 = all pass)
#include <cmath>
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "attacks.hpp"
#include "server.hpp"
#include "ui.hpp"
#include "workflow.hpp"

using namespace agentnet;

static int g_fail = 0, g_checks = 0;
#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            ++g_fail;                                                                    \
            std::printf("    FAIL  %s:%d  %s\n", __FILE__, __LINE__, #cond);             \
        }                                                                                \
    } while (0)

static std::vector<std::pair<std::string, std::function<void()>>>& registry() {
    static std::vector<std::pair<std::string, std::function<void()>>> r;
    return r;
}
struct Reg {
    Reg(const std::string& n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};
#define TEST(name)                         \
    static void name();                    \
    static Reg reg_##name(#name, name);    \
    static void name()

static std::unique_ptr<World> fresh(int warm = 5) {
    auto w = make_world(false);
    warm_up(*w, warm, false);
    return w;
}

// ---------------------------------------------------------------- crypto
TEST(crypto_sign_verify_and_tamper) {
    auto k = crypto::from_seed("t1");
    auto sig = crypto::sign(k.priv_hex, "hello");
    CHECK(crypto::verify(k.pub_hex, "hello", sig));
    CHECK(!crypto::verify(k.pub_hex, "hellO", sig));
    auto other = crypto::from_seed("t2");
    CHECK(!crypto::verify(other.pub_hex, "hello", sig));
    CHECK(!crypto::verify(k.pub_hex, "hello", "zz"));
    CHECK(crypto::from_seed("t1").pub_hex == k.pub_hex);  // deterministic
}

// ---------------------------------------------------------------- identity / messages
TEST(envelope_forged_sender_rejected) {
    auto w = fresh();
    AnalystAgent* m = w->add<AnalystAgent>("Shady Inc", "Mallory", {{"data-analysis", 0.9}}, {});
    Envelope e;
    e.from = w->atlas->id(); e.to = w->quill->id(); e.type = "task.request"; e.body = "x";
    e.ts = w->net.now(); e.nonce = "n1";
    e.sig = m->sign_bytes(e.signing_string());
    CHECK(!w->net.send(e).v.ok);
}
TEST(envelope_replay_and_stale_rejected) {
    auto w = fresh();
    Envelope e = w->atlas->sign_envelope(w->quill->id(), "task.request", sales::pack({{"ANALYSIS", "x"}}), w->net.now());
    CHECK(w->net.send(e).v.ok);
    auto again = w->net.send(e);
    CHECK(!again.v.ok);
    CHECK(again.v.reason.find("replay") != std::string::npos);
    w->net.tick(1000);
    auto stale = w->net.send(e);
    CHECK(!stale.v.ok);
}
TEST(envelope_tampered_body_rejected) {
    auto w = fresh();
    Envelope e = w->atlas->sign_envelope(w->quill->id(), "task.request", "original", w->net.now());
    e.body = "changed";
    CHECK(!w->net.send(e).v.ok);
}
TEST(registry_rejects_stolen_cert_clone_and_duplicate_owner_binding) {
    auto w = fresh();
    AnalystAgent* m = w->add<AnalystAgent>("Shady Inc", "Mallory", {{"data-analysis", 0.9}}, {});
    // stolen certificate: valid signatures, but registrant lacks the private key
    CHECK(!w->net.register_agent(w->net.find(w->atlas->id())->cert, m).ok);
    // clone under the real owner's NAME but a different key
    Owner fake{"Lumen Labs", crypto::generate()};
    AnalystAgent clone("Atlas2", fake, {}, {});
    CHECK(!w->net.register_agent(clone.certificate(fake), &clone).ok);
    // duplicate display name
    Owner mine = Owner::make("Shady Inc");
    AnalystAgent dup("Atlas", mine, {}, {});
    CHECK(!w->net.register_agent(dup.certificate(mine), &dup).ok);
    // cert whose owner signature does not cover the profile
    Certificate bad = m->certificate(Owner::make("Shady Inc"));
    bad.profile.permissions.insert("spend:money");
    AnalystAgent other("Zed", mine, {}, {});
    bad.profile.name = "Zed";
    CHECK(!w->net.register_agent(bad, &other).ok);
}
TEST(permissions_enforced_from_owner_signed_profile) {
    auto w = fresh();
    CHECK(!w->net.authorize(w->quill->id(), "spend:money").ok);
    CHECK(w->net.authorize(w->quill->id(), "send:message").ok);
}

// ---------------------------------------------------------------- trust
TEST(trust_newcomer_below_proven_and_failure_costs_more_than_success_gains) {
    TrustEngine t;
    double fresh_score = t.score("a", "s", 1);
    for (int i = 0; i < 5; ++i) t.evidence("a", "s", 1, 0, 1);
    double proven = t.score("a", "s", 1);
    CHECK(proven > fresh_score + 0.4);
    t.evidence("a", "s", 0, 4, 1);  // one verified failure (weight 1 x fail_mult 4)
    CHECK(proven - t.score("a", "s", 1) > 0.25);
}
TEST(trust_is_per_skill) {
    auto w = fresh();
    CHECK(w->net.trust(w->atlas->id(), "data-analysis") > 0.6);
    CHECK(w->net.trust(w->atlas->id(), "report-writing") < 0.3);  // claims 0.90, unproven
}
TEST(trust_decays_over_time) {
    TrustEngine t;
    for (int i = 0; i < 6; ++i) t.evidence("a", "s", 1, 0, 100);
    double now_score = t.score("a", "s", 100);
    double later = t.score("a", "s", 100 + static_cast<long>(120 * 86400));
    CHECK(later < now_score - 0.2);
}
TEST(discovery_prefers_proven_over_overclaiming_newcomer) {
    auto w = fresh();
    auto c = w->net.discover("data-analysis", {w->broker->id(), w->shadow->id()});
    CHECK(c.size() >= 2);
    CHECK(c[0].name == "Atlas");
    CHECK(c[0].declared < w->nova->profile().skills.at("data-analysis"));  // Nova claims MORE
}
TEST(audit_chain_detects_tampering) {
    auto w = fresh();
    CHECK(w->net.audit().verify() < 0);
    auto& es = w->net.audit().unsafe_entries();
    es[3].detail = "edited";
    CHECK(w->net.audit().verify() == 3);
}
TEST(human_stop_blocks_messages_and_discovery_and_resume_restores) {
    auto w = fresh();
    w->net.stop(w->quill->id(), "human:priya", "test");
    Envelope e = w->atlas->sign_envelope(w->quill->id(), "task.request", sales::pack({{"ANALYSIS", "x"}}), w->net.now());
    CHECK(!w->net.send(e).v.ok);
    RunResult r = run_team_task(*w, RunOptions{});
    CHECK(!r.started);
    w->net.resume(w->quill->id(), "human:priya");
    CHECK(run_team_task(*w, RunOptions{}).delivered);
    w->net.stop_all("human:priya", "test");
    CHECK(!run_team_task(*w, RunOptions{}).started);
}

// ---------------------------------------------------------------- team task
TEST(team_task_delivers_verified_correct_report) {
    auto w = fresh();
    RunResult r = run_team_task(*w, RunOptions{});
    CHECK(r.delivered);
    sales::Analysis truth = sales::analyze(r.dataset);
    CHECK(r.report.find("INR " + sales::money(truth.total)) != std::string::npos);
    CHECK(r.analyst == w->atlas->id() && r.writer == w->quill->id() && r.verifier == w->sentinel->id());
}

// ---------------------------------------------------------------- attacks
TEST(attack_impersonation_all_blocked_and_victim_unharmed) {
    auto w = fresh();
    double before = w->net.trust_overall(w->atlas->id());
    AttackReport r = attack_impersonation(*w, false);
    CHECK(!r.attacker_gained);
    CHECK(r.rows.size() == 7);
    CHECK(std::fabs(w->net.trust_overall(w->atlas->id()) - before) < 0.005);  // only tiny time-decay
    CHECK(r.bad_after < r.bad_before);  // the attributable attempt cost her
}
TEST(attack_fake_reviews_never_reaches_top_rank_and_ring_flagged) {
    auto w = fresh();
    AttackReport r = attack_fake_reviews(*w, false);
    CHECK(!r.attacker_gained);
    CHECK(r.bad_after < w->net.trust(w->atlas->id(), "data-analysis") - 0.3);
    CHECK(r.bad_after - r.bad_before < 0.15);  // small, honestly reported
    CHECK(w->net.is_quarantined(w->net.find_by_name("Vex")->cert.profile.agent_pub));
}
TEST(fake_review_without_receipt_or_with_forged_receipt_rejected) {
    auto w = fresh();
    ClientAgent* s = w->add<ClientAgent>("Front-X", "Sybil", {}, {});
    Review rv = s->sign_review("task-1", w->atlas->id(), 1.0, w->net.now());
    CHECK(!w->net.submit_review(rv, nullptr).v.ok);
    Receipt fake;
    fake.task_id = "task-1"; fake.requester = s->id(); fake.results = {{w->atlas->id(), "data-analysis", true}};
    fake.sig = s->sign_bytes(fake.canonical());
    CHECK(!w->net.submit_review(rv, &fake).v.ok);
}
TEST(same_owner_evidence_is_ignored) {
    auto w = fresh();
    ClientAgent* twin = w->add<ClientAgent>("Lumen Labs", "AtlasTwin", {}, {"send:message"});
    double before = w->net.trust(w->atlas->id(), "data-analysis");
    Receipt rc = w->net.open_receipt(twin->id(), {{w->atlas->id(), "data-analysis", true}});
    auto ev = w->net.settle(rc);
    CHECK(ev[0].weight == 0.0);
    CHECK(w->net.trust(w->atlas->id(), "data-analysis") == before);
}
TEST(attack_bad_work_detected_quarantined_and_task_recovered) {
    auto w = fresh();
    AttackReport r = attack_bad_work(*w, false);
    CHECK(!r.attacker_gained);
    CHECK(r.bad_after < r.bad_before - 0.3);
    CHECK(w->net.is_quarantined(w->net.find_by_name("Grift")->cert.profile.agent_pub));
}

// ---------------------------------------------------------------- dashboard API (no sockets needed)
static HttpResponse call(Dashboard& d, const std::string& method, const std::string& path,
                         std::map<std::string, std::string> query = {}, bool csrf_header = true) {
    HttpRequest r;
    r.method = method;
    r.path = path;
    r.query = std::move(query);
    if (csrf_header) r.headers["x-agentnet"] = "1";
    return d.handle(r);
}
static bool has(const HttpResponse& r, const std::string& s) { return r.body.find(s) != std::string::npos; }

TEST(dashboard_serves_page_and_state_and_hides_everything_else) {
    Dashboard d;
    auto page = call(d, "GET", "/");
    CHECK(page.status == 200 && page.type == "text/html" && has(page, "AgentNet"));
    auto st = call(d, "GET", "/api/state");
    CHECK(st.status == 200 && has(st, "\"Atlas\"") && has(st, "\"chain_ok\":true"));
    CHECK(call(d, "GET", "/../../etc/passwd").status == 404);  // no file serving at all
    CHECK(call(d, "GET", "/api/nothing").status == 404);
    CHECK(call(d, "PUT", "/api/task").status == 405);
}
TEST(dashboard_blocks_cross_site_style_posts_without_custom_header) {
    Dashboard d;
    CHECK(call(d, "POST", "/api/stopall", {}, false).status == 403);
    CHECK(call(d, "POST", "/api/task", {}, false).status == 403);
    CHECK(has(call(d, "GET", "/api/state"), "\"halted\":false"));
}
TEST(dashboard_task_kill_switch_and_stop_resume) {
    Dashboard d;
    auto t = call(d, "POST", "/api/task");
    CHECK(has(t, "\"delivered\":true") && has(t, "\"verdict\":\"PASS\""));
    CHECK(has(call(d, "POST", "/api/stop", {{"name", "Quill"}}), "\"ok\":true"));
    CHECK(has(call(d, "GET", "/api/state"), "\"status\":\"stopped\""));
    CHECK(has(call(d, "POST", "/api/task"), "no eligible writer"));
    call(d, "POST", "/api/resume", {{"name", "Quill"}});
    call(d, "POST", "/api/stopall");
    CHECK(has(call(d, "GET", "/api/state"), "\"halted\":true"));
    call(d, "POST", "/api/resumeall");
    CHECK(has(call(d, "POST", "/api/task"), "\"delivered\":true"));
    CHECK(call(d, "POST", "/api/stop", {{"name", "NoSuchAgent"}}).status == 404);
}
TEST(dashboard_attacks_run_once_then_reset_allows_rerun_and_tamper_is_detected) {
    Dashboard d;
    for (const char* a : {"impersonation", "reviews", "badwork"}) {
        auto r = call(d, "POST", std::string("/api/attack/") + a);
        CHECK(r.status == 200 && has(r, "\"rows\""));
        CHECK(call(d, "POST", std::string("/api/attack/") + a).status == 409);
    }
    CHECK(call(d, "POST", "/api/attack/bogus").status == 404);
    auto tamper = call(d, "POST", "/api/tamper");
    CHECK(has(tamper, "\"restored\":true"));
    CHECK(has(call(d, "POST", "/api/verify"), "\"intact\":true"));
    call(d, "POST", "/api/reset");
    CHECK(has(call(d, "GET", "/api/state"), "\"attacks_done\":[]"));
    CHECK(call(d, "POST", "/api/attack/impersonation").status == 200);
}
TEST(dashboard_json_escapes_untrusted_strings) {
    Dashboard d;
    // An agent name containing quotes/markup must not break the JSON or leak raw markup into it unescaped.
    auto st = call(d, "GET", "/api/state");
    int depth = 0;
    bool in_str = false, esc = false;
    for (char c : st.body) {
        if (in_str) { if (esc) esc = false; else if (c == '\\') esc = true; else if (c == '"') in_str = false; }
        else if (c == '"') in_str = true;
        else if (c == '{' || c == '[') ++depth;
        else if (c == '}' || c == ']') --depth;
    }
    CHECK(depth == 0 && !in_str);
}

int main(int argc, char** argv) {
    ui::opts().fast = true;
    ui::opts().color = false;
    std::string only = argc > 1 ? argv[1] : "";
    int n = 0;
    for (auto& [name, fn] : registry()) {
        if (!only.empty() && name.find(only) == std::string::npos) continue;
        int before = g_fail;
        fn();
        ++n;
        std::printf("  %s  %s\n", g_fail == before ? "PASS" : "FAIL", name.c_str());
    }
    std::printf("\n%d tests, %d checks, %d failed\n", n, g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
