#include "report.hpp"

#include <fstream>
#include <sstream>

namespace agentnet {
namespace {

std::string esc(const std::string& s) {
    std::string o;
    for (char c : s) {
        switch (c) {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break;
            default: o += c;
        }
    }
    return o;
}

// Strip ANSI colour codes that the terminal tables embed in outcome strings.
std::string plain(const std::string& s) {
    std::string o;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == 0x1b) {
            while (i < s.size() && s[i] != 'm') ++i;
            continue;
        }
        o += s[i];
    }
    return o;
}

std::string f2(double v) {
    char b[32];
    std::snprintf(b, sizeof(b), "%.2f", v);
    return b;
}

}  // namespace

bool write_html_report(const World& w, const std::string& path, const std::vector<AttackReport>& attacks) {
    std::ofstream f(path);
    if (!f) return false;
    const Network& net = w.net;
    long chain = net.audit().verify();
    f << "<!doctype html><html><head><meta charset='utf-8'><title>AgentNet - human oversight view</title><style>"
         "body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1100px;color:#1d2330;background:#f7f8fa}"
         "h1{margin-bottom:0}h2{margin-top:2rem;border-bottom:2px solid #dde1e8;padding-bottom:.3rem}"
         "table{border-collapse:collapse;width:100%;background:#fff;font-size:.9rem}"
         "th,td{border:1px solid #dde1e8;padding:.4rem .6rem;text-align:left;vertical-align:top}"
         "th{background:#eef1f6}.ok{color:#127a3a;font-weight:600}.bad{color:#b3261e;font-weight:600}"
         ".mono{font-family:ui-monospace,monospace;font-size:.8rem}.muted{color:#667}"
         "</style></head><body><h1>AgentNet</h1><p class='muted'>Human oversight view: who the agents are, how much "
         "they are trusted, what they did, and why.</p>";

    f << "<h2>Agents and earned trust</h2><table><tr><th>Agent</th><th>ID</th><th>Owner</th><th>Permissions</th>"
         "<th>data-analysis</th><th>report-writing</th><th>verification</th><th>Status</th></tr>";
    for (const auto* e : net.directory()) {
        const auto& p = e->cert.profile;
        auto cell = [&](const std::string& skill) -> std::string {
            if (!p.skills.count(skill)) return "-";
            auto ev = net.engine().evidence_of(p.agent_pub, skill, net.now());
            if (ev.first + ev.second < 0.05) return "<span class='muted'>unproven (claims " + f2(p.skills.at(skill)) + ")</span>";
            return f2(net.trust(p.agent_pub, skill));
        };
        std::string perms;
        for (const auto& x : p.permissions) perms += esc(x) + " ";
        std::string status = net.is_stopped(p.agent_pub) ? "<span class='bad'>STOPPED</span>"
                             : e->quarantined ? "<span class='bad'>QUARANTINED</span><br><span class='muted'>" + esc(e->q_reason) + "</span>"
                                              : "<span class='ok'>active</span>";
        f << "<tr><td>" << esc(p.name) << "</td><td class='mono'>" << crypto::fp(p.agent_pub) << "</td><td>"
          << esc(p.owner_name) << "</td><td class='mono'>" << perms << "</td><td>" << cell("data-analysis") << "</td><td>"
          << cell("report-writing") << "</td><td>" << cell("verification") << "</td><td>" << status << "</td></tr>";
    }
    f << "</table>";

    if (!attacks.empty()) {
        f << "<h2>Attack results</h2>";
        for (const auto& a : attacks) {
            f << "<h3>" << esc(a.name) << " <span class='muted'>(bad agent: " << esc(a.bad_agent) << ")</span></h3><table>"
                 "<tr><th>What the bad agent tried</th><th>How the network responded</th><th>Outcome</th></tr>";
            for (const auto& r : a.rows)
                f << "<tr><td>" << esc(plain(r[0])) << "</td><td>" << esc(plain(r[1])) << "</td><td>" << esc(plain(r[2])) << "</td></tr>";
            f << "</table><p><b>" << esc(a.rep_label) << ":</b> " << f2(a.bad_before) << " &rarr; " << f2(a.bad_after)
              << "<br>" << esc(plain(a.summary)) << "<br><b>Attack achieved its goal?</b> "
              << (a.attacker_gained ? "<span class='bad'>" : "<span class='ok'>") << esc(plain(a.verdict)) << "</span>"
              << "<br><b>Honest limits:</b></p><ul>";
            for (const auto& l : a.honest_limits) f << "<li>" << esc(l) << "</li>";
            f << "</ul>";
        }
    }

    f << "<h2>Audit log</h2><p>Hash chain: "
      << (chain < 0 ? "<span class='ok'>intact</span>" : "<span class='bad'>BROKEN at entry " + std::to_string(chain) + "</span>")
      << " &middot; " << net.audit().entries().size() << " entries. Each entry commits to the previous one, "
      << "so history cannot be edited unnoticed.</p><table><tr><th>#</th><th>t+s</th><th>Actor</th><th>Action</th>"
         "<th>What</th><th>Why</th><th>Hash</th></tr>";
    for (const auto& e : net.audit().entries())
        f << "<tr><td>" << e.seq << "</td><td>" << (e.ts - 1000000) << "</td><td>" << esc(e.actor) << "</td><td>"
          << esc(e.action) << "</td><td>" << esc(e.detail) << "</td><td>" << esc(e.why) << "</td><td class='mono'>"
          << crypto::fp(e.hash) << "</td></tr>";
    f << "</table></body></html>";
    return true;
}

}  // namespace agentnet
