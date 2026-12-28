#include "server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cctype>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <thread>

#include "dashboard_html.hpp"
#include "ui.hpp"

namespace agentnet {
namespace {

// ------------------------------------------------------------------ tiny JSON builder
std::string q(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof(b), "\\u%04x", c);
                    o += b;
                } else o += static_cast<char>(c);
        }
    }
    return o + "\"";
}
std::string n(double v) {
    char b[48];
    std::snprintf(b, sizeof(b), "%.4f", v);
    return b;
}
std::string bl(bool v) { return v ? "true" : "false"; }

struct Obj {
    std::string s = "{";
    bool first = true;
    Obj& raw(const std::string& k, const std::string& v) {
        s += (first ? "" : ",") + q(k) + ":" + v;
        first = false;
        return *this;
    }
    Obj& str(const std::string& k, const std::string& v) { return raw(k, q(v)); }
    Obj& num(const std::string& k, double v) { return raw(k, n(v)); }
    Obj& flag(const std::string& k, bool v) { return raw(k, bl(v)); }
    std::string done() const { return s + "}"; }
};
struct Arr {
    std::string s = "[";
    bool first = true;
    Arr& add(const std::string& raw) {
        s += (first ? "" : ",") + raw;
        first = false;
        return *this;
    }
    std::string done() const { return s + "]"; }
};

std::string cand_json(const Candidate& c) {
    return Obj().str("name", c.name).num("score", c.score).num("trust", c.trust).num("claimed", c.declared)
        .num("wins", c.wins).num("losses", c.losses).flag("eligible", c.eligible).str("note", c.note).done();
}
std::string ev_json(const Network& net, const EvidenceLine& e) {
    return Obj().str("agent", net.label(e.agent)).str("skill", e.skill).flag("passed", e.passed).num("weight", e.weight)
        .num("before", e.before).num("after", e.after).str("note", e.note).done();
}
std::string run_json(const Network& net, const RunResult& r) {
    Arr disc, msgs, evs;
    for (const auto& d : r.discovery) {
        Arr cs;
        for (const auto& c : d.candidates) cs.add(cand_json(c));
        disc.add(Obj().str("skill", d.skill).str("chosen", d.chosen).raw("candidates", cs.done()).done());
    }
    for (const auto& m : r.messages)
        msgs.add(Obj().str("from", m.from).str("to", m.to).str("type", m.type).str("sig", m.sig).str("reason", m.reason)
                     .flag("ok", m.ok).done());
    for (const auto& e : r.evidence) evs.add(ev_json(net, e));
    return Obj().flag("started", r.started).flag("delivered", r.delivered).str("verdict", r.verdict)
        .str("error", r.error).str("detail", r.detail).str("report", r.report).str("task_id", r.task_id)
        .str("analyst", net.label(r.analyst)).str("writer", net.label(r.writer)).str("verifier", net.label(r.verifier))
        .raw("discovery", disc.done()).raw("messages", msgs.done()).raw("evidence", evs.done()).done();
}
std::string attack_json(const Network& net, const AttackReport& a) {
    Arr rows, limits, runs;
    for (const auto& r : a.rows) {
        Arr row;
        for (const auto& c : r) row.add(q(c));
        rows.add(row.done());
    }
    for (const auto& l : a.honest_limits) limits.add(q(l));
    for (const auto& r : a.runs) runs.add(run_json(net, r));
    return Obj().str("name", a.name).str("bad_agent", a.bad_agent).str("rep_label", a.rep_label)
        .num("before", a.bad_before).num("after", a.bad_after).str("summary", a.summary).str("verdict", a.verdict)
        .flag("achieved", a.attacker_gained).raw("rows", rows.done()).raw("limits", limits.done())
        .raw("runs", runs.done()).done();
}

std::string url_decode(const std::string& s) {
    std::string o;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() + 0 && std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            o += static_cast<char>(std::stoi(s.substr(i + 1, 2), nullptr, 16));
            i += 2;
        } else if (s[i] == '+') o += ' ';
        else o += s[i];
    }
    return o;
}

HttpResponse json(const std::string& body, int status = 200) { return {status, "application/json", body}; }
HttpResponse err(int status, const std::string& msg) { return json(Obj().flag("ok", false).str("error", msg).done(), status); }

}  // namespace

// ------------------------------------------------------------------ Dashboard
Dashboard::Dashboard() { reset(); }

void Dashboard::reset() {
    w_ = make_world(false);
    warm_up(*w_, 5, false);
    attacks_done_.clear();
}

std::string Dashboard::tag_of(const std::string& name) const {
    if (name == "Mallory" || name == "Vex" || name == "Grift") return "attacker";
    if (name.rfind("Reviewer-", 0) == 0) return "sybil";
    return "core";
}

std::string Dashboard::state_json() {
    Network& net = w_->net;
    Arr agents;
    int quarantined = 0;
    for (const auto* e : net.directory()) {
        const auto& p = e->cert.profile;
        std::set<std::string> skills;
        for (const auto& kv : p.skills) skills.insert(kv.first);
        for (const auto& s : net.engine().skills_of(p.agent_pub)) skills.insert(s);
        Arr sk;
        for (const auto& s : skills) {
            auto ev = net.engine().evidence_of(p.agent_pub, s, net.now());
            bool claimed = p.skills.count(s) > 0;
            sk.add(Obj().str("skill", s).flag("claimed_has", claimed).num("claimed", claimed ? p.skills.at(s) : 0)
                       .num("trust", net.trust(p.agent_pub, s)).num("wins", ev.first).num("losses", ev.second)
                       .flag("proven", ev.first + ev.second >= 0.05).done());
        }
        Arr perms;
        for (const auto& x : p.permissions) perms.add(q(x));
        std::string status = net.is_stopped(p.agent_pub) ? "stopped" : e->quarantined ? "quarantined" : "active";
        if (e->quarantined) ++quarantined;
        agents.add(Obj().str("name", p.name).str("id", crypto::fp(p.agent_pub)).str("owner", p.owner_name)
                       .str("owner_key", crypto::fp(p.owner_pub)).str("status", status).str("q_reason", e->q_reason)
                       .str("tag", tag_of(p.name)).num("overall", net.trust_overall(p.agent_pub))
                       .raw("permissions", perms.done()).raw("skills", sk.done()).done());
    }
    int rejects = 0, delivered = 0, evidence = 0;
    for (const auto& e : net.audit().entries()) {
        if (e.action.find("REJECT") != std::string::npos) ++rejects;
        else if (e.action == "DELIVER") ++delivered;
        else if (e.action == "EVIDENCE") ++evidence;
    }
    long bad = net.audit().verify();
    Arr done;
    for (const auto& a : attacks_done_) done.add(q(a));
    return Obj().num("now", static_cast<double>(net.now() - 1000000)).flag("halted", net.is_stopped(""))
        .flag("chain_ok", bad < 0).num("chain_bad", static_cast<double>(bad))
        .num("entries", static_cast<double>(net.audit().entries().size())).num("rejects", rejects)
        .num("delivered", delivered).num("evidence", evidence).num("quarantined", quarantined)
        .raw("attacks_done", done.done()).raw("agents", agents.done()).done();
}

std::string Dashboard::log_json(size_t since) {
    const auto& es = w_->net.audit().entries();
    Arr out;
    for (size_t i = since; i < es.size(); ++i) {
        const auto& e = es[i];
        out.add(Obj().num("seq", static_cast<double>(e.seq)).num("t", static_cast<double>(e.ts - 1000000))
                    .str("actor", e.actor).str("action", e.action).str("detail", e.detail).str("why", e.why)
                    .str("hash", crypto::fp(e.hash)).done());
    }
    return Obj().num("total", static_cast<double>(es.size())).raw("entries", out.done()).done();
}

HttpResponse Dashboard::handle(const HttpRequest& req) {
    std::lock_guard<std::mutex> lock(mu_);
    try {
        return route(req);
    } catch (const std::exception& e) {
        return err(500, e.what());
    }
}

HttpResponse Dashboard::route(const HttpRequest& req) {
    Network& net = w_->net;
    const std::string& p = req.path;
    auto qp = [&](const std::string& k) {
        auto it = req.query.find(k);
        return it == req.query.end() ? std::string() : it->second;
    };

    if (req.method == "GET") {
        if (p == "/" || p == "/index.html") return {200, "text/html", kDashboardHtml};
        if (p == "/api/state") return json(state_json());
        if (p == "/api/log") {
            size_t since = 0;
            try { since = static_cast<size_t>(std::stoul(qp("since").empty() ? "0" : qp("since"))); } catch (...) {}
            return json(log_json(since));
        }
        return err(404, "not found");
    }
    if (req.method != "POST") return err(405, "method not allowed");
    // CSRF guard: browsers cannot add a custom header cross-site without a CORS preflight, which we never allow.
    if (!req.headers.count("x-agentnet")) return err(403, "missing X-AgentNet header");

    auto agent_id = [&](const std::string& name) -> std::string {
        auto* e = net.find_by_name(name);
        return e ? e->cert.profile.agent_pub : "";
    };
    auto ok = [&]() { return json(Obj().flag("ok", true).done()); };

    if (p == "/api/task") {
        RunOptions o;
        o.peer_reviews = true;
        return json(run_json(net, run_team_task(*w_, o)));
    }
    if (p == "/api/canary") {
        std::string id = agent_id(qp("name"));
        if (id.empty()) return err(404, "no such agent");
        std::string detail;
        bool pass = run_canary(*w_, net.find(id)->impl, false, &detail);
        return json(Obj().flag("ok", true).flag("pass", pass).str("detail", detail).str("agent", qp("name")).done());
    }
    if (p.rfind("/api/attack/", 0) == 0) {
        std::string which = p.substr(12);
        if (which != "impersonation" && which != "reviews" && which != "badwork") return err(404, "unknown attack");
        if (attacks_done_.count(which)) return err(409, "this attack already ran on this network - press Reset to rerun it");
        AttackReport r = which == "impersonation" ? attack_impersonation(*w_, false)
                       : which == "reviews"       ? attack_fake_reviews(*w_, false)
                                                  : attack_bad_work(*w_, false);
        attacks_done_.insert(which);
        return json(attack_json(net, r));
    }
    if (p == "/api/stop" || p == "/api/resume" || p == "/api/release") {
        std::string id = agent_id(qp("name"));
        if (id.empty()) return err(404, "no such agent");
        if (p == "/api/stop") net.stop(id, w_->human, "dashboard: operator pressed stop");
        else if (p == "/api/resume") net.resume(id, w_->human);
        else net.release(id, w_->human);
        return ok();
    }
    if (p == "/api/stopall") { net.stop_all(w_->human, "dashboard: kill switch"); return ok(); }
    if (p == "/api/resumeall") { net.resume_all(w_->human); return ok(); }
    if (p == "/api/verify") {
        long bad = net.audit().verify();
        return json(Obj().flag("ok", true).flag("intact", bad < 0).num("bad", static_cast<double>(bad))
                        .num("entries", static_cast<double>(net.audit().entries().size())).done());
    }
    if (p == "/api/tamper") {  // demo: edit history, show that verification breaks, then restore it
        auto& es = net.audit().unsafe_entries();
        if (es.size() < 4) return err(409, "log too short");
        size_t idx = es.size() / 2;
        std::string saved = es[idx].detail;
        es[idx].detail = "nothing suspicious happened here";
        long bad = net.audit().verify();
        es[idx].detail = saved;
        bool restored = net.audit().verify() < 0;
        return json(Obj().flag("ok", true).num("edited", static_cast<double>(idx)).num("broken_at", static_cast<double>(bad))
                        .flag("restored", restored).done());
    }
    if (p == "/api/reset") { reset(); return ok(); }
    return err(404, "not found");
}

// ------------------------------------------------------------------ sockets
namespace {

const char* reason(int s) {
    switch (s) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        default: return "Internal Server Error";
    }
}

void serve_connection(int fd, Dashboard* dash) {
    timeval tv{5, 0};  // idle/preconnected browser sockets must not hang a worker forever
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::string buf;
    char tmp[2048];
    size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos && buf.size() < 16384) {
        ssize_t r = recv(fd, tmp, sizeof(tmp), 0);
        if (r <= 0) { close(fd); return; }
        buf.append(tmp, static_cast<size_t>(r));
        hdr_end = buf.find("\r\n\r\n");
    }
    HttpResponse resp;
    if (hdr_end == std::string::npos) {
        resp = {400, "text/plain", "bad request"};
    } else {
        HttpRequest req;
        std::string head = buf.substr(0, hdr_end);
        size_t eol = head.find("\r\n");
        std::string line = head.substr(0, eol);
        size_t s1 = line.find(' '), s2 = line.find(' ', s1 + 1);
        if (s1 == std::string::npos || s2 == std::string::npos) {
            resp = {400, "text/plain", "bad request"};
        } else {
            req.method = line.substr(0, s1);
            std::string target = line.substr(s1 + 1, s2 - s1 - 1);
            size_t qm = target.find('?');
            req.path = target.substr(0, qm);
            if (qm != std::string::npos) {
                std::string qs = target.substr(qm + 1);
                size_t i = 0;
                while (i <= qs.size()) {
                    size_t amp = qs.find('&', i);
                    std::string kv = qs.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
                    size_t eq = kv.find('=');
                    if (!kv.empty())
                        req.query[url_decode(kv.substr(0, eq))] = eq == std::string::npos ? "" : url_decode(kv.substr(eq + 1));
                    if (amp == std::string::npos) break;
                    i = amp + 1;
                }
            }
            size_t pos = eol == std::string::npos ? head.size() : eol + 2;
            while (pos < head.size()) {
                size_t e2 = head.find("\r\n", pos);
                std::string h = head.substr(pos, e2 == std::string::npos ? std::string::npos : e2 - pos);
                size_t c = h.find(':');
                if (c != std::string::npos) {
                    std::string k = h.substr(0, c);
                    for (auto& ch : k) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    std::string v = h.substr(c + 1);
                    while (!v.empty() && v.front() == ' ') v.erase(v.begin());
                    req.headers[k] = v;
                }
                if (e2 == std::string::npos) break;
                pos = e2 + 2;
            }
            resp = dash->handle(req);
        }
    }
    std::string out = "HTTP/1.1 " + std::to_string(resp.status) + " " + reason(resp.status) + "\r\nContent-Type: " +
                      resp.type + "; charset=utf-8\r\nContent-Length: " + std::to_string(resp.body.size()) +
                      "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n"
                      "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; "
                      "style-src 'unsafe-inline'; connect-src 'self'; img-src data:\r\n\r\n" + resp.body;
    size_t sent = 0;
    while (sent < out.size()) {
        ssize_t w = send(fd, out.data() + sent, out.size() - sent, 0);
        if (w <= 0) break;
        sent += static_cast<size_t>(w);
    }
    close(fd);
}

}  // namespace

int run_server(int port) {
    signal(SIGPIPE, SIG_IGN);
    ui::opts().color = false;  // API strings must be plain text
    ui::opts().fast = true;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { std::perror("socket"); return 1; }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);  // loopback only: not reachable from other machines
    if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::perror("bind (is the port already in use? try --port 8081)");
        return 1;
    }
    listen(srv, 32);
    static Dashboard dash;
    std::cout << "\n  AgentNet dashboard running.\n  Open  http://localhost:" << port
              << "  in your browser.  (Ctrl+C to stop)\n" << std::endl;
    for (;;) {
        int fd = accept(srv, nullptr, nullptr);
        if (fd < 0) continue;
        std::thread(serve_connection, fd, &dash).detach();
    }
}

}  // namespace agentnet
