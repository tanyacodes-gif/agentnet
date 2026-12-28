// Local web dashboard: a tiny HTTP server (POSIX sockets, no dependencies) that exposes the network as a
// JSON API and serves one embedded single-page UI. It binds to 127.0.0.1 only.
#pragma once
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>

#include "attacks.hpp"

namespace agentnet {

struct HttpRequest {
    std::string method, path;
    std::map<std::string, std::string> query, headers;  // header names are lower-case
};
struct HttpResponse {
    int status = 200;
    std::string type = "application/json";
    std::string body;
};

// All dashboard behaviour, independent of sockets (so it can be tested directly).
class Dashboard {
public:
    Dashboard();
    HttpResponse handle(const HttpRequest& req);

private:
    HttpResponse route(const HttpRequest& req);
    void reset();
    std::string state_json();
    std::string log_json(size_t since);
    std::string tag_of(const std::string& name) const;

    std::unique_ptr<World> w_;
    std::set<std::string> attacks_done_;
    std::mutex mu_;
};

// Blocks forever serving the dashboard. Returns non-zero if the port cannot be opened.
int run_server(int port);

}  // namespace agentnet
