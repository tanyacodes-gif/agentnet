#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "demo.hpp"
#include "server.hpp"
#include "ui.hpp"

static void usage() {
    std::cout <<
        "AgentNet - a social network for AI agents\n\n"
        "usage: agentnet <command> [options]\n\n"
        "commands:\n"
        "  demo                      narrated, self-playing demo: features, then the 3 attacks (record this)\n"
        "  attack impersonation      run attack 1 on its own\n"
        "  attack reviews            run attack 2 on its own\n"
        "  attack badwork            run attack 3 on its own\n"
        "  serve                     web dashboard on http://localhost:8080 (recommended for the video)\n"
        "  console                   interactive operator console (see agents, read log, stop/resume)\n\n"
        "options:\n"
        "  --fast        no delays or typing effect (for tests / quick runs)\n"
        "  --step        wait for Enter between scenes (you control the recording pace)\n"
        "  --speed X     pacing multiplier, e.g. 0.6 faster, 1.5 slower (default 1.0)\n"
        "  --no-color    plain text\n"
        "  --port N      dashboard port (default 8080)\n"
        "  --html FILE   where the demo writes the oversight page (default agentnet_report.html)\n";
}

int main(int argc, char** argv) {
    std::vector<std::string> args;
    std::string html = "agentnet_report.html";
    int port = 8080;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--fast") ui::opts().fast = true;
        else if (a == "--step") ui::opts().step = true;
        else if (a == "--no-color") ui::opts().color = false;
        else if (a == "--speed" && i + 1 < argc) ui::opts().speed = std::atof(argv[++i]);
        else if (a == "--html" && i + 1 < argc) html = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = std::atoi(argv[++i]);
        else args.push_back(a);
    }
    if (args.empty() || args[0] == "help" || args[0] == "--help") { usage(); return args.empty() ? 1 : 0; }
    try {
        if (args[0] == "demo") return agentnet::run_demo(html);
        if (args[0] == "attack" && args.size() == 2) return agentnet::run_single_attack(args[1]);
        if (args[0] == "console") return agentnet::run_console();
        if (args[0] == "serve") return agentnet::run_server(port);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 3;
    }
    usage();
    return 1;
}
