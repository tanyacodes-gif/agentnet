#pragma once
#include <string>

namespace agentnet {

// The self-playing narrated demo: features first, then the three attacks one by one.
int run_demo(const std::string& html_path);

// A single attack on a fresh seeded network ("impersonation" | "reviews" | "badwork").
int run_single_attack(const std::string& which);

// Interactive operator console (list agents, read the log, stop/resume agents, run tasks).
int run_console();

}  // namespace agentnet
