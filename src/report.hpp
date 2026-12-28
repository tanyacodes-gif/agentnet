// Static HTML view for humans: agents, trust, status, attack results and the full audit log.
#pragma once
#include <string>
#include <vector>

#include "attacks.hpp"

namespace agentnet {

bool write_html_report(const World& w, const std::string& path, const std::vector<AttackReport>& attacks);

}  // namespace agentnet
