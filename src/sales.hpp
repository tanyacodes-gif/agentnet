// The demo task domain: a made-up sales dataset that can be analysed and, crucially,
// independently RE-CHECKED. Checkable work is what makes "bad work" detectable.
#pragma once
#include <cmath>
#include <cstdio>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace agentnet::sales {

struct Analysis {
    double total = 0;
    std::string top_region;
    double avg_order = 0;
    bool valid = false;
};

inline std::string money(double v) {
    char b[64];
    std::snprintf(b, sizeof(b), "%.2f", v);
    return b;
}

inline std::vector<std::string> lines(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string l;
    while (std::getline(ss, l)) out.push_back(l);
    return out;
}

// Deterministic made-up CSV: region,units,unit_price
inline std::string make_dataset(unsigned seed, int rows = 12) {
    static const char* regions[] = {"North", "South", "East", "West"};
    unsigned long long x = 0x9E3779B97F4A7C15ULL ^ (static_cast<unsigned long long>(seed) * 0xBF58476D1CE4E5B9ULL);
    auto next = [&x]() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        return x;
    };
    std::string csv = "region,units,unit_price\n";
    for (int i = 0; i < rows; ++i) {
        int units = 20 + static_cast<int>(next() % 180);
        int price = 10 + static_cast<int>(next() % 80);
        csv += std::string(regions[next() % 4]) + "," + std::to_string(units) + "," + std::to_string(price) + "\n";
    }
    return csv;
}

inline Analysis analyze(const std::string& csv) {
    Analysis a;
    std::map<std::string, double> by_region;
    int n = 0;
    bool header = true;
    for (const auto& l : lines(csv)) {
        if (header) { header = false; continue; }
        if (l.empty()) continue;
        std::stringstream ss(l);
        std::string region, u, p;
        if (!std::getline(ss, region, ',') || !std::getline(ss, u, ',') || !std::getline(ss, p, ',')) continue;
        double rev = std::stod(u) * std::stod(p);
        by_region[region] += rev;
        a.total += rev;
        ++n;
    }
    if (n == 0) return a;
    double best = -1;
    for (const auto& [r, v] : by_region)
        if (v > best) { best = v; a.top_region = r; }
    a.avg_order = a.total / n;
    a.valid = true;
    return a;
}

inline std::string render(const Analysis& a) {
    return "total_revenue=" + money(a.total) + "\ntop_region=" + a.top_region + "\navg_order=" + money(a.avg_order) +
           "\n";
}

inline Analysis parse(const std::string& s) {
    Analysis a;
    int got = 0;
    try {
        for (const auto& l : lines(s)) {
            auto eq = l.find('=');
            if (eq == std::string::npos) continue;
            std::string k = l.substr(0, eq), v = l.substr(eq + 1);
            if (k == "total_revenue") { a.total = std::stod(v); ++got; }
            else if (k == "top_region") { a.top_region = v; ++got; }
            else if (k == "avg_order") { a.avg_order = std::stod(v); ++got; }
        }
    } catch (...) { return Analysis{}; }
    a.valid = got == 3;
    return a;
}

inline bool same(const Analysis& x, const Analysis& y) {
    return x.valid && y.valid && std::fabs(x.total - y.total) < 0.01 && x.top_region == y.top_region &&
           std::fabs(x.avg_order - y.avg_order) < 0.01;
}

// Multi-part message bodies: "###NAME\n<content>\n" blocks.
using Parts = std::vector<std::pair<std::string, std::string>>;
inline std::string pack(const Parts& parts) {
    std::string s;
    for (const auto& [k, v] : parts) s += "###" + k + "\n" + v + (v.empty() || v.back() != '\n' ? "\n" : "");
    return s;
}
inline std::map<std::string, std::string> unpack(const std::string& s) {
    std::map<std::string, std::string> out;
    std::string key;
    for (const auto& l : lines(s)) {
        if (l.rfind("###", 0) == 0) { key = l.substr(3); out[key] = ""; }
        else if (!key.empty()) out[key] += l + "\n";
    }
    return out;
}

inline std::string write_report(const Analysis& a) {
    return "SALES BRIEF\nTotal revenue: INR " + money(a.total) + "\nTop region: " + a.top_region +
           "\nAverage order value: INR " + money(a.avg_order) + "\nRecommendation: focus next campaign on " +
           a.top_region + ".\n";
}

}  // namespace agentnet::sales
