#include "ui.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <thread>

namespace ui {

static std::vector<std::string> wrap(const std::string& s, size_t width);
static size_t vis_len(const std::string& s);

Options& opts() {
    static Options o;
    return o;
}

std::string col(const std::string& s, const char* code) {
    if (!opts().color) return s;
    return std::string("\033[") + code + "m" + s + "\033[0m";
}
std::string green(const std::string& s) { return col(s, "32"); }
std::string red(const std::string& s) { return col(s, "31;1"); }
std::string yellow(const std::string& s) { return col(s, "33"); }
std::string cyan(const std::string& s) { return col(s, "36"); }
std::string dim(const std::string& s) { return col(s, "2"); }
std::string bold(const std::string& s) { return col(s, "1"); }
std::string magenta(const std::string& s) { return col(s, "35;1"); }

std::string f2(double v) {
    char b[32];
    std::snprintf(b, sizeof(b), "%.2f", v);
    return b;
}

void pause_ms(int ms) {
    if (opts().fast) return;
    std::cout.flush();
    std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<int>(ms * opts().speed)));
}
void beat(int ms) { pause_ms(ms); }
void gap() { std::cout << "\n"; }

void out(const std::string& line) {
    std::cout << line << "\n";
    std::cout.flush();
}

void say(const std::string& text) {
    // wrap at ~104 columns, continuation lines indented under the text
    std::vector<std::string> lines = wrap(text, 104);
    for (size_t li = 0; li < lines.size(); ++li) {
        std::cout << (li == 0 ? col("  >> ", "36;1") : std::string("     "));
        if (opts().fast) {
            std::cout << cyan(lines[li]) << "\n";
            continue;
        }
        if (opts().color) std::cout << "\033[36m";
        for (char c : lines[li]) {
            std::cout << c;
            std::cout.flush();
            // do not pause in the middle of UTF-8 multibyte sequences
            if ((static_cast<unsigned char>(c) & 0xC0) != 0x80) pause_ms(9);
        }
        if (opts().color) std::cout << "\033[0m";
        std::cout << "\n";
    }
    pause_ms(450);
}

void para(const std::string& lead, const std::string& text, size_t width) {
    size_t lead_len = 0;
    for (size_t i = 0; i < lead.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(lead[i]);
        if (c == 0x1b) { while (i < lead.size() && lead[i] != 'm') ++i; continue; }
        if ((c & 0xC0) != 0x80) ++lead_len;
    }
    auto lines = wrap(text, width);
    for (size_t i = 0; i < lines.size(); ++i) out((i == 0 ? lead : std::string(lead_len, ' ')) + lines[i]);
}

void ok(const std::string& s) { out("  " + green("[ OK ] ") + s); }
void bad(const std::string& s) { out("  " + red("[ !! ] ") + s); }
void warn(const std::string& s) { out("  " + yellow("[ .. ] ") + s); }

void banner(const std::string& title, const std::string& subtitle) {
    std::string line(72, '=');
    gap();
    out(magenta(line));
    out(magenta("  " + title));
    if (!subtitle.empty()) out(dim("  " + subtitle));
    out(magenta(line));
    pause_ms(1500);
}

void wait_step() {
    if (!opts().step) return;
    std::cout << dim("\n  [press Enter to continue]") << std::flush;
    std::string s;
    std::getline(std::cin, s);
}

void scene(const std::string& title, const std::string& subtitle) {
    wait_step();
    pause_ms(900);
    gap();
    out(bold(cyan(std::string(72, '-'))));
    out(bold("  " + title));
    if (!subtitle.empty()) out(dim("  " + subtitle));
    out(bold(cyan(std::string(72, '-'))));
    pause_ms(900);
}

static size_t vis_len(const std::string& s) {
    size_t n = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == 0x1b) {  // skip ANSI escape
            while (i < s.size() && s[i] != 'm') ++i;
            continue;
        }
        if ((c & 0xC0) != 0x80) ++n;
    }
    return n;
}

// Word-wrap plain text to `width` visible columns. Text containing ANSI escapes is left alone.
static std::vector<std::string> wrap(const std::string& s, size_t width) {
    if (s.find('\033') != std::string::npos || vis_len(s) <= width) return {s};
    std::vector<std::string> lines;
    std::string cur;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find(' ', i);
        std::string word = s.substr(i, j == std::string::npos ? std::string::npos : j - i);
        if (!cur.empty() && vis_len(cur) + 1 + vis_len(word) > width) {
            lines.push_back(cur);
            cur.clear();
        }
        cur += (cur.empty() ? "" : " ") + word;
        if (j == std::string::npos) break;
        i = j + 1;
    }
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

void table(const std::vector<std::string>& head, const std::vector<std::vector<std::string>>& rows) {
    const size_t kMaxCol = 36;
    std::vector<size_t> w(head.size());
    for (size_t i = 0; i < head.size(); ++i) w[i] = vis_len(head[i]);
    for (const auto& r : rows)
        for (size_t i = 0; i < r.size() && i < w.size(); ++i) {
            size_t len = vis_len(r[i]);
            w[i] = std::max(w[i], std::min(len, kMaxCol));
        }
    std::string hl = "  ", sep = "  ";
    for (size_t i = 0; i < head.size(); ++i) {
        hl += bold(head[i]) + std::string(w[i] - vis_len(head[i]), ' ') + "  ";
        sep += std::string(w[i], '-') + "  ";
    }
    out(hl);
    out(dim(sep));
    for (const auto& r : rows) {
        std::vector<std::vector<std::string>> cells(head.size());
        size_t height = 1;
        for (size_t i = 0; i < head.size(); ++i) {
            cells[i] = wrap(i < r.size() ? r[i] : "", w[i]);
            height = std::max(height, cells[i].size());
        }
        for (size_t h = 0; h < height; ++h) {
            std::string l = "  ";
            for (size_t i = 0; i < head.size(); ++i) {
                std::string c = h < cells[i].size() ? cells[i][h] : "";
                l += c + std::string(w[i] > vis_len(c) ? w[i] - vis_len(c) : 0, ' ') + "  ";
            }
            while (!l.empty() && l.back() == ' ') l.pop_back();
            out(l);
        }
        pause_ms(120);
    }
}

}  // namespace ui
