// Terminal presentation helpers: colours, paced narration, tables. Pacing/colour can be turned
// off (--fast / --no-color) so tests and CI run instantly and produce plain text.
#pragma once
#include <string>
#include <vector>

namespace ui {

struct Options {
    bool fast = false;   // no delays
    bool step = false;   // wait for Enter between scenes (you control the recording pace)
    bool color = true;
    double speed = 1.4;  // >1 slower, <1 faster
};
Options& opts();

std::string col(const std::string& s, const char* code);
std::string green(const std::string& s);
std::string red(const std::string& s);
std::string yellow(const std::string& s);
std::string cyan(const std::string& s);
std::string dim(const std::string& s);
std::string bold(const std::string& s);
std::string magenta(const std::string& s);

void pause_ms(int ms);
void beat(int ms = 700);
void gap();
void banner(const std::string& title, const std::string& subtitle);
void scene(const std::string& title, const std::string& subtitle = "");
void say(const std::string& narration);  // typed-out narration line
void out(const std::string& line);       // immediate line
// Wrapped paragraph: `lead` is printed before the first line, continuation lines are indented to match it.
void para(const std::string& lead, const std::string& text, size_t width = 100);
void ok(const std::string& s);
void bad(const std::string& s);
void warn(const std::string& s);
void table(const std::vector<std::string>& head, const std::vector<std::vector<std::string>>& rows);
void wait_step();

std::string f2(double v);  // two decimals

}  // namespace ui
