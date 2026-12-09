#include <cstdlib>
#include <string>
int parse_nonneg_decimal(const std::string& text) {
    if (text.empty()) return -1;
    return std::atoi(text.c_str());
}
