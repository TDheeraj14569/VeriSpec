#include <limits>
#include <string>
int parse_nonneg_decimal(const std::string& text) {
    if (text.empty()) return -1;
    long long acc = 0;
    for (char ch : text) {
        if (ch < '0' || ch > '9') return -1;
        acc = acc * 10 + (ch - '0');
        if (acc > std::numeric_limits<int>::max()) return -1;
    }
    return static_cast<int>(acc);
}
