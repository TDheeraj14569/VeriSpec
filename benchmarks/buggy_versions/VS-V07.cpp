#include <cstddef>
#include <string>
int count_runs(const std::string& text) {
    int runs = 1;
    for (std::size_t i = 1; i < text.size(); ++i) if (text[i] != text[i - 1]) ++runs;
    return runs;
}
