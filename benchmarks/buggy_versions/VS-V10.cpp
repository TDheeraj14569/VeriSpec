#include <cstddef>
#include <vector>
int max_frequency(const std::vector<int>& arr) {
    if (arr.empty()) return 1;
    int best = 1;
    for (std::size_t i = 0; i < arr.size(); ++i) {
        int c = 0;
        for (std::size_t j = 0; j < arr.size(); ++j) if (arr[i] == arr[j]) ++c;
        if (c > best) best = c;
    }
    return best;
}
