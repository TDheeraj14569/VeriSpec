#include <algorithm>
#include <cstddef>
#include <vector>
int count_unique_values(const std::vector<int>& arr) {
    if (arr.empty()) return 0;
    std::vector<int> copy = arr;
    std::sort(copy.begin(), copy.end());
    int uniq = 1;
    for (std::size_t i = 1; i < copy.size(); ++i) {
        if (copy[i] != copy[i - 1]) ++uniq;
    }
    return uniq;
}
