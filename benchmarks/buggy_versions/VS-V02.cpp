#include <cstddef>
#include <vector>
long long prefix_sum_k(const std::vector<int>& arr, int k) {
    if (k <= 0 || static_cast<std::size_t>(k) > arr.size()) return 0;
    long long total = 0;
    for (std::size_t i = 0; i < static_cast<std::size_t>(k); ++i) total += arr[i];
    return total;
}
