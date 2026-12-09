#include <cstddef>
#include <vector>
long long prefix_sum_k(const std::vector<int>& arr, int k) {
    if (k <= 0 || arr.empty()) return 0;
    std::size_t limit = static_cast<std::size_t>(k) < arr.size() ? static_cast<std::size_t>(k) : arr.size();
    long long total = 0;
    for (std::size_t i = 0; i < limit; ++i) total += static_cast<long long>(arr[i]);
    return total;
}
