#include <cstddef>
#include <vector>
long long max_window_sum(const std::vector<int>& arr, int k) {
    if (k <= 0 || static_cast<std::size_t>(k) > arr.size()) return 0;
    long long best = 0, current = 0;
    for (std::size_t i = 0; i < static_cast<std::size_t>(k); ++i) current += arr[i];
    if (current > best) best = current;
    for (std::size_t i = static_cast<std::size_t>(k); i < arr.size(); ++i) {
        current += arr[i] - arr[i - static_cast<std::size_t>(k)];
        if (current > best) best = current;
    }
    return best;
}
