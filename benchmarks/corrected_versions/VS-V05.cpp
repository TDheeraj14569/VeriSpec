#include <cstddef>
#include <vector>
long long max_window_sum(const std::vector<int>& arr, int k) {
    if (k <= 0 || static_cast<std::size_t>(k) > arr.size()) return 0;
    std::size_t win = static_cast<std::size_t>(k);
    long long current = 0;
    for (std::size_t i = 0; i < win; ++i) current += arr[i];
    long long best = current;
    for (std::size_t i = win; i < arr.size(); ++i) {
        current += static_cast<long long>(arr[i]) - static_cast<long long>(arr[i - win]);
        if (current > best) best = current;
    }
    return best;
}
