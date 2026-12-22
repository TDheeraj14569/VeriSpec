#include <cstddef>
#include <vector>
int first_ge_index(const std::vector<int>& sorted_arr, int target) {
    std::size_t lo = 0, hi = sorted_arr.size();
    while (lo < hi) {
        std::size_t mid = lo + (hi - lo) / 2;
        if (sorted_arr[mid] >= target) hi = mid;
        else lo = mid + 1;
    }
    return lo < sorted_arr.size() ? static_cast<int>(lo) : -1;
}
