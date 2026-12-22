#include <cstddef>
#include <vector>
int first_ge_index(const std::vector<int>& sorted_arr, int target) {
    for (std::size_t i = 0; i < sorted_arr.size(); ++i) if (sorted_arr[i] == target) return static_cast<int>(i);
    return -1;
}
