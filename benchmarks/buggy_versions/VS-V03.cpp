#include <cstddef>
#include <vector>
int count_unique_values(const std::vector<int>& arr) {
    int uniq = 1;
    for (std::size_t i = 1; i < arr.size(); ++i) if (arr[i] != arr[i - 1]) ++uniq;
    return uniq;
}
