#include <unordered_map>
#include <vector>
int max_frequency(const std::vector<int>& arr) {
    if (arr.empty()) return 0;
    std::unordered_map<int, int> counts;
    int best = 0;
    for (int v : arr) {
        int c = ++counts[v];
        if (c > best) best = c;
    }
    return best;
}
