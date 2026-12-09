#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
bool is_nondecreasing(const std::vector<int>& values){for(size_t i=1;i<values.size();++i)if(values[i]<=values[i-1])return false;return true;}
