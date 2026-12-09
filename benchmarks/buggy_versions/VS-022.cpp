#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int count_occurrences(const std::vector<int>& values,int target){for(int x:values)if(x==target)return 1;return 0;}
