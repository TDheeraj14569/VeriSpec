#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int count_occurrences(const std::vector<int>& values,int target){int count=0;for(int x:values)count+=x==target;return count;}
