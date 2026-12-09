#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
long long maximum_subarray_sum(const std::vector<int>& values){long long current=0,best=0;for(int x:values){current=std::max(0LL,current+x);best=std::max(best,current);}return best;}
