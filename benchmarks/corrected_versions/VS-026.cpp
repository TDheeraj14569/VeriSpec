#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
long long maximum_subarray_sum(const std::vector<int>& values){long long current=values[0],best=values[0];for(size_t i=1;i<values.size();++i){current=std::max((long long)values[i],current+values[i]);best=std::max(best,current);}return best;}
