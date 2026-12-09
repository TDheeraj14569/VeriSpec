#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int longest_increasing_run(const std::vector<int>& values){if(values.empty())return 0;int current=1,best=1;for(size_t i=1;i<values.size();++i){current=values[i]>=values[i-1]?current+1:1;best=std::max(best,current);}return best;}
