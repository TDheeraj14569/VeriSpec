#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int first_index(const std::vector<int>& values,int target){for(int i=0;i<(int)values.size();++i)if(values[i]==target)return i;return -1;}
