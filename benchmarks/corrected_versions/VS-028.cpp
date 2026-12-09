#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
std::vector<int> unique_in_order(const std::vector<int>& values){std::vector<int> out;for(int x:values)if(std::find(out.begin(),out.end(),x)==out.end())out.push_back(x);return out;}
