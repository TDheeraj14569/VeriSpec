#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int clamp_value(int value,int lower,int upper){return std::max(lower,std::min(value,upper));}
