#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
bool is_power_of_two(unsigned int value){return value>0&&(value&(value-1))==1;}
