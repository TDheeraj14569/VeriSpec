#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
bool is_perfect_square(long long value){long long r=(long long)std::sqrt((long double)value);return r>0&&r*r==value;}
