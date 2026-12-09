#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
long long lcm_value(int left,int right){if(!left||!right)return 0;return (long long)left/std::gcd(left,right)*right;}
