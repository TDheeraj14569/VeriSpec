#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
bool is_prime(int value){if(value<2)return false;for(int d=2;1LL*d*d<=value;++d)if(value%d==0)return false;return true;}
