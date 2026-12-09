#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int positive_modulo(int value,int modulus){int r=value%modulus;return r<0?r+modulus:r;}
