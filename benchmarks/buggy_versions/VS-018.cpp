#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int digit_sum(int value){int total=0;while(value>0){total+=value%10;value/=10;}return total;}
