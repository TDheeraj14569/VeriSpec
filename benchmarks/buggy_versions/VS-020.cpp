#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int count_digits(int value){int count=0;while(value){value/=10;++count;}return count;}
