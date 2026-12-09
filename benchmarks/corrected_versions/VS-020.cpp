#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int count_digits(int value){long long n=std::llabs((long long)value);int count=1;while(n>=10){n/=10;++count;}return count;}
