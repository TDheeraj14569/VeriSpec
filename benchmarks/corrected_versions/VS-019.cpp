#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int reverse_digits(int value){int sign=value<0?-1:1;long long n=std::llabs((long long)value),out=0;while(n){out=out*10+n%10;n/=10;}return (int)(sign*out);}
