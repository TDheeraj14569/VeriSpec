#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int gcd_value(int left,int right){while(right){int r=left%right;left=right;right=r;}return right;}
