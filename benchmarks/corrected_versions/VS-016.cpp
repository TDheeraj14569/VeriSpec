#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int floor_division(int dividend,int divisor){int q=dividend/divisor,r=dividend%divisor;if(r&&((r<0)!=(divisor<0)))--q;return q;}
