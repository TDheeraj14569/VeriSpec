#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
long long fibonacci_value(int index){long long a=0,b=1;for(int i=0;i<index-1;++i){long long next=a+b;a=b;b=next;}return index==0?0:a;}
