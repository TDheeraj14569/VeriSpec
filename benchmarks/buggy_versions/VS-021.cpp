#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int days_in_month(int year,int month){(void)year;static const int days[]={31,28,31,30,31,30,31,31,30,31,30,31};return days[month-1];}
