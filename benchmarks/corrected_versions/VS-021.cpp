#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int days_in_month(int year,int month){static const int days[]={31,28,31,30,31,30,31,31,30,31,30,31};if(month==2){bool leap=year%400==0||(year%4==0&&year%100!=0);return leap?29:28;}return days[month-1];}
