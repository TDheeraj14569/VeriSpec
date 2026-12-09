#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
bool is_ascii_palindrome(const std::string& text){return std::equal(text.begin(),text.begin()+text.size()/2,text.rbegin());}
