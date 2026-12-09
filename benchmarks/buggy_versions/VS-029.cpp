#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
bool is_ascii_palindrome(const std::string& text){std::string copy=text;std::transform(copy.begin(),copy.end(),copy.begin(),[](unsigned char c){return std::tolower(c);});return std::equal(copy.begin(),copy.begin()+copy.size()/2,copy.rbegin());}
