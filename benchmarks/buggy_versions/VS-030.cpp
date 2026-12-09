#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int count_ascii_vowels(const std::string& text){int count=0;for(char c:text)count+=c=='a'||c=='e'||c=='i'||c=='o'||c=='u';return count;}
