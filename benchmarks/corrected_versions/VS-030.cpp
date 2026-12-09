#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
int count_ascii_vowels(const std::string& text){int count=0;for(unsigned char c:text){char x=(char)std::tolower(c);count+=x=='a'||x=='e'||x=='i'||x=='o'||x=='u';}return count;}
