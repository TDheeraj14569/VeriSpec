#include <string>
bool is_balanced_parens(const std::string& expr) {
    int depth = 0;
    for (char ch : expr) { if (ch == '(') ++depth; else if (ch == ')') --depth; }
    return depth == 0;
}
