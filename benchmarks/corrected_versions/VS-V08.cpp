#include <string>
bool is_balanced_parens(const std::string& expr) {
    int depth = 0;
    for (char ch : expr) {
        if (ch == '(') ++depth;
        else if (ch == ')') {
            if (depth == 0) return false;
            --depth;
        }
    }
    return depth == 0;
}
