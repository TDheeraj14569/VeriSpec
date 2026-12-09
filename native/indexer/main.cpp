#include <cctype>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
struct Token { std::string text; unsigned line; bool identifier; };

std::string jsonEscape(const std::string &value) {
  std::string out;
  for (unsigned char ch : value) {
    if (ch == '"' || ch == '\\') { out += '\\'; out += static_cast<char>(ch); }
    else if (ch == '\n') out += "\\n";
    else if (ch == '\r') out += "\\r";
    else if (ch == '\t') out += "\\t";
    else if (ch >= 0x20) out += static_cast<char>(ch);
  }
  return out;
}

bool isIdentifierStart(char ch) { return std::isalpha(static_cast<unsigned char>(ch)) || ch == '_'; }
bool isIdentifierPart(char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_'; }

std::vector<Token> lex(const std::string &source) {
  std::vector<Token> result;
  unsigned line = 1;
  for (std::size_t i = 0; i < source.size();) {
    const char ch = source[i];
    if (ch == '\n') { ++line; ++i; continue; }
    if (std::isspace(static_cast<unsigned char>(ch))) { ++i; continue; }
    if (ch == '/' && i + 1 < source.size() && source[i + 1] == '/') {
      i += 2; while (i < source.size() && source[i] != '\n') ++i; continue;
    }
    if (ch == '/' && i + 1 < source.size() && source[i + 1] == '*') {
      i += 2;
      while (i + 1 < source.size() && !(source[i] == '*' && source[i + 1] == '/')) {
        if (source[i] == '\n') ++line;
        ++i;
      }
      i = i + 1 < source.size() ? i + 2 : source.size();
      continue;
    }
    if (ch == '"' || ch == '\'') {
      const char quote = ch; ++i;
      while (i < source.size()) {
        if (source[i] == '\\' && i + 1 < source.size()) { i += 2; continue; }
        if (source[i] == '\n') ++line;
        if (source[i++] == quote) break;
      }
      continue;
    }
    const unsigned tokenLine = line;
    if (isIdentifierStart(ch)) {
      const std::size_t start = i++;
      while (i < source.size() && isIdentifierPart(source[i])) ++i;
      result.push_back({source.substr(start, i - start), tokenLine, true});
      continue;
    }
    if (ch == ':' && i + 1 < source.size() && source[i + 1] == ':') {
      result.push_back({"::", tokenLine, false}); i += 2; continue;
    }
    result.push_back({std::string(1, ch), tokenLine, false});
    ++i;
  }
  return result;
}

bool excluded(const std::string &name) {
  return name == "if" || name == "for" || name == "while" || name == "switch" ||
         name == "catch" || name == "sizeof" || name == "alignof" || name == "return" ||
         name == "static_cast" || name == "dynamic_cast" || name == "reinterpret_cast" ||
         name == "const_cast" || name == "decltype" || name == "new" || name == "delete";
}

bool plausiblePrefix(const std::vector<Token> &tokens, std::size_t index) {
  if (index == 0) return false;
  const auto &previous = tokens[index - 1].text;
  if (previous == "::") return index >= 2 && tokens[index - 2].identifier;
  return tokens[index - 1].identifier || previous == "*" || previous == "&" ||
         previous == ">" || previous == "]";
}

void printRecord(const std::string &kind, const std::string &name,
                 const std::string &file, unsigned line) {
  std::cout << "{\"kind\":\"" << kind << "\",\"name\":\"" << jsonEscape(name)
            << "\",\"file\":\"" << jsonEscape(file) << "\",\"line\":" << line << "}\n";
}
} // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "Usage: verispec-indexer <C++ source file>\n";
    return 2;
  }
  const std::string path = argv[1];
  std::ifstream input(path, std::ios::binary);
  if (!input) { std::cerr << "Could not open source file.\n"; return 2; }
  std::string source((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
  if (source.size() > 2'000'000) { std::cerr << "Source exceeds 2 MB limit.\n"; return 2; }

  const auto tokens = lex(source);
  std::cout << "{\"kind\":\"index_mode\",\"mode\":\"reduced_lexical\",\"semantic_ast\":false}\n";
  for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
    if (!tokens[i].identifier || excluded(tokens[i].text) || tokens[i + 1].text != "(" ||
        !plausiblePrefix(tokens, i)) continue;
    int depth = 1;
    std::size_t end = i + 2;
    for (; end < tokens.size() && depth; ++end) {
      if (tokens[end].text == "(") ++depth;
      else if (tokens[end].text == ")") --depth;
    }
    if (depth != 0 || end >= tokens.size()) continue;
    if (tokens[end].text != "{" && tokens[end].text != ";") continue;
    std::string name = tokens[i].text;
    if (i >= 2 && tokens[i - 1].text == "::" && tokens[i - 2].identifier)
      name = tokens[i - 2].text + "::" + name;
    printRecord(tokens[end].text == "{" ? "function_definition_hint" : "function_declaration_hint",
                name, path, tokens[i].line);
  }
  return 0;
}
