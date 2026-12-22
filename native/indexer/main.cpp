#include <cctype>
#include <cstdio>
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
    else if (ch == '\b') out += "\\b";
    else if (ch == '\f') out += "\\f";
    else if (ch < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
      out += buf;
    } else out += static_cast<char>(ch);
  }
  return out;
}

bool isIdentifierStart(char ch) { return std::isalpha(static_cast<unsigned char>(ch)) || ch == '_'; }
bool isIdentifierPart(char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_'; }

bool isRawStringPrefix(const std::string &source, std::size_t idx, std::size_t &quotePos) {
  auto isBoundary = [&](std::size_t pos) {
    return pos == 0 || !isIdentifierPart(source[pos - 1]);
  };
  if (idx + 1 < source.size() && source[idx] == 'R' && source[idx + 1] == '"' && isBoundary(idx)) {
    quotePos = idx + 1;
    return true;
  }
  for (const char *pfx : {"u8R\"", "LR\"", "uR\"", "UR\""}) {
    const std::string p(pfx);
    if (idx + p.size() <= source.size() && source.compare(idx, p.size(), p) == 0 && isBoundary(idx)) {
      quotePos = idx + p.size() - 1;
      return true;
    }
  }
  return false;
}

std::vector<Token> lex(const std::string &source) {
  std::vector<Token> result;
  unsigned line = 1;
  bool atLineStart = true;
  for (std::size_t i = 0; i < source.size();) {
    const char ch = source[i];
    if (ch == '\n') { ++line; ++i; atLineStart = true; continue; }
    if (std::isspace(static_cast<unsigned char>(ch))) { ++i; continue; }
    if (ch == '/' && i + 1 < source.size() && source[i + 1] == '/') {
      i += 2;
      while (i < source.size()) {
        if (source[i] == '\n') {
          std::size_t prev = i;
          bool spliced = false;
          if (prev > 0 && source[prev - 1] == '\r') --prev;
          if (prev > 0 && source[prev - 1] == '\\') spliced = true;
          ++line; ++i;
          if (!spliced) break;
          continue;
        }
        ++i;
      }
      atLineStart = true;
      continue;
    }
    if (ch == '/' && i + 1 < source.size() && source[i + 1] == '*') {
      i += 2;
      while (i + 1 < source.size() && !(source[i] == '*' && source[i + 1] == '/')) {
        if (source[i] == '\n') { ++line; atLineStart = true; }
        ++i;
      }
      i = i + 1 < source.size() ? i + 2 : source.size();
      continue;
    }
    if (atLineStart && ch == '#') {
      ++i;
      while (i < source.size()) {
        if (source[i] == '\n') {
          std::size_t prev = i;
          bool spliced = false;
          if (prev > 0 && source[prev - 1] == '\r') --prev;
          if (prev > 0 && source[prev - 1] == '\\') spliced = true;
          ++line; ++i;
          if (!spliced) break;
          continue;
        }
        ++i;
      }
      atLineStart = true;
      continue;
    }
    atLineStart = false;
    std::size_t quotePos = 0;
    if (isRawStringPrefix(source, i, quotePos)) {
      std::size_t openParen = source.find('(', quotePos + 1);
      if (openParen != std::string::npos && (openParen - (quotePos + 1)) <= 16) {
        std::string delim = ")" + source.substr(quotePos + 1, openParen - (quotePos + 1)) + "\"";
        std::size_t endPos = source.find(delim, openParen + 1);
        std::size_t limit = (endPos == std::string::npos) ? source.size() : (endPos + delim.size());
        for (std::size_t k = i; k < limit; ++k) if (source[k] == '\n') ++line;
        i = limit;
        continue;
      }
    }
    if (ch == '"' || ch == '\'') {
      const char quote = ch; ++i;
      while (i < source.size()) {
        if (source[i] == '\n') break;
        if (source[i] == '\\' && i + 1 < source.size()) {
          if (source[i + 1] == '\n') ++line;
          i += 2;
          continue;
        }
        if (source[i++] == quote) break;
      }
      continue;
    }
    const unsigned tokenLine = line;
    if (std::isdigit(static_cast<unsigned char>(ch))) {
      const std::size_t start = i++;
      while (i < source.size()) {
        const char nc = source[i];
        if ((nc == 'e' || nc == 'E' || nc == 'p' || nc == 'P') && i + 1 < source.size() &&
            (source[i + 1] == '+' || source[i + 1] == '-')) {
          i += 2;
        } else if (std::isalnum(static_cast<unsigned char>(nc)) || nc == '_') {
          ++i;
        } else if (nc == '\'' && i + 1 < source.size() && std::isxdigit(static_cast<unsigned char>(source[i + 1]))) {
          ++i;
        } else {
          break;
        }
      }
      result.push_back({source.substr(start, i - start), tokenLine, false});
      continue;
    }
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
  return name == "if" || name == "else" || name == "for" || name == "while" || name == "switch" ||
         name == "case" || name == "do" || name == "catch" || name == "throw" || name == "sizeof" ||
         name == "alignof" || name == "typeid" || name == "noexcept" || name == "return" ||
         name == "co_return" || name == "co_await" || name == "co_yield" ||
         name == "static_cast" || name == "dynamic_cast" || name == "reinterpret_cast" ||
         name == "const_cast" || name == "decltype" || name == "new" || name == "delete";
}

bool plausiblePrefix(const std::vector<Token> &tokens, std::size_t index) {
  if (index == 0) return false;
  const auto &previous = tokens[index - 1].text;
  if (previous == "::") return index >= 2 && tokens[index - 2].identifier && !excluded(tokens[index - 2].text);
  if (excluded(previous)) return false;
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
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) { std::cerr << "Could not open source file.\n"; return 2; }
  const std::streampos endPos = input.tellg();
  if (endPos < 0 || static_cast<unsigned long long>(endPos) > 2'000'000ULL) {
    std::cerr << "Source exceeds 2 MB limit.\n";
    return 2;
  }
  input.seekg(0, std::ios::beg);
  std::string source;
  source.reserve(static_cast<std::size_t>(endPos));
  char chunk[8192];
  while (input.read(chunk, sizeof(chunk)) || input.gcount() > 0) {
    const auto got = static_cast<std::size_t>(input.gcount());
    if (source.size() + got > 2'000'000ULL) {
      std::cerr << "Source exceeds 2 MB limit.\n";
      return 2;
    }
    source.append(chunk, got);
    if (!input) break;
  }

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
