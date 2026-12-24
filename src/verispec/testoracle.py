from __future__ import annotations

import ast
import math
import re
import secrets
import shutil
import struct
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import errors as hypothesis_errors
from hypothesis import seed as hypothesis_seed
from hypothesis import strategies as st

from .expressions import (
    ExpressionError,
    eval_restricted_expression,
    parse_restricted_expression,
    to_cpp_expression,
    to_z3_expression,
)
from .sandbox import verify_cpp_isolated_worker, verify_cpp_rapidcheck

_FLT_MAX = 3.4028234663852886e+38
_MAX_STRING_BYTES = 65_536
_MAX_VECTOR_ELEMENTS = 4096
_MAX_HARNESS_BYTES = 2_000_000
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")


class TestOracleError(ValueError):
    __test__ = False


_INT_LIMITS = {
    "signed char": (-(2**7), 2**7 - 1),
    "unsigned char": (0, 2**8 - 1),
    "int8_t": (-(2**7), 2**7 - 1),
    "std::int8_t": (-(2**7), 2**7 - 1),
    "uint8_t": (0, 2**8 - 1),
    "std::uint8_t": (0, 2**8 - 1),
    "short": (-(2**15), 2**15 - 1),
    "short int": (-(2**15), 2**15 - 1),
    "int16_t": (-(2**15), 2**15 - 1),
    "std::int16_t": (-(2**15), 2**15 - 1),
    "unsigned short": (0, 2**16 - 1),
    "uint16_t": (0, 2**16 - 1),
    "std::uint16_t": (0, 2**16 - 1),
    "int": (-(2**31), 2**31 - 1),
    "unsigned": (0, 2**32 - 1),
    "unsigned int": (0, 2**32 - 1),
    "long": (-(2**63), 2**63 - 1),
    "long long": (-(2**63), 2**63 - 1),
    "unsigned long": (0, 2**64 - 1),
    "unsigned long long": (0, 2**64 - 1),
    "size_t": (0, 2**64 - 1),
    "std::size_t": (0, 2**64 - 1),
    "std::int32_t": (-(2**31), 2**31 - 1),
    "int32_t": (-(2**31), 2**31 - 1),
    "std::int64_t": (-(2**63), 2**63 - 1),
    "int64_t": (-(2**63), 2**63 - 1),
    "std::uint32_t": (0, 2**32 - 1),
    "uint32_t": (0, 2**32 - 1),
    "std::uint64_t": (0, 2**64 - 1),
    "uint64_t": (0, 2**64 - 1),
}
_BOOL_TYPES = {"bool"}
_FLOAT_TYPES = {"float", "double"}
_STRING_TYPES = {"string", "std::string"}
_VECTOR_RE = re.compile(r"^(?:std::)?vector\s*<\s*([^<>]+)\s*>$")
_FUNCTION_RE = re.compile(r"^(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*$")
_TOKEN_RE = re.compile(
    r"""^\s*#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"""
    r"""|(?:<<=|>>=|<<|>>|\+=|-=|\*=|/=|&&|\|\||<=|>=|==|!=|\+\+|--|->|::)"""
    r"""|0[xX][0-9A-Fa-f']+(?:[uUlL]+)?|0[bB][01']+(?:[uUlL]+)?|[A-Za-z_]\w*|\d+(?:\.\d+)?(?:[uUlLfF]+)?|[^\s]""",
    re.MULTILINE,
)


def _int_limits_for_abi(target_abi: str | None = None) -> dict[str, tuple[int, int]]:
    """Return C++17 integer type bounds for target ABI ('LP64' Linux sandbox default, 'LLP64' Windows, or 'host')."""
    import platform as _plat

    raw_abi = "LP64" if target_abi is None else target_abi
    if raw_abi == "host":
        abi = "LLP64" if _plat.system() == "Windows" else "LP64"
    elif raw_abi in {"LP64", "LLP64"}:
        abi = raw_abi
    else:
        raise TestOracleError(f"Unsupported target ABI {target_abi!r}; expected 'LP64', 'LLP64', or 'host'.")
    long_limits = (-(2**31), 2**31 - 1) if abi == "LLP64" else (-(2**63), 2**63 - 1)
    ulong_limits = (0, 2**32 - 1) if abi == "LLP64" else (0, 2**64 - 1)
    return {
        **_INT_LIMITS,
        "long": long_limits,
        "unsigned long": ulong_limits,
    }


def normalize_type(spelling: str, *, preserve_ref: bool = False) -> str:
    """Normalize whitespace and qualifiers; only strip const-ref or non-ref const unless preserve_ref=True."""
    text = re.sub(r"\s+", " ", spelling).strip()
    if preserve_ref:
        text = re.sub(r"^(.*?)\s+\bconst\b\s*(&&|[&*])$", r"const \1\2", text)
        text = re.sub(r"\s*(&&|[&*])\s*", r"\1", text)
        return re.sub(r"\s+", " ", text).strip()
    value = re.sub(r"\b(?:const|volatile)\b|&&|[&]", "", text).strip()
    value = re.sub(r"\s+", " ", value)
    return value


def _check_supported_reference_mode(raw_type: str, context: str = "parameter") -> None:
    """Reject non-const lvalue references (T&) and rvalue references (T&&) cleanly as UNSUPPORTED."""
    cleaned = normalize_type(raw_type, preserve_ref=True)
    if "&&" in cleaned:
        raise TestOracleError(
            f"Rvalue reference {context} type {raw_type!r} is UNSUPPORTED in generated harnesses."
        )
    if "&" in cleaned and not re.search(r"\bconst\b", cleaned):
        raise TestOracleError(
            f"Mutable lvalue reference {context} type {raw_type!r} is UNSUPPORTED without an explicit mutation-observing harness."
        )


def _vector_element(type_name: str) -> str | None:
    match = _VECTOR_RE.fullmatch(type_name)
    return normalize_type(match.group(1)) if match else None


def _canonical_cpp_type(type_name: str) -> str:
    elem = _vector_element(type_name)
    if elem:
        return f"std::vector<{_canonical_cpp_type(elem)}>"
    if type_name == "string":
        return "std::string"
    return type_name


def _valid_type(type_name: str, *, allow_vector: bool = True, check_ref: bool = True) -> str:
    if check_ref:
        _check_supported_reference_mode(type_name)
    normalized = normalize_type(type_name)
    if normalized == "void":
        raise TestOracleError("Void-returning functions need an explicit observation adapter, which this runner does not yet support.")
    if normalized in _INT_LIMITS or normalized in _BOOL_TYPES | _FLOAT_TYPES | _STRING_TYPES:
        return normalized
    element = _vector_element(normalized) if allow_vector else None
    if element and (element in _INT_LIMITS or element in _BOOL_TYPES | _FLOAT_TYPES | _STRING_TYPES):
        return normalized
    raise TestOracleError(f"Unsupported C++ test type: {type_name!r}.")


def _string_literal(value: str) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) > _MAX_STRING_BYTES:
        raise TestOracleError(f"String test value exceeds the {_MAX_STRING_BYTES}-byte harness limit.")
    escaped = "".join(f"\\{byte:03o}" for byte in encoded)
    return f'std::string("{escaped}", {len(encoded)}ULL)'


def _check_harness_size(harness: str) -> str:
    if len(harness.encode("utf-8")) > _MAX_HARNESS_BYTES:
        raise TestOracleError(f"Generated C++ harness exceeds the {_MAX_HARNESS_BYTES}-byte size cap.")
    return harness


def _literal(value: Any, type_name: str, *, target_abi: str = "LP64") -> str:
    type_name = _valid_type(type_name)
    limits_map = _int_limits_for_abi(target_abi)
    element = _vector_element(type_name)
    if element:
        if not isinstance(value, list):
            raise TestOracleError(f"Expected a JSON array for {type_name}.")
        if len(value) > _MAX_VECTOR_ELEMENTS:
            raise TestOracleError(f"Vector test value exceeds the {_MAX_VECTOR_ELEMENTS}-element limit.")
        cpp_elem = _canonical_cpp_type(element)
        return f"std::vector<{cpp_elem}>{{" + ", ".join(_literal(item, element, target_abi=target_abi) for item in value) + "}"
    if type_name in _BOOL_TYPES:
        if not isinstance(value, bool):
            raise TestOracleError("Expected a JSON Boolean for bool.")
        return "true" if value else "false"
    if type_name in limits_map:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TestOracleError(f"Expected a JSON integer for {type_name}.")
        low, high = limits_map[type_name]
        if not low <= value <= high:
            raise TestOracleError(f"Integer test value is outside {type_name} range.")
        if value == -(2**63):
            return "(-9223372036854775807LL - 1LL)"
        if high >= 2**63:
            return f"{value}ULL"
        if low < -(2**31) or abs(value) > 2**31 - 1:
            return f"{value}LL"
        return str(value)
    if type_name in _FLOAT_TYPES:
        if isinstance(value, bool) or not isinstance(value, (float, int)):
            raise TestOracleError(f"Expected a numeric value for {type_name}.")
        try:
            fval = float(value)
        except OverflowError as exc:
            raise TestOracleError(f"Floating-point test value overflows {type_name}.") from exc
        if math.isnan(fval):
            return f"std::numeric_limits<{type_name}>::quiet_NaN()"
        if math.isinf(fval):
            if isinstance(value, int):
                raise TestOracleError(f"Integer literal overflows {type_name} range.")
            sign = "-" if fval < 0 else ""
            return f"({sign}std::numeric_limits<{type_name}>::infinity())"
        if type_name == "float" and abs(fval) > _FLT_MAX:
            raise TestOracleError(f"Finite float test value {fval!r} exceeds std::numeric_limits<float>::max().")
        return f"{fval!r}f" if type_name == "float" else repr(fval)
    if type_name in _STRING_TYPES:
        if not isinstance(value, str):
            raise TestOracleError(f"Expected a JSON string for {type_name}.")
        return _string_literal(value)
    raise TestOracleError(f"Unsupported C++ test type: {type_name!r}.")


_RESERVED_GLOBAL_CPP_NAMES = {
    "main", "div", "ldiv", "lldiv", "div_t", "ldiv_t", "lldiv_t",
    "std", "abs", "labs", "llabs", "exit", "abort",
}


def _specification_fields(spec: dict[str, Any]) -> tuple[str, list[str], str]:
    function = spec.get("function_name")
    if not isinstance(function, str) or not _FUNCTION_RE.fullmatch(function):
        raise TestOracleError("The specification must contain a simple C++ function_name.")
    if "::" not in function and function in _RESERVED_GLOBAL_CPP_NAMES:
        raise TestOracleError(
            f"Unqualified function name {function!r} collides with C/C++ standard runtime symbols in the global namespace; "
            "rename the function or place it inside a namespace."
        )
    parameter_types = spec.get("parameter_types")
    if not isinstance(parameter_types, list):
        raise TestOracleError("The specification parameter_types must be a list.")
    params = [_valid_type(str(item)) for item in parameter_types]
    result_type = _valid_type(str(spec.get("return_type") or "int"), allow_vector=True)
    return function, params, result_type


def _validated_tol(raw: Any, default_val: float, name: str) -> float:
    val = float(raw) if raw is not None else default_val
    if isinstance(raw, bool) or not math.isfinite(val) or val < 0.0:
        raise TestOracleError(f"{name} tolerance must be a finite non-negative number.")
    return val


def _raw_string_quote_pos(source: str, idx: int) -> int:
    n = len(source)
    prev = source[idx - 1] if idx > 0 else ""
    if prev and (prev.isalnum() or prev == "_"):
        return -1
    if idx + 1 < n and source[idx:idx + 2] == 'R"':
        return idx + 1
    for prefix in ('u8R"', 'LR"', 'uR"', 'UR"'):
        if source[idx:idx + len(prefix)] == prefix:
            return idx + len(prefix) - 1
    return -1


def _strip_comments_strings_and_macros(source: str) -> str:
    """Stateful C++17 lexer: strips comments (incl. spliced //), raw strings, char/str literals, and macros preserving lines."""
    out: list[str] = []
    n = len(source)
    i = 0
    in_preproc = False
    at_line_start = True
    while i < n:
        ch = source[i]
        if in_preproc:
            if ch == "\\" and i + 1 < n and (
                source[i + 1] == "\n" or (source[i + 1] == "\r" and i + 2 < n and source[i + 2] == "\n")
            ):
                if source[i + 1] == "\r":
                    out.append("  \n")
                    i += 3
                else:
                    out.append(" \n")
                    i += 2
                continue
            if ch == "/" and i + 1 < n and source[i + 1] == "*":
                out.append("  ")
                i += 2
                while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                    out.append("\n" if source[i] == "\n" else " ")
                    if source[i] == "\n":
                        at_line_start = True
                    i += 1
                if i < n:
                    out.extend(" " * min(2, n - i))
                    i += 2
                continue
            if ch == "\n":
                in_preproc = False
                at_line_start = True
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue
        if ch == "\n":
            at_line_start = True
            out.append("\n")
            i += 1
            continue
        if at_line_start and ch == "#":
            in_preproc = True
            at_line_start = False
            out.append(" ")
            i += 1
            continue
        if not ch.isspace():
            at_line_start = False
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "\n":
                    prev_i = i - 1
                    if prev_i >= 0 and source[prev_i] == "\r":
                        prev_i -= 1
                    spliced = prev_i >= 0 and source[prev_i] == "\\"
                    out.append("\n")
                    i += 1
                    if not spliced:
                        at_line_start = True
                        break
                    continue
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                if source[i] == "\n":
                    at_line_start = True
                i += 1
            if i < n:
                out.extend(" " * min(2, n - i))
                i += 2
            continue
        raw_q = _raw_string_quote_pos(source, i)
        if raw_q != -1:
            open_p = source.find("(", raw_q + 1)
            if open_p != -1 and (open_p - (raw_q + 1)) <= 16:
                delim = ")" + source[raw_q + 1:open_p] + '"'
                end_p = source.find(delim, open_p + 1)
                limit = n if end_p == -1 else end_p + len(delim)
                while i < limit:
                    out.append("\n" if source[i] == "\n" else " ")
                    if source[i] == "\n":
                        at_line_start = True
                    i += 1
                continue
        if ch == "'" and i > 0 and source[i - 1].isdigit():
            # C++14 numeric digit separator (e.g. 1'000'000), NOT a character literal!
            out.append("'")
            i += 1
            continue
        if ch in {'"', "'"}:
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    out.append(" ")
                    if i + 1 < n:
                        out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_params(inner: str) -> list[str]:
    stripped = inner.strip()
    if not stripped or stripped == "void":
        return []
    parts: list[str] = []
    cur: list[str] = []
    angle = paren = bracket = 0
    for ch in stripped:
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "," and angle == 0 and paren == 0 and bracket == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur).strip())
    return parts


def _extract_candidate_param_decls(source: str, function: str, expected_arity: int) -> list[str] | None:
    """Inspect candidate definitions to detect const-ref parameter ABI (never accepting mismatched value types)."""
    cleaned = _strip_comments_strings_and_macros(source)
    leaf = function.split("::")[-1]
    pattern = re.compile(rf"(?<![\w:~]){re.escape(leaf)}\s*\(")
    fallback: list[str] | None = None
    for match in pattern.finditer(cleaned):
        idx = match.end()
        depth = 1
        while idx < len(cleaned) and depth > 0:
            if cleaned[idx] == "(":
                depth += 1
            elif cleaned[idx] == ")":
                depth -= 1
            idx += 1
        if depth != 0:
            continue
        param_blob = cleaned[match.end():idx - 1]
        tail = cleaned[idx:].lstrip()
        # Support function qualifiers and C++11/17 trailing return types (`-> T {`) before opening '{'.
        tail = re.sub(r"^(?:const|volatile|final|override)\b\s*", "", tail).lstrip()
        if tail.startswith("noexcept"):
            tail = tail[len("noexcept"):].lstrip()
            if tail.startswith("("):
                ndepth = 1
                nidx = 1
                while nidx < len(tail) and ndepth > 0:
                    if tail[nidx] == "(":
                        ndepth += 1
                    elif tail[nidx] == ")":
                        ndepth -= 1
                    nidx += 1
                tail = tail[nidx:].lstrip()
        if tail.startswith("->"):
            brace_pos = tail.find("{")
            semi_pos = tail.find(";")
            if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
                continue
            tail = tail[brace_pos:]
        if not tail.startswith("{"):
            continue
        params = _split_top_level_params(param_blob)
        if len(params) != expected_arity:
            continue
        prefix = cleaned[max(0, match.start() - len(function)):match.end()]
        if "::" in function and prefix.endswith(f"{function}("):
            return params
        if fallback is None:
            fallback = params
    return fallback


def _cand_param_matches_base(cand_param: str, base_cpp_type: str) -> bool:
    cand = cand_param.strip()
    if not cand:
        return False
    stripped_name = re.sub(r"(?:(?<=[\s&*>]))[A-Za-z_]\w*(?:\s*=[\s\S]+)?$", "", cand).strip()
    for variant in (cand, stripped_name):
        if not variant:
            continue
        try:
            if _canonical_cpp_type(normalize_type(variant)) == base_cpp_type:
                return True
        except Exception:
            continue
    return False


_CPP_WIRE_HELPERS = r"""
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

namespace vs_ipc {

struct PipeLineReader {
  int fd;
  std::string buf;

  bool read_line(std::string& line) {
    while (true) {
      const size_t pos = buf.find('\n');
      if (pos != std::string::npos) {
        line = buf.substr(0, pos);
        if (!line.empty() && line.back() == '\r') {
          line.pop_back();
        }
        buf.erase(0, pos + 1);
        return true;
      }
      char chunk[4096];
      const ssize_t got = ::read(fd, chunk, sizeof(chunk));
      if (got < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (got == 0) {
        if (buf.empty()) return false;
        line = std::move(buf);
        buf.clear();
        if (!line.empty() && line.back() == '\r') {
          line.pop_back();
        }
        return true;
      }
      buf.append(chunk, static_cast<size_t>(got));
    }
  }
};

inline bool write_all(int fd, const std::string& data) {
  size_t off = 0;
  while (off < data.size()) {
    const ssize_t wrote = ::write(fd, data.data() + off, data.size() - off);
    if (wrote < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (wrote == 0) return false;
    off += static_cast<size_t>(wrote);
  }
  return true;
}

inline std::vector<std::string> split_spaces(const std::string& line) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= line.size()) {
    const size_t sp = line.find(' ', start);
    if (sp == std::string::npos) {
      out.push_back(line.substr(start));
      break;
    }
    out.push_back(line.substr(start, sp - start));
    start = sp + 1;
  }
  return out;
}

inline std::string hex_encode(const unsigned char* bytes, size_t n) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    out.push_back(kHex[(bytes[i] >> 4) & 0x0Fu]);
    out.push_back(kHex[bytes[i] & 0x0Fu]);
  }
  return out;
}

inline bool hex_nibble(char c, unsigned char& val) {
  if (c >= '0' && c <= '9') { val = static_cast<unsigned char>(c - '0'); return true; }
  if (c >= 'a' && c <= 'f') { val = static_cast<unsigned char>(10 + (c - 'a')); return true; }
  if (c >= 'A' && c <= 'F') { val = static_cast<unsigned char>(10 + (c - 'A')); return true; }
  return false;
}

inline bool hex_decode(const std::string& hex, std::string& out) {
  if ((hex.size() % 2u) != 0u) return false;
  out.clear();
  out.reserve(hex.size() / 2u);
  for (size_t i = 0; i < hex.size(); i += 2u) {
    unsigned char hi = 0;
    unsigned char lo = 0;
    if (!hex_nibble(hex[i], hi) || !hex_nibble(hex[i + 1u], lo)) return false;
    out.push_back(static_cast<char>((hi << 4u) | lo));
  }
  return true;
}

inline bool parse_sll(const std::string& s, long long& val) {
  if (s.empty()) return false;
  size_t idx = (s[0] == '-' || s[0] == '+') ? 1u : 0u;
  if (idx >= s.size()) return false;
  for (size_t i = idx; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
  }
  errno = 0;
  char* endp = nullptr;
  const long long v = std::strtoll(s.c_str(), &endp, 10);
  if (errno != 0 || endp != s.c_str() + s.size()) return false;
  val = v;
  return true;
}

inline bool parse_ull(const std::string& s, unsigned long long& val) {
  if (s.empty()) return false;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
  }
  errno = 0;
  char* endp = nullptr;
  const unsigned long long v = std::strtoull(s.c_str(), &endp, 10);
  if (errno != 0 || endp != s.c_str() + s.size()) return false;
  val = v;
  return true;
}

template <typename T>
void append_scalar(std::string& out, const T& val) {
  using D = std::decay_t<T>;
  if constexpr (std::is_same_v<D, bool>) {
    out += (val ? "b:1" : "b:0");
  } else if constexpr (std::is_integral_v<D>) {
    if constexpr (std::is_signed_v<D>) {
      out += "i:";
      out += std::to_string(static_cast<long long>(val));
    } else {
      out += "u:";
      out += std::to_string(static_cast<unsigned long long>(val));
    }
  } else if constexpr (std::is_same_v<D, float>) {
    uint32_t bits = 0;
    std::memcpy(&bits, &val, sizeof(bits));
    const unsigned char bytes[4] = {
      static_cast<unsigned char>((bits >> 24) & 0xFFu),
      static_cast<unsigned char>((bits >> 16) & 0xFFu),
      static_cast<unsigned char>((bits >> 8) & 0xFFu),
      static_cast<unsigned char>(bits & 0xFFu),
    };
    out += "f:";
    out += hex_encode(bytes, 4);
  } else if constexpr (std::is_same_v<D, double>) {
    uint64_t bits = 0;
    std::memcpy(&bits, &val, sizeof(bits));
    unsigned char bytes[8];
    for (int k = 0; k < 8; ++k) {
      bytes[k] = static_cast<unsigned char>((bits >> ((7 - k) * 8)) & 0xFFu);
    }
    out += "d:";
    out += hex_encode(bytes, 8);
  } else if constexpr (std::is_same_v<D, std::string>) {
    out += "s:";
    out += std::to_string(val.size());
    out.push_back(':');
    out += hex_encode(reinterpret_cast<const unsigned char*>(val.data()), val.size());
  }
}

template <typename T>
void append_value(std::string& out, const std::vector<T>& vec) {
  out += "v:";
  out += std::to_string(vec.size());
  out.push_back(':');
  for (size_t i = 0; i < vec.size(); ++i) {
    if (i > 0) out.push_back('|');
    if constexpr (std::is_same_v<T, bool>) {
      append_scalar(out, static_cast<bool>(vec[i]));
    } else {
      append_scalar(out, vec[i]);
    }
  }
}

template <typename T>
void append_value(std::string& out, const T& val) {
  append_scalar(out, val);
}

template <typename T>
struct Codec {
  static bool decode(const std::string& tok, T& out) {
    using D = std::decay_t<T>;
    if constexpr (std::is_same_v<D, bool>) {
      if (tok == "b:1") { out = true; return true; }
      if (tok == "b:0") { out = false; return true; }
      return false;
    } else if constexpr (std::is_integral_v<D>) {
      if constexpr (std::is_signed_v<D>) {
        if (tok.rfind("i:", 0) != 0) return false;
        long long v = 0;
        if (!parse_sll(tok.substr(2), v)) return false;
        if (v < static_cast<long long>(std::numeric_limits<D>::min()) ||
            v > static_cast<long long>(std::numeric_limits<D>::max())) {
          return false;
        }
        out = static_cast<D>(v);
        return true;
      } else {
        if (tok.rfind("u:", 0) != 0) return false;
        unsigned long long v = 0;
        if (!parse_ull(tok.substr(2), v)) return false;
        if (v > static_cast<unsigned long long>(std::numeric_limits<D>::max())) {
          return false;
        }
        out = static_cast<D>(v);
        return true;
      }
    } else if constexpr (std::is_same_v<D, float>) {
      if (tok.rfind("f:", 0) != 0 || tok.size() != 10u) return false;
      std::string raw;
      if (!hex_decode(tok.substr(2), raw) || raw.size() != 4u) return false;
      const uint32_t bits =
        (static_cast<uint32_t>(static_cast<unsigned char>(raw[0])) << 24u) |
        (static_cast<uint32_t>(static_cast<unsigned char>(raw[1])) << 16u) |
        (static_cast<uint32_t>(static_cast<unsigned char>(raw[2])) << 8u) |
        static_cast<uint32_t>(static_cast<unsigned char>(raw[3]));
      std::memcpy(&out, &bits, sizeof(out));
      return true;
    } else if constexpr (std::is_same_v<D, double>) {
      if (tok.rfind("d:", 0) != 0 || tok.size() != 18u) return false;
      std::string raw;
      if (!hex_decode(tok.substr(2), raw) || raw.size() != 8u) return false;
      uint64_t bits = 0;
      for (size_t k = 0; k < 8u; ++k) {
        bits = (bits << 8u) | static_cast<uint64_t>(static_cast<unsigned char>(raw[k]));
      }
      std::memcpy(&out, &bits, sizeof(out));
      return true;
    } else if constexpr (std::is_same_v<D, std::string>) {
      if (tok.rfind("s:", 0) != 0) return false;
      const size_t colon = tok.find(':', 2u);
      if (colon == std::string::npos) return false;
      unsigned long long n = 0;
      if (!parse_ull(tok.substr(2u, colon - 2u), n) || n > 65536ULL) return false;
      if (!hex_decode(tok.substr(colon + 1u), out)) return false;
      return out.size() == static_cast<size_t>(n);
    } else {
      return false;
    }
  }
};

template <typename E>
struct Codec<std::vector<E>> {
  static bool decode(const std::string& tok, std::vector<E>& out) {
    if (tok.rfind("v:", 0) != 0) return false;
    const size_t p = tok.find(':', 2u);
    if (p == std::string::npos) return false;
    unsigned long long n = 0;
    if (!parse_ull(tok.substr(2u, p - 2u), n) || n > 4096ULL) return false;
    out.clear();
    out.reserve(static_cast<size_t>(n));
    if (n == 0u) return (p + 1u) == tok.size();
    size_t start = p + 1u;
    for (unsigned long long i = 0; i < n; ++i) {
      const size_t bar = (i + 1u < n) ? tok.find('|', start) : tok.size();
      if (bar == std::string::npos) return false;
      if (i + 1u == n && tok.find('|', start) != std::string::npos) return false;
      E elem{};
      if (!Codec<E>::decode(tok.substr(start, bar - start), elem)) return false;
      out.push_back(std::move(elem));
      start = bar + 1u;
    }
    return true;
  }
};

inline bool parse_fd_env(const char* name, int& fd_out) {
  const char* raw = std::getenv(name);
  if (!raw || raw[0] == '\0') return false;
  unsigned long long v = 0;
  if (!parse_ull(raw, v) || v > 1048576ULL) return false;
  fd_out = static_cast<int>(v);
  return true;
}

}  // namespace vs_ipc
""".strip()


def _encode_wire_value(value: Any, type_name: str, *, target_abi: str = "LP64") -> str:
    """Validate and encode a single C++ test argument into the worker pipe token format."""
    _literal(value, type_name, target_abi=target_abi)
    norm = _valid_type(type_name)
    limits_map = _int_limits_for_abi(target_abi)
    element = _vector_element(norm)
    if element:
        assert isinstance(value, list)
        return f"v:{len(value)}:" + "|".join(_encode_wire_value(item, element, target_abi=target_abi) for item in value)
    if norm in _BOOL_TYPES:
        return "b:1" if value else "b:0"
    if norm in limits_map:
        prefix = "i" if limits_map[norm][0] < 0 else "u"
        return f"{prefix}:{int(value)}"
    if norm == "float":
        return "f:" + struct.pack(">f", float(value)).hex()
    if norm == "double":
        return "d:" + struct.pack(">d", float(value)).hex()
    if norm in _STRING_TYPES:
        encoded = str(value).encode("utf-8")
        return f"s:{len(encoded)}:{encoded.hex()}"
    raise TestOracleError(f"Unsupported C++ wire type: {type_name!r}.")


def _decode_wire_value(token: str, type_name: str, *, target_abi: str = "LP64") -> Any:
    """Decode a worker VERISPEC_RESULT_FD response token with strict type/range checks."""
    norm = _valid_type(type_name)
    limits_map = _int_limits_for_abi(target_abi)
    element = _vector_element(norm)
    if element:
        if not token.startswith("v:"):
            raise ValueError(f"Malformed vector token for {type_name}.")
        parts = token.split(":", 2)
        if len(parts) != 3 or not _ASCII_DIGITS_RE.fullmatch(parts[1]):
            raise ValueError("Malformed vector header.")
        count = int(parts[1])
        if count > _MAX_VECTOR_ELEMENTS:
            raise ValueError("Vector length exceeds limit.")
        if count == 0:
            if parts[2] != "":
                raise ValueError("Unexpected payload in empty vector.")
            return []
        raw_items = parts[2].split("|")
        if len(raw_items) != count:
            raise ValueError("Vector element count mismatch.")
        return [_decode_wire_value(item, element, target_abi=target_abi) for item in raw_items]
    if norm in _BOOL_TYPES:
        if token == "b:1":
            return True
        if token == "b:0":
            return False
        raise ValueError("Malformed bool token.")
    if norm in limits_map:
        expected_prefix = "i:" if limits_map[norm][0] < 0 else "u:"
        if not token.startswith(expected_prefix):
            raise ValueError(f"Malformed integer token prefix for {type_name}.")
        num_str = token[2:]
        if not re.fullmatch(r"-?\d+" if expected_prefix == "i:" else r"\d+", num_str):
            raise ValueError(f"Malformed integer digits for {type_name}.")
        val = int(num_str, 10)
        low, high = limits_map[norm]
        if not low <= val <= high:
            raise ValueError(f"Integer value outside {type_name} range.")
        return val
    if norm == "float":
        if not re.fullmatch(r"f:[0-9a-fA-F]{8}", token):
            raise ValueError("Malformed float token.")
        return struct.unpack(">f", bytes.fromhex(token[2:]))[0]
    if norm == "double":
        if not re.fullmatch(r"d:[0-9a-fA-F]{16}", token):
            raise ValueError("Malformed double token.")
        return struct.unpack(">d", bytes.fromhex(token[2:]))[0]
    if norm in _STRING_TYPES:
        parts = token.split(":", 2)
        if len(parts) != 3 or parts[0] != "s" or not _ASCII_DIGITS_RE.fullmatch(parts[1]):
            raise ValueError("Malformed string token.")
        nbytes = int(parts[1])
        if nbytes > _MAX_STRING_BYTES or len(parts[2]) != nbytes * 2:
            raise ValueError("String token byte length mismatch.")
        return bytes.fromhex(parts[2])
    raise ValueError(f"Unsupported wire return type: {type_name!r}.")


def _values_match(actual: Any, expected: Any, type_name: str, *, atol: float | None = None, rtol: float | None = None) -> bool:
    """Compare decoded C++ output against trusted host expected value cleanly."""
    norm = _valid_type(type_name)
    elem = _vector_element(norm)
    if elem:
        if not isinstance(actual, list) or not isinstance(expected, list) or len(actual) != len(expected):
            return False
        return all(_values_match(a, e, elem, atol=atol, rtol=rtol) for a, e in zip(actual, expected, strict=True))
    if norm in _FLOAT_TYPES:
        f_exp = float(expected)
        f_act = float(actual)
        if math.isnan(f_exp):
            return math.isnan(f_act)
        if math.isinf(f_exp):
            return math.isinf(f_act) and f_act == f_exp
        if not math.isfinite(f_act):
            return False
        default_tol = 1e-5 if norm == "float" else 1e-9
        resolved_atol = default_tol if atol is None else atol
        resolved_rtol = default_tol if rtol is None else rtol
        return abs(f_act - f_exp) <= (resolved_atol + resolved_rtol * abs(f_exp))
    if norm in _BOOL_TYPES:
        return isinstance(actual, bool) and isinstance(expected, bool) and actual == expected
    if norm in _INT_LIMITS:
        return not isinstance(actual, bool) and isinstance(actual, int) and actual == expected
    if norm in _STRING_TYPES:
        exp_bytes = expected.encode("utf-8") if isinstance(expected, str) else bytes(expected)
        return isinstance(actual, (bytes, bytearray)) and bytes(actual) == exp_bytes
    return False


def _parse_worker_result_stream(
    result_stream: str,
    expected_count: int,
    result_type: str,
    *,
    target_abi: str = "LP64",
) -> tuple[dict[int, tuple[str, Any]], bool]:
    """Parse VERISPEC_RESULT_FD lines; reject malformed, duplicate, or out-of-range sequence IDs."""
    outcomes: dict[int, tuple[str, Any]] = {}
    corrupted = False
    for raw_line in result_stream.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(" ")
        if parts[0] == "EXC" and len(parts) == 2 and _ASCII_DIGITS_RE.fullmatch(parts[1]):
            idx = int(parts[1])
            if not (0 <= idx < expected_count) or idx in outcomes:
                corrupted = True
                break
            outcomes[idx] = ("EXC", None)
        elif parts[0] == "ERR" and len(parts) == 2 and _ASCII_DIGITS_RE.fullmatch(parts[1]):
            idx = int(parts[1])
            if not (0 <= idx < expected_count) or idx in outcomes:
                corrupted = True
                break
            outcomes[idx] = ("ERR", None)
        elif parts[0] == "OK" and len(parts) == 3 and _ASCII_DIGITS_RE.fullmatch(parts[1]):
            idx = int(parts[1])
            if not (0 <= idx < expected_count) or idx in outcomes:
                corrupted = True
                break
            try:
                decoded = _decode_wire_value(parts[2], result_type, target_abi=target_abi)
            except ValueError:
                corrupted = True
                break
            outcomes[idx] = ("OK", decoded)
        else:
            corrupted = True
            break
    return outcomes, corrupted


def _resolved_signature_parts(spec: dict[str, Any], candidate_source: str | None = None) -> tuple[str, list[str], str]:
    function, parameter_types, result_type = _specification_fields(spec)
    raw_params = list(spec.get("parameter_types") or [])
    cand_params = (
        _extract_candidate_param_decls(candidate_source, function, len(parameter_types))
        if candidate_source
        else None
    )
    param_decls: list[str] = []
    for index, kind in enumerate(parameter_types):
        base = _canonical_cpp_type(kind)
        raw_spec = str(raw_params[index]) if index < len(raw_params) else ""
        spec_const_ref = bool(re.search(r"\bconst\b", raw_spec)) and "&" in raw_spec and "&&" not in raw_spec
        cand_const_ref = False
        if cand_params is not None:
            cand = cand_params[index]
            if "&" in cand or "&&" in cand:
                _check_supported_reference_mode(cand, context="candidate parameter")
            if (
                not spec_const_ref
                and re.search(r"\bconst\b", cand)
                and "&" in cand
                and "&&" not in cand
                and _cand_param_matches_base(cand, base)
            ):
                cand_const_ref = True
        param_decls.append(f"const {base}&" if (spec_const_ref or cand_const_ref) else base)
    return function, param_decls, _canonical_cpp_type(result_type)


def _is_inside_anonymous_namespace(cleaned: str, target_pos: int) -> bool:
    """Return True if offset target_pos in comment/string-stripped C++ lies inside any anonymous `namespace { ... }`."""
    stack: list[bool] = []
    n = len(cleaned)
    i = 0
    limit = min(max(0, target_pos), n)
    while i < limit:
        ch = cleaned[i]
        if ch == "{":
            prev_semi = cleaned.rfind(";", 0, i)
            prev_open = cleaned.rfind("{", 0, i)
            prev_close = cleaned.rfind("}", 0, i)
            stmt_start = max(prev_semi, prev_open, prev_close) + 1
            header = cleaned[stmt_start:i].strip()
            is_anon = bool(re.fullmatch(r"(?:inline\s+)?namespace", header))
            stack.append(is_anon)
        elif ch == "}":
            if stack:
                stack.pop()
        i += 1
    return any(stack)


def _candidate_linkage_anchor(spec: dict[str, Any], candidate_source: str | None) -> tuple[str | None, str | None]:
    """Detect inline/constexpr vs internal static/anonymous-namespace linkage on candidate function defs cleanly."""
    if not candidate_source:
        return None, None
    try:
        function, param_decls, ret_cpp = _resolved_signature_parts(spec, candidate_source)
    except TestOracleError:
        return None, None
    cleaned = _strip_comments_strings_and_macros(candidate_source)
    leaf = function.split("::")[-1]
    pattern = re.compile(rf"(?<![\w:~]){re.escape(leaf)}\s*\(")
    expected_arity = len(param_decls)
    qualifiers: set[str] = set()
    in_anon_ns = False
    for match in pattern.finditer(cleaned):
        idx = match.end()
        depth = 1
        while idx < len(cleaned) and depth > 0:
            if cleaned[idx] == "(":
                depth += 1
            elif cleaned[idx] == ")":
                depth -= 1
            idx += 1
        if depth != 0 or len(_split_top_level_params(cleaned[match.end():idx - 1])) != expected_arity:
            continue
        tail = re.sub(r"^(?:const|volatile|final|override)\b\s*", "", cleaned[idx:].lstrip()).lstrip()
        if tail.startswith("noexcept"):
            tail = tail[len("noexcept"):].lstrip()
            if tail.startswith("("):
                ndepth, nidx = 1, 1
                while nidx < len(tail) and ndepth > 0:
                    if tail[nidx] == "(":
                        ndepth += 1
                    elif tail[nidx] == ")":
                        ndepth -= 1
                    nidx += 1
                tail = tail[nidx:].lstrip()
        if tail.startswith("->"):
            brace_pos = tail.find("{")
            semi_pos = tail.find(";")
            if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
                continue
            tail = tail[brace_pos:]
        if not tail.startswith("{"):
            continue
        stmt_start = max(
            cleaned.rfind(";", 0, match.start()),
            cleaned.rfind("{", 0, match.start()),
            cleaned.rfind("}", 0, match.start()),
        ) + 1
        hdr = cleaned[stmt_start:match.start()]
        qualifiers.update(re.findall(r"\b(?:static|inline|constexpr)\b", hdr))
        in_anon_ns = _is_inside_anonymous_namespace(cleaned, match.start())
        break
    if "static" in qualifiers:
        return None, (
            f"[VeriSpec linkage hint] Function `{function}` uses internal linkage (`static`) "
            "and cannot link across separate translation units."
        )
    if in_anon_ns:
        return None, (
            f"[VeriSpec linkage hint] Function `{function}` is inside an anonymous namespace "
            "(internal linkage) and cannot link across separate translation units."
        )
    if qualifiers & {"inline", "constexpr"}:
        nonce = secrets.token_hex(8)
        target_sym = "::" + function.lstrip(":")
        anchor = (
            f"namespace verispec_anchor_{nonce} {{\n"
            f"  {ret_cpp} (*volatile keep_{nonce})({', '.join(param_decls)}) = &{target_sym};\n"
            f"}}"
        )
        return anchor, None
    return None, None


def build_candidate_worker_supervisor(spec: dict[str, Any]) -> str:
    """Build a trusted C++ supervisor binary (no candidate.o linked) that spawns `/work/candidate_runner` per call."""
    _, parameter_types, _ = _specification_fields(spec)
    arity = len(parameter_types)
    supervisor = "\n".join([
        "#include <csignal>",
        "#include <dirent.h>",
        "#include <fcntl.h>",
        "#include <sys/types.h>",
        "#include <sys/wait.h>",
        _CPP_WIRE_HELPERS,
        "namespace {",
        "inline void close_extra_fds_ge_5() {",
        "  DIR* d = ::opendir(\"/proc/self/fd\");",
        "  if (!d) {",
        "    for (int fd = 5; fd < 1024; ++fd) (void)::close(fd);",
        "    return;",
        "  }",
        "  const int dir_fd = ::dirfd(d);",
        "  int to_close[512];",
        "  size_t count = 0;",
        "  struct dirent* ent = nullptr;",
        "  while ((ent = ::readdir(d)) != nullptr) {",
        "    unsigned long long fd_val = 0;",
        "    if (!vs_ipc::parse_ull(ent->d_name, fd_val) || fd_val > 1048576ULL) continue;",
        "    const int fd = static_cast<int>(fd_val);",
        "    if (fd >= 5 && fd != dir_fd && count < (sizeof(to_close) / sizeof(to_close[0]))) {",
        "      to_close[count++] = fd;",
        "    }",
        "  }",
        "  ::closedir(d);",
        "  for (size_t i = 0; i < count; ++i) (void)::close(to_close[i]);",
        "}",
        "}  // namespace",
        "int main() {",
        "  (void)std::signal(SIGPIPE, SIG_IGN);",
        "  int result_fd = -1;",
        "  if (!vs_ipc::parse_fd_env(\"VERISPEC_RESULT_FD\", result_fd)) return 77;",
        "  (void)::unsetenv(\"VERISPEC_RESULT_FD\");",
        "  (void)::fcntl(result_fd, F_SETFD, FD_CLOEXEC);",
        "  vs_ipc::PipeLineReader reader{0, {}};",
        "  bool saw_child_crash = false;",
        "  std::string line;",
        "  while (reader.read_line(line)) {",
        "    if (line == \"QUIT\") return saw_child_crash ? 1 : 0;",
        "    if (line.empty()) continue;",
        "    const std::vector<std::string> parts = vs_ipc::split_spaces(line);",
        f"    if (parts.size() != {2 + arity}u || parts[0] != \"CALL\") return 74;",
        "    unsigned long long seq = 0;",
        "    if (!vs_ipc::parse_ull(parts[1], seq)) return 74;",
        "    std::string payload;",
        *(["    for (size_t pi = 2u; pi < parts.size(); ++pi) {",
           "      if (pi > 2u) payload.push_back(' ');",
           "      payload.append(parts[pi]);",
           "    }"] if arity > 0 else []),
        "    payload.push_back('\\n');",
        "    int cp_in[2] = {-1, -1};",
        "    int cp_out[2] = {-1, -1};",
        "    if (::pipe(cp_in) != 0) return 76;",
        "    if (::pipe(cp_out) != 0) { ::close(cp_in[0]); ::close(cp_in[1]); return 76; }",
        "    const pid_t pid = ::fork();",
        "    if (pid < 0) {",
        "      ::close(cp_in[0]); ::close(cp_in[1]); ::close(cp_out[0]); ::close(cp_out[1]);",
        "      saw_child_crash = true;",
        "      if (!vs_ipc::write_all(result_fd, \"ERR \" + parts[1] + \"\\n\")) return 76;",
        "      continue;",
        "    }",
        "    if (pid == 0) {",
        "      ::close(result_fd);",
        "      (void)::unsetenv(\"VERISPEC_RESULT_FD\");",
        "      const int dn = ::open(\"/dev/null\", O_RDONLY);",
        "      if (dn >= 0) {",
        "        if (dn != STDIN_FILENO) { (void)::dup2(dn, STDIN_FILENO); ::close(dn); }",
        "      } else {",
        "        ::close(STDIN_FILENO);",
        "      }",
        "      const int tmp_out = ::fcntl(cp_out[1], F_DUPFD, 16);",
        "      const int tmp_in = ::fcntl(cp_in[0], F_DUPFD, 16);",
        "      ::close(cp_in[0]); ::close(cp_in[1]);",
        "      ::close(cp_out[0]); ::close(cp_out[1]);",
        "      if (tmp_out < 0 || tmp_in < 0) std::_Exit(76);",
        "      if (::dup2(tmp_out, 3) < 0 || ::dup2(tmp_in, 4) < 0) std::_Exit(76);",
        "      if (tmp_out != 3) ::close(tmp_out);",
        "      if (tmp_in != 4) ::close(tmp_in);",
        "      close_extra_fds_ge_5();",
        "      char runner_path[] = \"/work/candidate_runner\";",
        "      char* const runner_argv[] = {runner_path, nullptr};",
        "      char* const empty_env[] = {nullptr};",
        "      ::execve(runner_path, runner_argv, empty_env);",
        "      std::_Exit(127);",
        "    }",
        "    ::close(cp_in[0]); ::close(cp_out[1]);",
        "    (void)vs_ipc::write_all(cp_in[1], payload);",
        "    ::close(cp_in[1]);",
        "    std::string reply;",
        "    bool oversized_reply = false;",
        "    char rbuf[4096];",
        "    while (true) {",
        "      const ssize_t nread = ::read(cp_out[0], rbuf, sizeof(rbuf));",
        "      if (nread < 0) { if (errno == EINTR) continue; break; }",
        "      if (nread == 0) break;",
        "      if (reply.size() + static_cast<size_t>(nread) > 2097152u) { oversized_reply = true; break; }",
        "      reply.append(rbuf, static_cast<size_t>(nread));",
        "    }",
        "    ::close(cp_out[0]);",
        "    int status = 0;",
        "    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}",
        "    const bool child_ok = !oversized_reply && WIFEXITED(status) && (WEXITSTATUS(status) == 0);",
        "    std::string msg;",
        "    if (child_ok && reply == \"E\\n\") {",
        "      msg = \"EXC \" + parts[1] + \"\\n\";",
        "    } else if (child_ok && reply.rfind(\"V \", 0) == 0 && !reply.empty() && reply.back() == '\\n') {",
        "      const std::string tok = reply.substr(2, reply.size() - 3);",
        "      if (!tok.empty() && tok.find('\\n') == std::string::npos && tok.find('\\r') == std::string::npos) {",
        "        msg = \"OK \" + parts[1] + \" \" + tok + \"\\n\";",
        "      } else {",
        "        saw_child_crash = true;",
        "        msg = \"ERR \" + parts[1] + \"\\n\";",
        "      }",
        "    } else {",
        "      saw_child_crash = true;",
        "      msg = \"ERR \" + parts[1] + \"\\n\";",
        "    }",
        "    if (!vs_ipc::write_all(result_fd, msg)) return 76;",
        "  }",
        "  return saw_child_crash ? 1 : 0;",
        "}",
    ])
    return _check_harness_size(supervisor)


def build_candidate_worker_runner(spec: dict[str, Any], *, candidate_source: str | None = None) -> str:
    """Build the unprivileged runner C++ stub (links candidate.o only; never holds VERISPEC_RESULT_FD)."""
    function, parameter_types, _ = _specification_fields(spec)
    forward_decl = _forward_declaration(spec, candidate_source)
    decode_lines: list[str] = []
    call_args: list[str] = []
    for pos, ptype in enumerate(parameter_types):
        cpp_t = _canonical_cpp_type(ptype)
        arg_name = f"arg_{pos}"
        decode_lines.append(f"  {cpp_t} {arg_name}{{}};")
        decode_lines.append(
            f"  if (!vs_ipc::Codec<{cpp_t}>::decode(parts[{pos}], {arg_name})) return 75;"
        )
        call_args.append(arg_name)
    arity = len(parameter_types)
    arg_decode_block = (
        [
            "  const std::vector<std::string> parts = vs_ipc::split_spaces(line);",
            f"  if (parts.size() != {arity}u) return 74;",
            *decode_lines,
        ]
        if arity > 0
        else []
    )
    runner = "\n".join([
        _CPP_WIRE_HELPERS,
        forward_decl,
        "int main() {",
        "  vs_ipc::PipeLineReader reader{4, {}};",
        "  std::string line;",
        "  if (!reader.read_line(line)) return 74;",
        "  ::close(4);",
        *arg_decode_block,
        "  std::string rep;",
        "  try {",
        f"    const auto out = {function}({', '.join(call_args)});",
        "    rep = \"V \";",
        "    vs_ipc::append_value(rep, out);",
        "    rep.push_back('\\n');",
        "  } catch (...) {",
        "    rep = \"E\\n\";",
        "  }",
        "  (void)vs_ipc::write_all(3, rep);",
        "  ::close(3);",
        "  std::_Exit(0);",
        "}",
    ])
    return _check_harness_size(runner)


def build_candidate_worker_driver(spec: dict[str, Any], *, candidate_source: str | None = None) -> str:
    """Build the trusted C++ supervisor binary for process-isolated execution."""
    del candidate_source
    return build_candidate_worker_supervisor(spec)


def _forward_declaration(spec: dict[str, Any], candidate_source: str | None = None) -> str:
    """Emit a C++17 forward declaration from the approved spec for separate-translation-unit linking."""
    function, param_decls, ret_cpp = _resolved_signature_parts(spec, candidate_source)
    parts = function.split("::")
    decl = f"{ret_cpp} {parts[-1]}({', '.join(param_decls)});"
    for ns in reversed(parts[:-1]):
        decl = f"namespace {ns} {{ {decl} }}"
    return decl


def _assert_meaningful_property(
    expression: str,
    parameter_types: Sequence[str],
    result_type: str,
    allowed_names: set[str],
    *,
    reference_expression: str | None = None,
) -> None:
    """Reject empty/non-result/tautological properties (e.g. 'result >= 0 or result < 0') via AST + Z3."""
    try:
        parsed = parse_restricted_expression(expression, allowed_names)
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    used_names = {node.id for node in ast.walk(parsed) if isinstance(node, ast.Name)}
    if "result" not in used_names:
        raise TestOracleError(
            "Property expression must reference 'result' so it validates observed program output rather than input identities."
        )
    if "transformed_result" in allowed_names and "transformed_result" not in used_names:
        raise TestOracleError(
            "Metamorphic relation expression must reference 'transformed_result' to relate original and transformed outputs."
        )

    import z3

    z3_vars: dict[str, Any] = {}
    domain_constraints: list[Any] = []
    for index, kind in enumerate(parameter_types):
        name = f"arg{index}"
        if name not in allowed_names:
            continue
        if kind in _BOOL_TYPES:
            z3_vars[name] = z3.Bool(name)
        elif kind in _INT_LIMITS:
            var = z3.Int(name)
            low, high = _INT_LIMITS[kind]
            z3_vars[name] = var
            domain_constraints.append(z3.And(var >= low, var <= high))
        else:
            z3_vars[name] = z3.Int(name)

    for out_name in ("result", "reference", "transformed_result"):
        if out_name not in allowed_names:
            continue
        if result_type in _BOOL_TYPES:
            z3_vars[out_name] = z3.Bool(out_name)
        elif result_type in _INT_LIMITS:
            var = z3.Int(out_name)
            low, high = _INT_LIMITS[result_type]
            z3_vars[out_name] = var
            domain_constraints.append(z3.And(var >= low, var <= high))
        else:
            z3_vars[out_name] = z3.Int(out_name)

    try:
        if reference_expression and "reference" in z3_vars:
            arg_vars = {k: v for k, v in z3_vars.items() if k.startswith("arg")}
            ref_z3 = to_z3_expression(reference_expression, arg_vars)
            domain_constraints.append(z3_vars["reference"] == ref_z3)
        prop_z3 = to_z3_expression(expression, z3_vars)
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc

    prop_bool = prop_z3 if z3.is_bool(prop_z3) else (prop_z3 != 0)
    solver = z3.Solver()
    solver.set("timeout", 2000)
    solver.add(*domain_constraints, z3.Not(prop_bool))
    check_res = solver.check()
    if check_res == z3.unsat:
        raise TestOracleError(
            "Property expression is a tautology (always true across the declared return/parameter domain) and cannot verify behavior."
        )
    if check_res != z3.sat:
        raise TestOracleError(
            "Property tautology check could not decide satisfiability (Z3 returned unknown/timeout); failing closed."
        )


def build_unit_harness(
    spec: dict[str, Any],
    cases: Sequence[dict[str, Any]],
    *,
    fail_fast: bool = False,
    candidate_source: str | None = None,
) -> tuple[str, str]:
    if not cases or len(cases) > 500:
        raise TestOracleError("A unit suite must contain 1 to 500 test cases.")
    function, parameter_types, result_type = _specification_fields(spec)
    nonce = secrets.token_hex(12)
    forward_decl = _forward_declaration(spec, candidate_source)
    lines = ["#include <cmath>", "#include <cstddef>", "#include <cstdint>", "#include <iostream>", "#include <limits>",
             "#include <string>", "#include <vector>", forward_decl,
             "int main() {", "  int checks = 0;"]
    ret_vec_elem = _vector_element(result_type)
    for index, case in enumerate(cases):
        arguments = case.get("arguments")
        if arguments is None:
            arguments = []
        if not isinstance(arguments, list) or len(arguments) != len(parameter_types):
            raise TestOracleError(f"Case {index + 1} must provide {len(parameter_types)} arguments.")
        raw_expected = case.get("expected")
        expected = _literal(raw_expected, result_type)
        args = ", ".join(_literal(value, type_name) for value, type_name in zip(arguments, parameter_types, strict=True))
        actual_name = f"vs_actual_{index}"
        lines.append(f"  const auto {actual_name} = {function}({args});")
        if result_type in _FLOAT_TYPES and raw_expected is not None:
            fval = float(raw_expected)
            if math.isnan(fval):
                comparison = f"std::isnan(static_cast<double>({actual_name}))"
            elif math.isinf(fval):
                comparison = f"(static_cast<double>({actual_name}) == static_cast<double>({expected}))"
            else:
                default_tol = 1e-5 if result_type == "float" else 1e-9
                atol = _validated_tol(case.get("atol"), default_tol, "atol")
                rtol = _validated_tol(case.get("rtol"), default_tol, "rtol")
                comparison = (
                    f"(std::isfinite(static_cast<double>({actual_name})) && "
                    f"std::fabs(static_cast<double>({actual_name}) - static_cast<double>({expected})) <= "
                    f"({atol!r} + {rtol!r} * std::fabs(static_cast<double>({expected}))))"
                )
        elif ret_vec_elem in _FLOAT_TYPES and isinstance(raw_expected, list):
            default_tol = 1e-5 if ret_vec_elem == "float" else 1e-9
            atol = _validated_tol(case.get("atol"), default_tol, "atol")
            rtol = _validated_tol(case.get("rtol"), default_tol, "rtol")
            exp_name = f"vs_expected_{index}"
            lines.append(f"  const auto {exp_name} = {expected};")
            comparison = (
                f"([&]() {{ if ({actual_name}.size() != {exp_name}.size()) return false; "
                f"for (size_t vi = 0; vi < {actual_name}.size(); ++vi) {{ "
                f"const double a = static_cast<double>({actual_name}[vi]); "
                f"const double e = static_cast<double>({exp_name}[vi]); "
                f"if (std::isnan(e)) {{ if (!std::isnan(a)) return false; }} "
                f"else if (std::isinf(e)) {{ if (a != e) return false; }} "
                f"else if (!std::isfinite(a) || std::fabs(a - e) > ({atol!r} + {rtol!r} * std::fabs(e))) {{ return false; }} "
                f"}} return true; }})()"
            )
        else:
            comparison = f"({actual_name} == {expected})"
        marker = f"VSPEC_{nonce}_{index}"
        if fail_fast:
            lines.extend([
                f"  if (!({comparison})) {{ std::cout << \"{marker}_FAIL\\n\"; return {100 + index % 100}; }}",
                f"  std::cout << \"{marker}_PASS\\n\";",
                "  ++checks;",
            ])
        else:
            lines.extend([
                f"  if ({comparison}) {{ std::cout << \"{marker}_PASS\\n\"; ++checks; }}",
                f"  else {{ std::cout << \"{marker}_FAIL\\n\"; }}",
            ])
    lines.extend([f"  return checks == {len(cases)} ? 0 : 1;", "}"])
    return _check_harness_size("\n".join(lines)), nonce


def run_unit_suite(spec: dict[str, Any], source: str, cases: Sequence[dict[str, Any]], *,
                   timeout_seconds: int = 30, fail_fast: bool = False,
                   deadline_monotonic: float | None = None) -> dict[str, Any]:
    del fail_fast
    if not cases or len(cases) > 500:
        raise TestOracleError("A unit suite must contain 1 to 500 test cases.")
    _, parameter_types, result_type = _specification_fields(spec)
    encoded_lines: list[str] = []
    tolerances: list[tuple[float | None, float | None]] = []
    ret_vec_elem = _vector_element(result_type)
    for index, case in enumerate(cases):
        arguments = case.get("arguments")
        if arguments is None:
            arguments = []
        if not isinstance(arguments, list) or len(arguments) != len(parameter_types):
            raise TestOracleError(f"Case {index + 1} must provide {len(parameter_types)} arguments.")
        raw_expected = case.get("expected")
        _literal(raw_expected, result_type)
        atol_val: float | None = None
        rtol_val: float | None = None
        if result_type in _FLOAT_TYPES or ret_vec_elem in _FLOAT_TYPES:
            default_tol = 1e-5 if (result_type == "float" or ret_vec_elem == "float") else 1e-9
            atol_val = _validated_tol(case.get("atol"), default_tol, "atol")
            rtol_val = _validated_tol(case.get("rtol"), default_tol, "rtol")
        tolerances.append((atol_val, rtol_val))
        encoded_args = [_encode_wire_value(val, ptype) for val, ptype in zip(arguments, parameter_types, strict=True)]
        encoded_lines.append("CALL " + str(index) + ("" if not encoded_args else " " + " ".join(encoded_args)))
    encoded_lines.append("QUIT")
    worker_src = build_candidate_worker_supervisor(spec)
    runner_src = build_candidate_worker_runner(spec, candidate_source=source)
    inline_anchor, linkage_hint = _candidate_linkage_anchor(spec, source)
    run = verify_cpp_isolated_worker(
        source,
        worker_src,
        worker_runner_source=runner_src,
        stdin_bytes=("\n".join(encoded_lines) + "\n").encode("utf-8"),
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 10),
        deadline_monotonic=deadline_monotonic,
        inline_anchor_code=inline_anchor,
        linkage_hint=linkage_hint,
    )
    run_status = str(run.get("status") or "")
    outcomes, corrupted = _parse_worker_result_stream(str(run.get("result_stream") or ""), len(cases), result_type)
    if run.get("result_truncated"):
        corrupted = True

    results: list[dict[str, Any]] = []
    passed_count = 0
    failed_count = 0
    runtime_err_count = 0
    for index, case in enumerate(cases):
        outcome = outcomes.get(index)
        if outcome is None or corrupted:
            case_status = "NOT_RUN"
        elif outcome[0] == "ERR":
            case_status = "FAIL"
            runtime_err_count += 1
        elif outcome[0] == "EXC":
            case_status = "FAIL"
            failed_count += 1
        else:
            atol_v, rtol_v = tolerances[index]
            matched = _values_match(outcome[1], case.get("expected"), result_type, atol=atol_v, rtol=rtol_v)
            case_status = "PASS" if matched else "FAIL"
            if matched:
                passed_count += 1
            else:
                failed_count += 1
        results.append({"case_id": str(case.get("case_id", index + 1)), "status": case_status})

    if run_status == "PASS":
        if corrupted or len(outcomes) != len(cases) or runtime_err_count > 0:
            status = "FAILED_RUNTIME"
        elif failed_count > 0:
            status = "FAILED"
        elif passed_count == len(cases):
            status = "PASS"
        else:
            status = "INCONCLUSIVE"
    elif run_status == "RUN_FAILED":
        if runtime_err_count > 0 and failed_count == 0:
            status = "FAILED_RUNTIME"
        else:
            status = "FAILED" if failed_count > 0 else "FAILED_RUNTIME"
    elif run_status == "COMPILE_FAILED":
        status = "COMPILE_FAILED"
    else:
        status = run_status

    return {"mode": "unit", "status": status, "case_count": len(cases),
            "passed_cases": passed_count, "failed_cases": failed_count, "case_results": results,
            "execution": run,
            "translation_unit_isolation": "Candidate executes as an assertion-free isolated worker process over stdin/result-fd; expected values and assertions stay in Python.",
            "test_provenance": "Caller-supplied expected values; candidate process never sees expected outputs or verdicts.",
            "scope": "Observed function results for explicit cases via process-isolated sandbox worker."}


def _decoded_wire_to_json(val: Any) -> Any:
    """Convert decoded TestOracle wire values (bytes for std::string) into JSON-serializable Python values."""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8")
    if isinstance(val, list):
        return [_decoded_wire_to_json(item) for item in val]
    return val


def values_equivalent(actual: Any, expected: Any, type_name: str, *, atol: float | None = None, rtol: float | None = None) -> bool:
    """Compare two host Python values under TestOracle C++ semantics for `type_name`."""
    norm = _valid_type(type_name)
    elem = _vector_element(norm)
    if norm in _STRING_TYPES and isinstance(actual, str):
        actual_wire: Any = actual.encode("utf-8")
    elif elem and elem in _STRING_TYPES and isinstance(actual, list):
        actual_wire = [item.encode("utf-8") if isinstance(item, str) else item for item in actual]
    else:
        actual_wire = actual
    return _values_match(actual_wire, expected, type_name, atol=atol, rtol=rtol)


def evaluate_reference_value(
    spec: dict[str, Any],
    source: str,
    arguments: Sequence[Any],
    *,
    timeout_seconds: int = 15,
    deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Execute a C++ implementation on a single argument tuple inside the isolated worker and return its decoded value."""
    _, parameter_types, result_type = _specification_fields(spec)
    if not isinstance(arguments, (list, tuple)) or len(arguments) != len(parameter_types):
        raise TestOracleError(f"Expected {len(parameter_types)} arguments.")
    encoded_args = [_encode_wire_value(val, ptype) for val, ptype in zip(arguments, parameter_types, strict=True)]
    stdin_lines = [
        "CALL 0" + ("" if not encoded_args else " " + " ".join(encoded_args)),
        "QUIT",
    ]
    worker_src = build_candidate_worker_supervisor(spec)
    runner_src = build_candidate_worker_runner(spec, candidate_source=source)
    inline_anchor, linkage_hint = _candidate_linkage_anchor(spec, source)
    run = verify_cpp_isolated_worker(
        source,
        worker_src,
        worker_runner_source=runner_src,
        stdin_bytes=("\n".join(stdin_lines) + "\n").encode("utf-8"),
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 10),
        deadline_monotonic=deadline_monotonic,
        inline_anchor_code=inline_anchor,
        linkage_hint=linkage_hint,
    )
    run_status = str(run.get("status") or "")
    outcomes, corrupted = _parse_worker_result_stream(str(run.get("result_stream") or ""), 1, result_type)
    if run.get("result_truncated"):
        corrupted = True
    outcome = outcomes.get(0)
    if run_status == "PASS" and not corrupted and len(outcomes) == 1 and outcome is not None and outcome[0] == "OK":
        try:
            json_value = _decoded_wire_to_json(outcome[1])
        except UnicodeDecodeError:
            return {"status": "NON_UTF8", "value": None, "execution": run}
        return {"status": "OK", "value": json_value, "execution": run}
    if run_status in {"BLOCKED", "TIMEOUT", "COMPILE_FAILED"}:
        return {"status": run_status, "value": None, "execution": run}
    if outcome is not None and outcome[0] in {"ERR", "EXC"}:
        return {"status": "RUNTIME_ERROR", "value": None, "execution": run}
    return {"status": "FAILED_RUNTIME", "value": None, "execution": run}


def generate_integer_examples(
    bounds: Sequence[dict[str, int]],
    *,
    examples: int,
    seed: int,
    parameter_types: Sequence[str] | None = None,
    target_abi: str = "LP64",
) -> list[tuple[int | bool, ...]]:
    limits_map = _int_limits_for_abi(target_abi)
    if not bounds or len(bounds) > 32 or not 1 <= examples <= 2000:
        raise TestOracleError("Property generation requires 1-32 integer ranges and 1-2000 examples.")
    if parameter_types is not None and len(parameter_types) != len(bounds):
        raise TestOracleError(
            f"Property generation received {len(bounds)} parameter ranges for {len(parameter_types)} parameters."
        )
    strategies: list[st.SearchStrategy[int | bool]] = []
    for index, bound in enumerate(bounds):
        low, high = bound.get("minimum"), bound.get("maximum")
        if isinstance(low, bool) or isinstance(high, bool) or not isinstance(low, int) or not isinstance(high, int) or low > high:
            raise TestOracleError(f"Parameter range {index + 1} is invalid.")
        if low < -(2**63) or high > 2**64 - 1:
            raise TestOracleError(f"Parameter range {index + 1} exceeds supported integer widths.")
        norm: str | None = None
        if parameter_types is not None:
            norm = normalize_type(str(parameter_types[index]))
            if norm in limits_map:
                p_low, p_high = limits_map[norm]
                if low < p_low or high > p_high:
                    raise TestOracleError(
                        f"Parameter range {index + 1} [{low}, {high}] exceeds range [{p_low}, {p_high}] of C++ parameter type {norm!r}."
                    )
            elif norm in _BOOL_TYPES:
                if low < 0 or high > 1:
                    raise TestOracleError(f"Parameter range {index + 1} [{low}, {high}] exceeds Boolean bounds [0, 1].")
            else:
                raise TestOracleError(f"Property generation does not support range for parameter type {norm!r}.")
        if norm in _BOOL_TYPES:
            if low == 0 and high == 0:
                strategies.append(st.just(False))
            elif low == 1 and high == 1:
                strategies.append(st.just(True))
            else:
                strategies.append(st.booleans())
        else:
            strategies.append(st.integers(min_value=low, max_value=high))
    strategy = st.tuples(*strategies)
    values: list[tuple[int | bool, ...]] = []

    @hypothesis_seed(seed)
    @settings(
        max_examples=examples,
        database=None,
        deadline=None,
        derandomize=False,
        suppress_health_check=list(HealthCheck),
    )
    @given(strategy)
    def collect(args: tuple[int | bool, ...]) -> None:
        values.append(args)

    try:
        collect()
    except hypothesis_errors.HypothesisException as exc:
        raise TestOracleError(f"Hypothesis could not generate property examples: {exc}") from exc
    return values


def build_property_harness(spec: dict[str, Any], examples: Sequence[Sequence[int | bool]], expression: str,
                           *, reference_expression: str | None = None,
                           transformed_arguments: Sequence[Sequence[int | bool]] | None = None,
                           candidate_source: str | None = None) -> tuple[str, str]:
    function, parameter_types, result_type = _specification_fields(spec)
    if not parameter_types:
        raise TestOracleError("Property generation requires at least one parameter.")
    if len(examples) > 2000 or not examples:
        raise TestOracleError("Property suite must contain 1 to 2000 examples.")
    if any(_vector_element(kind) or (kind not in _INT_LIMITS and kind not in _BOOL_TYPES) for kind in parameter_types):
        raise TestOracleError("Property generation currently supports integral and Boolean scalar parameters only.")
    if result_type not in _INT_LIMITS and result_type not in _BOOL_TYPES:
        raise TestOracleError("Property expressions currently support integral or Boolean return values only.")
    allowed = {f"arg{i}" for i in range(len(parameter_types))} | {"result"}
    if reference_expression:
        allowed.add("reference")
    if transformed_arguments is not None:
        allowed.add("transformed_result")
    _assert_meaningful_property(
        expression, parameter_types, result_type, allowed, reference_expression=reference_expression
    )
    try:
        compiled_expression = to_cpp_expression(expression, allowed)
        base_ref_expr = (
            to_cpp_expression(reference_expression, allowed - {"result", "reference"})
            if reference_expression
            else None
        )
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    if transformed_arguments is not None and len(transformed_arguments) != len(examples):
        raise TestOracleError("Transformed examples must match the generated example count.")
    nonce = secrets.token_hex(12)
    forward_decl = _forward_declaration(spec, candidate_source)
    lines = ["#include <cstddef>", "#include <cstdint>", "#include <iostream>", "#include <string>", "#include <vector>", forward_decl, "int main() {", "  int checks = 0;"]
    for index, args in enumerate(examples):
        if len(args) != len(parameter_types):
            raise TestOracleError(f"Property example {index + 1} has the wrong number of arguments.")
        literals = [_literal(value, kind) for value, kind in zip(args, parameter_types, strict=True)]
        names = [f"vs_arg{position}_{index}" for position in range(len(args))]
        for name, literal, kind in zip(names, literals, parameter_types, strict=True):
            lines.append(f"  const {_canonical_cpp_type(kind)} {name} = {literal};")
        call_args = ", ".join(names)
        lines.append(f"  const {_canonical_cpp_type(result_type)} vs_result_{index} = {function}({call_args});")
        expression_names = {f"arg{position}": name for position, name in enumerate(names)}
        expression_names["result"] = f"vs_result_{index}"
        if base_ref_expr:
            ref_expr = base_ref_expr
            for key, name in expression_names.items():
                ref_expr = re.sub(rf"\b{re.escape(key)}\b", name, ref_expr)
            lines.append(f"  const {_canonical_cpp_type(result_type)} vs_reference_{index} = {ref_expr};")
            expression_names["reference"] = f"vs_reference_{index}"
        if transformed_arguments is not None:
            other = transformed_arguments[index]
            if len(other) != len(parameter_types):
                raise TestOracleError("Transformed example has the wrong argument count.")
            other_literals = [_literal(value, kind) for value, kind in zip(other, parameter_types, strict=True)]
            other_names = [f"vs_transformed_arg{position}_{index}" for position in range(len(other))]
            for name, literal, kind in zip(other_names, other_literals, parameter_types, strict=True):
                lines.append(f"  const {_canonical_cpp_type(kind)} {name} = {literal};")
            lines.append(f"  const {_canonical_cpp_type(result_type)} vs_transformed_result_{index} = {function}({', '.join(other_names)});")
            expression_names["transformed_result"] = f"vs_transformed_result_{index}"
        compiled = compiled_expression
        for key, name in expression_names.items():
            compiled = re.sub(rf"\b{re.escape(key)}\b", name, compiled)
        marker = f"VSPEC_{nonce}_{index}"
        lines.extend([f"  if (!({compiled})) {{ std::cout << \"{marker}_FAIL\\n\"; return {100 + index % 100}; }}",
                      f"  std::cout << \"{marker}_PASS\\n\";", "  ++checks;"])
    lines.extend([f"  return checks == {len(examples)} ? 0 : 90;", "}"])
    return _check_harness_size("\n".join(lines)), nonce


def run_generated_property_suite(spec: dict[str, Any], source: str, bounds: Sequence[dict[str, int]],
                                 expression: str, *, examples: int = 100, seed: int = 0,
                                 mode: str = "property", reference_expression: str | None = None,
                                 transformed_arguments: Sequence[Sequence[int | bool]] | None = None,
                                 timeout_seconds: int = 30,
                                 deadline_monotonic: float | None = None) -> dict[str, Any]:
    _, parameter_types, result_type = _specification_fields(spec)
    generated = generate_integer_examples(bounds, examples=examples, seed=seed, parameter_types=parameter_types)
    if any(_vector_element(kind) or (kind not in _INT_LIMITS and kind not in _BOOL_TYPES) for kind in parameter_types):
        raise TestOracleError("Property generation currently supports integral and Boolean scalar parameters only.")
    if result_type not in _INT_LIMITS and result_type not in _BOOL_TYPES:
        raise TestOracleError("Property expressions currently support integral or Boolean return values only.")
    allowed = {f"arg{i}" for i in range(len(parameter_types))} | {"result"}
    if reference_expression:
        allowed.add("reference")
    if transformed_arguments is not None:
        allowed.add("transformed_result")
    _assert_meaningful_property(
        expression, parameter_types, result_type, allowed, reference_expression=reference_expression
    )
    try:
        parse_restricted_expression(expression, allowed)
        if reference_expression:
            parse_restricted_expression(reference_expression, allowed - {"result", "reference"})
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    if transformed_arguments is not None and len(transformed_arguments) != len(generated):
        raise TestOracleError("Transformed examples must match the generated example count.")

    total_calls = len(generated) * (2 if transformed_arguments is not None else 1)
    encoded_lines: list[str] = []
    for idx, args in enumerate(generated):
        encoded_args = [_encode_wire_value(val, kind) for val, kind in zip(args, parameter_types, strict=True)]
        encoded_lines.append("CALL " + str(idx) + ("" if not encoded_args else " " + " ".join(encoded_args)))
    if transformed_arguments is not None:
        for idx, targs in enumerate(transformed_arguments):
            if len(targs) != len(parameter_types):
                raise TestOracleError("Transformed example has the wrong argument count.")
            encoded_t = [_encode_wire_value(val, kind) for val, kind in zip(targs, parameter_types, strict=True)]
            encoded_lines.append("CALL " + str(len(generated) + idx) + ("" if not encoded_t else " " + " ".join(encoded_t)))
    encoded_lines.append("QUIT")

    worker_src = build_candidate_worker_supervisor(spec)
    runner_src = build_candidate_worker_runner(spec, candidate_source=source)
    inline_anchor, linkage_hint = _candidate_linkage_anchor(spec, source)
    run = verify_cpp_isolated_worker(
        source,
        worker_src,
        worker_runner_source=runner_src,
        stdin_bytes=("\n".join(encoded_lines) + "\n").encode("utf-8"),
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 10),
        deadline_monotonic=deadline_monotonic,
        inline_anchor_code=inline_anchor,
        linkage_hint=linkage_hint,
    )
    run_status = str(run.get("status") or "")
    outcomes, corrupted = _parse_worker_result_stream(str(run.get("result_stream") or ""), total_calls, result_type)
    if run.get("result_truncated"):
        corrupted = True

    passed = 0
    failed_index: int | None = None
    saw_runtime_err = False
    counterexample: dict[str, Any] | None = None
    if run_status in {"PASS", "RUN_FAILED"} and not corrupted:
        for idx, args in enumerate(generated):
            out = outcomes.get(idx)
            if out is None:
                break
            if out[0] in {"EXC", "ERR"}:
                failed_index = idx
                saw_runtime_err = (out[0] == "ERR")
                counterexample = {
                    "index": idx,
                    "arguments": list(args),
                    "runtime_error": saw_runtime_err,
                    "exception": out[0] == "EXC",
                }
                break
            env: dict[str, int | bool] = {f"arg{pos}": val for pos, val in enumerate(args)}
            env["result"] = out[1]
            if reference_expression:
                arg_env = {f"arg{pos}": val for pos, val in enumerate(args)}
                env["reference"] = eval_restricted_expression(reference_expression, arg_env)
            if transformed_arguments is not None:
                tout = outcomes.get(len(generated) + idx)
                if tout is None:
                    break
                if tout[0] in {"EXC", "ERR"}:
                    failed_index = idx
                    saw_runtime_err = (tout[0] == "ERR")
                    counterexample = {
                        "index": idx,
                        "arguments": list(args),
                        "runtime_error": saw_runtime_err,
                        "transformed_exception": tout[0] == "EXC",
                    }
                    break
                env["transformed_result"] = tout[1]
            try:
                ok = bool(eval_restricted_expression(expression, env))
            except ExpressionError as exc:
                raise TestOracleError(str(exc)) from exc
            if not ok:
                failed_index = idx
                counterexample = {"index": idx, "arguments": list(args), "result": out[1]}
                break
            passed += 1

    if run_status == "PASS":
        if corrupted or len(outcomes) != total_calls:
            status = "INCONCLUSIVE"
        elif saw_runtime_err:
            status = "FAILED_RUNTIME"
        elif failed_index is not None:
            status = "FAILED"
        elif passed == len(generated):
            status = "PASS"
        else:
            status = "INCONCLUSIVE"
    elif saw_runtime_err:
        status = "FAILED_RUNTIME"
    elif failed_index is not None or run_status == "RUN_FAILED":
        status = "FAILED"
    else:
        status = run_status

    return {"mode": mode, "status": status, "seed": seed, "generated_examples": len(generated),
            "passed_examples": passed,
            "failure_marker": f"CASE_{failed_index}_FAIL" if failed_index is not None else None,
            "counterexample": counterexample,
            "input_ranges": list(bounds), "property_expression": expression,
            "reference_expression": reference_expression, "execution": run,
            "translation_unit_isolation": "Candidate executes as an assertion-free isolated worker process over stdin/result-fd; property formulas stay in Python.",
            "test_provenance": "Hypothesis-generated arguments; property, reference, and metamorphic expressions evaluated outside the candidate binary.",
            "scope": "Bounded property checks against generated integer/Boolean examples; not a proof over all inputs."}


def _code_tokens(source: str) -> list[tuple[str, int, int]]:
    tokens = []
    for match in _TOKEN_RE.finditer(source):
        text = match.group(0)
        if text.lstrip().startswith("#") or text.startswith(("//", "/*", '"', "'")):
            continue
        tokens.append((text, match.start(), match.end()))
    return tokens


@dataclass(frozen=True)
class Mutation:
    mutation_id: str
    operator: str
    original: str
    replacement: str
    start: int
    end: int


def generate_mutations(source: str, *, limit: int = 50) -> list[Mutation]:
    if not 1 <= limit <= 500:
        raise TestOracleError("Mutation limit must be between 1 and 500.")
    tokens = _code_tokens(source)
    relational = {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "=="}
    arithmetic = {"+": "-", "-": "+", "*": "/", "/": "*"}
    boolean_ops = {"&&": "||", "||": "&&", "true": "false", "false": "true"}
    boundary_lits = {"0": "1", "1": "0"}
    mutations: list[Mutation] = []

    template_names = {"vector", "array", "span", "set", "map", "unordered_map", "unordered_set", "limits", "pair", "tuple", "static_cast"}
    type_or_decl = {
        "void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
        "auto", "const", "volatile", "struct", "class", "typename", "using", "typedef",
        "*", "&", "::", "<", ",", "(", ";", "=", "return", "static_cast", "reinterpret_cast",
    }
    brace_depth = 0
    for index, (value, start, end) in enumerate(tokens):
        if value == "{":
            brace_depth += 1
            continue
        if value == "}":
            brace_depth = max(0, brace_depth - 1)
            continue
        if brace_depth <= 0:
            continue
        prev_tok = tokens[index - 1][0] if index > 0 else ""
        next_tok = tokens[index + 1][0] if index + 1 < len(tokens) else ""
        if value in relational:
            if value in {"<", ">"} and (prev_tok in template_names or next_tok in {";", ")", ">", ","}):
                continue
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "relational", value, relational[value], start, end))
        elif value in arithmetic:
            if value in {"*", "/"} and (
                prev_tok in type_or_decl
                or next_tok in {"const", "volatile", ")", ",", ";", "*", "&"}
            ):
                continue
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "arithmetic", value, arithmetic[value], start, end))
        elif value in boolean_ops:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "boolean", value, boolean_ops[value], start, end))
        elif value in boundary_lits and index > 0 and tokens[index - 1][0] in {"=", "<", "<=", ">", ">=", "+", "-"}:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "boundary", value, boundary_lits[value], start, end))
        elif value in {"++", "--"}:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "boundary", value, "--" if value == "++" else "++", start, end))
        if value in {"0", "1"} and index > 0 and tokens[index - 1][0] == "return":
            other = "-1" if value == "0" else "0"
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "return_value", value, other, start, end))
        elif value == "return" and index + 2 < len(tokens) and tokens[index + 1][0] not in {"0", "1", ";"}:
            stmt_end = next((tokens[j][2] for j in range(index + 1, min(len(tokens), index + 64)) if tokens[j][0] == ";"), None)
            if stmt_end is not None:
                original_expr = source[tokens[index + 1][1]:stmt_end - 1]
                if original_expr.strip() and original_expr.strip() != "0":
                    mutations.append(Mutation(
                        f"M{len(mutations)+1:04d}", "return_value", original_expr, "0",
                        tokens[index + 1][1], stmt_end - 1,
                    ))
        if len(mutations) >= limit:
            break

    # Selected statement deletion for standalone simple expression/assignment lines inside braces (comment/string-safe!).
    if len(mutations) < limit:
        cleaned_src = _strip_comments_strings_and_macros(source)
        raw_lines = source.splitlines(keepends=True)
        clean_lines = cleaned_src.splitlines(keepends=True)
        offset = 0
        brace_depth = 0
        for line, cline in zip(raw_lines, clean_lines):
            stripped = cline.strip()
            brace_depth += stripped.count("{") - stripped.count("}")
            raw_stripped = line.strip()
            if (brace_depth > 0 and stripped.endswith(";") and not stripped.startswith((
                "#", "//", "return ", "if ", "for ", "while ", "int ", "long ", "bool ",
                "std::", "double ", "float ", "size_t ", "const ", "auto ", "using ", "typedef ",
            )) and ("=" in stripped or "++" in stripped or "--" in stripped)):
                mutations.append(Mutation(
                    f"M{len(mutations)+1:04d}", "statement_deletion", raw_stripped, "/* deleted */",
                    offset + line.find(raw_stripped), offset + line.find(raw_stripped) + len(raw_stripped),
                ))
                if len(mutations) >= limit:
                    break
            offset += len(line)

    # Append non-equivalent relational inversions (< <-> >, <= <-> >=) after primary pass so ternary/clamp conditionals stay killable.
    if len(mutations) < limit:
        rel_inverse = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
        brace_depth = 0
        for index, (value, start, end) in enumerate(tokens):
            if value == "{":
                brace_depth += 1
                continue
            if value == "}":
                brace_depth = max(0, brace_depth - 1)
                continue
            if brace_depth <= 0:
                continue
            prev_tok = tokens[index - 1][0] if index > 0 else ""
            next_tok = tokens[index + 1][0] if index + 1 < len(tokens) else ""
            if value in rel_inverse:
                if value in {"<", ">"} and (prev_tok in template_names or next_tok in {";", ")", ">", ","}):
                    continue
                mutations.append(Mutation(f"M{len(mutations)+1:04d}", "relational", value, rel_inverse[value], start, end))
                if len(mutations) >= limit:
                    break
    return mutations


def apply_mutation(source: str, mutation: Mutation) -> str:
    if source[mutation.start:mutation.end] != mutation.original:
        raise TestOracleError("Mutation source offsets no longer match the original source.")
    return source[:mutation.start] + mutation.replacement + source[mutation.end:]


def _token_signature(source: str) -> str:
    return " ".join(tok for tok, _, _ in _code_tokens(source))


def run_mutation_suite(spec: dict[str, Any], source: str, cases: Sequence[dict[str, Any]], *,
                       limit: int = 50, timeout_seconds: int = 30,
                       time_budget_seconds: int = 120,
                       deadline_monotonic: float | None = None) -> dict[str, Any]:
    if not 1 <= time_budget_seconds <= 600:
        raise TestOracleError("Mutation time budget must be between 1 and 600 seconds.")
    started = time.perf_counter()
    end_time = time.monotonic() + time_budget_seconds
    if deadline_monotonic is not None:
        end_time = min(end_time, deadline_monotonic)
    base_rem = max(0.0, end_time - time.monotonic())
    if base_rem <= 0.0:
        return {"mode": "mutation", "status": "PARTIAL", "execution_status": "PARTIAL",
                "adequacy_status": "INSUFFICIENT_NO_VALID_MUTANTS", "baseline": {"status": "TIMEOUT"},
                "total_generated": 0, "executed": 0, "valid_mutants": 0, "zero_valid_mutants_warning": True,
                "coverage_strength": "INSUFFICIENT_NO_VALID_MUTANTS",
                "killed": 0, "survived": 0, "invalid": 0, "suspected_equivalent": 0,
                "blocked": 0, "timeout": 1, "unclassified": 0, "not_run": 0,
                "mutation_score": None, "time_budget_seconds": time_budget_seconds,
                "elapsed_seconds": 0.0, "mutants": []}
    baseline = run_unit_suite(
        spec, source, cases,
        timeout_seconds=max(1, min(timeout_seconds, math.ceil(base_rem))),
        deadline_monotonic=end_time,
    )
    if baseline["status"] != "PASS":
        return {"mode": "mutation", "status": "BASELINE_NOT_PASSING", "baseline": baseline,
                "total_generated": 0, "executed": 0, "killed": 0, "survived": 0,
                "invalid": 0, "suspected_equivalent": 0, "blocked": 0, "timeout": 0,
                "unclassified": 0, "mutants": []}
    baseline_sig = _token_signature(source)
    mutants = generate_mutations(source, limit=limit)
    rows: list[dict[str, Any]] = []
    for mutation in mutants:
        remaining = end_time - time.monotonic()
        if remaining <= 0.0:
            rows.extend({"mutation": item.__dict__, "status": "NOT_RUN", "result": None}
                        for item in mutants[len(rows):])
            break
        mutated_source = apply_mutation(source, mutation)
        if _token_signature(mutated_source) == baseline_sig:
            rows.append({"mutation": mutation.__dict__, "status": "SUSPECTED_EQUIVALENT", "result": None})
            continue
        result = run_unit_suite(
            spec, mutated_source, cases,
            timeout_seconds=max(1, min(timeout_seconds, math.ceil(remaining))),
            deadline_monotonic=end_time,
        )
        run_status = str(result.get("status") or "")
        raw_exec = result.get("execution")
        exec_info: dict[str, Any] = raw_exec if isinstance(raw_exec, dict) else {}
        timed_out_stage = str(exec_info.get("timed_out_stage") or "")
        if run_status == "PASS":
            status = "SURVIVED"
        elif run_status in {"FAILED", "FAILED_RUNTIME", "RUN_FAILED"}:
            status = "KILLED"
        elif run_status == "COMPILE_FAILED":
            status = "INVALID"
        elif run_status == "BLOCKED":
            status = "BLOCKED"
        elif run_status == "TIMEOUT":
            # Only runtime hangs indicate a mutant-induced infinite loop; compilation timeouts are tracked separately.
            status = "KILLED" if timed_out_stage == "runtime" else "TIMEOUT"
        elif run_status in {"INCONCLUSIVE", "UNSUPPORTED", "CANCELLED"}:
            status = "UNCLASSIFIED"
        else:
            status = "UNCLASSIFIED"
        rows.append({"mutation": mutation.__dict__, "status": status, "result": result})
    counts = {status.lower(): sum(row["status"] == status for row in rows)
              for status in ("KILLED", "SURVIVED", "INVALID", "SUSPECTED_EQUIVALENT", "BLOCKED", "TIMEOUT", "UNCLASSIFIED", "NOT_RUN")}
    denominator = counts["killed"] + counts["survived"]
    limitations = [
        "Token/statement fallback mutator covers relational, boundary, arithmetic, boolean, return-value, and simple statement deletion.",
        "A high mutation score does not prove specification correctness or cover equivalent mutants semantically.",
    ]
    if denominator == 0:
        limitations.append("Zero valid/compilable mutants were evaluated; mutation analysis does not establish test-oracle strength.")
    incomplete = counts["blocked"] or counts["not_run"] or counts["timeout"] or counts["unclassified"]
    exec_status = "COMPLETED" if not incomplete else "PARTIAL"
    adequacy_status = "INSUFFICIENT_NO_VALID_MUTANTS" if denominator == 0 else "EVALUATED"
    mull_bin = shutil.which("mull-runner") or shutil.which("mull-cxx")
    mull_note = (
        f"Mull binary detected at {mull_bin}; VeriSpec executes its controlled in-process C++17 fallback mutator to guarantee per-mutant sandbox/budget isolation."
        if mull_bin
        else f"Mull is unavailable or not configured on this host (clang++={shutil.which('clang++') or 'none'}); using bounded VeriSpec C++ fallback mutator."
    )
    return {"mode": "mutation", "status": exec_status,
            "execution_status": exec_status,
            "adequacy_status": adequacy_status,
            "baseline": baseline, "total_generated": len(mutants), "executed": denominator,
            "valid_mutants": denominator, "zero_valid_mutants_warning": denominator == 0,
            "coverage_strength": adequacy_status,
            "killed": counts["killed"], "survived": counts["survived"], "invalid": counts["invalid"],
            "suspected_equivalent": counts["suspected_equivalent"],
            "blocked": counts["blocked"], "timeout": counts["timeout"],
            "unclassified": counts["unclassified"],
            "mutation_score": counts["killed"] / denominator if denominator else None,
            "not_run": counts["not_run"], "time_budget_seconds": time_budget_seconds,
            "elapsed_seconds": time.perf_counter() - started,
            "mull_binary_detected": mull_bin,
            "mull_compatibility": mull_note,
            "limitations": limitations,
            "mutants": rows}


def run_rapidcheck_suite(spec: dict[str, Any], source: str, property_expression: str,
                         *, justification: str = "Caller-reviewed RapidCheck property",
                         max_success: int = 100, seed: int | None = None,
                         timeout_seconds: int = 30,
                         deadline_monotonic: float | None = None) -> dict[str, Any]:
    """Build and execute C++17 RapidCheck in a separate bwrap oracle namespace talking to a worker bwrap."""
    function, parameter_types, result_type = _specification_fields(spec)
    supported_elem = _INT_LIMITS.keys() | _BOOL_TYPES
    for kind in parameter_types:
        elem = _vector_element(kind)
        if elem:
            if elem not in supported_elem:
                raise TestOracleError(f"RapidCheck does not currently support vector element type {elem!r}.")
        elif kind not in _INT_LIMITS and kind not in _BOOL_TYPES and kind not in _STRING_TYPES:
            raise TestOracleError(f"RapidCheck does not currently support parameter type {kind!r}.")
    if result_type not in _INT_LIMITS and result_type not in _BOOL_TYPES:
        raise TestOracleError("RapidCheck property expression currently supports integral or Boolean return types.")
    allowed = {f"arg{i}" for i in range(len(parameter_types))} | {"result"}
    _assert_meaningful_property(property_expression, parameter_types, result_type, allowed)
    try:
        compiled = to_cpp_expression(property_expression, allowed)
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    params_sig = ", ".join(
        f"const {_canonical_cpp_type(kind)}& arg{i}" if (_vector_element(kind) or kind in _STRING_TYPES) else f"{_canonical_cpp_type(kind)} arg{i}"
        for i, kind in enumerate(parameter_types)
    )
    nonce = secrets.token_hex(8)
    rc_config = f"max_success={int(max_success)}"
    if seed is not None:
        rc_config += f" seed={int(seed)}"
    worker_src = build_candidate_worker_supervisor(spec)
    runner_src = build_candidate_worker_runner(spec, candidate_source=source)
    ret_cpp = _canonical_cpp_type(result_type)
    encode_args_lines = [f"    req.push_back(' '); vs_ipc::append_value(req, arg{i});" for i in range(len(parameter_types))]
    oracle_harness = "\n".join([
        "#include <rapidcheck.h>",
        "#include <cstdint>",
        "#include <cstdlib>",
        "#include <iostream>",
        "#include <string>",
        "#include <vector>",
        _CPP_WIRE_HELPERS,
        "int main() {",
        "  int to_worker = -1;",
        "  int from_worker = -1;",
        "  if (!vs_ipc::parse_fd_env(\"VERISPEC_TO_WORKER_FD\", to_worker) ||",
        "      !vs_ipc::parse_fd_env(\"VERISPEC_FROM_WORKER_FD\", from_worker)) { return 77; }",
        "  vs_ipc::PipeLineReader reader{from_worker, {}};",
        "  uint64_t vs_seq = 0;",
        f"  setenv(\"RC_PARAMS\", \"{rc_config}\", 1);",
        f"  const bool ok = rc::check(\"{nonce}\", [&]({params_sig}) {{",
        "    const uint64_t seq = vs_seq++;",
        "    std::string req = \"CALL \" + std::to_string(seq);",
        *encode_args_lines,
        "    req.push_back('\\n');",
        "    if (!vs_ipc::write_all(to_worker, req)) { RC_FAIL(\"IPC write to worker failed\"); }",
        "    std::string resp;",
        "    if (!reader.read_line(resp)) { RC_FAIL(\"Candidate worker terminated early\"); }",
        "    const std::string ok_prefix = \"OK \" + std::to_string(seq) + \" \";",
        "    if (resp.rfind(ok_prefix, 0) != 0) { RC_FAIL(\"Candidate threw exception or malformed response\"); }",
        f"    {ret_cpp} result{{}};",
        "    if (!vs_ipc::Codec<" + ret_cpp + ">::decode(resp.substr(ok_prefix.size()), result)) {",
        "      RC_FAIL(\"Malformed scalar response from candidate worker\");",
        "    }",
        f"    RC_ASSERT({compiled});",
        "  });",
        "  const std::string quit_cmd = \"QUIT\\n\";",
        "  (void)vs_ipc::write_all(to_worker, quit_cmd);",
        "  ::close(to_worker);",
        "  if (ok) { std::cout << \"VSPEC_RC_PASS_" + nonce + "\\n\"; }",
        "  return ok ? 0 : 1;",
        "}",
    ])
    inline_anchor, linkage_hint = _candidate_linkage_anchor(spec, source)
    run = verify_cpp_rapidcheck(
        source,
        harness_source=oracle_harness,
        worker_source=worker_src,
        worker_runner_source=runner_src,
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 15),
        deadline_monotonic=deadline_monotonic,
        inline_anchor_code=inline_anchor,
        linkage_hint=linkage_hint,
    )
    stdout_text = run.get("stdout") or ""
    status = (
        ("PASS" if f"VSPEC_RC_PASS_{nonce}" in stdout_text else "INCONCLUSIVE")
        if run["status"] == "PASS"
        else "FAILED"
        if run["status"] == "RUN_FAILED"
        else run["status"]
    )
    rc_stderr = run.get("stderr") or ""
    shrunk_match = re.search(r"Falsifiable after \d+ tests?\s*\n\s*\n([^\n]+\n[^\n]+)", rc_stderr)
    repro_match = re.search(r'reproduce=([A-Za-z0-9+/=_-]+)', rc_stderr)
    return {
        "mode": "rapidcheck",
        "status": status,
        "property_expression": property_expression,
        "justification": justification,
        "max_success": max_success,
        "seed": seed,
        "shrunk_counterexample": shrunk_match.group(1).strip() if shrunk_match else None,
        "reproduce_token": repro_match.group(1) if repro_match else None,
        "shrinking": "RapidCheck native C++ shrinking",
        "execution": run,
        "scope": "Real C++17 RapidCheck randomized property checking and shrinking across dual isolated Linux bubblewrap namespaces.",
    }


def _vector_boundary_candidates(elem: str) -> list[list[Any]]:
    if elem in _BOOL_TYPES:
        return [[], [False], [True, True], [False, True, False]]
    if elem in _STRING_TYPES:
        return [[], [""], ["a", "a"], ["verispec_123", "a\x00b"]]
    if elem in _FLOAT_TYPES:
        return [[], [0.0], [1.0, -1.5, 1.0], [1e-5, -1e-5]]
    if elem in _INT_LIMITS:
        low, high = _INT_LIMITS[elem]
        if low < 0:
            return [[], [0], [1, 1, 2], [-5, 0, 5], [max(low, -100), min(high, 100)], [low, high]]
        return [[], [0], [1, 1, 2], [0, min(high, 100)], [0, min(high, 4294967295)]]
    raise TestOracleError(f"Unsupported boundary vector element type: {elem!r}.")


def _parse_numeric_constraints(spec: dict[str, Any]) -> tuple[int | None, int | None]:
    """Extract conservative lower/upper integer constraints declared in input_domain and preconditions."""
    clauses = " ; ".join(
        str(x)
        for x in [spec.get("input_domain") or "", *(spec.get("preconditions") or [])]
        if x
    ).casefold()
    low_bound: int | None = None
    high_bound: int | None = None
    if re.search(r"\bnon[- ]?negative\b", clauses) or re.search(r">=\s*0\b", clauses):
        low_bound = 0
    if re.search(r"\bpositive\b|>\s*0\b", clauses) and not re.search(r"\bnon[- ]?positive\b", clauses):
        low_bound = 1 if low_bound is None else max(low_bound, 1)
    for m in re.finditer(r"(?:in|range|domain|bounds|within)\s*\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]", clauses):
        lo_v, hi_v = int(m.group(1)), int(m.group(2))
        if lo_v <= hi_v:
            low_bound = lo_v if low_bound is None else max(low_bound, lo_v)
            high_bound = hi_v if high_bound is None else min(high_bound, hi_v)
    return low_bound, high_bound


def generate_standard_boundary_inputs(spec: dict[str, Any]) -> list[list[Any]]:
    """Generate deterministic normal, empty, domain-respecting boundary, duplicate, and extreme inputs."""
    _, parameter_types, _ = _specification_fields(spec)
    low_bound, high_bound = _parse_numeric_constraints(spec)
    per_param_candidates: list[list[Any]] = []
    for kind in parameter_types:
        elem = _vector_element(kind)
        if elem:
            vecs = _vector_boundary_candidates(elem)
            if low_bound is not None and elem in _INT_LIMITS:
                vecs = [
                    [max(low_bound, min(high_bound if high_bound is not None else 10**18, v)) for v in row]
                    if row else row
                    for row in vecs
                ]
            per_param_candidates.append(vecs)
        elif kind in _STRING_TYPES:
            per_param_candidates.append(["", "a", "abba", "Aa", "verispec_123"])
        elif kind in _BOOL_TYPES:
            per_param_candidates.append([False, True])
        elif kind in _INT_LIMITS:
            low, high = _INT_LIMITS[kind]
            eff_lo = low if low_bound is None else max(low, low_bound)
            eff_hi = high if high_bound is None else min(high, high_bound)
            if eff_lo > eff_hi:
                eff_lo, eff_hi = low, high
            raw_cands = [0, 1, -1, 7, -7, max(eff_lo, -100), min(eff_hi, 100), eff_lo, eff_hi]
            filtered: list[int] = []
            seen_i: set[int] = set()
            for v in raw_cands:
                if eff_lo <= v <= eff_hi and v not in seen_i:
                    filtered.append(v)
                    seen_i.add(v)
            per_param_candidates.append(filtered or [eff_lo, eff_hi])
        else:
            f_cands: list[float] = [0.0, 1.0, -1.5, 3.25]
            if low_bound is not None:
                f_cands = [v for v in f_cands if v >= low_bound]
                if float(low_bound) not in f_cands:
                    f_cands.insert(0, float(low_bound))
            else:
                f_cands.extend([math.inf, -math.inf, math.nan])
            per_param_candidates.append(f_cands or [0.0])

    if not per_param_candidates:
        return [[]]
    max_len = max(len(c) for c in per_param_candidates)
    cases: list[list[Any]] = []
    # Keep row 0 as the baseline minimal/zero tuple, then stagger later indices so same-type parameters vary independently.
    for idx in range(max_len):
        if idx == 0:
            row = [c[0] for c in per_param_candidates]
        else:
            row = [c[(idx + p_idx * 2) % len(c)] for p_idx, c in enumerate(per_param_candidates)]
        if row not in cases:
            cases.append(row)
    if len(per_param_candidates) >= 2 and all(len(c) >= 2 for c in per_param_candidates):
        asym_a = [c[-1 if p_idx % 2 else 0] for p_idx, c in enumerate(per_param_candidates)]
        asym_b = [c[0 if p_idx % 2 else -1] for p_idx, c in enumerate(per_param_candidates)]
        for extra in (asym_a, asym_b):
            if extra not in cases:
                cases.append(extra)
    return cases


def build_boundary_sanitizer_harness(
    spec: dict[str, Any],
    *,
    candidate_source: str | None = None,
    max_vectors: int = 4,
) -> tuple[str, str | None, str | None]:
    """Build an entrypoint harness calling the candidate on safe boundary vectors so sanitizers run on function-only code."""
    function, parameter_types, _ = _resolved_signature_parts(spec, candidate_source)
    vectors = generate_standard_boundary_inputs(spec)[:max_vectors]
    forward_decl = _forward_declaration(spec, candidate_source)
    call_stmts: list[str] = []
    for idx, args in enumerate(vectors):
        lit_args = [_literal(val, ptype) for val, ptype in zip(args, parameter_types, strict=True)]
        call_stmts.append(f"  try {{ volatile auto r_{idx} = {function}({', '.join(lit_args)}); (void)r_{idx}; }} catch (...) {{}}")
    harness = "\n".join([
        "#include <limits>",
        "#include <string>",
        "#include <vector>",
        forward_decl,
        "int main() {",
        *call_stmts,
        "  return 0;",
        "}",
    ])
    inline_anchor, linkage_hint = _candidate_linkage_anchor(spec, candidate_source)
    return _check_harness_size(harness), inline_anchor, linkage_hint


def run_boundary_suite(
    spec: dict[str, Any],
    source: str,
    *,
    timeout_seconds: int = 20,
    max_vectors: int = 9,
    deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Generate and run deterministic boundary inputs inside an isolated worker to catch crashes or hangs."""
    if not spec.get("function_name") or not isinstance(spec.get("parameter_types"), list):
        return {
            "mode": "boundary",
            "status": "UNSUPPORTED",
            "reason": "Boundary execution requires an explicit function_name and parameter_types list.",
            "vector_count": 0,
            "elapsed_seconds": 0.0,
        }
    try:
        _, param_types, result_type = _specification_fields(spec)
        arg_sets = generate_standard_boundary_inputs(spec)[:max_vectors]
        if not arg_sets:
            return {
                "mode": "boundary",
                "status": "UNSUPPORTED",
                "reason": "No boundary input vectors could be derived from the parameter types.",
                "vector_count": 0,
                "elapsed_seconds": 0.0,
            }
        encoded_lines: list[str] = []
        for idx, args in enumerate(arg_sets):
            encoded_args = [_encode_wire_value(val, ptype) for val, ptype in zip(args, param_types, strict=True)]
            encoded_lines.append("CALL " + str(idx) + ("" if not encoded_args else " " + " ".join(encoded_args)))
        encoded_lines.append("QUIT")
        worker_src = build_candidate_worker_supervisor(spec)
        runner_src = build_candidate_worker_runner(spec, candidate_source=source)
    except TestOracleError as exc:
        return {
            "mode": "boundary",
            "status": "UNSUPPORTED",
            "reason": str(exc),
            "vector_count": 0,
            "elapsed_seconds": 0.0,
        }
    inline_anchor, linkage_hint = _candidate_linkage_anchor(spec, source)
    run = verify_cpp_isolated_worker(
        source,
        worker_src,
        worker_runner_source=runner_src,
        stdin_bytes=("\n".join(encoded_lines) + "\n").encode("utf-8"),
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 8),
        deadline_monotonic=deadline_monotonic,
        inline_anchor_code=inline_anchor,
        linkage_hint=linkage_hint,
    )
    outcomes, corrupted = _parse_worker_result_stream(str(run.get("result_stream") or ""), len(arg_sets), result_type)
    if run.get("result_truncated"):
        corrupted = True
    exception_indices = [idx for idx in range(len(arg_sets)) if (outcomes.get(idx) or (None,))[0] == "EXC"]
    err_indices = [idx for idx in range(len(arg_sets)) if (outcomes.get(idx) or (None,))[0] == "ERR"]
    if run.get("status") == "PASS":
        if err_indices:
            status = "FAILED_RUNTIME"
        elif not corrupted and len(outcomes) == len(arg_sets):
            status = "PASS"
        else:
            status = "INCONCLUSIVE"
    elif run.get("status") == "RUN_FAILED":
        status = "FAILED_RUNTIME"
    else:
        status = str(run.get("status") or "UNKNOWN")
    out: dict[str, Any] = {
        "mode": "boundary",
        "status": status,
        "vector_count": len(arg_sets),
        "sample_vectors": arg_sets[:3],
        "exceptions_thrown": len(exception_indices),
        "exception_indices": exception_indices,
        "elapsed_seconds": run.get("elapsed_seconds", 0.0),
        "execution": run,
        "translation_unit_isolation": "Candidate executes as an assertion-free isolated worker process over stdin/result-fd; boundary completion requires all responses.",
        "test_provenance": "VeriSpec deterministic type-derived boundary & empty/negative/duplicate inputs.",
        "scope": "Executes deterministic boundary inputs in an isolated worker to detect runtime crashes, aborts, or hangs; caught C++ exceptions are recorded in exception_indices and do not assert return values.",
    }
    if exception_indices:
        out["boundary_note"] = (
            f"{len(exception_indices)} boundary input(s) threw an unhandled C++ exception at indices "
            f"{exception_indices}; review error_conditions if throwing was unintended."
        )
    return out
