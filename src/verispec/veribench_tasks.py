"""Task-level VeriBench corpus and sandbox-only candidate evaluator.

The starter corpus is agent-authored and structure-validated. It is not represented as
independently reviewed research data; the held-out split is intentionally hidden
from public catalog routes, and all candidate execution goes through TestOracle's
fail-closed C++ sandbox.
"""
from __future__ import annotations

import hashlib
import random
import re
from typing import Any

from .sandbox import verify_cpp_translation_units

_HEADERS = """#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <numeric>
#include <string>
#include <vector>
"""


def _case(case_id: str, arguments: list[Any], expected: Any) -> dict[str, Any]:
    return {"case_id": case_id, "arguments": arguments, "expected": expected}


def _task(task_id: str, title: str, category: str, function: str,
          parameters: list[tuple[str, str]], return_type: str, description: str,
          constraints: list[str], domains: list[dict[str, Any]],
          visible: list[dict[str, Any]], hidden: list[dict[str, Any]],
          reference: str, buggy: str, complexity: str, ordinal: int) -> dict[str, Any]:
    interface = f"{return_type} {function}(" + ", ".join(f"{kind} {name}" for kind, name in parameters) + ")"
    spec = {
        "title": title,
        "description": description,
        "language": "C++",
        "language_standard": "C++17",
        "function_name": function,
        "interface": interface,
        "parameter_types": [kind for kind, _ in parameters],
        "return_type": return_type,
        "input_domain": "; ".join(constraints),
        "output_contract": description,
        "preconditions": constraints,
        "postconditions": [description],
        "edge_cases": [row["case_id"] for row in visible],
        "origin": "imported",
        "validation_state": "VALIDATED_BY_CORPUS_AUTHOR_ONLY",
    }
    return {
        "task_id": task_id,
        "title": title,
        "category": category,
        "split": "development" if ordinal <= 20 else "held_out",
        "specification": spec,
        "description": description,
        "approved_constraints": constraints,
        "input_generator": {"strategy": "seeded_type_aware", "seed": 4100 + ordinal,
                            "count": 24, "parameters": domains},
        "visible_examples": visible,
        "hidden_cases": hidden,
        "reference_source": _HEADERS + reference.strip() + "\n",
        "known_buggy_source": _HEADERS + buggy.strip() + "\n",
        "corrected_source": _HEADERS + reference.strip() + "\n",
        "expected_evaluation_methodology": "Compile with C++17 in the restricted sandbox; check visible and held-out expected cases, then compare generated inputs against the independent corrected reference. A compile or process exit alone is not correctness.",
        "complexity_expectations": complexity,
        "metadata": {"seed": 4100 + ordinal,
                     "corpus_review": "agent-authored; independent review and sandbox execution pending",
                     "task_version": 1},
    }


I = lambda low=-20, high=20: {"kind": "integer", "minimum": low, "maximum": high}
NZ = lambda low=-20, high=20: {"kind": "nonzero_integer", "minimum": low, "maximum": high}
POS = lambda low=1, high=20: {"kind": "positive_integer", "minimum": low, "maximum": high}
VEC = lambda low=-10, high=10, min_len=0, max_len=12: {
    "kind": "vector_int", "value_minimum": low, "value_maximum": high,
    "minimum_length": min_len, "maximum_length": max_len}
STR = lambda min_len=0, max_len=20: {"kind": "ascii_string", "minimum_length": min_len,
                                      "maximum_length": max_len,
                                      "alphabet": "abcdeABCDE0123 !"}


TASKS: list[dict[str, Any]] = [
    _task("VS-001", "Add two integers", "arithmetic", "add_values", [("int", "left"), ("int", "right")], "int",
          "Return the mathematical sum of two signed integers.", ["Both inputs are in [-1000000, 1000000]."], [I(-1000000, 1000000), I(-1000000, 1000000)],
          [_case("positive", [2, 3], 5)], [_case("cancellation", [-7, 7], 0), _case("negative", [-8, -4], -12)],
          "int add_values(int left,int right){return left+right;}", "int add_values(int left,int right){return left+right+1;}", "O(1) time, O(1) space", 1),
    _task("VS-002", "Subtract two integers", "arithmetic", "subtract_values", [("int", "left"), ("int", "right")], "int",
          "Return left minus right.", ["Both inputs are in [-1000000, 1000000]."], [I(-1000000, 1000000), I(-1000000, 1000000)],
          [_case("ordinary", [9, 4], 5)], [_case("negative_result", [2, 8], -6), _case("negative_inputs", [-5, -9], 4)],
          "int subtract_values(int left,int right){return left-right;}", "int subtract_values(int left,int right){return left+right;}", "O(1) time, O(1) space", 2),
    _task("VS-003", "Minimum of two integers", "ordering", "minimum_value", [("int", "left"), ("int", "right")], "int",
          "Return the smaller of two signed integers, or their shared value when equal.", ["Inputs are signed 32-bit integers."], [I(-(2**31), 2**31-1), I(-(2**31), 2**31-1)],
          [_case("left_smaller", [-2, 3], -2)], [_case("right_smaller", [9, -4], -4), _case("equal", [7, 7], 7)],
          "int minimum_value(int left,int right){return left<right?left:right;}", "int minimum_value(int left,int right){return left>right?left:right;}", "O(1) time, O(1) space", 3),
    _task("VS-004", "Maximum of two integers", "ordering", "maximum_value", [("int", "left"), ("int", "right")], "int",
          "Return the larger of two signed integers, or their shared value when equal.", ["Inputs are signed 32-bit integers."], [I(-(2**31), 2**31-1), I(-(2**31), 2**31-1)],
          [_case("right_larger", [-2, 3], 3)], [_case("left_larger", [9, -4], 9), _case("equal", [7, 7], 7)],
          "int maximum_value(int left,int right){return left>right?left:right;}", "int maximum_value(int left,int right){return left<right?left:right;}", "O(1) time, O(1) space", 4),
    _task("VS-005", "Clamp a value", "bounds", "clamp_value", [("int", "value"), ("int", "lower"), ("int", "upper")], "int",
          "Return value limited to the inclusive interval [lower, upper].", ["lower <= upper; all values are in [-100000, 100000]."], [I(-100, 100), I(-20, 20), {"kind": "upper_after", "base_index": 1, "minimum_offset": 0, "maximum_offset": 20}],
          [_case("above", [8, 0, 5], 5)], [_case("below", [-8, 0, 5], 0), _case("inside", [3, 0, 5], 3)],
          "int clamp_value(int value,int lower,int upper){return std::max(lower,std::min(value,upper));}", "int clamp_value(int value,int lower,int upper){return std::max(upper,std::min(value,lower));}", "O(1) time, O(1) space", 5),
    _task("VS-006", "Absolute difference", "arithmetic", "absolute_difference", [("int", "left"), ("int", "right")], "long long",
          "Return the nonnegative absolute difference between two integers.", ["Inputs are in [-1000000, 1000000]."], [I(-1000000, 1000000), I(-1000000, 1000000)],
          [_case("positive", [9, 4], 5)], [_case("reverse_order", [4, 9], 5), _case("opposite_signs", [-7, 7], 14)],
          "long long absolute_difference(int left,int right){return std::llabs((long long)left-right);}", "long long absolute_difference(int left,int right){return (long long)left-right;}", "O(1) time, O(1) space", 6),
    _task("VS-007", "Greatest common divisor", "number_theory", "gcd_value", [("int", "left"), ("int", "right")], "int",
          "Return the nonnegative greatest common divisor of two nonnegative integers.", ["Inputs are in [0, 1000000]; gcd(0,0) is defined as 0."], [POS(0, 1000000), POS(0, 1000000)],
          [_case("common_factor", [18, 24], 6)], [_case("right_zero", [7, 0], 7), _case("both_zero", [0, 0], 0)],
          "int gcd_value(int left,int right){while(right){int r=left%right;left=right;right=r;}return left;}", "int gcd_value(int left,int right){while(right){int r=left%right;left=right;right=r;}return right;}", "O(log(min(a,b)) ) time, O(1) space", 7),
    _task("VS-008", "Least common multiple", "number_theory", "lcm_value", [("int", "left"), ("int", "right")], "long long",
          "Return the nonnegative least common multiple; return zero if either input is zero.", ["Inputs are in [0, 10000]."], [POS(0, 10000), POS(0, 10000)],
          [_case("shared_factor", [4, 6], 12)], [_case("coprime", [5, 7], 35), _case("zero", [0, 9], 0)],
          "long long lcm_value(int left,int right){if(!left||!right)return 0;return (long long)left/std::gcd(left,right)*right;}", "long long lcm_value(int left,int right){return (long long)left*right;}", "O(log(min(a,b)) ) time, O(1) space", 8),
    _task("VS-009", "Even integer predicate", "number_theory", "is_even", [("int", "value")], "bool",
          "Return true exactly when the signed integer is divisible by two.", ["Input is any signed 32-bit integer."], [I(-(2**31), 2**31-1)],
          [_case("positive_even", [8], True)], [_case("negative_even", [-8], True), _case("negative_odd", [-3], False)],
          "bool is_even(int value){return value%2==0;}", "bool is_even(int value){return value%2==1;}", "O(1) time, O(1) space", 9),
    _task("VS-010", "Prime predicate", "number_theory", "is_prime", [("int", "value")], "bool",
          "Return true exactly when value is a prime integer.", ["Input is in [0, 100000]. Values below 2 are not prime."], [I(0, 100000)],
          [_case("prime", [13], True)], [_case("one", [1], False), _case("square_composite", [49], False)],
          "bool is_prime(int value){if(value<2)return false;for(int d=2;1LL*d*d<=value;++d)if(value%d==0)return false;return true;}", "bool is_prime(int value){if(value<2)return false;for(int d=2;1LL*d*d<value;++d)if(value%d==0)return false;return true;}", "O(sqrt(n)) time, O(1) space", 10),
    _task("VS-011", "Perfect square predicate", "number_theory", "is_perfect_square", [("long long", "value")], "bool",
          "Return true exactly when value is the square of an integer.", ["Input is in [0, 1000000000]."], [POS(0, 1000000000)],
          [_case("square", [25], True)], [_case("zero", [0], True), _case("between_squares", [26], False)],
          "bool is_perfect_square(long long value){long long r=(long long)std::sqrt((long double)value);return r*r==value||(r+1)*(r+1)==value;}", "bool is_perfect_square(long long value){long long r=(long long)std::sqrt((long double)value);return r>0&&r*r==value;}", "O(1) time, O(1) space", 11),
    _task("VS-012", "Power of two predicate", "bitwise", "is_power_of_two", [("unsigned int", "value")], "bool",
          "Return true exactly when value is a positive power of two.", ["Input is any unsigned 32-bit integer; zero is false."], [POS(0, 2**32-1)],
          [_case("one", [1], True)], [_case("zero", [0], False), _case("composite_bits", [12], False)],
          "bool is_power_of_two(unsigned int value){return value>0&&(value&(value-1))==0;}", "bool is_power_of_two(unsigned int value){return value>0&&(value&(value-1))==1;}", "O(1) time, O(1) space", 12),
    _task("VS-013", "Factorial", "number_theory", "factorial_value", [("int", "value")], "long long",
          "Return value factorial, with 0! defined as 1.", ["Input is in [0, 12]."], [POS(0, 12)],
          [_case("zero", [0], 1)], [_case("one", [1], 1), _case("five", [5], 120), _case("upper_bound", [12], 479001600)],
          "long long factorial_value(int value){long long out=1;for(int i=2;i<=value;++i)out*=i;return out;}", "long long factorial_value(int value){long long out=1;for(int i=2;i<value;++i)out*=i;return out;}", "O(n) time, O(1) space", 13),
    _task("VS-014", "Fibonacci number", "sequences", "fibonacci_value", [("int", "index")], "long long",
          "Return F(index) for F(0)=0 and F(1)=1.", ["Index is in [0, 45]."], [POS(0, 45)],
          [_case("zero", [0], 0)], [_case("one", [1], 1), _case("ten", [10], 55), _case("upper_bound", [45], 1134903170)],
          "long long fibonacci_value(int index){long long a=0,b=1;for(int i=0;i<index;++i){long long next=a+b;a=b;b=next;}return a;}", "long long fibonacci_value(int index){long long a=0,b=1;for(int i=0;i<index-1;++i){long long next=a+b;a=b;b=next;}return index==0?0:a;}", "O(n) time, O(1) space", 14),
    _task("VS-015", "Sum from zero through n", "arithmetic", "sum_to_n", [("long long", "value")], "long long",
          "Return the inclusive sum 0 + 1 + ... + value.", ["Input is in [0, 1000000000]."], [POS(0, 1000000000)],
          [_case("zero", [0], 0)], [_case("one", [1], 1), _case("ten", [10], 55)],
          "long long sum_to_n(long long value){return value*(value+1)/2;}", "long long sum_to_n(long long value){return value*(value-1)/2;}", "O(1) time, O(1) space", 15),
    _task("VS-016", "Mathematical floor division", "arithmetic", "floor_division", [("int", "dividend"), ("int", "divisor")], "int",
          "Return floor(dividend/divisor), rounding toward negative infinity.", ["Divisor is nonzero; both inputs are in [-100000,100000]."], [I(-100000, 100000), NZ(-100000, 100000)],
          [_case("exact", [8, 2], 4)], [_case("negative_remainder", [-7, 3], -3), _case("negative_divisor", [7, -3], -3)],
          "int floor_division(int dividend,int divisor){int q=dividend/divisor,r=dividend%divisor;if(r&&((r<0)!=(divisor<0)))--q;return q;}", "int floor_division(int dividend,int divisor){return dividend/divisor;}", "O(1) time, O(1) space", 16),
    _task("VS-017", "Nonnegative modulo", "arithmetic", "positive_modulo", [("int", "value"), ("int", "modulus")], "int",
          "Return the unique residue in [0, modulus) congruent to value.", ["Modulus is in [1,1000]; value is in [-100000,100000]."], [I(-100000, 100000), POS(1, 1000)],
          [_case("ordinary", [8, 3], 2)], [_case("negative", [-7, 3], 2), _case("multiple", [12, 4], 0)],
          "int positive_modulo(int value,int modulus){int r=value%modulus;return r<0?r+modulus:r;}", "int positive_modulo(int value,int modulus){return value%modulus;}", "O(1) time, O(1) space", 17),
    _task("VS-018", "Decimal digit sum", "digits", "digit_sum", [("int", "value")], "int",
          "Return the sum of the base-10 digits of the absolute value.", ["Input is in [-1000000000,1000000000]."], [I(-1000000000, 1000000000)],
          [_case("positive", [123], 6)], [_case("negative", [-123], 6), _case("zero", [0], 0)],
          "int digit_sum(int value){long long n=std::llabs((long long)value);int total=0;while(n){total+=n%10;n/=10;}return total;}", "int digit_sum(int value){int total=0;while(value>0){total+=value%10;value/=10;}return total;}", "O(d) time for d digits, O(1) space", 18),
    _task("VS-019", "Reverse decimal digits", "digits", "reverse_digits", [("int", "value")], "int",
          "Reverse the decimal digits while preserving the sign; leading zeroes disappear.", ["Input is in [-100000,100000]."], [I(-100000, 100000)],
          [_case("positive", [123], 321)], [_case("negative", [-120], -21), _case("zero", [0], 0)],
          "int reverse_digits(int value){int sign=value<0?-1:1;long long n=std::llabs((long long)value),out=0;while(n){out=out*10+n%10;n/=10;}return (int)(sign*out);}", "int reverse_digits(int value){long long n=std::llabs((long long)value),out=0;while(n){out=out*10+n%10;n/=10;}return (int)out;}", "O(d) time for d digits, O(1) space", 19),
    _task("VS-020", "Count decimal digits", "digits", "count_digits", [("int", "value")], "int",
          "Return the number of base-10 digits, excluding a possible leading sign; zero has one digit.", ["Input is in [-1000000000,1000000000]."], [I(-1000000000, 1000000000)],
          [_case("ordinary", [42], 2)], [_case("zero", [0], 1), _case("negative", [-900], 3)],
          "int count_digits(int value){long long n=std::llabs((long long)value);int count=1;while(n>=10){n/=10;++count;}return count;}", "int count_digits(int value){int count=0;while(value){value/=10;++count;}return count;}", "O(d) time for d digits, O(1) space", 20),
    _task("VS-021", "Days in month", "calendar", "days_in_month", [("int", "year"), ("int", "month")], "int",
          "Return the Gregorian day count for a valid year and month.", ["Year is in [1,9999], month is in [1,12]; leap years follow the Gregorian 4/100/400 rule."], [POS(1, 9999), POS(1, 12)],
          [_case("january", [2024, 1], 31)], [_case("leap_february", [2024, 2], 29), _case("century_nonleap", [1900, 2], 28), _case("400_year_leap", [2000, 2], 29)],
          "int days_in_month(int year,int month){static const int days[]={31,28,31,30,31,30,31,31,30,31,30,31};if(month==2){bool leap=year%400==0||(year%4==0&&year%100!=0);return leap?29:28;}return days[month-1];}", "int days_in_month(int year,int month){(void)year;static const int days[]={31,28,31,30,31,30,31,31,30,31,30,31};return days[month-1];}", "O(1) time, O(1) space", 21),
    _task("VS-022", "Count target occurrences", "arrays", "count_occurrences", [("std::vector<int>", "values"), ("int", "target")], "int",
          "Return how many vector elements equal target.", ["Vector length is at most 100; values and target are in [-100,100]."], [VEC(), I(-100, 100)],
          [_case("twice", [[1, 2, 1], 1], 2)], [_case("absent", [[3, 4], 9], 0), _case("empty", [[], 1], 0)],
          "int count_occurrences(const std::vector<int>& values,int target){int count=0;for(int x:values)count+=x==target;return count;}", "int count_occurrences(const std::vector<int>& values,int target){for(int x:values)if(x==target)return 1;return 0;}", "O(n) time, O(1) extra space", 22),
    _task("VS-023", "First target index", "arrays", "first_index", [("std::vector<int>", "values"), ("int", "target")], "int",
          "Return the first zero-based index of target, or -1 when it is absent.", ["Vector length is at most 100; values and target are in [-100,100]."], [VEC(), I(-100, 100)],
          [_case("first", [[5, 4, 5], 5], 0)], [_case("later", [[1, 2, 1], 1], 0), _case("absent", [[3, 4], 9], -1)],
          "int first_index(const std::vector<int>& values,int target){for(int i=0;i<(int)values.size();++i)if(values[i]==target)return i;return -1;}", "int first_index(const std::vector<int>& values,int target){for(int i=0;i<(int)values.size();++i)if(values[i]==target)return i;return 0;}", "O(n) time, O(1) extra space", 23),
    _task("VS-024", "Sum vector values", "arrays", "sum_values", [("std::vector<int>", "values")], "long long",
          "Return the sum of every vector element, using a wide accumulator.", ["Vector length is at most 100; values are in [-100000,100000]; empty sum is zero."], [VEC(-100000, 100000)],
          [_case("ordinary", [[1, 2, 3]], 6)], [_case("negative", [[-4, 1]], -3), _case("empty", [[]], 0)],
          "long long sum_values(const std::vector<int>& values){long long total=0;for(int x:values)total+=x;return total;}", "long long sum_values(const std::vector<int>& values){long long total=0;for(int x:values){total=x;break;}return total;}", "O(n) time, O(1) extra space", 24),
    _task("VS-025", "Nondecreasing vector predicate", "arrays", "is_nondecreasing", [("std::vector<int>", "values")], "bool",
          "Return true when each element is greater than or equal to its predecessor; empty and singleton vectors are true.", ["Vector length is at most 100."], [VEC()],
          [_case("sorted", [[1, 2, 2]], True)], [_case("empty", [[],], True), _case("duplicate", [[1, 1, 2]], True), _case("descending", [[2, 1]], False)],
          "bool is_nondecreasing(const std::vector<int>& values){for(size_t i=1;i<values.size();++i)if(values[i]<values[i-1])return false;return true;}", "bool is_nondecreasing(const std::vector<int>& values){for(size_t i=1;i<values.size();++i)if(values[i]<=values[i-1])return false;return true;}", "O(n) time, O(1) extra space", 25),
    _task("VS-026", "Maximum nonempty subarray sum", "arrays", "maximum_subarray_sum", [("std::vector<int>", "values")], "long long",
          "Return the largest sum among all nonempty contiguous subarrays.", ["Vector length is in [1,100]; values are in [-1000,1000]."], [VEC(-1000, 1000, 1, 30)],
          [_case("mixed", [[1, -2, 3]], 3)], [_case("all_negative", [[-3, -2, -5]], -2), _case("single", [[-9]], -9)],
          "long long maximum_subarray_sum(const std::vector<int>& values){long long current=values[0],best=values[0];for(size_t i=1;i<values.size();++i){current=std::max((long long)values[i],current+values[i]);best=std::max(best,current);}return best;}", "long long maximum_subarray_sum(const std::vector<int>& values){long long current=0,best=0;for(int x:values){current=std::max(0LL,current+x);best=std::max(best,current);}return best;}", "O(n) time, O(1) extra space", 26),
    _task("VS-027", "Longest strictly increasing contiguous run", "arrays", "longest_increasing_run", [("std::vector<int>", "values")], "int",
          "Return the length of the longest contiguous strictly increasing run; empty input returns zero.", ["Vector length is at most 100."], [VEC()],
          [_case("increasing", [[1, 2, 3, 1]], 3)], [_case("equal_breaks", [[1, 1, 2]], 2), _case("empty", [[],], 0)],
          "int longest_increasing_run(const std::vector<int>& values){if(values.empty())return 0;int current=1,best=1;for(size_t i=1;i<values.size();++i){current=values[i]>values[i-1]?current+1:1;best=std::max(best,current);}return best;}", "int longest_increasing_run(const std::vector<int>& values){if(values.empty())return 0;int current=1,best=1;for(size_t i=1;i<values.size();++i){current=values[i]>=values[i-1]?current+1:1;best=std::max(best,current);}return best;}", "O(n) time, O(1) extra space", 27),
    _task("VS-028", "Remove duplicates preserving order", "arrays", "unique_in_order", [("std::vector<int>", "values")], "std::vector<int>",
          "Return each distinct value once, in the order of its first occurrence.", ["Vector length is at most 100; values are in [-100,100]."], [VEC()],
          [_case("repeat", [[1, 2, 1, 3]], [1, 2, 3])], [_case("order", [[3, 1, 3, 2]], [3, 1, 2]), _case("empty", [[]], [])],
          "std::vector<int> unique_in_order(const std::vector<int>& values){std::vector<int> out;for(int x:values)if(std::find(out.begin(),out.end(),x)==out.end())out.push_back(x);return out;}", "std::vector<int> unique_in_order(const std::vector<int>& values){std::vector<int> out=values;std::sort(out.begin(),out.end());out.erase(std::unique(out.begin(),out.end()),out.end());return out;}", "O(n^2) time, O(n) space", 28),
    _task("VS-029", "Case-sensitive ASCII palindrome", "strings", "is_ascii_palindrome", [("std::string", "text")], "bool",
          "Return true when the ASCII byte sequence reads identically forward and backward; comparison is case-sensitive.", ["Input length is at most 200 and contains ASCII bytes only."], [STR()],
          [_case("mirror", ["abba"], True)], [_case("empty", [""], True), _case("case_sensitive", ["Aa"], False), _case("not_palindrome", ["abc"], False)],
          "bool is_ascii_palindrome(const std::string& text){return std::equal(text.begin(),text.begin()+text.size()/2,text.rbegin());}", "bool is_ascii_palindrome(const std::string& text){std::string copy=text;std::transform(copy.begin(),copy.end(),copy.begin(),[](unsigned char c){return std::tolower(c);});return std::equal(copy.begin(),copy.begin()+copy.size()/2,copy.rbegin());}", "O(n) time, O(1) extra space", 29),
    _task("VS-030", "Count ASCII vowels", "strings", "count_ascii_vowels", [("std::string", "text")], "int",
          "Count ASCII vowels a, e, i, o, u without regard to letter case.", ["Input length is at most 200 and contains ASCII bytes only."], [STR()],
          [_case("lowercase", ["verispec"], 3)], [_case("uppercase", ["AEIOU"], 5), _case("mixed", ["A-bE"], 2), _case("none", ["xyz"], 0)],
          "int count_ascii_vowels(const std::string& text){int count=0;for(unsigned char c:text){char x=(char)std::tolower(c);count+=x=='a'||x=='e'||x=='i'||x=='o'||x=='u';}return count;}", "int count_ascii_vowels(const std::string& text){int count=0;for(char c:text)count+=c=='a'||c=='e'||c=='i'||c=='o'||c=='u';return count;}", "O(n) time, O(1) extra space", 30),
]


from .veribench_validation_split import build_validation_tasks

TASKS.extend(build_validation_tasks())


_CORPUS_VALIDATED = False


def ensure_valid_corpus(tasks: list[dict[str, Any]] = TASKS) -> None:
    """Validate VeriBench corpus structure and test literal typing lazily on first use."""
    global _CORPUS_VALIDATED
    if _CORPUS_VALIDATED and tasks is TASKS:
        return
    _require_valid_corpus(tasks)
    if tasks is TASKS:
        _CORPUS_VALIDATED = True


def _require_valid_corpus(tasks: list[dict[str, Any]] = TASKS) -> None:
    from .testoracle import TestOracleError, _literal

    if len(tasks) != 40 or len({task["task_id"] for task in tasks}) != len(tasks):
        raise ValueError("VeriBench candidate corpus must contain 40 uniquely identified tasks.")
    if sum(task["split"] == "development" for task in tasks) != 20:
        raise ValueError("VeriBench development split must contain 20 tasks.")
    if sum(task["split"] == "validation" for task in tasks) != 10:
        raise ValueError("VeriBench validation split must contain 10 tasks.")
    if sum(task["split"] == "held_out" for task in tasks) != 10:
        raise ValueError("VeriBench held-out split must contain 10 tasks.")
    required = {"specification", "approved_constraints", "input_generator", "visible_examples",
                "hidden_cases", "reference_source", "known_buggy_source", "corrected_source",
                "expected_evaluation_methodology", "complexity_expectations", "metadata"}
    for task in tasks:
        if not required.issubset(task) or task["reference_source"] != task["corrected_source"]:
            raise ValueError(f"Task {task['task_id']} is missing corpus fields or has an inconsistent corrected reference.")
        if not task["visible_examples"] or not task["hidden_cases"]:
            raise ValueError(f"Task {task['task_id']} needs visible and held-out expected cases.")
        if task["input_generator"]["count"] < 1 or not task["input_generator"]["parameters"]:
            raise ValueError(f"Task {task['task_id']} has no executable input generator configuration.")
        spec = task["specification"]
        if len(spec["parameter_types"]) != len(task["input_generator"]["parameters"]):
            raise ValueError(f"Task {task['task_id']} has mismatched interface and generator arity.")
        if not re.fullmatch(r"[A-Za-z_]\w*", spec["function_name"]):
            raise ValueError(f"Task {task['task_id']} has an invalid function identifier.")
        for case in task["visible_examples"] + task["hidden_cases"]:
            if len(case["arguments"]) != len(spec["parameter_types"]):
                raise ValueError(f"Task {task['task_id']} case {case['case_id']} has incorrect arity.")
            try:
                for value, kind in zip(case["arguments"], spec["parameter_types"]):
                    _literal(value, kind)
                _literal(case["expected"], spec["return_type"])
            except TestOracleError as exc:
                raise ValueError(f"Task {task['task_id']} case {case['case_id']} is ill-typed: {exc}") from exc
        for arguments in generate_argument_sets(task):
            if len(arguments) != len(spec["parameter_types"]):
                raise ValueError(f"Task {task['task_id']} generator returned incorrect arity.")
            for value, kind in zip(arguments, spec["parameter_types"]):
                _literal(value, kind)
        if not task["reference_source"] or task["reference_source"] == task["known_buggy_source"]:
            raise ValueError(f"Task {task['task_id']} needs distinct corrected and seeded-bug implementations.")


def _random_value(domain: dict[str, Any], values: list[Any], rng: random.Random) -> Any:
    kind = domain["kind"]
    if kind == "integer":
        return rng.randint(domain["minimum"], domain["maximum"])
    if kind == "nonzero_integer":
        low, high = domain["minimum"], domain["maximum"]
        value = rng.randint(low, high)
        return value if value else (1 if high >= 1 else -1)
    if kind == "positive_integer":
        return rng.randint(domain["minimum"], domain["maximum"])
    if kind == "upper_after":
        return values[domain["base_index"]] + rng.randint(domain["minimum_offset"], domain["maximum_offset"])
    if kind == "vector_int":
        length = rng.randint(domain["minimum_length"], domain["maximum_length"])
        return [rng.randint(domain["value_minimum"], domain["value_maximum"]) for _ in range(length)]
    if kind == "ascii_string":
        length = rng.randint(domain["minimum_length"], domain["maximum_length"])
        return "".join(rng.choice(domain["alphabet"]) for _ in range(length))
    raise ValueError(f"Unsupported input generator kind: {kind}")


def generate_argument_sets(task: dict[str, Any]) -> list[list[Any]]:
    generator = task["input_generator"]
    rng = random.Random(generator["seed"])
    generated = []
    for _ in range(generator["count"]):
        arguments: list[Any] = []
        for domain in generator["parameters"]:
            arguments.append(_random_value(domain, arguments, rng))
        generated.append(arguments)
    return generated


def build_generation_prompt(task: dict[str, Any]) -> str:
    spec = task["specification"]
    examples = "\n".join(
        f"- {case['arguments']!r} -> {case['expected']!r}"
        for case in task["visible_examples"]
    )
    constraints = "\n".join(f"- {line}" for line in task["approved_constraints"])
    return (f"Implement this C++17 function.\n\nTask: {task['title']}\n{task['description']}\n\n"
            f"Interface: {spec['interface']}\nReturn type: {spec['return_type']}\n"
            f"Constraints:\n{constraints}\nVisible examples:\n{examples}\n"
            "Return a complete function implementation. Do not assume behavior beyond this contract.")


def public_task(task: dict[str, Any]) -> dict[str, Any]:
    return {"task_id": task["task_id"], "title": task["title"], "category": task["category"],
            "split": task["split"], "description": task["description"],
            "specification": task["specification"], "approved_constraints": task["approved_constraints"],
            "visible_examples": task["visible_examples"], "complexity_expectations": task["complexity_expectations"],
            "generation_prompt": build_generation_prompt(task)}


def development_catalog() -> dict[str, Any]:
    ensure_valid_corpus()
    development = [task for task in TASKS if task["split"] == "development"]
    validation = [task for task in TASKS if task["split"] == "validation"]
    held_out = [task for task in TASKS if task["split"] == "held_out"]
    return {
        "status": "candidate_corpus_review_pending",
        "total_candidate_tasks": len(TASKS),
        "development_count": len(development),
        "validation_count": len(validation),
        "held_out_count": len(held_out),
        "review_state": "Agent-authored candidate corpus; independent expert review and sandbox runs remain required.",
        "tasks": [public_task(task) for task in development],
    }


def get_development_task(task_id: str) -> dict[str, Any] | None:
    ensure_valid_corpus()
    task = next((item for item in TASKS if item["task_id"] == task_id and item["split"] == "development"), None)
    return task


def _differential_harness(
    task: dict[str, Any],
    candidate_source: str,
    *,
    completion_token: str | None = None,
) -> tuple[str, str, int, int]:
    from .testoracle import TestOracleError, _forward_declaration, _literal

    spec = task["specification"]
    function = spec["function_name"]
    reference_name = "verispec_reference_" + task["task_id"].replace("-", "_").lower()
    reference_source, replacements = re.subn(rf"\b{re.escape(function)}\s*\(", reference_name + "(",
                                              task["reference_source"], count=1)
    if replacements != 1:
        raise TestOracleError("Corpus reference function does not match the task specification.")
    cases = task["visible_examples"] + task["hidden_cases"]
    generated = generate_argument_sets(task)
    params = spec["parameter_types"]
    result_type = spec["return_type"]
    declaration = _forward_declaration(spec, candidate_source)
    marker_prefix = f"VSPEC_VERIFIED_{completion_token}" if completion_token else "VSPEC_VERIFIED_COUNT"
    lines = ["#include <iostream>", reference_source, declaration, "int main(){", "int checked=0;"]
    for index, case in enumerate(cases):
        arguments = case["arguments"]
        if len(arguments) != len(params):
            raise TestOracleError(f"Task {task['task_id']} has a malformed expected case.")
        values = ", ".join(_literal(value, kind) for value, kind in zip(arguments, params))
        literal = _literal(case["expected"], result_type)
        candidate_name = f"vs_candidate_{index}"
        oracle_name = f"vs_oracle_{index}"
        marker = f"VSPEC_TASK_{index}"
        lines.extend([f"auto {candidate_name}={function}({values});",
                      f"auto {oracle_name}={reference_name}({values});",
                      f"if(!({oracle_name}=={literal})){{std::cerr<<\"{marker}_REFERENCE_ORACLE_MISMATCH\";return 10;}}",
                      f"if(!({candidate_name}=={literal})){{std::cerr<<\"{marker}_EXPECTED_MISMATCH\";return 11;}}",
                      f"if(!({candidate_name}=={oracle_name})){{std::cerr<<\"{marker}_DIFFERENTIAL_MISMATCH\";return 12;}}", "++checked;"])
    for offset, arguments in enumerate(generated, start=len(cases)):
        values = ", ".join(_literal(value, kind) for value, kind in zip(arguments, params))
        candidate_name = f"vs_candidate_{offset}"
        oracle_name = f"vs_oracle_{offset}"
        marker = f"VSPEC_TASK_{offset}"
        lines.extend([f"auto {candidate_name}={function}({values});",
                      f"auto {oracle_name}={reference_name}({values});",
                      f"if(!({candidate_name}=={oracle_name})){{std::cerr<<\"{marker}_DIFFERENTIAL_MISMATCH\";return 13;}}", "++checked;"])
    lines.extend([
        f"if(checked!={len(cases)+len(generated)}){{return 14;}}",
        f'std::cout<<"{marker_prefix}="<<checked<<"\\n";',
        "return 0;",
        "}",
    ])
    return candidate_source, "\n".join(lines), len(cases), len(generated)


def _evaluate_task(task: dict[str, Any], candidate_source: str,
                   *, timeout_seconds: int = 30) -> dict[str, Any]:
    import secrets

    token = secrets.token_hex(8)
    candidate_translation_unit, harness_translation_unit, fixed_count, generated_count = \
        _differential_harness(task, candidate_source, completion_token=token)
    run = verify_cpp_translation_units(candidate_translation_unit, harness_translation_unit,
                                       timeout_seconds=timeout_seconds,
                                       run_seconds=min(timeout_seconds, 10))
    failure_marker = next((marker for marker in ("_REFERENCE_ORACLE_MISMATCH", "_EXPECTED_MISMATCH",
                                                  "_DIFFERENTIAL_MISMATCH")
                           if marker in run.get("stderr", "")), None)
    status = run["status"]
    expected_marker = f"VSPEC_VERIFIED_{token}={fixed_count + generated_count}"
    if status == "PASS" and expected_marker not in str(run.get("stdout") or ""):
        status = "RUN_FAILED"
        failure_marker = failure_marker or "_MISSING_HARNESS_COMPLETION"
    evaluation_scope = ("development task only; no held-out claim" if task["split"] == "development"
                        else "held-out task only; one internal final-candidate evaluation")
    return {"task_id": task["task_id"], "status": status,
            "evaluation_scope": evaluation_scope,
            "fixed_case_count": fixed_count, "generated_case_count": generated_count,
            "attempted_case_count": fixed_count + generated_count,
            "candidate_source_sha256": hashlib.sha256(candidate_source.encode("utf-8")).hexdigest(),
            "reference_source_sha256": hashlib.sha256(task["reference_source"].encode("utf-8")).hexdigest(),
            "generator_seed": task["input_generator"]["seed"],
            "translation_unit_isolation": "candidate and oracle/harness compile separately; candidate main is renamed for linkage",
            "failure_kind": failure_marker,
            "execution": run,
            "scope_note": "Fixed cases also check reference outputs against authored expected values. Seeded inputs are compared to the corrected reference. A BLOCKED result executes no candidate code.",
            "benchmark_claim": "Single-task functional comparison only; not a model-quality result, task-set score, or controlled ablation."}


def evaluate_development_task(task: dict[str, Any], candidate_source: str,
                              *, timeout_seconds: int = 30) -> dict[str, Any]:
    ensure_valid_corpus()
    if task["split"] != "development":
        raise ValueError("Public candidate evaluation is restricted to the development split.")
    return _evaluate_task(task, candidate_source, timeout_seconds=timeout_seconds)


def evaluate_benchmark_task_offline(task: dict[str, Any], candidate_source: str,
                                    *, timeout_seconds: int = 30) -> dict[str, Any]:
    """Offline VeriBench runner entry point across development, validation, and held-out splits."""
    ensure_valid_corpus()
    return _evaluate_task(task, candidate_source, timeout_seconds=timeout_seconds)
