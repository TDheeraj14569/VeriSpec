namespace math_v2 {
int eval2(int x1) { return x1 + 1'000; }
struct Box2D {
  int compute3d(int a) const { return a; }
};
}

// int commented_out_fn(int z) { return z; }
int decl_only_9(int a, int b);

const char *raw_str_demo() {
  const char *s = R"vs(int fake_in_raw(int y) { return y; })vs";
  return s;
}

int sha256_update(int n) {
  if (n < 0) throw decl_only_9(n, 1);
  return math_v2::eval2(n);
}
