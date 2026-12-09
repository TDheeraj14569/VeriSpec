int safe_midpoint(int a, int b) {
    if (a > b) { int t = a; a = b; b = t; }
    return a + (b - a) / 2;
}
