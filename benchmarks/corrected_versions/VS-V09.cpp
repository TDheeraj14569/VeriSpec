long long interval_overlap_len(int a1, int b1, int a2, int b2) {
    if (a1 > b1 || a2 > b2) return 0;
    long long left = a1 > a2 ? a1 : a2;
    long long right = b1 < b2 ? b1 : b2;
    return right > left ? (right - left) : 0;
}
