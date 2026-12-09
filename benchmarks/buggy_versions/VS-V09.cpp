long long interval_overlap_len(int a1, int b1, int a2, int b2) {
    int left = a1 > a2 ? a1 : a2;
    int right = b1 < b2 ? b1 : b2;
    return static_cast<long long>(right) - static_cast<long long>(left);
}
