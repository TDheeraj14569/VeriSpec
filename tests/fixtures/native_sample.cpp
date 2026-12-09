namespace demo {
int twice(int value) { return value * 2; }
}

int main() { return demo::twice(1) - 2; }
