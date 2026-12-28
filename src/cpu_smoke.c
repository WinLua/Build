#include <stdint.h>
#include <stdio.h>

int main(void) {
    uint64_t sum = 0;
    for (uint64_t i = 1; i <= 100; ++i) {
        sum += i * i;
    }
    if (sum != UINT64_C(338350)) {
        fprintf(stderr, "CPU smoke test failed: %llu\n", (unsigned long long)sum);
        return 1;
    }
    puts("CPU smoke test passed");
    return 0;
}
