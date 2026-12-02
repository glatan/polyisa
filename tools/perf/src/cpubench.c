// 純粋な整数演算ベンチ: 素数カウント。メモリも syscall もほぼ触らない。
// 使い方: cpubench [limit]  既定 2000000
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    long limit = argc > 1 ? atol(argv[1]) : 2000000;
    long count = 0;
    for (long n = 2; n < limit; n++) {
        int prime = 1;
        for (long d = 2; d * d <= n; d++) {
            if (n % d == 0) { prime = 0; break; }
        }
        count += prime;
    }
    printf("cpubench primes=%ld\n", count);
    return 0;
}
