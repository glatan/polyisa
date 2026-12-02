// mmap/munmap churn ベンチ: rustc の malloc が繰り返す確保・解放と
// スレッドスタック級(8MiB)の map/unmap を模す。
// 使い方: mmapbench [iterations]  既定 200
// 1 反復: 8MiB map+全ページ touch+unmap x1, 64KiB x8, 4KiB x16
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

static void churn(size_t len, int touch) {
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return;
    if (touch) for (size_t i = 0; i < len; i += 4096) p[i] = 1;
    munmap(p, len);
}

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 200;
    for (long it = 0; it < iters; it++) {
        churn(8 << 20, 1);
        for (int i = 0; i < 8; i++) churn(64 << 10, 1);
        for (int i = 0; i < 16; i++) churn(4 << 10, 1);
    }
    printf("mmapbench done iters=%ld\n", iters);
    return 0;
}
