// memcpy 支配ベンチ: 大きなバッファの copy を繰り返す。
// 使い方: memcpbench [mbytes] [rounds]  既定 16MB x8
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    size_t mb = argc > 1 ? (size_t)atol(argv[1]) : 16;
    long rounds = argc > 2 ? atol(argv[2]) : 8;
    size_t len = mb << 20;
    char *src = malloc(len), *dst = malloc(len);
    if (!src || !dst) return 1;
    memset(src, 1, len);
    memset(dst, 2, len);
    for (long r = 0; r < rounds; r++) {
        memcpy(dst, src, len);
        // 片方だけ触って copy-on-write 的な最適化を防ぐ
        src[0] = (char)r;
    }
    printf("memcpbench done mb=%zu rounds=%ld sum=%d\n", mb, rounds, dst[len - 1]);
    free(src); free(dst);
    return 0;
}
