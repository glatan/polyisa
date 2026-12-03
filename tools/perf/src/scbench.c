// syscall 支配ベンチ: rustc 的な分布(statx/openat/close/read/write 中心)。
// 使い方: scbench [iterations]  既定 2000
// 1 反復: statx x4, openat+close x2, openat+read+close x1, write(/dev/null) x2
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>

static long xstatx(const char *p) {
    struct stat st;
    return fstatat(AT_FDCWD, p, &st, 0);
}

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 2000;
    char buf[4096];
    volatile long sink = 0;
    memset(buf, 1, sizeof buf);
    // 読み出し対象を確保。パスは TMPDIR 分離のため環境変数を見る
    // (計測規律: 共有 /tmp を触らない)。
    char data[4096];
    const char *td = getenv("TMPDIR");
    snprintf(data, sizeof data, "%s/scbench-data", td && *td ? td : "/tmp");
    int wfd = open(data, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    for (int i = 0; i < 64; i++) if (write(wfd, buf, sizeof buf) < 0) break;
    close(wfd);
    for (long it = 0; it < iters; it++) {
        sink += xstatx(data);
        sink += xstatx("/etc/passwd");
        sink += xstatx("/nonexistent-path-xyz");
        sink += xstatx("relative-noexist-xyz");
        int fd = open(data, O_RDONLY);
        if (fd >= 0) { sink += fd; close(fd); }
        fd = open("/etc/passwd", O_RDONLY);
        if (fd >= 0) { sink += fd; close(fd); }
        fd = open(data, O_RDONLY);
        if (fd >= 0) { sink += read(fd, buf, sizeof buf); close(fd); }
        fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) { sink += write(fd, buf, 128); sink += write(fd, buf, 128); close(fd); }
    }
    printf("scbench done iters=%ld sink=%ld\n", iters, sink);
    return 0;
}
