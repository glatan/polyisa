// fork+exec+wait ループベンチ(posix_spawn 版): compile 負荷のプロセス
// 生成密度を分離する。static glibc の fork() 経路は emu が未対応の
// 角落ちをするため posix_spawn(clone+VM+VFORK 経路)を使う。
// 使い方: spawnbench [iterations] [/path/to/true]  既定 100
#include <stdio.h>
#include <stdlib.h>
#include <spawn.h>
#include <sys/wait.h>

extern char **environ;

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 100;
    const char *truep = argc > 2 ? argv[2] : "/bin/true";
    long ok = 0;
    char *const args[] = { (char *)truep, (char *)0 };
    for (long it = 0; it < iters; it++) {
        pid_t pid = 0;
        if (posix_spawn(&pid, truep, 0, 0, args, environ) != 0) continue;
        int st = 0;
        if (waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0) ok++;
    }
    printf("spawnbench done iters=%ld ok=%ld\n", iters, ok);
    return 0;
}
