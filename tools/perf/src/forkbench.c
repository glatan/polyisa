// fork+exec+wait ループベンチ: compile 負荷のプロセス生成密度を分離する。
// 使い方: forkbench [iterations] [/path/to/true]  既定 100
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 100;
    const char *truep = argc > 2 ? argv[2] : "/bin/true";
    long ok = 0;
    for (long it = 0; it < iters; it++) {
        pid_t pid = fork();
        if (pid == 0) {
            execl(truep, truep, (char *)NULL);
            _exit(127);
        }
        int st = 0;
        if (waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0) ok++;
    }
    printf("forkbench done iters=%ld ok=%ld\n", iters, ok);
    return 0;
}
