#!/bin/bash
# ベンチマーク用の静的バイナリを .local/bench に作る。
# 生成物は git 管理外(.local は ignore)。src は tools/perf/src。
set -eu
cd "$(dirname "$0")/../.."
mkdir -p .local/bench
for n in cpubench memcpbench scbench mmapbench forkbench truebench; do
  gcc -O2 -static -o ".local/bench/$n" "tools/perf/src/$n.c"
done
echo "built: .local/bench/{cpubench,memcpbench,scbench,mmapbench,forkbench,truebench}"
