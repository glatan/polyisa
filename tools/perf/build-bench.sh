#!/bin/bash
# ベンチマーク用の静的バイナリを .local/bench に作る。
# 生成物は git 管理外(.local は ignore)。src は tools/perf/src。
set -eu
cd "$(dirname "$0")/../.."
mkdir -p .local/bench
export TMPDIR=${TMPDIR:-$PWD/.testdata/tmp}
mkdir -p "$TMPDIR"
for n in cpubench memcpbench scbench mmapbench forkbench truebench spawnbench; do
  gcc -O2 -static -o ".local/bench/$n" "tools/perf/src/$n.c"
done
# spawn ベンチは dynamic 版も作る。static glibc の spawn 経路は emu が
# 落ちる既知の隙間(未調査)があるため、ベンチは dynamic を使う。
gcc -O2 -o ".local/bench/spawnbench-dyn" "tools/perf/src/spawnbench.c"
gcc -O2 -o ".local/bench/truebench-dyn" "tools/perf/src/truebench.c"
echo "built: .local/bench/{cpubench,memcpbench,scbench,mmapbench,forkbench,truebench,spawnbench,spawnbench-dyn,truebench-dyn}"
