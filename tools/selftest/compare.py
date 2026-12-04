#!/usr/bin/env python3
"""ネイティブ基準結果とエミュレーション実行結果のテスト件数・成否を比較する。

(binary, test) スキーマ・オラクル分類・クラッシュ/中断検出に対応する。

使い方:
  compare.py <baseline-log> <emulated-log>...        # 単純比較モード
  compare.py --shards <baseline-log> <shard-outdir>  # shard 集約モード

shard 集約モードでは各 .log をバイナリ名で名前空間化し、次を検証する。
- ログが不完全（最後の test result 行がない・panic/trap で中断）な
  バイナリを「隠れた失敗」として計上する
- テスト ID をオラクル種別ごとに分類し、分類ごとの対称性を出力する
"""
import os
import re
import sys
from collections import Counter

RESULT_RE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", re.M)
SUMMARY_RE = re.compile(
    r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored")

# oracle 分類。パターンは test id(またはバイナリ名)に対する前方一致。
# 1: host CPU direct/self-reference(エミュレーション正しさの第一シグナル)
# 2: 独立外部ツール oracle(qemu/sde/wasmtime/gdb 等)
# 3: toolchain-dependent(実行時にコンパイラを起動)
# 4: nested-emu(in-process で run_elf_* する入れ子 — emu 内では予算 artifact)
ORACLE_RULES = [
    (r"heavy_diff_", 2),
    (r"heavy_oracle_", 2),
    (r"heavy_host_wasi", 3),
    (r"heavy_program_", 3),     # 実行時コンパイル(cache 化後も toolchain 起源)
    (r"heavy_conformance_", 3), # 同上(rv-tests は artifact 化で direct 化)
    (r"heavy_jit_diff", 3),
]
def oracle_class(tid):
    for pat, cls in ORACLE_RULES:
        if re.match(pat, tid):
            return cls
    return 1

CLS_NAME = {1: "direct", 2: "ext-oracle", 3: "toolchain", 4: "nested"}


def parse_cargo_test(text):
    tests = {}
    for m in RESULT_RE.finditer(text):
        tid, status = m.group(1), m.group(2)
        tests.setdefault(tid, status)
    summaries = [
        (int(p), int(f), int(i)) for p, f, i in SUMMARY_RE.findall(text)]
    return tests, summaries


def report(name, tests, summaries):
    tp = sum(s[0] for s in summaries)
    tf = sum(s[1] for s in summaries)
    ti = sum(s[2] for s in summaries)
    print(f"[{name}] passed={tp} failed={tf} ignored={ti} ids={len(tests)}")
    return tp, tf, ti


def load_baseline(path):
    """native baseline ログ。(binary,test) に名前空間化する。
    baseline は `Running tests/xxx.rs` 行でバイナリが切り替わる。"""
    out = {}
    cur = "?"
    for line in open(path, errors="replace"):
        m = re.search(r"Running .*\((\S+)\)", line)
        if m:
            cur = re.sub(r"-[0-9a-f]{16}$", "", os.path.basename(m.group(1)))
            continue
        m2 = re.match(r"test (\S+) \.\.\. (ok|FAILED|ignored)", line)
        if m2:
            out[f"{cur}::{m2.group(1)}"] = m2.group(2)
    return out


def load_shard_dir(outdir):
    """shard 出力を読む。戻り値: (tests, incomplete, errors)
    tests: {(binary,testid): status}、incomplete: 中断したバイナリ名、
    errors: 実行自体に失敗したバイナリ名。"""
    tests = {}
    incomplete = []
    errors = []
    for rcf in sorted(os.listdir(outdir)):
        if not rcf.endswith(".rc"):
            continue
        name = rcf[:-3]
        log = os.path.join(outdir, name + ".log")
        if not os.path.exists(log):
            errors.append(name)
            continue
        text = open(log, errors="replace").read().replace("\0", "")
        binname = re.sub(r"-[0-9a-f]{16}$", "", name)
        found = False
        for m in RESULT_RE.finditer(text):
            tests[f"{binname}::{m.group(1)}"] = m.group(2)
            found = True
        if not SUMMARY_RE.search(text):
            # 中断・crash。「隠れた失敗」として計上する。
            incomplete.append(name)
        elif not found and "0 passed; 0 failed" not in text:
            # 0 テストのバイナリ(例: 空の unittest)は完走。テスト行が
            # あるはずのバイナリで無い場合だけエラーとする。
            errors.append(name)
    return tests, incomplete, errors


def compare_sets(base_t, emu_t):
    base_ids = Counter(base_t.keys())
    emu_ids = Counter(emu_t.keys())
    missing = base_ids - emu_ids
    extra = emu_ids - base_ids
    diff = [k for k in base_t.keys() & emu_t.keys() if base_t[k] != emu_t[k]]
    return missing, extra, diff


def classify(keys):
    out = {1: [], 2: [], 3: [], 4: []}
    for k in keys:
        tid = k.split("::", 1)[-1]
        out[oracle_class(tid)].append(k)
    return out


def shards_mode(base_path, outdir):
    base_t = load_baseline(base_path)
    emu_t, incomplete, errors = load_shard_dir(outdir)
    print(f"[baseline] ids={len(base_t)}  [emulated] ids={len(emu_t)} "
          f"incomplete={len(incomplete)} error={len(errors)}")
    missing, extra, diff = compare_sets(base_t, emu_t)

    # 分類ごとの不一致。baseline 側の分類を使う。
    print("== oracle 分類ごとの status 不一致 ==")
    diff_cls = classify(diff)
    for cls in (1, 2, 3, 4):
        items = diff_cls[cls]
        print(f"  class{cls}({CLS_NAME[cls]}): {len(items)}")
        for k in items[:200]:
            print(f"    {k}: base={base_t[k]} emu={emu_t[k]}")

    print(f"missing(emu に無い): {sum(missing.values())} "
          f"extra: {sum(extra.values())}")
    for k in list(missing)[:300]:
        print(f"  missing: {k}")
    if incomplete:
        print(f"incomplete(crash/中断で隠れた失敗の可能性): {len(incomplete)}")
        for n in incomplete[:100]:
            print(f"  {n}")
    if errors:
        print(f"error(出力なし/起動失敗): {len(errors)}")
        for n in errors[:100]:
            print(f"  {n}")

    # 成功基準: class1/class2 の不一致ゼロ・incomplete ゼロ・missing ゼロ。
    critical = diff_cls[1] + diff_cls[2]
    ok = not critical and not incomplete and not missing
    print("symmetry(class1+2):", "OK" if ok else "MISMATCH")
    return 0 if ok else 1


def main():
    args = sys.argv[1:]
    if args and args[0] == "--shards":
        if len(args) != 3:
            print(__doc__, file=sys.stderr)
            return 2
        return shards_mode(args[1], args[2])
    if len(args) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    base_t, base_s = parse_cargo_test(open(args[0]).read())
    report("baseline", base_t, base_s)
    emu_tests = {}
    emu_summaries = []
    for path in args[1:]:
        t, s = parse_cargo_test(open(path).read())
        for k, v in t.items():
            emu_tests[k] = v
        emu_summaries += s
    report("emulated", emu_tests, emu_summaries)
    missing, extra, diff_status = compare_sets(base_t, emu_tests)
    print(f"missing(emu に無い): {sum(missing.values())} extra: {sum(extra.values())}")
    print(f"status 不一致: {len(diff_status)}")
    for k in list(diff_status)[:20]:
        print(f"  {k}: base={base_t[k]} emu={emu_tests[k]}")
    for k in list(missing)[:20]:
        print(f"  missing: {k}")
    ok = not missing and not extra and not diff_status
    print("symmetry:", "OK" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
