#!/usr/bin/env python3
"""native baseline とエミュレーション結果のカウント対称性を比較する。

入力はいずれも cargo test / nextest の出力テキスト。test id 単位の
multiset 差分と status 一致率を出す。A1(raw cargo test 対称)と
B(nextest test id カバレッジ)の両方に使う。

使い方: compare.py <baseline-dir-or-log> <emulated-log>...
"""
import re
import sys
from collections import Counter

RESULT_RE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", re.M)
SUMMARY_RE = re.compile(
    r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored")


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


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    base_t, base_s = parse_cargo_test(open(sys.argv[1]).read())
    report("baseline", base_t, base_s)
    emu_tests = {}
    emu_summaries = []
    for path in sys.argv[2:]:
        t, s = parse_cargo_test(open(path).read())
        for k, v in t.items():
            if k in emu_tests and emu_tests[k] != v:
                print(f"warn: {k} の status が shard 間で不一致")
            emu_tests[k] = v
        emu_summaries += s
    report("emulated", emu_tests, emu_summaries)
    base_ids = Counter(base_t.keys())
    emu_ids = Counter(emu_tests.keys())
    missing = base_ids - emu_ids
    extra = emu_ids - base_ids
    print(f"missing(emu に無い): {sum(missing.values())} extra: {sum(extra.values())}")
    diff_status = [
        k for k in base_t.keys() & emu_tests.keys()
        if base_t[k] != emu_tests[k]]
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
