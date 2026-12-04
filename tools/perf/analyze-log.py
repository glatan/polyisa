#!/usr/bin/env python3
# POLYISA_STATS/JIT_PROF 付きの emu 実行ログを分解表にする。
# 使い方: analyze-log.py <log>
import sys
import re

def parse(path):
    stats = {}
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line.startswith("stats:"):
            continue
        body = line[6:].strip()
        # key=value のペアを全部拾う
        for m in re.finditer(r"(\w+)=([-\w.:]+)", body):
            stats.setdefault(m.group(1), []).append(m.group(2))
        # 行の素通しも必要なものは記録
        stats.setdefault("_lines", []).append(body)
    return stats

def fnum(s):
    try:
        return float(s)
    except ValueError:
        return 0.0

def dur_ns(s):
    # "12.3ms" / "1.2s" / "340µs" / "12ns" を ns に
    m = re.match(r"([\d.]+)(\w+)", s)
    if not m:
        return 0.0
    v = float(m.group(1))
    unit = m.group(2)
    return v * {"ns": 1, "µs": 1e3, "us": 1e3, "ms": 1e6, "s": 1e9}.get(unit, 0)

def main(path):
    st = parse(path)
    def last(key):
        v = st.get(key)
        return v[-1] if v else "0"
    def ticks(key):
        return fnum(last(key))
    print(f"== {path}")
    # 総量
    for line in st.get("_lines", []):
        if line.startswith("blocks=") or line.startswith("insns="):
            print(" ", line)
    # JIT prof の tick 分解
    wall = ticks("prof_wall_ticks")
    if wall:
        print(f"  wall_ticks={wall:.3e}")
        for k, label in [
            ("prof_exec", "exec(guest+jit)"),
            ("prof_ir", "ir_interp"),
            ("prof_record", "record"),
            ("prof_sec", "secondary"),
            ("prof_interp", "interp_fallback"),
            ("prof_sched", "sched"),
            ("prof_hook", "hook(concrete)"),
        ]:
            t = ticks(k)
            print(f"  {label:18s} {t/wall*100:5.1f}%  ({t:.3e})")
        acct = sum(ticks(k) for k in ("prof_exec", "prof_ir", "prof_record", "prof_sec", "prof_interp", "prof_sched"))
        print(f"  {'unaccounted':18s} {(wall-acct)/wall*100:5.1f}%")
        comp = fnum(last("ticks")) if last("ticks") else 0.0
        print(f"  compile(jit)       {comp/wall*100:5.1f}%  count={last('count')}")
    # interp 分解
    step = ticks("step")
    if step:
        print(f"  interp step={step:.3e} decode={ticks('decode')/step*100:.1f}% afterstep={ticks('afterstep')/step*100:.1f}%")
    # mem
    r = fnum(last("reads")); w = fnum(last("writes"))
    th = fnum(last("tlb_hits")); tm = fnum(last("tlb_misses"))
    ins = fnum(last("agg_insns") or last("insns"))
    if r or w:
        if th + tm:
            print(f"  mem reads={r:.3e} writes={w:.3e} tlb_hit_rate={th/(th+tm)*100:.2f}%")
        else:
            print(f"  mem reads={r:.3e} writes={w:.3e}")
        if ins:
            print(f"  reads/insn={r/max(ins,1):.1f}")
    fl = last("live"); flb = fnum(last("live_bytes"))
    fa = last("allocs"); ff = last("frees")
    print(f"  frames live={fl} live_mb={flb/1048576:.0f} allocs={fa} frees={ff}")
    print(f"  peak_rss_mb={fnum(last('peak_rss_bytes'))/1048576:.0f}")
    # syscall 時間上位
    sct = []
    for line in st.get("_lines", []):
        m = re.match(r"agg syscall_time (\w+)\((\d+)\)=([\w.]+) n=(\d+)", line)
        if m:
            sct.append((m.group(1), dur_ns(m.group(3)), int(m.group(4))))
    total_syscall = dur_ns(last("syscall_time"))
    if sct:
        print(f"  syscall_time total={total_syscall/1e9:.2f}s")
        for name, ns, n in sct[:6]:
            print(f"    {name:16s} {ns/1e9:6.2f}s n={n}")
    # lazy fill
    lp = last("pages"); lb = fnum(last("bytes"))
    print(f"  lazy_fill pages={lp} mb={lb/1048576:.0f}")

if len(sys.argv) < 2:
    print("使い方: analyze-log.py <ログファイル>...", file=sys.stderr)
    sys.exit(2)

for p in sys.argv[1:]:
    main(p)
