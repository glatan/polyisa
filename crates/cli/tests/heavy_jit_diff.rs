// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 段階 9（IR と JIT）の差分試験。同じ ELF をインタプリタと JIT で
//! 実行し、終了コード・出力・走行したブロック数を比べる（層7・program）。
//!
//! 対象は AArch64・ARM・x86-64 の 3 ISA。`fib(10)=55` を十進で書く
//! 再帰・条件分岐・スタック・ロード/ストアを含むプログラムを使う。
//! JIT は `Jit::set_threshold(1)` で全ブロックを即コンパイルさせ、
//! x86-64 へのコード生成と生成コードの実行の両方を通す。

use std::path::{Path, PathBuf};
use std::process::Command;

const SRC_A64: &str = r#"
long fib(long n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}

static int put(long n, char *p) {
    char tmp[24];
    int i = 0;
    if (n == 0) {
        *p++ = '0';
        return 1;
    }
    while (n) {
        tmp[i++] = '0' + (int)(n % 10);
        n /= 10;
    }
    int k = 0;
    while (i) *p++ = tmp[--i], k++;
    return k;
}

char buf[32];

void _start(void) {
    long v = fib(10);
    int n = put(v, buf);
    buf[n] = '\n';
    // %x0 の取り込みは先頭で行う（x8/x1 をあとで上書きするため）。
    __asm__ volatile(
        "mov x2, %x0\n"
        "mov x8, #64\n"
        "mov x0, #1\n"
        "adr x1, buf\n"
        "svc #0\n"
        "mov x8, #94\n"
        "mov x0, #0\n"
        "svc #0\n" ::"r"((long)(n + 1)));
}
"#;

const SRC_ARM: &str = r#"
long fib(long n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}

static int put(long n, char *p) {
    char tmp[24];
    int i = 0;
    if (n == 0) {
        *p++ = '0';
        return 1;
    }
    // -nostdlib では __aeabi_idiv が無いので除算は反復減算で書く。
    while (n) {
        long q = 0, r = n;
        while (r >= 10) {
            r -= 10;
            q++;
        }
        tmp[i++] = '0' + (int)r;
        n = q;
    }
    int k = 0;
    while (i) *p++ = tmp[--i], k++;
    return k;
}

char buf[32];

void _start(void) {
    long v = fib(10);
    int n = put(v, buf);
    buf[n] = '\n';
    register int len __asm__("r2") = n + 1;
    __asm__ volatile(
        "mov r7, #4\n"
        "mov r0, #1\n"
        "ldr r1, =buf\n"
        "svc #0\n"
        "mov r7, #248\n"
        "mov r0, #0\n"
        "svc #0\n" ::"r"(len));
}
"#;

const SRC_X64: &str = r#"
long fib(long n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}

static int put(long n, char *p) {
    char tmp[24];
    int i = 0;
    if (n == 0) {
        *p++ = '0';
        return 1;
    }
    while (n) {
        tmp[i++] = '0' + (int)(n % 10);
        n /= 10;
    }
    int k = 0;
    while (i) *p++ = tmp[--i], k++;
    return k;
}

char buf[32];

void _start(void) {
    long v = fib(10);
    long n = put(v, buf);
    buf[n] = '\n';
    // write(1, buf, n+1); exit(0)。syscall 番号は x86-64 (write=1, exit=60)。
    __asm__ volatile(
        "mov %0, %%rdx\n"
        "mov $1, %%rax\n"
        "mov $1, %%rdi\n"
        "lea buf(%%rip), %%rsi\n"
        "syscall\n"
        "mov $60, %%rax\n"
        "xor %%edi, %%edi\n"
        "syscall\n" ::"r"(n + 1));
}
"#;

fn lld() -> PathBuf {
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc");
    let sysroot = String::from_utf8(out.stdout).expect("sysroot utf-8");
    PathBuf::from(sysroot.trim()).join("lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld")
}

/// コンパイル出力の content-keyed キャッシュ。native(baseline)実行で
/// 埋まり、形態B の emu 内実行では toolchain を呼ばずに済む。
/// キーは target+extra+source の FNV-1a。衝突はキャッシュミスにしか
/// ならないので実害はない。
fn compile_cache_key(target: &str, extra: &[&str], source: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in target
        .bytes()
        .chain(extra.iter().flat_map(|s| s.bytes()))
        .chain(source.bytes())
    {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn compile_cache_dir() -> PathBuf {
    if let Ok(d) = std::env::var("POLYISA_COMPILE_CACHE") {
        return PathBuf::from(d);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/compile-cache")
}

fn compile(
    dir: &Path,
    lld: &Path,
    name: &str,
    target: &str,
    extra: &[&str],
    source: &str,
) -> PathBuf {
    // キャッシュにあれば toolchain を呼ばない。emu 内では lld 探索が
    // 失敗しうるが、cache hit では不要。
    let key = compile_cache_key(target, extra, source);
    let cached = compile_cache_dir().join(format!("{name}-{key:016x}.elf"));
    if cached.is_file() {
        return cached;
    }
    assert!(
        lld.is_file(),
        "rust-lld が必要。TOOL-RUST のリンカを使う。(cache miss)"
    );
    let src = dir.join(format!("{name}.c"));
    let elf = dir.join(format!("{name}.elf"));
    std::fs::write(&src, source).unwrap();
    let status = Command::new("clang")
        .args([
            &format!("--target={target}"),
            "-nostdlib",
            "-static",
            "-fno-stack-protector",
            &format!("-fuse-ld={}", lld.display()),
            "-Wl,-e,_start",
        ])
        .args(extra)
        .arg("-o")
        .arg(&elf)
        .arg(&src)
        .status()
        .expect("clang");
    assert!(status.success(), "clang {target} failed");
    // キャッシュに登録する( tmp 経由の rename で並行実行に耐える)。
    let cache_dir = compile_cache_dir();
    if std::fs::create_dir_all(&cache_dir).is_ok() {
        let tmp = cache_dir.join(format!(".{name}-{key:016x}.tmp"));
        if std::fs::copy(&elf, &tmp).is_ok() {
            let _ = std::fs::rename(&tmp, &cached);
        }
    }
    elf
}

fn test_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("polyisa-heavy-jit-diff");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// AArch64 の fib ELF をインタプリタと JIT で走らせて比べる。
/// `stp`/`ldp`/`bl`/`ret`/`b.cond`/`subs`/`cbz` 系を通る。
#[test]
fn aarch64_fib_interp_vs_jit() {
    use polyisa_cli::run_aarch64::{run_elf_aarch64_sys, run_elf_aarch64_sys_jit};
    use polyisa_os_linux::aarch64::sys::Linux;

    let lld = lld();
    let elf = compile(
        &test_dir(),
        &lld,
        "a64-fib",
        "aarch64-linux-gnu",
        &[],
        SRC_A64,
    );
    let path = elf.to_str().unwrap();

    let mut sys = Linux::default();
    let code = run_elf_aarch64_sys(path, &[], None, &mut sys)
        .unwrap_or_else(|e| panic!("aarch64 interp: {e}"));
    assert_eq!(code, 0);
    assert_eq!(sys.io.stdout, b"55\n");

    // threshold=1: 全ブロックを即コンパイル。機械語経路を確かめる。
    let mut jit = polyisa_jit::Jit::new();
    jit.set_threshold(1);
    jit.set_verify(true);
    let mut jsys = Linux::default();
    let jcode = run_elf_aarch64_sys_jit(path, &[], None, &mut jsys, &mut jit)
        .unwrap_or_else(|e| panic!("aarch64 jit: {e}"));
    assert_eq!(jcode, code, "終了コードが違う");
    assert_eq!(jsys.io.stdout, sys.io.stdout, "stdout が違う");
    assert_eq!(jsys.io.stderr, sys.io.stderr, "stderr が違う");
    let (ran, _) = jit.stats();
    assert!(jit.compiled() > 0, "コンパイル済みブロックが無い");
    assert!(ran > 0, "機械語で走ったブロックが無い");

    // 既定閾値: ホットになるまでは IR 解釈で走る経路を確かめる。
    let mut jit2 = polyisa_jit::Jit::new();
    let mut jsys2 = Linux::default();
    let jcode2 = run_elf_aarch64_sys_jit(path, &[], None, &mut jsys2, &mut jit2)
        .unwrap_or_else(|e| panic!("aarch64 jit(既定): {e}"));
    assert_eq!(jcode2, code, "終了コードが違う（既定閾値）");
    assert_eq!(jsys2.io.stdout, sys.io.stdout, "stdout が違う（既定閾値）");
    let (_, interp) = jit2.stats();
    assert!(interp > 0, "IR 解釈で走ったブロックが無い");
}

/// ARM（A32・EABI）の fib ELF の比較。cond 付き命令・ldm/stm を通る。
#[test]
fn arm_fib_interp_vs_jit() {
    use polyisa_cli::run_arm::{run_elf_arm_sys, run_elf_arm_sys_jit};
    use polyisa_os_linux::arm::sys::Linux;

    let lld = lld();
    let elf = compile(
        &test_dir(),
        &lld,
        "arm-fib",
        "armv7-linux-gnueabihf",
        &["-marm"],
        SRC_ARM,
    );
    let path = elf.to_str().unwrap();

    let mut sys = Linux::new();
    let code =
        run_elf_arm_sys(path, &[], None, &mut sys).unwrap_or_else(|e| panic!("arm interp: {e}"));
    assert_eq!(code, 0);
    assert_eq!(sys.io.stdout, b"55\n");

    let mut jit = polyisa_jit::Jit::new();
    jit.set_threshold(1);
    jit.set_verify(true);
    let mut jsys = Linux::new();
    let jcode = run_elf_arm_sys_jit(path, &[], None, &mut jsys, &mut jit)
        .unwrap_or_else(|e| panic!("arm jit: {e}"));
    assert_eq!(jcode, code, "終了コードが違う");
    assert_eq!(jsys.io.stdout, sys.io.stdout, "stdout が違う");
    assert_eq!(jsys.io.stderr, sys.io.stderr, "stderr が違う");
    let (ran, _) = jit.stats();
    assert!(jit.compiled() > 0, "コンパイル済みブロックが無い");
    assert!(ran > 0, "機械語で走ったブロックが無い");

    let mut jit2 = polyisa_jit::Jit::new();
    let mut jsys2 = Linux::new();
    let jcode2 = run_elf_arm_sys_jit(path, &[], None, &mut jsys2, &mut jit2)
        .unwrap_or_else(|e| panic!("arm jit(既定): {e}"));
    assert_eq!(jcode2, code, "終了コードが違う（既定閾値）");
    assert_eq!(jsys2.io.stdout, sys.io.stdout, "stdout が違う（既定閾値）");
    let (_, interp) = jit2.stats();
    assert!(interp > 0, "IR 解釈で走ったブロックが無い");
}

/// x86-64 の fib ELF の比較。call/ret/jcc/push/pop を通る。
/// syscall 経路はブロックの境界としてインタプリタと同じ委譲を通る。
#[test]
fn x86_64_fib_interp_vs_jit() {
    use polyisa_cli::run_x86::{run_elf_x86_64_captured, run_elf_x86_64_captured_jit};

    let lld = lld();
    let elf = compile(
        &test_dir(),
        &lld,
        "x64-fib",
        "x86_64-linux-gnu",
        &[],
        SRC_X64,
    );
    let path = elf.to_str().unwrap();

    let (code, out) =
        run_elf_x86_64_captured(path, &[]).unwrap_or_else(|e| panic!("x86-64 interp: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out, b"55\n");

    let mut jit = polyisa_jit::Jit::new();
    jit.set_threshold(1);
    jit.set_verify(true);
    let (jcode, jout) = run_elf_x86_64_captured_jit(path, &[], &mut jit)
        .unwrap_or_else(|e| panic!("x86-64 jit: {e}"));
    assert_eq!(jcode, code, "終了コードが違う");
    assert_eq!(jout, out, "stdout が違う");
    let (ran, _) = jit.stats();
    assert!(jit.compiled() > 0, "コンパイル済みブロックが無い");
    assert!(ran > 0, "機械語で走ったブロックが無い");

    let mut jit2 = polyisa_jit::Jit::new();
    let (jcode2, jout2) = run_elf_x86_64_captured_jit(path, &[], &mut jit2)
        .unwrap_or_else(|e| panic!("x86-64 jit(既定): {e}"));
    assert_eq!(jcode2, code, "終了コードが違う（既定閾値）");
    assert_eq!(jout2, out, "stdout が違う（既定閾値）");
    let (_, interp) = jit2.stats();
    assert!(interp > 0, "IR 解釈で走ったブロックが無い");
}

/// CPUID leaf を舐めるプログラム。leaf 0..7 と subleaf を回し、
/// ベンダ文字列と feature ビットの抽出（cmp/sel 密集の経路）を
/// 通して結果を出力する。verify 付き JIT で interpreter と照合する。
const SRC_X64_CPUID: &str = r#"
typedef unsigned int u32;
typedef unsigned long u64;

static long sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r)
        : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}

static void sysw(const char *p, long n) { sys3(1, 1, (long)p, n); }

static void lit(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sysw(s, n);
}

static char hx[12];
static void phex8(u32 v) {
    int i = 8;
    while (i) {
        int d = v & 15;
        hx[--i] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    sysw(hx, 8);
}

void _start(void) {
    u32 max_basic = 0;
    {
        u32 a, b, c, d;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(0), "c"(0)
                         : "memory");
        max_basic = a;
        lit("vendor ");
        // vendor は ebx edx ecx の順。
        char v[12];
        for (int i = 0; i < 4; i++) v[i] = (char)(b >> (8 * i));
        for (int i = 0; i < 4; i++) v[4 + i] = (char)(d >> (8 * i));
        for (int i = 0; i < 4; i++) v[8 + i] = (char)(c >> (8 * i));
        sysw(v, 12);
        lit("\n");
    }
    // leaf 1..7 を回す。上限は max_basic と 7 の小さい方 — cmp/sel
    // の連鎖が入る。各 leaf で条件付きのビット抽出を行う。
    u32 limit = max_basic < 7 ? max_basic : 7;
    for (u32 leaf = 1; leaf <= limit; leaf++) {
        for (u32 sub = 0; sub < 2; sub++) {
            u32 a, b, c, d;
            __asm__ volatile("cpuid"
                             : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                             : "a"(leaf), "c"(sub)
                             : "memory");
            // 条件で出し分け: feature ビットの有無で数値を選ぶ。
            u32 tag = 0;
            if (c & 1) tag |= 0x10;
            if (d & (1u << 4)) tag |= 0x20;
            if (leaf == 7 && sub == 0) tag |= (b & 0xff);
            lit("leaf ");
            phex8(leaf);
            lit(" ");
            phex8(a);
            lit(" ");
            phex8(b);
            lit(" ");
            phex8(c);
            lit(" ");
            phex8(d);
            lit(" ");
            phex8(tag);
            lit("\n");
        }
    }
    lit("done\n");
    sys3(60, 0, 0, 0);
}
"#;

/// CPUID 検出ブロック（cmp/sel 密集）を JIT で通す差分試験。
/// 現状の fib は cpuid を踏まないので、この経路のカバレッジはここ。
#[test]
fn x86_64_cpuid_probe_interp_vs_jit() {
    use polyisa_cli::run_x86::{run_elf_x86_64_captured, run_elf_x86_64_captured_jit};

    let lld = lld();
    let elf = compile(
        &test_dir(),
        &lld,
        "x64-cpuid",
        "x86_64-linux-gnu",
        &[],
        SRC_X64_CPUID,
    );
    let path = elf.to_str().unwrap();

    let (code, out) =
        run_elf_x86_64_captured(path, &[]).unwrap_or_else(|e| panic!("x86-64 interp: {e}"));
    assert_eq!(code, 0);
    assert!(
        out.len() > 20,
        "出力がある: {:?}",
        String::from_utf8_lossy(&out)
    );

    let mut jit = polyisa_jit::Jit::new();
    jit.set_threshold(1);
    jit.set_verify(true);
    let (jcode, jout) = run_elf_x86_64_captured_jit(path, &[], &mut jit)
        .unwrap_or_else(|e| panic!("x86-64 jit: {e}"));
    assert_eq!(jcode, code, "終了コードが違う");
    assert_eq!(jout, out, "stdout が違う");
    assert!(jit.compiled() > 0, "コンパイル済みブロックが無い");
}
