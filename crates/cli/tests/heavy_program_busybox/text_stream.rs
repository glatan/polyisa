// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! BusyBox のテキスト処理・フィルタ・ストリーム系アプレットの実動作検査である。

use crate::harness::busybox;
use std::io::Write;
use std::process::Command;

#[test]
fn ls_one_file_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-ls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("f"), b"ab\ncd\n").unwrap();
    let args = ["ls", dir.to_str().expect("utf-8")];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("ls: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host ls");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn wc_one_file_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-wc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("f");
    std::fs::write(&file, b"ab\ncd\n").unwrap();
    let args = ["wc", file.to_str().expect("utf-8")];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("wc: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host wc");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn od_one_file_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-od-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("f");
    std::fs::write(&file, b"ab\ncd\n").unwrap();
    let args = ["od", file.to_str().expect("utf-8")];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("od: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host od");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn sed_one_file_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-sed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("f");
    std::fs::write(&file, b"ab\ncd\n").unwrap();
    let file_s = file.to_str().expect("utf-8");
    let args = ["sed", "s/a/A/", file_s];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("sed: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host sed");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn awk_print_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-awk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("f");
    std::fs::write(&file, b"ab\ncd\n").unwrap();
    let file_s = file.to_str().expect("utf-8");
    let args = ["awk", "{print}", file_s];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("awk: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host awk");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn xxd_one_file_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-xxd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("f");
    std::fs::write(&file, b"ab\ncd\n").unwrap();
    let args = ["xxd", file.to_str().expect("utf-8")];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("xxd: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host xxd");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn grep_one_file_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-grep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("f");
    std::fs::write(&file, b"ab\ncd\nab\n").unwrap();
    let file_s = file.to_str().expect("utf-8");
    let args = ["grep", "a", file_s];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("grep: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host grep");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn seq_one_to_three_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let args = ["seq", "1", "3"];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("seq: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host seq");
    assert!(host.status.success());
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
}

#[test]
fn text_applets_match_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-text-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let file = dir.join("f");
    let other = dir.join("g");
    let tabs = dir.join("t");
    let bin = dir.join("bin");
    std::fs::write(&file, b"ab\ncd\nab\n").unwrap();
    std::fs::write(&other, b"ab\nxx\n").unwrap();
    std::fs::write(&tabs, b"hello world\n\thello\n").unwrap();
    std::fs::write(&bin, b"abc\0def\n").unwrap();
    std::fs::write(sub.join("f"), b"ab\ncd\nab\n").unwrap();
    let f = file.to_str().expect("utf-8");
    let g = other.to_str().expect("utf-8");
    let t = tabs.to_str().expect("utf-8");
    let binf = bin.to_str().expect("utf-8");
    let dir_s = dir.to_str().expect("utf-8");
    let copied = dir.join("copied");
    let touched = dir.join("touched");
    let trunc = dir.join("trunc");
    std::fs::write(&trunc, b"abcdef").unwrap();
    let trunc_s = trunc.to_str().expect("utf-8");
    let installed = dir.join("installed");
    let installed_s = installed.to_str().expect("utf-8");
    let dd_if = format!("if={f}");
    let dcprog = dir.join("dcprog");
    std::fs::write(&dcprog, b"2 3 + p\n").unwrap();
    let dcprog_s = dcprog.to_str().expect("utf-8");
    let b64 = dir.join("b64");
    std::fs::write(&b64, b"YWIK\n").unwrap();
    let b64_s = b64.to_str().expect("utf-8");
    let gz = dir.join("f.gz");
    let gz_out = Command::new(path)
        .args(["gzip", "-c", f])
        .env_clear()
        .output()
        .expect("host gzip");
    std::fs::write(&gz, &gz_out.stdout).unwrap();
    let gz_s = gz.to_str().expect("utf-8");
    let bz = dir.join("f.bz2");
    let bz_out = Command::new(path)
        .args(["bzip2", "-c", f])
        .env_clear()
        .output()
        .expect("host bzip2");
    std::fs::write(&bz, &bz_out.stdout).unwrap();
    let bz_s = bz.to_str().expect("utf-8");
    let lzo = dir.join("f.lzo");
    let lzo_out = Command::new(path)
        .args(["lzop", "-c", f])
        .env_clear()
        .output()
        .expect("host lzop");
    std::fs::write(&lzo, &lzo_out.stdout).unwrap();
    let lzo_s = lzo.to_str().expect("utf-8");
    // BusyBox 1.35 の xz / lzma は展開専用。同じ 9 バイトから作ったストリームを埋め込む。
    let xz = dir.join("f.xz");
    std::fs::write(
        &xz,
        [
            253, 55, 122, 88, 90, 0, 0, 4, 230, 214, 180, 70, 4, 192, 13, 9, 33, 1, 22, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 95, 79, 51, 228, 1, 0, 8, 97, 98, 10, 99, 100, 10, 97, 98, 10, 0, 0, 0,
            0, 109, 228, 144, 139, 163, 56, 240, 229, 0, 1, 41, 9, 100, 146, 28, 29, 31, 182, 243,
            125, 1, 0, 0, 0, 0, 4, 89, 90,
        ],
    )
    .unwrap();
    let xz_s = xz.to_str().expect("utf-8");
    let lz = dir.join("f.lzma");
    std::fs::write(
        &lz,
        [
            93, 0, 0, 128, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 48, 152, 125, 69, 251, 49,
            19, 221, 58, 16, 89, 254, 123, 255, 255, 55, 160, 0, 0,
        ],
    )
    .unwrap();
    let lz_s = lz.to_str().expect("utf-8");
    let zip = dir.join("f.zip");
    std::fs::write(
        &zip,
        [
            80, 75, 3, 4, 20, 0, 0, 0, 0, 0, 64, 78, 108, 93, 240, 116, 203, 232, 9, 0, 0, 0, 9, 0,
            0, 0, 1, 0, 0, 0, 102, 97, 98, 10, 99, 100, 10, 97, 98, 10, 80, 75, 1, 2, 20, 3, 20, 0,
            0, 0, 0, 0, 64, 78, 108, 93, 240, 116, 203, 232, 9, 0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 164, 129, 0, 0, 0, 0, 102, 80, 75, 5, 6, 0, 0, 0, 0, 1, 0, 1, 0,
            47, 0, 0, 0, 40, 0, 0, 0, 0, 0,
        ],
    )
    .unwrap();
    let zip_s = zip.to_str().expect("utf-8");
    let tar_path = dir.join("f.tar");
    let tar_ok = Command::new("tar")
        .current_dir(&dir)
        .args(["-cf", "f.tar", "f"])
        .status()
        .expect("host tar")
        .success();
    assert!(tar_ok);
    let tar_s = tar_path.to_str().expect("utf-8");
    let ar_path = dir.join("f.a");
    let ar_ok = Command::new("ar")
        .current_dir(&dir)
        .args(["cr", "f.a", "f"])
        .status()
        .expect("host ar")
        .success();
    assert!(ar_ok);
    let ar_s = ar_path.to_str().expect("utf-8");
    let cin = dir.join("cin");
    std::fs::create_dir(&cin).unwrap();
    std::fs::write(cin.join("f"), b"ab\n").unwrap();
    let names = Command::new("find")
        .current_dir(&cin)
        .arg(".")
        .output()
        .expect("host find");
    assert!(names.status.success());
    let mut cpio_child = Command::new("cpio")
        .current_dir(&cin)
        .args(["-o", "-H", "newc"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("host cpio");
    cpio_child
        .stdin
        .take()
        .expect("cpio stdin")
        .write_all(&names.stdout)
        .expect("cpio names");
    let archived = cpio_child.wait_with_output().expect("cpio wait");
    assert!(archived.status.success());
    let cpio_path = dir.join("f.cpio");
    std::fs::write(&cpio_path, &archived.stdout).unwrap();
    let cpio_s = cpio_path.to_str().expect("utf-8");
    let copied_s = copied.to_str().expect("utf-8");
    let touched_s = touched.to_str().expect("utf-8");
    let link = dir.join("link");
    polyisa_host::symlink(f, link.to_str().expect("utf-8")).unwrap();
    let link_s = link.to_str().expect("utf-8");
    let cases: &[&[&str]] = &[
        &["cat", f],
        &["head", "-n", "2", f],
        &["tail", "-n", "1", f],
        &["uniq", f],
        &["cut", "-c1", f],
        &["cut", "-d", "a", "-f2", f],
        &["printf", "%s\n", "hi"],
        &["expr", "1", "+", "2"],
        &["rev", f],
        &["nl", f],
        &["paste", f, g],
        &["comm", f, g],
        &["expand", t],
        &["fold", "-w", "4", t],
        &["tac", f],
        &["cksum", f],
        &["sum", f],
        &["base64", f],
        &["strings", binf],
        &["md5sum", f],
        &["sha256sum", f],
        &["sha512sum", f],
        &["hexdump", "-C", f],
        &["find", dir_s, "-name", "f"],
        &["test", "-f", f],
        &["cmp", f, f],
        &["sort", f],
        &["fgrep", "ab", f],
        &["false"],
        &["pwd"],
        &["factor", "12"],
        &["unexpand", t],
        &["egrep", "a.", f],
        &["env"],
        &["sha1sum", f],
        &["wc", "-c", f],
        &["printf", "%x\n", "255"],
        &["arch"],
        &["uniq", "-c", f],
        &["sleep", "0"],
        &["nproc"],
        &["cp", f, copied_s],
        &["touch", touched_s],
        &["chmod", "644", f],
        &["wc", "-l", f],
        &["date", "-u", "-d", "@0", "+%s"],
        &["readlink", link_s],
        &["readlink", "-f", f],
        &["realpath", f],
        &["cmp", f, g],
        &["diff", "-q", f, g],
        &["cal", "1", "2000"],
        &["logname"],
        &["tty"],
        &["base32", f],
        &["crc32", f],
        &["hd", f],
        &["gzip", "-c", f],
        &["bzip2", "-c", f],
        &["dd", dd_if.as_str(), "bs=2", "count=2"],
        &["basename", f],
        &["dirname", f],
        &["getopt", "-o", "a", "--", "-a"],
        &["hostid"],
        &["usleep", "0"],
        &["bc"],
        &["sync"],
        &["sed", "/cd/d", f],
        &["base64", "-d", b64_s],
        &["dc", dcprog_s],
        &["ascii"],
        &["clear"],
        &["less", f],
        &["ed", f],
        // rdev は stat144 が dev 番号を返さず /dev 合成がないため常に失敗。
        // ホストのルート装置と比べない。Gap: GAP-0002。/dev 合成時に固定値化する。
        // script は pty がなく常に失敗。素の script はホストが待ちに入るため比べない。
        &["sha3sum", f],
        &["awk", "{print}", f],
        &["seq", "1", "3"],
        &["od", f],
        &["grep", "ab", f],
        &["ls", f],
        &["more", f],
        &["xxd", f],
        &["uuencode", f],
        &["cryptpw", "secret", "sa"],
        &["pgrep", "nosuchname123"],
        &["gunzip", "-c", gz_s],
        &["zcat", gz_s],
        &["bzcat", bz_s],
        &["bunzip2", "-c", bz_s],
        &["lzop", "-c", f],
        &["lzopcat", lzo_s],
        &["unlzop", "-c", lzo_s],
        &["xzcat", xz_s],
        &["unxz", "-c", xz_s],
        &["lzcat", lz_s],
        &["unlzma", "-c", lz_s],
        &["tar", "-tf", tar_s],
        &["ar", "t", ar_s],
        &["lzma", "-d", "-c", lz_s],
        &["xz", "-d", "-c", xz_s],
        &["unzip", "-l", zip_s],
        &["shuf", "-e", "only"],
        &["killall", "-l"],
        &["pkill", "nosuchname123"],
        &["mkpasswd", "secret", "sa"],
        &["kill", "-l"],
        &["pidof", "nosuchname123"],
        &["stat", "-c", "%s", f],
        &["du", "-b", f],
        &["fsck"],
        &["ipcalc", "-n", "10.0.0.1/24"],
        &["printenv"],
        &["which", "true"],
        &["install", "-m", "644", f, installed_s],
        &["truncate", "-s", "2", trunc_s],
        &["mountpoint", "/"],
        &["[", "-f", "nosuch123", "]"],
        &["findfs", "LABEL=nope"],
        &["envdir", f, "true"],
        &["cpio", "-t", "-F", cpio_s],
        &["lsattr", f],
    ];
    for args in cases {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", args.join(" ")));
        let host = Command::new(path)
            .args(*args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {}: {e}", args[0]));
        assert_eq!(
            code,
            host.status.code().unwrap_or(1) as u64,
            "{}",
            args.join(" ")
        );
        assert_eq!(out.as_slice(), host.stdout.as_slice(), "{}", args.join(" "));
    }
    // rdev は /dev 合成なしのため失敗。ホストと比べない。
    {
        let args = ["rdev"];
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("rdev: {e}"));
        assert_eq!(code, 1);
        assert!(out.is_empty());
    }
    // script は pty がなく常に失敗。素の script はホストが待ちに入るため比べない。
    // 出力ファイルは別木にし、終了コードと開始行のみ見る。typescript の残骸は消す。
    {
        let guest_out = dir.join("script-guest.out");
        let host_out = dir.join("script-host.out");
        let guest_args = [
            "script".to_string(),
            "-c".to_string(),
            "echo hi".to_string(),
            guest_out.to_str().unwrap().to_string(),
        ];
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
            .unwrap_or_else(|e| panic!("script: {e}"));
        assert_eq!(code, 1);
        assert_eq!(
            out.as_slice(),
            format!("Script started, file is {}\n", guest_out.to_str().unwrap()).as_bytes()
        );
        let _ = std::fs::remove_file(&guest_out);
        let _ = std::fs::remove_file(dir.join("typescript"));
        let _ = std::fs::remove_file("typescript");
        let _ = host_out;
    }
    // lsof はホストのプロセス/fd一覧でホスト固有のため比べない。
    // ゲストは空一覧を返し終了 0（固定値）。/proc 合成時に見直す。
    {
        let args = ["lsof"];
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("lsof: {e}"));
        assert_eq!(code, 0);
        assert!(out.is_empty());
    }
    // nologin は動的バイナリの読み替えで文言まで一致する。nanosleep は
    // 待たずに 0 を返すため高速に exit 1 する。ホストは約 5 秒かかる。
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nologin_deferred() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let args = ["nologin"];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("nologin: {e}"));
    assert_eq!(code, 1);
    assert_eq!(out.as_slice(), b"This account is not available\n");
}

#[test]
fn dos2unix_matches_host() {
    // 標準出力は空で、変換したファイルが一致する。別の木へ書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-dos2unix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let guest_crlf = guest_dir.join("crlf");
    let host_crlf = host_dir.join("crlf");
    std::fs::write(&guest_crlf, b"ab\r\ncd\r\n").unwrap();
    std::fs::write(&host_crlf, b"ab\r\ncd\r\n").unwrap();
    let guest_lf = guest_dir.join("lf");
    let host_lf = host_dir.join("lf");
    std::fs::write(&guest_lf, b"ab\ncd\n").unwrap();
    std::fs::write(&host_lf, b"ab\ncd\n").unwrap();
    let guest_args = ["dos2unix", guest_crlf.to_str().expect("utf-8")];
    let argv: Vec<String> = guest_args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("dos2unix: {e}"));
    let host = Command::new(path)
        .args(["dos2unix", host_crlf.to_str().expect("utf-8")])
        .env_clear()
        .output()
        .expect("host dos2unix");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(std::fs::read(&guest_crlf).unwrap(), b"ab\ncd\n");
    assert_eq!(std::fs::read(&host_crlf).unwrap(), b"ab\ncd\n");
    let guest_args = ["unix2dos", guest_lf.to_str().expect("utf-8")];
    let argv: Vec<String> = guest_args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("unix2dos: {e}"));
    let host = Command::new(path)
        .args(["unix2dos", host_lf.to_str().expect("utf-8")])
        .env_clear()
        .output()
        .expect("host unix2dos");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(std::fs::read(&guest_lf).unwrap(), b"ab\r\ncd\r\n");
    assert_eq!(std::fs::read(&host_lf).unwrap(), b"ab\r\ncd\r\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uudecode_matches_host() {
    // 標準出力は空で、復元したファイルが一致する。別の木へ書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-uudecode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let src = root.join("src");
    std::fs::write(&src, b"ab\ncd\n").unwrap();
    let encoded = Command::new(path)
        .args(["uuencode", src.to_str().expect("utf-8"), "name"])
        .env_clear()
        .output()
        .expect("host uuencode");
    assert!(encoded.status.success());
    let guest_uu = guest_dir.join("f.uu");
    let host_uu = host_dir.join("f.uu");
    std::fs::write(&guest_uu, &encoded.stdout).unwrap();
    std::fs::write(&host_uu, &encoded.stdout).unwrap();
    let guest_out = guest_dir.join("out");
    let host_out = host_dir.join("out");
    let guest_args = [
        "uudecode",
        "-o",
        guest_out.to_str().expect("utf-8"),
        guest_uu.to_str().expect("utf-8"),
    ];
    let argv: Vec<String> = guest_args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("uudecode: {e}"));
    let host = Command::new(path)
        .args([
            "uudecode",
            "-o",
            host_out.to_str().expect("utf-8"),
            host_uu.to_str().expect("utf-8"),
        ])
        .env_clear()
        .output()
        .expect("host uudecode");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(std::fs::read(&guest_out).unwrap(), b"ab\ncd\n");
    assert_eq!(std::fs::read(&host_out).unwrap(), b"ab\ncd\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn patch_matches_host() {
    // 標準出力は適用先のパスを含む。ファイルの中身と終了コードを別の木で比べる。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-patch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let diff = root.join("p.diff");
    std::fs::write(&diff, b"--- a\n+++ b\n@@ -1,2 +1,2 @@\n ab\n-cd\n+xx\n").unwrap();
    let guest_f = guest_dir.join("f");
    let host_f = host_dir.join("f");
    std::fs::write(&guest_f, b"ab\ncd\n").unwrap();
    std::fs::write(&host_f, b"ab\ncd\n").unwrap();
    let guest_args = [
        "patch",
        guest_f.to_str().expect("utf-8"),
        diff.to_str().expect("utf-8"),
    ];
    let argv: Vec<String> = guest_args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("patch: {e}"));
    let host = Command::new(path)
        .args([
            "patch",
            host_f.to_str().expect("utf-8"),
            diff.to_str().expect("utf-8"),
        ])
        .env_clear()
        .output()
        .expect("host patch");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    let guest_msg = String::from_utf8(out)
        .unwrap()
        .replace(guest_f.to_str().unwrap(), "FILE");
    let host_msg = String::from_utf8(host.stdout)
        .unwrap()
        .replace(host_f.to_str().unwrap(), "FILE");
    assert_eq!(guest_msg, host_msg);
    assert_eq!(std::fs::read(&guest_f).unwrap(), b"ab\nxx\n");
    assert_eq!(std::fs::read(&host_f).unwrap(), b"ab\nxx\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tr_and_tee_match_host() {
    // 標準入力のバイトを変換し、tee は同じバイトをファイルへも書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let input = b"ab\ncd\n";
    let root = std::env::temp_dir().join(format!("polyisa-tee-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let input_path = root.join("in");
    std::fs::write(&input_path, input).unwrap();
    let argv = ["tr", "a-z", "A-Z"]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured_in(path, &argv, input)
        .unwrap_or_else(|e| panic!("tr: {e}"));
    let host = Command::new(path)
        .args(["tr", "a-z", "A-Z"])
        .env_clear()
        .stdin(std::fs::File::open(&input_path).unwrap())
        .output()
        .expect("host tr");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"AB\nCD\n");
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let guest_f = guest_dir.join("out");
    let host_f = host_dir.join("out");
    let guest_args = ["tee", guest_f.to_str().expect("utf-8")]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured_in(path, &guest_args, input)
        .unwrap_or_else(|e| panic!("tee: {e}"));
    let host = Command::new(path)
        .args(["tee", host_f.to_str().expect("utf-8")])
        .env_clear()
        .stdin(std::fs::File::open(&input_path).unwrap())
        .output()
        .expect("host tee");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(std::fs::read(&guest_f).unwrap(), b"ab\ncd\n");
    assert_eq!(std::fs::read(&host_f).unwrap(), b"ab\ncd\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn split_matches_host() {
    // 標準出力は空で、分割したファイルが一致する。作業ディレクトリを分けて書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::write(guest_dir.join("f"), b"ab\ncd\nef\n").unwrap();
    std::fs::write(host_dir.join("f"), b"ab\ncd\nef\n").unwrap();
    let argv = ["split", "-l", "1", "f"]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured_dir(
        path,
        &argv,
        guest_dir.to_str().expect("utf-8"),
    )
    .unwrap_or_else(|e| panic!("split: {e}"));
    let host = Command::new(path)
        .args(["split", "-l", "1", "f"])
        .env_clear()
        .current_dir(&host_dir)
        .output()
        .expect("host split");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    for name in ["xaa", "xab", "xac"] {
        assert_eq!(
            std::fs::read(guest_dir.join(name)).unwrap(),
            std::fs::read(host_dir.join(name)).unwrap(),
            "{name}"
        );
    }
    assert_eq!(std::fs::read(guest_dir.join("xaa")).unwrap(), b"ab\n");
    assert_eq!(std::fs::read(guest_dir.join("xac")).unwrap(), b"ef\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pipe_progress_matches_host() {
    // 標準入力をそのまま標準出力へ写す。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let input = b"abcd";
    let argv = ["pipe_progress".to_string()];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured_in(path, &argv, input)
        .unwrap_or_else(|e| panic!("pipe_progress: {e}"));
    let input_path = std::env::temp_dir().join(format!("polyisa-pipe-{}", std::process::id()));
    std::fs::write(&input_path, input).unwrap();
    let host = Command::new(path)
        .args(["pipe_progress"])
        .env_clear()
        .stdin(std::fs::File::open(&input_path).unwrap())
        .output()
        .expect("host pipe_progress");
    let _ = std::fs::remove_file(&input_path);
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"abcd");
}
