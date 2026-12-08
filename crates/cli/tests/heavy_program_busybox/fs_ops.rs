// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! BusyBox のファイルシステム操作・リンク・複製・削除系アプレットの実動作検査である。

use crate::harness::busybox;
use std::process::Command;

#[test]
fn device_and_fs_fail_matches_host() {
    // 通常ファイルやディレクトリに対して失敗し、標準出力は空のまま揃うもの。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-fsfail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let f = dir.join("f");
    std::fs::write(&f, b"hello\n").unwrap();
    let put_old = dir.join("put_old");
    std::fs::create_dir(&put_old).unwrap();
    let f = f.to_str().expect("utf-8");
    let d = dir.to_str().expect("utf-8");
    let put_old = put_old.to_str().expect("utf-8");
    let flash_out = format!("{d}/flashcp-out");
    for (name, args) in [
        ("chattr", ["chattr", "-V", f].as_slice()),
        ("mkswap", ["mkswap", f].as_slice()),
        ("rpm", ["rpm", "-qp", f].as_slice()),
        ("fatattr", ["fatattr", f].as_slice()),
        ("blkdiscard", ["blkdiscard", f].as_slice()),
        ("partprobe", ["partprobe", f].as_slice()),
        ("fsck.minix", ["fsck.minix", f].as_slice()),
        ("mkfs.minix", ["mkfs.minix", f].as_slice()),
        ("mkfs.vfat", ["mkfs.vfat", f].as_slice()),
        ("mkdosfs", ["mkdosfs", f].as_slice()),
        ("fsfreeze", ["fsfreeze", "--freeze", d].as_slice()),
        ("fstrim", ["fstrim", d].as_slice()),
        ("setfont", ["setfont", f].as_slice()),
        ("fdformat", ["fdformat", f].as_slice()),
        ("insmod", ["insmod", f].as_slice()),
        ("swapon", ["swapon", f].as_slice()),
        ("swapoff", ["swapoff", f].as_slice()),
        ("pivot_root", ["pivot_root", d, put_old].as_slice()),
        ("flash_unlock", ["flash_unlock", f].as_slice()),
        ("flash_eraseall", ["flash_eraseall", f].as_slice()),
        ("flashcp", ["flashcp", f, flash_out.as_str()].as_slice()),
        ("i2cdump", ["i2cdump", "0", "0x50"].as_slice()),
        ("i2cget", ["i2cget", "0", "0x50"].as_slice()),
        ("i2cset", ["i2cset", "0", "0x50", "0", "0"].as_slice()),
        ("mke2fs", ["mke2fs", f].as_slice()),
        ("mkfs.ext2", ["mkfs.ext2", f].as_slice()),
        ("mktemp", ["mktemp", f].as_slice()),
        ("mpstat", ["mpstat", f].as_slice()),
        ("su", ["su", f].as_slice()),
        ("ipaddr", ["ipaddr", f].as_slice()),
        ("iplink", ["iplink", f].as_slice()),
        ("ipneigh", ["ipneigh", f].as_slice()),
        ("iproute", ["iproute", f].as_slice()),
        ("iprule", ["iprule", f].as_slice()),
        ("iptunnel", ["iptunnel", f].as_slice()),
        ("slattach", ["slattach", f].as_slice()),
        ("brctl", ["brctl", f].as_slice()),
        ("fdisk", ["fdisk", f].as_slice()),
        ("losetup file", ["losetup", f].as_slice()),
        ("mkfs.reiser", ["mkfs.reiser", f].as_slice()),
        ("tune2fs", ["tune2fs", "-L", "x", f].as_slice()),
        ("dpkg-deb", ["dpkg-deb", f].as_slice()),
        ("makedevs", ["makedevs", f].as_slice()),
        ("scriptreplay", ["scriptreplay", f].as_slice()),
        ("fbsplash", ["fbsplash", "-s", f].as_slice()),
        ("fdflush", ["fdflush", f].as_slice()),
        ("freeramdisk", ["freeramdisk", f].as_slice()),
        ("raidautorun", ["raidautorun", f].as_slice()),
        ("resume", ["resume", f].as_slice()),
        ("setkeycodes", ["setkeycodes", "0", "0"].as_slice()),
        ("umount", ["umount", f].as_slice()),
        ("flock", ["flock", "-u", f].as_slice()),
        ("flash_lock", ["flash_lock", f, "0", "1"].as_slice()),
        ("microcom", ["microcom", f].as_slice()),
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {name}: {e}"));
        assert_eq!(code, host.status.code().unwrap_or(1) as u64, "{name}");
        assert_eq!(out.as_slice(), host.stdout.as_slice(), "{name}");
        assert!(out.is_empty(), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn link_matches_host() {
    // ゲストとホストは別の木を変える。同じパスだと先に作った側が EEXIST になる。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let guest_src = guest_dir.join("f");
    let host_src = host_dir.join("f");
    std::fs::write(&guest_src, b"ab\n").unwrap();
    std::fs::write(&host_src, b"ab\n").unwrap();
    let guest_dst = guest_dir.join("hard");
    let host_dst = host_dir.join("hard");
    let args = [
        "link",
        guest_src.to_str().expect("utf-8"),
        guest_dst.to_str().expect("utf-8"),
    ];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("link: {e}"));
    let host = Command::new(path)
        .args([
            "link",
            host_src.to_str().expect("utf-8"),
            host_dst.to_str().expect("utf-8"),
        ])
        .env_clear()
        .output()
        .expect("host link");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(std::fs::read(&guest_dst).unwrap(), b"ab\n");
    assert_eq!(std::fs::read(&host_dst).unwrap(), b"ab\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn file_ops_match_host() {
    // ゲストとホストは別の木を変える。同じパスだと先に作った側が EEXIST になる。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-fileops-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let pair = |guest_args: &[&str], host_args: &[&str]| {
        let argv: Vec<String> = guest_args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", guest_args.join(" ")));
        let host = Command::new(path)
            .args(host_args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {}: {e}", host_args[0]));
        assert_eq!(
            code,
            host.status.code().unwrap_or(1) as u64,
            "{}",
            guest_args[0]
        );
        assert_eq!(out.as_slice(), host.stdout.as_slice(), "{}", guest_args[0]);
    };
    let guest_made = guest_dir.join("made");
    let host_made = host_dir.join("made");
    pair(
        &["mkdir", guest_made.to_str().expect("utf-8")],
        &["mkdir", host_made.to_str().expect("utf-8")],
    );
    assert!(guest_made.is_dir());
    assert!(host_made.is_dir());
    pair(
        &["rmdir", guest_made.to_str().expect("utf-8")],
        &["rmdir", host_made.to_str().expect("utf-8")],
    );
    assert!(!guest_made.exists());
    assert!(!host_made.exists());
    let guest_file = guest_dir.join("f");
    let host_file = host_dir.join("f");
    std::fs::write(&guest_file, b"ab\n").unwrap();
    std::fs::write(&host_file, b"ab\n").unwrap();
    pair(
        &["rm", guest_file.to_str().expect("utf-8")],
        &["rm", host_file.to_str().expect("utf-8")],
    );
    assert!(!guest_file.exists());
    assert!(!host_file.exists());
    std::fs::write(&guest_file, b"ab\n").unwrap();
    std::fs::write(&host_file, b"ab\n").unwrap();
    pair(
        &["unlink", guest_file.to_str().expect("utf-8")],
        &["unlink", host_file.to_str().expect("utf-8")],
    );
    assert!(!guest_file.exists());
    assert!(!host_file.exists());
    std::fs::write(&guest_file, b"ab\n").unwrap();
    std::fs::write(&host_file, b"ab\n").unwrap();
    let guest_moved = guest_dir.join("g");
    let host_moved = host_dir.join("g");
    pair(
        &[
            "mv",
            guest_file.to_str().expect("utf-8"),
            guest_moved.to_str().expect("utf-8"),
        ],
        &[
            "mv",
            host_file.to_str().expect("utf-8"),
            host_moved.to_str().expect("utf-8"),
        ],
    );
    assert_eq!(std::fs::read(&guest_moved).unwrap(), b"ab\n");
    assert_eq!(std::fs::read(&host_moved).unwrap(), b"ab\n");
    assert!(!guest_file.exists());
    assert!(!host_file.exists());
    std::fs::write(&guest_file, b"ab\n").unwrap();
    std::fs::write(&host_file, b"ab\n").unwrap();
    let guest_link = guest_dir.join("l");
    let host_link = host_dir.join("l");
    pair(
        &[
            "ln",
            "-s",
            guest_file.to_str().expect("utf-8"),
            guest_link.to_str().expect("utf-8"),
        ],
        &[
            "ln",
            "-s",
            host_file.to_str().expect("utf-8"),
            host_link.to_str().expect("utf-8"),
        ],
    );
    assert_eq!(
        std::fs::read_link(&guest_link).unwrap(),
        guest_file.as_os_str()
    );
    assert_eq!(
        std::fs::read_link(&host_link).unwrap(),
        host_file.as_os_str()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn more_file_results_match_host() {
    // 標準出力は空で、ファイルの結果が一致する。別の木へ書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-morefiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let pair = |guest_args: &[&str], host_args: &[&str]| {
        let argv: Vec<String> = guest_args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", guest_args.join(" ")));
        let host = Command::new(path)
            .args(host_args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {}: {e}", host_args[0]));
        assert_eq!(
            code,
            host.status.code().unwrap_or(1) as u64,
            "{}",
            guest_args[0]
        );
        assert_eq!(out.as_slice(), host.stdout.as_slice(), "{}", guest_args[0]);
    };
    let g = guest_dir.join("ln");
    let h = host_dir.join("ln");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::create_dir_all(&h).unwrap();
    let gsrc = g.join("a");
    let hsrc = h.join("a");
    std::fs::write(&gsrc, b"ab\n").unwrap();
    std::fs::write(&hsrc, b"ab\n").unwrap();
    pair(
        &[
            "ln",
            gsrc.to_str().expect("utf-8"),
            g.join("b").to_str().expect("utf-8"),
        ],
        &[
            "ln",
            hsrc.to_str().expect("utf-8"),
            h.join("b").to_str().expect("utf-8"),
        ],
    );
    assert_eq!(std::fs::read(g.join("b")).unwrap(), b"ab\n");
    assert_eq!(std::fs::read(h.join("b")).unwrap(), b"ab\n");

    let g = guest_dir.join("gz");
    let h = host_dir.join("gz");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::create_dir_all(&h).unwrap();
    std::fs::write(g.join("f"), b"ab\ncd\n").unwrap();
    std::fs::write(h.join("f"), b"ab\ncd\n").unwrap();
    pair(
        &["gzip", g.join("f").to_str().expect("utf-8")],
        &["gzip", h.join("f").to_str().expect("utf-8")],
    );
    assert!(!g.join("f").exists());
    assert_eq!(
        std::fs::read(g.join("f.gz")).unwrap(),
        std::fs::read(h.join("f.gz")).unwrap()
    );

    let g = guest_dir.join("bz");
    let h = host_dir.join("bz");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::create_dir_all(&h).unwrap();
    std::fs::write(g.join("f"), b"ab\ncd\n").unwrap();
    std::fs::write(h.join("f"), b"ab\ncd\n").unwrap();
    pair(
        &["bzip2", g.join("f").to_str().expect("utf-8")],
        &["bzip2", h.join("f").to_str().expect("utf-8")],
    );
    assert!(!g.join("f").exists());
    assert_eq!(
        std::fs::read(g.join("f.bz2")).unwrap(),
        std::fs::read(h.join("f.bz2")).unwrap()
    );

    let g = guest_dir.join("sed");
    let h = host_dir.join("sed");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::create_dir_all(&h).unwrap();
    std::fs::write(g.join("f"), b"ab\ncd\n").unwrap();
    std::fs::write(h.join("f"), b"ab\ncd\n").unwrap();
    pair(
        &["sed", "-i", "/cd/d", g.join("f").to_str().expect("utf-8")],
        &["sed", "-i", "/cd/d", h.join("f").to_str().expect("utf-8")],
    );
    assert_eq!(std::fs::read(g.join("f")).unwrap(), b"ab\n");
    assert_eq!(std::fs::read(h.join("f")).unwrap(), b"ab\n");

    let g = guest_dir.join("mk");
    let h = host_dir.join("mk");
    pair(
        &["mkdir", "-p", g.join("a/b").to_str().expect("utf-8")],
        &["mkdir", "-p", h.join("a/b").to_str().expect("utf-8")],
    );
    assert!(g.join("a/b").is_dir());
    assert!(h.join("a/b").is_dir());

    let g = guest_dir.join("rm");
    let h = host_dir.join("rm");
    std::fs::create_dir_all(g.join("a/b")).unwrap();
    std::fs::create_dir_all(h.join("a/b")).unwrap();
    std::fs::write(g.join("a/b/c"), b"x\n").unwrap();
    std::fs::write(h.join("a/b/c"), b"x\n").unwrap();
    pair(
        &["rm", "-r", g.join("a").to_str().expect("utf-8")],
        &["rm", "-r", h.join("a").to_str().expect("utf-8")],
    );
    assert!(!g.join("a").exists());
    assert!(!h.join("a").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cp_recursive_matches_host() {
    // 標準出力は空で、コピーした木が一致する。別の木へ書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-cpr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(guest_dir.join("tree/sub")).unwrap();
    std::fs::create_dir_all(host_dir.join("tree/sub")).unwrap();
    std::fs::write(guest_dir.join("tree/f"), b"ab\n").unwrap();
    std::fs::write(host_dir.join("tree/f"), b"ab\n").unwrap();
    std::fs::write(guest_dir.join("tree/sub/g"), b"zz\n").unwrap();
    std::fs::write(host_dir.join("tree/sub/g"), b"zz\n").unwrap();
    let guest_args = [
        "cp".to_string(),
        "-r".to_string(),
        guest_dir.join("tree").to_str().unwrap().to_string(),
        guest_dir.join("copy").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("cp: {e}"));
    let host = Command::new(path)
        .args([
            "cp",
            "-r",
            host_dir.join("tree").to_str().unwrap(),
            host_dir.join("copy").to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .expect("host cp");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(
        std::fs::read(guest_dir.join("copy/f")).unwrap(),
        std::fs::read(host_dir.join("copy/f")).unwrap()
    );
    assert_eq!(
        std::fs::read(guest_dir.join("copy/sub/g")).unwrap(),
        b"zz\n"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cp_archive_link_symlink_match_host() {
    // cp -a はシンボリックリンクを保ち、cp -l はハードリンク、cp -s はリンクを作る。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-cpa-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest = root.join("guest");
    let host = root.join("host");
    std::fs::create_dir_all(guest.join("tree/sub")).unwrap();
    std::fs::create_dir_all(host.join("tree/sub")).unwrap();
    std::fs::write(guest.join("tree/f"), b"ab\n").unwrap();
    std::fs::write(host.join("tree/f"), b"ab\n").unwrap();
    std::fs::write(guest.join("tree/sub/g"), b"zz\n").unwrap();
    std::fs::write(host.join("tree/sub/g"), b"zz\n").unwrap();
    polyisa_host::symlink("f", guest.join("tree/link").to_str().unwrap()).unwrap();
    polyisa_host::symlink("f", host.join("tree/link").to_str().unwrap()).unwrap();
    let guest_args = [
        "cp".to_string(),
        "-a".to_string(),
        guest.join("tree").to_str().unwrap().to_string(),
        guest.join("copy").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("cp -a: {e}"));
    let host_out = Command::new(path)
        .args([
            "cp",
            "-a",
            host.join("tree").to_str().unwrap(),
            host.join("copy").to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .expect("host cp -a");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host_out.stdout.as_slice());
    assert_eq!(
        std::fs::read(guest.join("copy/f")).unwrap(),
        std::fs::read(host.join("copy/f")).unwrap()
    );
    assert_eq!(std::fs::read(guest.join("copy/sub/g")).unwrap(), b"zz\n");
    assert_eq!(
        std::fs::read_link(guest.join("copy/link")).unwrap(),
        std::fs::read_link(host.join("copy/link")).unwrap()
    );

    std::fs::write(guest.join("src"), b"ab\n").unwrap();
    std::fs::write(host.join("src"), b"ab\n").unwrap();
    let guest_args = [
        "cp".to_string(),
        "-l".to_string(),
        guest.join("src").to_str().unwrap().to_string(),
        guest.join("hard").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("cp -l: {e}"));
    let host_out = Command::new(path)
        .args([
            "cp",
            "-l",
            host.join("src").to_str().unwrap(),
            host.join("hard").to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .expect("host cp -l");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host_out.stdout.as_slice());
    std::fs::write(guest.join("hard"), b"zz\n").unwrap();
    assert_eq!(std::fs::read(guest.join("src")).unwrap(), b"zz\n");
    std::fs::write(host.join("hard"), b"zz\n").unwrap();
    assert_eq!(std::fs::read(host.join("src")).unwrap(), b"zz\n");

    std::fs::write(guest.join("src2"), b"ab\n").unwrap();
    std::fs::write(host.join("src2"), b"ab\n").unwrap();
    let guest_args = [
        "cp".to_string(),
        "-s".to_string(),
        guest.join("src2").to_str().unwrap().to_string(),
        guest.join("sym").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("cp -s: {e}"));
    let host_out = Command::new(path)
        .args([
            "cp",
            "-s",
            host.join("src2").to_str().unwrap(),
            host.join("sym").to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .expect("host cp -s");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host_out.stdout.as_slice());
    // 絶対パスのリンクになるので、それぞれの src2 を指していることだけ見る。
    assert_eq!(
        std::fs::read_link(guest.join("sym")).unwrap(),
        guest.join("src2")
    );
    assert_eq!(
        std::fs::read_link(host.join("sym")).unwrap(),
        host.join("src2")
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn shred_zero_and_unlink_match_host() {
    // -n 0 -z は中身を 0 にし、-u -n 0 は消す。乱数上書きの内容は比べない。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-shred-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest = root.join("guest");
    let host = root.join("host");
    std::fs::create_dir_all(&guest).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(guest.join("z"), b"ab\ncd\n").unwrap();
    std::fs::write(host.join("z"), b"ab\ncd\n").unwrap();
    let guest_args = [
        "shred".to_string(),
        "-n".to_string(),
        "0".to_string(),
        "-z".to_string(),
        guest.join("z").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("shred -z: {e}"));
    let host_out = Command::new(path)
        .args(["shred", "-n", "0", "-z", host.join("z").to_str().unwrap()])
        .env_clear()
        .output()
        .expect("host shred -z");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host_out.stdout.as_slice());
    assert_eq!(std::fs::read(guest.join("z")).unwrap(), vec![0u8; 6]);
    assert_eq!(std::fs::read(host.join("z")).unwrap(), vec![0u8; 6]);

    std::fs::write(guest.join("u"), b"ab\ncd\n").unwrap();
    std::fs::write(host.join("u"), b"ab\ncd\n").unwrap();
    let guest_args = [
        "shred".to_string(),
        "-u".to_string(),
        "-n".to_string(),
        "0".to_string(),
        guest.join("u").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("shred -u: {e}"));
    let host_out = Command::new(path)
        .args(["shred", "-u", "-n", "0", host.join("u").to_str().unwrap()])
        .env_clear()
        .output()
        .expect("host shred -u");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host_out.stdout.as_slice());
    assert!(!guest.join("u").exists());
    assert!(!host.join("u").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn envdir_printenv_matches_host() {
    // ディレクトリ内の MSG ファイルを環境変数にして printenv する。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-envdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest = root.join("guest");
    let host = root.join("host");
    std::fs::create_dir_all(&guest).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(guest.join("MSG"), b"hi\n").unwrap();
    std::fs::write(host.join("MSG"), b"hi\n").unwrap();
    let guest_args = [
        "envdir".to_string(),
        guest.to_str().unwrap().to_string(),
        path.to_string(),
        "printenv".to_string(),
        "MSG".to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("envdir: {e}"));
    let host_out = Command::new(path)
        .args(["envdir", host.to_str().unwrap(), path, "printenv", "MSG"])
        .env_clear()
        .output()
        .expect("host envdir");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host_out.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn run_parts_test_lists_match_host() {
    // --test は実行せず名前だけ出す。パスが違うので DIR に置き換えて比べる。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-rp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest = root.join("guest");
    let host = root.join("host");
    std::fs::create_dir_all(&guest).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(guest.join("a"), b"#!/bin/true\n").unwrap();
    std::fs::write(host.join("a"), b"#!/bin/true\n").unwrap();
    // crates/ では std::os を使えないので chmod で実行ビットを付ける。
    for p in [guest.join("a"), host.join("a")] {
        Command::new("chmod")
            .args(["755", p.to_str().unwrap()])
            .status()
            .expect("chmod");
    }
    let guest_args = [
        "run-parts".to_string(),
        "--test".to_string(),
        guest.to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("run-parts: {e}"));
    let host_out = Command::new(path)
        .args(["run-parts", "--test", host.to_str().unwrap()])
        .env_clear()
        .output()
        .expect("host run-parts");
    assert_eq!(code, host_out.status.code().unwrap_or(1) as u64);
    let guest_text = String::from_utf8_lossy(&out).replace(guest.to_str().unwrap(), "DIR");
    let host_text =
        String::from_utf8_lossy(&host_out.stdout).replace(host.to_str().unwrap(), "DIR");
    assert_eq!(guest_text, host_text);
    assert_eq!(guest_text, "DIR/a\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn mkfifo_matches_host() {
    // 標準出力は空で、作った名前付きパイプの種別と許可が一致する。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-fifo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let pairs = [
        (
            vec![
                "mkfifo".to_string(),
                guest_dir.join("p").to_str().unwrap().to_string(),
            ],
            vec![
                "mkfifo".to_string(),
                host_dir.join("p").to_str().unwrap().to_string(),
            ],
            guest_dir.join("p"),
            host_dir.join("p"),
        ),
        (
            vec![
                "mknod".to_string(),
                guest_dir.join("n").to_str().unwrap().to_string(),
                "p".to_string(),
            ],
            vec![
                "mknod".to_string(),
                host_dir.join("n").to_str().unwrap().to_string(),
                "p".to_string(),
            ],
            guest_dir.join("n"),
            host_dir.join("n"),
        ),
    ];
    for (guest_args, host_args, guest_f, host_f) in pairs {
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
            .unwrap_or_else(|e| panic!("{}: {e}", guest_args[0]));
        let host = Command::new(path)
            .args(&host_args)
            .env_clear()
            .output()
            .expect("host fifo");
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        let guest_kind = std::process::Command::new("stat")
            .args(["-c", "%F %a", guest_f.to_str().unwrap()])
            .output()
            .unwrap();
        let host_kind = std::process::Command::new("stat")
            .args(["-c", "%F %a", host_f.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(guest_kind.stdout, host_kind.stdout);
        assert!(guest_kind.stdout.starts_with(b"fifo "));
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ln_link_mv_matches_host() {
    // 標準出力は空で、作ったリンクと移動先が一致する。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-lnmv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::write(guest_dir.join("a"), b"x").unwrap();
    std::fs::write(host_dir.join("a"), b"x").unwrap();
    std::fs::write(guest_dir.join("d"), b"y").unwrap();
    std::fs::write(host_dir.join("d"), b"y").unwrap();
    let cases = [
        (
            vec![
                "ln".to_string(),
                "-s".to_string(),
                "a".to_string(),
                guest_dir.join("b").to_str().unwrap().to_string(),
            ],
            vec![
                "ln".to_string(),
                "-s".to_string(),
                "a".to_string(),
                host_dir.join("b").to_str().unwrap().to_string(),
            ],
            guest_dir.join("b"),
            host_dir.join("b"),
        ),
        (
            vec![
                "link".to_string(),
                guest_dir.join("a").to_str().unwrap().to_string(),
                guest_dir.join("c").to_str().unwrap().to_string(),
            ],
            vec![
                "link".to_string(),
                host_dir.join("a").to_str().unwrap().to_string(),
                host_dir.join("c").to_str().unwrap().to_string(),
            ],
            guest_dir.join("c"),
            host_dir.join("c"),
        ),
        (
            vec![
                "mv".to_string(),
                guest_dir.join("d").to_str().unwrap().to_string(),
                guest_dir.join("e").to_str().unwrap().to_string(),
            ],
            vec![
                "mv".to_string(),
                host_dir.join("d").to_str().unwrap().to_string(),
                host_dir.join("e").to_str().unwrap().to_string(),
            ],
            guest_dir.join("e"),
            host_dir.join("e"),
        ),
    ];
    for (guest_args, host_args, guest_f, host_f) in cases {
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
            .unwrap_or_else(|e| panic!("{}: {e}", guest_args[0]));
        let host = Command::new(path)
            .args(&host_args)
            .env_clear()
            .output()
            .expect("host ln/link/mv");
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        assert_eq!(code, 0);
        assert!(out.is_empty());
        let guest_meta = std::fs::symlink_metadata(&guest_f).unwrap();
        let host_meta = std::fs::symlink_metadata(&host_f).unwrap();
        assert_eq!(
            guest_meta.file_type().is_symlink(),
            host_meta.file_type().is_symlink()
        );
        if guest_meta.file_type().is_symlink() {
            assert_eq!(
                std::fs::read_link(&guest_f).unwrap(),
                std::fs::read_link(&host_f).unwrap()
            );
        } else {
            assert_eq!(
                std::fs::read(&guest_f).unwrap(),
                std::fs::read(&host_f).unwrap()
            );
        }
    }
    assert!(!guest_dir.join("d").exists());
    assert!(!host_dir.join("d").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fallocate_matches_host() {
    // 標準出力は空で、確保した長さが一致する。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-fallocate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let guest_f = guest_dir.join("f");
    let host_f = host_dir.join("f");
    let guest_args = [
        "fallocate".to_string(),
        "-l".to_string(),
        "8".to_string(),
        guest_f.to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("fallocate: {e}"));
    let host = Command::new(path)
        .args(["fallocate", "-l", "8", host_f.to_str().unwrap()])
        .env_clear()
        .output()
        .expect("host fallocate");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(
        std::fs::metadata(&guest_f).unwrap().len(),
        std::fs::metadata(&host_f).unwrap().len()
    );
    assert_eq!(std::fs::metadata(&guest_f).unwrap().len(), 8);
    let _ = std::fs::remove_dir_all(&root);
}
