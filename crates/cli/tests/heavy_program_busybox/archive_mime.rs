// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! BusyBox の書庫展開（tar・unzip）・MIME および機器識別系アプレットの実動作検査である。

use crate::harness::busybox;
use std::process::Command;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// 圧縮しない ZIP。BusyBox の unzip が展開できる最小の形。
fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let crc = crc32(data);
        let local_at = u32::try_from(out.len()).unwrap();
        let size = u32::try_from(data.len()).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_at.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_at = u32::try_from(out.len()).unwrap();
    let cd_len = u32::try_from(central.len()).unwrap();
    let count = u16::try_from(files.len()).unwrap();
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn tar_extract_matches_host() {
    // 標準出力は空で、展開したファイルが一致する。別の木へ書く。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-tarxf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("src");
    std::fs::create_dir_all(src.join("tree/sub")).unwrap();
    std::fs::write(src.join("tree/f"), b"ab\ncd\n").unwrap();
    std::fs::write(src.join("tree/sub/g"), b"zz\n").unwrap();
    let arc = root.join("arc.tar");
    let made = Command::new(path)
        .args([
            "tar",
            "-cf",
            arc.to_str().expect("utf-8"),
            "-C",
            src.to_str().expect("utf-8"),
            "tree",
        ])
        .env_clear()
        .status()
        .expect("host tar create");
    assert!(made.success());
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::copy(&arc, guest_dir.join("arc.tar")).unwrap();
    std::fs::copy(&arc, host_dir.join("arc.tar")).unwrap();
    let guest_args = [
        "tar".to_string(),
        "-xf".to_string(),
        guest_dir.join("arc.tar").to_str().unwrap().to_string(),
        "-C".to_string(),
        guest_dir.to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("tar: {e}"));
    let host = Command::new(path)
        .args([
            "tar",
            "-xf",
            host_dir.join("arc.tar").to_str().unwrap(),
            "-C",
            host_dir.to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .expect("host tar");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(
        std::fs::read(guest_dir.join("tree/f")).unwrap(),
        std::fs::read(host_dir.join("tree/f")).unwrap()
    );
    assert_eq!(
        std::fs::read(guest_dir.join("tree/sub/g")).unwrap(),
        b"zz\n"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn unzip_matches_host() {
    // 標準出力は書庫のパスを含む。パスを置き換えてから、展開結果と一緒に比べる。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-unzip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(&guest_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();
    let zip = stored_zip(&[("tree/f", b"ab\ncd\n"), ("tree/sub/g", b"zz\n")]);
    let guest_zip = guest_dir.join("a.zip");
    let host_zip = host_dir.join("a.zip");
    std::fs::write(&guest_zip, &zip).unwrap();
    std::fs::write(&host_zip, &zip).unwrap();
    let guest_args = [
        "unzip".to_string(),
        "-o".to_string(),
        guest_zip.to_str().unwrap().to_string(),
        "-d".to_string(),
        guest_dir.to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("unzip: {e}"));
    let host = Command::new(path)
        .args([
            "unzip",
            "-o",
            host_zip.to_str().unwrap(),
            "-d",
            host_dir.to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .expect("host unzip");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    let guest_msg = String::from_utf8(out)
        .unwrap()
        .replace(guest_zip.to_str().unwrap(), "ARCHIVE");
    let host_msg = String::from_utf8(host.stdout)
        .unwrap()
        .replace(host_zip.to_str().unwrap(), "ARCHIVE");
    assert_eq!(guest_msg, host_msg);
    assert_eq!(
        std::fs::read(guest_dir.join("tree/f")).unwrap(),
        b"ab\ncd\n"
    );
    assert_eq!(std::fs::read(host_dir.join("tree/f")).unwrap(), b"ab\ncd\n");
    assert_eq!(
        std::fs::read(guest_dir.join("tree/sub/g")).unwrap(),
        b"zz\n"
    );
    assert_eq!(std::fs::read(host_dir.join("tree/sub/g")).unwrap(), b"zz\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn makemime_matches_fixed() {
    // 境界文字列はゲストの固定時計・乱数に依存する。ホストとは比べない。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-makemime-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let f = root.join("mime-in");
    std::fs::write(&f, b"x\n").unwrap();
    let argv = ["makemime".to_string(), f.to_str().unwrap().to_string()];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("makemime: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "Mime-Version: 1.0\n",
            "Content-Type: multipart/mixed; boundary=\"1407788582-2025915578-2049033599\"\n",
            "\n",
            "--1407788582-2025915578-2049033599\n",
            "Content-Type: application/octet-stream; charset=us-ascii\n",
            "Content-Disposition: inline; filename=\"mime-in\"\n",
            "Content-Transfer-Encoding: base64\n",
            "\n",
            "eAo=\n",
            "--1407788582-2025915578-2049033599--\n",
            "\n",
        )
        .as_bytes()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ts_matches_fixed() {
    // 時刻は CLOCK_REALTIME の固定値 + 経過。書式は localtime で、
    // ゲストはホストの /etc/localtime を読む。ゾーンと経過秒の両方に
    // 左右されるので厳密値は比べず、ts が実際に行を取り時刻書式を
    // 付けて返すこと（機構の端到端）を確かめる。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let argv = ["ts".to_string(), "%H:%M:%S".to_string()];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured_in(path, &argv, b"hello\n")
        .unwrap_or_else(|e| panic!("ts: {e}"));
    assert_eq!(code, 0);
    let text = String::from_utf8(out).expect("ts utf8");
    let line = text.strip_suffix("\n").expect("trailing newline");
    let stamp = line.strip_suffix(" hello").expect("line content");
    let digits: Vec<&str> = stamp.split(':').collect();
    assert_eq!(digits.len(), 3, "stamp {stamp}");
    for d in digits {
        assert!(
            d.len() == 2 && d.bytes().all(|b| b.is_ascii_digit()),
            "stamp {stamp}"
        );
    }
}

#[test]
fn blkid_vfat_matches_host() {
    // mkfs.vfat した像を blkid し、TYPE=vfat が一致する。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-blkid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let img = root.join("disk.img");
    std::fs::write(&img, vec![0u8; 64 * 1024]).unwrap();
    let mkfs = ["mkfs.vfat".to_string(), img.to_str().unwrap().to_string()];
    let (code, _) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &mkfs)
        .unwrap_or_else(|e| panic!("mkfs.vfat: {e}"));
    assert_eq!(code, 0);
    let argv = ["blkid".to_string(), img.to_str().unwrap().to_string()];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("blkid: {e}"));
    let host = Command::new(path)
        .args(&argv)
        .env_clear()
        .output()
        .expect("host blkid");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(code, 0);
    assert!(out.windows(11).any(|w| w == b"TYPE=\"vfat\""));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reformime_extracts_fixed() {
    // -x PREFIX で filename 付き部を PREFIX+name に書く。ホストの副ファイル名は揺らぐため比べない。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-reformime-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let mime = concat!(
        "Mime-Version: 1.0\n",
        "Content-Type: multipart/mixed; boundary=\"B\"\n",
        "\n",
        "--B\n",
        "Content-Type: application/octet-stream\n",
        "Content-Disposition: inline; filename=\"f\"\n",
        "Content-Transfer-Encoding: base64\n",
        "\n",
        "eAo=\n",
        "--B--\n",
    );
    let argv = ["reformime".to_string(), "-x".to_string(), "x".to_string()];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured_dir_in(
        path,
        &argv,
        root.to_str().unwrap(),
        mime.as_bytes(),
    )
    .unwrap_or_else(|e| panic!("reformime: {e}"));
    assert_eq!(code, 0);
    assert!(out.is_empty());
    assert_eq!(std::fs::read(root.join("xf")).unwrap(), b"x\n");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn nuke_matches_host() {
    // 標準出力は空で、指定ディレクトリが消える。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let root = std::env::temp_dir().join(format!("polyisa-nuke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest_dir = root.join("guest");
    let host_dir = root.join("host");
    std::fs::create_dir_all(guest_dir.join("a")).unwrap();
    std::fs::create_dir_all(host_dir.join("a")).unwrap();
    std::fs::write(guest_dir.join("a/f"), b"x").unwrap();
    std::fs::write(host_dir.join("a/f"), b"x").unwrap();
    let guest_args = [
        "nuke".to_string(),
        guest_dir.join("a").to_str().unwrap().to_string(),
    ];
    let host_args = [
        "nuke".to_string(),
        host_dir.join("a").to_str().unwrap().to_string(),
    ];
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &guest_args)
        .unwrap_or_else(|e| panic!("nuke: {e}"));
    let host = Command::new(path)
        .args(&host_args)
        .env_clear()
        .output()
        .expect("host nuke");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(code, 0);
    assert!(out.is_empty());
    assert!(!guest_dir.join("a").exists());
    assert!(!host_dir.join("a").exists());
    let _ = std::fs::remove_dir_all(&root);
}
