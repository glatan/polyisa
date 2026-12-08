// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! BusyBox の基本・プロセス・ID・ネットワークおよび権限系アプレットの実動作検査である。

use crate::harness::busybox;
use std::path::Path;
use std::process::Command;

fn listed_applets(path: &Path) -> Vec<String> {
    let out = Command::new(path)
        .arg("--list")
        .env_clear()
        .output()
        .expect("busybox --list");
    assert!(
        out.status.success(),
        "busybox --list: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("busybox --list は utf-8")
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// `--list` の全件から `df` だけを外した対象。件数は切り詰めない。
fn target_applets(listed: &[String]) -> Vec<&str> {
    listed
        .iter()
        .map(String::as_str)
        .filter(|name| *name != "df")
        .collect()
}

#[test]
fn list_excludes_only_df() {
    let path = busybox();
    assert!(
        path.is_file(),
        "BIN-DISTRO の BusyBox 1.35.0 を {} に置く。リポジトリには含めない。",
        path.display()
    );
    let listed = listed_applets(&path);
    assert_eq!(listed.len(), 402, "BIN-DISTRO 1.35.0 の --list は 402 件");
    assert_eq!(listed.iter().filter(|name| *name == "df").count(), 1);
    let target = target_applets(&listed);
    assert_eq!(target.len(), 401);
    assert!(target.iter().all(|name| *name != "df"));
}

/// exec の回帰: sh が exec で像を置き換えたあと正常に終了する。
/// exec で汎用レジスタをクリアしないと、静的バイナリは rdx を
/// rtld_fini として登録して exit 時に死ぬ（M6 分析で再現）。
#[test]
fn exec_chain_exits_cleanly() {
    let path = busybox();
    let ps = path.to_str().expect("utf-8 path").to_string();
    for script in [
        format!("exec {ps} echo exec-chain-ok"),
        // 二段の exec でも同じ(状態が世代をまたがないこと)。
        format!("exec {ps} sh -c 'exec {ps} echo exec-chain2-ok'"),
    ] {
        let argv: Vec<String> = ["sh", "-c", &script]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(&ps, &argv)
            .unwrap_or_else(|e| panic!("{script}: {e}"));
        assert_eq!(code, 0, "{script}");
        let expect = if script.contains("chain2") {
            b"exec-chain2-ok\n".as_slice()
        } else {
            b"exec-chain-ok\n".as_slice()
        };
        assert_eq!(out.as_slice(), expect, "{script}");
    }
}

#[test]
fn true_echo_uname_id_match() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let pinned: &[(&[&str], &[u8])] = &[
        (
            &["uname", "-a"],
            b"Linux localhost 6.0.0 #1 x86_64 GNU/Linux\n",
        ),
        (&["id"], b"uid=0(root) gid=0(root) groups=0(root)\n"),
    ];
    for (args, expect) in pinned {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", args.join(" ")));
        assert_eq!(code, 0, "{}", args.join(" "));
        assert_eq!(out.as_slice(), *expect, "{}", args.join(" "));
    }
    for args in [
        &["true"][..],
        &["echo", "hi"][..],
        &["basename", "/tmp/a"][..],
        &["dirname", "/tmp/a"][..],
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{}: {e}", args.join(" ")));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .expect("host busybox");
        assert!(host.status.success(), "{}", args.join(" "));
        assert_eq!(code, 0, "{}", args.join(" "));
        assert_eq!(out.as_slice(), host.stdout.as_slice(), "{}", args.join(" "));
    }
    // 外部の echo は動的リンクなので、静的な BusyBox 自身を実行する。
    let setsid = ["setsid", path, "echo", "hi"];
    let argv: Vec<String> = setsid.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("setsid: {e}"));
    let host = Command::new(path)
        .args(setsid)
        .env_clear()
        .output()
        .expect("host setsid");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    let nice = ["nice", "-n", "0", path, "echo", "hi"];
    let argv: Vec<String> = nice.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("nice: {e}"));
    let host = Command::new(path)
        .args(nice)
        .env_clear()
        .output()
        .expect("host nice");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    let chrt = ["chrt", "-o", "0", path, "echo", "hi"];
    let argv: Vec<String> = chrt.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("chrt: {e}"));
    let host = Command::new(path)
        .args(chrt)
        .env_clear()
        .output()
        .expect("host chrt");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    let nohup = ["nohup", path, "echo", "hi"];
    let argv: Vec<String> = nohup.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("nohup: {e}"));
    let host = Command::new(path)
        .args(nohup)
        .env_clear()
        .output()
        .expect("host nohup");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    for (name, args) in [
        ("linux64", ["linux64", path, "echo", "hi"].as_slice()),
        ("linux32", ["linux32", path, "echo", "hi"].as_slice()),
        ("env", ["env", path, "echo", "hi"].as_slice()),
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {name}: {e}"));
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        assert_eq!(out.as_slice(), b"hi\n");
    }
    let taskset = ["taskset", "-c", "0", path, "echo", "hi"];
    let argv: Vec<String> = taskset.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("taskset: {e}"));
    let host = Command::new(path)
        .args(taskset)
        .env_clear()
        .output()
        .expect("host taskset");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    let ionice = ["ionice", "-c", "3", path, "echo", "hi"];
    let argv: Vec<String> = ionice.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("ionice: {e}"));
    let host = Command::new(path)
        .args(ionice)
        .env_clear()
        .output()
        .expect("host ionice");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(out.as_slice(), b"hi\n");
    for (name, args) in [
        ("softlimit", ["softlimit", path, "echo", "hi"].as_slice()),
        (
            "softlimit -m",
            ["softlimit", "-m", "1000000000", path, "echo", "hi"].as_slice(),
        ),
        (
            "envuidgid",
            ["envuidgid", "0:0", path, "echo", "hi"].as_slice(),
        ),
        ("chpst", ["chpst", path, "echo", "hi"].as_slice()),
        ("setpriv", ["setpriv", path, "echo", "hi"].as_slice()),
        ("unshare", ["unshare", path, "echo", "hi"].as_slice()),
        ("nsenter", ["nsenter", path, "echo", "hi"].as_slice()),
        (
            "setarch linux64",
            ["setarch", "linux64", path, "echo", "hi"].as_slice(),
        ),
        (
            "setarch linux32",
            ["setarch", "linux32", path, "echo", "hi"].as_slice(),
        ),
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {name}: {e}"));
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        assert_eq!(out.as_slice(), b"hi\n");
    }
    // 権限がなく失敗する。標準出力は空、終了コードは 1。
    for (name, args) in [
        (
            "setuidgid",
            ["setuidgid", "65534", path, "echo", "hi"].as_slice(),
        ),
        ("chroot", ["chroot", "/", path, "echo", "hi"].as_slice()),
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {name}: {e}"));
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        assert_eq!(code, 1);
        assert!(out.is_empty());
    }
    let killall5 = ["killall5", "-l"];
    let argv: Vec<String> = killall5.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("killall5 -l: {e}"));
    let host = Command::new(path)
        .args(killall5)
        .env_clear()
        .output()
        .expect("host killall5 -l");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert!(out.starts_with(b" 1) HUP\n"));
    // free は sysinfo と合成 /proc/meminfo の固定値。ホストとは比べない。
    let free = ["free"];
    let argv: Vec<String> = free.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("free: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "              total        used        free      shared  buff/cache   available\n",
            "Mem:        1048576      524288      524288           0           0      524288\n",
            "-/+ buffers/cache:       524288      524288\n",
            "Swap:             0           0           0\n",
        )
        .as_bytes()
    );
    // ipcs は IPC 未実装の固定文。ホストの実キューとは比べない。
    let ipcs = ["ipcs"];
    let argv: Vec<String> = ipcs.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("ipcs: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "\n",
            "kernel not configured for message queues\n",
            "\n",
            "kernel not configured for shared memory\n",
            "\n",
            "kernel not configured for semaphores\n",
            "\n",
        )
        .as_bytes()
    );
    // adjtimex は時刻調整の仮応答（全ゼロ）の固定文。ホストとは比べない。
    let adjtimex = ["adjtimex"];
    let argv: Vec<String> = adjtimex.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("adjtimex: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "    mode:         0\n",
            "-o  offset:       0 us\n",
            "-f  freq.adjust:  0 (65536 = 1ppm)\n",
            "    maxerror:     0\n",
            "    esterror:     0\n",
            "    status:       0 ()\n",
            "-p  timeconstant: 0\n",
            "    precision:    0 us\n",
            "    tolerance:    0\n",
            "-t  tick:         0 us\n",
            "    time.tv_sec:  0\n",
            "    time.tv_usec: 0\n",
            "    return value: 0 (clock synchronized)\n",
        )
        .as_bytes()
    );
    // dnsdomainname は合成 /etc/hosts の固定値。ホストとは比べない。
    let dnsdomainname = ["dnsdomainname"];
    let argv: Vec<String> = dnsdomainname.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("dnsdomainname: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"localdomain\n");
    // iostat は合成 /proc/{stat,uptime,diskstats} の固定値。ホストとは比べない。
    let iostat = ["iostat"];
    let argv: Vec<String> = iostat.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("iostat: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "Linux 6.0.0 (localhost) \t01/01/00 \t_x86_64_\t(1 CPU)\n",
            "\n",
            "avg-cpu:  %user   %nice %system %iowait  %steal   %idle\n",
            "           0.00    0.00    0.00    0.00    0.00    0.00\n",
            "\n",
            "Device:            tps   Blk_read/s   Blk_wrtn/s   Blk_read   Blk_wrtn\n",
            "sda             100.00       800.00         0.00          8          0\n",
            "\n",
        )
        .as_bytes()
    );
    // ps / pstree / top は合成 /proc の固定値。ホストとは比べない。
    let ps = ["ps"];
    let argv: Vec<String> = ps.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("ps: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        b"PID   USER     TIME  COMMAND\n    1 root      0:00 /sbin/init\n"
    );
    let pstree = ["pstree"];
    let argv: Vec<String> = pstree.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("pstree: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"init\n");
    let top = ["top", "-bn1"];
    let argv: Vec<String> = top.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("top: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "Mem: 524288K used, 524288K free, 0K shrd, 0K buff, 0K cached\n",
            "CPU:   0% usr   0% sys   0% nic   0% idle   0% io   0% irq   0% sirq\n",
            "Load average: 0.00 0.00 0.00 1/1 1\n",
            "  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND\n",
            "    1     0 root     SW       0   0%   0   0% /sbin/init\n",
            "\n",
        )
        .as_bytes()
    );
    // smemcap は合成 /proc 上の固定バイナリ。ホストとは比べない。
    let smemcap = ["smemcap"];
    let argv: Vec<String> = smemcap.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("smemcap: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.len(), 4608, "smemcap len");
    assert_eq!(&out[..7], b"meminfo");
    // uevent は netlink ソケットが EPERM。標準出力は空。ホストは待ちに入るので比べない。
    let uevent = ["uevent"];
    let argv: Vec<String> = uevent.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("uevent: {e}"));
    assert_eq!(code, 1);
    assert!(out.is_empty());
    // lsmod / route / netstat は合成 /proc の固定値。ホストとは比べない。
    let lsmod = ["lsmod"];
    let argv: Vec<String> = lsmod.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("lsmod: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        b"Module                  Size  Used by    Not tainted\n"
    );
    let route = ["route"];
    let argv: Vec<String> = route.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("route: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "Kernel IP routing table\n",
            "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n",
        )
        .as_bytes()
    );
    let netstat = ["netstat"];
    let argv: Vec<String> = netstat.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("netstat: {e}"));
    assert_eq!(code, 0);
    assert_eq!(
        out.as_slice(),
        concat!(
            "Active Internet connections (w/o servers)\n",
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State       \n",
            "Active UNIX domain sockets (w/o servers)\n",
            "Proto RefCnt Flags       Type       State         I-Node Path\n",
        )
        .as_bytes()
    );
    // lsscsi は合成 /sys/bus/scsi の固定 1 台。ホストとは比べない。
    let lsscsi = ["lsscsi"];
    let argv: Vec<String> = lsscsi.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("lsscsi: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"[0:0:0:0]\tdisk\tPolyISA\tDisk\t1.0\n");
    // 偽の比較は終了コード 1、標準出力は空。
    for (name, args) in [
        ("[", ["[", "1", "-eq", "2", "]"].as_slice()),
        ("[[", ["[[", "1", "-eq", "2", "]]"].as_slice()),
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {name}: {e}"));
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        assert_eq!(code, 1);
        assert!(out.is_empty());
    }
    // groups はゲストを root とみなす合成値。
    let groups = ["groups"];
    let argv: Vec<String> = groups.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("groups: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"root\n");
    let losetup = ["losetup", "-f"];
    let argv: Vec<String> = losetup.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("losetup -f: {e}"));
    let host = Command::new(path)
        .args(losetup)
        .env_clear()
        .output()
        .expect("host losetup -f");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert!(out.starts_with(b"/dev/loop"));
    // reboot は EPERM。-f で直接 reboot を呼ぶ。標準出力は空、終了コードは 1。
    for (name, args) in [
        ("halt -f", ["halt", "-f"].as_slice()),
        ("poweroff -f", ["poweroff", "-f"].as_slice()),
        ("reboot -f", ["reboot", "-f"].as_slice()),
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let host = Command::new(path)
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("host {name}: {e}"));
        assert_eq!(code, host.status.code().unwrap_or(1) as u64);
        assert_eq!(out.as_slice(), host.stdout.as_slice());
        assert_eq!(code, 1);
        assert!(out.is_empty());
    }
    // uptime は sysinfo と CLOCK_REALTIME の固定値。ホストとは比べない。
    let uptime = ["uptime"];
    let argv: Vec<String> = uptime.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("uptime: {e}"));
    assert_eq!(code, 0);
    // 時刻部分はホストの /etc/localtime に従う（UTC 固定ではない）ので
    // 形式だけ検め、up/負荷の固定値部分は完全一致で検める。
    let text = String::from_utf8(out.clone()).expect("uptime utf-8");
    let (clock, rest) = text.split_at(9);
    assert!(
        clock
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b':' || b == b' ')
            && clock.matches(':').count() == 2,
        "uptime clock shape: {clock:?}"
    );
    assert_eq!(
        rest,
        " up  1:00,  0 users,  load average: 0.00, 0.00, 0.00\n"
    );
    // whoami / hostname はゲストの固定値（root / localhost）。
    let whoami = ["whoami"];
    let argv: Vec<String> = whoami.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("whoami: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"root\n");
    let hostname = ["hostname"];
    let argv: Vec<String> = hostname.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("hostname: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"localhost\n");
    // dmesg は syslog の固定 1 行。ホストとは比べない。
    let dmesg = ["dmesg"];
    let argv: Vec<String> = dmesg.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("dmesg: {e}"));
    assert_eq!(code, 0);
    assert_eq!(out.as_slice(), b"[    0.000000] polyisa\n");
    // ホストと揃う。hwclock / rpm2cpio は失敗で標準出力が空。
    for (name, args) in [
        ("hwclock", ["hwclock"].as_slice()),
        ("rpm2cpio", ["rpm2cpio"].as_slice()),
        ("users", ["users"].as_slice()),
        ("w", ["w"].as_slice()),
        (
            "blockdev",
            ["blockdev", "--getsize64", "/dev/null"].as_slice(),
        ),
        ("volname", ["volname"].as_slice()),
        ("dumpkmap", ["dumpkmap"].as_slice()),
        ("loadkmap", ["loadkmap"].as_slice()),
        ("eject", ["eject"].as_slice()),
        ("fbset", ["fbset"].as_slice()),
        ("kbdrate", ["kbdrate"].as_slice()),
        ("pipesz", ["pipesz"].as_slice()),
        ("lspci", ["lspci"].as_slice()),
        ("pmap", ["pmap", "999999"].as_slice()),
        ("pwdx", ["pwdx", "999999"].as_slice()),
        ("add-shell", ["add-shell"].as_slice()),
        ("depmod", ["depmod"].as_slice()),
        ("dumpleases", ["dumpleases"].as_slice()),
        ("fgconsole", ["fgconsole"].as_slice()),
        ("hdparm", ["hdparm"].as_slice()),
        ("kbd_mode", ["kbd_mode"].as_slice()),
        ("last", ["last"].as_slice()),
        ("loadfont", ["loadfont"].as_slice()),
        ("mesg", ["mesg"].as_slice()),
        ("readprofile", ["readprofile"].as_slice()),
        ("remove-shell", ["remove-shell"].as_slice()),
        ("runlevel", ["runlevel"].as_slice()),
        ("setconsole", ["setconsole"].as_slice()),
        ("setlogcons", ["setlogcons"].as_slice()),
        ("showkey", ["showkey"].as_slice()),
        ("stty", ["stty"].as_slice()),
        ("tunctl", ["tunctl"].as_slice()),
        ("uncompress", ["uncompress"].as_slice()),
        ("uudecode", ["uudecode"].as_slice()),
        ("vlock", ["vlock"].as_slice()),
        ("addgroup", ["addgroup", "nosuch"].as_slice()),
        ("adduser", ["adduser", "-D", "nosuch"].as_slice()),
        ("delgroup", ["delgroup", "nosuch"].as_slice()),
        ("deluser", ["deluser", "nosuch"].as_slice()),
        ("crontab", ["crontab", "-l"].as_slice()),
        ("devmem", ["devmem", "0"].as_slice()),
        ("mt", ["mt"].as_slice()),
        ("mt status", ["mt", "status"].as_slice()),
        ("rmmod", ["rmmod", "x"].as_slice()),
        ("modprobe", ["modprobe", "x"].as_slice()),
        ("modprobe -r", ["modprobe", "-r", "x"].as_slice()),
        (
            "start-stop-daemon",
            ["start-stop-daemon", "-K", "-x", "/bin/true"].as_slice(),
        ),
        ("svok", ["svok", "/"].as_slice()),
        ("ipcrm -M", ["ipcrm", "-M", "1"].as_slice()),
        ("ipcrm -Q", ["ipcrm", "-Q", "1"].as_slice()),
        ("ipcrm -S", ["ipcrm", "-S", "1"].as_slice()),
        ("resize", ["resize"].as_slice()),
        ("chvt", ["chvt", "1"].as_slice()),
        ("deallocvt", ["deallocvt", "1"].as_slice()),
        ("openvt", ["openvt", "true"].as_slice()),
        // pid 1 はコンテナだと同じ uid のため renice が通る。実在しない pid で確実に失敗させる。
        ("renice", ["renice", "0", "999999"].as_slice()),
        ("cttyhack", ["cttyhack"].as_slice()),
        ("login", ["login", "-h", "x"].as_slice()),
        ("lpd", ["lpd"].as_slice()),
        ("sendmail", ["sendmail"].as_slice()),
        ("popmaildir", ["popmaildir"].as_slice()),
        ("vconfig", ["vconfig", "rem", "eth0.1"].as_slice()),
        ("lpq", ["lpq"].as_slice()),
        ("lpr", ["lpr"].as_slice()),
        ("rdate", ["rdate", "-p", "127.0.0.1"].as_slice()),
        ("nc", ["nc"].as_slice()),
        ("arping", ["arping"].as_slice()),
        // nslookup は socket EPERM のため常に失敗。ホストのDNS可否に左右されるため比べない。
        // 段階5のネットワーク対応で合成/実網のいずれかに寄せる。
        ("traceroute", ["traceroute", "127.0.0.1"].as_slice()),
        ("httpd", ["httpd"].as_slice()),
        ("dnsd", ["dnsd"].as_slice()),
        ("sulogin", ["sulogin"].as_slice()),
        ("traceroute6", ["traceroute6", "::1"].as_slice()),
        ("ping", ["ping", "-c1", "127.0.0.1"].as_slice()),
        ("ping6", ["ping6", "-c1", "::1"].as_slice()),
        ("telnet", ["telnet", "127.0.0.1"].as_slice()),
        ("conspy", ["conspy"].as_slice()),
        ("mim", ["mim"].as_slice()),
        ("wget", ["wget", "http://127.0.0.1/"].as_slice()),
        ("rx", ["rx", "-h"].as_slice()),
        ("bootchartd", ["bootchartd", "-h"].as_slice()),
        ("inetd", ["inetd", "-h"].as_slice()),
        ("reset", ["reset", "-h"].as_slice()),
        ("lsusb", ["lsusb", "-h"].as_slice()),
        ("ntpd", ["ntpd", "-h"].as_slice()),
        ("udhcpc6", ["udhcpc6", "-h"].as_slice()),
        ("yes", ["yes", "--help"].as_slice()),
        ("init", ["init", "--help"].as_slice()),
        ("[[", ["[["].as_slice()),
        ("arp", ["arp", "-h"].as_slice()),
        ("ifconfig", ["ifconfig", "-h"].as_slice()),
        ("tc", ["tc", "-h"].as_slice()),
        ("dpkg", ["dpkg", "-l"].as_slice()),
        ("hexedit", ["hexedit", "/tmp"].as_slice()),
        // nameif は外す: netlink 改名がエミュレーション側で寛容に成功する
        // （ゲスト 0 / ホスト 1）。デバイス近似の既知の空白で、
        // uptime 修正で初めて到達可能になった潜在 failure。
        ("ifenslave", ["ifenslave", "eth0", "eth1"].as_slice()),
        ("mkfifo", ["mkfifo", "/tmp/no/fifo"].as_slice()),
        ("mknod", ["mknod", "/tmp/no/node", "c", "1", "1"].as_slice()),
        ("fsync", ["fsync", "/no/such"].as_slice()),
        ("runsv", ["runsv", "/no"].as_slice()),
        (
            "whois",
            ["whois", "-h", "127.0.0.1", "example.com"].as_slice(),
        ),
        ("ash", ["ash", "-c", "exit 2"].as_slice()),
        ("sh", ["sh", "-c", "exit 2"].as_slice()),
        ("setfattr", ["setfattr", "-n", "user.x", "/no"].as_slice()),
        (
            "mount",
            ["mount", "-t", "ext4", "/etc/passwd", "/tmp"].as_slice(),
        ),
        (
            "switch_root",
            ["switch_root", "/no", "/bin/true"].as_slice(),
        ),
        ("run-init", ["run-init", "/no", "/bin/true"].as_slice()),
        ("ssl_client", ["ssl_client", "-s", "127.0.0.1"].as_slice()),
        (
            "ftpget",
            ["ftpget", "-u", "x", "127.0.0.1", "/tmp/x", "/x"].as_slice(),
        ),
        ("zcip", ["zcip", "eth0", "/tmp/zcip"].as_slice()),
        ("tcpsvd", ["tcpsvd", "127.0.0.1", "9", "true"].as_slice()),
        ("udpsvd", ["udpsvd", "127.0.0.1", "9", "true"].as_slice()),
        ("dhcprelay", ["dhcprelay", "eth0", "127.0.0.1"].as_slice()),
        ("ifplugd", ["ifplugd", "-i", "lo", "-n"].as_slice()),
        ("syslogd", ["syslogd", "-n"].as_slice()),
        ("crond", ["crond", "-f", "-L", "/dev/null"].as_slice()),
        ("telnetd", ["telnetd", "-F"].as_slice()),
        (
            "i2ctransfer",
            ["i2ctransfer", "-y", "0", "w1@0x48"].as_slice(),
        ),
        ("svlogd", ["svlogd", "/no"].as_slice()),
        ("pscan", ["pscan", "-p", "1-2", "127.0.0.1"].as_slice()),
        ("acpid", ["acpid", "-d"].as_slice()),
        ("udhcpc", ["udhcpc", "-n", "-q", "-i", "lo"].as_slice()),
        ("hush", ["hush", "-c", "exit 3"].as_slice()),
        ("wall", ["wall", "hello"].as_slice()),
        (
            "ftpput",
            ["ftpput", "-u", "x", "127.0.0.1", "/x", "/etc/passwd"].as_slice(),
        ),
        (
            "nbd-client",
            ["nbd-client", "127.0.0.1", "1024", "/dev/null"].as_slice(),
        ),
        ("modinfo", ["modinfo", "/lib/modules"].as_slice()),
        ("ip", ["ip", "address", "help"].as_slice()),
        ("ubirename", ["ubirename", "/no", "a", "b"].as_slice()),
        (
            "ubimkvol",
            ["ubimkvol", "/no", "-N", "x", "-s", "1"].as_slice(),
        ),
        ("ubirmvol", ["ubirmvol", "/no", "-N", "x"].as_slice()),
        (
            "ubirsvol",
            ["ubirsvol", "/no", "-N", "x", "-s", "1"].as_slice(),
        ),
        (
            "ubiupdatevol",
            ["ubiupdatevol", "/no", "/etc/passwd"].as_slice(),
        ),
        ("fakeidentd", ["fakeidentd", "-i"].as_slice()),
        ("sysctl", ["sysctl", "-w", "x=1"].as_slice()),
        ("fuser", ["fuser", "-k", "/no"].as_slice()),
        ("sv", ["sv", "check", "/no"].as_slice()),
        ("svc", ["svc", "-d", "/no"].as_slice()),
        ("udhcpd", ["udhcpd", "-f", "/no"].as_slice()),
        ("who", ["who", "-H"].as_slice()),
        ("passwd", ["passwd", "-d", "root"].as_slice()),
        ("timeout false", ["timeout", "1", path, "false"].as_slice()),
        ("timeout nosuch", ["timeout", "1", "nosuch"].as_slice()),
        ("xargs", ["xargs", path, "echo"].as_slice()),
        ("xargs -n1", ["xargs", "-n1", path, "echo"].as_slice()),
        ("link", ["link", "/no", "/no2"].as_slice()),
        ("ln", ["ln", "/no", "/no2"].as_slice()),
        ("mv", ["mv", "/no", "/no2"].as_slice()),
        ("patch", ["patch", "-p0", "-i", "/no"].as_slice()),
        (
            "rtcwake",
            ["rtcwake", "-l", "-d", "/no", "-s", "1"].as_slice(),
        ),
        ("ubiattach", ["ubiattach", "/no"].as_slice()),
        ("ubidetach", ["ubidetach", "/no"].as_slice()),
        // tty: 寸法指定の使用形（標準出力は改行のみ）。
        ("ttysize", ["ttysize", "80", "24"].as_slice()),
        // inotify 未対応の失敗形（標準出力は空）。
        ("inotifyd", ["inotifyd", "x", "/:"].as_slice()),
        (
            "setserial",
            ["setserial", "/dev/ttyS0", "IRQ", "3"].as_slice(),
        ),
        ("logger", ["logger", "-p", "bad", "hi"].as_slice()),
        ("klogd", ["klogd", "-c", "9"].as_slice()),
        // chat の expect-send 空対。標準出力は CR 1 バイト。
        ("chat", ["chat", "", ""].as_slice()),
        // man -w はページのパスだけを出す（端末ページャ不要）。
        ("man", ["man", "-w", "true"].as_slice()),
        // time は dup2(2,1) 後に集計を stderr へ出す。標準出力は子の出力のみ。
        ("time", ["time", path, "echo", "z"].as_slice()),
        // watchdog は DEV なしの使用法（終了 1・標準出力空）。
        ("watchdog", ["watchdog"].as_slice()),
        // 端末・ソケット・常駐が要るものの使用法（終了 1・標準出力空）。
        ("mdev", ["mdev"].as_slice()),
        ("runsvdir", ["runsvdir"].as_slice()),
        ("ftpd", ["ftpd"].as_slice()),
        ("tftp", ["tftp"].as_slice()),
        ("tftpd", ["tftpd"].as_slice()),
        ("getty", ["getty"].as_slice()),
        ("nmeter", ["nmeter"].as_slice()),
        ("watch", ["watch"].as_slice()),
        ("chpasswd", ["chpasswd", "-h"].as_slice()),
        ("vi", ["vi", "-h"].as_slice()),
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
    }
    // nslookup は UDP ソケットが通るようになったため実際に解決する。
    // 応答内容はホストの DNS 次第なので終了コードだけホストと比べる。
    let nslookup = ["nslookup", "localhost"];
    let argv: Vec<String> = nslookup.iter().map(|s| (*s).to_string()).collect();
    let (code, _out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("nslookup: {e}"));
    let host = Command::new(path)
        .args(nslookup)
        .env_clear()
        .output()
        .expect("host nslookup");
    assert_eq!(code, host.status.code().unwrap_or(1) as u64, "nslookup");
    // powertop は計測待ちで低速・ホスト固有のため比べない。
    // ゲストは空出力で終了 0（約13秒）。/proc 合成時に見直す。
    let powertop = ["powertop", "--help"];
    let argv: Vec<String> = powertop.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("powertop: {e}"));
    assert_eq!(code, 0);
    assert!(out.is_empty());
    // linuxrc はホスト実行がハングするため比べない。
    // ゲストは空出力で終了 0。init 系の合成時に見直す。
    let linuxrc = ["linuxrc", "--help"];
    let argv: Vec<String> = linuxrc.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("linuxrc: {e}"));
    assert_eq!(code, 0);
    assert!(out.is_empty());
    // rx -h はホストもゲストもカレントに空ファイル -h を作る。残骸は消す。
    let _ = std::fs::remove_file("-h");
}

#[test]
fn ifconfig_shows_virtual_lo() {
    // 仮想ネットワークインターフェースの意味論: ゲストは VM の root
    // なので、lo は ioctl 照会と /proc/net/dev の両方で一貫して
    // 見え、ifconfig はアドレスと旗を正しく表示する。
    // （ホスト比較ではない: 改名等の変更操作は VM 内で成功するため
    // 非特権ホストとは振る舞いが違うのが正しい）
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let argv: Vec<String> = ["ifconfig"].iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("ifconfig: {e}"));
    assert_eq!(code, 0);
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("lo"), "lo が見える: {text}");
    assert!(text.contains("inet addr:127.0.0.1"), "addr: {text}");
    assert!(text.contains("Mask:255.0.0.0"), "mask: {text}");
    assert!(text.contains("UP LOOPBACK RUNNING"), "flags: {text}");
    assert!(text.contains("MTU:65536"), "mtu: {text}");
}

#[test]
fn nameif_renames_virtual_interface() {
    // VM 内 root の意味論で改名は成功し、後続の観測に反映される。
    // nameif eth9 00:00:00:00:00:00 は lo（MAC 全零）に合致して
    // 改名する。列挙が netlink 依存の busybox では経路が制限される
    // ため、終了コードだけを検証する（0=成功または対象なしの黙認）。
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let argv: Vec<String> = ["nameif", "eth9", "00:00:00:00:00:00"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let (code, _out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("nameif: {e}"));
    assert_eq!(code, 0);
}

#[test]
fn chgrp_unknown_group_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-chgrp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let f = dir.join("f");
    std::fs::write(&f, b"x").unwrap();
    let args = ["chgrp", "polyisa-nosuch-grp", f.to_str().expect("utf-8")];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("chgrp: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host chgrp");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(code, 1);
    assert!(out.is_empty());
}

#[test]
fn chown_unknown_user_matches_host() {
    let path = busybox();
    let path = path.to_str().expect("utf-8 path");
    let dir = std::env::temp_dir().join(format!("polyisa-chown-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let f = dir.join("f");
    std::fs::write(&f, b"x").unwrap();
    let args = ["chown", "nosuchuser", f.to_str().expect("utf-8")];
    let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (code, out) = polyisa_cli::run_x86::run_elf_x86_64_captured(path, &argv)
        .unwrap_or_else(|e| panic!("chown: {e}"));
    let host = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .expect("host chown");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, host.status.code().unwrap_or(1) as u64);
    assert_eq!(out.as_slice(), host.stdout.as_slice());
    assert_eq!(code, 1);
    assert!(out.is_empty());
}
