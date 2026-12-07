// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のソケット・rtnetlink・ネットワークインターフェース系システムコール。
//!
//! socket/bind/connect/listen/accept・sendto/recvfrom・sendmsg/recvmsg・AF_NETLINK・if_ioctl を扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EAGAIN, EFAULT, EINTR, EOPNOTSUPP, SysCtx, data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Endian, VirtAddr};

impl Linux {
    /// ソケット正準層への ABI 差分。
    pub(super) fn sock_abi(&self) -> crate::sock::SockAbi {
        let ptr = if self.is64 && !self.x32 { 8 } else { 4 };
        crate::sock::SockAbi::generic(ptr, Endian::Le)
    }

    /// AF_UNIX のパス写像器を作る（guest_root・cwd を束縛した
    /// closure。`sock` 正準層へ渡す）。
    pub(super) fn unix_path_map(&self) -> impl Fn(&[u8]) -> Option<Vec<u8>> + use<> {
        crate::sock::unix_path_map(&self.guest_root, &self.cwd)
    }

    /// accept/accept4 の共通処理。`flags` は SOCK_NONBLOCK/CLOEXEC。
    pub(super) fn accept_impl(
        &mut self,
        env: &mut BareEnv,
        cx: &SysCtx,
        flags: u64,
    ) -> Option<TrapOutcome> {
        let abi = self.sock_abi();
        #[cfg(unix)]
        {
            let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
            let r = crate::sock::sys_accept(&mut self.fds.borrow_mut(), &abi, env, a, b, c, flags);
            self.sock_finish(env, r)
        }
        #[cfg(not(unix))]
        {
            let _ = (abi, env, cx, flags);
            Some(TrapOutcome::Unimplemented)
        }
    }

    /// getsockname/getpeername の共通処理。
    pub(super) fn getname_impl(
        &mut self,
        env: &mut BareEnv,
        cx: &SysCtx,
        peer: bool,
    ) -> Option<TrapOutcome> {
        let abi = self.sock_abi();
        #[cfg(unix)]
        {
            let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
            let r = crate::sock::sys_getname(&mut self.fds.borrow_mut(), &abi, env, a, b, c, peer)
                .map(crate::sock::Out::Done);
            self.sock_finish(env, r)
        }
        #[cfg(not(unix))]
        {
            let _ = (abi, env, cx, peer);
            Some(TrapOutcome::Unimplemented)
        }
    }

    /// ソケット正準層の戻りをゲスト状態へ写す。
    pub(super) fn sock_finish(
        &mut self,
        env: &mut BareEnv,
        r: Result<crate::sock::Out, u32>,
    ) -> Option<TrapOutcome> {
        self.sock_finish_interruptible(env, r, true)
    }

    /// ソケット・待ち合わせ正準層の戻りをゲスト状態へ写す。
    /// 新たに待つ前に配送可能シグナルがあれば、SA_RESTART の有無に
    /// 従って restart/EINTR のどちらかの中断コンテキストを作る。
    pub(super) fn sock_finish_interruptible(
        &mut self,
        env: &mut BareEnv,
        r: Result<crate::sock::Out, u32>,
        restartable: bool,
    ) -> Option<TrapOutcome> {
        match r {
            Ok(crate::sock::Out::Done(v)) => {
                self.fd_wait = None;
                set64(env, Gpr(0), v);
                self.advance_past_syscall(env);
                Some(TrapOutcome::Handled)
            }
            Ok(crate::sock::Out::Wait(w)) => {
                let id = self.ensure_self();
                self.fd_wait = None;
                self.fd_wait_prev = None;
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .unblock(polyisa_kernel::ThreadId(id.0));
                if self.interrupt_blocked_syscall(env, self.errno_value(EINTR), restartable) {
                    return Some(TrapOutcome::Handled);
                }
                let kind = self.wait_kind(&w);
                self.fd_wait = Some(w);
                self.queue
                    .0
                    .borrow_mut()
                    .meta
                    .block(polyisa_kernel::ThreadId(id.0), kind);
                Some(TrapOutcome::Blocked)
            }
            Err(e) => {
                self.fd_wait = None;
                self.set_errno(env, e);
                self.advance_past_syscall(env);
                Some(TrapOutcome::Handled)
            }
        }
    }
}

pub(super) fn sys_socket(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 正準層は os-linux::sock。引数は rbx/rcx/rdx（i386 は socketcall 経由）。
    let abi = sys.sock_abi();
    let r = crate::sock::sys_socket(
        &mut sys.fds.borrow_mut(),
        &abi,
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
    )
    .map(crate::sock::Out::Done);
    sys.sock_finish(env, r)
}

pub(super) fn sys_socketpair(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b, c, d) = (
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
        get64(env, cx.r_d),
    );
    let r = crate::sock::sys_socketpair(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d)
        .map(crate::sock::Out::Done);
    sys.sock_finish(env, r)
}

pub(super) fn sys_bind(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    #[cfg(unix)]
    {
        let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
        let r = crate::sock::sys_bind(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, &map)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, map, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

pub(super) fn sys_connect(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    #[cfg(unix)]
    {
        let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
        let r = crate::sock::sys_connect(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, &map);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, map, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

pub(super) fn sys_listen(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    #[cfg(unix)]
    {
        let (a, b) = (get64(env, cx.r_a), get64(env, cx.r_b));
        let r = crate::sock::sys_listen(&mut sys.fds.borrow_mut(), &abi, a, b)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

pub(super) fn sys_accept(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys.accept_impl(env, cx, 0)
}

pub(super) fn sys_accept4(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_d);
    sys.accept_impl(env, cx, flags)
}

pub(super) fn sys_getpeername(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    sys.getname_impl(env, cx, true)
}

pub(super) fn sys_shutdown(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let r = crate::sock::sys_shutdown(&mut sys.fds.borrow_mut(), &abi, a, b)
        .map(crate::sock::Out::Done);
    sys.sock_finish(env, r)
}

pub(super) fn sys_setsockopt(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    #[cfg(unix)]
    {
        let (a, b, c, d, e) = (
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c),
            get64(env, cx.r_d),
            get64(env, cx.r_e),
        );
        let r = crate::sock::sys_setsockopt(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

pub(super) fn sys_getsockopt(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    #[cfg(unix)]
    {
        let (a, b, c, d, e) = (
            get64(env, cx.r_a),
            get64(env, cx.r_b),
            get64(env, cx.r_c),
            get64(env, cx.r_d),
            get64(env, cx.r_e),
        );
        let r = crate::sock::sys_getsockopt(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e)
            .map(crate::sock::Out::Done);
        sys.sock_finish(env, r)
    }
    #[cfg(not(unix))]
    {
        let _ = (abi, env, cx);
        Some(TrapOutcome::Unimplemented)
    }
}

pub(super) fn sys_sendto(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    let (a, b, c, d, e, f) = (
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
        get64(env, cx.r_d),
        get64(env, cx.r_e),
        get64(env, cx.r_f),
    );
    // netlink: sendto は生の nlmsg 列をそのまま解釈する
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let mut data = vec![0u8; c.min(65536) as usize];
        if c > 0 && !crate::sock::rd(env, b, &mut data) {
            return sys.sock_finish(env, Err(EFAULT));
        }
        nl_process(sys, &nl, &data);
        return sys.sock_finish(env, Ok(crate::sock::Out::Done(c)));
    }
    let r = crate::sock::sys_sendto(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e, f, &map);
    sys.sock_finish(env, r)
}

pub(super) fn sys_recvfrom(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b, c, d, e, f) = (
        get64(env, cx.r_a),
        get64(env, cx.r_b),
        get64(env, cx.r_c),
        get64(env, cx.r_d),
        get64(env, cx.r_e),
        get64(env, cx.r_f),
    );
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let r = nl_recvfrom(sys, env, nl, a as u32, b, c, d, e, f);
        return sys.sock_finish(env, r);
    }
    let r = crate::sock::sys_recvfrom(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, d, e, f);
    sys.sock_finish(env, r)
}

/// netlink の recvfrom。rx から 1 メッセージ取り出してバッファへ
/// 写し、出所アドレス（カーネル: pid=0）を書く。
#[allow(clippy::too_many_arguments)]
pub(super) fn nl_recvfrom(
    sys: &mut Linux,
    env: &mut BareEnv,
    nl: std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    fd: u32,
    buf: u64,
    buflen: u64,
    flags: u64,
    src: u64,
    addrlen: u64,
) -> Result<crate::sock::Out, u32> {
    let b = match nl.borrow_mut().recv() {
        Some(b) => b,
        None => {
            let dontwait = flags & 0x40 != 0;
            if dontwait || nl.borrow().nonblock {
                return Err(EAGAIN);
            }
            return Ok(crate::sock::Out::Wait(crate::sock::Wait {
                fds: vec![(fd, crate::sock::WANT_READ)],
                deadline: None,
            }));
        }
    };
    let n = (buflen as usize).min(b.len());
    if n > 0 && !crate::sock::wr(env, buf, &b[..n]) {
        return Err(EFAULT);
    }
    if src != 0 {
        let mut sa = [0u8; 12];
        sa[0..2].copy_from_slice(&16u16.to_le_bytes());
        if !crate::sock::wr(env, src, &sa) {
            return Err(EFAULT);
        }
        if addrlen != 0 && !crate::sock::wr_u(env, Endian::Le, addrlen, 12, 4) {
            return Err(EFAULT);
        }
    }
    let _ = sys;
    Ok(crate::sock::Out::Done(n as u64))
}

// ---- rtnetlink（AF_NETLINK のプロトコル本体）----
// 器はカーネル内の NetlinkSock。要求の解釈と応答の生成はここで行い、
// 応答は rx キューに積む。ホストの netlink には素通ししない（仮想
// NetIf と整合させるため）。

/// nlmsghdr の先頭を書く。返りはヘッダ込みのメッセージ長（アライン前）。
pub(super) fn nlmsg_put(
    buf: &mut Vec<u8>,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    payload: &[u8],
) -> usize {
    let len = 16 + payload.len();
    buf.extend_from_slice(&(len as u32).to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&pid.to_le_bytes());
    buf.extend_from_slice(payload);
    len
}

/// 4 バイトアラインのパディング。
pub(super) fn nl_align(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// rtattr を書く（len u16, type u16, payload, 4 アライン）。
pub(super) fn rtattr_put(buf: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(payload);
    nl_align(buf);
}

/// RTM_GETLINK の dump。各インターフェースにつき RTM_NEWLINK(16) を
/// 一つずつ、最後に NLMSG_DONE(3) を積む。
pub(super) fn nl_dump_links(
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    ifs: &[NetIf],
    seq: u32,
    req_pid: u32,
) {
    let mut out = Vec::new();
    for iface in ifs {
        let mut payload = Vec::new();
        // ifinfomsg: family(1) pad(1) type(2) index(4) flags(4) change(4)
        payload.push(0); // AF_UNSPEC
        payload.push(0);
        let arphrd: u16 = if iface.index == 1 { 772 } else { 1 }; // LOOPBACK / ETHER
        payload.extend_from_slice(&arphrd.to_le_bytes());
        payload.extend_from_slice(&iface.index.to_le_bytes());
        payload.extend_from_slice(&iface.flags.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes()); // change
        // IFLA_IFNAME=3（NUL 終端）
        let name_end = iface.name.iter().position(|&c| c == 0).unwrap_or(16);
        let mut name = iface.name[..name_end].to_vec();
        name.push(0);
        rtattr_put(&mut payload, 3, &name);
        // IFLA_MTU=4
        rtattr_put(&mut payload, 4, &iface.mtu.to_le_bytes());
        // IFLA_ADDRESS=11（MAC）
        rtattr_put(&mut payload, 11, &iface.mac);
        // NLM_F_MULTI=2
        nlmsg_put(&mut out, 16, 2, seq, req_pid, &payload);
        nl_align(&mut out);
    }
    // NLMSG_DONE
    nlmsg_put(&mut out, 3, 2, seq, req_pid, &[]);
    nl.borrow_mut().push_rx(out);
}

/// RTM_GETADDR の dump。各インターフェースの IPv4 アドレスを
/// RTM_NEWADDR(20) で返し、NLMSG_DONE で終える。
pub(super) fn nl_dump_addrs(
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    ifs: &[NetIf],
    seq: u32,
    req_pid: u32,
) {
    let mut out = Vec::new();
    for iface in ifs {
        if iface.addr == 0 {
            continue;
        }
        let mut payload = Vec::new();
        // ifaddrmsg: family(1) prefixlen(1) flags(1) scope(1) index(4)
        payload.push(2); // AF_INET
        // prefixlen は netmask から数える
        let prefix = iface.netmask.count_ones() as u8;
        payload.push(prefix);
        payload.push(0); // flags
        // scope: loopback は RT_SCOPE_HOST(254)、他は RT_SCOPE_UNIVERSE(0)
        payload.push(if iface.index == 1 { 254 } else { 0 });
        payload.extend_from_slice(&iface.index.to_le_bytes());
        // IFA_ADDRESS=1 / IFA_LOCAL=2（loopback は同値）
        rtattr_put(&mut payload, 1, &iface.addr.to_be_bytes());
        rtattr_put(&mut payload, 2, &iface.addr.to_be_bytes());
        // IFA_LABEL=3
        let name_end = iface.name.iter().position(|&c| c == 0).unwrap_or(16);
        let mut name = iface.name[..name_end].to_vec();
        name.push(0);
        rtattr_put(&mut payload, 3, &name);
        nlmsg_put(&mut out, 20, 2, seq, req_pid, &payload);
        nl_align(&mut out);
    }
    nlmsg_put(&mut out, 3, 2, seq, req_pid, &[]);
    nl.borrow_mut().push_rx(out);
}

/// NLMSG_ERROR(2) の応答。error は負の errno（0 なら ack）。
pub(super) fn nl_error(
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    seq: u32,
    req_pid: u32,
    err: i32,
) {
    let mut out = Vec::new();
    // nlmsgerr: error(4) + 元メッセージのヘッダ（近似でゼロ）
    let mut payload = Vec::new();
    payload.extend_from_slice(&err.to_le_bytes());
    payload.extend_from_slice(&[0u8; 16]);
    nlmsg_put(&mut out, 2, 0, seq, req_pid, &payload);
    nl.borrow_mut().push_rx(out);
}

/// netlink ソケットへの sendmsg。要求列を解釈して応答を rx に積む。
/// 返り値は sock_finish に渡す形。
pub(super) fn nl_sendmsg(
    sys: &mut Linux,
    env: &mut BareEnv,
    nl: std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    msg: u64,
) -> Result<crate::sock::Out, u32> {
    let p = 8u64;
    let iov = crate::sock::rd_u(env, Endian::Le, msg + p * 2, 8).ok_or(EFAULT)?;
    let iovlen = crate::sock::rd_u(env, Endian::Le, msg + p * 3, 8).ok_or(EFAULT)?;
    // iov を辿って要求バイト列を連結する
    let mut data = Vec::new();
    for i in 0..iovlen.min(64) {
        let ent = iov + i * 16;
        let base = crate::sock::rd_u(env, Endian::Le, ent, 8).ok_or(EFAULT)?;
        let len = crate::sock::rd_u(env, Endian::Le, ent + 8, 8).ok_or(EFAULT)?;
        if len > 0 {
            let mut b = vec![0u8; len.min(65536) as usize];
            if !crate::sock::rd(env, base, &mut b) {
                return Err(EFAULT);
            }
            data.extend_from_slice(&b);
        }
    }
    let total = data.len() as u64;
    nl_process(sys, &nl, &data);
    Ok(crate::sock::Out::Done(total))
}

/// netlink 要求バイト列（nlmsg の連結）を解釈して応答を rx に積む。
pub(super) fn nl_process(
    sys: &mut Linux,
    nl: &std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    data: &[u8],
) {
    if sys.netifs.borrow().is_none() {
        *sys.netifs.borrow_mut() = Some(vec![NetIf::lo()]);
    }
    let ifs = sys.netifs.borrow().clone().unwrap_or_default();
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        let ty = u16::from_le_bytes([data[off + 4], data[off + 5]]);
        let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
        let pid = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
        if len < 16 {
            break;
        }
        match ty {
            18 => nl_dump_links(nl, &ifs, seq, pid), // RTM_GETLINK
            22 => nl_dump_addrs(nl, &ifs, seq, pid), // RTM_GETADDR
            20 | 16 => {}                            // NEWLINK/NEWADDR の通知は無視
            _ => nl_error(nl, seq, pid, -(EOPNOTSUPP as i32)),
        }
        off += (len + 3) & !3;
    }
}

/// netlink ソケットからの recvmsg。rx から 1 メッセージ取り出して
/// iov へ散らし、出所（カーネル: pid=0）を msg_name へ書く。
pub(super) fn nl_recvmsg(
    _sys: &mut Linux,
    env: &mut BareEnv,
    nl: std::rc::Rc<std::cell::RefCell<polyisa_kernel::fd::NetlinkSock>>,
    fd: u32,
    msg: u64,
    flags: u64,
) -> Result<crate::sock::Out, u32> {
    let p = 8u64;
    let name = crate::sock::rd_u(env, Endian::Le, msg, 8).ok_or(EFAULT)?;
    let iov = crate::sock::rd_u(env, Endian::Le, msg + p * 2, 8).ok_or(EFAULT)?;
    let iovlen = crate::sock::rd_u(env, Endian::Le, msg + p * 3, 8).ok_or(EFAULT)?;
    let b = match nl.borrow_mut().recv() {
        Some(b) => b,
        None => {
            let dontwait = flags & 0x40 != 0; // MSG_DONTWAIT
            if dontwait || nl.borrow().nonblock {
                return Err(EAGAIN);
            }
            return Ok(crate::sock::Out::Wait(crate::sock::Wait {
                fds: vec![(fd, crate::sock::WANT_READ)],
                deadline: None,
            }));
        }
    };
    // iov へ散らす
    let mut off = 0usize;
    for i in 0..iovlen.min(64) {
        if off >= b.len() {
            break;
        }
        let ent = iov + i * 16;
        let base = crate::sock::rd_u(env, Endian::Le, ent, 8).ok_or(EFAULT)?;
        let len = crate::sock::rd_u(env, Endian::Le, ent + 8, 8).ok_or(EFAULT)? as usize;
        let take = len.min(b.len() - off);
        if take > 0 && !crate::sock::wr(env, base, &b[off..off + take]) {
            return Err(EFAULT);
        }
        off += take;
    }
    // msg_name に sockaddr_nl（family=16, pid=0=カーネル, groups=0）
    if name != 0 {
        let mut sa = [0u8; 12];
        sa[0..2].copy_from_slice(&16u16.to_le_bytes());
        if !crate::sock::wr(env, name, &sa) {
            return Err(EFAULT);
        }
        // namelen を書き戻す
        if !crate::sock::wr_u(env, Endian::Le, msg + p, 12, 4) {
            return Err(EFAULT);
        }
    }
    // msg_flags を 0 に
    let _ = crate::sock::wr_u(env, Endian::Le, msg + p * 6, 0, 4);
    Ok(crate::sock::Out::Done(b.len() as u64))
}

pub(super) fn sys_sendmsg(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
    // netlink はプロトコル処理をここで行う
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let r = nl_sendmsg(sys, env, nl, b);
        return sys.sock_finish(env, r);
    }
    let r = crate::sock::sys_sendmsg(&mut sys.fds.borrow_mut(), &abi, env, a, b, c, &map);
    sys.sock_finish(env, r)
}

pub(super) fn sys_recvmsg(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let (a, b, c) = (get64(env, cx.r_a), get64(env, cx.r_b), get64(env, cx.r_c));
    let nl = sys.fds.borrow().netlink_of(a as u32);
    if let Some(nl) = nl {
        let r = nl_recvmsg(sys, env, nl, a as u32, b, c);
        return sys.sock_finish(env, r);
    }
    let r = crate::sock::sys_recvmsg(&mut sys.fds.borrow_mut(), &abi, env, a, b, c);
    sys.sock_finish(env, r)
}

pub(super) fn sys_getsockname(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    sys.getname_impl(env, cx, false)
}

/// i386 系の socketcall(call, args)。副番号は sock::call。
pub(super) fn sys_socketcall(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let abi = sys.sock_abi();
    let map = sys.unix_path_map();
    let (a, b) = (get64(env, cx.r_a), get64(env, cx.r_b));
    let r = crate::sock::sys_socketcall(&mut sys.fds.borrow_mut(), &abi, env, a, b, &map);
    sys.sock_finish(env, r)
}

/// `struct ifreq` の ioctl。name は先頭 16B、値は +16、struct は 40B。
/// 仮想インターフェース表への照会・変更を行う。対象外の要求は None で
/// 呼び出し側の既定（ENOTTY）に落とす。
pub(super) fn sys_if_ioctl(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    req: u32,
) -> Option<TrapOutcome> {
    // 最初の利用で lo だけの初期状態にする（rename で lo が消えるのは
    // 正当なので、空と未初期化を区別する必要がある）。
    if sys.netifs.borrow().is_none() {
        *sys.netifs.borrow_mut() = Some(vec![NetIf::lo()]);
    }
    const SIOCGIFNAME: u32 = 0x8910;
    const SIOCGIFCONF: u32 = 0x8912;
    const SIOCGIFFLAGS: u32 = 0x8913;
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFADDR: u32 = 0x8915;
    const SIOCGIFNETMASK: u32 = 0x891b;
    const SIOCGIFMTU: u32 = 0x8921;
    const SIOCSIFMTU: u32 = 0x8922;
    const SIOCSIFNAME: u32 = 0x8923;
    const SIOCSIFHWADDR: u32 = 0x8924;
    const SIOCGIFHWADDR: u32 = 0x8927;
    const SIOCGIFINDEX: u32 = 0x8933;
    let ifreq = get64(env, cx.r_c);
    let rd = |env: &BareEnv, at: u64, buf: &mut [u8]| -> bool {
        env.backend
            .mem
            .read(VirtAddr(at), buf, data_access())
            .is_ok()
    };
    let wr = |env: &mut BareEnv, at: u64, buf: &[u8]| -> bool {
        env.backend.mem.write(VirtAddr(at), buf).is_ok()
    };
    let efault = |env: &mut BareEnv| -> TrapOutcome {
        set64(env, Gpr(0), cx.neg(EFAULT));
        TrapOutcome::Handled
    };
    let enodev = |env: &mut BareEnv| -> TrapOutcome {
        // ENODEV (19)。
        set64(env, Gpr(0), cx.neg(19));
        TrapOutcome::Handled
    };
    let read_name = |env: &BareEnv| -> [u8; 16] {
        let mut name = [0u8; 16];
        let _ = rd(env, ifreq, &mut name);
        name
    };
    let find = |ifs: &Vec<NetIf>, name: &[u8; 16]| -> Option<usize> {
        ifs.iter().position(|i| {
            let len = i.name.iter().position(|&b| b == 0).unwrap_or(16);
            let qlen = name.iter().position(|&b| b == 0).unwrap_or(16);
            i.name[..len] == name[..qlen] && len == qlen
        })
    };
    // SIOCGIFCONF は構造が違う（ifconf: len, ptr）。
    if req == SIOCGIFCONF {
        let mut head = [0u8; 16];
        if !rd(env, ifreq, &mut head) {
            return Some(efault(env));
        }
        let cap = u64::from_le_bytes(head[..8].try_into().unwrap()) as usize;
        let bufp = u64::from_le_bytes(head[8..].try_into().unwrap());
        let b = sys.netifs.borrow();
        let ifs = b.as_ref().unwrap();
        if bufp == 0 {
            // 長さの照会だけ。
            let need = (ifs.len() * 40) as u64;
            if !wr(env, ifreq, &need.to_le_bytes()) {
                return Some(efault(env));
            }
            set64(env, Gpr(0), 0);
            return Some(TrapOutcome::Handled);
        }
        let mut used = 0usize;
        for (n, it) in ifs.iter().enumerate() {
            let at = bufp + (n * 40) as u64;
            if (n + 1) * 40 > cap {
                break;
            }
            if !wr(env, at, &it.name) {
                return Some(efault(env));
            }
            // sockaddr: family(2)=AF_INET + port(2) + addr(4)。
            let mut sa = [0u8; 16];
            sa[..2].copy_from_slice(&2u16.to_le_bytes());
            sa[4..8].copy_from_slice(&it.addr.to_be_bytes());
            if !wr(env, at + 16, &sa) {
                return Some(efault(env));
            }
            used += 40;
        }
        if !wr(env, ifreq, &(used as u64).to_le_bytes()) {
            return Some(efault(env));
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if !matches!(
        req,
        SIOCGIFNAME
            | SIOCGIFFLAGS
            | SIOCSIFFLAGS
            | SIOCGIFADDR
            | SIOCGIFNETMASK
            | SIOCGIFMTU
            | SIOCSIFMTU
            | SIOCSIFNAME
            | SIOCSIFHWADDR
            | SIOCGIFHWADDR
            | SIOCGIFINDEX
    ) {
        return None;
    }
    // SIOCGIFNAME は index 引き。
    if req == SIOCGIFNAME {
        let mut b = [0u8; 4];
        if !rd(env, ifreq + 16, &mut b) {
            return Some(efault(env));
        }
        let idx = u32::from_le_bytes(b);
        let name = {
            let bb = sys.netifs.borrow();
            let ifs = bb.as_ref().unwrap();
            let Some(it) = ifs.iter().find(|i| i.index == idx) else {
                return Some(enodev(env));
            };
            it.name
        };
        if !wr(env, ifreq, &name) {
            return Some(efault(env));
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let name = read_name(env);
    let pos = {
        let bb = sys.netifs.borrow();
        find(bb.as_ref().unwrap(), &name)
    };
    let Some(pos) = pos else {
        return Some(enodev(env));
    };
    match req {
        SIOCGIFINDEX => {
            let idx = sys.netifs.borrow().as_ref().unwrap()[pos].index;
            if !wr(env, ifreq + 16, &idx.to_le_bytes()) {
                return Some(efault(env));
            }
        }
        SIOCGIFFLAGS => {
            let fl = sys.netifs.borrow().as_ref().unwrap()[pos].flags;
            if !wr(env, ifreq + 16, &(fl as u16).to_le_bytes()) {
                return Some(efault(env));
            }
        }
        SIOCSIFFLAGS => {
            let mut b = [0u8; 2];
            if !rd(env, ifreq + 16, &mut b) {
                return Some(efault(env));
            }
            let cur = sys.netifs.borrow().as_ref().unwrap()[pos].flags;
            sys.netifs.borrow_mut().as_mut().unwrap()[pos].flags =
                (cur & 0xffff_0000) | u32::from(u16::from_le_bytes(b));
        }
        SIOCGIFADDR | SIOCGIFNETMASK => {
            let it = sys.netifs.borrow().as_ref().unwrap()[pos].clone();
            let v = if req == SIOCGIFADDR {
                it.addr
            } else {
                it.netmask
            };
            let mut sa = [0u8; 16];
            sa[..2].copy_from_slice(&2u16.to_le_bytes());
            sa[4..8].copy_from_slice(&v.to_be_bytes());
            if !wr(env, ifreq + 16, &sa) {
                return Some(efault(env));
            }
        }
        SIOCGIFMTU => {
            let mtu = sys.netifs.borrow().as_ref().unwrap()[pos].mtu;
            if !wr(env, ifreq + 16, &mtu.to_le_bytes()) {
                return Some(efault(env));
            }
        }
        SIOCSIFMTU => {
            let mut b = [0u8; 4];
            if !rd(env, ifreq + 16, &mut b) {
                return Some(efault(env));
            }
            sys.netifs.borrow_mut().as_mut().unwrap()[pos].mtu = u32::from_le_bytes(b);
        }
        SIOCGIFHWADDR => {
            let it = sys.netifs.borrow().as_ref().unwrap()[pos].clone();
            let mut sa = [0u8; 16];
            // ARPHRD_LOOPBACK(772) を family に、MAC は +2。
            sa[..2].copy_from_slice(&772u16.to_le_bytes());
            sa[2..8].copy_from_slice(&it.mac);
            if !wr(env, ifreq + 16, &sa) {
                return Some(efault(env));
            }
        }
        SIOCSIFHWADDR => {
            let mut b = [0u8; 8];
            if !rd(env, ifreq + 16, &mut b) {
                return Some(efault(env));
            }
            sys.netifs.borrow_mut().as_mut().unwrap()[pos]
                .mac
                .copy_from_slice(&b[2..8]);
        }
        SIOCSIFNAME => {
            let mut newname = [0u8; 16];
            if !rd(env, ifreq + 16, &mut newname) {
                return Some(efault(env));
            }
            // 仮想デバイスの改名。VM 内の root として成功する。
            // 使用中チェックは不要なため up/down の制約は入れない。
            sys.netifs.borrow_mut().as_mut().unwrap()[pos].name = newname;
        }
        _ => return None,
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
