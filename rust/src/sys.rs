// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency POSIX/Linux/Android syscall wrappers for `lmkd`.

#![allow(dead_code, non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
#[cfg(target_os = "android")]
use std::ffi::{CStr, CString};
use std::mem;
use std::os::unix::io::RawFd;
use std::ptr;

pub const AF_UNIX: c_int = 1;
pub const SOCK_SEQPACKET: c_int = 5;
pub const SOCK_CLOEXEC: c_int = 0o2000000;
pub const SOCK_NONBLOCK: c_int = 0o0004000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_PEERCRED: c_int = 17;
pub const MSG_NOSIGNAL: c_int = 0x4000;

pub const EPOLL_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLPRI: u32 = 0x002;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;

pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;

pub const SIGKILL: c_int = 9;
pub const PRIO_PROCESS: c_int = 0;
pub const PR_SET_NAME: c_int = 15;
pub const CLOCK_MONOTONIC: c_int = 1;

pub const MCL_CURRENT: c_int = 1;
pub const MCL_FUTURE: c_int = 2;
pub const MCL_ONFAULT: c_int = 4;

pub const _SC_CLK_TCK: c_int = 2;
pub const _SC_PAGESIZE: c_int = 30;

pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;

// Linux syscall numbers (identical on aarch64 and x86_64 for modern pidfd/mrelease syscalls).
pub const SYS_PIDFD_SEND_SIGNAL: c_long = 424;
pub const SYS_PIDFD_OPEN: c_long = 434;
pub const SYS_PROCESS_MRELEASE: c_long = 448;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[cfg(not(target_arch = "x86_64"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

extern "C" {
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn listen(fd: c_int, backlog: c_int) -> c_int;
    pub fn accept4(fd: c_int, addr: *mut c_void, len: *mut u32, flags: c_int) -> c_int;
    pub fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    pub fn close(fd: c_int) -> c_int;
    pub fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    pub fn epoll_create1(flags: c_int) -> c_int;
    pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    pub fn epoll_wait(
        epfd: c_int,
        events: *mut EpollEvent,
        maxevents: c_int,
        timeout: c_int,
    ) -> c_int;
    pub fn kill(pid: i32, sig: c_int) -> c_int;
    pub fn setpriority(which: c_int, who: c_uint, prio: c_int) -> c_int;
    pub fn mlockall(flags: c_int) -> c_int;
    pub fn prctl(
        option: c_int,
        arg2: c_ulong,
        arg3: c_ulong,
        arg4: c_ulong,
        arg5: c_ulong,
    ) -> c_int;
    pub fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    pub fn sysconf(name: c_int) -> c_long;
    pub fn syscall(num: c_long, ...) -> c_long;
    #[cfg(target_os = "android")]
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;
}

#[inline]
pub fn last_errno() -> c_int {
    #[cfg(target_os = "android")]
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *__errno_location()
    }
}

#[inline]
pub fn monotonic_ms() -> u64 {
    let mut ts = Timespec::default();
    unsafe {
        clock_gettime(CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

#[inline]
pub fn page_size_kb() -> u64 {
    let ps = unsafe { sysconf(_SC_PAGESIZE) };
    if ps > 0 { (ps as u64) / 1024 } else { 4 }
}

#[inline]
pub fn clk_tck() -> i64 {
    let t = unsafe { sysconf(_SC_CLK_TCK) };
    if t > 0 { t as i64 } else { 100 }
}

pub fn set_thread_name(name: &str) {
    let mut buf = [0u8; 16];
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    buf[..n].copy_from_slice(&bytes[..n]);
    unsafe {
        prctl(PR_SET_NAME, buf.as_ptr() as c_ulong, 0, 0, 0);
    }
}

pub fn get_control_socket(name: &str) -> Option<RawFd> {
    let key = format!("ANDROID_SOCKET_{name}");
    std::env::var(&key).ok()?.parse::<RawFd>().ok()
}

pub fn get_property(name: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        let c_name = CString::new(name).ok()?;
        let mut buf = [0u8; 92];
        let len = unsafe { __system_property_get(c_name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
        if len > 0 {
            let s = CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
            return Some(s.to_owned());
        }
        None
    }
    #[cfg(not(target_os = "android"))]
    {
        let env_key = format!("LMKD_PROP_{}", name.replace('.', "_"));
        std::env::var(env_key).ok()
    }
}

pub fn get_bool_property(name: &str, default: bool) -> bool {
    match get_property(name).as_deref() {
        Some("1" | "y" | "yes" | "on" | "true") => true,
        Some("0" | "n" | "no" | "off" | "false") => false,
        _ => default,
    }
}

pub fn get_i32_property(name: &str, default: i32) -> i32 {
    get_property(name)
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(default)
}

pub fn get_peer_cred(fd: RawFd) -> Option<UCred> {
    let mut cred = UCred::default();
    let mut len = mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 { Some(cred) } else { None }
}

pub fn connect_unix_seqpacket(path: &str) -> Option<RawFd> {
    let fd = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        unsafe { close(fd) };
        return None;
    }
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    let addr_len = (mem::size_of::<u16>() + bytes.len() + 1) as u32;
    let rc = unsafe { connect(fd, (&addr as *const SockAddrUn).cast::<c_void>(), addr_len) };
    if rc < 0 {
        unsafe { close(fd) };
        return None;
    }
    Some(fd)
}

#[inline]
pub fn pidfd_open(pid: i32, flags: u32) -> RawFd {
    unsafe { syscall(SYS_PIDFD_OPEN, pid as c_long, flags as c_long) as RawFd }
}

#[inline]
pub fn pidfd_send_signal(pidfd: RawFd, sig: c_int) -> c_int {
    unsafe {
        syscall(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd as c_long,
            sig as c_long,
            ptr::null::<c_void>(),
            0 as c_long,
        ) as c_int
    }
}

#[inline]
pub fn process_mrelease(pidfd: RawFd, flags: u32) -> c_int {
    unsafe { syscall(SYS_PROCESS_MRELEASE, pidfd as c_long, flags as c_long) as c_int }
}
