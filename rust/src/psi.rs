// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Linux Pressure Stall Information (`/proc/pressure/memory`) `EPOLLPRI` monitor.

use crate::config::LmkdConfig;
use crate::sys;
use std::ffi::CString;
use std::os::unix::io::RawFd;

/// Memory pressure severity levels matching AOSP `lmkd` PSI triggers.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PsiLevel {
    Low = 0,
    Medium = 1,
    Critical = 2,
}

#[derive(Clone, Copy, Debug)]
pub enum PsiStallType {
    Some,
    Full,
}

impl PsiStallType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Some => "some",
            Self::Full => "full",
        }
    }
}

/// Active PSI monitor file descriptor registered with `epoll` (`EPOLLPRI`).
pub struct PsiMonitor {
    pub level: PsiLevel,
    pub fd: RawFd,
}

impl Drop for PsiMonitor {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                sys::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Opens `/proc/pressure/memory` and writes a PSI trigger (`"<some|full> <stall_us> <window_us>"`).
pub fn register_psi_monitor(
    level: PsiLevel,
    stall_type: PsiStallType,
    stall_ms: u32,
    window_ms: u32,
) -> Option<PsiMonitor> {
    let path = CString::new("/proc/pressure/memory").ok()?;
    let fd = unsafe { sys::open(path.as_ptr(), sys::O_RDWR | sys::O_NONBLOCK | sys::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let stall_us = (stall_ms as u64) * 1000;
    let window_us = (window_ms as u64) * 1000;
    let trigger = format!("{} {} {}\0", stall_type.as_str(), stall_us, window_us);
    let written = unsafe {
        sys::write(
            fd,
            trigger.as_ptr().cast(),
            trigger.len(),
        )
    };
    if written < 0 {
        unsafe { sys::close(fd) };
        return None;
    }
    Some(PsiMonitor { level, fd })
}

/// Registers the standard 3-tier AOSP PSI monitors (`Low`, `Medium`, `Critical`).
pub fn init_psi_monitors(cfg: &LmkdConfig) -> Vec<PsiMonitor> {
    if !cfg.use_psi {
        return Vec::new();
    }
    let mut monitors = Vec::with_capacity(3);
    let window = cfg.psi_window_size_ms.max(500);
    let low_stall = cfg.psi_partial_stall_ms.clamp(10, window);
    let med_stall = (cfg.psi_partial_stall_ms.saturating_mul(2)).clamp(low_stall, window);
    let crit_stall = cfg.psi_complete_stall_ms.clamp(50, window);

    if let Some(m) = register_psi_monitor(PsiLevel::Low, PsiStallType::Some, low_stall, window) {
        monitors.push(m);
    }
    if let Some(m) = register_psi_monitor(PsiLevel::Medium, PsiStallType::Some, med_stall, window) {
        monitors.push(m);
    }
    if let Some(m) =
        register_psi_monitor(PsiLevel::Critical, PsiStallType::Full, crit_stall, window)
    {
        monitors.push(m);
    }
    monitors
}
