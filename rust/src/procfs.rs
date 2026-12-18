// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation NEON-accelerated `/proc` parsers and `oom_score_adj` writer for `lmkd`.

use crate::proto::MemoryStat;
use crate::simd::{find_byte, parse_u64_ascii};
use crate::sys;
use std::fs;
use std::io::Write;

/// Parsed fields from `/proc/meminfo` (all values in KiB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub total_kb: i64,
    pub free_kb: i64,
    pub cached_kb: i64,
    pub buffers_kb: i64,
    pub shmem_kb: i64,
    pub swap_total_kb: i64,
    pub swap_free_kb: i64,
    pub slab_reclaimable_kb: i64,
    pub active_file_kb: i64,
    pub inactive_file_kb: i64,
    pub cma_free_kb: i64,
    pub ion_heap_kb: i64,
}

impl MemInfo {
    /// Available file-backed page cache (KiB), matching AOSP `lmkd.cpp`.
    #[inline]
    pub fn file_cache_kb(&self) -> i64 {
        let f = self.active_file_kb + self.inactive_file_kb;
        if f > 0 {
            f
        } else {
            (self.cached_kb + self.buffers_kb - self.shmem_kb).max(0)
        }
    }

    /// Free swap percentage `[0..=100]`, or `100` if no swap is configured.
    #[inline]
    pub fn swap_free_percent(&self) -> i32 {
        if self.swap_total_kb <= 0 {
            return 100;
        }
        ((self.swap_free_kb.saturating_mul(100)) / self.swap_total_kb).clamp(0, 100) as i32
    }

    /// Swap utilization percentage `[0..=100]`.
    #[inline]
    pub fn swap_util_percent(&self) -> i32 {
        100 - self.swap_free_percent()
    }
}

/// Parsed fields from `/proc/vmstat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmStat {
    pub workingset_refault_file: u64,
    pub workingset_refault_anon: u64,
    pub pgscan_kswapd: u64,
    pub pgscan_direct: u64,
    pub pgscan_direct_throttle: u64,
    pub pgsteal_kswapd: u64,
    pub pgsteal_direct: u64,
    pub nr_free_pages: u64,
    pub nr_file_pages: u64,
    pub nr_inactive_file: u64,
    pub nr_active_file: u64,
}

/// Parses `/proc/meminfo` bytes using 16-byte AArch64 NEON newline/colon scans.
pub fn parse_meminfo(buf: &[u8]) -> MemInfo {
    let mut mi = MemInfo::default();
    let mut pos = 0usize;
    let len = buf.len();

    while pos < len {
        let rem = &buf[pos..];
        let line_len = find_byte(rem, b'\n').unwrap_or(rem.len());
        let line = &rem[..line_len];

        if let Some(colon) = find_byte(line, b':') {
            let key = &line[..colon];
            if let Some(val) = parse_u64_ascii(&line[colon + 1..]) {
                let v = val as i64;
                match key {
                    b"MemTotal" => mi.total_kb = v,
                    b"MemFree" => mi.free_kb = v,
                    b"Buffers" => mi.buffers_kb = v,
                    b"Cached" => mi.cached_kb = v,
                    b"Shmem" => mi.shmem_kb = v,
                    b"SwapTotal" => mi.swap_total_kb = v,
                    b"SwapFree" => mi.swap_free_kb = v,
                    b"SReclaimable" => mi.slab_reclaimable_kb = v,
                    b"Active(file)" => mi.active_file_kb = v,
                    b"Inactive(file)" => mi.inactive_file_kb = v,
                    b"CmaFree" => mi.cma_free_kb = v,
                    b"ION_heap" => mi.ion_heap_kb = v,
                    _ => {}
                }
            }
        }
        pos += line_len + 1;
    }
    mi
}

/// Parses `/proc/vmstat` bytes using 16-byte AArch64 NEON newline/space scans.
pub fn parse_vmstat(buf: &[u8]) -> VmStat {
    let mut vs = VmStat::default();
    let mut pos = 0usize;
    let len = buf.len();

    while pos < len {
        let rem = &buf[pos..];
        let line_len = find_byte(rem, b'\n').unwrap_or(rem.len());
        let line = &rem[..line_len];

        if let Some(sp) = find_byte(line, b' ') {
            let key = &line[..sp];
            if let Some(val) = parse_u64_ascii(&line[sp + 1..]) {
                match key {
                    b"workingset_refault_file" | b"workingset_refault" => {
                        vs.workingset_refault_file = val;
                    }
                    b"workingset_refault_anon" => vs.workingset_refault_anon = val,
                    b"pgscan_kswapd" => vs.pgscan_kswapd = val,
                    b"pgscan_direct" => vs.pgscan_direct = val,
                    b"pgscan_direct_throttle" => vs.pgscan_direct_throttle = val,
                    b"pgsteal_kswapd" => vs.pgsteal_kswapd = val,
                    b"pgsteal_direct" => vs.pgsteal_direct = val,
                    b"nr_free_pages" => vs.nr_free_pages = val,
                    b"nr_file_pages" => vs.nr_file_pages = val,
                    b"nr_inactive_file" => vs.nr_inactive_file = val,
                    b"nr_active_file" => vs.nr_active_file = val,
                    _ => {}
                }
            }
        }
        pos += line_len + 1;
    }
    vs
}

/// Reads and parses `/proc/meminfo` into a stack buffer (zero heap alloc).
pub fn read_meminfo() -> Option<MemInfo> {
    let mut buf = [0u8; 4096];
    let n = read_small_file(c"/proc/meminfo".as_ptr(), &mut buf)?;
    Some(parse_meminfo(&buf[..n]))
}

/// Reads and parses `/proc/vmstat` into a stack buffer (zero heap alloc).
pub fn read_vmstat() -> Option<VmStat> {
    let mut buf = [0u8; 8192];
    let n = read_small_file(c"/proc/vmstat".as_ptr(), &mut buf)?;
    Some(parse_vmstat(&buf[..n]))
}

fn read_small_file(path: *const std::ffi::c_char, buf: &mut [u8]) -> Option<usize> {
    let fd = unsafe { sys::open(path, sys::O_RDONLY | sys::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut total = 0usize;
    while total < buf.len() {
        let n = unsafe {
            sys::read(
                fd,
                buf[total..].as_mut_ptr().cast(),
                buf.len() - total,
            )
        };
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    unsafe { sys::close(fd) };
    Some(total)
}

/// Parses `/proc/<pid>/statm` and returns `(rss_pages, shared_pages)`.
pub fn parse_statm(buf: &[u8]) -> Option<(u64, u64)> {
    let sp1 = find_byte(buf, b' ')?;
    let rest1 = &buf[sp1 + 1..];
    let rss = parse_u64_ascii(rest1)?;
    let shared = find_byte(rest1, b' ')
        .and_then(|sp2| parse_u64_ascii(&rest1[sp2 + 1..]))
        .unwrap_or(0);
    Some((rss, shared))
}

/// Returns resident set size of `pid` in KiB via `/proc/<pid>/statm`.
pub fn read_proc_rss_kb(pid: i32) -> Option<i64> {
    let path = format!("/proc/{pid}/statm");
    let data = fs::read(&path).ok()?;
    let (rss_pages, _) = parse_statm(&data)?;
    Some((rss_pages * sys::page_size_kb()) as i64)
}

/// Returns `true` if `pid` belongs to the `top-app` cpuset (preserving QCOM/Yasvara `3d6a0a4`).
pub fn is_top_app_cpuset(pid: i32) -> bool {
    let path = format!("/proc/{pid}/cpuset");
    let Ok(data) = fs::read(&path) else {
        return false;
    };
    data.windows(7).any(|w| w == b"top-app")
}

/// Reads process name from `/proc/<pid>/comm` (fallback to `"unknown"`).
pub fn read_proc_name(pid: i32) -> String {
    let path = format!("/proc/{pid}/comm");
    match fs::read_to_string(&path) {
        Ok(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                "unknown".to_owned()
            } else {
                trimmed.to_owned()
            }
        }
        Err(_) => "unknown".to_owned(),
    }
}

/// Writes `oom_score_adj` to `/proc/<pid>/oom_score_adj`.
pub fn write_oom_score_adj(pid: i32, oomadj: i32) -> bool {
    let path = format!("/proc/{pid}/oom_score_adj");
    let Ok(mut f) = fs::OpenOptions::new().write(true).open(&path) else {
        return false;
    };
    write!(f, "{oomadj}").is_ok()
}

/// Reads `/proc/<pid>/status` and `/proc/<pid>/stat` to populate `MemoryStat` for `LMK_STAT_KILL_OCCURRED`.
pub fn read_proc_memory_stat(pid: i32) -> Option<MemoryStat> {
    let status_bytes = fs::read(format!("/proc/{pid}/status")).ok()?;
    let mut rss_kb: i64 = -1;
    let mut anon_kb: i64 = -1;
    let mut file_kb: i64 = -1;
    let mut swap_kb: i64 = -1;

    let mut pos = 0usize;
    while pos < status_bytes.len() {
        let rem = &status_bytes[pos..];
        let line_len = find_byte(rem, b'\n').unwrap_or(rem.len());
        let line = &rem[..line_len];
        if let Some(colon) = find_byte(line, b':') {
            let key = &line[..colon];
            if let Some(val) = parse_u64_ascii(&line[colon + 1..]) {
                let v = val as i64;
                match key {
                    b"VmRSS" => rss_kb = v,
                    b"RssAnon" => anon_kb = v,
                    b"RssFile" => file_kb = v,
                    b"VmSwap" => swap_kb = v,
                    _ => {}
                }
            }
        }
        pos += line_len + 1;
    }

    let mut pgfault: i64 = -1;
    let mut pgmajfault: i64 = -1;
    let mut start_time_ns: i64 = -1;
    if let Ok(stat_bytes) = fs::read(format!("/proc/{pid}/stat")) {
        if let Some(rparen) = stat_bytes.iter().rposition(|&b| b == b')') {
            let fields: Vec<&[u8]> = stat_bytes[rparen + 2..]
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .collect();
            // After comm (field 2), index 0 is field 3 (state):
            // minflt = field 10 (idx 7), majflt = field 12 (idx 9), starttime = field 22 (idx 19).
            if let Some(f) = fields.get(7).and_then(|s| parse_u64_ascii(s)) {
                pgfault = f as i64;
            }
            if let Some(f) = fields.get(9).and_then(|s| parse_u64_ascii(s)) {
                pgmajfault = f as i64;
            }
            if let Some(ticks) = fields.get(19).and_then(|s| parse_u64_ascii(s)) {
                let hz = sys::clk_tck().max(1);
                start_time_ns = (ticks as i64).saturating_mul(1_000_000_000 / hz);
            }
        }
    }

    Some(MemoryStat {
        pgfault,
        pgmajfault,
        rss_in_bytes: if rss_kb >= 0 { rss_kb * 1024 } else { -1 },
        cache_in_bytes: if file_kb >= 0 { file_kb * 1024 } else { -1 },
        anon_rss_in_bytes: if anon_kb >= 0 { anon_kb * 1024 } else { -1 },
        dmabuf_rss_in_bytes: -1,
        swap_in_bytes: if swap_kb >= 0 { swap_kb * 1024 } else { -1 },
        process_start_time_ns: start_time_ns,
    })
}
