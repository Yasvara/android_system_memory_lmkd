// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Exact AOSP `lmkd` binary socket protocol (`include/lmkd.h` & `statslog.h`).
//!
//! 100% wire-compatible with `ActivityManagerService` (`LmkdConnection.java` and
//! `LmkdStatsReporter.java`) and `liblmkd_utils`.

pub const MAX_TARGETS: usize = 6;
pub const MAX_PROCS_PRIO_RECORD_COUNT: usize = 3;
pub const LMK_PROCPRIO_FIELD_COUNT: usize = 5;
pub const CTRL_PACKET_MAX_WORDS: usize = 16;
pub const CTRL_PACKET_MAX_SIZE: usize = CTRL_PACKET_MAX_WORDS * 4;
pub const LMKD_REPLY_MAX_SIZE: usize = 234;
pub const MAX_TASKNAME_LEN: usize = 128;

pub const OOM_SCORE_ADJ_MIN: i32 = -1000;
pub const OOM_SCORE_ADJ_MAX: i32 = 1000;

/// Supported `lmkd` command IDs (`enum lmk_cmd`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LmkCmd {
    Target = 0,
    ProcPrio = 1,
    ProcRemove = 2,
    ProcPurge = 3,
    GetKillCnt = 4,
    Subscribe = 5,
    ProcKill = 6,
    UpdateProps = 7,
    StatKillOccurred = 8,
    StartMonitoring = 9,
    BootCompleted = 10,
    ProcsPrio = 11,
}

impl LmkCmd {
    #[inline]
    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Target),
            1 => Some(Self::ProcPrio),
            2 => Some(Self::ProcRemove),
            3 => Some(Self::ProcPurge),
            4 => Some(Self::GetKillCnt),
            5 => Some(Self::Subscribe),
            6 => Some(Self::ProcKill),
            7 => Some(Self::UpdateProps),
            8 => Some(Self::StatKillOccurred),
            9 => Some(Self::StartMonitoring),
            10 => Some(Self::BootCompleted),
            11 => Some(Self::ProcsPrio),
            _ => None,
        }
    }
}

/// Process type tag (preserving QCOM/Yasvara `3d6a0a4` `PROC_TYPE_HOME`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcType {
    App = 0,
    Service = 1,
    Home = 2,
}

impl ProcType {
    #[inline]
    pub const fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Service,
            2 => Self::Home,
            _ => Self::App,
        }
    }
}

/// Asynchronous notification subscriptions (`enum async_event_type`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsyncEventType {
    Kill = 0,
    Stat = 1,
}

impl AsyncEventType {
    #[inline]
    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Kill),
            1 => Some(Self::Stat),
            _ => None,
        }
    }
}

/// LMKD kill reason codes (`enum kill_reasons`, matching `LmkdStatsReporter.java`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillReason {
    None = -1,
    PressureAfterKill = 0,
    NotResponding = 1,
    LowSwapAndThrashing = 2,
    LowMemAndSwap = 3,
    LowMemAndThrashing = 4,
    DirectReclAndThrashing = 5,
    LowMemAndSwapUtil = 6,
    LowFilecacheAfterThrashing = 7,
    LowMem = 8,
    DirectReclStuck = 9,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmkTarget {
    pub minfree_pages: i32,
    pub oom_adj_score: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmkProcPrio {
    pub pid: i32,
    pub uid: u32,
    pub oomadj: i32,
    pub ptype: ProcType,
    pub for_lmkd_only: bool,
}

/// Decoded client command from `/dev/socket/lmkd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedCommand {
    Target(Vec<LmkTarget>),
    ProcPrio(LmkProcPrio),
    ProcsPrio(Vec<LmkProcPrio>),
    ProcRemove(i32),
    ProcPurge,
    GetKillCnt { min_oomadj: i32, max_oomadj: i32 },
    Subscribe(AsyncEventType),
    UpdateProps,
    StartMonitoring,
    BootCompleted,
}

#[inline]
fn read_be_i32(buf: &[u8], word_idx: usize) -> Option<i32> {
    let off = word_idx * 4;
    if off + 4 > buf.len() {
        return None;
    }
    Some(i32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Decodes a raw big-endian `LMKD_CTRL_PACKET` received on `/dev/socket/lmkd`.
pub fn decode_packet(buf: &[u8]) -> Option<DecodedCommand> {
    if buf.len() < 4 || (buf.len() % 4) != 0 {
        return None;
    }
    let word_count = buf.len() / 4;
    let field_count = word_count - 1;
    let cmd = LmkCmd::from_i32(read_be_i32(buf, 0)?)?;

    match cmd {
        LmkCmd::Target => {
            if (field_count % 2) != 0 || field_count / 2 > MAX_TARGETS {
                return None;
            }
            let n = field_count / 2;
            let mut targets = Vec::with_capacity(n);
            for i in 0..n {
                targets.push(LmkTarget {
                    minfree_pages: read_be_i32(buf, i * 2 + 1)?,
                    oom_adj_score: read_be_i32(buf, i * 2 + 2)?,
                });
            }
            Some(DecodedCommand::Target(targets))
        }
        LmkCmd::ProcPrio => {
            if field_count < 3 {
                return None;
            }
            let pid = read_be_i32(buf, 1)?;
            let uid = read_be_i32(buf, 2)? as u32;
            let oomadj = read_be_i32(buf, 3)?;
            let ptype = if field_count > 3 {
                ProcType::from_i32(read_be_i32(buf, 4)?)
            } else {
                ProcType::App
            };
            let for_lmkd_only = if field_count > 4 {
                read_be_i32(buf, 5)? != 0
            } else {
                false
            };
            Some(DecodedCommand::ProcPrio(LmkProcPrio {
                pid,
                uid,
                oomadj,
                ptype,
                for_lmkd_only,
            }))
        }
        LmkCmd::ProcsPrio => {
            if field_count < LMK_PROCPRIO_FIELD_COUNT
                || (field_count % LMK_PROCPRIO_FIELD_COUNT) != 0
            {
                return None;
            }
            let count = field_count / LMK_PROCPRIO_FIELD_COUNT;
            let mut list = Vec::with_capacity(count);
            let mut idx = 1usize;
            for _ in 0..count {
                list.push(LmkProcPrio {
                    pid: read_be_i32(buf, idx)?,
                    uid: read_be_i32(buf, idx + 1)? as u32,
                    oomadj: read_be_i32(buf, idx + 2)?,
                    ptype: ProcType::from_i32(read_be_i32(buf, idx + 3)?),
                    for_lmkd_only: read_be_i32(buf, idx + 4)? != 0,
                });
                idx += LMK_PROCPRIO_FIELD_COUNT;
            }
            Some(DecodedCommand::ProcsPrio(list))
        }
        LmkCmd::ProcRemove => {
            if field_count != 1 {
                return None;
            }
            Some(DecodedCommand::ProcRemove(read_be_i32(buf, 1)?))
        }
        LmkCmd::ProcPurge => Some(DecodedCommand::ProcPurge),
        LmkCmd::GetKillCnt => {
            if field_count != 2 {
                return None;
            }
            Some(DecodedCommand::GetKillCnt {
                min_oomadj: read_be_i32(buf, 1)?,
                max_oomadj: read_be_i32(buf, 2)?,
            })
        }
        LmkCmd::Subscribe => {
            if field_count != 1 {
                return None;
            }
            Some(DecodedCommand::Subscribe(AsyncEventType::from_i32(
                read_be_i32(buf, 1)?,
            )?))
        }
        LmkCmd::UpdateProps => Some(DecodedCommand::UpdateProps),
        LmkCmd::StartMonitoring => Some(DecodedCommand::StartMonitoring),
        LmkCmd::BootCompleted => Some(DecodedCommand::BootCompleted),
        LmkCmd::ProcKill | LmkCmd::StatKillOccurred => None,
    }
}

/// Encodes a 2-word reply packet (`cmd`, `value`).
#[inline]
pub fn pack_reply_i32(cmd: LmkCmd, value: i32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&(cmd as i32).to_be_bytes());
    out[4..8].copy_from_slice(&value.to_be_bytes());
    out
}

/// Encodes an unsolicited `LMK_PROCKILL` notification (`pid`, `uid`, `rss_kb`).
#[inline]
pub fn pack_prockill(pid: i32, uid: u32, rss_kb: i32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&(LmkCmd::ProcKill as i32).to_be_bytes());
    out[4..8].copy_from_slice(&pid.to_be_bytes());
    out[8..12].copy_from_slice(&(uid as i32).to_be_bytes());
    out[12..16].copy_from_slice(&rss_kb.to_be_bytes());
    out
}

/// Encodes a 1-word CLI control packet (`LMK_UPDATE_PROPS` or `LMK_BOOT_COMPLETED`).
#[inline]
pub fn pack_cmd_only(cmd: LmkCmd) -> [u8; 4] {
    (cmd as i32).to_be_bytes()
}

/// Memory stats snapshot attached to `LMK_STAT_KILL_OCCURRED`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryStat {
    pub pgfault: i64,
    pub pgmajfault: i64,
    pub rss_in_bytes: i64,
    pub cache_in_bytes: i64,
    pub anon_rss_in_bytes: i64,
    pub dmabuf_rss_in_bytes: i64,
    pub swap_in_bytes: i64,
    pub process_start_time_ns: i64,
}

/// Kill metadata attached to `LMK_STAT_KILL_OCCURRED`.
#[derive(Clone, Debug)]
pub struct KillStat {
    pub uid: i32,
    pub taskname: String,
    pub kill_reason: KillReason,
    pub oom_score: i32,
    pub min_oom_score: i32,
    pub free_mem_kb: i64,
    pub free_swap_kb: i64,
    pub thrashing: i32,
    pub max_thrashing: i32,
    pub pid: i32,
}

/// Encodes `LMK_STAT_KILL_OCCURRED` in bit-exact `statslog.cpp` / `LmkdStatsReporter.java` format.
pub fn pack_kill_occurred(
    out: &mut [u8; LMKD_REPLY_MAX_SIZE],
    ks: &KillStat,
    ms: Option<&MemoryStat>,
) -> usize {
    let mut idx = 0usize;
    let push_i32 = |buf: &mut [u8], pos: &mut usize, v: i32| {
        buf[*pos..*pos + 4].copy_from_slice(&v.to_be_bytes());
        *pos += 4;
    };
    let push_i64 = |buf: &mut [u8], pos: &mut usize, v: i64| {
        buf[*pos..*pos + 8].copy_from_slice(&v.to_be_bytes());
        *pos += 8;
    };

    push_i32(out, &mut idx, LmkCmd::StatKillOccurred as i32);

    if let Some(m) = ms {
        push_i64(out, &mut idx, m.pgfault);
        push_i64(out, &mut idx, m.pgmajfault);
        push_i64(out, &mut idx, m.rss_in_bytes);
        push_i64(out, &mut idx, m.cache_in_bytes);
        push_i64(out, &mut idx, m.anon_rss_in_bytes);
        push_i64(out, &mut idx, m.dmabuf_rss_in_bytes);
        push_i64(out, &mut idx, m.swap_in_bytes);
        push_i64(out, &mut idx, m.process_start_time_ns);
    } else {
        for _ in 0..8 {
            push_i64(out, &mut idx, -1);
        }
    }

    push_i32(out, &mut idx, ks.uid);
    push_i32(out, &mut idx, ks.oom_score);
    push_i32(out, &mut idx, ks.min_oom_score);
    push_i32(out, &mut idx, ks.free_mem_kb as i32);
    push_i32(out, &mut idx, ks.free_swap_kb as i32);
    push_i32(out, &mut idx, ks.kill_reason as i32);
    push_i32(out, &mut idx, ks.thrashing);
    push_i32(out, &mut idx, ks.max_thrashing);
    push_i32(out, &mut idx, ks.pid);

    let name_bytes = ks.taskname.as_bytes();
    let clamped_len = name_bytes.len().min(MAX_TASKNAME_LEN - 1);
    out[idx..idx + 2].copy_from_slice(&(clamped_len as u16).to_be_bytes());
    idx += 2;
    out[idx..idx + clamped_len].copy_from_slice(&name_bytes[..clamped_len]);
    idx += clamped_len;
    out[idx] = 0;
    idx += 1;
    idx
}
