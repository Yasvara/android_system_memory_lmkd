// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Process table (HW CRC32C hash map), 3-tier victim protection (`3d6a0a4`),
//! kill-count histogram, and memory pressure kill policy for `lmkd`.

use crate::config::LmkdConfig;
use crate::procfs::{self, MemInfo, VmStat};
use crate::proto::{
    KillReason, KillStat, LmkProcPrio, LmkTarget, MemoryStat, ProcType, OOM_SCORE_ADJ_MAX,
    OOM_SCORE_ADJ_MIN,
};
use crate::psi::PsiLevel;
use crate::simd::Crc32cBuildHasher;
use std::collections::HashMap;

/// Tracked process entry registered via `LMK_PROCPRIO` / `LMK_PROCS_PRIO`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: i32,
    pub uid: u32,
    pub oomadj: i32,
    pub ptype: ProcType,
    pub is_top_app: bool,
    pub rss_kb: i64,
}

/// Victim selection tier preserving QCOM/Yasvara patch `3d6a0a4`:
/// 0 = ordinary apps/services, 1 = `PROC_TYPE_HOME`, 2 = `top-app` cpuset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VictimTier {
    Ordinary = 0,
    Home = 1,
    TopApp = 2,
}

impl ProcEntry {
    #[inline]
    pub fn tier(&self) -> VictimTier {
        if self.is_top_app {
            VictimTier::TopApp
        } else if self.ptype == ProcType::Home {
            VictimTier::Home
        } else {
            VictimTier::Ordinary
        }
    }
}

/// Result of a memory pressure evaluation and kill decision.
#[derive(Clone, Debug)]
pub struct KillDecision {
    pub pid: i32,
    pub uid: u32,
    pub oomadj: i32,
    pub rss_kb: i64,
    pub min_oom_score: i32,
    pub reason: KillReason,
    pub thrashing: i32,
    pub max_thrashing: i32,
    pub free_mem_kb: i64,
    pub free_swap_kb: i64,
    pub taskname: String,
    pub mem_stat: Option<MemoryStat>,
}

impl KillDecision {
    pub fn to_kill_stat(&self) -> KillStat {
        KillStat {
            uid: self.uid as i32,
            taskname: self.taskname.clone(),
            kill_reason: self.reason,
            oom_score: self.oomadj,
            min_oom_score: self.min_oom_score,
            free_mem_kb: self.free_mem_kb,
            free_swap_kb: self.free_swap_kb,
            thrashing: self.thrashing,
            max_thrashing: self.max_thrashing,
            pid: self.pid,
        }
    }
}

/// Core state machine for `lmkd`: HW CRC32C process table, targets, kill counters, and thrashing tracker.
pub struct LmkdState {
    pub config: LmkdConfig,
    pub procs: HashMap<i32, ProcEntry, Crc32cBuildHasher>,
    pub targets: Vec<LmkTarget>,
    kill_counts: HashMap<i32, u32, Crc32cBuildHasher>,
    pub boot_completed: bool,
    pub last_kill_ms: u64,
    last_refault_file: u64,
    max_thrashing: i32,
}

impl LmkdState {
    pub fn new(config: LmkdConfig) -> Self {
        Self {
            config,
            procs: HashMap::with_capacity_and_hasher(256, Crc32cBuildHasher),
            targets: Vec::new(),
            kill_counts: HashMap::with_capacity_and_hasher(64, Crc32cBuildHasher),
            boot_completed: false,
            last_kill_ms: 0,
            last_refault_file: 0,
            max_thrashing: 0,
        }
    }

    pub fn reload_config(&mut self) {
        self.config = LmkdConfig::load();
    }

    pub fn set_targets(&mut self, targets: Vec<LmkTarget>) {
        self.targets = targets;
    }

    /// Registers or updates a process entry from `LMK_PROCPRIO` / `LMK_PROCS_PRIO`.
    pub fn upsert_proc(&mut self, p: LmkProcPrio, apply_kernel_oomadj: bool) {
        let clamped_adj = p.oomadj.clamp(OOM_SCORE_ADJ_MIN, OOM_SCORE_ADJ_MAX);
        if apply_kernel_oomadj && !p.for_lmkd_only {
            let _ = procfs::write_oom_score_adj(p.pid, clamped_adj);
        }
        let is_top_app = if apply_kernel_oomadj {
            procfs::is_top_app_cpuset(p.pid)
        } else {
            false
        };
        self.procs.insert(
            p.pid,
            ProcEntry {
                pid: p.pid,
                uid: p.uid,
                oomadj: clamped_adj,
                ptype: p.ptype,
                is_top_app,
                rss_kb: 0,
            },
        );
    }

    /// Removes a process entry (`LMK_PROCREMOVE`).
    #[inline]
    pub fn remove_proc(&mut self, pid: i32) -> bool {
        self.procs.remove(&pid).is_some()
    }

    /// Purges all tracked processes (`LMK_PROCPURGE`).
    #[inline]
    pub fn purge_procs(&mut self) {
        self.procs.clear();
    }

    /// Records a kill at `oomadj` in the histogram.
    #[inline]
    pub fn record_kill(&mut self, oomadj: i32) {
        *self.kill_counts.entry(oomadj).or_insert(0) += 1;
    }

    /// Queries total kills in `[min_oomadj..=max_oomadj]` (`LMK_GETKILLCNT`).
    pub fn get_kill_count(&self, min_oomadj: i32, max_oomadj: i32) -> i32 {
        let lo = min_oomadj.min(max_oomadj);
        let hi = min_oomadj.max(max_oomadj);
        let mut sum = 0u64;
        for (&adj, &cnt) in &self.kill_counts {
            if adj >= lo && adj <= hi {
                sum += cnt as u64;
            }
        }
        sum.min(i32::MAX as u64) as i32
    }

    /// Selects the highest-priority victim with `oomadj >= min_score_adj`.
    ///
    /// Enforces 3-tier protection (`3d6a0a4`):
    /// 1. Lowest `VictimTier` (`Ordinary` < `Home` < `TopApp`)
    /// 2. Highest `oomadj`
    /// 3. Largest `rss_kb` (when `kill_heaviest_task` is enabled)
    pub fn select_victim<F>(&self, min_score_adj: i32, mut rss_lookup: F) -> Option<(ProcEntry, i64)>
    where
        F: FnMut(&ProcEntry) -> i64,
    {
        let mut best: Option<(ProcEntry, i64)> = None;
        for entry in self.procs.values() {
            if entry.oomadj < min_score_adj {
                continue;
            }
            let rss = rss_lookup(entry);
            let candidate = (entry.clone(), rss);
            best = match best {
                None => Some(candidate),
                Some(cur) => {
                    let c_tier = entry.tier();
                    let cur_tier = cur.0.tier();
                    let better = if c_tier != cur_tier {
                        c_tier < cur_tier
                    } else if entry.oomadj != cur.0.oomadj {
                        entry.oomadj > cur.0.oomadj
                    } else if self.config.kill_heaviest_task {
                        rss > cur.1
                    } else {
                        entry.pid > cur.0.pid
                    };
                    if better { Some(candidate) } else { Some(cur) }
                }
            };
        }
        best
    }

    /// Evaluates a PSI memory pressure event against current `MemInfo` and `VmStat`.
    pub fn evaluate_pressure(
        &mut self,
        level: PsiLevel,
        mi: &MemInfo,
        vs: &VmStat,
        now_ms: u64,
    ) -> Option<(KillReason, i32, i32)> {
        if now_ms.saturating_sub(self.last_kill_ms) < self.config.kill_timeout_ms {
            return None;
        }

        let delta_refault = vs
            .workingset_refault_file
            .saturating_sub(self.last_refault_file);
        self.last_refault_file = vs.workingset_refault_file;

        let file_pages = vs.nr_file_pages.max(1);
        let thrashing = ((delta_refault.saturating_mul(100)) / file_pages).min(1000) as i32;
        if thrashing > self.max_thrashing {
            self.max_thrashing = thrashing;
        }

        let swap_free_pct = mi.swap_free_percent();
        let swap_util_pct = mi.swap_util_percent();
        let filecache_kb = mi.file_cache_kb();
        let swap_is_low = mi.swap_total_kb > 0
            && swap_free_pct < self.config.swap_free_low_percentage;
        let swap_util_high = mi.swap_total_kb > 0
            && swap_util_pct > self.config.swap_util_max;

        let min_adj = self.config.lowmem_min_oom_score;

        let reason = match level {
            PsiLevel::Critical => {
                if swap_is_low && thrashing > self.config.thrashing_limit_critical {
                    Some(KillReason::LowSwapAndThrashing)
                } else if swap_is_low {
                    Some(KillReason::LowMemAndSwap)
                } else if thrashing > self.config.thrashing_limit_critical {
                    Some(KillReason::DirectReclAndThrashing)
                } else {
                    Some(KillReason::NotResponding)
                }
            }
            PsiLevel::Medium => {
                if swap_is_low && thrashing > self.config.thrashing_limit {
                    Some(KillReason::LowSwapAndThrashing)
                } else if swap_util_high {
                    Some(KillReason::LowMemAndSwapUtil)
                } else if thrashing > self.config.thrashing_limit {
                    Some(KillReason::LowMemAndThrashing)
                } else if self.config.filecache_min_kb > 0
                    && filecache_kb < self.config.filecache_min_kb
                {
                    Some(KillReason::LowFilecacheAfterThrashing)
                } else {
                    None
                }
            }
            PsiLevel::Low => {
                if thrashing > self.config.thrashing_limit
                    && self.config.filecache_min_kb > 0
                    && filecache_kb < self.config.filecache_min_kb
                {
                    Some(KillReason::LowFilecacheAfterThrashing)
                } else {
                    None
                }
            }
        }?;

        Some((reason, min_adj, thrashing))
    }

    #[inline]
    pub fn max_thrashing(&self) -> i32 {
        self.max_thrashing
    }
}
