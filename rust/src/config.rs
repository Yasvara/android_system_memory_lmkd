// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `LmkdConfig`: reads `ro.lmk.*` and `persist.device_config.lmkd_native.*` properties
//! with live `--reinit` reload support.

use crate::sys;

#[derive(Clone, Debug)]
pub struct LmkdConfig {
    pub debug: bool,
    pub log_stats: bool,
    pub kill_heaviest_task: bool,
    pub kill_timeout_ms: u64,
    pub use_psi: bool,
    pub psi_partial_stall_ms: u32,
    pub psi_complete_stall_ms: u32,
    pub psi_window_size_ms: u32,
    pub swap_free_low_percentage: i32,
    pub swap_util_max: i32,
    pub thrashing_limit: i32,
    pub thrashing_limit_decay: i32,
    pub thrashing_limit_critical: i32,
    pub filecache_min_kb: i64,
    pub lowmem_min_oom_score: i32,
    pub low_ram: bool,
}

impl Default for LmkdConfig {
    fn default() -> Self {
        Self::load()
    }
}

impl LmkdConfig {
    pub fn load() -> Self {
        let low_ram = sys::get_bool_property("ro.config.low_ram", false);

        let prop_bool = |dc: &str, ro: &str, def: bool| -> bool {
            let dc_key = format!("persist.device_config.lmkd_native.{dc}");
            if sys::get_property(&dc_key).is_some() {
                sys::get_bool_property(&dc_key, def)
            } else {
                sys::get_bool_property(ro, def)
            }
        };

        let prop_i32 = |dc: &str, ro: &str, def: i32| -> i32 {
            let dc_key = format!("persist.device_config.lmkd_native.{dc}");
            if sys::get_property(&dc_key).is_some() {
                sys::get_i32_property(&dc_key, def)
            } else {
                sys::get_i32_property(ro, def)
            }
        };

        let thrash_def = if low_ram { 30 } else { 100 };
        let thrash_decay_def = if low_ram { 50 } else { 10 };
        let psi_partial_def = if low_ram { 200 } else { 70 };
        let swap_low_def = if low_ram { 10 } else { 20 };

        Self {
            debug: prop_bool("debug", "ro.lmk.debug", false),
            log_stats: sys::get_bool_property("ro.lmk.log_stats", true),
            kill_heaviest_task: prop_bool("kill_heaviest_task", "ro.lmk.kill_heaviest_task", true),
            kill_timeout_ms: prop_i32("kill_timeout_ms", "ro.lmk.kill_timeout_ms", 100).max(0) as u64,
            use_psi: sys::get_bool_property("ro.lmk.use_psi", true),
            psi_partial_stall_ms: prop_i32(
                "psi_partial_stall_ms",
                "ro.lmk.psi_partial_stall_ms",
                psi_partial_def,
            )
            .clamp(10, 1000) as u32,
            psi_complete_stall_ms: prop_i32(
                "psi_complete_stall_ms",
                "ro.lmk.psi_complete_stall_ms",
                700,
            )
            .clamp(50, 1000) as u32,
            psi_window_size_ms: prop_i32("psi_window_size_ms", "ro.lmk.psi_window_size_ms", 1000)
                .clamp(500, 10_000) as u32,
            swap_free_low_percentage: prop_i32(
                "swap_free_low_percentage",
                "ro.lmk.swap_free_low_percentage",
                swap_low_def,
            ),
            swap_util_max: prop_i32("swap_util_max", "ro.lmk.swap_util_max", 100),
            thrashing_limit: prop_i32("thrashing_limit", "ro.lmk.thrashing_limit", thrash_def),
            thrashing_limit_decay: prop_i32(
                "thrashing_limit_decay",
                "ro.lmk.thrashing_limit_decay",
                thrash_decay_def,
            ),
            thrashing_limit_critical: prop_i32(
                "thrashing_limit_critical",
                "ro.lmk.thrashing_limit_critical",
                thrash_def,
            ),
            filecache_min_kb: prop_i32("filecache_min_kb", "ro.lmk.filecache_min_kb", 0) as i64,
            lowmem_min_oom_score: prop_i32(
                "lowmem_min_oom_score",
                "ro.lmk.lowmem_min_oom_score",
                0,
            ),
            low_ram,
        }
    }
}
