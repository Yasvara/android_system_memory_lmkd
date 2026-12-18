// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust Low Memory Killer Daemon (`lmkd`) library for Yasvara OS.

pub mod config;
pub mod policy;
pub mod procfs;
pub mod proto;
pub mod psi;
pub mod reaper;
pub mod simd;
pub mod sys;

#[cfg(test)]
mod tests {
    use crate::config::LmkdConfig;
    use crate::policy::{LmkdState, ProcEntry, VictimTier};
    use crate::procfs::{parse_meminfo, parse_statm, parse_vmstat};
    use crate::proto::{
        decode_packet, pack_cmd_only, pack_kill_occurred, pack_prockill, pack_reply_i32,
        AsyncEventType, DecodedCommand, KillReason, KillStat, LmkCmd, LmkProcPrio, LmkTarget,
        MemoryStat, ProcType, LMKD_REPLY_MAX_SIZE,
    };
    use crate::psi::PsiLevel;
    use crate::reaper::Reaper;
    use crate::simd::{crc32c, crc32c_scalar, find_byte, find_byte_scalar, parse_u64_ascii};

    #[test]
    fn test_simd_find_byte_and_parse_u64() {
        let sample = b"MemTotal:       11842560 kB\nMemFree:         2048128 kB\n";
        for needle in [b':', b'\n', b'k', b'Z'] {
            assert_eq!(find_byte(sample, needle), find_byte_scalar(sample, needle));
        }
        assert_eq!(parse_u64_ascii(b"   11842560 kB"), Some(11842560));
        assert_eq!(parse_u64_ascii(b"\t0\n"), Some(0));
        assert_eq!(parse_u64_ascii(b"   abc"), None);
    }

    #[test]
    fn test_hw_crc32c_matches_scalar() {
        let payloads: [&[u8]; 4] = [
            b"",
            b"123456789",
            b"MemTotal: 11842560 kB\nSwapFree: 4194304 kB\n",
            &[0xA5u8; 259],
        ];
        for p in payloads {
            assert_eq!(crc32c(0, p), crc32c_scalar(0, p));
            assert_eq!(crc32c(0xDEAD_BEEF, p), crc32c_scalar(0xDEAD_BEEF, p));
        }
        // Standard RFC 3720 CRC32C check value for "123456789"
        assert_eq!(crc32c(0, b"123456789"), 0xE306_9283);
    }

    #[test]
    fn test_procfs_meminfo_vmstat_statm_parsers() {
        let meminfo_txt = b"\
MemTotal:       12288000 kB\n\
MemFree:         1024000 kB\n\
Buffers:           64000 kB\n\
Cached:          3000000 kB\n\
Shmem:            128000 kB\n\
SwapTotal:       4096000 kB\n\
SwapFree:         409600 kB\n\
SReclaimable:     256000 kB\n\
Active(file):    1200000 kB\n\
Inactive(file):   800000 kB\n\
CmaFree:           32000 kB\n";
        let mi = parse_meminfo(meminfo_txt);
        assert_eq!(mi.total_kb, 12_288_000);
        assert_eq!(mi.free_kb, 1_024_000);
        assert_eq!(mi.swap_total_kb, 4_096_000);
        assert_eq!(mi.swap_free_kb, 409_600);
        assert_eq!(mi.file_cache_kb(), 2_000_000);
        assert_eq!(mi.swap_free_percent(), 10);
        assert_eq!(mi.swap_util_percent(), 90);

        let vmstat_txt = b"\
nr_free_pages 256000\n\
nr_file_pages 500000\n\
workingset_refault_file 75000\n\
pgscan_kswapd 1234\n\
pgscan_direct 56\n";
        let vs = parse_vmstat(vmstat_txt);
        assert_eq!(vs.nr_free_pages, 256_000);
        assert_eq!(vs.nr_file_pages, 500_000);
        assert_eq!(vs.workingset_refault_file, 75_000);
        assert_eq!(vs.pgscan_kswapd, 1234);
        assert_eq!(vs.pgscan_direct, 56);

        assert_eq!(parse_statm(b"102400 25600 8192 64 0 18000 0\n"), Some((25600, 8192)));
    }

    #[test]
    fn test_proto_wire_codec_roundtrip() {
        // LMK_TARGET with 2 pairs
        let mut pkt = Vec::new();
        for w in [LmkCmd::Target as i32, 18432, 0, 23040, 100] {
            pkt.extend_from_slice(&w.to_be_bytes());
        }
        assert_eq!(
            decode_packet(&pkt),
            Some(DecodedCommand::Target(vec![
                LmkTarget { minfree_pages: 18432, oom_adj_score: 0 },
                LmkTarget { minfree_pages: 23040, oom_adj_score: 100 },
            ]))
        );

        // LMK_PROCPRIO with PROC_TYPE_HOME (3d6a0a4)
        let mut pp = Vec::new();
        for w in [LmkCmd::ProcPrio as i32, 4242, 10123, 600, 2, 1] {
            pp.extend_from_slice(&w.to_be_bytes());
        }
        assert_eq!(
            decode_packet(&pp),
            Some(DecodedCommand::ProcPrio(LmkProcPrio {
                pid: 4242,
                uid: 10123,
                oomadj: 600,
                ptype: ProcType::Home,
                for_lmkd_only: true,
            }))
        );

        // LMK_SUBSCRIBE
        let mut sub = Vec::new();
        for w in [LmkCmd::Subscribe as i32, AsyncEventType::Stat as i32] {
            sub.extend_from_slice(&w.to_be_bytes());
        }
        assert_eq!(
            decode_packet(&sub),
            Some(DecodedCommand::Subscribe(AsyncEventType::Stat))
        );

        // LMK_UPDATE_PROPS & LMK_BOOT_COMPLETED
        assert_eq!(
            decode_packet(&pack_cmd_only(LmkCmd::UpdateProps)),
            Some(DecodedCommand::UpdateProps)
        );
        assert_eq!(
            decode_packet(&pack_cmd_only(LmkCmd::BootCompleted)),
            Some(DecodedCommand::BootCompleted)
        );

        // Reply & LMK_PROCKILL
        assert_eq!(pack_reply_i32(LmkCmd::GetKillCnt, 7), [0, 0, 0, 4, 0, 0, 0, 7]);
        assert_eq!(
            pack_prockill(999, 10001, 65536),
            [0, 0, 0, 6, 0, 0, 3, 0xE7, 0, 0, 0x27, 0x11, 0, 1, 0, 0]
        );

        // LMK_STAT_KILL_OCCURRED exact byte layout
        let ks = KillStat {
            uid: 10199,
            taskname: "com.example.game".to_owned(),
            kill_reason: KillReason::LowMemAndThrashing,
            oom_score: 900,
            min_oom_score: 0,
            free_mem_kb: 51200,
            free_swap_kb: 10240,
            thrashing: 145,
            max_thrashing: 210,
            pid: 8888,
        };
        let ms = MemoryStat {
            pgfault: 1000,
            pgmajfault: 12,
            rss_in_bytes: 512 * 1024 * 1024,
            cache_in_bytes: 64 * 1024 * 1024,
            anon_rss_in_bytes: 448 * 1024 * 1024,
            dmabuf_rss_in_bytes: -1,
            swap_in_bytes: 32 * 1024 * 1024,
            process_start_time_ns: 99_000_000,
        };
        let mut buf = [0u8; LMKD_REPLY_MAX_SIZE];
        let n = pack_kill_occurred(&mut buf, &ks, Some(&ms));
        // 4 (cmd) + 8*8 (memstat) + 9*4 (killstat ints) + 2 (len) + 16 (name) + 1 (nul) = 123
        assert_eq!(n, 4 + 64 + 36 + 2 + 16 + 1);
        assert_eq!(i32::from_be_bytes(buf[0..4].try_into().unwrap()), 8);
        assert_eq!(u16::from_be_bytes(buf[104..106].try_into().unwrap()), 16);
        assert_eq!(&buf[106..122], b"com.example.game");
        assert_eq!(buf[122], 0);
    }

    #[test]
    fn test_policy_three_tier_victim_protection_and_kill_counts() {
        let mut st = LmkdState::new(LmkdConfig::default());
        // Insert a top-app (adj 900), a home launcher (adj 900), and an ordinary cached app (adj 700).
        st.procs.insert(
            100,
            ProcEntry {
                pid: 100,
                uid: 10001,
                oomadj: 900,
                ptype: ProcType::App,
                is_top_app: true,
                rss_kb: 500_000,
            },
        );
        st.procs.insert(
            200,
            ProcEntry {
                pid: 200,
                uid: 10002,
                oomadj: 900,
                ptype: ProcType::Home,
                is_top_app: false,
                rss_kb: 300_000,
            },
        );
        st.procs.insert(
            300,
            ProcEntry {
                pid: 300,
                uid: 10003,
                oomadj: 700,
                ptype: ProcType::App,
                is_top_app: false,
                rss_kb: 150_000,
            },
        );

        // Tier 0 (ordinary) MUST be selected before Home and TopApp even with lower oomadj/rss.
        let (v1, _) = st.select_victim(0, |p| p.rss_kb).unwrap();
        assert_eq!(v1.pid, 300);
        assert_eq!(v1.tier(), VictimTier::Ordinary);

        // Remove ordinary -> Home (Tier 1) must be selected before TopApp (Tier 2).
        st.remove_proc(300);
        let (v2, _) = st.select_victim(0, |p| p.rss_kb).unwrap();
        assert_eq!(v2.pid, 200);
        assert_eq!(v2.tier(), VictimTier::Home);

        // Remove Home -> TopApp (Tier 2) is last resort.
        st.remove_proc(200);
        let (v3, _) = st.select_victim(0, |p| p.rss_kb).unwrap();
        assert_eq!(v3.pid, 100);
        assert_eq!(v3.tier(), VictimTier::TopApp);

        // Kill count histogram query
        st.record_kill(700);
        st.record_kill(900);
        st.record_kill(900);
        assert_eq!(st.get_kill_count(0, 1000), 3);
        assert_eq!(st.get_kill_count(800, 1000), 2);
        assert_eq!(st.get_kill_count(0, 600), 0);
    }

    #[test]
    fn test_pressure_evaluation_and_reaper_lifecycle() {
        let mut st = LmkdState::new(LmkdConfig::default());
        let mi = parse_meminfo(b"MemTotal: 8000000 kB\nMemFree: 100000 kB\nSwapTotal: 2000000 kB\nSwapFree: 50000 kB\n");
        let vs = parse_vmstat(b"nr_file_pages 100000\nworkingset_refault_file 200000\n");
        let decision = st.evaluate_pressure(PsiLevel::Critical, &mi, &vs, 5000);
        assert!(matches!(decision, Some((KillReason::LowSwapAndThrashing, _, _))));

        // Ensure Reaper initializes and shuts down cleanly without leaks.
        let reaper = Reaper::new();
        assert!(!reaper.kill_and_reap(0));
        drop(reaper);
    }
}
