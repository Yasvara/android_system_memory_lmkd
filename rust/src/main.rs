// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust Low Memory Killer Daemon (`lmkd`) binary for Yasvara OS.
//!
//! Drop-in replacement for AOSP `system/memory/lmkd`:
//! - CLI control modes: `--reinit` (`LMK_UPDATE_PROPS`) and `--boot_completed` (`LMK_BOOT_COMPLETED`)
//! - `epoll` event loop on `/dev/socket/lmkd` (`SOCK_SEQPACKET`) + `/proc/pressure/memory` PSI triggers
//! - Zero-alloc NEON `/proc` parsers + HW CRC32C process table + 2-thread `pidfd`/`process_mrelease` reaper

use lmkd_rs::config::LmkdConfig;
use lmkd_rs::policy::{KillDecision, LmkdState};
use lmkd_rs::procfs;
use lmkd_rs::proto::{
    decode_packet, pack_cmd_only, pack_kill_occurred, pack_prockill, pack_reply_i32,
    AsyncEventType, DecodedCommand, LmkCmd, CTRL_PACKET_MAX_SIZE, LMKD_REPLY_MAX_SIZE,
};
use lmkd_rs::psi::{init_psi_monitors, PsiLevel, PsiMonitor};
use lmkd_rs::reaper::Reaper;
use lmkd_rs::sys::{self, EpollEvent};
use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::process::ExitCode;

const LMKD_SOCKET_PATH: &str = "/dev/socket/lmkd";
const MAX_CLIENTS: usize = 8;

const TAG_LISTEN: u64 = 1;
const TAG_PSI_BASE: u64 = 10;
const TAG_CLIENT_BASE: u64 = 100;

struct ClientConn {
    fd: RawFd,
    sub_kill: bool,
    sub_stat: bool,
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { sys::close(self.fd) };
            self.fd = -1;
        }
    }
}

fn send_cli_command(cmd: LmkCmd) -> ExitCode {
    let Some(fd) = sys::connect_unix_seqpacket(LMKD_SOCKET_PATH) else {
        eprintln!("lmkd: failed to connect to {LMKD_SOCKET_PATH}");
        return ExitCode::FAILURE;
    };
    let pkt = pack_cmd_only(cmd);
    let sent = unsafe { sys::send(fd, pkt.as_ptr().cast(), pkt.len(), sys::MSG_NOSIGNAL) };
    if sent != pkt.len() as isize {
        unsafe { sys::close(fd) };
        return ExitCode::FAILURE;
    }
    let mut reply = [0u8; 8];
    let n = unsafe { sys::recv(fd, reply.as_mut_ptr().cast(), reply.len(), 0) };
    unsafe { sys::close(fd) };
    if n == 8 {
        let rc = i32::from_be_bytes(reply[4..8].try_into().unwrap());
        if rc == 0 {
            return ExitCode::SUCCESS;
        }
    }
    ExitCode::FAILURE
}

fn send_packet(fd: RawFd, data: &[u8]) -> bool {
    let n = unsafe { sys::send(fd, data.as_ptr().cast(), data.len(), sys::MSG_NOSIGNAL) };
    n == data.len() as isize
}

fn broadcast_kill(clients: &HashMap<RawFd, ClientConn>, decision: &KillDecision) {
    let prockill = pack_prockill(decision.pid, decision.uid, decision.rss_kb as i32);
    let ks = decision.to_kill_stat();
    let mut stat_buf = [0u8; LMKD_REPLY_MAX_SIZE];
    let stat_len = pack_kill_occurred(&mut stat_buf, &ks, decision.mem_stat.as_ref());

    for client in clients.values() {
        if client.sub_kill {
            let _ = send_packet(client.fd, &prockill);
        }
        if client.sub_stat {
            let _ = send_packet(client.fd, &stat_buf[..stat_len]);
        }
    }
}

fn handle_psi_event(
    level: PsiLevel,
    state: &mut LmkdState,
    reaper: &Reaper,
    clients: &HashMap<RawFd, ClientConn>,
) {
    let Some(mi) = procfs::read_meminfo() else {
        return;
    };
    let Some(vs) = procfs::read_vmstat() else {
        return;
    };
    let now_ms = sys::monotonic_ms();
    let Some((reason, min_adj, thrashing)) = state.evaluate_pressure(level, &mi, &vs, now_ms)
    else {
        return;
    };

    let victim = state.select_victim(min_adj, |p| procfs::read_proc_rss_kb(p.pid).unwrap_or(0));
    let Some((entry, rss_kb)) = victim else {
        return;
    };

    let taskname = procfs::read_proc_name(entry.pid);
    let mem_stat = if state.config.log_stats {
        procfs::read_proc_memory_stat(entry.pid)
    } else {
        None
    };

    if reaper.kill_and_reap(entry.pid) {
        state.last_kill_ms = now_ms;
        state.remove_proc(entry.pid);
        state.record_kill(entry.oomadj);
        let decision = KillDecision {
            pid: entry.pid,
            uid: entry.uid,
            oomadj: entry.oomadj,
            rss_kb,
            min_oom_score: min_adj,
            reason,
            thrashing,
            max_thrashing: state.max_thrashing(),
            free_mem_kb: mi.free_kb,
            free_swap_kb: mi.swap_free_kb,
            taskname,
            mem_stat,
        };
        broadcast_kill(clients, &decision);
    }
}

fn handle_client_packet(
    fd: RawFd,
    buf: &[u8],
    state: &mut LmkdState,
    clients: &mut HashMap<RawFd, ClientConn>,
    epfd: RawFd,
    psi_monitors: &mut Vec<PsiMonitor>,
) {
    let Some(cmd) = decode_packet(buf) else {
        return;
    };
    match cmd {
        DecodedCommand::Target(targets) => {
            state.set_targets(targets);
        }
        DecodedCommand::ProcPrio(p) => {
            state.upsert_proc(p, true);
        }
        DecodedCommand::ProcsPrio(list) => {
            for p in list {
                state.upsert_proc(p, true);
            }
        }
        DecodedCommand::ProcRemove(pid) => {
            state.remove_proc(pid);
        }
        DecodedCommand::ProcPurge => {
            state.purge_procs();
        }
        DecodedCommand::GetKillCnt {
            min_oomadj,
            max_oomadj,
        } => {
            let cnt = state.get_kill_count(min_oomadj, max_oomadj);
            let reply = pack_reply_i32(LmkCmd::GetKillCnt, cnt);
            let _ = send_packet(fd, &reply);
        }
        DecodedCommand::Subscribe(ev) => {
            if let Some(c) = clients.get_mut(&fd) {
                match ev {
                    AsyncEventType::Kill => c.sub_kill = true,
                    AsyncEventType::Stat => c.sub_stat = true,
                }
            }
        }
        DecodedCommand::UpdateProps => {
            state.reload_config();
            reregister_psi(epfd, &state.config, psi_monitors);
            let reply = pack_reply_i32(LmkCmd::UpdateProps, 0);
            let _ = send_packet(fd, &reply);
        }
        DecodedCommand::StartMonitoring => {
            if psi_monitors.is_empty() {
                reregister_psi(epfd, &state.config, psi_monitors);
            }
        }
        DecodedCommand::BootCompleted => {
            state.boot_completed = true;
            let reply = pack_reply_i32(LmkCmd::BootCompleted, 0);
            let _ = send_packet(fd, &reply);
        }
    }
}

fn reregister_psi(epfd: RawFd, cfg: &LmkdConfig, psi_monitors: &mut Vec<PsiMonitor>) {
    for m in psi_monitors.drain(..) {
        unsafe {
            sys::epoll_ctl(epfd, sys::EPOLL_CTL_DEL, m.fd, std::ptr::null_mut());
        }
    }
    *psi_monitors = init_psi_monitors(cfg);
    for (idx, m) in psi_monitors.iter().enumerate() {
        let mut ev = EpollEvent {
            events: sys::EPOLLPRI,
            data: TAG_PSI_BASE + idx as u64,
        };
        unsafe {
            sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, m.fd, &mut ev);
        }
    }
}

fn run_daemon() -> ExitCode {
    sys::set_thread_name("lmkd");
    // Pin lmkd pages in RAM so it never stalls on page faults during OOM storms.
    unsafe {
        let _ = sys::mlockall(sys::MCL_CURRENT | sys::MCL_FUTURE | sys::MCL_ONFAULT);
        let _ = sys::setpriority(sys::PRIO_PROCESS, 0, -20);
    }

    let Some(listen_fd) = sys::get_control_socket("lmkd") else {
        eprintln!("lmkd: ANDROID_SOCKET_lmkd not set");
        return ExitCode::FAILURE;
    };
    unsafe {
        let _ = sys::listen(listen_fd, MAX_CLIENTS as i32);
    }

    let epfd = unsafe { sys::epoll_create1(sys::EPOLL_CLOEXEC) };
    if epfd < 0 {
        eprintln!("lmkd: epoll_create1 failed");
        return ExitCode::FAILURE;
    }

    let mut listen_ev = EpollEvent {
        events: sys::EPOLLIN,
        data: TAG_LISTEN,
    };
    if unsafe { sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, listen_fd, &mut listen_ev) } < 0 {
        eprintln!("lmkd: epoll_ctl ADD listen_fd failed");
        unsafe { sys::close(epfd) };
        return ExitCode::FAILURE;
    }

    let mut state = LmkdState::new(LmkdConfig::load());
    let reaper = Reaper::new();
    let mut psi_monitors = Vec::new();
    reregister_psi(epfd, &state.config, &mut psi_monitors);

    let mut clients: HashMap<RawFd, ClientConn> = HashMap::with_capacity(MAX_CLIENTS);
    let mut events = [EpollEvent::default(); 16];
    let mut pkt_buf = [0u8; CTRL_PACKET_MAX_SIZE];

    loop {
        let n = unsafe { sys::epoll_wait(epfd, events.as_mut_ptr(), events.len() as i32, -1) };
        if n < 0 {
            if sys::last_errno() == sys::EINTR {
                continue;
            }
            break;
        }

        for ev in &events[..n as usize] {
            let tag = ev.data;
            let mask = ev.events;

            if tag == TAG_LISTEN {
                let cfd = unsafe {
                    sys::accept4(
                        listen_fd,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC,
                    )
                };
                if cfd >= 0 {
                    if clients.len() >= MAX_CLIENTS {
                        unsafe { sys::close(cfd) };
                    } else {
                        let _ = sys::get_peer_cred(cfd);
                        let mut cev = EpollEvent {
                            events: sys::EPOLLIN,
                            data: TAG_CLIENT_BASE + cfd as u64,
                        };
                        if unsafe { sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, cfd, &mut cev) } == 0
                        {
                            clients.insert(
                                cfd,
                                ClientConn {
                                    fd: cfd,
                                    sub_kill: false,
                                    sub_stat: false,
                                },
                            );
                        } else {
                            unsafe { sys::close(cfd) };
                        }
                    }
                }
            } else if (TAG_PSI_BASE..TAG_CLIENT_BASE).contains(&tag) {
                let idx = (tag - TAG_PSI_BASE) as usize;
                if let Some(m) = psi_monitors.get(idx) {
                    if (mask & sys::EPOLLPRI) != 0 {
                        handle_psi_event(m.level, &mut state, &reaper, &clients);
                    }
                }
            } else if tag >= TAG_CLIENT_BASE {
                let cfd = (tag - TAG_CLIENT_BASE) as RawFd;
                if (mask & (sys::EPOLLERR | sys::EPOLLHUP)) != 0 {
                    unsafe {
                        sys::epoll_ctl(epfd, sys::EPOLL_CTL_DEL, cfd, std::ptr::null_mut());
                    }
                    clients.remove(&cfd);
                    continue;
                }
                let r = unsafe { sys::recv(cfd, pkt_buf.as_mut_ptr().cast(), pkt_buf.len(), 0) };
                if r <= 0 {
                    if r < 0 && sys::last_errno() == sys::EAGAIN {
                        continue;
                    }
                    unsafe {
                        sys::epoll_ctl(epfd, sys::EPOLL_CTL_DEL, cfd, std::ptr::null_mut());
                    }
                    clients.remove(&cfd);
                } else {
                    handle_client_packet(
                        cfd,
                        &pkt_buf[..r as usize],
                        &mut state,
                        &mut clients,
                        epfd,
                        &mut psi_monitors,
                    );
                }
            }
        }
    }

    unsafe { sys::close(epfd) };
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if let Some(flag) = args.next() {
        match flag.as_str() {
            "--reinit" => return send_cli_command(LmkCmd::UpdateProps),
            "--boot_completed" => return send_cli_command(LmkCmd::BootCompleted),
            _ => {
                eprintln!("lmkd: unknown option: {flag}");
                return ExitCode::FAILURE;
            }
        }
    }
    run_daemon()
}
