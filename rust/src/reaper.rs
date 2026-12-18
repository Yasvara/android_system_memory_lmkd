// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Asynchronous 2-thread `Reaper` using `pidfd_open`, `pidfd_send_signal(SIGKILL)`,
//! victim priority boost, and `process_mrelease` for fast memory reclamation.

use crate::sys;
use std::collections::VecDeque;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

const REAPER_THREADS: usize = 2;
const MAX_QUEUE_LEN: usize = 64;

struct ReapTask {
    pid: i32,
    pidfd: RawFd,
}

struct ReaperState {
    queue: VecDeque<ReapTask>,
    shutdown: bool,
}

/// Multi-threaded asynchronous process reaper matching AOSP `reaper.cpp`.
pub struct Reaper {
    shared: Arc<(Mutex<ReaperState>, Condvar)>,
    workers: Vec<JoinHandle<()>>,
}

impl Reaper {
    pub fn new() -> Self {
        let shared = Arc::new((
            Mutex::new(ReaperState {
                queue: VecDeque::with_capacity(16),
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let mut workers = Vec::with_capacity(REAPER_THREADS);
        for idx in 0..REAPER_THREADS {
            let s = Arc::clone(&shared);
            let handle = thread::spawn(move || {
                sys::set_thread_name(&format!("lmkd_reaper{idx}"));
                let (lock, cv) = &*s;
                loop {
                    let task = {
                        let mut guard = lock.lock().unwrap();
                        while guard.queue.is_empty() && !guard.shutdown {
                            guard = cv.wait(guard).unwrap();
                        }
                        if guard.shutdown && guard.queue.is_empty() {
                            return;
                        }
                        guard.queue.pop_front()
                    };
                    if let Some(t) = task {
                        reap_victim(t.pid, t.pidfd);
                    }
                }
            });
            workers.push(handle);
        }
        Self { shared, workers }
    }

    /// Kills `pid` via `pidfd_send_signal(SIGKILL)` (falling back to `kill(2)`)
    /// and enqueues `process_mrelease` on the background reaper pool.
    pub fn kill_and_reap(&self, pid: i32) -> bool {
        if pid <= 1 {
            return false;
        }
        let pidfd = sys::pidfd_open(pid, 0);
        if pidfd >= 0 {
            let rc = sys::pidfd_send_signal(pidfd, sys::SIGKILL);
            if rc != 0 {
                unsafe { sys::close(pidfd) };
                return false;
            }
            // Boost victim priority slightly so kernel finishes exit quickly if mrelease unavailable.
            unsafe {
                sys::setpriority(sys::PRIO_PROCESS, pid as u32, -10);
            }
            let (lock, cv) = &*self.shared;
            let mut guard = lock.lock().unwrap();
            if guard.queue.len() < MAX_QUEUE_LEN && !guard.shutdown {
                guard.queue.push_back(ReapTask { pid, pidfd });
                cv.notify_one();
            } else {
                drop(guard);
                reap_victim(pid, pidfd);
            }
            true
        } else {
            // Fallback when pidfd is unavailable.
            unsafe { sys::kill(pid, sys::SIGKILL) == 0 }
        }
    }
}

impl Default for Reaper {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        let (lock, cv) = &*self.shared;
        {
            let mut guard = lock.lock().unwrap();
            guard.shutdown = true;
            while let Some(t) = guard.queue.pop_front() {
                if t.pidfd >= 0 {
                    unsafe { sys::close(t.pidfd) };
                }
            }
            cv.notify_all();
        }
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}

fn reap_victim(_pid: i32, pidfd: RawFd) {
    if pidfd >= 0 {
        let _ = sys::process_mrelease(pidfd, 0);
        unsafe { sys::close(pidfd) };
    }
}
