use std::collections::HashMap;
use std::time::{Duration, Instant};
use guardian_common::{
    GuardianEvent, EVENT_TYPE_EXEC, EVENT_TYPE_CONNECT, EVENT_TYPE_OPEN, EVENT_TYPE_FORK,
    EVENT_TYPE_UNLINK, EVENT_TYPE_UNLINKAT
};

pub struct ProcessState {
    pub pid: u32,
    pub score: u32,
    pub comm: String,
    pub is_bot: bool,
    pub last_open_time: Option<Instant>,
    pub open_count: u32,
}

pub struct Analyzer {
    processes: HashMap<u32, ProcessState>,
    threshold: u32,
}

impl Analyzer {
    pub fn new(threshold: u32) -> Self {
        Self {
            processes: HashMap::new(),
            threshold,
        }
    }

    pub fn handle_event(&mut self, event: GuardianEvent) -> Option<u32> {
        match event.event_type {
            EVENT_TYPE_FORK => {
                let fork = unsafe { event.data.fork };
                let is_bot = self.processes.get(&fork.parent_pid).map_or(false, |p| p.is_bot);

                self.processes.insert(fork.child_pid, ProcessState {
                    pid: fork.child_pid,
                    score: if is_bot { self.threshold } else { 0 },
                    comm: String::new(),
                    is_bot,
                    last_open_time: None,
                    open_count: 0,
                });

                if is_bot {
                    return Some(fork.child_pid);
                }
            }
            EVENT_TYPE_EXEC => {
                let state = self.processes.entry(event.pid).or_insert(ProcessState {
                    pid: event.pid,
                    score: 0,
                    comm: String::new(),
                    is_bot: false,
                    last_open_time: None,
                    open_count: 0,
                });

                let exec = unsafe { event.data.exec };
                let comm = std::str::from_utf8(&exec.comm)
                    .unwrap_or("")
                    .trim_matches(char::from(0));
                state.comm = comm.to_string();

                let comm_lower = comm.to_lowercase();
                if ["chromium", "firefox", "openclaw", "clawbot", "moltbot", "headless", "bot"]
                    .iter()
                    .any(|&keyword| comm_lower.contains(keyword))
                {
                    state.score += 50;
                }

                if !state.is_bot && state.score >= self.threshold {
                    state.is_bot = true;
                    return Some(state.pid);
                }
            }
            EVENT_TYPE_CONNECT => {
                let state = self.processes.entry(event.pid).or_insert(ProcessState {
                    pid: event.pid,
                    score: 0,
                    comm: String::new(),
                    is_bot: false,
                    last_open_time: None,
                    open_count: 0,
                });

                state.score += 5;

                if !state.is_bot && state.score >= self.threshold {
                    state.is_bot = true;
                    return Some(state.pid);
                }
            }
            EVENT_TYPE_OPEN => {
                let state = self.processes.entry(event.pid).or_insert(ProcessState {
                    pid: event.pid,
                    score: 0,
                    comm: String::new(),
                    is_bot: false,
                    last_open_time: None,
                    open_count: 0,
                });

                let now = Instant::now();
                let mut rapid_open = false;
                if let Some(last) = state.last_open_time {
                    if now.duration_since(last) < Duration::from_millis(100) {
                        state.open_count += 1;
                        if state.open_count >= 10 {
                            rapid_open = true;
                        }
                    } else {
                        state.open_count = 0;
                    }
                }
                state.last_open_time = Some(now);

                if rapid_open {
                    state.score += 20;
                }

                let open = unsafe { event.data.open };
                let filename = std::str::from_utf8(&open.filename)
                    .unwrap_or("")
                    .trim_matches(char::from(0));

                if check_sensitive_extension(filename) {
                    state.score += 10;
                }

                if !state.is_bot && state.score >= self.threshold {
                    state.is_bot = true;
                    return Some(state.pid);
                }
            }
            EVENT_TYPE_UNLINK | EVENT_TYPE_UNLINKAT => {
                let state = self.processes.entry(event.pid).or_insert(ProcessState {
                    pid: event.pid,
                    score: 0,
                    comm: String::new(),
                    is_bot: false,
                    last_open_time: None,
                    open_count: 0,
                });

                state.score += 10;

                let filename = unsafe {
                    std::str::from_utf8(&event.data.unlink.filename)
                        .unwrap_or("")
                        .trim_matches(char::from(0))
                };

                if check_sensitive_extension(filename) {
                    state.score += 10;
                }

                if !state.is_bot && state.score >= self.threshold {
                    state.is_bot = true;
                    return Some(state.pid);
                }
            }
            _ => {}
        }

        None
    }
}

fn check_sensitive_extension(filename: &str) -> bool {
    let lower = filename.to_lowercase();
    lower.ends_with(".pdf") || lower.ends_with(".txt") || lower.ends_with(".doc")
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_common::*;

    #[test]
    fn test_scoring() {
        let mut analyzer = Analyzer::new(50);
        let mut event = GuardianEvent {
            event_type: EVENT_TYPE_EXEC,
            pid: 1234,
            data: EventData {
                exec: ExecEvent {
                    pid: 1234,
                    tgid: 1234,
                    comm: [0; 16],
                },
            },
        };

        // Mock a chromium process
        let comm = b"chromium\0";
        unsafe {
            event.data.exec.comm[..comm.len()].copy_from_slice(comm);
        }

        assert_eq!(analyzer.handle_event(event), Some(1234));
    }

    #[test]
    fn test_fork_inheritance() {
        let mut analyzer = Analyzer::new(50);

        // Identify parent as bot
        let mut exec_event = GuardianEvent {
            event_type: EVENT_TYPE_EXEC,
            pid: 100,
            data: EventData {
                exec: ExecEvent { pid: 100, tgid: 100, comm: [0; 16] }
            }
        };
        let comm = b"openclaw\0";
        unsafe { exec_event.data.exec.comm[..comm.len()].copy_from_slice(comm); }
        analyzer.handle_event(exec_event);

        // Fork event
        let fork_event = GuardianEvent {
            event_type: EVENT_TYPE_FORK,
            pid: 100,
            data: EventData {
                fork: ForkEvent { parent_pid: 100, child_pid: 101 }
            }
        };

        assert_eq!(analyzer.handle_event(fork_event), Some(101));
    }

    #[test]
    fn test_unlink_scoring() {
        let mut analyzer = Analyzer::new(30);
        let pid = 200;

        // Unlink 1: 10 base + 10 doc = 20
        let mut event1 = GuardianEvent {
            event_type: EVENT_TYPE_UNLINK,
            pid,
            data: EventData {
                unlink: UnlinkEvent { filename: [0; 64] }
            }
        };
        let file1 = b"secret.pdf\0";
        unsafe { event1.data.unlink.filename[..file1.len()].copy_from_slice(file1); }
        assert_eq!(analyzer.handle_event(event1), None);

        // Unlink 2: 10 base = 10. Total = 30. Should trigger.
        let mut event2 = GuardianEvent {
            event_type: EVENT_TYPE_UNLINKAT,
            pid,
            data: EventData {
                unlink: UnlinkEvent { filename: [0; 64] }
            }
        };
        let file2 = b"normal.log\0";
        unsafe { event2.data.unlink.filename[..file2.len()].copy_from_slice(file2); }
        assert_eq!(analyzer.handle_event(event2), Some(pid));
    }

    #[test]
    fn test_rapid_open_scoring() {
        let mut analyzer = Analyzer::new(20);
        let pid = 300;

        for _ in 0..10 {
            let event = GuardianEvent {
                event_type: EVENT_TYPE_OPEN,
                pid,
                data: EventData {
                    open: OpenEvent { pid, filename: [0; 64] }
                }
            };
            assert_eq!(analyzer.handle_event(event), None);
        }

        // 11th open should trigger 20 points
        let event = GuardianEvent {
            event_type: EVENT_TYPE_OPEN,
            pid,
            data: EventData {
                open: OpenEvent { pid, filename: [0; 64] }
            }
        };
        assert_eq!(analyzer.handle_event(event), Some(pid));
    }
}
