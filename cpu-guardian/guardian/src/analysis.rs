use std::collections::HashMap;
use std::time::{Duration, Instant};
use guardian_common::{
    GuardianEvent, EVENT_TYPE_EXEC, EVENT_TYPE_CONNECT, EVENT_TYPE_OPEN, EVENT_TYPE_FORK,
    EVENT_TYPE_UNLINK, EVENT_TYPE_UNLINKAT
};

pub struct ProcessState {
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

    fn get_or_create_state(&mut self, pid: u32) -> &mut ProcessState {
        self.processes.entry(pid).or_insert(ProcessState {
            score: 0,
            comm: String::new(),
            is_bot: false,
            last_open_time: None,
            open_count: 0,
        })
    }

    fn update_bot_status(&mut self, pid: u32) -> bool {
        let threshold = self.threshold;
        if let Some(state) = self.processes.get_mut(&pid) {
            if !state.is_bot && state.score >= threshold {
                state.is_bot = true;
                return true;
            }
        }
        false
    }

    pub fn handle_event(&mut self, event: GuardianEvent) -> Option<u32> {
        match event.event_type {
            EVENT_TYPE_FORK => {
                let fork = unsafe { event.data.fork };
                let is_bot = self.processes.get(&fork.parent_pid).map_or(false, |p| p.is_bot);

                self.processes.insert(fork.child_pid, ProcessState {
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
                let exec = unsafe { event.data.exec };
                let state = self.get_or_create_state(event.pid);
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

                if self.update_bot_status(event.pid) {
                    return Some(event.pid);
                }
            }
            EVENT_TYPE_CONNECT => {
                let state = self.get_or_create_state(event.pid);
                state.score += 5;

                if self.update_bot_status(event.pid) {
                    return Some(event.pid);
                }
            }
            EVENT_TYPE_OPEN => {
                let now = Instant::now();
                let state = self.get_or_create_state(event.pid);

                if let Some(last) = state.last_open_time {
                    if now.duration_since(last) < Duration::from_millis(100) {
                        state.open_count += 1;
                        if state.open_count > 10 {
                            state.score += 20;
                        }
                    } else {
                        state.open_count = 0;
                    }
                }
                state.last_open_time = Some(now);

                let open = unsafe { &event.data.open };
                let filename = std::str::from_utf8(&open.filename)
                    .unwrap_or("")
                    .trim_matches(char::from(0));

                if check_sensitive_extension(filename) {
                    state.score += 10;
                }

                if self.update_bot_status(event.pid) {
                    return Some(event.pid);
                }
            }
            EVENT_TYPE_UNLINK | EVENT_TYPE_UNLINKAT => {
                let state = self.get_or_create_state(event.pid);
                state.score += 10;

                let filename = unsafe {
                    if event.event_type == EVENT_TYPE_UNLINK {
                        std::str::from_utf8(&event.data.unlink.filename)
                    } else {
                        std::str::from_utf8(&event.data.unlinkat.filename)
                    }
                }
                .unwrap_or("")
                .trim_matches(char::from(0));

                if check_sensitive_extension(filename) {
                    state.score += 10;
                }

                if self.update_bot_status(event.pid) {
                    return Some(event.pid);
                }
            }
            _ => {}
        }

        None
    }
}

fn check_sensitive_extension(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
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
        let pid = 2000;

        // Base unlink score (10 points)
        let mut event = GuardianEvent {
            event_type: EVENT_TYPE_UNLINK,
            pid,
            data: EventData {
                unlink: PathEvent { pid, filename: [0; 64] }
            }
        };
        analyzer.handle_event(event);
        assert_eq!(analyzer.processes.get(&pid).unwrap().score, 10);

        // Document unlink score (10 + 10 points)
        let filename = b"secret.pdf\0";
        unsafe {
            event.data.unlink.filename[..filename.len()].copy_from_slice(filename);
        }
        assert_eq!(analyzer.handle_event(event), Some(pid)); // 10 + 20 = 30 (threshold)
        assert_eq!(analyzer.processes.get(&pid).unwrap().score, 30);
    }
}
