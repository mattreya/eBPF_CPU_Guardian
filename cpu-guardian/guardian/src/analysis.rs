use std::collections::HashMap;
use std::time::{Duration, Instant};
use guardian_common::{
    GuardianEvent, EVENT_TYPE_EXEC, EVENT_TYPE_CONNECT, EVENT_TYPE_OPEN,
    EVENT_TYPE_FORK, EVENT_TYPE_UNLINK, EVENT_TYPE_UNLINKAT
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

    fn update_bot_status(&mut self, pid: u32, threshold: u32) -> Option<u32> {
        let state = self.processes.get_mut(&pid)?;
        if !state.is_bot && state.score >= threshold {
            state.is_bot = true;
            return Some(pid);
        }
        None
    }

    pub fn handle_event(&mut self, event: GuardianEvent) -> Option<u32> {
        let threshold = self.threshold;
        match event.event_type {
            EVENT_TYPE_FORK => {
                let fork = unsafe { &event.data.fork };
                let is_bot = self.processes.get(&fork.parent_pid).map_or(false, |p| p.is_bot);

                self.processes.insert(fork.child_pid, ProcessState {
                    score: if is_bot { threshold } else { 0 },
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
                let state = self.get_or_create_state(event.pid);
                let exec = unsafe { &event.data.exec };
                let comm = std::str::from_utf8(&exec.filename)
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

                return self.update_bot_status(event.pid, threshold);
            }
            EVENT_TYPE_CONNECT => {
                let state = self.get_or_create_state(event.pid);
                state.score += 5;
                return self.update_bot_status(event.pid, threshold);
            }
            EVENT_TYPE_OPEN => {
                let state = self.get_or_create_state(event.pid);

                let now = Instant::now();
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

                let path = unsafe { &event.data.path };
                let filename = std::str::from_utf8(&path.filename)
                    .unwrap_or("")
                    .trim_matches(char::from(0));
                if check_sensitive_extension(filename) {
                    state.score += 10;
                }

                return self.update_bot_status(event.pid, threshold);
            }
            EVENT_TYPE_UNLINK | EVENT_TYPE_UNLINKAT => {
                let state = self.get_or_create_state(event.pid);
                state.score += 10;

                let path = unsafe { &event.data.path };
                let filename = std::str::from_utf8(&path.filename)
                    .unwrap_or("")
                    .trim_matches(char::from(0));
                if check_sensitive_extension(filename) {
                    state.score += 10;
                }

                return self.update_bot_status(event.pid, threshold);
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
                    filename: [0; 64],
                },
            },
        };

        // Mock a chromium process
        let comm = b"chromium\0";
        unsafe {
            event.data.exec.filename[..comm.len()].copy_from_slice(comm);
        }

        assert_eq!(analyzer.handle_event(event), Some(1234));
    }

    #[test]
    fn test_unlink_scoring() {
        let mut analyzer = Analyzer::new(20);
        let mut event = GuardianEvent {
            event_type: EVENT_TYPE_UNLINK,
            pid: 1234,
            data: EventData {
                path: PathEvent {
                    filename: [0; 64],
                },
            },
        };

        // Unlink a regular file
        let filename = b"random_file\0";
        unsafe {
            event.data.path.filename[..filename.len()].copy_from_slice(filename);
        }
        assert_eq!(analyzer.handle_event(event), None);

        // Unlink a sensitive file
        let mut event2 = GuardianEvent {
            event_type: EVENT_TYPE_UNLINKAT,
            pid: 1234,
            data: EventData {
                path: PathEvent {
                    filename: [0; 64],
                },
            },
        };
        let filename2 = b"secret.pdf\0";
        unsafe {
            event2.data.path.filename[..filename2.len()].copy_from_slice(filename2);
        }
        assert_eq!(analyzer.handle_event(event2), Some(1234));
    }

    #[test]
    fn test_fork_inheritance() {
        let mut analyzer = Analyzer::new(50);

        // Identify parent as bot
        let mut exec_event = GuardianEvent {
            event_type: EVENT_TYPE_EXEC,
            pid: 100,
            data: EventData {
                exec: ExecEvent { pid: 100, tgid: 100, filename: [0; 64] }
            }
        };
        let comm = b"openclaw\0";
        unsafe { exec_event.data.exec.filename[..comm.len()].copy_from_slice(comm); }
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
}
