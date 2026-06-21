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

    fn update_bot_status(&mut self, pid: u32) -> Option<u32> {
        let threshold = self.threshold;
        let state = self.get_or_create_state(pid);
        if !state.is_bot && state.score >= threshold {
            state.is_bot = true;
            return Some(pid);
        }
        None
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
                let comm = std::str::from_utf8(&exec.comm)
                    .unwrap_or("")
                    .trim_matches(char::from(0));

                let state = self.get_or_create_state(event.pid);
                state.comm = comm.to_string();

                let comm_lower = comm.to_lowercase();
                if ["chromium", "firefox", "openclaw", "clawbot", "moltbot", "headless", "bot"]
                    .iter()
                    .any(|&keyword| comm_lower.contains(keyword))
                {
                    state.score += 50;
                }

                return self.update_bot_status(event.pid);
            }
            EVENT_TYPE_CONNECT => {
                let state = self.get_or_create_state(event.pid);
                state.score += 5;

                return self.update_bot_status(event.pid);
            }
            EVENT_TYPE_OPEN => {
                let path_event = unsafe { event.data.path };
                let filename = std::str::from_utf8(&path_event.filename)
                    .unwrap_or("")
                    .trim_matches(char::from(0));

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

                if filename.ends_with(".pdf") || filename.ends_with(".txt") || filename.ends_with(".doc") {
                    state.score += 10;
                }

                return self.update_bot_status(event.pid);
            }
            EVENT_TYPE_UNLINK | EVENT_TYPE_UNLINKAT => {
                let filename = if event.event_type == EVENT_TYPE_UNLINK {
                    let unlink = unsafe { event.data.unlink };
                    std::str::from_utf8(&unlink.filename)
                        .unwrap_or("")
                        .trim_matches(char::from(0))
                        .to_string()
                } else {
                    let unlinkat = unsafe { event.data.unlinkat };
                    std::str::from_utf8(&unlinkat.filename)
                        .unwrap_or("")
                        .trim_matches(char::from(0))
                        .to_string()
                };

                let state = self.get_or_create_state(event.pid);
                state.score += 10;

                if filename.ends_with(".pdf") || filename.ends_with(".txt") || filename.ends_with(".doc") {
                    state.score += 10;
                }

                return self.update_bot_status(event.pid);
            }
            _ => {}
        }

        None
    }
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

        let mut event = GuardianEvent {
            event_type: EVENT_TYPE_UNLINK,
            pid: 2000,
            data: EventData {
                unlink: PathEvent {
                    pid: 2000,
                    filename: [0; 64],
                }
            }
        };

        let filename = b"important_document.pdf\0";
        unsafe {
            event.data.unlink.filename[..filename.len()].copy_from_slice(filename);
        }

        // Unlink + sensitive extension = 20 points
        assert_eq!(analyzer.handle_event(event), None);

        // Another unlink = +10 points -> 30 points -> Bot!
        let mut event2 = GuardianEvent {
            event_type: EVENT_TYPE_UNLINK,
            pid: 2000,
            data: EventData {
                unlink: PathEvent {
                    pid: 2000,
                    filename: [0; 64],
                }
            }
        };
        let filename2 = b"other.log\0";
        unsafe {
            event2.data.unlink.filename[..filename2.len()].copy_from_slice(filename2);
        }

        assert_eq!(analyzer.handle_event(event2), Some(2000));
    }
}
