//! Process information models.
//! All read-only snapshots of process state.

use serde::{Deserialize, Serialize};

/// State of a process as reported by /proc/<pid>/stat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessState {
    Running,
    Sleeping,
    DiskSleep,
    Stopped,
    Zombie,
    TracingStop,
    Dead,
    Wakekill,
    Waking,
    Parked,
    Idle,
    Unknown(u8),
}

impl ProcessState {
    /// Parse the state character from /proc/<pid>/stat.
    pub fn from_char(c: char) -> Self {
        match c {
            'R' => ProcessState::Running,
            'S' => ProcessState::Sleeping,
            'D' => ProcessState::DiskSleep,
            'T' => ProcessState::Stopped,
            't' => ProcessState::TracingStop,
            'Z' => ProcessState::Zombie,
            'X' => ProcessState::Dead,
            'x' => ProcessState::Dead,
            'K' => ProcessState::Wakekill,
            'W' => ProcessState::Waking,
            'P' => ProcessState::Parked,
            'I' => ProcessState::Idle,
            other => ProcessState::Unknown(other as u8),
        }
    }
}

/// Read-only information about a single process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub executable: Option<String>,
    pub state: ProcessState,
    pub uid: Option<u32>,
    pub cpu_usage_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub start_time_secs: Option<u64>,
    pub thread_count: Option<usize>,
}

impl ProcessInfo {
    pub fn new(pid: u32, ppid: u32, name: impl Into<String>, state: ProcessState) -> Self {
        Self {
            pid,
            ppid,
            name: name.into(),
            executable: None,
            state,
            uid: None,
            cpu_usage_percent: None,
            memory_bytes: None,
            start_time_secs: None,
            thread_count: None,
        }
    }
}

/// Snapshot of all processes at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub processes: Vec<ProcessInfo>,
}

impl ProcessSnapshot {
    pub fn new(processes: Vec<ProcessInfo>) -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            processes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_info_default_fields() {
        let p = ProcessInfo::new(1, 0, "init", ProcessState::Running);
        assert_eq!(p.pid, 1);
        assert_eq!(p.ppid, 0);
        assert_eq!(p.name, "init");
        assert!(p.executable.is_none());
        assert_eq!(p.state, ProcessState::Running);
        assert!(p.cpu_usage_percent.is_none());
    }

    #[test]
    fn process_state_from_char_running() {
        assert_eq!(ProcessState::from_char('R'), ProcessState::Running);
    }

    #[test]
    fn process_state_from_char_sleeping() {
        assert_eq!(ProcessState::from_char('S'), ProcessState::Sleeping);
    }

    #[test]
    fn process_state_from_char_zombie() {
        assert_eq!(ProcessState::from_char('Z'), ProcessState::Zombie);
    }

    #[test]
    fn process_state_from_char_unknown() {
        assert!(matches!(
            ProcessState::from_char('?'),
            ProcessState::Unknown(_)
        ));
    }
}
