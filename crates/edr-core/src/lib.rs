//! edr-core: the frozen contract between the graph (Person A) and the rules (Person B).
//!
//! Change only through a joint `core/*` PR approved by both. Bump CONTRACT_VERSION
//! on every change so a mismatch is obvious in logs and alerts.
//!
//! Units and clocks (fixed for the whole project):
//! - Every `*_ns` field is nanoseconds since boot.
//! - `ProcKey::start_ns` is the kernel's process start time converted to ns
//!   (Month 1 stores clock ticks: ns = ticks * 10_000_000 with CLK_TCK = 100).
//! - "pid" always means the thread-group id (tgid). Threads never become nodes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const CONTRACT_VERSION: &str = "0.2.0";

// ---------------------------------------------------------------------------
// Process identity
// ---------------------------------------------------------------------------

/// Identity of one process instance. A reused pid always gets a different key.
#[derive(Clone, Copy, Hash, Eq, PartialEq, Ord, PartialOrd, Debug, Serialize, Deserialize)]
pub struct ProcKey {
    pub pid: u32,
    pub start_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeState {
    Live,
    /// `exit_code` is None until the collector captures it.
    Dead { exit_ns: u64, exit_code: Option<i32> },
    /// Known to exist, never seen starting (pre-agent process or lost event).
    Placeholder,
}

/// One process as the graph sees it. Plain struct so B's mock graph can build it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcNode {
    pub key: ProcKey,
    /// Original parent, set at fork time and never reparented.
    pub parent: Option<ProcKey>,
    pub uid: u32,
    /// Effective uid if known (differs from uid after a setuid exec like sudo).
    pub euid: Option<u32>,
    pub comm: String,
    /// Full path of the current image. Rules should match on this, not `comm`.
    pub filename: String,
    pub argv: Vec<String>,
    /// True if the collector cut any argument short.
    pub argv_truncated: bool,
    /// When the current image was exec'd. None = never exec'd (fork-only child).
    pub exec_ns: Option<u64>,
    /// Earlier images of this pid, oldest first.
    pub exec_history: Vec<String>,
    pub state: NodeState,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Events from the collector, one JSON object per line with a "type" tag.
///
/// `#[non_exhaustive]`: new event types can be added later without breaking
/// any rule, because every `match` outside this crate must have a `_` arm.
///
/// `start_ns: Option<u64>` on per-process events: None means the collector did
/// not send it; the graph then uses the pid's newest live process.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A new process. Carries the CHILD's pid and start time.
    Fork {
        ts_ns: u64,
        pid: u32,
        ppid: u32,
        start_ns: u64,
        #[serde(default)]
        parent_start_ns: Option<u64>,
        #[serde(default)]
        uid: u32,
    },
    /// A successful execve: same process, new image.
    Exec {
        ts_ns: u64,
        pid: u32,
        ppid: u32,
        start_ns: u64,
        #[serde(default)]
        uid: u32,
        #[serde(default)]
        euid: Option<u32>,
        comm: String,
        filename: String,
        #[serde(default)]
        argv: Vec<String>,
        #[serde(default)]
        argv_truncated: bool,
    },
    /// Whole process exited (group_dead), not a single thread.
    Exit {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        #[serde(default)]
        exit_code: Option<i32>,
    },
    Open {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        /// As passed to openat. Relative if `dfd` is set and path doesn't start with '/'.
        path: String,
        #[serde(default)]
        dfd: Option<i32>,
        #[serde(default)]
        flags: i64,
        /// Syscall result: fd on success, negative errno on failure. None = not captured.
        #[serde(default)]
        ret: Option<i64>,
    },
    FileWrite {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        /// None until the collector resolves fd -> path.
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        fd: Option<i32>,
        #[serde(default)]
        bytes: u64,
    },
    Connect {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        /// Empty for AF_UNIX.
        #[serde(default)]
        daddr: String,
        #[serde(default)]
        dport: u16,
        /// AF_UNIX = 1, AF_INET = 2, AF_INET6 = 10.
        #[serde(default)]
        family: u16,
    },
    // ---- reserved for Month 3 collector hooks; the graph already routes them ----
    Unlink {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        path: String,
    },
    Rename {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        old_path: String,
        new_path: String,
    },
    Chmod {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        path: String,
        mode: u32,
    },
    /// uid/euid change on a running process (setuid, setresuid, ...).
    Setuid {
        ts_ns: u64,
        pid: u32,
        #[serde(default)]
        start_ns: Option<u64>,
        old_uid: u32,
        new_uid: u32,
        old_euid: u32,
        new_euid: u32,
    },
}

impl Event {
    pub fn ts_ns(&self) -> u64 {
        match self {
            Event::Fork { ts_ns, .. }
            | Event::Exec { ts_ns, .. }
            | Event::Exit { ts_ns, .. }
            | Event::Open { ts_ns, .. }
            | Event::FileWrite { ts_ns, .. }
            | Event::Connect { ts_ns, .. }
            | Event::Unlink { ts_ns, .. }
            | Event::Rename { ts_ns, .. }
            | Event::Chmod { ts_ns, .. }
            | Event::Setuid { ts_ns, .. } => *ts_ns,
        }
    }

    /// The process the event is about. For Fork this is the child.
    pub fn pid(&self) -> u32 {
        match self {
            Event::Fork { pid, .. }
            | Event::Exec { pid, .. }
            | Event::Exit { pid, .. }
            | Event::Open { pid, .. }
            | Event::FileWrite { pid, .. }
            | Event::Connect { pid, .. }
            | Event::Unlink { pid, .. }
            | Event::Rename { pid, .. }
            | Event::Chmod { pid, .. }
            | Event::Setuid { pid, .. } => *pid,
        }
    }

    /// Start time of the process the event is about, if the collector sent it.
    pub fn start_ns(&self) -> Option<u64> {
        match self {
            Event::Fork { start_ns, .. } | Event::Exec { start_ns, .. } => Some(*start_ns).filter(|s| *s != 0),
            Event::Exit { start_ns, .. }
            | Event::Open { start_ns, .. }
            | Event::FileWrite { start_ns, .. }
            | Event::Connect { start_ns, .. }
            | Event::Unlink { start_ns, .. }
            | Event::Rename { start_ns, .. }
            | Event::Chmod { start_ns, .. }
            | Event::Setuid { start_ns, .. } => start_ns.filter(|s| *s != 0),
        }
    }

    /// Short name for logs and allowlists: "exec", "connect", ...
    pub fn kind(&self) -> &'static str {
        match self {
            Event::Fork { .. } => "fork",
            Event::Exec { .. } => "exec",
            Event::Exit { .. } => "exit",
            Event::Open { .. } => "open",
            Event::FileWrite { .. } => "file_write",
            Event::Connect { .. } => "connect",
            Event::Unlink { .. } => "unlink",
            Event::Rename { .. } => "rename",
            Event::Chmod { .. } => "chmod",
            Event::Setuid { .. } => "setuid",
        }
    }
}

// ---------------------------------------------------------------------------
// Graph query surface (A implements, B's mock implements, rules call)
// ---------------------------------------------------------------------------

pub const MAX_ANCESTRY_DEPTH: usize = 64;

pub trait ProcessGraph {
    fn node(&self, key: ProcKey) -> Option<&ProcNode>;
    /// Parent first, up to init (pid 1), a missing link or MAX_ANCESTRY_DEPTH.
    fn ancestors(&self, key: ProcKey) -> Vec<&ProcNode>;
    /// Direct children still in the graph (live, or dead within retention).
    fn children(&self, key: ProcKey) -> Vec<&ProcNode>;
    /// This process's recent events, oldest first, at most the per-process cap.
    fn recent_events(&self, key: ProcKey) -> Vec<&Event>;
    /// How long dead processes stay queryable. Rules with longer windows must keep their own state.
    fn retention_ns(&self) -> u64;

    /// Root-first chain like ["sshd(700)", "bash(812)", "curl(901)"]. Provided.
    fn chain(&self, key: ProcKey) -> Vec<String> {
        let mut v: Vec<String> =
            self.ancestors(key).into_iter().rev().map(|n| format!("{}({})", n.comm, n.key.pid)).collect();
        if let Some(n) = self.node(key) {
            v.push(format!("{}({})", n.comm, n.key.pid));
        }
        v
    }
}

// ---------------------------------------------------------------------------
// Rules and alerts
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// One line in the alerts file (JSON Lines).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alert {
    /// e.g. "R1_WEBSHELL_EXEC"
    pub rule: String,
    pub severity: Severity,
    /// e.g. ["T1059.004", "T1505.003"]
    pub mitre: Vec<String>,
    pub ts_ns: u64,
    pub key: ProcKey,
    /// Root-first process chain (use ProcessGraph::chain).
    pub chain: Vec<String>,
    /// One human-readable sentence.
    pub detail: String,
    /// Rule-specific fields: "cmdline", "parent", "daddr", "count", ...
    pub evidence: BTreeMap<String, String>,
    pub contract_version: String,
}

/// A detection rule. `&mut self` so rules can keep counters and windows.
/// `Send` so rules can run on the graph thread.
pub trait Rule: Send {
    fn id(&self) -> &str;

    /// Called for every event, after the graph has ingested it.
    /// `key` is the process the graph attributed the event to (None if dropped).
    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, graph: &dyn ProcessGraph) -> Vec<Alert>;

    /// Called about once a second with the latest event time. For rules whose
    /// condition completes later (e.g. "children that exit within 2 s").
    fn on_tick(&mut self, _now_ns: u64, _graph: &dyn ProcessGraph) -> Vec<Alert> {
        Vec::new()
    }
}
