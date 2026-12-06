//! MockGraph: a hand-built graph for rule unit tests. Implements the same
//! ProcessGraph trait as A's real graph, so rules can't tell the difference.

use std::collections::HashMap;

use edr_core::{Event, NodeState, ProcKey, ProcNode, ProcessGraph};

#[derive(Default)]
pub struct MockGraph {
    nodes: HashMap<ProcKey, ProcNode>,
    events: HashMap<ProcKey, Vec<Event>>,
}

impl MockGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a live process. `start_ns` doubles as its exec time.
    pub fn proc(&mut self, pid: u32, start_ns: u64, parent: Option<ProcKey>, filename: &str, argv: &[&str], uid: u32) -> ProcKey {
        let key = ProcKey { pid, start_ns };
        self.nodes.insert(
            key,
            ProcNode {
                key,
                parent,
                uid,
                euid: None,
                comm: crate::util::base(filename).chars().take(15).collect(),
                filename: filename.into(),
                argv: argv.iter().map(|s| s.to_string()).collect(),
                argv_truncated: false,
                exec_ns: Some(start_ns),
                exec_history: Vec::new(),
                state: NodeState::Live,
            },
        );
        key
    }

    pub fn kill(&mut self, key: ProcKey, exit_ns: u64, exit_code: Option<i32>) {
        if let Some(n) = self.nodes.get_mut(&key) {
            n.state = NodeState::Dead { exit_ns, exit_code };
        }
    }

    pub fn push_event(&mut self, key: ProcKey, ev: Event) {
        self.events.entry(key).or_default().push(ev);
    }
}

impl ProcessGraph for MockGraph {
    fn node(&self, key: ProcKey) -> Option<&ProcNode> {
        self.nodes.get(&key)
    }
    fn ancestors(&self, key: ProcKey) -> Vec<&ProcNode> {
        let mut out = Vec::new();
        let mut cur = self.nodes.get(&key).and_then(|n| n.parent);
        while let Some(k) = cur {
            let Some(n) = self.nodes.get(&k) else { break };
            out.push(n);
            if n.key.pid == 1 || out.len() >= edr_core::MAX_ANCESTRY_DEPTH {
                break;
            }
            cur = n.parent;
        }
        out
    }
    fn children(&self, key: ProcKey) -> Vec<&ProcNode> {
        let mut v: Vec<&ProcNode> = self.nodes.values().filter(|n| n.parent == Some(key)).collect();
        v.sort_by_key(|n| n.key.start_ns);
        v
    }
    fn recent_events(&self, key: ProcKey) -> Vec<&Event> {
        self.events.get(&key).map(|v| v.iter().collect()).unwrap_or_default()
    }
    fn retention_ns(&self) -> u64 {
        300_000_000_000
    }
}
