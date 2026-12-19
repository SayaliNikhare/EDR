//! R3 Suspicious Multi-Stage Process Chain (T1059).
//! Trigger: a network or discovery utility is exec'd, its parent AND
//! grandparent are shells/interpreters, and both started within the last
//! 60 s (rapid sequential launches), e.g. python -> sh -> id.
//! An old interactive terminal as grandparent does not count. Severity High.

use edr_core::{Alert, Event, ProcKey, ProcessGraph, Rule, Severity};

use crate::util::*;

const WINDOW_NS: u64 = 60 * SEC;
const ALLOW: &[Allow] = &[];

#[derive(Default)]
pub struct MultiStageChain;

impl Rule for MultiStageChain {
    fn id(&self) -> &str {
        "R3_MULTISTAGE_CHAIN"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        let Event::Exec { ts_ns, filename, .. } = ev else { return vec![] };
        if !matches_any(filename, NETWORK_TOOLS) && !matches_any(filename, DISCOVERY_TOOLS) {
            return vec![];
        }
        let Some(key) = key else { return vec![] };
        let Some(me) = g.node(key) else { return vec![] };
        if allowed(ALLOW, g, me) || under_installer(g, key) {
            return vec![];
        }
        let anc = g.ancestors(key);
        let (Some(p1), Some(p2)) = (anc.first(), anc.get(1)) else { return vec![] };
        let fresh = |n: &edr_core::ProcNode| ts_ns.saturating_sub(image_start_ns(n)) <= WINDOW_NS;
        if !(is_shell_or_runtime(p1) && is_shell_or_runtime(p2) && fresh(p1) && fresh(p2)) {
            return vec![];
        }

        let ordered: Vec<String> = [*p2, *p1, me].iter().map(|n| format!("{} [{}]", base(&n.filename), cmdline(n))).collect();
        vec![alert(
            self.id(),
            Severity::High,
            &["T1059"],
            *ts_ns,
            key,
            g,
            format!("Suspicious Multi-Stage Process Chain: {}", ordered.join(" -> ")),
            &[
                ("stages", ordered.join(" -> ")),
                ("root", anc.last().map(|n| n.filename.clone()).unwrap_or_default()),
                ("utility_cmd", cmdline(me)),
                ("uid", me.uid.to_string()),
            ],
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;

    #[test]
    fn python_sh_id_alerts() {
        let mut g = MockGraph::new();
        let zsh = g.proc(10, SEC, None, "/usr/bin/zsh", &["zsh"], 1000);
        let py = g.proc(20, 100 * SEC, Some(zsh), "/usr/bin/python3", &["python3", "x.py"], 1000);
        let sh = g.proc(21, 101 * SEC, Some(py), "/usr/bin/sh", &["sh", "-c", "id"], 1000);
        let id = g.proc(22, 102 * SEC, Some(sh), "/usr/bin/id", &["id"], 1000);
        let a = MultiStageChain.on_event(&exec_ev(&g, id), Some(id), &g);
        assert_eq!(a.len(), 1);
        assert!(a[0].evidence["stages"].starts_with("python3"));
    }

    #[test]
    fn typing_id_in_old_terminal_is_silent() {
        let mut g = MockGraph::new();
        let term = g.proc(5, SEC, None, "/usr/bin/qterminal", &["qterminal"], 1000);
        let zsh = g.proc(10, 2 * SEC, Some(term), "/usr/bin/zsh", &["zsh"], 1000);
        let bash = g.proc(20, 500 * SEC, Some(zsh), "/usr/bin/bash", &["bash", "-c", "id"], 1000);
        let id = g.proc(21, 501 * SEC, Some(bash), "/usr/bin/id", &["id"], 1000);
        assert!(MultiStageChain.on_event(&exec_ev(&g, id), Some(id), &g).is_empty());
    }

    #[test]
    fn non_utility_is_silent() {
        let mut g = MockGraph::new();
        let py = g.proc(20, 100 * SEC, None, "/usr/bin/python3", &["python3"], 1000);
        let sh = g.proc(21, 101 * SEC, Some(py), "/usr/bin/sh", &["sh"], 1000);
        let ls = g.proc(22, 102 * SEC, Some(sh), "/usr/bin/ls", &["ls"], 1000);
        assert!(MultiStageChain.on_event(&exec_ev(&g, ls), Some(ls), &g).is_empty());
    }
}
