//! R6 Many Short-Lived Processes (T1082).
//! Trigger: one parent has 15+ children that each exited within 2 s of
//! starting, all exits inside 30 s. One alert per parent per minute.
//! Severity Low; Medium if most children are discovery/network tools.

use edr_core::{Alert, Event, NodeState, ProcKey, ProcNode, ProcessGraph, Rule, Severity};

use crate::util::*;

const THRESHOLD: usize = 15;
const MAX_LIFETIME_NS: u64 = 2 * SEC;
const WINDOW_NS: u64 = 30 * SEC;
const COOLDOWN_NS: u64 = 60 * SEC;

#[derive(Default)]
pub struct ShortLived {
    dedup: Dedup,
}

fn short_lived_exit(c: &ProcNode) -> Option<(u64, Option<i32>)> {
    match c.state {
        NodeState::Dead { exit_ns, exit_code } if exit_ns.saturating_sub(c.key.start_ns) <= MAX_LIFETIME_NS => {
            Some((exit_ns, exit_code))
        }
        _ => None,
    }
}

impl Rule for ShortLived {
    fn id(&self) -> &str {
        "R6_SHORT_LIVED_BURST"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        let Event::Exit { ts_ns, .. } = ev else { return vec![] };
        let Some(key) = key else { return vec![] };
        let Some(pkey) = g.node(key).and_then(|n| n.parent) else { return vec![] };
        let Some(parent) = g.node(pkey) else { return vec![] };
        if is_kernel_thread(parent) || matches_any(&parent.filename, HIGH_VOLUME_PARENTS) || under_installer(g, pkey) {
            return vec![];
        }

        let quick: Vec<(&ProcNode, u64, Option<i32>)> = g
            .children(pkey)
            .into_iter()
            .filter_map(|c| short_lived_exit(c).map(|(e, code)| (c, e, code)))
            .filter(|(_, exit_ns, _)| ts_ns.saturating_sub(*exit_ns) <= WINDOW_NS)
            .collect();
        if quick.len() < THRESHOLD || !self.dedup.should_fire(pkey, *ts_ns, COOLDOWN_NS) {
            return vec![];
        }

        let tools = quick
            .iter()
            .filter(|(c, _, _)| matches_any(&c.filename, DISCOVERY_TOOLS) || matches_any(&c.filename, NETWORK_TOOLS))
            .count();
        let severity = if tools * 2 >= quick.len() { Severity::Medium } else { Severity::Low };
        let avg_ms = quick.iter().map(|(c, e, _)| e - c.key.start_ns).sum::<u64>() / quick.len() as u64 / 1_000_000;
        let failed = quick.iter().filter(|(_, _, code)| matches!(code, Some(c) if *c != 0)).count();
        let sample: Vec<String> = quick.iter().take(5).map(|(c, _, _)| cmdline(c)).collect();

        vec![alert(
            self.id(),
            severity,
            &["T1082"],
            *ts_ns,
            pkey,
            g,
            format!("Repeated Short-Lived Process Activity: {} ran {} quick children", base(&parent.filename), quick.len()),
            &[
                ("parent", cmdline(parent)),
                ("count", quick.len().to_string()),
                ("avg_lifetime_ms", avg_ms.to_string()),
                ("nonzero_exit_codes", failed.to_string()),
                ("discovery_or_network_children", tools.to_string()),
                ("sample_children", sample.join(" | ")),
            ],
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;

    fn run(g: &mut MockGraph, parent: ProcKey, exe: &str, n: u32, lifetime_ns: u64) -> Vec<Alert> {
        let mut rule = ShortLived::default();
        let mut out = vec![];
        for i in 0..n {
            let start = parent.start_ns + SEC + i as u64 * (SEC / 2);
            let c = g.proc(2000 + i, start, Some(parent), exe, &[base(exe)], 1000);
            g.kill(c, start + lifetime_ns, Some(0));
            out.extend(rule.on_event(&exit_ev(c, start + lifetime_ns), Some(c), g));
        }
        out
    }

    #[test]
    fn fifteen_quick_discovery_children_alert_medium() {
        let mut g = MockGraph::new();
        let p = g.proc(100, SEC, None, "/usr/bin/bash", &["bash", "enum.sh"], 1000);
        let a = run(&mut g, p, "/usr/bin/id", 20, SEC / 10);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Medium);
    }

    #[test]
    fn quick_non_tools_alert_low() {
        let mut g = MockGraph::new();
        let p = g.proc(100, SEC, None, "/usr/bin/bash", &["bash"], 1000);
        let a = run(&mut g, p, "/usr/bin/true", 20, SEC / 10);
        assert_eq!(a[0].severity, Severity::Low);
    }

    #[test]
    fn long_running_children_are_silent() {
        let mut g = MockGraph::new();
        let p = g.proc(100, SEC, None, "/usr/bin/bash", &["bash"], 1000);
        assert!(run(&mut g, p, "/usr/bin/id", 20, 5 * SEC).is_empty());
    }
}
