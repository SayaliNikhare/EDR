//! R5 Rapid Child Process Burst (T1059).
//! Trigger: one parent (pid + start time, so pid reuse never merges parents)
//! has 20+ children that started within 10 s. One alert per parent per minute.
//! Build tools, browsers and package managers are excluded. Severity Medium.

use edr_core::{Alert, Event, ProcKey, ProcessGraph, Rule, Severity};

use crate::util::*;

const THRESHOLD: usize = 20;
const WINDOW_NS: u64 = 10 * SEC;
const COOLDOWN_NS: u64 = 60 * SEC;

#[derive(Default)]
pub struct ChildBurst {
    dedup: Dedup,
}

impl Rule for ChildBurst {
    fn id(&self) -> &str {
        "R5_CHILD_BURST"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        // A new child appears on Fork, or on Exec when the fork was never seen.
        let ts = ev.ts_ns();
        let Some(key) = key else { return vec![] };
        let Some(child) = g.node(key) else { return vec![] };
        let is_new_child = match ev {
            Event::Fork { .. } => true,
            Event::Exec { .. } => child.exec_history.is_empty(),
            _ => false,
        };
        if !is_new_child {
            return vec![];
        }
        let Some(pkey) = child.parent else { return vec![] };
        let Some(parent) = g.node(pkey) else { return vec![] };
        if is_kernel_thread(parent) || matches_any(&parent.filename, HIGH_VOLUME_PARENTS) || under_installer(g, pkey) {
            return vec![];
        }

        let recent: Vec<_> = g
            .children(pkey)
            .into_iter()
            .filter(|c| ts.saturating_sub(c.key.start_ns) <= WINDOW_NS)
            .collect();
        if recent.len() < THRESHOLD || !self.dedup.should_fire(pkey, ts, COOLDOWN_NS) {
            return vec![];
        }

        let first = recent.iter().map(|c| c.key.start_ns).min().unwrap_or(ts);
        let sample: Vec<String> = recent.iter().take(5).map(|c| cmdline(c)).collect();
        vec![alert(
            self.id(),
            Severity::Medium,
            &["T1059"],
            ts,
            pkey,
            g,
            format!("Rapid Child Process Burst: {} started {} children in {:.1} s", base(&parent.filename), recent.len(), (ts - first) as f64 / SEC as f64),
            &[
                ("parent", cmdline(parent)),
                ("count", recent.len().to_string()),
                ("window_s", format!("{:.1}", (ts - first) as f64 / SEC as f64)),
                ("sample_children", sample.join(" | ")),
                ("uid", parent.uid.to_string()),
            ],
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;

    fn burst(g: &mut MockGraph, parent: ProcKey, n: u32, spacing_ns: u64) -> Vec<Alert> {
        let mut rule = ChildBurst::default();
        let mut out = vec![];
        for i in 0..n {
            let start = parent.start_ns + SEC + i as u64 * spacing_ns;
            let c = g.proc(1000 + i, start, Some(parent), "/usr/bin/id", &["id"], 1000);
            out.extend(rule.on_event(&fork_ev(c, parent), Some(c), g));
        }
        out
    }

    #[test]
    fn twenty_children_in_ten_seconds_alerts_once() {
        let mut g = MockGraph::new();
        let p = g.proc(100, SEC, None, "/usr/bin/bash", &["bash", "probe.sh"], 1000);
        let a = burst(&mut g, p, 30, SEC / 10); // 30 children in 3 s
        assert_eq!(a.len(), 1, "one grouped alert, not one per child");
        assert_eq!(a[0].evidence["count"], "20");
    }

    #[test]
    fn slow_children_are_silent() {
        let mut g = MockGraph::new();
        let p = g.proc(100, SEC, None, "/usr/bin/bash", &["bash"], 1000);
        assert!(burst(&mut g, p, 30, 2 * SEC).is_empty()); // 1 child / 2 s
    }

    #[test]
    fn kernel_thread_burst_at_boot_is_excluded() {
        let mut g = MockGraph::new();
        let kthreadd = g.proc(2, SEC, None, "", &[], 0);
        assert!(burst(&mut g, kthreadd, 40, 1_000_000).is_empty()); // 40 kworkers in 40 ms
    }

    #[test]
    fn make_is_excluded() {
        let mut g = MockGraph::new();
        let p = g.proc(100, SEC, None, "/usr/bin/make", &["make", "-j8"], 1000);
        assert!(burst(&mut g, p, 30, SEC / 10).is_empty());
    }
}
