//! R8 Shell Process Initiating Network Connection (T1105, T1059).
//! Trigger: an IPv4/IPv6 connect from a shell/interpreter, or from a process
//! whose nearest shell/interpreter ancestor started within the last 30 s.
//! DNS lookups (port 53) are ignored, so the alert shows the real destination.
//! One alert per process.
//! Severity High.

use edr_core::{Alert, Event, ProcKey, ProcNode, ProcessGraph, Rule, Severity};

use crate::util::*;

const WINDOW_NS: u64 = 30 * SEC;
const MAX_DEPTH: usize = 4;
const ALLOW: &[Allow] = &[];

#[derive(Default)]
pub struct ShellConnect {
    dedup: Dedup,
}

impl Rule for ShellConnect {
    fn id(&self) -> &str {
        "R8_SHELL_CONNECT"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        let Event::Connect { ts_ns, daddr, dport, family, .. } = ev else { return vec![] };
        if !matches!(family, 2 | 10) || *dport == 53 {
            return vec![];
        }
        let Some(key) = key else { return vec![] };
        let Some(me) = g.node(key) else { return vec![] };
        if allowed(ALLOW, g, me) || under_installer(g, key) {
            return vec![];
        }
        // the process itself, then its ancestors
        let interp: Option<&ProcNode> = std::iter::once(me)
            .chain(g.ancestors(key).into_iter().take(MAX_DEPTH))
            .find(|n| is_shell_or_runtime(n));
        let Some(interp) = interp else { return vec![] };
        if ts_ns.saturating_sub(image_start_ns(interp)) > WINDOW_NS {
            return vec![];
        }
        if !self.dedup.should_fire(key, *ts_ns, u64::MAX) {
            return vec![];
        }

        let cmd = cmdline(me);
        vec![alert(
            self.id(),
            Severity::High,
            &["T1105", "T1059"],
            *ts_ns,
            key,
            g,
            format!("Shell/Script Process Made Outbound Connection: {cmd} -> {daddr}:{dport}"),
            &[
                ("destination", format!("{daddr}:{dport}")),
                ("family", if *family == 10 { "ipv6".into() } else { "ipv4".into() }),
                ("process_cmd", cmd),
                ("interpreter", cmdline(interp)),
                ("uid", me.uid.to_string()),
                ("writable_dir", in_writable_dir(&me.filename).to_string()),
            ],
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;

    #[test]
    fn fresh_shell_child_connect_alerts_once() {
        let mut g = MockGraph::new();
        let sh = g.proc(10, 100 * SEC, None, "/usr/bin/sh", &["sh", "-c", "curl x | sh"], 33);
        let curl = g.proc(11, 101 * SEC, Some(sh), "/usr/bin/curl", &["curl", "x"], 33);
        let mut r = ShellConnect::default();
        let a = r.on_event(&connect_ev(curl, 102 * SEC, "203.0.113.9", 80), Some(curl), &g);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].evidence["destination"], "203.0.113.9:80");
        assert!(r.on_event(&connect_ev(curl, 103 * SEC, "203.0.113.9", 80), Some(curl), &g).is_empty());
    }

    #[test]
    fn curl_typed_in_old_terminal_is_silent() {
        let mut g = MockGraph::new();
        let zsh = g.proc(10, SEC, None, "/usr/bin/zsh", &["zsh"], 1000);
        let curl = g.proc(11, 900 * SEC, Some(zsh), "/usr/bin/curl", &["curl", "x"], 1000);
        let a = ShellConnect::default().on_event(&connect_ev(curl, 901 * SEC, "93.184.216.34", 443), Some(curl), &g);
        assert!(a.is_empty());
    }

    #[test]
    fn dns_lookups_are_skipped_and_real_destination_reported() {
        let mut g = MockGraph::new();
        let sh = g.proc(10, 100 * SEC, None, "/usr/bin/sh", &["sh", "-c", "curl x"], 1000);
        let curl = g.proc(11, 101 * SEC, Some(sh), "/usr/bin/curl", &["curl", "x"], 1000);
        let mut r = ShellConnect::default();
        assert!(r.on_event(&connect_ev(curl, 102 * SEC, "127.0.0.53", 53), Some(curl), &g).is_empty());
        assert!(r.on_event(&connect_ev(curl, 102 * SEC, "8.8.8.8", 53), Some(curl), &g).is_empty());
        let a = r.on_event(&connect_ev(curl, 103 * SEC, "93.184.216.34", 80), Some(curl), &g);
        assert_eq!(a[0].evidence["destination"], "93.184.216.34:80");
    }
}
