//! R10 Unexpected Network Utility Execution (T1105).
//! Trigger: curl/wget/nc/socat/... exec'd in an unusual context:
//!   High:   web server or service ancestor, binary in a writable dir, or
//!           downloading into a writable dir (e.g. `-o /tmp/x`)
//!   Medium: started by a script runtime, or by a service account (uid 1-999)
//! A tool run by a person from a terminal with none of these is silent.

use edr_core::{Alert, Event, ProcKey, ProcessGraph, Rule, Severity};

use crate::util::*;

const MAX_DEPTH: usize = 4;
/// Approved admin/monitoring use, e.g.
/// Allow { exe: "curl", parent: Some("bash"), uid: Some(0), cmd_contains: Some("http://localhost/health") }
const ALLOW: &[Allow] = &[];

#[derive(Default)]
pub struct NetUtility;

impl Rule for NetUtility {
    fn id(&self) -> &str {
        "R10_UNEXPECTED_NET_UTILITY"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        let Event::Exec { ts_ns, filename, .. } = ev else { return vec![] };
        if !matches_any(filename, NETWORK_TOOLS) {
            return vec![];
        }
        let Some(key) = key else { return vec![] };
        let Some(me) = g.node(key) else { return vec![] };
        if allowed(ALLOW, g, me) || under_installer(g, key) {
            return vec![];
        }

        let mut high = Vec::new();
        let mut medium = Vec::new();
        if let Some(s) = ancestor_in(g, key, SERVICES, MAX_DEPTH) {
            high.push(format!("launched under service {}", base(&s.filename)));
        }
        if in_writable_dir(&me.filename) {
            high.push("binary in writable dir".to_string());
        }
        if me.argv.iter().skip(1).any(|a| in_writable_dir(a)) {
            high.push("downloads/writes into writable dir".to_string());
        }
        if let Some(p) = me.parent.and_then(|p| g.node(p)) {
            if is_runtime(p) {
                medium.push(format!("parent is script runtime {}", base(&p.filename)));
            }
        }
        if is_service_account(me.uid) {
            medium.push(format!("service account uid {}", me.uid));
        }
        if high.is_empty() && medium.is_empty() {
            return vec![];
        }
        let severity = if high.is_empty() { Severity::Medium } else { Severity::High };
        let reasons: Vec<String> = high.into_iter().chain(medium).collect();

        let cmd = cmdline(me);
        vec![alert(
            self.id(),
            severity,
            &["T1105"],
            *ts_ns,
            key,
            g,
            format!("Unexpected Network Utility Execution: {cmd} ({})", reasons.join("; ")),
            &[("utility_cmd", cmd), ("reasons", reasons.join("; ")), ("uid", me.uid.to_string())],
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;

    #[test]
    fn download_to_tmp_is_high() {
        let mut g = MockGraph::new();
        let zsh = g.proc(10, SEC, None, "/usr/bin/zsh", &["zsh"], 1000);
        let curl = g.proc(11, 2 * SEC, Some(zsh), "/usr/bin/curl", &["curl", "-s", "http://x/t.sh", "-o", "/tmp/t.sh"], 1000);
        let a = NetUtility.on_event(&exec_ev(&g, curl), Some(curl), &g);
        assert_eq!(a[0].severity, Severity::High);
    }

    #[test]
    fn python_parent_is_medium() {
        let mut g = MockGraph::new();
        let py = g.proc(10, SEC, None, "/usr/bin/python3", &["python3", "x.py"], 1000);
        let wget = g.proc(11, 2 * SEC, Some(py), "/usr/bin/wget", &["wget", "http://x"], 1000);
        let a = NetUtility.on_event(&exec_ev(&g, wget), Some(wget), &g);
        assert_eq!(a[0].severity, Severity::Medium);
    }

    #[test]
    fn curl_from_terminal_is_silent() {
        let mut g = MockGraph::new();
        let zsh = g.proc(10, SEC, None, "/usr/bin/zsh", &["zsh"], 1000);
        let curl = g.proc(11, 2 * SEC, Some(zsh), "/usr/bin/curl", &["curl", "-s", "http://example.com"], 1000);
        assert!(NetUtility.on_event(&exec_ev(&g, curl), Some(curl), &g).is_empty());
    }

    #[test]
    fn git_fetch_over_ssh_is_silent() {
        let mut g = MockGraph::new();
        let git = g.proc(10, SEC, None, "/usr/bin/git", &["git", "fetch"], 1000);
        let ssh = g.proc(11, 2 * SEC, Some(git), "/usr/bin/ssh", &["ssh", "git@github.com"], 1000);
        assert!(NetUtility.on_event(&exec_ev(&g, ssh), Some(ssh), &g).is_empty());
    }
}
