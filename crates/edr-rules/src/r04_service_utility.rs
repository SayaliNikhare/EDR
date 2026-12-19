//! R4 Service Process Launching Unusual Utility (T1059, T1082).
//! Trigger: a configured service/daemon (util::SERVICES) is the direct parent
//! of a shell, interpreter, network tool or discovery utility.
//! Web server -> shell is left to R1 to avoid duplicate alerts. Severity Medium.

use edr_core::{Alert, Event, ProcKey, ProcessGraph, Rule, Severity};

use crate::util::*;

/// Approved service helpers, e.g. logrotate run by a service.
const ALLOW: &[Allow] = &[];

#[derive(Default)]
pub struct ServiceUtility;

impl Rule for ServiceUtility {
    fn id(&self) -> &str {
        "R4_SERVICE_UNUSUAL_UTILITY"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        let Event::Exec { ts_ns, filename, .. } = ev else { return vec![] };
        let category = if matches_any(filename, SHELLS) {
            "shell"
        } else if matches_any(filename, SCRIPT_RUNTIMES) {
            "interpreter"
        } else if matches_any(filename, NETWORK_TOOLS) {
            "network tool"
        } else if matches_any(filename, DISCOVERY_TOOLS) {
            "discovery utility"
        } else {
            return vec![];
        };
        let Some(key) = key else { return vec![] };
        let Some(me) = g.node(key) else { return vec![] };
        let Some(parent) = me.parent.and_then(|p| g.node(p)) else { return vec![] };
        if !matches_any(&parent.filename, SERVICES) || allowed(ALLOW, g, me) {
            return vec![];
        }
        if category == "shell" && matches_any(&parent.filename, WEB_SERVERS) {
            return vec![]; // R1 covers this
        }

        let cmd = cmdline(me);
        vec![alert(
            self.id(),
            Severity::Medium,
            &["T1059", "T1082"],
            *ts_ns,
            key,
            g,
            format!("Service Launched Unusual Utility: {} -> {cmd}", base(&parent.filename)),
            &[
                ("service", parent.filename.clone()),
                ("service_pid", parent.key.pid.to_string()),
                ("child_category", category.into()),
                ("child_cmd", cmd),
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
    fn mysqld_runs_id_alerts() {
        let mut g = MockGraph::new();
        let db = g.proc(500, 10, None, "/usr/sbin/mysqld", &["mysqld"], 112);
        let id = g.proc(501, 20, Some(db), "/usr/bin/id", &["id"], 112);
        let a = ServiceUtility.on_event(&exec_ev(&g, id), Some(id), &g);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].evidence["child_category"], "discovery utility");
    }

    #[test]
    fn nginx_runs_curl_alerts_but_nginx_shell_is_left_to_r1() {
        let mut g = MockGraph::new();
        let nginx = g.proc(700, 10, None, "/usr/sbin/nginx", &["nginx"], 33);
        let curl = g.proc(701, 20, Some(nginx), "/usr/bin/curl", &["curl", "x"], 33);
        let sh = g.proc(702, 30, Some(nginx), "/usr/bin/sh", &["sh"], 33);
        assert_eq!(ServiceUtility.on_event(&exec_ev(&g, curl), Some(curl), &g).len(), 1);
        assert!(ServiceUtility.on_event(&exec_ev(&g, sh), Some(sh), &g).is_empty());
    }

    #[test]
    fn non_service_parent_is_silent() {
        let mut g = MockGraph::new();
        let zsh = g.proc(10, 1, None, "/usr/bin/zsh", &["zsh"], 1000);
        let id = g.proc(11, 2, Some(zsh), "/usr/bin/id", &["id"], 1000);
        assert!(ServiceUtility.on_event(&exec_ev(&g, id), Some(id), &g).is_empty());
    }
}
