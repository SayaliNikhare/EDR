//! R1 Web Server Spawning a Shell (T1059).
//! Trigger: exec of a shell whose ancestors include a web server, or whose own
//! pid ran a web server before exec'ing the shell. Severity High.

use edr_core::{Alert, Event, ProcKey, ProcessGraph, Rule, Severity};

use crate::util::*;

/// Approved maintenance scripts, scoped narrowly. Example:
/// Allow { exe: "sh", parent: Some("php-fpm"), uid: Some(33), cmd_contains: Some("/usr/local/bin/cache-clear") }
const ALLOW: &[Allow] = &[];

#[derive(Default)]
pub struct WebshellExec;

impl Rule for WebshellExec {
    fn id(&self) -> &str {
        "R1_WEBSHELL_EXEC"
    }

    fn on_event(&mut self, ev: &Event, key: Option<ProcKey>, g: &dyn ProcessGraph) -> Vec<Alert> {
        let Event::Exec { ts_ns, filename, .. } = ev else { return vec![] };
        if !matches_any(filename, SHELLS) {
            return vec![];
        }
        let Some(key) = key else { return vec![] };
        let Some(me) = g.node(key) else { return vec![] };
        if allowed(ALLOW, g, me) {
            return vec![];
        }

        let web = ancestor_in(g, key, WEB_SERVERS, edr_core::MAX_ANCESTRY_DEPTH)
            .map(|n| (n.filename.clone(), n.key.pid.to_string()))
            .or_else(|| {
                me.exec_history.iter().find(|h| matches_any(h, WEB_SERVERS)).map(|h| (h.clone(), key.pid.to_string()))
            });
        let Some((web, web_pid)) = web else { return vec![] };

        let cmd = cmdline(me);
        vec![alert(
            self.id(),
            Severity::High,
            &["T1059", "T1059.004"],
            *ts_ns,
            key,
            g,
            format!("Web Service Spawned Shell: {} -> {cmd}", base(&web)),
            &[("web_server", web), ("web_pid", web_pid), ("cmdline", cmd), ("uid", me.uid.to_string())],
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;

    #[test]
    fn nginx_to_sh_alerts() {
        let mut g = MockGraph::new();
        let nginx = g.proc(700, 10, None, "/usr/sbin/nginx", &["nginx"], 33);
        let worker = g.proc(701, 20, Some(nginx), "/usr/sbin/nginx", &["nginx: worker"], 33);
        let sh = g.proc(800, 30, Some(worker), "/usr/bin/sh", &["sh", "-c", "id"], 33);
        let a = WebshellExec.on_event(&exec_ev(&g, sh), Some(sh), &g);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].chain, ["nginx(700)", "nginx(701)", "sh(800)"]);
        assert_eq!(a[0].evidence["web_server"], "/usr/sbin/nginx");
    }

    #[test]
    fn php_fpm_versioned_name_alerts() {
        let mut g = MockGraph::new();
        let php = g.proc(600, 10, None, "/usr/sbin/php-fpm8.2", &["php-fpm: pool www"], 33);
        let sh = g.proc(610, 20, Some(php), "/usr/bin/dash", &["sh", "-c", "whoami"], 33);
        assert_eq!(WebshellExec.on_event(&exec_ev(&g, sh), Some(sh), &g).len(), 1);
    }

    #[test]
    fn terminal_shell_is_silent() {
        let mut g = MockGraph::new();
        let term = g.proc(4289, 10, None, "/usr/bin/qterminal", &["qterminal"], 1000);
        let zsh = g.proc(4297, 20, Some(term), "/usr/bin/zsh", &["zsh"], 1000);
        assert!(WebshellExec.on_event(&exec_ev(&g, zsh), Some(zsh), &g).is_empty());
    }

    #[test]
    fn non_shell_child_is_silent() {
        let mut g = MockGraph::new();
        let nginx = g.proc(700, 10, None, "/usr/sbin/nginx", &["nginx"], 33);
        let cat = g.proc(801, 20, Some(nginx), "/usr/bin/cat", &["cat"], 33);
        assert!(WebshellExec.on_event(&exec_ev(&g, cat), Some(cat), &g).is_empty());
    }
}
