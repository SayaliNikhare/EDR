//! Helpers shared by all rules: program categories and alert building.

use std::collections::BTreeMap;

use edr_core::{Alert, ProcKey, ProcessGraph, Severity, CONTRACT_VERSION};

/// "/usr/bin/bash" -> "bash"
pub fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// True if `path`'s file name is one of `names`, allowing a version suffix:
/// "php-fpm8.2" matches "php-fpm", "python3.12" matches "python3".
pub fn matches_any(path: &str, names: &[&str]) -> bool {
    let b = base(path);
    names.iter().any(|n| b == *n || (b.starts_with(n) && !b[n.len()..].starts_with(char::is_alphabetic)))
}

// ---- Program categories: B fills these in from the rule documents ----
pub const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "busybox"];
pub const WEB_SERVERS: &[&str] = &["nginx", "apache2", "httpd", "php-fpm", "lighttpd", "gunicorn", "uwsgi"];
pub const SCRIPT_RUNTIMES: &[&str] = &["python", "python3", "perl", "ruby", "php", "node"];
pub const NETWORK_TOOLS: &[&str] = &["curl", "wget", "nc", "ncat", "socat", "ssh", "scp"];

/// Build an alert with the fields every rule fills the same way.
#[allow(clippy::too_many_arguments)]
pub fn alert(
    rule: &str,
    severity: Severity,
    mitre: &[&str],
    ts_ns: u64,
    key: ProcKey,
    g: &dyn ProcessGraph,
    detail: String,
    evidence: &[(&str, String)],
) -> Alert {
    Alert {
        rule: rule.into(),
        severity,
        mitre: mitre.iter().map(|s| s.to_string()).collect(),
        ts_ns,
        key,
        chain: g.chain(key),
        detail,
        evidence: evidence.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<BTreeMap<_, _>>(),
        contract_version: CONTRACT_VERSION.into(),
    }
}
