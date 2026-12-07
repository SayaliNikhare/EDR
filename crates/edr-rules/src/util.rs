//! Helpers shared by all rules: program categories, allowlists, ancestry
//! lookups, alert de-duplication and alert building.

use std::collections::{BTreeMap, HashMap};

use edr_core::{Alert, ProcKey, ProcNode, ProcessGraph, Severity, CONTRACT_VERSION};

pub const SEC: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Program categories (match on the executable's file name, never on comm)
// ---------------------------------------------------------------------------

pub const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "busybox"];
pub const WEB_SERVERS: &[&str] = &[
    "nginx", "apache2", "httpd", "php-fpm", "lighttpd", "caddy", "gunicorn", "uwsgi", "tomcat",
];
pub const SCRIPT_RUNTIMES: &[&str] = &["python", "python2", "python3", "perl", "ruby", "php", "node", "lua"];
pub const NETWORK_TOOLS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "scp", "sftp", "ssh", "rsync",
];
pub const DISCOVERY_TOOLS: &[&str] = &[
    "id", "whoami", "uname", "hostname", "hostnamectl", "ifconfig", "ip", "netstat", "ss", "ps", "w",
    "who", "last", "groups", "lsb_release", "env", "printenv", "getent", "arp", "route",
];
/// Daemons that should not normally start shells or tools (R4).
pub const SERVICES: &[&str] = &[
    "nginx", "apache2", "httpd", "php-fpm", "lighttpd", "caddy", "gunicorn", "uwsgi", "tomcat",
    "mysqld", "mariadbd", "postgres", "redis-server", "mongod", "memcached", "vsftpd", "proftpd",
    "smbd", "named", "dnsmasq", "exim4", "dovecot", "cupsd",
];
/// Build tools, package managers and installers. A process with one of these
/// as an ancestor is treated as known automation by most rules.
pub const INSTALLERS_AND_BUILD: &[&str] = &[
    "apt", "apt-get", "dpkg", "unattended-upgr", "snap", "flatpak", "pip", "pip3", "npm", "yarn", "pnpm",
    "cargo", "rustc", "rustup", "make", "cmake", "ninja", "gcc", "cc", "clang", "ld", "dkms", "git",
];
/// Processes that legitimately start many (short-lived) children (R5, R6).
pub const HIGH_VOLUME_PARENTS: &[&str] = &[
    "make", "ninja", "cargo", "rustc", "cc", "gcc", "clang", "firefox", "firefox-esr", "chrome",
    "chromium", "code", "pytest", "systemd", "dpkg", "apt", "apt-get",
];
/// Writable directories where executables and downloads are suspicious.
pub const WRITABLE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"];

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

pub fn is_shell(n: &ProcNode) -> bool {
    matches_any(&n.filename, SHELLS)
}
pub fn is_runtime(n: &ProcNode) -> bool {
    matches_any(&n.filename, SCRIPT_RUNTIMES)
}
pub fn is_shell_or_runtime(n: &ProcNode) -> bool {
    is_shell(n) || is_runtime(n)
}
/// kthreadd (pid 2) and kernel threads: they spawn bursts of kernel workers
/// at boot and under load, which is never an attack signal.
pub fn is_kernel_thread(n: &ProcNode) -> bool {
    n.key.pid == 2 || n.comm.starts_with("kthread")
}
pub fn in_writable_dir(path: &str) -> bool {
    WRITABLE_DIRS.iter().any(|d| path.starts_with(d))
}
/// uid 1..=999: system/service accounts (www-data is 33). 0 = root, 1000+ = people.
pub fn is_service_account(uid: u32) -> bool {
    (1..1000).contains(&uid)
}
pub fn cmdline(n: &ProcNode) -> String {
    if n.argv.is_empty() { n.filename.clone() } else { n.argv.join(" ") }
}

// ---------------------------------------------------------------------------
// Ancestry helpers
// ---------------------------------------------------------------------------

/// Nearest ancestor (within `max_depth`) whose executable is in `names`.
pub fn ancestor_in<'a>(g: &'a dyn ProcessGraph, key: ProcKey, names: &[&str], max_depth: usize) -> Option<&'a ProcNode> {
    g.ancestors(key).into_iter().take(max_depth).find(|n| matches_any(&n.filename, names))
}

/// True if any ancestor is an installer / build tool (known automation).
pub fn under_installer(g: &dyn ProcessGraph, key: ProcKey) -> bool {
    ancestor_in(g, key, INSTALLERS_AND_BUILD, edr_core::MAX_ANCESTRY_DEPTH).is_some()
}

/// When the process started running its current program (exec time, else fork time).
pub fn image_start_ns(n: &ProcNode) -> u64 {
    n.exec_ns.unwrap_or(n.key.start_ns)
}

// ---------------------------------------------------------------------------
// Allowlist: narrow exceptions, scoped by executable, parent, user and command
// ---------------------------------------------------------------------------

/// One exception. Every field that is Some must match. Keep entries narrow.
pub struct Allow {
    /// File name of the process the alert is about, e.g. "sh".
    pub exe: &'static str,
    /// File name of its direct parent, e.g. "php-fpm".
    pub parent: Option<&'static str>,
    pub uid: Option<u32>,
    /// Substring that must appear in the command line.
    pub cmd_contains: Option<&'static str>,
}

pub fn allowed(list: &[Allow], g: &dyn ProcessGraph, n: &ProcNode) -> bool {
    let parent = n.parent.and_then(|p| g.node(p));
    let cmd = cmdline(n);
    list.iter().any(|a| {
        matches_any(&n.filename, &[a.exe])
            && a.parent.is_none_or(|p| parent.is_some_and(|pn| matches_any(&pn.filename, &[p])))
            && a.uid.is_none_or(|u| u == n.uid)
            && a.cmd_contains.is_none_or(|c| cmd.contains(c))
    })
}

// ---------------------------------------------------------------------------
// De-duplication: at most one alert per key per cooldown
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Dedup {
    last: HashMap<ProcKey, u64>,
}

impl Dedup {
    /// True if `key` has not fired within `cooldown_ns` before `now_ns`.
    pub fn should_fire(&mut self, key: ProcKey, now_ns: u64, cooldown_ns: u64) -> bool {
        if let Some(&t) = self.last.get(&key) {
            if now_ns.saturating_sub(t) < cooldown_ns {
                return false;
            }
        }
        self.last.insert(key, now_ns);
        if self.last.len() > 10_000 {
            self.last.retain(|_, t| now_ns.saturating_sub(*t) < cooldown_ns);
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Alert building
// ---------------------------------------------------------------------------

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
