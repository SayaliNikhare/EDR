//! Detection rules (Person B). One file per rule, registered in `all_rules()`.
//!
//! To add a rule:
//!   1. Create `src/rNN_name.rs` with a struct that implements `edr_core::Rule`.
//!   2. Add `pub mod rNN_name;` below.
//!   3. Add `Box::new(rNN_name::YourRule::default())` to `all_rules()`.
//!   4. Write "should alert" and "should stay quiet" tests with `mock::MockGraph`.

pub mod mock;
pub mod util;

pub mod r01_webshell;
pub mod r02_runtime_shell;
pub mod r03_multistage;
pub mod r04_service_utility;
pub mod r05_child_burst;
pub mod r06_short_lived;
pub mod r08_shell_connect;
pub mod r10_net_utility;

use edr_core::Rule;

/// Every enabled rule (Month 2 scope). The engine runs exactly this list.
/// Deferred: R7, R9, R11 (stretch) and R12-R16 (need new collector hooks).
pub fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(r01_webshell::WebshellExec),
        Box::new(r02_runtime_shell::RuntimeShell),
        Box::new(r03_multistage::MultiStageChain),
        Box::new(r04_service_utility::ServiceUtility),
        Box::new(r05_child_burst::ChildBurst::default()),
        Box::new(r06_short_lived::ShortLived::default()),
        Box::new(r08_shell_connect::ShellConnect::default()),
        Box::new(r10_net_utility::NetUtility),
    ]
}
