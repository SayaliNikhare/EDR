//! Detection rules (Person B). One file per rule, registered in `all_rules()`.
//!
//! To add a rule:
//!   1. Create `src/rNN_name.rs` with a struct that implements `edr_core::Rule`.
//!   2. Add `pub mod rNN_name;` below.
//!   3. Add `Box::new(rNN_name::YourRule)` to `all_rules()`.
//!   4. Write "should alert" and "should stay quiet" tests with `mock::MockGraph`.

pub mod mock;
pub mod util;

use edr_core::Rule;

/// Every enabled rule. The engine runs exactly this list.
pub fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        // Box::new(r01_name::YourRule),
    ]
}
