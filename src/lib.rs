//! Cygularity proxy: the customer-hosted data plane of the Cygularity AI
//! Action Firewall. Raw prompts, query results, secrets and code never leave
//! this process; only [`event::SanitizedEvent`]s may be transmitted.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod adapter;
pub mod audit;
pub mod event;
pub mod exec;
pub mod hook;
pub mod mcp;
pub mod policy;
pub mod sanitize;

use audit::Auditor;
use event::{ActionEvent, Decision};
use policy::PolicyEngine;

/// Policy engine + audit sink + identity, shared by all front-ends.
pub struct Firewall {
    pub engine: PolicyEngine,
    pub auditor: Auditor,
    pub actor: String,
}

impl Firewall {
    /// Evaluate an action and record the sanitized result.
    pub fn check(&self, ev: &ActionEvent) -> Decision {
        let d = self.engine.evaluate(ev);
        self.auditor.record(ev, &d);
        d
    }
}
