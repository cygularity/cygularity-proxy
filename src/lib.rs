//! Cygularity proxy: the customer-hosted data plane of the Cygularity AI
//! Action Firewall. Raw prompts, query results, secrets and code never leave
//! this process; only [`event::SanitizedEvent`]s may be transmitted.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod adapter;
pub mod bundle;
pub mod cache;
pub mod cloud;
pub mod credentials;
pub mod event;
pub mod exec;
pub mod file_edit;
pub mod hook;
pub mod http;
pub mod ledger;
pub mod mcp;
pub mod ojson;
pub mod policy;
pub mod rules;
pub mod sanitize;
pub mod setup;
pub mod sink;
pub mod sync;
pub mod telemetry;

use std::sync::{Arc, RwLock};

use bundle::PolicyBundle;
use event::{ActionEvent, Decision, SanitizedEvent};
use policy::{Detector, Mode, PolicyEngine};
use rules::RuleSpec;
use sink::EventSink;

/// Policy engine + sinks + identity, shared by all front-ends. The engine and
/// salt can be swapped at runtime when a new policy bundle is synced.
pub struct Firewall {
    engine: RwLock<Arc<PolicyEngine>>,
    salt: RwLock<String>,
    applied: RwLock<Option<PolicyBundle>>,
    /// Mode set explicitly via flag/env; overrides the dashboard.
    local_mode: Option<Mode>,
    /// Salt set explicitly via flag/env; overrides the bundle's.
    local_salt: Option<String>,
    /// Rules from a local `--rules` file, appended after the workspace policy.
    local_rules: Vec<RuleSpec>,
    /// Local rules skipped by the last engine build.
    local_errors: RwLock<Vec<String>>,
    detectors: Vec<Arc<dyn Detector>>,
    sinks: Vec<Box<dyn EventSink>>,
    pub actor: String,
}

impl Firewall {
    /// Baseline rules, in `local_mode` or the safe default (monitor).
    pub fn new(local_mode: Option<Mode>, actor: impl Into<String>) -> Self {
        Self {
            engine: RwLock::new(Arc::new(PolicyEngine::baseline(
                local_mode.unwrap_or_default(),
            ))),
            salt: RwLock::new("local".into()),
            applied: RwLock::new(None),
            local_mode,
            local_salt: None,
            local_rules: Vec::new(),
            local_errors: RwLock::new(Vec::new()),
            detectors: Vec::new(),
            sinks: Vec::new(),
            actor: actor.into(),
        }
    }

    pub fn with_salt(mut self, salt: Option<String>) -> Self {
        if let Some(s) = &salt
            && let Ok(mut g) = self.salt.write()
        {
            *g = s.clone();
        }
        self.local_salt = salt;
        self
    }

    /// Add rules from a local file. They can only add checks: a rule reusing
    /// a built-in or workspace id is skipped (see [`local_rule_errors`]).
    ///
    /// [`local_rule_errors`]: Self::local_rule_errors
    pub fn with_local_rules(mut self, specs: Vec<RuleSpec>) -> Self {
        self.local_rules = specs;
        let bundle = self.applied_bundle();
        let mode = match &bundle {
            Some(b) => b.effective_mode(self.local_mode),
            None => self.local_mode.unwrap_or_default(),
        };
        let workspace = bundle.map(|b| b.rules).unwrap_or_default();
        self.install(mode, &workspace);
        self
    }

    /// Local rules skipped by the current engine: they did not compile or
    /// reused an id.
    pub fn local_rule_errors(&self) -> Vec<String> {
        match self.local_errors.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Build and swap in an engine; returns workspace rule errors.
    fn install(&self, mode: Mode, workspace: &[RuleSpec]) -> Vec<String> {
        let built = PolicyEngine::build(mode, workspace, &self.local_rules);
        if let Ok(mut g) = self.engine.write() {
            *g = Arc::new(built.engine);
        }
        if let Ok(mut g) = self.local_errors.write() {
            *g = built.local_errors;
        }
        built.workspace_errors
    }

    pub fn with_sink(mut self, sink: Box<dyn EventSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    pub fn with_detector(mut self, d: Arc<dyn Detector>) -> Self {
        self.detectors.push(d);
        self
    }

    pub fn engine(&self) -> Arc<PolicyEngine> {
        match self.engine.read() {
            Ok(g) => Arc::clone(&g),
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    fn salt(&self) -> String {
        match self.salt.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// The currently applied policy bundle, if any.
    pub fn applied_bundle(&self) -> Option<PolicyBundle> {
        self.applied.read().ok().and_then(|g| g.clone())
    }

    pub fn applied_version(&self) -> Option<u64> {
        self.applied
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|b| b.version))
    }

    /// Swap in a verified bundle. Returns rule compile errors (those rules are
    /// skipped; the rest still apply).
    pub fn apply_bundle(&self, b: PolicyBundle) -> Vec<String> {
        let mode = b.effective_mode(self.local_mode);
        let errors = self.install(mode, &b.rules);
        if self.local_salt.is_none()
            && let Ok(mut g) = self.salt.write()
        {
            *g = b.workspace_salt.clone();
        }
        if let Ok(mut g) = self.applied.write() {
            *g = Some(b);
        }
        errors
    }

    /// Evaluate an action and send the sanitized result to every sink.
    pub fn check(&self, ev: &ActionEvent) -> Decision {
        self.check_with(ev, |_, _| true)
    }

    /// Like [`check`](Self::check), but sinks receive the event only when
    /// `should_emit` returns true (used to sample repetitive allowed traffic).
    pub fn check_with(
        &self,
        ev: &ActionEvent,
        should_emit: impl FnOnce(&Decision, &SanitizedEvent) -> bool,
    ) -> Decision {
        let engine = self.engine();
        let d = engine.evaluate_with(ev, &self.detectors);
        let s = SanitizedEvent::from_event(ev, &d, engine.mode(), &self.salt());
        if should_emit(&d, &s) {
            for sink in &self.sinks {
                sink.emit(&s);
            }
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{Entitlements, PolicyBundle};
    use crate::event::{Protocol, Verdict};

    fn ev(target: &str) -> ActionEvent {
        ActionEvent {
            actor: "t".into(),
            protocol: Protocol::Exec,
            action: "exec".into(),
            target: target.into(),
            summary: String::new(),
            host: None,
            context: String::new(),
            agent: None,
            edit: None,
        }
    }

    fn bundle(version: u64, rules: Vec<RuleSpec>) -> PolicyBundle {
        PolicyBundle {
            version,
            workspace_id: "ws".into(),
            plan: "team".into(),
            mode: Mode::Enforce,
            workspace_salt: "salt".into(),
            entitlements: Entitlements {
                blocking: true,
                ..Default::default()
            },
            rules,
            issued_at: 0,
        }
    }

    fn spec(json: &str) -> RuleSpec {
        serde_json::from_str(json).unwrap()
    }

    /// Every policy sync rebuilds the engine; local rules must come back each time,
    /// and a workspace rule that later claims a local rule's id takes precedence.
    #[test]
    fn local_rules_survive_policy_updates_and_yield_to_workspace_ids() {
        let local = spec(
            r#"{"id":"local.payments","effect":"block","match":{"type":"regex","pattern":"payments"}}"#,
        );
        let fw = Firewall::new(None, "dev").with_local_rules(vec![local]);
        assert_eq!(
            fw.check(&ev("rm payments")).verdict,
            Verdict::Flag,
            "monitor by default"
        );

        assert!(fw.apply_bundle(bundle(1, vec![])).is_empty());
        let d = fw.check(&ev("rm payments"));
        assert_eq!(d.verdict, Verdict::Block, "dashboard enforce + local rule");
        assert_eq!(d.matched_rule.as_deref(), Some("local.payments"));
        assert!(fw.local_rule_errors().is_empty());

        // The workspace now defines the same id: its version wins, the local one is reported.
        let ws = spec(
            r#"{"id":"local.payments","effect":"alert","match":{"type":"regex","pattern":"payments"}}"#,
        );
        assert!(fw.apply_bundle(bundle(2, vec![ws])).is_empty());
        assert_eq!(fw.check(&ev("rm payments")).verdict, Verdict::Flag);
        assert_eq!(fw.local_rule_errors().len(), 1);

        // And when it goes away again, the local rule is back.
        assert!(fw.apply_bundle(bundle(3, vec![])).is_empty());
        assert_eq!(fw.check(&ev("rm payments")).verdict, Verdict::Block);
        assert!(fw.local_rule_errors().is_empty());
    }
}
