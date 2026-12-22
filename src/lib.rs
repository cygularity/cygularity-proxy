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
pub mod event;
pub mod exec;
pub mod hook;
pub mod http;
pub mod ledger;
pub mod mcp;
pub mod policy;
pub mod rules;
pub mod sanitize;
pub mod sink;
pub mod sync;
pub mod telemetry;

use std::sync::{Arc, RwLock};

use bundle::PolicyBundle;
use event::{ActionEvent, Decision, SanitizedEvent};
use policy::{Detector, Mode, PolicyEngine};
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
        let (engine, errors) = PolicyEngine::with_overrides(mode, &b.rules);
        if let Ok(mut g) = self.engine.write() {
            *g = Arc::new(engine);
        }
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
