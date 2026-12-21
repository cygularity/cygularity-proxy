//! Local audit sink. Converts raw events into [`SanitizedEvent`]s (the only
//! form that may later be shipped as telemetry) and records them locally.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use crate::event::{ActionEvent, Decision, SanitizedEvent, Verdict};
use crate::policy::Mode;

pub struct Auditor {
    salt: String,
    mode: Mode,
    log: Option<Mutex<File>>,
    /// Print flagged/blocked actions to stderr.
    stderr: bool,
}

impl Auditor {
    pub fn new(salt: String, mode: Mode, log_path: Option<&Path>, stderr: bool) -> Self {
        let log = log_path.and_then(|p| {
            match OpenOptions::new().create(true).append(true).open(p) {
                Ok(f) => Some(Mutex::new(f)),
                Err(e) => {
                    // Fail-safe: an unwritable audit log must not break the developer.
                    eprintln!("[cygularity] warning: cannot open audit log {}: {e}", p.display());
                    None
                }
            }
        });
        Self { salt, mode, log, stderr }
    }

    /// Auditor that records nothing (tests, dry runs).
    pub fn silent(mode: Mode) -> Self {
        Self { salt: "test".into(), mode, log: None, stderr: false }
    }

    pub fn record(&self, ev: &ActionEvent, d: &Decision) -> SanitizedEvent {
        let s = SanitizedEvent::from_event(ev, d, self.mode, &self.salt);
        if self.stderr && s.verdict != Verdict::Allow {
            let tag = if s.verdict == Verdict::Block { "BLOCK" } else { "FLAG" };
            eprintln!(
                "[cygularity] {tag} rule={} action={} summary=\"{}\" mode={:?}",
                s.matched_rule.as_deref().unwrap_or("-"),
                s.action,
                s.summary,
                s.mode
            );
        }
        if let Some(log) = &self.log {
            if let (Ok(line), Ok(mut f)) = (serde_json::to_string(&s), log.lock()) {
                let _ = writeln!(f, "{line}");
            }
        }
        s
    }
}
