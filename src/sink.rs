//! Event sinks: where sanitized events go after a decision.
//!
//! [`EventSink`] is the extension point for telemetry, audit logs and
//! enterprise integrations. Sinks only ever receive [`SanitizedEvent`]s and
//! must never block the caller or panic.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::event::{SanitizedEvent, Verdict};

pub trait EventSink: Send + Sync {
    fn emit(&self, ev: &SanitizedEvent);
}

/// Prints flagged/blocked actions (summary only) to stderr.
pub struct StderrSink;

impl EventSink for StderrSink {
    fn emit(&self, s: &SanitizedEvent) {
        if s.verdict == Verdict::Allow {
            return;
        }
        let tag = if s.verdict == Verdict::Block {
            "BLOCK"
        } else {
            "FLAG"
        };
        eprintln!(
            "[cygularity] {tag} rule={} action={} summary=\"{}\" mode={:?}",
            s.matched_rule.as_deref().unwrap_or("-"),
            s.action,
            s.summary,
            s.mode
        );
    }
}

/// Appends events as JSON lines (audit log, or the telemetry spool).
/// Optionally capped in size: once the file exceeds `max_bytes`, new events
/// are dropped rather than growing the disk without bound.
pub struct JsonlFileSink {
    path: PathBuf,
    file: Mutex<File>,
    max_bytes: Option<u64>,
}

impl JsonlFileSink {
    pub fn open(path: &Path, max_bytes: Option<u64>) -> std::io::Result<Self> {
        let file = open_append_private(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file: Mutex::new(file),
            max_bytes,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl EventSink for JsonlFileSink {
    fn emit(&self, ev: &SanitizedEvent) {
        let Ok(mut line) = serde_json::to_vec(ev) else {
            return;
        };
        line.push(b'\n');
        let Ok(mut f) = self.file.lock() else { return };
        if let Some(max) = self.max_bytes
            && f.metadata().map(|m| m.len()).unwrap_or(0) >= max
        {
            return;
        }
        // One write call per line keeps concurrent appenders from interleaving.
        let _ = f.write_all(&line);
    }
}

/// Open a file for appending, creating it owner-only (0600) on unix.
pub fn open_append_private(path: &Path) -> std::io::Result<File> {
    open_private(path, OpenOptions::new().append(true))
}

/// Open a file only used for `File::lock`. Not in append mode: Windows refuses
/// to lock a file opened just for appending ("Access is denied").
pub fn open_lock_private(path: &Path) -> std::io::Result<File> {
    open_private(path, OpenOptions::new().read(true).write(true))
}

fn open_private(path: &Path, opts: &mut OpenOptions) -> std::io::Result<File> {
    opts.create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}
