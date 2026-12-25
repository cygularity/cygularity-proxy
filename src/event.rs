//! Unified, protocol-agnostic action model.
//!
//! Every intercepted action (MCP `tools/call`, CLI `exec`, agent hook, HTTP
//! request through `cygularity http`) is
//! normalized into an [`ActionEvent`]. The raw event is **local only**: it
//! deliberately does not implement `Serialize`, so it cannot accidentally be
//! sent anywhere. Only [`SanitizedEvent`] is serializable and may leave the
//! customer environment.

use serde::{Deserialize, Serialize};

use crate::policy::Mode;
use crate::sanitize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// MCP JSON-RPC `tools/call` over the stdio proxy.
    Mcp,
    /// Shell command run through `cygularity exec`.
    Exec,
    /// Agent-native hook (e.g. Claude Code `PreToolUse`).
    Hook,
    /// HTTP request or HTTPS `CONNECT` through the local `cygularity http` proxy.
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// No rule matched.
    Allow,
    /// A rule matched but the action proceeded (monitor mode or alert-only rule).
    Flag,
    /// The action was prevented.
    Block,
}

/// A raw, normalized action. Contains sensitive data; never serialize or transmit.
#[derive(Debug, Clone)]
pub struct ActionEvent {
    pub actor: String,
    pub protocol: Protocol,
    /// What was invoked: the MCP tool name, `exec`, or the hook's tool name.
    pub action: String,
    /// Raw target text that rules are evaluated against (SQL, command line, args).
    pub target: String,
    /// Structural summary computed by the adapter (no literal values).
    pub summary: String,
    /// Normalized destination host, for `host` rules (HTTP only).
    pub host: Option<String>,
    /// Extra text rules may match but which is neither hashed nor sent, such
    /// as HTTP request headers. Empty for most protocols.
    pub context: String,
    /// Which AI agent asked, when known (hook events).
    pub agent: Option<&'static str>,
    /// Set when the action only saves text to a file. `target` still holds
    /// everything; built-in command and path rules look at this instead.
    pub edit: Option<crate::file_edit::FileEdit>,
}

/// Outcome of policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    pub matched_rule: Option<String>,
    pub rule_description: Option<String>,
}

impl Decision {
    pub fn allow() -> Self {
        Self {
            verdict: Verdict::Allow,
            matched_rule: None,
            rule_description: None,
        }
    }
}

/// The only event representation allowed to leave the customer environment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SanitizedEvent {
    pub ts_ms: u64,
    pub actor: String,
    pub protocol: Protocol,
    pub action: String,
    /// Structural summary only: verbs, table names, binaries. No literals.
    pub summary: String,
    /// `sha256(workspace_salt || raw_target)`, hex-encoded.
    pub target_hash: String,
    pub verdict: Verdict,
    pub matched_rule: Option<String>,
    pub mode: Mode,
    /// Agent slug such as `claude-code`. Omitted (not `null`) when unknown, so
    /// audit-log entries without it keep the shape and hash they always had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

impl SanitizedEvent {
    pub fn from_event(ev: &ActionEvent, d: &Decision, mode: Mode, salt: &str) -> Self {
        Self {
            ts_ms: now_ms(),
            actor: ev.actor.clone(),
            protocol: ev.protocol,
            action: sanitize::clamp_identifier(&ev.action),
            summary: ev.summary.clone(),
            target_hash: sanitize::target_hash(salt, &ev.target),
            verdict: d.verdict,
            matched_rule: d.matched_rule.clone(),
            mode,
            agent: ev.agent.map(str::to_string),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
