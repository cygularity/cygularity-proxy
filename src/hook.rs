//! `cygularity hook`: agent-native pre-execution hook.
//!
//! Reads a Claude Code `PreToolUse` payload on stdin, e.g.
//! `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`
//! and, if the action is blocked, prints a `permissionDecision: "deny"`
//! response. Anything unparseable yields no output (fail-open, exit 0).

use serde_json::{Value, json};

use crate::Firewall;
use crate::adapter;
use crate::event::{Protocol, Verdict};

/// Returns the JSON to print on stdout, or `None` to express no opinion.
pub fn handle_input(fw: &Firewall, input: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(input).ok()?;
    if let Some(ev_name) = v.get("hook_event_name").and_then(Value::as_str) {
        if ev_name != "PreToolUse" {
            return None;
        }
    }
    let tool = v.get("tool_name").and_then(Value::as_str)?;
    let input = v.get("tool_input").unwrap_or(&Value::Null);

    let ev = match (tool, input.get("command").and_then(Value::as_str)) {
        ("Bash", Some(cmd)) => adapter::shell_command(&fw.actor, Protocol::Hook, tool, cmd),
        _ => adapter::tool_call(&fw.actor, Protocol::Hook, tool, input),
    };
    let d = fw.check(&ev);
    if d.verdict != Verdict::Block {
        return None;
    }
    let reason = format!(
        "Blocked by Cygularity policy rule `{}`: {}.",
        d.matched_rule.as_deref().unwrap_or("unknown"),
        d.rule_description.as_deref().unwrap_or("policy violation"),
    );
    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    });
    serde_json::to_string(&out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Auditor;
    use crate::policy::{Mode, PolicyEngine};

    fn fw(mode: Mode) -> Firewall {
        Firewall { engine: PolicyEngine::baseline(mode), auditor: Auditor::silent(mode), actor: "t".into() }
    }

    #[test]
    fn denies_bash_in_enforce() {
        let input = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force"}}"#;
        let out = handle_input(&fw(Mode::Enforce), input).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(out.contains("shell.git_force_push"));
    }

    #[test]
    fn monitor_has_no_opinion() {
        let input = br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#;
        assert_eq!(handle_input(&fw(Mode::Monitor), input), None);
    }

    #[test]
    fn read_env_file_and_mcp_tools() {
        let input = br#"{"tool_name":"Read","tool_input":{"file_path":"/app/.env"}}"#;
        assert!(handle_input(&fw(Mode::Enforce), input).is_some());
        let input = br#"{"tool_name":"mcp__pg__query","tool_input":{"sql":"TRUNCATE users"}}"#;
        assert!(handle_input(&fw(Mode::Enforce), input).is_some());
        let input = br#"{"tool_name":"Read","tool_input":{"file_path":"src/main.rs"}}"#;
        assert_eq!(handle_input(&fw(Mode::Enforce), input), None);
    }

    #[test]
    fn malformed_input_fails_open() {
        let f = fw(Mode::Enforce);
        for input in [&b""[..], b"{", b"null", b"[]", b"{\"tool_name\":5}", b"{\"tool_name\":\"Bash\",\"tool_input\":7}",
                      b"{\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm -rf /\"}}",
                      &[0xff, 0x00]] {
            assert_eq!(handle_input(&f, input), None);
        }
    }
}
