//! `cygularity hook`: agent-native pre-execution hook.
//!
//! Reads one hook payload on stdin and answers in the agent's own format:
//!
//! | Agent | Event | Shell tool | Answer when blocked |
//! |---|---|---|---|
//! | Claude Code | `PreToolUse` | `Bash` | `hookSpecificOutput.permissionDecision: "deny"` |
//! | Codex | `PreToolUse` | `Bash` | same as Claude Code |
//! | Cursor | `preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile` | `Shell` | `permission: "deny"` |
//!
//! The answer's format follows the event name in the payload, not `--agent`:
//! an agent may run hooks written for another one, and it expects the format of
//! the event it sent. `--agent` only labels events.
//!
//! Fails open: input we cannot read never blocks. It is reported, though: a hook
//! that silently checks nothing looks exactly like one that found no problem.

use clap::ValueEnum;
use serde_json::{Value, json};

use crate::Firewall;
use crate::adapter;
use crate::event::{ActionEvent, Decision, Protocol, Verdict};
use crate::file_edit;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Agent {
    ClaudeCode,
    Codex,
    Cursor,
}

impl Agent {
    pub const ALL: [Agent; 3] = [Agent::ClaudeCode, Agent::Codex, Agent::Cursor];

    /// Stable slug: the `--agent` value and the `agent` field of events.
    pub fn slug(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "claude-code",
            Agent::Codex => "codex",
            Agent::Cursor => "cursor",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "Claude Code",
            Agent::Codex => "Codex",
            Agent::Cursor => "Cursor",
        }
    }
}

/// What the `hook` command prints and returns.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub stdout: Option<String>,
    /// For stderr: the action was not checked, and why.
    pub warning: Option<String>,
    /// 0, or 1 when the payload is valid JSON that we do not support. Agents
    /// treat 1 as "hook failed, carry on" and surface the message.
    pub code: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    /// Claude Code and Codex. No output means "no opinion".
    PreToolUse,
    /// Cursor blocks the action if a permission hook answers with anything but
    /// its schema, so an answer is always printed.
    Cursor,
}

impl Format {
    fn allow(self) -> Option<String> {
        match self {
            Format::PreToolUse => None,
            Format::Cursor => Some(json!({ "permission": "allow" }).to_string()),
        }
    }

    fn deny(self, reason: &str) -> String {
        match self {
            // Codex rejects unknown fields here: keep exactly these three.
            Format::PreToolUse => json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }),
            Format::Cursor => json!({
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason,
            }),
        }
        .to_string()
    }
}

fn not_checked(why: &str, code: i32, stdout: Option<String>) -> Reply {
    Reply {
        stdout,
        warning: Some(format!(
            "cygularity: this action was NOT checked: {why}. Run `cygularity setup` to fix the hook."
        )),
        code,
    }
}

pub fn handle_input(fw: &Firewall, agent: Option<Agent>, input: &[u8]) -> Reply {
    // PowerShell may prepend a byte order mark when it pipes text.
    let input = input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input);
    let fallback = if agent == Some(Agent::Cursor) {
        Format::Cursor
    } else {
        Format::PreToolUse
    };
    let Ok(v) = serde_json::from_slice::<Value>(input) else {
        return not_checked("the hook input is not valid JSON", 0, fallback.allow());
    };
    // Cursor can also run hooks configured for Claude Code; label those correctly.
    let agent = if v.get("cursor_version").is_some() {
        Some(Agent::Cursor)
    } else {
        agent
    };
    let event_name = v.get("hook_event_name").and_then(Value::as_str);
    let Some((format, mut ev)) = normalize(&fw.actor, event_name, fallback, &v) else {
        let why = match event_name {
            Some(n) => format!(
                "unsupported hook event or payload `{}`",
                crate::sanitize::clamp_identifier(n)
            ),
            None => "unsupported hook payload".to_string(),
        };
        return not_checked(&why, 1, None);
    };
    ev.agent = agent.map(Agent::slug);

    let d = fw.check(&ev);
    Reply {
        stdout: if d.verdict == Verdict::Block {
            Some(format.deny(&reason(&d)))
        } else {
            format.allow()
        },
        ..Reply::default()
    }
}

fn reason(d: &Decision) -> String {
    format!(
        "Blocked by Cygularity policy rule `{}`: {}.",
        d.matched_rule.as_deref().unwrap_or("unknown"),
        d.rule_description.as_deref().unwrap_or("policy violation"),
    )
}

fn normalize(
    actor: &str,
    event: Option<&str>,
    fallback: Format,
    v: &Value,
) -> Option<(Format, ActionEvent)> {
    let str_at = |k: &str| v.get(k).and_then(Value::as_str);
    let input = v.get("tool_input").unwrap_or(&Value::Null);
    match event {
        Some("beforeShellExecution") => {
            Some((Format::Cursor, shell(actor, "Shell", str_at("command")?)))
        }
        Some("beforeReadFile") => {
            // The payload also carries the file's content. Only the path is
            // checked, as for every other agent's read tool.
            let args = json!({ "file_path": str_at("file_path")? });
            let ev = adapter::tool_call(actor, Protocol::Hook, "Read", &args);
            Some((Format::Cursor, ev))
        }
        Some("beforeMCPExecution") => {
            let mut ev = tool(actor, str_at("tool_name")?, input);
            ev.edit = None; // an MCP tool may share a built-in tool's name
            Some((Format::Cursor, ev))
        }
        Some("preToolUse") => Some((Format::Cursor, tool(actor, str_at("tool_name")?, input))),
        Some("PreToolUse") => Some((Format::PreToolUse, tool(actor, str_at("tool_name")?, input))),
        None => Some((fallback, tool(actor, str_at("tool_name")?, input))),
        Some(_) => None,
    }
}

fn shell(actor: &str, name: &str, command: &str) -> ActionEvent {
    let mut ev = adapter::shell_command(actor, Protocol::Hook, name, command);
    ev.edit = file_edit::from_shell(command);
    ev
}

fn tool(actor: &str, name: &str, input: &Value) -> ActionEvent {
    let command = input.get("command").and_then(Value::as_str);
    match (name, command) {
        ("Bash" | "Shell", Some(cmd)) => shell(actor, name, cmd),
        // Codex sends the patch text as `command`. It is source code, not a
        // shell line: a shell summary of it would leak words from the file.
        ("apply_patch", Some(patch)) => {
            let mut ev =
                adapter::tool_call(actor, Protocol::Hook, name, &json!({ "patch": patch }));
            ev.summary = "apply_patch(patch)".into();
            ev.edit = file_edit::from_patch(patch);
            ev
        }
        _ => {
            // Cursor's beforeMCPExecution sends the arguments as a JSON string.
            let parsed = input
                .as_str()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .filter(Value::is_object);
            let args = parsed.as_ref().unwrap_or(input);
            let mut ev = adapter::tool_call(actor, Protocol::Hook, name, args);
            ev.edit = file_edit::from_tool(name, args);
            ev
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::event::SanitizedEvent;
    use crate::policy::Mode;
    use crate::sink::EventSink;

    fn fw(mode: Mode) -> Firewall {
        Firewall::new(Some(mode), "test")
    }

    #[derive(Default, Clone)]
    struct Capture(Arc<Mutex<Vec<SanitizedEvent>>>);
    impl EventSink for Capture {
        fn emit(&self, ev: &SanitizedEvent) {
            self.0.lock().unwrap().push(ev.clone());
        }
    }

    /// Runs one payload in enforce mode: (stdout JSON, recorded event).
    fn run(agent: Option<Agent>, payload: Value) -> (Option<Value>, SanitizedEvent) {
        let cap = Capture::default();
        let fw = fw(Mode::Enforce).with_sink(Box::new(cap.clone()));
        let r = handle_input(&fw, agent, payload.to_string().as_bytes());
        assert_eq!((r.code, &r.warning), (0, &None), "{payload}");
        let ev = cap.0.lock().unwrap().remove(0);
        (r.stdout.map(|s| serde_json::from_str(&s).unwrap()), ev)
    }

    fn pre(tool: &str, input: Value) -> Value {
        json!({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
    }

    fn cursor(event: &str, extra: Value) -> Value {
        let mut v =
            json!({"conversation_id": "c", "cursor_version": "3.1.0", "hook_event_name": event});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    }

    #[test]
    fn claude_code_and_codex_share_a_format() {
        for agent in [None, Some(Agent::ClaudeCode), Some(Agent::Codex)] {
            let (out, ev) = run(agent, pre("Bash", json!({"command": "git push --force"})));
            assert_eq!(
                out.unwrap(),
                json!({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "Blocked by Cygularity policy rule `shell.git_force_push`: Force-pushes git history.",
                }})
            );
            assert_eq!(ev.agent.as_deref(), agent.map(Agent::slug));
            let (out, _) = run(agent, pre("Bash", json!({"command": "git status"})));
            assert_eq!(
                out, None,
                "no opinion, so the agent's own permissions apply"
            );
        }
    }

    #[test]
    fn cursor_always_gets_a_schema_valid_answer() {
        let shell = |c: &str| {
            cursor(
                "preToolUse",
                json!({"tool_name": "Shell", "tool_input": {"command": c, "working_directory": "/p"}}),
            )
        };
        let (out, ev) = run(Some(Agent::Cursor), shell("git push --force"));
        let out = out.unwrap();
        assert_eq!(out["permission"], "deny");
        assert!(
            out["user_message"]
                .as_str()
                .unwrap()
                .contains("shell.git_force_push")
        );
        assert_eq!(out["agent_message"], out["user_message"]);
        assert_eq!(
            (ev.summary.as_str(), ev.agent.as_deref()),
            ("git push", Some("cursor"))
        );
        let (out, _) = run(Some(Agent::Cursor), shell("ls"));
        assert_eq!(out, Some(json!({"permission": "allow"})));

        // Monitor mode and unreadable input must not block either.
        for input in [shell("rm -rf /").to_string(), "{".into()] {
            let r = handle_input(&fw(Mode::Monitor), Some(Agent::Cursor), input.as_bytes());
            assert_eq!(r.stdout.as_deref(), Some(r#"{"permission":"allow"}"#));
            assert_eq!(r.code, 0);
        }
    }

    #[test]
    fn cursor_specific_events() {
        let deny = |payload: Value| {
            let (out, ev) = run(None, payload);
            assert_eq!(out.unwrap()["permission"], "deny");
            assert_eq!(
                ev.agent.as_deref(),
                Some("cursor"),
                "detected from the payload"
            );
            ev
        };
        deny(cursor(
            "beforeShellExecution",
            json!({"command": "rm -rf /", "cwd": "/"}),
        ));
        let ev = deny(cursor(
            "beforeMCPExecution",
            json!({"tool_name": "query", "tool_input": "{\"sql\":\"DROP TABLE users\"}", "command": "npx server"}),
        ));
        assert_eq!(ev.summary, "query: DROP TABLE users");
        deny(cursor(
            "beforeReadFile",
            json!({"file_path": "/app/.env", "content": "X=1"}),
        ));
        // File content is neither checked nor recorded.
        let (out, ev) = run(
            None,
            cursor(
                "beforeReadFile",
                json!({"file_path": "/a/notes.md", "content": "DROP TABLE users"}),
            ),
        );
        assert_eq!(out.unwrap()["permission"], "allow");
        assert_eq!(ev.summary, "Read(file_path)");
    }

    #[test]
    fn cursor_running_a_claude_code_hook() {
        // The answer follows the event's format, the label follows the real agent.
        let mut p = pre("Bash", json!({"command": "rm -rf /"}));
        p["cursor_version"] = json!("3.1.0");
        let (out, ev) = run(Some(Agent::ClaudeCode), p);
        assert_eq!(
            out.unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        assert_eq!(ev.agent.as_deref(), Some("cursor"));
    }

    #[test]
    fn codex_patches_do_not_leak_code() {
        let patch = "*** Begin Patch\n*** Update File: pay.py\n+acquire_target = 1\n+select secretcol from hiddentable\n*** End Patch";
        let (out, ev) = run(
            Some(Agent::Codex),
            pre("apply_patch", json!({"command": patch})),
        );
        assert_eq!(out, None);
        assert_eq!(ev.summary, "apply_patch(patch)");
        // The content is still checked.
        let (out, _) = run(
            Some(Agent::Codex),
            pre("apply_patch", json!({"command": "+AKIAIOSFODNN7EXAMPLE"})),
        );
        assert!(out.is_some());
    }

    #[test]
    fn monitor_has_no_opinion() {
        let input = br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#;
        assert_eq!(
            handle_input(&fw(Mode::Monitor), None, input),
            Reply::default()
        );
    }

    #[test]
    fn read_env_file_and_mcp_tools() {
        let blocked = |tool: &str, input: Value| run(None, pre(tool, input)).0.is_some();
        assert!(blocked("Read", json!({"file_path": "/app/.env"})));
        assert!(blocked("mcp__pg__query", json!({"sql": "TRUNCATE users"})));
        assert!(!blocked("Read", json!({"file_path": "src/main.rs"})));
    }

    #[test]
    fn byte_order_mark_is_ignored() {
        let input = "\u{feff}{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm -rf /\"}}";
        let r = handle_input(&fw(Mode::Enforce), None, input.as_bytes());
        assert!(r.stdout.is_some());
    }

    #[test]
    fn unchecked_input_is_allowed_but_reported() {
        let f = fw(Mode::Enforce);
        for input in [&b""[..], b"{", &[0xff, 0x00]] {
            let r = handle_input(&f, None, input);
            assert_eq!((r.stdout, r.code), (None, 0));
            assert!(r.warning.unwrap().contains("NOT checked"));
        }
        // Valid JSON from an agent or event we do not support.
        for input in [
            r#"null"#,
            r#"[]"#,
            r#"{"tool_name":5}"#,
            r#"{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"rm -rf /"}}"#,
            r#"{"toolName":"bash","toolArgs":"{\"command\":\"rm -rf /\"}"}"#,
            r#"{"agent_action_name":"pre_run_command","tool_info":{"command_line":"rm -rf /"}}"#,
        ] {
            let r = handle_input(&f, None, input.as_bytes());
            assert_eq!((r.stdout, r.code), (None, 1), "{input}");
            let w = r.warning.unwrap();
            assert!(w.contains("NOT checked") && !w.contains("rm -rf"), "{w}");
        }
    }
}
