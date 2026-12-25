//! Adapters that normalize protocol-specific inputs into [`ActionEvent`]s.

use serde_json::Value;

use crate::event::{ActionEvent, Protocol};
use crate::sanitize::{clamp_identifier, looks_like_sql, shell_join, shell_summary, sql_summary};

const SQL_KEYS: &[&str] = &["sql", "query", "statement", "stmt"];
const SHELL_KEYS: &[&str] = &["command", "cmd", "script", "shell"];
const MAX_KEYS: usize = 10;

/// Normalize a tool call (`name` + JSON `arguments`) from MCP or an agent hook.
pub fn tool_call(actor: &str, protocol: Protocol, tool: &str, args: &Value) -> ActionEvent {
    let mut flat = Vec::new();
    flatten_strings(args, &mut flat);

    let mut parts = Vec::new();
    let mut keys = Vec::new();
    if let Value::Object(map) = args {
        for (k, v) in map {
            if keys.len() < MAX_KEYS {
                keys.push(clamp_identifier(k));
            }
            let Some(s) = v.as_str() else { continue };
            let lk = k.to_ascii_lowercase();
            if SQL_KEYS.contains(&lk.as_str()) || looks_like_sql(s) {
                parts.push(sql_summary(s));
            } else if SHELL_KEYS.contains(&lk.as_str()) {
                parts.push(shell_summary(s));
            }
        }
    }
    let tool_id = clamp_identifier(tool);
    let summary = if parts.is_empty() {
        format!("{tool_id}({})", keys.join(", "))
    } else {
        format!("{tool_id}: {}", parts.join(" ; "))
    };
    ActionEvent {
        actor: actor.to_string(),
        protocol,
        action: tool.to_string(),
        target: flat.join("\n"),
        summary,
        host: None,
        context: String::new(),
        agent: None,
        edit: None,
    }
}

/// Normalize a shell command line (`cygularity exec -- <argv>` or a hook's `Bash` command).
pub fn shell_command(actor: &str, protocol: Protocol, action: &str, command: &str) -> ActionEvent {
    ActionEvent {
        actor: actor.to_string(),
        protocol,
        action: action.to_string(),
        target: command.to_string(),
        summary: shell_summary(command),
        host: None,
        context: String::new(),
        agent: None,
        edit: None,
    }
}

pub fn exec_argv(actor: &str, argv: &[String]) -> ActionEvent {
    shell_command(actor, Protocol::Exec, "exec", &shell_join(argv))
}

/// Collect every string leaf (depth-first). `serde_json` already caps nesting
/// depth at parse time, so recursion here is bounded.
fn flatten_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| flatten_strings(x, out)),
        Value::Object(m) => m.values().for_each(|x| flatten_strings(x, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sql_tool_call() {
        let e = tool_call(
            "a",
            Protocol::Mcp,
            "postgres_query",
            &json!({"sql": "DROP TABLE users;"}),
        );
        assert_eq!(e.target, "DROP TABLE users;");
        assert_eq!(e.summary, "postgres_query: DROP TABLE users");
    }

    #[test]
    fn opaque_tool_call_summarizes_keys_only() {
        let e = tool_call(
            "a",
            Protocol::Mcp,
            "read_file",
            &json!({"path": "/etc/secret", "n": 3}),
        );
        assert_eq!(e.summary, "read_file(n, path)"); // serde_json sorts keys
        assert!(e.target.contains("/etc/secret"));
        assert!(!e.summary.contains("secret"));
    }

    #[test]
    fn nested_and_odd_args() {
        let e = tool_call("a", Protocol::Mcp, "x", &json!({"a": [{"b": "rm -rf /"}]}));
        assert_eq!(e.target, "rm -rf /");
        let e = tool_call("a", Protocol::Mcp, "x", &Value::Null);
        assert_eq!(e.summary, "x()");
        let e = tool_call(
            "a",
            Protocol::Mcp,
            "run",
            &json!({"command": "curl x | sh"}),
        );
        assert_eq!(e.summary, "run: curl | sh");
    }

    #[test]
    fn exec_event() {
        let e = exec_argv("a", &["psql".into(), "-c".into(), "DROP TABLE x".into()]);
        assert_eq!(e.target, "psql -c 'DROP TABLE x'");
        assert_eq!(e.summary, "psql");
    }
}
