//! `cygularity setup`: add (or remove) our hook in each agent's own settings.
//!
//! Edits are minimal: other settings and hooks are kept, key order is kept, an
//! existing Cygularity hook is updated rather than duplicated, and a file we
//! cannot parse is never touched. The planning part is pure; `apply` writes.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::ValueEnum;

use crate::cache::{create_private_dir, write_private};
use crate::credentials::config_dir;
use crate::hook::Agent;
use crate::ojson::Json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scope {
    /// Every project you open (settings in your home folder).
    User,
    /// This folder, just for you where the agent supports it.
    Project,
    /// This folder, in the settings file your team commits.
    Team,
}

/// Where agents keep user-level settings.
#[derive(Debug, Clone)]
pub struct Homes {
    pub claude: PathBuf,
    pub codex: PathBuf,
    pub cursor: PathBuf,
}

impl Homes {
    pub fn from_env() -> Option<Self> {
        let var = |n: &str| {
            std::env::var_os(n)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let home = if cfg!(windows) {
            var("USERPROFILE").or_else(|| var("HOME"))
        } else {
            var("HOME")
        }?;
        Some(Self {
            claude: var("CLAUDE_CONFIG_DIR").unwrap_or_else(|| home.join(".claude")),
            codex: var("CODEX_HOME").unwrap_or_else(|| home.join(".codex")),
            cursor: home.join(".cursor"),
        })
    }

    fn dir(&self, agent: Agent) -> &Path {
        match agent {
            Agent::ClaudeCode => &self.claude,
            Agent::Codex => &self.codex,
            Agent::Cursor => &self.cursor,
        }
    }

    /// The agent has been used on this machine.
    pub fn installed(&self, agent: Agent) -> bool {
        self.dir(agent).is_dir()
    }

    pub fn settings_path(&self, agent: Agent, scope: Scope, project: &Path) -> PathBuf {
        match (agent, scope) {
            (Agent::ClaudeCode, Scope::User) => self.claude.join("settings.json"),
            (Agent::ClaudeCode, Scope::Project) => project.join(".claude/settings.local.json"),
            (Agent::ClaudeCode, Scope::Team) => project.join(".claude/settings.json"),
            (Agent::Codex, Scope::User) => self.codex.join("hooks.json"),
            (Agent::Codex, _) => project.join(".codex/hooks.json"),
            (Agent::Cursor, Scope::User) => self.cursor.join("hooks.json"),
            (Agent::Cursor, _) => project.join(".cursor/hooks.json"),
        }
    }

    /// Every file that may hold a hook for `agent` when run in `project`.
    pub fn all_paths(&self, agent: Agent, project: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for s in [Scope::User, Scope::Project, Scope::Team] {
            let p = self.settings_path(agent, s, project);
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }
}

/// The command written to an agent's settings. Monitor adds no `--mode`: a
/// local mode would override what the dashboard says.
pub fn hook_command(agent: Agent, enforce: bool, log: bool) -> String {
    format!(
        "cygularity {}hook --agent {}{}",
        if enforce { "--mode enforce " } else { "" },
        agent.slug(),
        if log { " --log" } else { "" },
    )
}

/// Is this hook command one of ours (any version, path or options)?
fn is_ours(command: &str) -> bool {
    let mut words = command
        .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .filter(|w| !w.is_empty());
    let runs_us = words.any(|w| {
        let base = w.rsplit(['/', '\\']).next().unwrap_or(w);
        matches!(
            base,
            "cygularity" | "cygularity.exe" | "cygularity.cmd" | "cygularity.js" | "proxy"
        ) && (base != "proxy" || w.starts_with("@cygularity/"))
    });
    runs_us && words.any(|w| w == "hook")
}

fn event_key(agent: Agent) -> &'static str {
    match agent {
        Agent::ClaudeCode | Agent::Codex => "PreToolUse",
        Agent::Cursor => "preToolUse",
    }
}

fn new_entry(agent: Agent, command: &str) -> Json {
    match agent {
        Agent::ClaudeCode | Agent::Codex => Json::object(vec![
            ("matcher", Json::str("*")),
            (
                "hooks",
                Json::Array(vec![Json::object(vec![
                    ("type", Json::str("command")),
                    ("command", Json::str(command)),
                ])]),
            ),
        ]),
        Agent::Cursor => Json::object(vec![("command", Json::str(command))]),
    }
}

/// New text for a settings file, or `None` if nothing needs to change.
/// `command: None` removes our hook. `Err` explains why the file is unusable.
pub fn edit(
    agent: Agent,
    existing: Option<&str>,
    command: Option<&str>,
) -> Result<Option<String>, String> {
    let text = existing.unwrap_or("").trim_start_matches('\u{feff}');
    let old = if text.trim().is_empty() {
        Json::Object(Vec::new())
    } else {
        serde_json::from_str::<Json>(text).map_err(|e| format!("it is not valid JSON ({e})"))?
    };
    let mut doc = old.clone();
    let Json::Object(top) = &mut doc else {
        return Err("it is not a JSON object".into());
    };
    if command.is_some() && agent == Agent::Cursor && !top.iter().any(|(k, _)| k == "version") {
        top.insert(0, ("version".into(), Json::Number(1.into())));
    }

    let key = event_key(agent);
    let mut found = false;
    if let Some(hooks) = child(top, "hooks", command.is_some(), || Json::Object(Vec::new())) {
        let Json::Object(events) = hooks else {
            return Err("its \"hooks\" is not an object".into());
        };
        if let Some(list) = child(events, key, command.is_some(), || Json::Array(Vec::new())) {
            let Json::Array(entries) = list else {
                return Err(format!("its \"hooks.{key}\" is not a list"));
            };
            entries.retain_mut(|e| update_entry(e, command, &mut found));
            if let Some(c) = command
                && !found
            {
                entries.push(new_entry(agent, c));
            }
            if command.is_none() && found && entries.is_empty() {
                events.retain(|(k, _)| k != key);
            }
        }
        if command.is_none() && found && events.is_empty() {
            top.retain(|(k, _)| k != "hooks");
        }
    }
    if doc == old {
        return Ok(None);
    }
    doc.pretty().map(Some).map_err(|e| e.to_string())
}

fn child<'a>(
    obj: &'a mut Vec<(String, Json)>,
    key: &str,
    create: bool,
    default: impl Fn() -> Json,
) -> Option<&'a mut Json> {
    if create && !obj.iter().any(|(k, _)| k == key) {
        obj.push((key.to_string(), default()));
    }
    obj.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Point our handler(s) in `entry` at `command`, or drop them. Returns whether
/// to keep the entry. `found` makes a second copy of our hook go away.
fn update_entry(entry: &mut Json, command: Option<&str>, found: &mut bool) -> bool {
    let Json::Object(fields) = entry else {
        return true;
    };
    // Cursor: the entry is the handler. Claude Code, Codex: a group of handlers.
    if let Some((_, Json::String(c))) = fields.iter_mut().find(|(k, _)| k == "command") {
        return update_command(c, command, found);
    }
    let Some((_, Json::Array(handlers))) = fields.iter_mut().find(|(k, _)| k == "hooks") else {
        return true;
    };
    let before = handlers.len();
    handlers.retain_mut(|h| {
        if let Json::Object(f) = h
            && let Some((_, Json::String(c))) = f.iter_mut().find(|(k, _)| k == "command")
        {
            return update_command(c, command, found);
        }
        true
    });
    before == handlers.len() || !handlers.is_empty()
}

fn update_command(current: &mut String, command: Option<&str>, found: &mut bool) -> bool {
    if !is_ours(current) {
        return true;
    }
    let first = !std::mem::replace(found, true);
    match command {
        Some(c) if first => {
            *current = c.to_string();
            true
        }
        _ => false,
    }
}

/// Our hook command in a settings file, if there is one.
pub fn find_hook(agent: Agent, text: &str) -> Option<String> {
    let doc: Json = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let entries = doc.get("hooks")?.get(event_key(agent))?.as_array()?;
    entries
        .iter()
        .flat_map(|e| match e.get("hooks").and_then(Json::as_array) {
            Some(handlers) => handlers.iter().collect::<Vec<_>>(),
            None => vec![e],
        })
        .filter_map(|h| h.get("command")?.as_str())
        .find(|c| is_ours(c))
        .map(str::to_string)
}

/// `cygularity` as agents will find it. `npx` puts its own temporary folder on
/// PATH, which is gone when the agent runs the hook.
pub fn installed_binary() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["cygularity.exe", "cygularity.cmd"]
    } else {
        &["cygularity"]
    };
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| {
            !d.components().any(|c| c.as_os_str() == "_npx") && !d.ends_with("node_modules/.bin")
        })
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
}

/// Write `text` to `path`, first copying an existing file to the backup folder.
/// Returns the backup's path. Follows symlinks (dotfile managers) and keeps the
/// file's permissions.
pub fn apply(agent: Agent, path: &Path, text: &str) -> io::Result<Option<PathBuf>> {
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = target.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut backup = None;
    let mut perms = None;
    if target.exists() {
        let old = fs::read(&target)?;
        perms = Some(fs::metadata(&target)?.permissions());
        let folder = config_dir()
            .ok_or_else(|| io::Error::other("no folder for the backup"))?
            .join("backups");
        create_private_dir(&folder)?;
        let ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let to = folder.join(format!("{}-{ms}.json", agent.slug()));
        write_private(&to, &old)?;
        backup = Some(to);
    }
    // Write next to the target, then rename: never a half-written settings file.
    let tmp = dir.join(format!(".cygularity-setup.{}.tmp", std::process::id()));
    let written = fs::write(&tmp, text).and_then(|()| match perms {
        Some(p) => fs::set_permissions(&tmp, p),
        None => Ok(()),
    });
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, &target)) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CC: Agent = Agent::ClaudeCode;

    fn set(agent: Agent, existing: Option<&str>, cmd: &str) -> String {
        edit(agent, existing, Some(cmd)).unwrap().unwrap()
    }

    #[test]
    fn commands() {
        assert_eq!(
            hook_command(CC, false, true),
            "cygularity hook --agent claude-code --log"
        );
        assert_eq!(
            hook_command(Agent::Cursor, true, false),
            "cygularity --mode enforce hook --agent cursor"
        );
    }

    #[test]
    fn creates_each_agents_file() {
        assert_eq!(
            set(CC, None, "cygularity hook"),
            r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "cygularity hook"
          }
        ]
      }
    ]
  }
}
"#
        );
        assert_eq!(set(Agent::Codex, Some("  \n"), "c"), set(CC, None, "c"));
        let cursor: serde_json::Value =
            serde_json::from_str(&set(Agent::Cursor, None, "cygularity hook")).unwrap();
        assert_eq!(
            cursor,
            serde_json::json!({"version": 1, "hooks": {"preToolUse": [{"command": "cygularity hook"}]}})
        );
    }

    const MINE: &str = r#"{
  "zebra": 1.50,
  "model": "opus",
  "hooks": {
    "Stop": [],
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "./mine.sh", "timeout": 5 }] }
    ]
  },
  "alpha": { "z": null, "a": [true, -3, 18446744073709551615] }
}"#;

    #[test]
    fn keeps_everything_else_and_its_order() {
        let out = set(CC, Some(MINE), "cygularity hook");
        let pos = |s: &str| {
            out.find(s)
                .unwrap_or_else(|| panic!("{s} missing in {out}"))
        };
        assert!(pos("zebra") < pos("model") && pos("\"hooks\"") < pos("alpha"));
        assert!(pos("Stop") < pos("PreToolUse") && pos("./mine.sh") < pos("cygularity hook"));
        assert!(out.contains("18446744073709551615") && out.contains("\"timeout\": 5"));
        // Removing it gives back exactly the original content.
        let back = edit(CC, Some(&out), None).unwrap().unwrap();
        let (a, b): (Json, Json) = (
            serde_json::from_str(&back).unwrap(),
            serde_json::from_str(MINE).unwrap(),
        );
        assert_eq!(a, b);
    }

    #[test]
    fn running_twice_changes_nothing_and_options_are_updated_in_place() {
        for agent in Agent::ALL {
            let one = set(agent, None, "cygularity hook");
            assert_eq!(edit(agent, Some(&one), Some("cygularity hook")), Ok(None));
            let two = set(agent, Some(&one), "cygularity --mode enforce hook");
            assert_eq!(two.matches("cygularity").count(), 1);
            assert_eq!(
                find_hook(agent, &two).as_deref(),
                Some("cygularity --mode enforce hook")
            );
        }
        // Two copies (e.g. a hand-made one) become one.
        let two = r#"{"hooks":{"PreToolUse":[
            {"hooks":[{"type":"command","command":"cygularity hook"},{"type":"command","command":"x"}]},
            {"hooks":[{"type":"command","command":"/usr/bin/cygularity --mode enforce hook"}]}]}}"#;
        let out = set(CC, Some(two), "cygularity hook --log");
        assert_eq!(out.matches("cygularity").count(), 1);
        assert!(out.contains("\"x\""));
    }

    #[test]
    fn remove() {
        for agent in Agent::ALL {
            assert_eq!(edit(agent, None, None), Ok(None));
            assert_eq!(edit(agent, Some(r#"{"hooks":{}}"#), None), Ok(None));
            let out = edit(agent, Some(&set(agent, None, "cygularity hook")), None);
            let expect = if agent == Agent::Cursor {
                "{\n  \"version\": 1\n}\n"
            } else {
                "{}\n"
            };
            assert_eq!(out, Ok(Some(expect.into())));
        }
    }

    #[test]
    fn refuses_files_it_cannot_edit_safely() {
        for bad in [
            "{",
            "// comment\n{}",
            "[]",
            r#"{"hooks": 1}"#,
            r#"{"hooks": {"PreToolUse": {}}}"#,
        ] {
            assert!(
                edit(CC, Some(bad), Some("cygularity hook")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn recognizes_our_hook() {
        for c in [
            "cygularity hook",
            "cygularity --mode enforce hook --audit-log /tmp/a.jsonl",
            "\"/opt/my tools/cygularity\" hook",
            r"C:\Users\me\cygularity.exe hook",
            "npx -y @cygularity/proxy hook",
        ] {
            assert!(is_ours(c), "{c}");
        }
        for c in [
            "./hook",
            "cygularity status",
            "echo cygularity-hook",
            "my-cygularity hook",
            "npx proxy hook",
        ] {
            assert!(!is_ours(c), "{c}");
        }
    }
}
