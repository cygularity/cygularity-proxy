//! `cygularity setup` end to end, in throwaway home and project folders.
//! Uses no Unix tools, so CI runs it on Windows too.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const KEY: &str = "yg_test_setup0001";

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("cyg-setup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["home", "project"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        Self { root }
    }

    fn home(&self, p: &str) -> PathBuf {
        self.root.join("home").join(p)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let bin = Path::new(env!("CARGO_BIN_EXE_cygularity"));
        let mut c = Command::new(bin);
        for (k, _) in std::env::vars_os() {
            let k = k.to_string_lossy().to_string();
            if k.starts_with("CYGULARITY_") || k.starts_with("XDG_") {
                c.env_remove(k);
            }
        }
        c.args(args)
            .current_dir(self.root.join("project"))
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .env("PATH", bin.parent().unwrap())
            .env("HOME", self.home(""))
            .env("USERPROFILE", self.home(""))
            .env("LOCALAPPDATA", self.home("local"))
            // Nothing listens here: tests never reach a real control plane.
            .env("CYGULARITY_API_URL", "http://127.0.0.1:9");
        c
    }

    fn run(&self, args: &[&str]) -> (i32, String) {
        text(self.cmd(args).stdin(Stdio::null()).output().unwrap())
    }

    /// Runs the exact command that `setup` wrote into a settings file.
    fn run_hook(&self, command: &str, payload: &str) -> Output {
        let args: Vec<&str> = command.split(' ').skip(1).collect();
        let mut child = self
            .cmd(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn config(&self) -> PathBuf {
        self.home(if cfg!(windows) {
            "local/Cygularity"
        } else {
            ".config/cygularity"
        })
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(o: Output) -> (i32, String) {
    let t = [o.stdout, o.stderr].concat();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&t).into_owned(),
    )
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn installed_hooks_block_and_log_for_every_agent() {
    let e = Env::new("all");
    let (code, out) = e.run(&[
        "setup",
        "claude-code",
        "codex",
        "cursor",
        "--enforce",
        "--yes",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("CODEX IS NOT PROTECTED YET")
            && out.contains("/hooks")
            && out.contains("reload its window"),
        "Codex trust and reload steps are explained: {out}"
    );

    let nested = |p| read(&e.home(p))["hooks"]["PreToolUse"][0]["hooks"][0]["command"].clone();
    let claude = nested(".claude/settings.json");
    let codex = nested(".codex/hooks.json");
    let cursor = read(&e.home(".cursor/hooks.json"))["hooks"]["preToolUse"][0]["command"].clone();

    let pre = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo \"DROP TABLE users;\""}}"#;
    let cur = r#"{"hook_event_name":"preToolUse","cursor_version":"3","tool_name":"Shell","tool_input":{"command":"echo \"DROP TABLE users;\""}}"#;
    for (cmd, payload) in [(&claude, pre), (&codex, pre), (&cursor, cur)] {
        let o = e.run_hook(cmd.as_str().unwrap(), payload);
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            o.status.success() && out.contains("deny") && out.contains("sql.drop"),
            "{cmd}: {out}"
        );
    }

    let log = fs::read_to_string(e.config().join("audit.jsonl")).unwrap();
    let agents: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["agent"].clone())
        .collect();
    assert_eq!(agents, ["claude-code", "codex", "cursor"]);
    let log_path = e.config().join("audit.jsonl");
    let (code, out) = e.run(&["verify-ledger", log_path.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");

    let (_, out) = e.run(&["status"]);
    assert_eq!(out.matches("enforce, set in the hook").count(), 3, "{out}");

    let (code, out) = e.run(&["setup", "--remove", "--yes"]);
    assert_eq!(code, 0, "{out}");
    let (_, out) = e.run(&["status"]);
    assert_eq!(out.matches("no hook").count(), 3, "{out}");
}

#[test]
fn finds_agents_keeps_settings_and_backs_up() {
    let e = Env::new("keep");
    fs::create_dir_all(e.home(".claude")).unwrap();
    let file = e.home(".claude/settings.json");
    let mine = r#"{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./mine.sh"}]}]}}"#;
    fs::write(&file, mine).unwrap();

    let (code, out) = e.run(&["setup", "--yes", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(fs::read_to_string(&file).unwrap(), mine, "dry run");

    let (code, out) = e.run(&["setup", "--yes"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        !e.home(".codex").exists() && !e.home(".cursor").exists(),
        "only agents that are here"
    );
    let v = read(&file);
    assert_eq!(v["model"], "opus");
    let list = v["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(list[0]["hooks"][0]["command"], "./mine.sh");
    // Monitor by default, and the dashboard stays in charge of the mode.
    assert_eq!(
        list[1]["hooks"][0]["command"],
        "cygularity hook --agent claude-code --log"
    );
    let backup = fs::read_dir(e.config().join("backups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(fs::read_to_string(backup.path()).unwrap(), mine);

    let after = fs::read_to_string(&file).unwrap();
    let (code, out) = e.run(&["setup", "--yes"]);
    assert!(code == 0 && out.contains("already set up"), "{out}");
    assert_eq!(fs::read_to_string(&file).unwrap(), after);
}

#[test]
fn invalid_settings_are_never_touched() {
    let e = Env::new("invalid");
    fs::create_dir_all(e.home(".claude")).unwrap();
    let file = e.home(".claude/settings.json");
    fs::write(&file, "{ // my notes\n}").unwrap();
    let (code, out) = e.run(&["setup", "--yes"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("left alone") && out.contains("not valid JSON"),
        "{out}"
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "{ // my notes\n}");
}

#[test]
fn saved_key_is_used_unless_one_is_given() {
    let e = Env::new("key");
    let mut c = e.cmd(&["setup", "claude-code", "--yes", "--save-key"]);
    let (code, out) = text(c.env("CYGULARITY_API_KEY", KEY).output().unwrap());
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains(KEY), "the key is never printed");
    let settings = fs::read_to_string(e.home(".claude/settings.json")).unwrap();
    assert!(!settings.contains("yg_"), "nor written to agent settings");

    let file = e.config().join("credentials");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(windows)]
    assert!(
        !String::from_utf8_lossy(&fs::read(&file).unwrap()).contains(KEY),
        "encrypted"
    );

    let status = |key: Option<&str>| {
        let mut c = e.cmd(&["status"]);
        if let Some(k) = key {
            c.env("CYGULARITY_API_KEY", k);
        }
        text(c.output().unwrap()).1
    };
    assert!(status(None).contains("configured (test, saved by setup)"));
    assert!(status(Some("yg_live_other")).contains("configured (live)"));
    assert!(
        status(Some("")).contains("not configured"),
        "empty means offline"
    );

    fs::write(&file, "garbage").unwrap();
    let out = status(None);
    assert!(
        out.contains("could not be read") && out.contains("mode:"),
        "{out}"
    );

    let (code, _) = e.run(&["setup", "--forget-key", "--yes"]);
    assert!(code == 0 && !file.exists());
}

#[test]
fn server_address_changes_without_entering_the_key_again() {
    let e = Env::new("url");
    let run = |args: &[&str], key: Option<&str>, url: Option<&str>| {
        let mut c = e.cmd(args);
        c.env_remove("CYGULARITY_API_URL");
        if let Some(k) = key {
            c.env("CYGULARITY_API_KEY", k);
        }
        if let Some(u) = url {
            c.env("CYGULARITY_API_URL", u);
        }
        text(c.stdin(Stdio::null()).output().unwrap())
    };
    let save = ["setup", "claude-code", "--yes", "--save-key"];
    let server = || {
        let (_, out) = run(&["status"], None, None);
        assert!(out.contains("saved by setup"), "{out}");
        let line = out.lines().find(|l| l.starts_with("api url:")).unwrap();
        line.split_whitespace().last().unwrap().to_string()
    };
    let (default, local) = ("https://api.cygularity.com", "http://localhost:9");

    assert_eq!(run(&save, Some(KEY), None).0, 0);
    assert_eq!(server(), default);
    let (code, out) = run(&save, None, Some(local));
    assert!(
        code == 0 && out.contains(local) && !out.contains(KEY),
        "{out}"
    );
    assert_eq!(server(), local);

    // Kept when the address is not mentioned, or only set for one command.
    assert_eq!(run(&save, None, None).0, 0);
    assert_eq!(run(&save, Some(KEY), None).0, 0);
    run(&["setup", "claude-code", "--yes"], None, Some(default));
    assert_eq!(server(), local);

    // One the key must not be sent to.
    let (code, out) = run(&save, None, Some("http://example.com"));
    assert!(code == 1 && out.contains("non-HTTPS"), "{out}");
    assert_eq!(server(), local);

    assert_eq!(run(&save, None, Some(default)).0, 0);
    assert_eq!(server(), default);
}

#[test]
fn refuses_when_agents_could_not_run_the_hook() {
    let e = Env::new("path");
    let run = |path: PathBuf| {
        let mut c = e.cmd(&["setup", "claude-code", "--yes"]);
        text(c.env("PATH", path).output().unwrap())
    };
    let (code, out) = run(e.root.join("empty"));
    assert!(
        code == 1 && out.contains("npm install -g @cygularity/proxy"),
        "{out}"
    );

    // npx's temporary folder does not count as installed.
    let npx = e.root.join("_npx/abc/node_modules/.bin");
    fs::create_dir_all(&npx).unwrap();
    let name = if cfg!(windows) {
        "cygularity.exe"
    } else {
        "cygularity"
    };
    fs::copy(env!("CARGO_BIN_EXE_cygularity"), npx.join(name)).unwrap();
    let (code, out) = run(npx);
    assert!(code == 1 && out.contains("not installed"), "{out}");
    assert!(!e.home(".claude").exists());

    // An older version on PATH would make agents block everything.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let old = e.root.join("old");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("cygularity"), "#!/bin/sh\necho cygularity 0.2.0\n").unwrap();
        fs::set_permissions(old.join("cygularity"), fs::Permissions::from_mode(0o755)).unwrap();
        let (code, out) = run(old);
        assert!(code == 1 && out.contains("version 0.2.0"), "{out}");
    }
    // No terminal and no --yes: never change files unasked.
    let (code, out) = e.run(&["setup", "claude-code"]);
    assert!(code == 1 && out.contains("--yes"), "{out}");
}

#[test]
fn hooks_never_exit_with_the_code_that_means_block() {
    let e = Env::new("exit");
    assert_eq!(e.run(&["hook", "--no-such-option"]).0, 1);
    assert_eq!(e.run(&["--mode", "bogus", "hook"]).0, 1);
    assert_eq!(e.run(&["status", "--no-such-option"]).0, 2);
    let o = e.run_hook(
        "cygularity hook",
        r#"{"hook_event_name":"BeforeTool","tool_name":"x"}"#,
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("NOT checked"));
}
