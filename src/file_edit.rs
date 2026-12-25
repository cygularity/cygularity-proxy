//! Tells text that is saved to a file apart from a command that is run.
//!
//! "Drops a table" in documentation or a test is not an action. Built-in rules
//! about commands and paths therefore skip the text of a file edit; if the file
//! is a script they still flag it, since running the script later shows only
//! its name. Secret rules, workspace rules and local rules check everything.
//!
//! When in doubt the answer is `None`: the whole action is checked as before.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

/// The parts of a file edit that command and path rules look at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileEdit {
    /// Everything but the file's text: paths, options, the shell line itself.
    pub rest: String,
    /// Text added to script files. Empty for any other file.
    pub script: String,
}

impl FileEdit {
    fn add(&mut self, script: bool, text: &str) {
        if script || text.starts_with("#!") {
            self.script.push_str(text);
            self.script.push('\n');
        }
    }
}

const SCRIPT_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "ksh", "ps1", "psm1", "bat", "cmd", "sql", "ipynb",
];
const SCRIPT_NAMES: &[&str] = &[
    "makefile",
    "gnumakefile",
    "justfile",
    "dockerfile",
    "crontab",
    "package.json",
    ".envrc",
    ".profile",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
];
const SCRIPT_FOLDERS: &[&str] = &[".git/hooks/", ".husky/", ".github/workflows/"];

fn is_script(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    SCRIPT_NAMES.contains(&name)
        || name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| SCRIPT_EXTENSIONS.contains(&ext))
        || SCRIPT_FOLDERS.iter().any(|d| p.contains(d))
}

/// An agent's own file editing tool. Not for MCP tools, whatever their name:
/// we cannot know what those do with their arguments.
pub fn from_tool(name: &str, input: &Value) -> Option<FileEdit> {
    if !matches!(
        name,
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "StrReplace"
    ) {
        return None;
    }
    let path = ["file_path", "path", "notebook_path"]
        .iter()
        .find_map(|k| input.get(k).and_then(Value::as_str))?;
    let script = is_script(path);
    let mut out = FileEdit::default();
    split_fields(input, script, &mut out);
    Some(out)
}

fn split_fields(v: &Value, script: bool, out: &mut FileEdit) {
    let Value::Object(map) = v else {
        rest_strings(v, &mut out.rest);
        return;
    };
    for (k, v) in map {
        match (k.as_str(), v) {
            (
                "content" | "contents" | "new_string" | "new_str" | "new_source",
                Value::String(s),
            ) => out.add(script, s),
            ("old_string" | "old_str", Value::String(_)) => {} // being removed
            ("edits", Value::Array(a)) => a.iter().for_each(|e| split_fields(e, script, out)),
            _ => rest_strings(v, &mut out.rest),
        }
    }
}

fn rest_strings(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(a) => a.iter().for_each(|x| rest_strings(x, out)),
        Value::Object(m) => m.values().for_each(|x| rest_strings(x, out)),
        _ => {}
    }
}

/// Codex's `apply_patch` text.
pub fn from_patch(patch: &str) -> Option<FileEdit> {
    let mut out = FileEdit::default();
    let mut added = String::new();
    let mut script = false;
    let mut files = 0;
    for line in patch.lines() {
        let path = ["Add File: ", "Update File: ", "Delete File: ", "Move to: "]
            .iter()
            .find_map(|h| line.strip_prefix("*** ")?.strip_prefix(h));
        if let Some(p) = path {
            if !line.starts_with("*** Move to: ") {
                out.add(script, &std::mem::take(&mut added));
                script = false;
            }
            files += 1;
            script |= is_script(p.trim());
            rest_strings(&Value::from(p), &mut out.rest);
        } else if let Some(a) = line.strip_prefix('+') {
            added.push_str(a);
            added.push('\n');
        } else if !(line.is_empty() || line.starts_with([' ', '-', '@', '*'])) {
            rest_strings(&Value::from(line), &mut out.rest);
        }
    }
    out.add(script, &added);
    (files > 0).then_some(out)
}

/// `cat > file <<'EOF'` and friends in a shell command. The text counts as a
/// file edit only if nothing in the command could run it: every other line must
/// be made of a few harmless programs and contain no expansion that runs
/// something.
pub fn from_shell(command: &str) -> Option<FileEdit> {
    if !command.contains("<<") || command.contains('\r') {
        return None;
    }
    let (quiet, heredoc) = (QUIET.as_ref()?, HEREDOC.as_ref()?);
    let mut out = FileEdit::default();
    let mut found = false;
    let mut lines = command.split('\n');
    while let Some(line) = lines.next() {
        rest_strings(&Value::from(line), &mut out.rest);
        if quiet.is_match(line) {
            continue;
        }
        let c = heredoc.captures(line)?;
        let quoted = c.name("sq").or(c.name("dq"));
        let end = quoted.or(c.name("bare"))?.as_str();
        let tabs = &c["dash"] == "-";
        let mut body = String::new();
        loop {
            let l = lines.next()?; // no end marker: not something we understand
            if end == (if tabs { l.trim_start_matches('\t') } else { l }) {
                break;
            }
            // Without quotes around the marker the shell expands the text, and
            // a trailing backslash joins lines (even with the end marker).
            if quoted.is_none() && (l.contains("$(") || l.contains('`') || l.ends_with('\\')) {
                return None;
            }
            body.push_str(l);
            body.push('\n');
        }
        let script = line
            .split([' ', '\t', '>', '|', ';'])
            .any(|w| is_script(w.trim_matches(['"', '\''])));
        out.add(script, &body);
        found = true;
    }
    found.then_some(out)
}

/// One word: plain characters, simple variables, and quoted text without
/// anything the shell would expand. No `<`, `(`, `&`, `\` or backtick.
const WORD: &str = r#"(?:[A-Za-z0-9_./~@+%:=,{}\[\]*?-]|\$[A-Za-z0-9_]+|"[^"`$\\]*"|'[^']*')+"#;

fn command_pattern() -> (String, String) {
    let redirect = format!(r"(?:[012]?>>?[ \t]*{WORD}|2>&1)");
    // Programs that neither run a file nor pass text on to something that does.
    let command = format!(
        r"(?:cd|mkdir|ls|pwd|echo|cat|tee|head|tail|wc|touch|chmod|true)(?:[ \t]+{WORD}|[ \t]*{redirect})*"
    );
    (redirect, command)
}

/// A blank line, a comment, or only harmless commands.
static QUIET: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let (_, command) = command_pattern();
    Regex::new(&format!(
        r"^[ \t]*(?:#.*|{command}(?:[ \t]*(?:&&|\|\||;|\|)[ \t]*{command})*[ \t]*;?[ \t]*)?$"
    ))
    .ok()
});

/// The same, with one `cat` or `tee` that reads a here-document.
static HEREDOC: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let (redirect, command) = command_pattern();
    Regex::new(&format!(
        r#"^[ \t]*(?:{command}[ \t]*(?:&&|;)[ \t]*)*(?:cat|tee)(?:[ \t]+{WORD}|[ \t]*{redirect})*[ \t]*<<(?P<dash>-?)[ \t]*(?:'(?P<sq>[A-Za-z0-9_]+)'|"(?P<dq>[A-Za-z0-9_]+)"|(?P<bare>[A-Za-z0-9_]+))(?:[ \t]+{WORD}|[ \t]*{redirect})*(?:[ \t]*(?:&&|;|\|)[ \t]*{command})*[ \t]*$"#
    ))
    .ok()
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_are_recognised() {
        for p in [
            "a/b.sh",
            r"C:\x\Deploy.PS1",
            "db/001.sql",
            "Makefile",
            ".git/hooks/pre-push",
            "/repo/.github/workflows/ci.yml",
            "~/.zshrc",
        ] {
            assert!(is_script(p), "{p}");
        }
        for p in ["README.md", "page.tsx", "sh", "src/shell.rs", "config.yml"] {
            assert!(!is_script(p), "{p}");
        }
    }

    #[test]
    fn heredocs_that_only_write_a_file() {
        let e = from_shell("mkdir -p a && cat > a/x.md <<'EOF'\nTEXT $(x)\nEOF\nls -la a").unwrap();
        assert!(!e.rest.contains("TEXT") && e.rest.contains("a/x.md") && e.script.is_empty());
        for c in [
            "cat <<EOF > x.sh\nTEXT\nEOF",
            "cat <<\"EOF\" | tee \"x y.sh\" >/dev/null\nTEXT\nEOF\n",
            "tee -a x.sh <<-EOF\n\tTEXT\n\tEOF",
            "cat > x <<'EOF'\n#!/bin/sh\nTEXT\nEOF",
        ] {
            let e = from_shell(c).unwrap_or_else(|| panic!("{c}"));
            assert!(e.script.contains("TEXT") && !e.rest.contains("TEXT"), "{c}");
        }
    }

    #[test]
    fn anything_that_might_run_the_text_is_not_a_file_edit() {
        for c in [
            "ls",
            "bash <<'EOF'\nTEXT\nEOF",
            "python3 - <<'EOF'\nTEXT\nEOF",
            "cat <<'EOF' | sh\nTEXT\nEOF",
            "cat <<'EOF' | psql\nTEXT\nEOF",
            "cat > >(sh) <<'EOF'\nTEXT\nEOF",
            "cat > x <<'EOF'\nTEXT\nEOF\nsh x",
            "cat > x <<'EOF'\nTEXT\nEOF\nls; ./x",
            "cat > x <<'EOF' && . ./x\nTEXT\nEOF",
            "cat > x <<'EOF'\nTEXT\nEOF\necho $(sh x)",
            "cat > x <<'EOF' &\nTEXT\nEOF",
            // The shell expands the text.
            "cat > x <<EOF\n$(TEXT)\nEOF",
            "cat > x <<EOF\n`TEXT`\nEOF",
            // The end marker is not where it seems to be.
            "cat > x <<EOF\na\nEO\\\nF\nTEXT\nEOF",
            "cat > x <<'EOF'\r\na\nEOF\r\nTEXT\nEOF",
            "cat > x <<'EOF'\nTEXT",
            // Not a here-document at all.
            "echo \"<<'EOF'\"\nTEXT\nEOF",
            "echo '\ncat <<EOF\n'\nTEXT\nEOF",
            "echo $'\\'' <<'EOF'\nTEXT\nEOF",
            "# cat <<'EOF'\nTEXT\nEOF",
            "cat <<<EOF\nTEXT\nEOF",
        ] {
            assert_eq!(from_shell(c), None, "{c}");
        }
    }
}
