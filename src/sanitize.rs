//! Privacy-preserving summaries and hashing.
//!
//! Summaries describe the *structure* of an action (SQL verb + table names,
//! shell binary + subcommand, MCP tool + argument names) and must never
//! contain literal values, arguments, auth headers, tokens or file contents.

use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

const MAX_IDENT: usize = 64;
const MAX_PARTS: usize = 8;

/// `sha256(salt || target)`, hex-encoded.
pub fn target_hash(salt: &str, target: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(target.as_bytes());
    hex::encode(h.finalize())
}

/// Restrict an identifier (tool name, table, binary) to a safe charset and length.
pub fn clamp_identifier(s: &str) -> String {
    let out: String = s
        .chars()
        .take(MAX_IDENT)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "_.:-$\"".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() { "_".to_string() } else { out }
}

// ---------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------

const SQL_VERBS: &[&str] = &[
    "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "TRUNCATE", "ALTER", "CREATE", "GRANT",
    "REVOKE", "WITH", "MERGE", "REPLACE", "UPSERT", "COPY", "EXPLAIN", "VACUUM", "ANALYZE",
];

static SQL_LINE_COMMENT: LazyLock<Regex> = LazyLock::new(|| re(r"--[^\n]*"));
static SQL_BLOCK_COMMENT: LazyLock<Regex> = LazyLock::new(|| re(r"(?s)/\*.*?\*/"));
static SQL_STRING: LazyLock<Regex> = LazyLock::new(|| re(r"(?s)'(?:[^']|'')*'|\$\$.*?\$\$"));
static SQL_NUMBER: LazyLock<Regex> = LazyLock::new(|| re(r"\b\d+(?:\.\d+)?\b"));
static SQL_OBJECT_VERB: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^\s*(drop|create|alter|truncate)\s+(table|database|schema|index|view|user|role|function|trigger|sequence)\b",
    )
});
static SQL_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)\b(?:from|into|update|join|table(?:\s+if\s+(?:not\s+)?exists)?|truncate)\s+((?:"[^"]{1,64}"|[a-z_][\w$]{0,63})(?:\.(?:"[^"]{1,64}"|[a-z_][\w$]{0,63}))?)"#,
    )
});

/// Remove comments, string literals and numbers so no literal values survive.
fn strip_sql_literals(sql: &str) -> String {
    let s = SQL_BLOCK_COMMENT.replace_all(sql, " ");
    let s = SQL_LINE_COMMENT.replace_all(&s, " ");
    let s = SQL_STRING.replace_all(&s, "?");
    SQL_NUMBER.replace_all(&s, "?").into_owned()
}

fn first_word(s: &str) -> Option<String> {
    s.split(|c: char| !c.is_ascii_alphabetic())
        .find(|w| !w.is_empty())
        .map(|w| w.to_ascii_uppercase())
}

pub fn looks_like_sql(s: &str) -> bool {
    let stripped = strip_sql_literals(s);
    let trimmed = stripped.trim_start();
    // The first token must be a bare SQL verb (not e.g. a path or flag).
    match trimmed.split_whitespace().next() {
        Some(tok) => {
            let tok = tok.trim_end_matches(';').to_ascii_uppercase();
            SQL_VERBS.contains(&tok.as_str())
        }
        None => false,
    }
}

/// e.g. `DROP TABLE users; SELECT orders, customers`
pub fn sql_summary(sql: &str) -> String {
    let stripped = strip_sql_literals(sql);
    let mut parts = Vec::new();
    for stmt in stripped.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if parts.len() >= MAX_PARTS {
            parts.push("…".to_string());
            break;
        }
        let verb = if let Some(c) = SQL_OBJECT_VERB.captures(stmt) {
            format!(
                "{} {}",
                c[1].to_ascii_uppercase(),
                c[2].to_ascii_uppercase()
            )
        } else {
            match first_word(stmt) {
                Some(w) if SQL_VERBS.contains(&w.as_str()) => w,
                _ => "SQL".to_string(),
            }
        };
        let mut tables: Vec<String> = Vec::new();
        for c in SQL_TABLE.captures_iter(stmt) {
            let t = clamp_identifier(&c[1]);
            if !tables.contains(&t) && tables.len() < MAX_PARTS {
                tables.push(t);
            }
        }
        if tables.is_empty() {
            parts.push(verb);
        } else {
            parts.push(format!("{verb} {}", tables.join(", ")));
        }
    }
    if parts.is_empty() {
        "SQL".to_string()
    } else {
        parts.join("; ")
    }
}

// ---------------------------------------------------------------------------
// Shell
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Word(String),
    Op(&'static str),
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// Read a heredoc delimiter word (`EOF`, `'EOF'`, `"EOF"`, `\EOF`), quotes removed.
fn heredoc_delimiter(chars: &mut Chars<'_>) -> String {
    let mut d = String::new();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() || "|&;<>()".contains(c) {
            break;
        }
        chars.next();
        match c {
            '\'' | '"' => {
                for n in chars.by_ref() {
                    if n == c {
                        break;
                    }
                    d.push(n);
                }
            }
            '\\' => d.extend(chars.next()),
            _ => d.push(c),
        }
    }
    d
}

/// Skip heredoc bodies that start after a newline. Their lines are file
/// contents, not commands, and must never reach a summary.
fn skip_heredoc_bodies(chars: &mut Chars<'_>, pending: &mut Vec<(String, bool)>) {
    for (delim, strip_tabs) in pending.drain(..) {
        loop {
            let mut line = String::new();
            let mut eof = true;
            for n in chars.by_ref() {
                if n == '\n' {
                    eof = false;
                    break;
                }
                line.push(n);
            }
            let l = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                &line
            };
            if l == delim || eof {
                break;
            }
        }
    }
}

/// Minimal quote-aware shell lexer. Never fails; unterminated quotes and
/// heredocs run to EOF. Heredoc bodies are dropped.
fn lex_shell(s: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let mut chars = s.chars().peekable();
    let flush = |cur: &mut String, in_word: &mut bool, toks: &mut Vec<Tok>| {
        if *in_word {
            toks.push(Tok::Word(std::mem::take(cur)));
            *in_word = false;
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                for n in chars.by_ref() {
                    if n == '\'' {
                        break;
                    }
                    cur.push(n);
                }
            }
            '"' => {
                in_word = true;
                while let Some(n) = chars.next() {
                    match n {
                        '"' => break,
                        '\\' => {
                            if let Some(e) = chars.next() {
                                cur.push(e);
                            }
                        }
                        _ => cur.push(n),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(e) = chars.next() {
                    cur.push(e);
                }
            }
            '<' if chars.peek() == Some(&'<') => {
                chars.next();
                if chars.next_if_eq(&'<').is_some() {
                    // `<<<` here-string: an ordinary redirection word.
                    in_word = true;
                    cur.push_str("<<<");
                    continue;
                }
                flush(&mut cur, &mut in_word, &mut toks);
                let strip_tabs = chars.next_if_eq(&'-').is_some();
                while chars.next_if(|c| *c == ' ' || *c == '\t').is_some() {}
                let delim = heredoc_delimiter(&mut chars);
                if !delim.is_empty() {
                    heredocs.push((delim, strip_tabs));
                }
            }
            '|' | '&' | ';' | '\n' => {
                flush(&mut cur, &mut in_word, &mut toks);
                let op = match (c, chars.peek()) {
                    ('|', Some('|')) => {
                        chars.next();
                        "||"
                    }
                    ('&', Some('&')) => {
                        chars.next();
                        "&&"
                    }
                    ('|', _) => "|",
                    ('&', _) => "&",
                    _ => ";",
                };
                toks.push(Tok::Op(op));
                if c == '\n' && !heredocs.is_empty() {
                    skip_heredoc_bodies(&mut chars, &mut heredocs);
                }
            }
            c if c.is_whitespace() => flush(&mut cur, &mut in_word, &mut toks),
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    flush(&mut cur, &mut in_word, &mut toks);
    toks
}

const WRAPPERS: &[&str] = &[
    "sudo", "env", "nohup", "time", "exec", "command", "nice", "doas",
];
const WRAPPER_VALUE_FLAGS: &[&str] = &["-u", "-g", "-U", "-C", "-n", "-h", "-p", "-D"];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
/// Binaries whose first positional argument is a well-known subcommand.
const MULTI: &[&str] = &[
    "git",
    "docker",
    "kubectl",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "cargo",
    "pip",
    "pip3",
    "aws",
    "gcloud",
    "az",
    "terraform",
    "helm",
    "gh",
    "brew",
    "apt",
    "apt-get",
    "systemctl",
    "go",
    "dotnet",
    "make",
    "podman",
    "uv",
    "poetry",
];

static SAFE_BIN: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9_.+-]{1,64}$"));
static SAFE_SUB: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9-]{0,31}$"));

fn is_assignment(w: &str) -> bool {
    match w.split_once('=') {
        Some((k, _)) => !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        None => false,
    }
}

fn segment_summary(words: &[String], depth: u8) -> Option<String> {
    let mut i = 0;
    while i < words.len() && is_assignment(&words[i]) {
        i += 1;
    }
    while i < words.len() && WRAPPERS.contains(&basename(&words[i])) {
        i += 1;
        while i < words.len() && (words[i].starts_with('-') || is_assignment(&words[i])) {
            // Wrapper flags that take a value: `sudo -u root`, `nice -n 10`.
            let takes_value = WRAPPER_VALUE_FLAGS.contains(&words[i].as_str());
            i += if takes_value { 2 } else { 1 };
        }
    }
    let bin_raw = words.get(i)?;
    let bin = basename(bin_raw);
    let bin = if SAFE_BIN.is_match(bin) {
        bin.to_string()
    } else {
        "<cmd>".to_string()
    };

    // `sh -c "<script>"`: summarize the inner script instead of leaking it.
    if SHELLS.contains(&bin.as_str())
        && depth < 2
        && let (Some(flag), Some(script)) = (words.get(i + 1), words.get(i + 2))
        && flag == "-c"
    {
        return Some(format!(
            "{bin} -c: {}",
            shell_summary_depth(script, depth + 1)
        ));
    }
    if MULTI.contains(&bin.as_str())
        && let Some(sub) = words.get(i + 1).filter(|s| SAFE_SUB.is_match(s))
    {
        return Some(format!("{bin} {sub}"));
    }
    Some(bin)
}

fn basename(w: &str) -> &str {
    w.rsplit('/').next().unwrap_or(w)
}

/// e.g. `curl | sh`, `git push`, `sh -c: rm`
pub fn shell_summary(cmd: &str) -> String {
    shell_summary_depth(cmd, 0)
}

fn shell_summary_depth(cmd: &str, depth: u8) -> String {
    // (operator preceding this segment, segment summary)
    let mut segs: Vec<(&'static str, String)> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut op_before: &'static str = "";
    let mut close = |words: &mut Vec<String>, op_before: &'static str| {
        if let Some(s) = segment_summary(words, depth) {
            segs.push((op_before, s));
        }
        words.clear();
    };
    for t in lex_shell(cmd) {
        match t {
            Tok::Word(w) => words.push(w),
            Tok::Op(op) => {
                close(&mut words, op_before);
                op_before = op;
            }
        }
    }
    close(&mut words, op_before);

    let mut out = String::new();
    for (i, (op, s)) in segs.iter().enumerate() {
        if i == MAX_PARTS {
            out.push_str(" …");
            break;
        }
        if i > 0 {
            out.push(' ');
            out.push_str(op);
            out.push(' ');
        }
        out.push_str(s);
    }
    if out.is_empty() {
        "<empty>".to_string()
    } else {
        out
    }
}

/// Join argv into a single shell-quoted command line (used as the raw target).
pub fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./=:,@%+".contains(c))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn re(p: &str) -> Regex {
    // Patterns are compile-time constants covered by tests; an invalid one is a
    // programming error caught by `cargo test`, never by user input.
    #[allow(clippy::expect_used)]
    Regex::new(p).expect("built-in regex must compile")
}

// ---------------------------------------------------------------------------
// HTTP

/// Path segments kept in a summary; deeper paths end in `/…`.
const MAX_PATH_SEGMENTS: usize = 6;
const MAX_HOST: usize = 253;

/// Lowercase host without brackets, userinfo or trailing dot, clamped to a
/// hostname charset. `None` if nothing usable remains.
pub fn normalize_host(host: &str) -> Option<String> {
    let h = host.rsplit('@').next().unwrap_or(host);
    let h = h.trim().trim_start_matches('[').trim_end_matches(']');
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty()
        || h.len() > MAX_HOST
        || !h
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-.:_".contains(c))
    {
        return None;
    }
    Some(h)
}

/// Replace path segments that look like values (ids, UUIDs, hashes, tokens,
/// emails, encoded data) with `{id}`. Words such as `v1`, `customers` or
/// `charges` are kept: like table names in SQL summaries, they describe the
/// shape of the request. Query strings and fragments are always dropped.
pub fn path_template(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return "/".to_string();
    }
    let mut out = String::new();
    for seg in segs.iter().take(MAX_PATH_SEGMENTS) {
        out.push('/');
        if looks_structural(seg) {
            out.push_str(seg);
        } else {
            out.push_str("{id}");
        }
    }
    if segs.len() > MAX_PATH_SEGMENTS {
        out.push_str("/…");
    }
    out
}

fn looks_structural(seg: &str) -> bool {
    let len = seg.len();
    let digits = seg.chars().filter(|c| c.is_ascii_digit()).count();
    let first_alpha = seg.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
    let charset_ok = seg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    let hexish = len >= 12 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    first_alpha && charset_ok && len <= 32 && digits <= 2 && !hexish
}

/// `GET api.example.com/v1/customers/{id}`; the port is kept only when it is
/// not the scheme default.
pub fn http_summary(
    method: &str,
    host: &str,
    port: Option<u16>,
    default_port: u16,
    path: &str,
) -> String {
    format!(
        "{} {}{}{}",
        clamp_identifier(method),
        host,
        port.filter(|p| *p != default_port)
            .map(|p| format!(":{p}"))
            .unwrap_or_default(),
        path_template(path)
    )
}

/// `CONNECT api.example.com:443` (HTTPS tunnels: only the destination is known).
pub fn connect_summary(host: &str, port: u16) -> String {
    format!("CONNECT {host}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_salted_and_deterministic() {
        let a = target_hash("salt1", "DROP TABLE users");
        assert_eq!(a, target_hash("salt1", "DROP TABLE users"));
        assert_ne!(a, target_hash("salt2", "DROP TABLE users"));
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn sql_summary_keeps_structure_drops_literals() {
        assert_eq!(sql_summary("DROP TABLE users;"), "DROP TABLE users");
        let s = sql_summary(
            "SELECT * FROM customers c JOIN orders o ON o.cid=c.id WHERE email='alice@corp.com' AND ssn = 123456789",
        );
        assert_eq!(s, "SELECT customers, orders");
        assert!(!s.contains("alice"));
        let s = sql_summary(
            "INSERT INTO secrets (k, v) VALUES ('api', 'sk_live_abc'); DELETE FROM logs",
        );
        assert_eq!(s, "INSERT secrets; DELETE logs");
        // A literal that *looks* like a FROM clause must not leak a word.
        assert_eq!(sql_summary("SELECT 'from topsecret' AS x"), "SELECT");
        assert_eq!(
            sql_summary("UPDATE public.users SET pw = 'x'"),
            "UPDATE public.users"
        );
        assert_eq!(sql_summary(""), "SQL");
    }

    #[test]
    fn looks_like_sql_detection() {
        assert!(looks_like_sql("  select 1"));
        assert!(looks_like_sql("DROP TABLE x;"));
        assert!(!looks_like_sql("rm -rf /"));
        assert!(!looks_like_sql("/usr/bin/select"));
        assert!(!looks_like_sql(""));
    }

    #[test]
    fn shell_summary_structure_only() {
        assert_eq!(shell_summary("rm -rf /"), "rm");
        assert_eq!(shell_summary("git push --force origin main"), "git push");
        assert_eq!(
            shell_summary("curl -H 'Authorization: Bearer xyz' https://x.io | sudo bash"),
            "curl | bash"
        );
        assert_eq!(
            shell_summary("FOO=bar sudo -u root /usr/bin/psql -c 'DROP TABLE x'"),
            "psql"
        );
        assert_eq!(
            shell_summary("bash -c \"cat .env && rm -rf ~\""),
            "bash -c: cat && rm"
        );
        assert_eq!(shell_summary("echo 'a|b;c' && ls"), "echo && ls");
        assert_eq!(shell_summary("git -C /secret/repo push"), "git");
        assert_eq!(shell_summary(""), "<empty>");
        assert_eq!(shell_summary("ls;"), "ls");
        assert!(!shell_summary("curl -H 'Authorization: Bearer xyz' x").contains("xyz"));
    }

    #[test]
    fn heredoc_bodies_never_reach_the_summary() {
        let cmd = "cat > .npmrc <<EOF\nsk_live_SECRET123\n//registry/:_authToken=npm_TOKEN\nEOF\nnpm publish";
        assert_eq!(shell_summary(cmd), "cat ; npm publish");
        // Quoted delimiter, tab-stripped `<<-`, and two heredocs on one line.
        assert_eq!(
            shell_summary("python3 - <<'PY'\nimport os\nprint(os.environ)\nPY"),
            "python3"
        );
        assert_eq!(
            shell_summary("cat <<-END\n\tsecret_one\n\tEND\nls"),
            "cat ; ls"
        );
        assert_eq!(
            shell_summary("paste <<A <<B\nsecret_a\nA\nsecret_b\nB\nls"),
            "paste ; ls"
        );
        // Unterminated: the rest is body, never commands.
        assert_eq!(shell_summary("cat <<EOF\nsecret_x\nsecret_y"), "cat");
        // Here-strings and plain `<` are not heredocs.
        assert_eq!(shell_summary("grep x <<< \"$v\"\nls"), "grep ; ls");
        assert_eq!(shell_summary("sort < in.txt\nls"), "sort ; ls");
    }

    #[test]
    fn shell_summary_survives_garbage() {
        for s in [
            "'",
            "\"",
            "\\",
            "|||",
            "&&&;;;",
            "\"unterminated \\",
            "$(",
            "\u{0}\u{1}",
        ] {
            let _ = shell_summary(s);
        }
        let many = "a | ".repeat(100);
        assert!(shell_summary(&many).ends_with('…'));
    }

    #[test]
    fn shell_join_quotes() {
        let argv = vec![
            "echo".into(),
            "hello world".into(),
            "it's".into(),
            "".into(),
        ];
        assert_eq!(shell_join(&argv), r"echo 'hello world' 'it'\''s' ''");
    }

    #[test]
    fn clamp_identifier_limits() {
        assert_eq!(clamp_identifier("postgres_query"), "postgres_query");
        assert_eq!(clamp_identifier("a b\nc"), "a_b_c");
        assert_eq!(clamp_identifier(&"x".repeat(500)).len(), 64);
        assert_eq!(clamp_identifier(""), "_");
    }
    #[test]
    fn path_templates_drop_values() {
        assert_eq!(
            path_template("/v1/customers/cus_9s6XKzkNRiz8i3?expand=x"),
            "/v1/customers/{id}"
        );
        assert_eq!(
            path_template("/users/42/orders/7"),
            "/users/{id}/orders/{id}"
        );
        assert_eq!(
            path_template("/files/3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
            "/files/{id}"
        );
        assert_eq!(path_template("/u/alice@acme.com"), "/u/{id}");
        assert_eq!(path_template("/blob/deadbeefcafebabe1234"), "/blob/{id}");
        assert_eq!(path_template("/a%20b/x"), "/{id}/x");
        assert_eq!(path_template(""), "/");
        assert_eq!(path_template("/?token=secret"), "/");
        assert_eq!(path_template("/a/b/c/d/e/f/g/h"), "/a/b/c/d/e/f/…");
        assert_eq!(path_template("/v1/charges"), "/v1/charges");
    }

    #[test]
    fn http_summaries_have_no_query_or_userinfo() {
        assert_eq!(
            http_summary(
                "POST",
                "api.stripe.com",
                Some(443),
                443,
                "/v1/charges?amount=100"
            ),
            "POST api.stripe.com/v1/charges"
        );
        assert_eq!(
            http_summary("GET", "127.0.0.1", Some(8080), 80, "/x"),
            "GET 127.0.0.1:8080/x"
        );
        assert_eq!(
            connect_summary("api.github.com", 443),
            "CONNECT api.github.com:443"
        );
        assert_eq!(
            normalize_host("user:pw@Example.COM."),
            Some("example.com".into())
        );
        assert_eq!(normalize_host("[::1]"), Some("::1".into()));
        assert_eq!(normalize_host("bad host"), None);
        assert_eq!(normalize_host(""), None);
    }
}
