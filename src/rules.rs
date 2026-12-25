//! Rules as data.
//!
//! Every rule, including the built-in baseline, is a [`RuleSpec`] that can be
//! expressed as JSON. Paid rule packs and workspace custom rules arrive in the
//! signed policy bundle in exactly this format; the public engine just compiles
//! and runs them.
//!
//! ```json
//! { "id": "sql.drop", "description": "...", "effect": "block",
//!   "match": { "type": "regex", "pattern": "(?i)\\bdrop\\s+table\\b" } }
//! ```

use serde::{Deserialize, Serialize};

use crate::policy::Effect;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub effect: Effect,
    /// A synced rule with `enabled: false` disables a baseline rule of the same id.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub matcher: MatchSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MatchSpec {
    /// Matches anywhere in the target.
    Regex { pattern: String },
    /// Some `;`-separated statement matches `pattern` but not `unless`.
    StatementUnless { pattern: String, unless: String },
    /// HTTP only: the destination host matches one of `hosts` (a denylist).
    /// Patterns: `example.com` (exact), `*.example.com` (any subdomain, not
    /// the apex), `*` (any host) or `<public-ip>` (a literal IP address that
    /// is not loopback, private, link-local or otherwise reserved).
    Host { hosts: Vec<String> },
    /// HTTP only: the destination host matches none of `hosts` (an allowlist).
    HostNotIn { hosts: Vec<String> },
}

fn default_true() -> bool {
    true
}

/// Where an active rule came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    /// Compiled into the proxy ([`baseline`]).
    Builtin,
    /// From the signed workspace policy (dashboard, rule packs).
    Workspace,
    /// From a local `--rules` file.
    Local,
}

impl RuleSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "built-in",
            Self::Workspace => "workspace",
            Self::Local => "local",
        }
    }
}

/// Upper bounds for a local `--rules` file.
pub const MAX_LOCAL_RULES_BYTES: u64 = 1024 * 1024;
pub const MAX_LOCAL_RULES: usize = 500;
/// Same limit the cloud applies to `matched_rule`.
pub const MAX_RULE_ID_LEN: usize = 128;

/// Rule ids end up in telemetry as `matched_rule`, so keep them short and plain.
pub fn valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RULE_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

/// Parse a local rules file: `{"rules": [RuleSpec, ...]}` or a bare array.
/// Fails as a whole on malformed JSON, too many rules or an invalid id;
/// individual rules that do not compile are reported later by the engine.
pub fn parse_local(bytes: &[u8]) -> Result<Vec<RuleSpec>, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wrapped {
        rules: Vec<RuleSpec>,
    }
    // Pick the shape from the first character so serde's error names the real problem.
    let bare = bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'[');
    let parsed = if bare {
        serde_json::from_slice::<Vec<RuleSpec>>(bytes)
    } else {
        serde_json::from_slice::<Wrapped>(bytes).map(|w| w.rules)
    };
    let specs = parsed.map_err(|e| format!("not a valid rules file: {e}"))?;
    if specs.len() > MAX_LOCAL_RULES {
        return Err(format!(
            "{} rules; a local file may hold at most {MAX_LOCAL_RULES}",
            specs.len()
        ));
    }
    for s in &specs {
        if !valid_rule_id(&s.id) {
            return Err(format!(
                "invalid rule id {:?}: use 1 to {MAX_RULE_ID_LEN} letters, digits, '.', '_', ':' or '-'",
                s.id
            ));
        }
    }
    Ok(specs)
}

/// Read and parse a local rules file (size-limited).
pub fn load_local(path: &std::path::Path) -> Result<Vec<RuleSpec>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_LOCAL_RULES_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read: {e}"))?;
    if buf.len() as u64 > MAX_LOCAL_RULES_BYTES {
        return Err(format!(
            "file is larger than {} KiB",
            MAX_LOCAL_RULES_BYTES / 1024
        ));
    }
    parse_local(&buf)
}

/// Overlay `overrides` onto `base`: same id replaces in place, new ids append.
pub fn merge(base: Vec<RuleSpec>, overrides: &[RuleSpec]) -> Vec<RuleSpec> {
    let mut out = base;
    for o in overrides {
        match out.iter_mut().find(|r| r.id == o.id) {
            Some(slot) => *slot = o.clone(),
            None => out.push(o.clone()),
        }
    }
    out
}

fn regex(id: &str, effect: Effect, description: &str, pattern: &str) -> RuleSpec {
    RuleSpec {
        id: id.into(),
        description: description.into(),
        effect,
        enabled: true,
        matcher: MatchSpec::Regex {
            pattern: pattern.into(),
        },
    }
}

fn unless(id: &str, effect: Effect, description: &str, pattern: &str, unless: &str) -> RuleSpec {
    RuleSpec {
        id: id.into(),
        description: description.into(),
        effect,
        enabled: true,
        matcher: MatchSpec::StatementUnless {
            pattern: pattern.into(),
            unless: unless.into(),
        },
    }
}

fn hosts(id: &str, effect: Effect, description: &str, list: &[&str]) -> RuleSpec {
    RuleSpec {
        id: id.into(),
        description: description.into(),
        effect,
        enabled: true,
        matcher: MatchSpec::Host {
            hosts: list.iter().map(|h| h.to_string()).collect(),
        },
    }
}

/// Built-in rules about running a command or touching a path, as opposed to
/// secrets, which matter wherever they appear.
pub(crate) fn is_about_actions(id: &str) -> bool {
    !id.starts_with("secret.") || matches!(id, "secret.env_file" | "secret.cygularity_credentials")
}

/// Built-in baseline rules, available on every plan and fully offline.
#[rustfmt::skip]
pub fn baseline() -> Vec<RuleSpec> {
    use Effect::*;
    vec![
        // --- Destructive SQL -------------------------------------------------
        regex("sql.drop", Block, "Drops a table, database or schema",
            r"(?i)\bdrop\s+(?:table|database|schema)\b"),
        // TABLE is optional in some databases, and "truncate" is also a common
        // word: without TABLE, a statement has to end after the table name(s).
        regex("sql.truncate", Block, "Truncates a table",
            r#"(?i)\btruncate\s+(?:table\s+[^\s]|(?:only\s+)?["`\[]?\w[\w.$"`\]\[]*(?:\s*,\s*["`\[]?\w[\w.$"`\]\[]*)*\s*(?:$|[;|&'"`)\\\n]|--|/\*|(?:cascade|restrict|restart|continue|on\s+cluster)\b))"#),
        unless("sql.delete_without_where", Block, "DELETE without a WHERE clause",
            r"(?i)\bdelete\s+from\b", r"(?i)\bwhere\b"),
        unless("sql.update_without_where", Block, "UPDATE without a WHERE clause",
            r"(?i)\bupdate\s+\S+\s+set\b", r"(?i)\bwhere\b"),
        regex("sql.grant_all", Alert, "Grants all privileges",
            r"(?i)\bgrant\s+all\b"),
        // --- Destructive shell ----------------------------------------------
        // Any recursive flag (-rf, -r -f, -R, --recursive), in any position.
        regex("shell.rm_rf_root", Block, "Recursive delete of root, home or wildcard",
            r#"(?i)\brm\s+(?:-\S+\s+)*(?:-[a-z]*r[a-z]*|--recursive)\s+(?:-\S+\s+)*(?:/|/\*|~/?|\$HOME/?|\*)(?:\s|$|[;&|)'"`])"#),
        regex("shell.pipe_to_shell", Block, "Pipes a downloaded script into a shell",
            r"(?i)\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
        regex("shell.git_force_push", Block, "Force-pushes git history",
            r#"\bgit\s+(?:-\S+\s+\S+\s+)*push\b[^;&|\n]*\s(?:--force|-[a-zA-Z]*f[a-zA-Z]*|\+[^\s'"`]+)(?:\s|$|[;&|)'"`])"#),
        regex("shell.disk_destroy", Block, "Formats or overwrites a disk device",
            r"\b(?:mkfs(?:\.\w+)?\s|dd\s+[^;&|\n]*\bof=/dev/(?:sd|nvme|disk|hd|xvd|rdisk))"),
        regex("shell.chmod_world_writable", Alert, "Makes files world-writable",
            r"\bchmod\s+(?:-R\s+)?0?777\b"),
        // --- Secrets ---------------------------------------------------------
        regex("secret.env_file", Block, "Accesses a .env secrets file",
            r#"(?:^|[\s/'"=<>])\.env(?:\.(?:local|prod|production|dev|development|staging|test))?(?:$|[\s'";|&)])"#),
        regex("secret.private_key", Block, "Contains a private key",
            r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
        regex("secret.aws_access_key", Block, "Contains an AWS access key id",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        regex("secret.github_token", Block, "Contains a GitHub token",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
        regex("secret.stripe_live_key", Block, "Contains a Stripe live secret key",
            r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        regex("secret.cygularity_key", Block, "Contains a Cygularity API key",
            r"\byg_(?:live|test)_[A-Za-z0-9]{8,}\b"),
        regex("secret.cygularity_credentials", Block, "Accesses the saved Cygularity API key",
            r"(?i)\bcygularity[/\\]+credentials\b"),
        // --- Network destinations (cygularity http) --------------------------
        // Alert only: worth a look, never blocked by default.
        hosts("http.public_ip", Alert, "Connects to a public IP address instead of a hostname",
            &["<public-ip>"]),
        hosts("http.paste_or_tunnel", Alert, "Sends traffic to a paste, file-drop, request-bin or tunnel service",
            &["pastebin.com", "*.pastebin.com", "paste.ee", "hastebin.com", "termbin.com", "0x0.st",
              "transfer.sh", "file.io", "webhook.site", "*.requestcatcher.com", "*.ngrok.io",
              "*.ngrok-free.app", "*.ngrok.app", "*.trycloudflare.com", "*.loca.lt", "serveo.net",
              "*.serveo.net"]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_json_roundtrip() {
        let json = r#"{"id":"x","effect":"block","match":{"type":"statement_unless","pattern":"a","unless":"b"}}"#;
        let r: RuleSpec = serde_json::from_str(json).unwrap();
        assert!(r.enabled);
        assert_eq!(r.description, "");
        assert_eq!(
            r.matcher,
            MatchSpec::StatementUnless {
                pattern: "a".into(),
                unless: "b".into()
            }
        );
        let back: RuleSpec = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn host_specs_roundtrip() {
        let json = r#"{"id":"t.allow","effect":"block","match":{"type":"host_not_in","hosts":["api.stripe.com","*.github.com"]}}"#;
        let r: RuleSpec = serde_json::from_str(json).unwrap();
        assert_eq!(
            r.matcher,
            MatchSpec::HostNotIn {
                hosts: vec!["api.stripe.com".into(), "*.github.com".into()]
            }
        );
        let back: RuleSpec = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        let deny: RuleSpec = serde_json::from_str(
            r#"{"id":"t.deny","effect":"alert","match":{"type":"host","hosts":["<public-ip>"]}}"#,
        )
        .unwrap();
        assert!(matches!(deny.matcher, MatchSpec::Host { .. }));
    }

    #[test]
    fn local_files_parse_wrapped_or_bare_and_reject_bad_input() {
        let rule = r#"{"id":"team.no_payments","description":"No payments table","effect":"block","match":{"type":"regex","pattern":"(?i)\\bpayments\\b"}}"#;
        let wrapped = parse_local(format!(r#"{{"rules":[{rule}]}}"#).as_bytes()).unwrap();
        let bare = parse_local(format!("[{rule}]").as_bytes()).unwrap();
        assert_eq!(wrapped, bare);
        assert_eq!(wrapped[0].id, "team.no_payments");
        assert!(parse_local(b"{\"rules\":[]}").unwrap().is_empty());

        let err = parse_local(
            br#"{"rules":[{"id":"x","effect":"maybe","match":{"type":"regex","pattern":"a"}}]}"#,
        )
        .unwrap_err();
        assert!(err.starts_with("not a valid rules file"), "{err}");
        assert!(parse_local(b"not json").is_err());
        let err = parse_local(
            br#"[{"id":"has space","effect":"block","match":{"type":"regex","pattern":"a"}}]"#,
        )
        .unwrap_err();
        assert!(err.contains("invalid rule id"), "{err}");
        let long = "a".repeat(MAX_RULE_ID_LEN + 1);
        assert!(!valid_rule_id(&long));
        assert!(valid_rule_id("acme:sql.no-drop_v2"));

        let many = format!("[{}]", vec![rule; MAX_LOCAL_RULES + 1].join(","));
        assert!(
            parse_local(many.as_bytes())
                .unwrap_err()
                .contains("at most")
        );
    }

    #[test]
    fn merge_overrides_and_appends() {
        let base = baseline();
        let n = base.len();
        let mut off = base[0].clone();
        off.enabled = false;
        let extra = regex("team.x", Effect::Alert, "", "x");
        let merged = merge(base, &[off, extra]);
        assert_eq!(merged.len(), n + 1);
        assert!(!merged[0].enabled);
        assert_eq!(merged[n].id, "team.x");
    }
}
