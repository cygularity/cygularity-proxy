//! Hash-chained audit ledger (JSONL) and its offline verifier.
//!
//! Each line is a JSON object with `seq`, `prev_hash` and `entry_hash`:
//!
//! ```text
//! entry_hash = lowercase_hex(SHA-256(prev_hash + ":" + canonical_json(line without entry_hash)))
//! ```
//!
//! * Genesis: `seq = 1`, `prev_hash` = 64 × `'0'`.
//! * Canonical JSON: object keys sorted by code point (recursively), compact
//!   separators, UTF-8 without `\u` escaping of non-ASCII, integers only, `null`
//!   written explicitly. The control plane (Python) produces byte-identical
//!   output, so one verifier checks both proxy audit logs and cloud exports.
//!
//! The verifier is field-agnostic: every field other than `entry_hash` is
//! hashed as present. Only sanitized events are ever written here.
//!
//! **What this proves (phase 1).** The chain has no secret, so it shows a
//! ledger is *self-consistent* and catches accidental damage and naive edits
//! (a changed field, a removed or reordered line, a torn last line). It does not
//! prove that nobody rewrote the *whole* history and recomputed every hash;
//! that needs external signed checkpoints. Removing lines from the *end* is only
//! detectable against an externally obtained head (`--expect-head`).

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::event::SanitizedEvent;
use crate::sink::{EventSink, open_append_private, open_lock_private};

/// `prev_hash` of the first entry (`seq = 1`).
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Tail window read to find the last entry (events are a few hundred bytes).
const TAIL_WINDOW: u64 = 64 * 1024;
/// Largest single line we are prepared to look back over when resuming.
const MAX_TAIL: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Canonical form
// ---------------------------------------------------------------------------

/// Canonical JSON (see module docs). Errors on non-integer numbers, which
/// different languages do not print identically.
pub fn canonical_json(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                out.push_str(&n.to_string());
            } else {
                return Err(format!("non-integer number {n} is not allowed"));
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            // Byte order of UTF-8 == code point order (Python's `sort_keys`).
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canonical(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Same escaping as Python's `json.dumps(..., ensure_ascii=False)`.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `entry_hash` for an entry object; any `entry_hash` key in it is ignored.
pub fn entry_hash(prev_hash: &str, entry: &Map<String, Value>) -> Result<String, String> {
    let mut m = entry.clone();
    m.remove("entry_hash");
    let canon = canonical_json(&Value::Object(m))?;
    let mut h = Sha256::new();
    h.update(prev_hash.as_bytes());
    h.update(b":");
    h.update(canon.as_bytes());
    Ok(hex::encode(h.finalize()))
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `(seq, prev_hash, entry_hash)` of a line whose own hash checks out.
fn parse_entry(line: &[u8]) -> Result<(Map<String, Value>, u64, String, String), String> {
    let v: Value = serde_json::from_slice(line).map_err(|e| format!("malformed JSON ({e})"))?;
    let Value::Object(m) = v else {
        return Err("entry is not a JSON object".into());
    };
    let seq = m
        .get("seq")
        .and_then(Value::as_u64)
        .filter(|s| *s >= 1)
        .ok_or("missing or invalid `seq`")?;
    let prev = m
        .get("prev_hash")
        .and_then(Value::as_str)
        .filter(|s| is_hash(s))
        .ok_or("missing or invalid `prev_hash`")?
        .to_string();
    let stored = m
        .get("entry_hash")
        .and_then(Value::as_str)
        .filter(|s| is_hash(s))
        .ok_or("missing or invalid `entry_hash`")?
        .to_string();
    let computed = entry_hash(&prev, &m)?;
    if computed != stored {
        return Err(format!(
            "entry_hash mismatch for seq {seq} (entry was modified)"
        ));
    }
    Ok((m, seq, prev, stored))
}

// ---------------------------------------------------------------------------
// Chained writer (`--audit-log`)
// ---------------------------------------------------------------------------

/// Appends sanitized events to a hash-chained JSONL audit log.
///
/// Safe across processes (parallel `hook`/`exec` invocations): each append
/// holds an exclusive lock on `<log>.lock` while it reads the tail and writes.
/// The lock lives on a separate file so it survives the log being rotated
/// aside. Never blocks or fails the action being logged (fail-open).
pub struct ChainedJsonlSink {
    path: PathBuf,
    lock_path: PathBuf,
}

/// Where the next entry links to.
#[derive(Debug, PartialEq, Eq)]
struct Head {
    seq: u64,
    hash: String,
}

impl ChainedJsonlSink {
    /// Prepares the log and lockfile (both `0600`). Errors if they cannot be created.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        open_lock_private(&lock_path)?;
        open_append_private(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            lock_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one entry under the lock. Returns its `(seq, entry_hash)`.
    pub fn append(&self, ev: &SanitizedEvent) -> io::Result<(u64, String)> {
        let lock = open_lock_private(&self.lock_path)?;
        lock.lock()?;
        let result = self.append_locked(ev);
        let _ = lock.unlock();
        result
    }

    fn append_locked(&self, ev: &SanitizedEvent) -> io::Result<(u64, String)> {
        let head = match read_head(&self.path) {
            Ok(h) => h,
            Err(reason) => {
                self.rotate_corrupt(&reason);
                Head {
                    seq: 0,
                    hash: GENESIS.to_string(),
                }
            }
        };
        let Value::Object(mut m) = serde_json::to_value(ev).map_err(io::Error::other)? else {
            return Err(io::Error::other("event is not an object"));
        };
        let seq = head.seq + 1;
        m.insert("seq".into(), Value::from(seq));
        m.insert("prev_hash".into(), Value::from(head.hash.clone()));
        let hash = entry_hash(&head.hash, &m).map_err(io::Error::other)?;
        m.insert("entry_hash".into(), Value::from(hash.clone()));
        let mut line = canonical_json(&Value::Object(m)).map_err(io::Error::other)?;
        line.push('\n');
        let mut f = open_append_private(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok((seq, hash))
    }

    /// Keep a damaged log as evidence and start a fresh chain.
    fn rotate_corrupt(&self, reason: &str) {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let mut name = self.path.as_os_str().to_os_string();
        name.push(format!(".corrupt-{ms}"));
        let to = PathBuf::from(name);
        // Rename keeps the inode, so the `0600` mode is preserved.
        match fs::rename(&self.path, &to) {
            Ok(()) => eprintln!(
                "[cygularity] warning: audit log tail is damaged ({reason}); moved it to {} and started a new chain",
                to.display()
            ),
            Err(e) => eprintln!(
                "[cygularity] warning: audit log tail is damaged ({reason}) and could not be moved aside: {e}"
            ),
        }
    }
}

impl EventSink for ChainedJsonlSink {
    fn emit(&self, ev: &SanitizedEvent) {
        if let Err(e) = self.append(ev) {
            eprintln!("[cygularity] warning: could not write audit log: {e}");
        }
    }
}

/// Head of an existing log, from its last line only. `Err` = damaged tail.
fn read_head(path: &Path) -> Result<Head, String> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Head {
                seq: 0,
                hash: GENESIS.into(),
            });
        }
        Err(e) => return Err(format!("unreadable: {e}")),
    };
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    if len == 0 {
        return Ok(Head {
            seq: 0,
            hash: GENESIS.into(),
        });
    }
    let mut window = TAIL_WINDOW.min(len);
    loop {
        f.seek(SeekFrom::Start(len - window))
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::with_capacity(window as usize);
        (&mut f)
            .take(window)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.last() != Some(&b'\n') {
            return Err("last line is truncated".into());
        }
        let body = &buf[..buf.len() - 1];
        match body.iter().rposition(|b| *b == b'\n') {
            Some(i) => return head_of(&body[i + 1..]),
            None if window == len => return head_of(body),
            None if window >= MAX_TAIL => return Err("last line is too long".into()),
            None => window = (window * 4).min(len).min(MAX_TAIL),
        }
    }
}

fn head_of(line: &[u8]) -> Result<Head, String> {
    let (_, seq, _, hash) = parse_entry(line)?;
    Ok(Head { seq, hash })
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct VerifyOptions {
    /// Accept a first entry that is not genesis (an export after retention
    /// purges): its `seq` and `prev_hash` become the starting checkpoint.
    pub from_checkpoint: bool,
    /// Expected final `(seq, entry_hash)`, obtained independently of the file.
    pub expect_head: Option<(u64, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub entries: u64,
    /// `(seq, prev_hash)` the ledger starts from.
    pub start: Option<(u64, String)>,
    /// `(seq, entry_hash)` of the last entry.
    pub head: Option<(u64, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifyError {
    /// 1-based line number; 0 = about the file as a whole.
    pub line: u64,
    pub reason: String,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.reason)
        } else {
            write!(f, "line {}: {}", self.line, self.reason)
        }
    }
}

/// Parse `--expect-head <seq>:<hash>`.
pub fn parse_head(s: &str) -> Result<(u64, String), String> {
    let (seq, hash) = s.split_once(':').ok_or("expected <seq>:<hash>")?;
    let seq: u64 = seq.parse().map_err(|_| "seq must be a positive integer")?;
    let hash = hash.to_ascii_lowercase();
    if seq == 0 || !is_hash(&hash) {
        return Err("expected <seq>:<64 hex chars>".into());
    }
    Ok((seq, hash))
}

pub fn verify_file(path: &Path, opts: &VerifyOptions) -> Result<VerifyReport, VerifyError> {
    let f = File::open(path).map_err(|e| VerifyError {
        line: 0,
        reason: format!("cannot open {}: {e}", path.display()),
    })?;
    verify_reader(BufReader::new(f), opts)
}

pub fn verify_reader(
    mut r: impl BufRead,
    opts: &VerifyOptions,
) -> Result<VerifyReport, VerifyError> {
    let mut report = VerifyReport {
        entries: 0,
        start: None,
        head: None,
    };
    let mut n: u64 = 0;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = r.read_until(b'\n', &mut buf).map_err(|e| VerifyError {
            line: n + 1,
            reason: format!("read error: {e}"),
        })?;
        if read == 0 {
            break;
        }
        n += 1;
        let fail = |reason: String| VerifyError { line: n, reason };
        if buf.last() != Some(&b'\n') {
            return Err(fail("truncated line (no trailing newline)".into()));
        }
        let line = &buf[..buf.len() - 1];
        let (_, seq, prev, hash) = parse_entry(line).map_err(fail)?;
        match &report.head {
            None => {
                if !opts.from_checkpoint && (seq != 1 || prev != GENESIS) {
                    return Err(fail(format!(
                        "ledger does not start at genesis (seq {seq}); entries before it are missing \
                         (use --from-checkpoint for an export that starts mid-chain)"
                    )));
                }
                report.start = Some((seq, prev));
            }
            Some((last_seq, last_hash)) => {
                if seq != last_seq + 1 {
                    return Err(fail(format!(
                        "seq {seq} follows {last_seq}: entries are missing or out of order"
                    )));
                }
                if prev != *last_hash {
                    return Err(fail(format!(
                        "prev_hash of seq {seq} does not match the previous entry"
                    )));
                }
            }
        }
        report.entries += 1;
        report.head = Some((seq, hash));
    }
    if let Some(expected) = &opts.expect_head
        && report.head.as_ref() != Some(expected)
    {
        let got = report
            .head
            .as_ref()
            .map(|(s, h)| format!("{s}:{h}"))
            .unwrap_or_else(|| "no entries".into());
        return Err(VerifyError {
            line: 0,
            reason: format!(
                "head mismatch: expected {}:{}, found {got} (entries removed from the end, or a different ledger)",
                expected.0, expected.1
            ),
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Protocol, Verdict};
    use crate::policy::Mode;
    use serde_json::json;
    use std::fs::OpenOptions;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "cyg-ledger-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.join("audit.jsonl")
    }

    fn ev(n: u64) -> SanitizedEvent {
        SanitizedEvent {
            ts_ms: 1_700_000_000_000 + n,
            actor: "dev".into(),
            protocol: Protocol::Exec,
            action: "exec".into(),
            summary: format!("git push #{n}"),
            target_hash: "a".repeat(64),
            verdict: Verdict::Flag,
            matched_rule: None,
            mode: Mode::Monitor,
            agent: None,
        }
    }

    fn write(path: &Path, n: u64) {
        let s = ChainedJsonlSink::open(path).unwrap();
        for i in 0..n {
            s.emit(&ev(i));
        }
    }

    fn lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    fn set_lines(path: &Path, ls: &[String]) {
        let mut s = ls.join("\n");
        s.push('\n');
        fs::write(path, s).unwrap();
    }

    fn verify(path: &Path) -> Result<VerifyReport, VerifyError> {
        verify_file(path, &VerifyOptions::default())
    }

    #[test]
    fn golden_vectors_match_spec() {
        let cases: Value =
            serde_json::from_str(include_str!("../tests/fixtures/ledger-golden.json")).unwrap();
        for c in cases.as_array().unwrap() {
            let entry = c["entry"].as_object().unwrap();
            let prev = entry["prev_hash"].as_str().unwrap();
            assert_eq!(
                canonical_json(&c["entry"]).unwrap(),
                c["canonical"].as_str().unwrap(),
                "{}",
                c["name"]
            );
            assert_eq!(
                entry_hash(prev, entry).unwrap(),
                c["entry_hash"].as_str().unwrap(),
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn canonical_form_rejects_floats() {
        assert!(canonical_json(&json!({"a": 1.5})).is_err());
        assert_eq!(
            canonical_json(&json!({"b": [1, null], "a": {"d": true, "c": "é\n"}})).unwrap(),
            r#"{"a":{"c":"é\n","d":true},"b":[1,null]}"#
        );
    }

    #[test]
    fn fresh_log_starts_at_genesis_and_verifies() {
        let p = tmp("fresh");
        write(&p, 3);
        let ls = lines(&p);
        assert_eq!(ls.len(), 3);
        let first: Value = serde_json::from_str(&ls[0]).unwrap();
        assert_eq!(first["seq"], 1);
        assert_eq!(first["prev_hash"], GENESIS);
        assert!(first["matched_rule"].is_null(), "null fields are explicit");
        let r = verify(&p).unwrap();
        assert_eq!(r.entries, 3);
        assert_eq!(r.start, Some((1, GENESIS.to_string())));
        assert_eq!(r.head.as_ref().unwrap().0, 3);
    }

    #[cfg(unix)]
    #[test]
    fn log_and_lockfile_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp("perms");
        write(&p, 1);
        for f in [p.clone(), PathBuf::from(format!("{}.lock", p.display()))] {
            assert_eq!(
                fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                f.display()
            );
        }
    }

    #[test]
    fn resumes_across_restarts() {
        let p = tmp("resume");
        write(&p, 2);
        write(&p, 2); // a new process / sink instance
        let r = verify(&p).unwrap();
        assert_eq!(r.entries, 4);
        assert_eq!(r.head.unwrap().0, 4);
    }

    #[test]
    fn concurrent_writers_never_fork_the_chain() {
        let p = tmp("concurrent");
        std::thread::scope(|s| {
            for _ in 0..8 {
                let p = p.clone();
                // Separate sinks = separate lock file descriptions, like separate processes.
                s.spawn(move || write(&p, 25));
            }
        });
        assert_eq!(verify(&p).unwrap().entries, 200);
    }

    #[test]
    fn detects_modified_field() {
        let p = tmp("modified");
        write(&p, 3);
        let mut ls = lines(&p);
        ls[1] = ls[1].replace("\"verdict\":\"flag\"", "\"verdict\":\"allow\"");
        set_lines(&p, &ls);
        let e = verify(&p).unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.reason.contains("entry_hash mismatch"), "{e}");
    }

    #[test]
    fn detects_deleted_and_reordered_lines() {
        let p = tmp("deleted");
        write(&p, 4);
        let ls = lines(&p);
        set_lines(&p, &[ls[0].clone(), ls[2].clone(), ls[3].clone()]);
        let e = verify(&p).unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.reason.contains("missing or out of order"), "{e}");

        set_lines(&p, &[ls[1].clone(), ls[2].clone()]);
        let e = verify(&p).unwrap_err();
        assert_eq!(e.line, 1);
        assert!(e.reason.contains("genesis"), "{e}");

        set_lines(&p, &[ls[0].clone(), ls[2].clone(), ls[1].clone()]);
        assert_eq!(verify(&p).unwrap_err().line, 2);
    }

    #[test]
    fn detects_relinked_line() {
        // Same seq but pointing at a different predecessor.
        let p = tmp("relinked");
        write(&p, 3);
        let mut ls = lines(&p);
        let mut v: Map<String, Value> = serde_json::from_str(&ls[1]).unwrap();
        v.insert("prev_hash".into(), Value::from("f".repeat(64)));
        let h = entry_hash(&"f".repeat(64), &v).unwrap();
        v.insert("entry_hash".into(), Value::from(h));
        ls[1] = canonical_json(&Value::Object(v)).unwrap();
        set_lines(&p, &ls);
        let e = verify(&p).unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.reason.contains("prev_hash"), "{e}");
    }

    #[test]
    fn detects_truncated_and_malformed_lines() {
        let p = tmp("truncated");
        write(&p, 3);
        let bytes = fs::read(&p).unwrap();
        fs::write(&p, &bytes[..bytes.len() - 10]).unwrap();
        let e = verify(&p).unwrap_err();
        assert_eq!(e.line, 3);
        assert!(e.reason.contains("truncated"), "{e}");

        let mut ls = lines(&p);
        ls.truncate(2);
        ls.insert(1, "{not json".into());
        set_lines(&p, &ls);
        let e = verify(&p).unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.reason.contains("malformed JSON"), "{e}");

        set_lines(&p, &[lines(&p)[0].clone(), String::new()]);
        assert_eq!(verify(&p).unwrap_err().line, 2);
        set_lines(&p, &["[1,2]".into()]);
        assert!(verify(&p).unwrap_err().reason.contains("not a JSON object"));
        set_lines(&p, &[r#"{"seq":1}"#.into()]);
        assert!(verify(&p).unwrap_err().reason.contains("prev_hash"));
    }

    #[test]
    fn removal_from_the_end_needs_expect_head() {
        let p = tmp("tail");
        write(&p, 3);
        let head = verify(&p).unwrap().head.unwrap();
        let ls = lines(&p);
        set_lines(&p, &ls[..2]);
        // Still self-consistent on its own...
        assert_eq!(verify(&p).unwrap().entries, 2);
        // ...but not against the externally known head.
        let opts = VerifyOptions {
            expect_head: Some(head.clone()),
            ..Default::default()
        };
        let e = verify_file(&p, &opts).unwrap_err();
        assert!(e.reason.contains("head mismatch"), "{e}");
        set_lines(&p, &ls);
        assert_eq!(verify_file(&p, &opts).unwrap().entries, 3);
    }

    #[test]
    fn from_checkpoint_accepts_mid_chain_start() {
        let p = tmp("checkpoint");
        write(&p, 5);
        let ls = lines(&p);
        set_lines(&p, &ls[2..]);
        assert!(verify(&p).unwrap_err().reason.contains("genesis"));
        let opts = VerifyOptions {
            from_checkpoint: true,
            ..Default::default()
        };
        let r = verify_file(&p, &opts).unwrap();
        assert_eq!(r.entries, 3);
        assert_eq!(r.start.unwrap().0, 3);
        // Gaps after the checkpoint are still caught.
        set_lines(&p, &[ls[2].clone(), ls[4].clone()]);
        assert_eq!(verify_file(&p, &opts).unwrap_err().line, 2);
    }

    #[test]
    fn damaged_tail_is_moved_aside_and_a_new_chain_starts() {
        let p = tmp("corrupt");
        write(&p, 2);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"seq\":3,\"tor").unwrap(); // crash mid-write
        drop(f);
        write(&p, 1);
        let r = verify(&p).unwrap();
        assert_eq!((r.entries, r.start.unwrap().0), (1, 1));
        let dir = p.parent().unwrap();
        let corrupt: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(corrupt.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                corrupt[0].metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn edited_last_line_is_also_treated_as_damage() {
        let p = tmp("edited-tail");
        write(&p, 2);
        let mut ls = lines(&p);
        ls[1] = ls[1].replace("flag", "allow");
        set_lines(&p, &ls);
        write(&p, 1);
        assert_eq!(verify(&p).unwrap().entries, 1);
    }

    #[test]
    fn parse_head_arg() {
        let h = "A".repeat(64);
        assert_eq!(parse_head(&format!("7:{h}")).unwrap(), (7, "a".repeat(64)));
        for bad in ["7", "x:abc", &format!("0:{h}"), "7:abc"] {
            assert!(parse_head(bad).is_err(), "{bad}");
        }
    }
}
