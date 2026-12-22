//! MCP stdio proxy.
//!
//! `cygularity mcp -- <server cmd...>` spawns the real MCP server and sits
//! between the client (our stdin/stdout) and the server (child stdin/stdout).
//! Messages are newline-delimited JSON-RPC. Client→server `tools/call`
//! requests are evaluated; everything else, including any line we cannot
//! parse, is forwarded byte-for-byte so the proxy stays transparent.

use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::Firewall;
use crate::adapter;
use crate::event::{Decision, Protocol, Verdict};

/// What to do with one line received from the client.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Bytes to forward to the server (without trailing newline).
    pub forward: Option<Vec<u8>>,
    /// Responses to send straight back to the client (one JSON message each).
    pub replies: Vec<Vec<u8>>,
}

enum Check {
    Pass,
    /// Blocked; carries the reply for requests (notifications get none).
    Blocked(Option<Vec<u8>>),
}

/// Pure, panic-free handling of one client→server line.
pub fn handle_client_line(fw: &Firewall, line: &[u8]) -> Outcome {
    let passthrough = || Outcome {
        forward: Some(line.to_vec()),
        replies: Vec::new(),
    };
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return passthrough();
    };
    match value {
        Value::Object(msg) => match check_message(fw, &msg) {
            Check::Pass => passthrough(),
            Check::Blocked(reply) => Outcome {
                forward: None,
                replies: reply.into_iter().collect(),
            },
        },
        // Legacy JSON-RPC batch: drop blocked entries, forward the rest.
        // Blocked replies are sent as individual messages.
        Value::Array(items) => {
            let mut kept = Vec::with_capacity(items.len());
            let mut replies = Vec::new();
            let mut blocked_any = false;
            for item in items {
                let check = match item.as_object() {
                    Some(m) => check_message(fw, m),
                    None => Check::Pass,
                };
                match check {
                    Check::Pass => kept.push(item),
                    Check::Blocked(r) => {
                        blocked_any = true;
                        replies.extend(r);
                    }
                }
            }
            if !blocked_any {
                return passthrough();
            }
            let forward = if kept.is_empty() {
                None
            } else {
                serde_json::to_vec(&Value::Array(kept)).ok()
            };
            Outcome { forward, replies }
        }
        _ => passthrough(),
    }
}

fn check_message(fw: &Firewall, msg: &Map<String, Value>) -> Check {
    if msg.get("method").and_then(Value::as_str) != Some("tools/call") {
        return Check::Pass;
    }
    let params = msg.get("params");
    let tool = params
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");
    let args = params
        .and_then(|p| p.get("arguments"))
        .unwrap_or(&Value::Null);
    let ev = adapter::tool_call(&fw.actor, Protocol::Mcp, tool, args);
    let d = fw.check(&ev);
    if d.verdict != Verdict::Block {
        return Check::Pass;
    }
    Check::Blocked(msg.get("id").map(|id| block_reply(id, &d)))
}

/// A tool *result* with `isError: true` (not a JSON-RPC protocol error), so the
/// model sees why the call was refused and can adapt.
fn block_reply(id: &Value, d: &Decision) -> Vec<u8> {
    let text = format!(
        "Blocked by Cygularity policy rule `{}`: {}. This action is not permitted in enforce mode; \
         ask a human to perform it or adjust the workspace policy.",
        d.matched_rule.as_deref().unwrap_or("unknown"),
        d.rule_description.as_deref().unwrap_or("policy violation"),
    );
    let reply = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": true }
    });
    serde_json::to_vec(&reply).unwrap_or_default()
}

fn strip_newline(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
}

/// Run the proxy until the server exits. Returns the server's exit code.
pub async fn run(fw: Arc<Firewall>, command: &[String]) -> Result<i32> {
    let (prog, args) = command
        .split_first()
        .context("missing MCP server command")?;
    let mut signals = TerminationSignals::install();
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start MCP server `{prog}`"))?;
    let mut child_in = child.stdin.take().context("child stdin unavailable")?;
    let child_out = child.stdout.take().context("child stdout unavailable")?;

    // Single writer task owns our stdout so client-bound lines never interleave.
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(mut msg) = rx.recv().await {
            msg.push(b'\n');
            if out.write_all(&msg).await.is_err() || out.flush().await.is_err() {
                break;
            }
        }
    });

    // server → client: pass through untouched.
    let tx_s2c = tx.clone();
    let s2c = tokio::spawn(async move {
        let mut r = BufReader::new(child_out);
        loop {
            let mut buf = Vec::new();
            match r.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    strip_newline(&mut buf);
                    if tx_s2c.send(buf).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // client → server: inspect tools/call.
    let tx_c2s = tx;
    let fw_c2s = Arc::clone(&fw);
    let c2s = tokio::spawn(async move {
        let mut r = BufReader::new(tokio::io::stdin());
        loop {
            let mut buf = Vec::new();
            match r.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    strip_newline(&mut buf);
                    let outcome = handle_client_line(&fw_c2s, &buf);
                    for reply in outcome.replies {
                        if tx_c2s.send(reply).await.is_err() {
                            return;
                        }
                    }
                    if let Some(mut fwd) = outcome.forward {
                        fwd.push(b'\n');
                        if child_in.write_all(&fwd).await.is_err()
                            || child_in.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
        // Dropping child_in closes the server's stdin (EOF) so it can exit.
    });

    // If we are told to stop, stop the server too: a signal would otherwise
    // kill this process without running `kill_on_drop`, orphaning the server.
    let code = tokio::select! {
        status = child.wait() => exit_code(status.context("waiting for MCP server")?),
        sig = signals.recv() => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            c2s.abort();
            s2c.abort();
            return Ok(128 + sig);
        }
    };
    let _ = s2c.await; // drain remaining server output
    c2s.abort(); // client may still hold stdin open
    let _ = c2s.await;
    let _ = writer.await;
    Ok(code)
}

/// SIGINT/SIGTERM/SIGHUP (Ctrl-C on Windows) handlers, installed eagerly so a
/// signal arriving right after the server starts is never missed.
pub(crate) struct TerminationSignals {
    #[cfg(unix)]
    streams: Option<[tokio::signal::unix::Signal; 3]>,
}

impl TerminationSignals {
    pub(crate) fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let streams = match (
                signal(SignalKind::interrupt()),
                signal(SignalKind::terminate()),
                signal(SignalKind::hangup()),
            ) {
                (Ok(a), Ok(b), Ok(c)) => Some([a, b, c]),
                _ => None,
            };
            Self { streams }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Signal number of the first termination signal; pending forever if
    /// handlers could not be installed.
    pub(crate) async fn recv(&mut self) -> i32 {
        #[cfg(unix)]
        {
            let Some([int, term, hup]) = self.streams.as_mut() else {
                return std::future::pending().await;
            };
            tokio::select! {
                _ = int.recv() => 2,
                _ = term.recv() => 15,
                _ = hup.recv() => 1,
            }
        }
        #[cfg(not(unix))]
        {
            match tokio::signal::ctrl_c().await {
                Ok(()) => 2,
                Err(_) => std::future::pending().await,
            }
        }
    }
}

pub(crate) fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Mode;

    fn fw(mode: Mode) -> Firewall {
        Firewall::new(Some(mode), "test")
    }

    const DROP: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"postgres_query","arguments":{"sql":"DROP TABLE users;"}}}"#;

    fn is_passthrough(o: &Outcome, line: &[u8]) -> bool {
        o.forward.as_deref() == Some(line) && o.replies.is_empty()
    }

    #[test]
    fn enforce_blocks_with_tool_error_result() {
        let o = handle_client_line(&fw(Mode::Enforce), DROP.as_bytes());
        assert_eq!(o.forward, None);
        assert_eq!(o.replies.len(), 1);
        let v: Value = serde_json::from_slice(&o.replies[0]).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["isError"], true);
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("sql.drop")
        );
    }

    #[test]
    fn monitor_forwards_unchanged() {
        let o = handle_client_line(&fw(Mode::Monitor), DROP.as_bytes());
        assert!(is_passthrough(&o, DROP.as_bytes()));
    }

    #[test]
    fn non_tool_messages_pass_through() {
        let f = fw(Mode::Enforce);
        for line in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ls","arguments":{"path":"."}}}"#,
        ] {
            assert!(
                is_passthrough(&handle_client_line(&f, line.as_bytes()), line.as_bytes()),
                "{line}"
            );
        }
    }

    #[test]
    fn blocked_notification_is_dropped_without_reply() {
        let line = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"q","arguments":{"sql":"DROP TABLE x"}}}"#;
        let o = handle_client_line(&fw(Mode::Enforce), line.as_bytes());
        assert_eq!(
            o,
            Outcome {
                forward: None,
                replies: vec![]
            }
        );
    }

    #[test]
    fn string_and_null_ids_are_echoed() {
        let line = r#"{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"q","arguments":{"sql":"DROP TABLE x"}}}"#;
        let o = handle_client_line(&fw(Mode::Enforce), line.as_bytes());
        let v: Value = serde_json::from_slice(&o.replies[0]).unwrap();
        assert_eq!(v["id"], "abc");
        let line = r#"{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"q","arguments":{"sql":"DROP TABLE x"}}}"#;
        let o = handle_client_line(&fw(Mode::Enforce), line.as_bytes());
        let v: Value = serde_json::from_slice(&o.replies[0]).unwrap();
        assert!(v["id"].is_null());
    }

    #[test]
    fn batch_filters_blocked_entries() {
        let line = format!(r#"[{DROP},{{"jsonrpc":"2.0","id":8,"method":"tools/list"}}]"#);
        let o = handle_client_line(&fw(Mode::Enforce), line.as_bytes());
        assert_eq!(o.replies.len(), 1);
        let fwd: Value = serde_json::from_slice(o.forward.as_deref().unwrap()).unwrap();
        assert_eq!(fwd.as_array().unwrap().len(), 1);
        assert_eq!(fwd[0]["id"], 8);

        let only_blocked = format!("[{DROP}]");
        let o = handle_client_line(&fw(Mode::Enforce), only_blocked.as_bytes());
        assert_eq!(o.forward, None);
        assert_eq!(o.replies.len(), 1);
    }

    /// Malformed input must never panic and must be forwarded unchanged.
    #[test]
    fn malformed_json_rpc_never_panics() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        let huge_num = format!(r#"{{"id":{},"method":"tools/call"}}"#, "9".repeat(5000));
        let cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"   ".to_vec(),
            b"not json".to_vec(),
            b"{".to_vec(),
            b"}".to_vec(),
            b"[]".to_vec(),
            b"[1,2,3]".to_vec(),
            b"null".to_vec(),
            b"42".to_vec(),
            b"\"tools/call\"".to_vec(),
            b"{\"method\":\"tools/call\"}".to_vec(),
            b"{\"method\":\"tools/call\",\"params\":null}".to_vec(),
            b"{\"method\":\"tools/call\",\"params\":[1,2]}".to_vec(),
            b"{\"method\":\"tools/call\",\"params\":{\"name\":42,\"arguments\":\"DROP TABLE x\"}}".to_vec(),
            b"{\"method\":\"tools/call\",\"params\":{\"name\":null,\"arguments\":[\"DROP TABLE x\"]}}".to_vec(),
            b"{\"method\":7,\"id\":{}}".to_vec(),
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"q\",\"arguments\":{\"sql\":\"DROP".to_vec(),
            vec![0xff, 0xfe, 0x00, 0x7b],
            "{\"method\":\"tools/call\",\"params\":{\"name\":\"\u{1F4A5}\",\"arguments\":{\"\u{0}\":\"\u{FFFF}\"}}}".as_bytes().to_vec(),
            deep.into_bytes(),
            huge_num.into_bytes(),
        ];
        for mode in [Mode::Monitor, Mode::Enforce] {
            let f = fw(mode);
            for c in &cases {
                let o = handle_client_line(&f, c);
                // Nothing here is a blockable request with a parseable payload except
                // the two "DROP TABLE" arg variants; those are blocked only in enforce.
                if o.forward.is_some() {
                    assert_eq!(o.forward.as_deref(), Some(c.as_slice()));
                }
            }
        }
    }

    /// Cheap deterministic fuzz: random bytes and random mutations of a valid message.
    #[test]
    fn fuzz_random_lines_never_panic() {
        let f = fw(Mode::Enforce);
        let mut seed: u64 = 0x9E3779B97F4A7C15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..5_000 {
            let len = (next() % 300) as usize;
            let random: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = handle_client_line(&f, &random);

            let mut mutated = DROP.as_bytes().to_vec();
            for _ in 0..(next() % 4 + 1) {
                let i = (next() as usize) % mutated.len();
                mutated[i] = next() as u8;
            }
            let _ = handle_client_line(&f, &mutated);
        }
    }

    #[test]
    fn strip_newline_variants() {
        let mut a = b"x\r\n".to_vec();
        strip_newline(&mut a);
        assert_eq!(a, b"x");
        let mut b = b"x".to_vec();
        strip_newline(&mut b);
        assert_eq!(b, b"x");
    }
}
