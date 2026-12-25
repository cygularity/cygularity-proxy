//! Policy sync + telemetry against a mock control plane.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use cygularity::Firewall;
use cygularity::adapter;
use cygularity::bundle::TrustedKeys;
use cygularity::cache::Cache;
use cygularity::cloud::CloudClient;
use cygularity::event::{Protocol, Verdict};
use cygularity::policy::Mode;
use cygularity::sync::{self, Background, SyncOutcome};
use cygularity::telemetry;

const KEY: &str = "yg_test_integration01";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn pubkey_b64() -> String {
    B64.encode(signing_key().verifying_key().to_bytes())
}

fn keys() -> TrustedKeys {
    let mut k = TrustedKeys::default();
    k.add("k1", &pubkey_b64());
    k
}

fn payload(version: u64, mode: &str) -> String {
    json!({
        "version": version,
        "workspace_id": "ws_test",
        "plan": "team",
        "mode": mode,
        "workspace_salt": "ws-salt",
        "entitlements": { "blocking": true },
        "rules": [{
            "id": "team.no_prod_db",
            "description": "Touches the production database",
            "effect": "block",
            "match": { "type": "regex", "pattern": "prod_db" }
        }]
    })
    .to_string()
}

fn signed(payload: &str) -> Value {
    json!({
        "key_id": "k1",
        "payload": B64.encode(payload),
        "signature": B64.encode(signing_key().sign(payload.as_bytes()).to_bytes()),
    })
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cyg-sync-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn shell_ev(fw: &Firewall, cmd: &str) -> Verdict {
    fw.check(&adapter::shell_command(
        &fw.actor,
        Protocol::Exec,
        "exec",
        cmd,
    ))
    .verdict
}

async fn mock_policy(server: &MockServer, status: u16, body: Option<Value>) {
    let mut resp = ResponseTemplate::new(status);
    if let Some(b) = body {
        resp = resp.set_body_json(b);
    }
    Mock::given(method("GET"))
        .and(path("/v1/policies/sync"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .respond_with(resp)
        .mount(server)
        .await;
}

#[tokio::test]
async fn sync_applies_verified_bundle_and_caches_it() {
    let server = MockServer::start().await;
    mock_policy(&server, 200, Some(signed(&payload(5, "enforce")))).await;
    let base = tmpdir("apply");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let client = CloudClient::new(&server.uri(), KEY, "proxy-1").unwrap();

    let fw = Firewall::new(None, "t");
    assert_eq!(fw.engine().mode(), Mode::Monitor);
    let out = sync::sync_once(&fw, &client, &cache, &keys())
        .await
        .unwrap();
    assert_eq!(
        out,
        SyncOutcome::Updated {
            version: 5,
            rule_errors: vec![]
        }
    );
    assert_eq!(fw.engine().mode(), Mode::Enforce, "dashboard mode applied");
    assert_eq!(
        shell_ev(&fw, "psql prod_db"),
        Verdict::Block,
        "synced rule active"
    );
    assert_eq!(
        shell_ev(&fw, "rm -rf /"),
        Verdict::Block,
        "baseline still active"
    );

    // Same version again → unchanged. The If-None-Match header is sent.
    assert_eq!(
        sync::sync_once(&fw, &client, &cache, &keys())
            .await
            .unwrap(),
        SyncOutcome::Unchanged
    );
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs[1].headers.get("if-none-match").unwrap(), "\"5\"");
    assert!(reqs[0].headers.get("x-cygularity-proxy-id").is_some());

    // A fresh process with the network down gets the same rules from cache.
    let fw2 = Firewall::new(None, "t");
    assert_eq!(sync::load_cached(&fw2, &cache, &keys()), Some(5));
    assert_eq!(shell_ev(&fw2, "psql prod_db"), Verdict::Block);

    // Local override beats the dashboard.
    let fw3 = Firewall::new(Some(Mode::Monitor), "t");
    sync::load_cached(&fw3, &cache, &keys());
    assert_eq!(shell_ev(&fw3, "psql prod_db"), Verdict::Flag);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn tampered_bundle_is_rejected_and_rules_kept() {
    let server = MockServer::start().await;
    let mut body = signed(&payload(5, "enforce"));
    body["payload"] = json!(B64.encode(payload(5, "monitor"))); // signature no longer matches
    mock_policy(&server, 200, Some(body)).await;
    let base = tmpdir("tamper");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();

    let fw = Firewall::new(None, "t");
    let err = sync::sync_once(&fw, &client, &cache, &keys())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("signature"), "{err:#}");
    assert_eq!(fw.applied_version(), None);
    assert!(
        cache.load_bundle().is_none(),
        "unverified bundle must not be cached"
    );
    assert_eq!(shell_ev(&fw, "psql prod_db"), Verdict::Allow);

    // A tampered *cache file* is ignored on load as well.
    std::fs::write(cache.policy_path(), serde_json::to_vec(&json!({
        "key_id": "k1", "payload": B64.encode(payload(9, "monitor")), "signature": B64.encode([0u8; 64])
    })).unwrap()).unwrap();
    assert_eq!(sync::load_cached(&fw, &cache, &keys()), None);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn rollback_to_older_version_is_rejected() {
    let server = MockServer::start().await;
    mock_policy(&server, 200, Some(signed(&payload(3, "monitor")))).await;
    let base = tmpdir("rollback");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();

    let fw = Firewall::new(None, "t");
    let current = keys()
        .verify(&serde_json::from_value(signed(&payload(5, "enforce"))).unwrap())
        .unwrap();
    fw.apply_bundle(current);
    let err = sync::sync_once(&fw, &client, &cache, &keys())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("rollback"));
    assert_eq!(fw.applied_version(), Some(5));
    assert_eq!(fw.engine().mode(), Mode::Enforce);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn server_errors_and_bad_keys_fail_safe() {
    let base = tmpdir("errors");
    let cache = Cache::in_base(&base, KEY).unwrap();
    for status in [401u16, 500, 200] {
        let server = MockServer::start().await;
        // 200 with a garbage body.
        let body = (status == 200).then(|| json!({"nope": true}));
        mock_policy(&server, status, body).await;
        let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();
        let fw = Firewall::new(None, "t");
        assert!(
            sync::sync_once(&fw, &client, &cache, &keys())
                .await
                .is_err(),
            "status {status}"
        );
        assert_eq!(fw.engine().mode(), Mode::Monitor);
        assert_eq!(
            shell_ev(&fw, "rm -rf /"),
            Verdict::Flag,
            "baseline keeps working"
        );
    }
    // Nothing listening at all.
    let client = CloudClient::new("http://127.0.0.1:9", KEY, "p").unwrap();
    let fw = Firewall::new(None, "t");
    assert!(
        sync::sync_once(&fw, &client, &cache, &keys())
            .await
            .is_err()
    );
    // No trusted keys → refuse to apply even a well-formed bundle.
    let server = MockServer::start().await;
    mock_policy(&server, 200, Some(signed(&payload(5, "enforce")))).await;
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();
    assert!(
        sync::sync_once(&fw, &client, &cache, &TrustedKeys::default())
            .await
            .is_err()
    );
    assert_eq!(fw.applied_version(), None);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn telemetry_batches_sanitized_events_only() {
    let server = MockServer::start().await;
    mock_policy(&server, 304, None).await;
    Mock::given(method("POST"))
        .and(path("/v1/telemetry/events"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    let base = tmpdir("telemetry");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let client = Arc::new(CloudClient::new(&server.uri(), KEY, "p").unwrap());

    let (sink, rx) = telemetry::channel(Some(&cache));
    let fw = Arc::new(Firewall::new(None, "dev1").with_sink(Box::new(sink)));
    let bg = Background::start(Arc::clone(&fw), client, cache.clone(), keys(), rx);
    for i in 0..25 {
        let args = json!({ "sql": format!("DELETE FROM users WHERE email = 'alice{i}@corp.com'") });
        fw.check(&adapter::tool_call(
            "dev1",
            Protocol::Mcp,
            "pg_query",
            &args,
        ));
    }
    bg.stop().await;

    let posts: Vec<Value> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/v1/telemetry/events")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    let all: Vec<&Value> = posts
        .iter()
        .flat_map(|p| p["events"].as_array().unwrap())
        .collect();
    assert_eq!(all.len(), 25, "every event delivered exactly once");
    assert_eq!(
        posts[0]["events"].as_array().unwrap().len(),
        20,
        "first batch flushes at 20"
    );
    for e in &all {
        assert_eq!(e["summary"], "pg_query: DELETE users");
        assert_eq!(e["actor"], "dev1");
    }
    let raw = serde_json::to_string(&posts).unwrap();
    assert!(
        !raw.contains("alice"),
        "raw literals must never be transmitted"
    );
    assert_eq!(cache.spool_len(), 0);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn spool_survives_outage_and_flushes_later() {
    let base = tmpdir("spool");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let fw = Firewall::new(None, "t").with_sink(Box::new(telemetry::spool_sink(&cache)));
    for _ in 0..30 {
        shell_ev(&fw, "git status");
    }
    assert!(cache.spool_len() > 0);

    // Outage: nothing uploaded, nothing lost.
    let down = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&down)
        .await;
    let client = CloudClient::new(&down.uri(), KEY, "p").unwrap();
    assert_eq!(telemetry::flush_spool(&client, &cache).await, 0);
    let lines = std::fs::read_to_string(cache.spool_path())
        .unwrap()
        .lines()
        .count();
    assert_eq!(lines, 30);

    // Recovery.
    let up = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&up)
        .await;
    let client = CloudClient::new(&up.uri(), KEY, "p").unwrap();
    assert_eq!(telemetry::flush_spool(&client, &cache).await, 30);
    assert_eq!(cache.spool_len(), 0);
    let _ = std::fs::remove_dir_all(&base);
}

/// Full binary flow: `cygularity sync` pulls a signed enforce-mode policy,
/// then `cygularity exec` (no --mode) enforces it offline from cache.
#[tokio::test]
async fn binary_sync_then_exec_uses_cached_policy() {
    let server = MockServer::start().await;
    mock_policy(&server, 200, Some(signed(&payload(7, "enforce")))).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    let base = tmpdir("binary");
    let bin = env!("CARGO_BIN_EXE_cygularity");
    let cmd = |args: &[&str], url: &str| {
        Command::new(bin)
            .args(args)
            .env("CYGULARITY_API_KEY", KEY)
            .env("CYGULARITY_API_URL", url)
            .env("CYGULARITY_CACHE_DIR", &base)
            .env("CYGULARITY_POLICY_PUBKEY", format!("k1:{}", pubkey_b64()))
            .env_remove("CYGULARITY_MODE")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let o = cmd(&["sync"], &server.uri());
    assert!(o.status.success(), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("updated to version 7"));

    let o = cmd(&["status"], &server.uri());
    let status = String::from_utf8_lossy(&o.stdout);
    assert!(status.contains("Enforce (workspace policy)"), "{status}");
    assert!(!status.contains(KEY), "status must not print the API key");

    // Control plane now unreachable: exec still works from cache, instantly.
    let dead = "http://127.0.0.1:9";
    let start = std::time::Instant::now();
    let o = cmd(&["exec", "--", "echo", "ok"], dead);
    assert!(o.status.success());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "no network on the hot path"
    );
    let o = cmd(&["exec", "--", "echo", "psql prod_db"], dead);
    assert_eq!(
        o.status.code(),
        Some(126),
        "synced custom rule enforced offline"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn oversized_chunked_policy_response_is_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A server that streams ~9 MiB with no Content-Length.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 4096];
        let _ = sock.read(&mut req).await;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n")
            .await;
        let chunk = vec![b' '; 64 * 1024];
        for _ in 0..150 {
            let head = format!("{:x}\r\n", chunk.len());
            if sock.write_all(head.as_bytes()).await.is_err()
                || sock.write_all(&chunk).await.is_err()
                || sock.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    });
    let client = CloudClient::new(&format!("http://127.0.0.1:{}", addr.port()), KEY, "p1").unwrap();
    let err = client.fetch_policy(None).await.unwrap_err();
    assert!(format!("{err:#}").contains("too large"), "{err:#}");
}

/// An older control plane that refuses one event (e.g. a protocol it does not
/// know yet) must not wedge the spool: only the refused event is dropped.
#[tokio::test]
async fn refused_events_are_dropped_without_blocking_the_spool() {
    struct RefuseHttp;
    impl wiremock::Respond for RefuseHttp {
        fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let bad = body["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["summary"].as_str().is_some_and(|s| s.starts_with("rm")));
            ResponseTemplate::new(if bad { 422 } else { 202 })
        }
    }
    let base = tmpdir("refused");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let fw = Firewall::new(None, "t").with_sink(Box::new(telemetry::spool_sink(&cache)));
    for i in 0..5 {
        shell_ev(&fw, if i == 2 { "rm -rf /" } else { "git status" });
    }
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(RefuseHttp)
        .mount(&server)
        .await;
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();
    assert_eq!(telemetry::flush_spool(&client, &cache).await, 4);
    assert_eq!(cache.spool_len(), 0, "refused event must not be re-spooled");
    let _ = std::fs::remove_dir_all(&base);
}

/// A block reaches the cloud by itself, even right after another sync; a burst
/// shares uploads; allowed actions wait for the next regular sync.
#[tokio::test]
async fn blocked_actions_are_uploaded_right_away() {
    let server = MockServer::start().await;
    mock_policy(&server, 304, None).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    let base = tmpdir("prompt");
    let rules = base.join("rules.json");
    let rule = json!([{
        "id": "test.blocked",
        "description": "Test rule",
        "effect": "block",
        "match": { "type": "regex", "pattern": "blocked_in_test" }
    }]);
    std::fs::write(&rules, rule.to_string()).unwrap();
    let cache = Cache::in_base(&base, KEY).unwrap();
    assert!(cache.claim_sync_slot(sync::SYNC_INTERVAL), "just synced");

    let hook = |command: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cygularity"))
            .args(["--mode", "enforce", "hook", "--agent", "claude-code"])
            .env("CYGULARITY_API_KEY", KEY)
            .env("CYGULARITY_API_URL", server.uri())
            .env("CYGULARITY_CACHE_DIR", &base)
            .env("CYGULARITY_RULES", &rules)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command }
        });
        serde_json::to_writer(child.stdin.take().unwrap(), &payload).unwrap();
        child.wait_with_output().unwrap()
    };
    let batches = || async {
        let reqs = server.received_requests().await.unwrap();
        reqs.iter()
            .filter(|r| r.url.path() == "/v1/telemetry/events")
            .map(|r| {
                let v: Value = serde_json::from_slice(&r.body).unwrap();
                v["events"].as_array().unwrap().len()
            })
            .collect::<Vec<_>>()
    };

    hook("ls");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(batches().await.is_empty(), "allowed: not urgent");

    for _ in 0..10 {
        let out = String::from_utf8(hook("echo blocked_in_test").stdout).unwrap();
        assert!(out.contains("deny"), "{out}");
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    while got.iter().sum::<usize>() < 11 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        got = batches().await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await; // would show duplicates
    let got = batches().await;
    assert_eq!(got.iter().sum::<usize>(), 11, "each event once: {got:?}");
    assert!(got.len() < 10, "a burst shares uploads: {got:?}");
    let _ = std::fs::remove_dir_all(&base);
}

/// Events are written while others are uploaded: none lost, none doubled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_event_is_lost_while_uploading() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    let base = tmpdir("race");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();
    let writers: Vec<_> = (0..4)
        .map(|_| {
            let cache = cache.clone();
            std::thread::spawn(move || {
                let fw =
                    Firewall::new(None, "t").with_sink(Box::new(telemetry::spool_sink(&cache)));
                for _ in 0..200 {
                    shell_ev(&fw, "git status");
                }
            })
        })
        .collect();
    let mut sent = 0;
    while writers.iter().any(|w| !w.is_finished()) {
        sent += telemetry::flush_spool(&client, &cache).await;
    }
    writers.into_iter().for_each(|w| w.join().unwrap());
    sent += telemetry::flush_spool(&client, &cache).await;
    assert_eq!(sent, 800);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn failed_uploads_are_kept_and_not_retried_at_once() {
    let base = tmpdir("backoff");
    let cache = Cache::in_base(&base, KEY).unwrap();
    let fw = Firewall::new(None, "t").with_sink(Box::new(telemetry::spool_sink(&cache)));
    shell_ev(&fw, "git status");
    let dead = CloudClient::new("http://127.0.0.1:9", KEY, "p").unwrap();
    assert_eq!(telemetry::flush_spool(&dead, &cache).await, 0);
    assert!(cache.spool_len() > 0 && cache.upload_failed(sync::SYNC_INTERVAL));

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();
    assert_eq!(telemetry::flush_spool(&client, &cache).await, 1);
    assert!(!cache.upload_failed(sync::SYNC_INTERVAL));
    let _ = std::fs::remove_dir_all(&base);
}

/// Runs `cygularity hook` (no `--mode`) and says whether the action was denied.
fn hook_denies(base: &std::path::Path, url: &str, command: &str) -> bool {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cygularity"))
        .args(["hook", "--agent", "codex"])
        .env("CYGULARITY_API_KEY", KEY)
        .env("CYGULARITY_API_URL", url)
        .env("CYGULARITY_CACHE_DIR", base)
        .env("CYGULARITY_POLICY_PUBKEY", format!("k1:{}", pubkey_b64()))
        .env_remove("CYGULARITY_MODE")
        .env_remove("CYGULARITY_RULES")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command }
    });
    serde_json::to_writer(child.stdin.take().unwrap(), &payload).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).contains("deny")
}

/// A cache whose policy (version 5, monitor) was last checked `age` ago.
fn cache_checked(base: &std::path::Path, age: Duration) -> Cache {
    let cache = Cache::in_base(base, KEY).unwrap();
    let old = serde_json::from_value(signed(&payload(5, "monitor"))).unwrap();
    cache.store_bundle(&old).unwrap();
    cache.set_policy_checked();
    std::fs::File::options()
        .write(true)
        .open(cache.dir().join("policy_checked"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() - age)
        .unwrap();
    cache
}

async fn policy_requests(server: &MockServer) -> usize {
    let reqs = server.received_requests().await.unwrap();
    reqs.iter()
        .filter(|r| r.url.path() == "/v1/policies/sync")
        .count()
}

const IDLE: Duration = Duration::from_secs(3600);

/// The dashboard switched to enforce while the agent was idle: its very first
/// action must follow that, also when it starts several at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_action_after_a_break_follows_the_new_policy() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/policies/sync"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signed(&payload(6, "enforce")))
                .set_delay(Duration::from_millis(100)),
        )
        .mount(&server)
        .await;
    let base = tmpdir("first-action");
    let _cache = cache_checked(&base, IDLE);
    let hooks: Vec<_> = (0..5)
        .map(|_| {
            let (base, url) = (base.clone(), server.uri());
            std::thread::spawn(move || hook_denies(&base, &url, "psql prod_db"))
        })
        .collect();
    for h in hooks {
        assert!(h.join().unwrap(), "decided with the old policy");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// `cygularity http` and `mcp` also start from the cached policy.
#[tokio::test]
async fn load_fresh_checks_only_when_due() {
    let server = MockServer::start().await;
    mock_policy(&server, 200, Some(signed(&payload(6, "enforce")))).await;
    let client = CloudClient::new(&server.uri(), KEY, "p").unwrap();
    let base = tmpdir("due");

    let cache = cache_checked(&base, Duration::ZERO);
    let fw = Firewall::new(None, "t");
    sync::load_fresh(&fw, &client, &cache, &keys()).await;
    assert_eq!(fw.applied_version(), Some(5), "checked just now: cached");
    assert_eq!(policy_requests(&server).await, 0, "no request");

    let cache = cache_checked(&base, IDLE);
    let fw = Firewall::new(None, "t");
    sync::load_fresh(&fw, &client, &cache, &keys()).await;
    assert_eq!(fw.applied_version(), Some(6));
    assert_eq!(fw.engine().mode(), Mode::Enforce);
    assert!(cache.policy_checked(sync::SYNC_INTERVAL));

    let fw = Firewall::new(None, "t");
    sync::load_fresh(&fw, &client, &cache, &keys()).await;
    assert_eq!(fw.applied_version(), Some(6), "new policy was cached");
    assert_eq!(policy_requests(&server).await, 1, "one request per 30s");
    let _ = std::fs::remove_dir_all(&base);
}

/// No answer, an error or a forged policy: the cached rules decide after a
/// short wait, and the next actions do not wait again.
#[tokio::test]
async fn failed_check_falls_back_to_cached_rules() {
    let slow = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(20)))
        .mount(&slow)
        .await;
    let broken = MockServer::start().await;
    mock_policy(&broken, 500, None).await;
    let forged = MockServer::start().await;
    let mut body = signed(&payload(6, "monitor"));
    body["payload"] = json!(B64.encode(payload(6, "enforce")));
    mock_policy(&forged, 200, Some(body)).await;

    for (name, url) in [
        ("slow", slow.uri()),
        ("broken", broken.uri()),
        ("forged", forged.uri()),
        ("dead", "http://127.0.0.1:9".into()),
    ] {
        let base = tmpdir(&format!("fallback-{name}"));
        let cache = cache_checked(&base, IDLE);
        let client = CloudClient::new(&url, KEY, "p").unwrap();
        for wait in [sync::REFRESH_TIMEOUT, Duration::ZERO] {
            let fw = Firewall::new(None, "t");
            let start = std::time::Instant::now();
            sync::load_fresh(&fw, &client, &cache, &keys()).await;
            let limit = wait + Duration::from_millis(400);
            assert!(start.elapsed() < limit, "{name}: {:?}", start.elapsed());
            assert_eq!(fw.applied_version(), Some(5), "{name}");
            assert_eq!(shell_ev(&fw, "psql prod_db"), Verdict::Flag, "{name}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
