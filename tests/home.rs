//! The hook must reach the control plane using only the home folder the OS
//! provides (`HOME`, or `USERPROFILE` on Windows). Uses no Unix tools, so CI
//! runs it on Windows too.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const HOME_VAR: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
const USER_VAR: &str = if cfg!(windows) { "USERNAME" } else { "USER" };

fn cygularity() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cygularity"));
    for v in [
        "HOME",
        "USERPROFILE",
        "USER",
        "USERNAME",
        "XDG_CACHE_HOME",
        "CYGULARITY_CACHE_DIR",
        "CYGULARITY_ACTOR",
        "CYGULARITY_MODE",
        "CYGULARITY_RULES",
        "CYGULARITY_AUDIT_LOG",
    ] {
        c.env_remove(v);
    }
    c.env("CYGULARITY_API_KEY", "yg_test_home01");
    c
}

fn run_hook(mut c: Command) -> Output {
    let mut child = c
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}"#)
        .unwrap();
    // Waits for the pipes to close, as an agent does.
    child.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn hook_syncs_from_the_os_home_folder_without_delaying_the_agent() {
    let home: PathBuf = std::env::temp_dir().join(format!("cyg-home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    let policy_delay = Duration::from_secs(5);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/policies/sync"))
        .respond_with(ResponseTemplate::new(503).set_delay(policy_delay))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/telemetry/events"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;

    let mut c = cygularity();
    c.env(HOME_VAR, &home)
        .env(USER_VAR, "casey")
        .env("CYGULARITY_API_URL", server.uri());
    let started = Instant::now();
    let out = tokio::task::spawn_blocking(move || run_hook(c))
        .await
        .unwrap();
    let took = started.elapsed();
    assert!(out.status.success());
    assert!(
        took < policy_delay,
        "the background sync held the agent's pipes open for {took:?}"
    );

    // The detached sync outlives the hook and uploads its event.
    let deadline = Instant::now() + Duration::from_secs(30);
    let upload = loop {
        let reqs = server.received_requests().await.unwrap();
        if let Some(r) = reqs.into_iter().find(|r| r.url.path().ends_with("/events")) {
            break r;
        }
        assert!(Instant::now() < deadline, "no telemetry arrived");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let body: Value = serde_json::from_slice(&upload.body).unwrap();
    assert_eq!(body["events"][0]["actor"], "casey");
    assert_eq!(body["events"][0]["summary"], "git status");

    let id = std::fs::read_to_string(home.join(".cache/cygularity/proxy_id")).unwrap();
    assert_eq!(id.trim().len(), 32);
    assert_eq!(upload.headers["x-cygularity-proxy-id"], id.trim());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn missing_data_folder_is_reported() {
    for cmd in ["status", "sync"] {
        let out = cygularity().arg(cmd).output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        let text = String::from_utf8_lossy(&text);
        assert!(text.contains("CYGULARITY_CACHE_DIR"), "{cmd}: {text}");
    }
}
