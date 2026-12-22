//! `cygularity http -- <cmd...>`: run a command behind a local HTTP proxy.
//!
//! The proxy listens on `127.0.0.1` on a random port, only for as long as the
//! wrapped command runs, and the command alone gets `HTTP(S)_PROXY` pointing
//! at it. Nothing global changes and no port is left behind, so removing the
//! wrapper restores the original behaviour.
//!
//! - Plain HTTP requests are parsed: method, host and path (rules can also
//!   match header text, which is never hashed or sent).
//! - HTTPS goes through `CONNECT` and is **not** decrypted: only the
//!   destination host and port are known. Request contents stay opaque.
//! - A blocked request gets `403` with the rule id; a blocked tunnel is never
//!   opened. Allowed traffic is forwarded unchanged.
//!
//! Only programs that honour proxy environment variables are covered, and
//! loopback destinations bypass the proxy (`NO_PROXY`), so local services
//! keep working.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::Firewall;
use crate::event::{ActionEvent, Decision, Protocol, SanitizedEvent, Verdict};
use crate::mcp::{TerminationSignals, exit_code};
use crate::sanitize;

type Body = BoxBody<Bytes, hyper::Error>;

const MAX_CONNECTIONS: usize = 512;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Header text kept for rule matching (local only).
const MAX_CONTEXT: usize = 16 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Allowed requests with the same summary are recorded at most this often.
pub const DEDUP_WINDOW: Duration = Duration::from_secs(60);
const DEDUP_MAX_KEYS: usize = 10_000;
/// Destinations that never go through the proxy.
const LOOPBACK_NO_PROXY: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// Run `command` with its HTTP(S) traffic routed through a local proxy.
pub async fn run(fw: Arc<Firewall>, command: &[String]) -> Result<i32> {
    let (prog, args) = command.split_first().context("missing command")?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("starting the local HTTP proxy")?;
    let proxy_url = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(serve(listener, Arc::clone(&fw)));

    let mut signals = TerminationSignals::install();
    let mut cmd = Command::new(prog);
    cmd.args(args).kill_on_drop(true);
    for (k, v) in child_env(&proxy_url, |k| std::env::var(k).ok()) {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to start `{prog}`"))?;
    let code = tokio::select! {
        status = child.wait() => exit_code(status.context("waiting for the command")?),
        sig = signals.recv() => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            128 + sig
        }
    };
    server.abort();
    Ok(code)
}

/// Environment for the wrapped command. Both spellings are set because tools
/// disagree (curl reads only lowercase `http_proxy`). Existing `NO_PROXY`
/// entries are kept and loopback is added.
pub fn child_env(proxy_url: &str, get: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let mut no_proxy: Vec<String> = get("NO_PROXY")
        .or_else(|| get("no_proxy"))
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for h in LOOPBACK_NO_PROXY {
        if !no_proxy.iter().any(|x| x == h) {
            no_proxy.push(h.to_string());
        }
    }
    let no_proxy = no_proxy.join(",");
    let mut env = vec![];
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        env.push((k.to_string(), proxy_url.to_string()));
    }
    env.push(("NO_PROXY".into(), no_proxy.clone()));
    env.push(("no_proxy".into(), no_proxy));
    // Node's built-in fetch ignores HTTP(S)_PROXY unless this is set (Node 24+).
    if get("NODE_USE_ENV_PROXY").is_none() {
        env.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
    }
    env
}

/// Accept proxy connections until the task is aborted.
pub async fn serve(listener: TcpListener, fw: Arc<Firewall>) {
    let dedup = Arc::new(Dedup::default());
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(_) => {
                // e.g. out of file descriptors: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
            return;
        };
        let fw = Arc::clone(&fw);
        let dedup = Arc::clone(&dedup);
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req| handle(Arc::clone(&fw), Arc::clone(&dedup), req));
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(MAX_HEADER_BYTES)
                .preserve_header_case(true)
                .title_case_headers(true)
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
    }
}

async fn handle(
    fw: Arc<Firewall>,
    dedup: Arc<Dedup>,
    req: Request<Incoming>,
) -> Result<Response<Body>, hyper::Error> {
    if req.method() == Method::CONNECT {
        Ok(handle_connect(&fw, &dedup, req).await)
    } else {
        Ok(handle_plain(&fw, &dedup, req).await)
    }
}

/// HTTPS (or any) tunnel: decide on the destination, then splice bytes.
async fn handle_connect(fw: &Firewall, dedup: &Dedup, req: Request<Incoming>) -> Response<Body> {
    let Some(authority) = req.uri().authority().cloned() else {
        return text(
            StatusCode::BAD_REQUEST,
            "cygularity: CONNECT needs host:port",
        );
    };
    let port = authority.port_u16().unwrap_or(443);
    let Some(ev) = connect_event(&fw.actor, authority.host(), port) else {
        return text(StatusCode::BAD_REQUEST, "cygularity: invalid CONNECT host");
    };
    let d = fw.check_with(&ev, |d, s| dedup.should_emit(d, s));
    if d.verdict == Verdict::Block {
        return blocked(&d);
    }
    let host = strip_brackets(authority.host()).to_string();
    let upstream = match connect_upstream(&host, port).await {
        Some(s) => s,
        None => {
            return text(
                StatusCode::BAD_GATEWAY,
                "cygularity: cannot reach destination",
            );
        }
    };
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let mut client = TokioIo::new(upgraded);
            let mut upstream = upstream;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
    });
    Response::new(empty())
}

/// Plain `http://` request in absolute form: decide, then forward.
async fn handle_plain(fw: &Firewall, dedup: &Dedup, mut req: Request<Incoming>) -> Response<Body> {
    let uri = req.uri().clone();
    if uri.scheme_str() != Some("http") || uri.authority().is_none() {
        return text(
            StatusCode::BAD_REQUEST,
            "cygularity: this is an HTTP proxy; send absolute http:// URLs (HTTPS uses CONNECT)",
        );
    }
    let Some(ev) = request_event(&fw.actor, req.method().as_str(), &uri, req.headers()) else {
        return text(StatusCode::BAD_REQUEST, "cygularity: invalid request host");
    };
    let d = fw.check_with(&ev, |d, s| dedup.should_emit(d, s));
    if d.verdict == Verdict::Block {
        return blocked(&d);
    }

    let host = strip_brackets(uri.host().unwrap_or_default()).to_string();
    let port = uri.port_u16().unwrap_or(80);
    let Some(stream) = connect_upstream(&host, port).await else {
        return text(
            StatusCode::BAD_GATEWAY,
            "cygularity: cannot reach destination",
        );
    };
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .handshake(TokioIo::new(stream))
        .await
    {
        Ok(pair) => pair,
        Err(_) => {
            return text(
                StatusCode::BAD_GATEWAY,
                "cygularity: upstream handshake failed",
            );
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Origin servers get origin-form ("/path?query"), not the proxy's absolute form.
    let origin_form = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));
    *req.uri_mut() = origin_form;
    let headers = req.headers_mut();
    headers.remove("proxy-authorization");
    headers.remove("proxy-connection");
    if !headers.contains_key(HOST)
        && let Some(a) = uri.authority()
        && let Ok(v) = HeaderValue::from_str(a.as_str())
    {
        headers.insert(HOST, v);
    }
    match sender.send_request(req).await {
        Ok(resp) => resp.map(|b| b.boxed()),
        Err(_) => text(
            StatusCode::BAD_GATEWAY,
            "cygularity: upstream request failed",
        ),
    }
}

/// Event for a `CONNECT host:port` tunnel. The hashed target is the
/// destination; nothing inside the tunnel is seen.
pub fn connect_event(actor: &str, host: &str, port: u16) -> Option<ActionEvent> {
    let host = sanitize::normalize_host(host)?;
    Some(ActionEvent {
        actor: actor.to_string(),
        protocol: Protocol::Http,
        action: "CONNECT".into(),
        target: format!("CONNECT {host}:{port}"),
        summary: sanitize::connect_summary(&host, port),
        host: Some(host),
        context: String::new(),
    })
}

/// Event for a plain HTTP request. The hashed target is `METHOD URL`; header
/// text goes into `context` so secret rules can match it locally, but it is
/// never hashed or sent.
pub fn request_event(
    actor: &str,
    method: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<ActionEvent> {
    let host = sanitize::normalize_host(uri.host()?)?;
    let default_port = if uri.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let mut context = String::new();
    for (name, value) in headers {
        if name.as_str().starts_with("proxy-") {
            continue;
        }
        if context.len() + name.as_str().len() + value.len() + 3 > MAX_CONTEXT {
            break;
        }
        context.push_str(name.as_str());
        context.push_str(": ");
        context.push_str(&String::from_utf8_lossy(value.as_bytes()));
        context.push('\n');
    }
    Some(ActionEvent {
        actor: actor.to_string(),
        protocol: Protocol::Http,
        action: sanitize::clamp_identifier(method),
        target: format!("{method} {uri}"),
        summary: sanitize::http_summary(method, &host, uri.port_u16(), default_port, path),
        host: Some(host),
        context,
    })
}

/// Records allowed traffic once per summary per [`DEDUP_WINDOW`]; flagged and
/// blocked events are always recorded.
#[derive(Default)]
struct Dedup {
    seen: Mutex<HashMap<String, Instant>>,
}

impl Dedup {
    fn should_emit(&self, d: &Decision, s: &SanitizedEvent) -> bool {
        if d.verdict != Verdict::Allow {
            return true;
        }
        let Ok(mut seen) = self.seen.lock() else {
            return true;
        };
        let now = Instant::now();
        if let Some(t) = seen.get(&s.summary)
            && now.duration_since(*t) < DEDUP_WINDOW
        {
            return false;
        }
        if seen.len() >= DEDUP_MAX_KEYS {
            seen.clear();
        }
        seen.insert(s.summary.clone(), now);
        true
    }
}

async fn connect_upstream(host: &str, port: u16) -> Option<TcpStream> {
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => Some(s),
        _ => None,
    }
}

fn strip_brackets(h: &str) -> &str {
    h.trim_start_matches('[').trim_end_matches(']')
}

fn empty() -> Body {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

fn text(status: StatusCode, msg: &str) -> Response<Body> {
    let mut r = Response::new(
        Full::new(Bytes::from(format!("{msg}\n")))
            .map_err(|never| match never {})
            .boxed(),
    );
    *r.status_mut() = status;
    r.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn blocked(d: &Decision) -> Response<Body> {
    let rule = d.matched_rule.as_deref().unwrap_or("unknown");
    let body = serde_json::json!({
        "error": "blocked by Cygularity policy",
        "rule": rule,
        "description": d.rule_description.as_deref().unwrap_or("policy violation"),
    });
    let mut r = Response::new(
        Full::new(Bytes::from(body.to_string()))
            .map_err(|never| match never {})
            .boxed(),
    );
    *r.status_mut() = StatusCode::FORBIDDEN;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(v) = HeaderValue::from_str(rule) {
        r.headers_mut().insert("x-cygularity-rule", v);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{Entitlements, PolicyBundle};
    use crate::policy::{Effect, Mode};
    use crate::rules::{MatchSpec, RuleSpec};
    use crate::sink::EventSink;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default, Clone)]
    struct Capture(Arc<Mutex<Vec<SanitizedEvent>>>);
    impl EventSink for Capture {
        fn emit(&self, ev: &SanitizedEvent) {
            self.0.lock().unwrap().push(ev.clone());
        }
    }

    fn get(k: &'static str, v: &'static str) -> impl Fn(&str) -> Option<String> {
        move |x| (x == k).then(|| v.to_string())
    }

    #[test]
    fn child_env_sets_both_spellings_and_keeps_existing_no_proxy() {
        let env: HashMap<_, _> = child_env(
            "http://127.0.0.1:5555",
            get("NO_PROXY", "corp.internal, ,localhost"),
        )
        .into_iter()
        .collect();
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert_eq!(env[k], "http://127.0.0.1:5555");
        }
        assert_eq!(env["NO_PROXY"], "corp.internal,localhost,127.0.0.1,::1");
        assert_eq!(env["no_proxy"], env["NO_PROXY"]);
        assert_eq!(env["NODE_USE_ENV_PROXY"], "1");
        let env: HashMap<_, _> = child_env("http://x", get("NODE_USE_ENV_PROXY", "0"))
            .into_iter()
            .collect();
        assert!(
            !env.contains_key("NODE_USE_ENV_PROXY"),
            "an explicit user setting wins"
        );
    }

    #[test]
    fn events_carry_structure_but_no_query_or_headers() {
        let uri: Uri = "http://API.example.com:8080/v1/users/12345/orders?token=s3cret"
            .parse()
            .unwrap();
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("Bearer abc"));
        h.insert("proxy-authorization", HeaderValue::from_static("Basic zzz"));
        let ev = request_event("dev", "POST", &uri, &h).unwrap();
        assert_eq!(ev.summary, "POST api.example.com:8080/v1/users/{id}/orders");
        assert_eq!(ev.host.as_deref(), Some("api.example.com"));
        assert!(ev.context.contains("authorization: Bearer abc"));
        assert!(
            !ev.context.contains("zzz"),
            "proxy credentials are never inspected"
        );
        let s = SanitizedEvent::from_event(&ev, &Decision::allow(), Mode::Monitor, "salt");
        let json = serde_json::to_string(&s).unwrap();
        for leak in ["s3cret", "Bearer", "abc", "12345"] {
            assert!(!json.contains(leak), "{leak} leaked: {json}");
        }
        assert!(json.contains(r#""protocol":"http""#));

        let c = connect_event("dev", "[2606:4700::1111]", 443).unwrap();
        assert_eq!(c.summary, "CONNECT 2606:4700::1111:443");
        assert_eq!(c.action, "CONNECT");
        assert!(connect_event("dev", "bad host", 443).is_none());
    }

    #[test]
    fn dedup_samples_allowed_but_always_keeps_flags_and_blocks() {
        let d = Dedup::default();
        let ev = connect_event("a", "api.stripe.com", 443).unwrap();
        let allow = Decision::allow();
        let s = SanitizedEvent::from_event(&ev, &allow, Mode::Monitor, "x");
        assert!(d.should_emit(&allow, &s));
        assert!(!d.should_emit(&allow, &s));
        let flag = Decision {
            verdict: Verdict::Flag,
            matched_rule: Some("r".into()),
            rule_description: None,
        };
        assert!(d.should_emit(&flag, &s));
        assert!(d.should_emit(&flag, &s));
    }

    fn firewall_with(mode: Mode, rules: Vec<RuleSpec>, sink: Capture) -> Arc<Firewall> {
        let fw = Firewall::new(Some(mode), "dev").with_sink(Box::new(sink));
        let errors = fw.apply_bundle(PolicyBundle {
            version: 1,
            workspace_id: "ws".into(),
            plan: "team".into(),
            mode,
            workspace_salt: "salt".into(),
            entitlements: Entitlements {
                blocking: true,
                ..Default::default()
            },
            rules,
            issued_at: 0,
        });
        assert!(errors.is_empty(), "{errors:?}");
        Arc::new(fw)
    }

    async fn start(fw: Arc<Firewall>) -> std::net::SocketAddr {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, fw));
        addr
    }

    async fn roundtrip(addr: std::net::SocketAddr, raw: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn host_rule_blocks_tunnel_before_connecting_and_garbage_never_panics() {
        let sink = Capture::default();
        let deny = RuleSpec {
            id: "team.deny".into(),
            description: "No paste sites".into(),
            effect: Effect::Block,
            enabled: true,
            matcher: MatchSpec::Host {
                hosts: vec!["*.example.invalid".into()],
            },
        };
        let addr = start(firewall_with(Mode::Enforce, vec![deny], sink.clone())).await;

        let r = roundtrip(
            addr,
            b"CONNECT x.example.invalid:443 HTTP/1.1\r\nHost: x.example.invalid:443\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        assert!(r.contains("team.deny"), "{r}");

        // Garbage, a request with no host and a direct (non-proxy) request.
        for raw in [
            &b"\x00\xff\xfe not http at all\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n",
            b"CONNECT  HTTP/1.1\r\n\r\n",
        ] {
            let r = roundtrip(addr, raw).await;
            assert!(r.is_empty() || r.starts_with("HTTP/1.1 4"), "{r}");
        }
        // Still serving afterwards.
        let r = roundtrip(
            addr,
            b"CONNECT y.example.invalid:443 HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");

        let events = sink.0.lock().unwrap().clone();
        assert!(events.iter().all(|e| e.protocol == Protocol::Http));
        assert_eq!(
            events
                .iter()
                .filter(|e| e.verdict == Verdict::Block)
                .count(),
            2
        );
        assert_eq!(events[0].summary, "CONNECT x.example.invalid:443");
    }

    #[tokio::test]
    async fn plain_request_is_forwarded_in_origin_form_with_proxy_headers_removed() {
        // Minimal origin server that echoes the request head back as the body.
        let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}",
                head.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let sink = Capture::default();
        let addr = start(firewall_with(Mode::Enforce, vec![], sink.clone())).await;
        let req = format!(
            "GET http://{origin_addr}/v1/items/123?q=secret HTTP/1.1\r\nHost: {origin_addr}\r\nProxy-Authorization: Basic eA==\r\nConnection: close\r\n\r\n"
        );
        let r = roundtrip(addr, req.as_bytes()).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.contains("GET /v1/items/123?q=secret HTTP/1.1"),
            "origin-form: {r}"
        );
        assert!(
            !r.to_ascii_lowercase().contains("proxy-authorization"),
            "{r}"
        );

        let events = sink.0.lock().unwrap().clone();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].summary,
            format!("GET 127.0.0.1:{}/v1/items/{{id}}", origin_addr.port())
        );
        assert_eq!(events[0].verdict, Verdict::Allow);
    }
}
