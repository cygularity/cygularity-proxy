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
//!
//! If an upstream proxy is already configured (`HTTPS_PROXY`, `HTTP_PROXY`,
//! `ALL_PROXY`, e.g. a corporate gateway), allowed traffic is forwarded
//! through it, honouring the original `NO_PROXY`; it is never bypassed. Only
//! `http://` upstream proxies are supported: with any other scheme the command
//! is not started, rather than silently going around the configured proxy.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
/// Largest upstream-proxy response head we read for a `CONNECT`.
const MAX_UPSTREAM_HEAD: usize = 16 * 1024;
/// curl's default port for a proxy URL without one.
const DEFAULT_PROXY_PORT: u16 = 1080;

/// Run `command` with its HTTP(S) traffic routed through a local proxy.
pub async fn run(fw: Arc<Firewall>, command: &[String]) -> Result<i32> {
    let (prog, args) = command.split_first().context("missing command")?;
    // Read the existing proxy settings before replacing them for the child.
    let upstream = Upstream::from_env(|k| std::env::var(k).ok())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("not starting the command, so the configured proxy is not bypassed")?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("starting the local HTTP proxy")?;
    let proxy_url = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(serve(listener, Arc::clone(&fw), Arc::new(upstream)));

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
pub async fn serve(listener: TcpListener, fw: Arc<Firewall>, upstream: Arc<Upstream>) {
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
        let upstream = Arc::clone(&upstream);
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req| {
                handle(
                    Arc::clone(&fw),
                    Arc::clone(&dedup),
                    Arc::clone(&upstream),
                    req,
                )
            });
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
    upstream: Arc<Upstream>,
    req: Request<Incoming>,
) -> Result<Response<Body>, hyper::Error> {
    if req.method() == Method::CONNECT {
        Ok(handle_connect(&fw, &dedup, &upstream, req).await)
    } else {
        Ok(handle_plain(&fw, &dedup, &upstream, req).await)
    }
}

/// HTTPS (or any) tunnel: decide on the destination, then splice bytes.
async fn handle_connect(
    fw: &Firewall,
    dedup: &Dedup,
    upstream: &Upstream,
    req: Request<Incoming>,
) -> Response<Body> {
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
    let stream = match upstream.open_tunnel(&host, port).await {
        Ok(s) => s,
        Err(msg) => return upstream.failed(&msg),
    };
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let mut client = TokioIo::new(upgraded);
            let mut stream = stream;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await;
        }
    });
    Response::new(empty())
}

/// Plain `http://` request in absolute form: decide, then forward.
async fn handle_plain(
    fw: &Firewall,
    dedup: &Dedup,
    upstream: &Upstream,
    mut req: Request<Incoming>,
) -> Response<Body> {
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
    let via = upstream.for_plain(&host, port);
    let connected = match via {
        Some(p) => connect_tcp(&p.host, p.port)
            .await
            .map_err(|r| format!("cannot reach the upstream proxy {} ({r})", p.addr())),
        None => connect_tcp(&host, port)
            .await
            .map_err(|r| upstream.direct_failure(&host, port, &r)),
    };
    let stream = match connected {
        Ok(s) => s,
        Err(msg) => return upstream.failed(&msg),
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

    // Origin servers get origin-form ("/path?query"); an upstream proxy keeps
    // the absolute form and gets its own credentials (never the client's).
    if via.is_none() {
        let origin_form = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("/"));
        *req.uri_mut() = origin_form;
    }
    let headers = req.headers_mut();
    headers.remove("proxy-authorization");
    headers.remove("proxy-connection");
    if let Some(auth) = via.and_then(|p| p.auth.as_deref())
        && let Ok(v) = HeaderValue::from_str(auth)
    {
        headers.insert("proxy-authorization", v);
    }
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
        agent: None,
        edit: None,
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
        agent: None,
        edit: None,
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

/// An upstream (e.g. corporate) HTTP proxy that allowed traffic goes through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyCfg {
    pub host: String,
    pub port: u16,
    /// `Basic ...` from `user:password@` in the proxy URL. Sent only to that
    /// proxy; never logged, hashed or recorded.
    auth: Option<String>,
}

impl ProxyCfg {
    /// Parses a proxy URL as curl does (`http://user:pass@host:port`, or a
    /// bare `host:port`). `Ok(None)` for an empty value. Errors never echo
    /// the value, which may hold credentials.
    pub fn parse(value: &str) -> Result<Option<Self>, String> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        let rest = match value.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            Some((scheme, _)) => {
                return Err(format!(
                    "unsupported upstream proxy scheme `{}://` (only http:// is supported)",
                    scheme.to_ascii_lowercase()
                ));
            }
            None => value,
        };
        let rest = rest.split('/').next().unwrap_or_default();
        let (userinfo, hostport) = match rest.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, rest),
        };
        let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or("malformed upstream proxy address")?;
            (h, after.strip_prefix(':'))
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            }
        };
        let port = match port {
            None | Some("") => DEFAULT_PROXY_PORT,
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| "malformed upstream proxy port".to_string())?,
        };
        if host.is_empty() {
            return Err("upstream proxy URL has no host".into());
        }
        let auth = userinfo.map(|u| {
            let (user, pass) = u.split_once(':').unwrap_or((u, ""));
            let creds = format!("{}:{}", percent_decode(user), percent_decode(pass));
            format!("Basic {}", B64.encode(creds))
        });
        Ok(Some(Self {
            host: host.to_ascii_lowercase(),
            port,
            auth,
        }))
    }

    fn addr(&self) -> String {
        authority(&self.host, self.port)
    }
}

/// One `NO_PROXY` entry, matched like curl: `*`, a host (also matching its
/// subdomains, with or without a leading `.` or `*.`), optionally `:port`,
/// or an IP range in CIDR form.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NoProxyEntry {
    All,
    Host { name: String, port: Option<u16> },
    Cidr(IpAddr, u8),
}

impl NoProxyEntry {
    fn parse(entry: &str) -> Option<Self> {
        let e = entry.trim().to_ascii_lowercase();
        if e.is_empty() {
            return None;
        }
        if e == "*" {
            return Some(Self::All);
        }
        if let Some((addr, len)) = e.split_once('/') {
            let ip: IpAddr = addr.parse().ok()?;
            let len: u8 = len.parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            return (len <= max).then_some(Self::Cidr(ip, len));
        }
        let e = e.trim_start_matches("*.").trim_start_matches('.');
        if e.parse::<IpAddr>().is_ok() {
            return Some(Self::Host {
                name: e.to_string(),
                port: None,
            });
        }
        let (name, port) = if let Some(v6) = e.strip_prefix('[') {
            let (h, after) = v6.split_once(']')?;
            (h, after.strip_prefix(':').and_then(|p| p.parse().ok()))
        } else {
            match e.rsplit_once(':') {
                Some((h, p)) => (h, Some(p.parse().ok()?)),
                None => (e, None),
            }
        };
        Some(Self::Host {
            name: name.trim_end_matches('.').to_string(),
            port,
        })
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        match self {
            Self::All => true,
            Self::Host { name, port: p } => {
                p.is_none_or(|p| p == port)
                    && (host == name
                        || host
                            .strip_suffix(name.as_str())
                            .is_some_and(|rest| rest.ends_with('.')))
            }
            Self::Cidr(net, len) => host
                .parse::<IpAddr>()
                .is_ok_and(|ip| in_cidr(ip, *net, *len)),
        }
    }
}

fn in_cidr(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(len))
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len))
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// Where allowed traffic goes: an upstream proxy from the environment the
/// command was started in, or straight to the destination.
#[derive(Debug, Default)]
pub struct Upstream {
    http: Option<ProxyCfg>,
    https: Option<ProxyCfg>,
    no_proxy: Vec<NoProxyEntry>,
    /// Set once a connection failure hint has been printed.
    hinted: AtomicBool,
}

impl Upstream {
    /// Reads `https_proxy`/`HTTPS_PROXY`, `http_proxy`/`HTTP_PROXY` and
    /// `all_proxy`/`ALL_PROXY` (fallback for both), plus `NO_PROXY`. Errors on
    /// a proxy we cannot use, so the caller can refuse to run instead of
    /// bypassing it.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let first = |a: &str, b: &str| get(a).or_else(|| get(b)).filter(|v| !v.trim().is_empty());
        let all = first("all_proxy", "ALL_PROXY");
        let pick = |a: &str, b: &str, name: &str| -> Result<Option<ProxyCfg>, String> {
            match first(a, b).or_else(|| all.clone()) {
                Some(v) => ProxyCfg::parse(&v).map_err(|e| format!("{e} in {name} or ALL_PROXY")),
                None => Ok(None),
            }
        };
        let https = pick("https_proxy", "HTTPS_PROXY", "HTTPS_PROXY")?;
        let http = pick("http_proxy", "HTTP_PROXY", "HTTP_PROXY")?;
        let no_proxy = first("NO_PROXY", "no_proxy")
            .unwrap_or_default()
            .split(',')
            .filter_map(NoProxyEntry::parse)
            .collect();
        Ok(Self {
            http,
            https,
            no_proxy,
            hinted: AtomicBool::new(false),
        })
    }

    fn direct(&self, host: &str, port: u16) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let loopback = host == "localhost"
            || host.ends_with(".localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        loopback || self.no_proxy.iter().any(|e| e.matches(&host, port))
    }

    fn for_connect(&self, host: &str, port: u16) -> Option<&ProxyCfg> {
        if self.direct(host, port) {
            None
        } else {
            self.https.as_ref()
        }
    }

    fn for_plain(&self, host: &str, port: u16) -> Option<&ProxyCfg> {
        if self.direct(host, port) {
            None
        } else {
            self.http.as_ref()
        }
    }

    /// Opens a byte stream to `host:port`: through the upstream proxy's
    /// `CONNECT` when one applies, otherwise directly.
    async fn open_tunnel(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        match self.for_connect(host, port) {
            Some(p) => connect_via(p, host, port).await,
            None => connect_tcp(host, port)
                .await
                .map_err(|r| self.direct_failure(host, port, &r)),
        }
    }

    fn direct_failure(&self, host: &str, port: u16, reason: &str) -> String {
        let mut msg = format!("cannot reach {} ({reason})", authority(host, port));
        if self.https.is_none() && self.http.is_none() {
            msg.push_str(
                ". If your network requires a proxy, set HTTPS_PROXY and HTTP_PROXY to it \
                 before running `cygularity http`; traffic is then forwarded through it",
            );
        }
        msg
    }

    /// `502` with the reason, and the same reason on stderr once per run:
    /// many clients do not show a failed proxy's response body.
    fn failed(&self, msg: &str) -> Response<Body> {
        if !self.hinted.swap(true, Ordering::Relaxed) {
            eprintln!("[cygularity] {msg}");
        }
        text(StatusCode::BAD_GATEWAY, &format!("cygularity: {msg}"))
    }
}

async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".into()),
    }
}

/// `CONNECT host:port` through an upstream proxy; the stream is ready for
/// tunnelled bytes when this returns.
async fn connect_via(p: &ProxyCfg, host: &str, port: u16) -> Result<TcpStream, String> {
    let mut s = connect_tcp(&p.host, p.port)
        .await
        .map_err(|r| format!("cannot reach the upstream proxy {} ({r})", p.addr()))?;
    let target = authority(host, port);
    let mut head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = &p.auth {
        head.push_str("Proxy-Authorization: ");
        head.push_str(auth);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let exchange = async {
        s.write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        read_status(&mut s).await
    };
    let status = match tokio::time::timeout(CONNECT_TIMEOUT, exchange).await {
        Ok(Ok(code)) => code,
        Ok(Err(r)) => return Err(format!("upstream proxy {} failed ({r})", p.addr())),
        Err(_) => return Err(format!("upstream proxy {} timed out", p.addr())),
    };
    match status {
        200..=299 => Ok(s),
        407 => Err(format!(
            "upstream proxy {} requires authentication (HTTP 407); include it in HTTPS_PROXY \
             as http://user:password@host:port",
            p.addr()
        )),
        code => Err(format!(
            "upstream proxy {} refused the tunnel to {target} (HTTP {code})",
            p.addr()
        )),
    }
}

/// Reads a response head byte by byte (so no tunnelled bytes are consumed)
/// and returns its status code.
async fn read_status(s: &mut TcpStream) -> Result<u16, String> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_UPSTREAM_HEAD {
            return Err("response head too large".into());
        }
        match s.read(&mut byte).await {
            Ok(0) => return Err("connection closed".into()),
            Ok(_) => head.push(byte[0]),
            Err(e) => return Err(e.to_string()),
        }
    }
    let line = head.split(|b| *b == b'\n').next().unwrap_or_default();
    std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "malformed response".to_string())
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn percent_decode(s: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).and_then(|d| u8::try_from(d).ok())
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let decoded = match (b[i], b.get(i + 1), b.get(i + 2)) {
            (b'%', Some(&h), Some(&l)) => hex(h).zip(hex(l)).map(|(h, l)| h * 16 + l),
            _ => None,
        };
        match decoded {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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
        tokio::spawn(serve(l, fw, Arc::new(Upstream::default())));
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

    // ---- upstream (corporate) proxy chaining ----

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn proxy_urls_parse_like_curl_and_errors_never_echo_credentials() {
        let p = ProxyCfg::parse("http://alice:p%40ss@Corp.Example:8080/")
            .unwrap()
            .unwrap();
        assert_eq!((p.host.as_str(), p.port), ("corp.example", 8080));
        assert_eq!(
            p.auth.as_deref(),
            Some(format!("Basic {}", B64.encode("alice:p@ss")).as_str())
        );
        let p = ProxyCfg::parse("corp:3128").unwrap().unwrap();
        assert_eq!(
            (p.host.as_str(), p.port, p.auth.is_none()),
            ("corp", 3128, true)
        );
        assert_eq!(ProxyCfg::parse("http://corp").unwrap().unwrap().port, 1080);
        assert_eq!(
            ProxyCfg::parse("http://[fd00::1]:8080")
                .unwrap()
                .unwrap()
                .host,
            "fd00::1"
        );
        assert_eq!(ProxyCfg::parse("  ").unwrap(), None);
        for bad in [
            "https://bob:hunter2@corp:443",
            "socks5://bob:hunter2@corp:1080",
            "http://bob:hunter2@:8080",
            "http://corp:99999",
        ] {
            let e = ProxyCfg::parse(bad).unwrap_err();
            assert!(!e.contains("hunter2") && !e.contains("bob"), "{e}");
        }
        assert_eq!(percent_decode("a%2Fb%zz%4"), "a/b%zz%4");
        assert_eq!(percent_decode("ü%C3%BC"), "üü");
    }

    #[test]
    fn upstream_from_env_honours_no_proxy_and_refuses_unusable_proxies() {
        let up = Upstream::from_env(env(&[
            ("HTTPS_PROXY", "http://corp:8080"),
            ("http_proxy", "http://plain-corp:3128"),
            (
                "NO_PROXY",
                ".internal.example, *.svc, git.example.com:8443, 10.0.0.0/8, fd00::/8",
            ),
        ]))
        .unwrap();
        let via = |h: &str, p: u16| up.for_connect(h, p).map(|c| c.host.clone());
        assert_eq!(via("api.openai.com", 443).as_deref(), Some("corp"));
        assert_eq!(up.for_plain("example.org", 80).map(|c| c.port), Some(3128));
        for direct in [
            "internal.example",
            "a.b.internal.example",
            "db.svc",
            "10.1.2.3",
            "fd00::5",
            "localhost",
            "127.0.0.1",
            "::1",
        ] {
            assert_eq!(via(direct, 443), None, "{direct} should go direct");
        }
        assert_eq!(via("git.example.com", 8443), None);
        assert_eq!(
            via("git.example.com", 443).as_deref(),
            Some("corp"),
            "port-specific entry"
        );
        assert_eq!(
            via("notinternal.example", 443).as_deref(),
            Some("corp"),
            "suffix needs a dot"
        );
        assert_eq!(via("11.0.0.1", 443).as_deref(), Some("corp"));

        // ALL_PROXY is the fallback for both schemes; `*` sends everything direct.
        let up = Upstream::from_env(env(&[("ALL_PROXY", "corp:8080")])).unwrap();
        assert_eq!(up.for_plain("x.example", 80).map(|c| c.port), Some(8080));
        let up =
            Upstream::from_env(env(&[("HTTPS_PROXY", "corp:8080"), ("no_proxy", "*")])).unwrap();
        assert_eq!(up.for_connect("x.example", 443), None);
        // Nothing configured: straight out.
        assert_eq!(
            Upstream::from_env(env(&[]))
                .unwrap()
                .for_connect("x.example", 443),
            None
        );

        // A proxy we cannot speak to is an error, never a silent bypass.
        let e =
            Upstream::from_env(env(&[("ALL_PROXY", "socks5://u:secret@corp:1080")])).unwrap_err();
        assert!(e.contains("socks5") && !e.contains("secret"), "{e}");
    }

    /// Fake corporate proxy: records each request head, answers with `reply`,
    /// then echoes whatever comes next.
    async fn fake_corp_proxy(reply: &'static str) -> (ProxyCfg, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&heads);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(b[0]);
                    }
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&head).into_owned());
                    s.write_all(reply.as_bytes()).await.unwrap();
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let cfg = ProxyCfg::parse(&format!("http://corp-user:s3cret@{addr}"))
            .unwrap()
            .unwrap();
        (cfg, heads)
    }

    async fn start_with(fw: Arc<Firewall>, up: Upstream) -> std::net::SocketAddr {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, fw, Arc::new(up)));
        addr
    }

    fn via_only(p: &ProxyCfg) -> Upstream {
        Upstream {
            http: Some(p.clone()),
            https: Some(p.clone()),
            ..Upstream::default()
        }
    }

    #[tokio::test]
    async fn allowed_tunnels_go_through_the_corporate_proxy_blocked_ones_never_reach_it() {
        let (corp, heads) = fake_corp_proxy("HTTP/1.1 200 Connection established\r\n\r\n").await;
        let deny = RuleSpec {
            id: "team.deny".into(),
            description: "No paste sites".into(),
            effect: Effect::Block,
            enabled: true,
            matcher: MatchSpec::Host {
                hosts: vec!["paste.example".into()],
            },
        };
        let sink = Capture::default();
        let addr = start_with(
            firewall_with(Mode::Enforce, vec![deny], sink.clone()),
            via_only(&corp),
        )
        .await;

        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\nProxy-Authorization: Basic Y2xpZW50\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        s.write_all(b"tls-bytes").await.unwrap();
        let mut echo = [0u8; 9];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(
            &echo, b"tls-bytes",
            "bytes flow through the corporate tunnel"
        );

        let r = roundtrip(
            addr,
            b"CONNECT paste.example:443 HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");

        let heads = heads.lock().unwrap().clone();
        assert_eq!(
            heads.len(),
            1,
            "the blocked destination never reached the proxy: {heads:?}"
        );
        assert!(
            heads[0].starts_with("CONNECT api.example:443 HTTP/1.1\r\n"),
            "{}",
            heads[0]
        );
        let ours = format!(
            "Proxy-Authorization: Basic {}",
            B64.encode("corp-user:s3cret")
        );
        assert!(
            heads[0].contains(&ours),
            "corporate credentials sent: {}",
            heads[0]
        );
        assert!(
            !heads[0].contains("Y2xpZW50"),
            "the client's credentials are not forwarded"
        );

        let events = sink.0.lock().unwrap().clone();
        let json = serde_json::to_string(&events).unwrap();
        assert!(
            !json.contains("s3cret") && !json.contains("corp-user"),
            "proxy credentials never recorded"
        );
    }

    #[tokio::test]
    async fn plain_http_goes_to_the_corporate_proxy_in_absolute_form() {
        let (corp, heads) =
            fake_corp_proxy("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
        let addr = start_with(
            firewall_with(Mode::Enforce, vec![], Capture::default()),
            via_only(&corp),
        )
        .await;
        let r = roundtrip(
            addr,
            b"GET http://origin.example/v1/x?q=1 HTTP/1.1\r\nHost: origin.example\r\nProxy-Authorization: Basic Y2xpZW50\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 204"), "{r}");
        let head = heads.lock().unwrap()[0].clone();
        assert!(
            head.starts_with("GET http://origin.example/v1/x?q=1 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains(&B64.encode("corp-user:s3cret")) && !head.contains("Y2xpZW50"),
            "{head}"
        );
    }

    #[tokio::test]
    async fn proxy_and_network_failures_explain_themselves() {
        let (corp, _) = fake_corp_proxy("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await;
        let addr = start_with(
            firewall_with(Mode::Monitor, vec![], Capture::default()),
            via_only(&corp),
        )
        .await;
        let r = roundtrip(
            addr,
            b"CONNECT api.example:443 HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 502") && r.contains("requires authentication (HTTP 407)"),
            "{r}"
        );
        assert!(!r.contains("s3cret"), "{r}");

        // No upstream configured and the destination refuses: suggest setting a proxy.
        let closed = TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let addr = start_with(
            firewall_with(Mode::Monitor, vec![], Capture::default()),
            Upstream::default(),
        )
        .await;
        let req = format!("CONNECT {closed} HTTP/1.1\r\nConnection: close\r\n\r\n");
        let r = roundtrip(addr, req.as_bytes()).await;
        assert!(
            r.starts_with("HTTP/1.1 502") && r.contains("If your network requires a proxy"),
            "{r}"
        );
    }
}
