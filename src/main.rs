use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use cygularity::Firewall;
use cygularity::bundle::TrustedKeys;
use cygularity::cache::{self, Cache};
use cygularity::cloud::CloudClient;
use cygularity::ledger::{self, ChainedJsonlSink, VerifyOptions};
use cygularity::policy::Mode;
use cygularity::sink::StderrSink;
use cygularity::sync::{self, Background, SyncOutcome};
use cygularity::telemetry;

/// Max hook payload we read from stdin (fail-open beyond this).
const MAX_HOOK_INPUT: u64 = 8 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "cygularity",
    version,
    about = "Cygularity AI Action Firewall: local proxy for MCP and CLI agent actions"
)]
struct Cli {
    /// Override the workspace mode. Without it: the dashboard's mode if synced,
    /// otherwise monitor (never blocks).
    #[arg(long, env = "CYGULARITY_MODE", global = true, value_enum)]
    mode: Option<Mode>,

    /// Workspace API key (yg_live_... / yg_test_...). Optional: without it the
    /// proxy runs fully offline on built-in rules.
    #[arg(
        long = "key",
        env = "CYGULARITY_API_KEY",
        global = true,
        hide_env_values = true
    )]
    api_key: Option<String>,

    #[arg(
        long,
        env = "CYGULARITY_API_URL",
        global = true,
        default_value = "https://api.cygularity.com"
    )]
    api_url: String,

    /// Identity recorded on events (defaults to $USER).
    #[arg(long, env = "CYGULARITY_ACTOR", global = true)]
    actor: Option<String>,

    /// Also append sanitized events to this hash-chained JSONL audit log
    /// (check it with `cygularity verify-ledger`).
    #[arg(long, env = "CYGULARITY_AUDIT_LOG", global = true)]
    audit_log: Option<PathBuf>,

    /// Override the workspace salt for target hashes (normally from policy sync).
    #[arg(
        long,
        env = "CYGULARITY_WORKSPACE_SALT",
        global = true,
        hide_env_values = true
    )]
    workspace_salt: Option<String>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Proxy an MCP stdio server: cygularity mcp -- <server command...>
    Mcp {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Check and run a shell command: cygularity exec -- <command...>
    Exec {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Agent PreToolUse hook: reads hook JSON on stdin.
    Hook,
    /// Run a command behind a local HTTP proxy: cygularity http -- <command...>
    ///
    /// The command gets HTTP(S)_PROXY pointing at a proxy on 127.0.0.1 that
    /// lives only as long as the command. Plain HTTP is inspected by method,
    /// host and path; HTTPS is checked by destination host only (no TLS
    /// interception). Loopback destinations bypass the proxy.
    Http {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Fetch the latest policy and upload spooled telemetry once.
    Sync {
        #[arg(long)]
        quiet: bool,
    },
    /// Show effective mode, policy and cache state.
    Status,
    /// Check a hash-chained JSONL ledger (an --audit-log file or a cloud export).
    ///
    /// Verifies that `seq` is consecutive, each `prev_hash` links to the previous
    /// entry and every `entry_hash` recomputes. This shows the ledger is
    /// self-consistent and catches accidental damage and naive edits; it cannot
    /// prove the whole history was not rewritten with recomputed hashes.
    /// Exit 0 = valid, 1 = verification failed, 2 = usage error.
    VerifyLedger {
        path: PathBuf,
        /// Allow the first entry to start mid-chain (an export after retention purges).
        #[arg(long)]
        from_checkpoint: bool,
        /// Require the last entry to be <seq>:<entry_hash>, obtained independently
        /// of the file. Detects entries removed from the end.
        #[arg(long, value_name = "SEQ:HASH", value_parser = ledger::parse_head)]
        expect_head: Option<(u64, String)>,
    },
}

struct Ctx {
    api_key: Option<String>,
    api_url: String,
    cache: Option<Cache>,
    keys: TrustedKeys,
}

impl Ctx {
    fn client(&self) -> Result<Option<CloudClient>> {
        match &self.api_key {
            Some(k) => Ok(Some(CloudClient::new(
                &self.api_url,
                k,
                &cache::proxy_id(),
            )?)),
            None => Ok(None),
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cygularity: {e:#}");
            1
        }
    };
    // Exit immediately: a blocking stdin reader thread (MCP mode) must not keep us alive.
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<i32> {
    if let Cmd::VerifyLedger {
        path,
        from_checkpoint,
        expect_head,
    } = &cli.command
    {
        return Ok(verify_ledger(path, *from_checkpoint, expect_head.clone()));
    }
    let actor = cli
        .actor
        .clone()
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "unknown".into());
    let api_key = cli.api_key.clone().filter(|k| !k.trim().is_empty());
    let ctx = Ctx {
        cache: api_key.as_deref().and_then(Cache::for_key),
        api_key,
        api_url: cli.api_url.clone(),
        keys: TrustedKeys::load(),
    };

    let mut fw = Firewall::new(cli.mode, actor).with_salt(cli.workspace_salt.clone());
    if let Some(p) = &cli.audit_log {
        match ChainedJsonlSink::open(p) {
            Ok(s) => fw = fw.with_sink(Box::new(s)),
            Err(e) => eprintln!(
                "[cygularity] warning: cannot open audit log {}: {e}",
                p.display()
            ),
        }
    }

    match cli.command {
        Cmd::Exec { command } => {
            let fw = short_lived(fw.with_sink(Box::new(StderrSink)), &ctx);
            match cygularity::exec::run(&fw, &command) {
                Ok(c) => Ok(c),
                Err(e) => {
                    eprintln!("cygularity: {e:#}");
                    Ok(127)
                }
            }
        }
        Cmd::Hook => {
            // stderr of a successful hook is noise for the agent; stay quiet.
            let fw = short_lived(fw, &ctx);
            let mut buf = Vec::new();
            let _ = std::io::stdin().take(MAX_HOOK_INPUT).read_to_end(&mut buf);
            if let Some(out) = cygularity::hook::handle_input(&fw, &buf) {
                println!("{out}");
            }
            Ok(0)
        }
        Cmd::Mcp { command } => {
            let rt = tokio::runtime::Runtime::new().context("starting runtime")?;
            rt.block_on(run_long_lived(
                fw.with_sink(Box::new(StderrSink)),
                &ctx,
                |fw| cygularity::mcp::run(fw, &command),
            ))
        }
        Cmd::Http { command } => {
            let rt = tokio::runtime::Runtime::new().context("starting runtime")?;
            rt.block_on(run_long_lived(
                fw.with_sink(Box::new(StderrSink)),
                &ctx,
                |fw| cygularity::http::run(fw, &command),
            ))
        }
        Cmd::Sync { quiet } => {
            let rt = tokio::runtime::Runtime::new().context("starting runtime")?;
            rt.block_on(run_sync(fw, &ctx, quiet))
        }
        Cmd::Status => {
            status(&fw, &ctx, cli.mode);
            Ok(0)
        }
        Cmd::VerifyLedger { .. } => Ok(2), // handled above
    }
}

/// `exec` / `hook`: cached policy + spooled telemetry, refreshed by a detached
/// background sync. No network on the hot path.
fn short_lived(mut fw: Firewall, ctx: &Ctx) -> Firewall {
    if let Some(cache) = &ctx.cache {
        if let Some(spool) = telemetry::spool_sink(cache) {
            fw = fw.with_sink(Box::new(spool));
        }
        sync::load_cached(&fw, cache, &ctx.keys);
        if let Some(key) = &ctx.api_key {
            sync::spawn_background_sync(cache, key, &ctx.api_url);
        }
    }
    fw
}

/// `mcp` / `http`: long-running modes with live policy sync and batched
/// telemetry in the background (when an API key is configured).
async fn run_long_lived<F, Fut>(mut fw: Firewall, ctx: &Ctx, run: F) -> Result<i32>
where
    F: FnOnce(Arc<Firewall>) -> Fut,
    Fut: std::future::Future<Output = Result<i32>>,
{
    let client = match ctx.client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[cygularity] cloud disabled: {e:#}");
            None
        }
    };
    match (client, &ctx.cache) {
        (Some(client), Some(cache)) => {
            let (sink, rx) = telemetry::channel(Some(cache));
            fw = fw.with_sink(Box::new(sink));
            sync::load_cached(&fw, cache, &ctx.keys);
            let fw = Arc::new(fw);
            let background = Background::start(
                Arc::clone(&fw),
                Arc::new(client),
                cache.clone(),
                ctx.keys.clone(),
                rx,
            );
            let code = run(fw).await;
            background.stop().await;
            code
        }
        _ => run(Arc::new(fw)).await,
    }
}

async fn run_sync(fw: Firewall, ctx: &Ctx, quiet: bool) -> Result<i32> {
    let (Some(client), Some(cache)) = (ctx.client()?, &ctx.cache) else {
        if !quiet {
            eprintln!("cygularity: no API key configured (set CYGULARITY_API_KEY or --key)");
        }
        return Ok(1);
    };
    sync::load_cached(&fw, cache, &ctx.keys);
    let result = sync::sync_once(&fw, &client, cache, &ctx.keys).await;
    let uploaded = telemetry::flush_spool(&client, cache).await;
    if quiet {
        return Ok(if result.is_ok() { 0 } else { 1 });
    }
    match result {
        Ok(SyncOutcome::Unchanged) => println!(
            "policy: up to date (version {})",
            fmt_version(fw.applied_version())
        ),
        Ok(SyncOutcome::Updated {
            version,
            rule_errors,
        }) => {
            println!("policy: updated to version {version}");
            for e in rule_errors {
                println!("  skipped invalid rule: {e}");
            }
        }
        Err(e) => {
            println!("policy: sync failed, keeping current rules: {e:#}");
        }
    }
    println!("telemetry: uploaded {uploaded} spooled events");
    Ok(0)
}

fn verify_ledger(
    path: &std::path::Path,
    from_checkpoint: bool,
    expect_head: Option<(u64, String)>,
) -> i32 {
    let opts = VerifyOptions {
        from_checkpoint,
        expect_head,
    };
    match ledger::verify_file(path, &opts) {
        Ok(r) => {
            match (&r.start, &r.head) {
                (Some((s, _)), Some((hs, hh))) => {
                    println!("ok: {} entries (seq {s}..{hs}), head {hs}:{hh}", r.entries)
                }
                _ => println!("ok: ledger is empty"),
            }
            0
        }
        Err(e) => {
            eprintln!("ledger verification failed: {e}");
            1
        }
    }
}

fn fmt_version(v: Option<u64>) -> String {
    v.map(|v| v.to_string()).unwrap_or_else(|| "none".into())
}

fn status(fw: &Firewall, ctx: &Ctx, local_mode: Option<Mode>) {
    if let Some(cache) = &ctx.cache {
        sync::load_cached(fw, cache, &ctx.keys);
    }
    let engine = fw.engine();
    let bundle = fw.applied_bundle();
    let source = match (local_mode, &bundle) {
        (Some(_), _) => "local override (--mode / CYGULARITY_MODE)",
        (None, Some(_)) => "workspace policy",
        (None, None) => "default",
    };
    println!("mode:          {:?} ({source})", engine.mode());
    match &ctx.api_key {
        Some(k) => {
            let kind = if k.starts_with("yg_live_") {
                "live"
            } else if k.starts_with("yg_test_") {
                "test"
            } else {
                "unrecognised format"
            };
            println!("api key:       configured ({kind})");
        }
        None => println!("api key:       not configured (offline, baseline rules)"),
    }
    println!("api url:       {}", ctx.api_url);
    match &bundle {
        Some(b) => println!(
            "policy:        version {} plan={} workspace={} blocking={} sidecar={}",
            b.version,
            b.plan,
            b.workspace_id,
            b.entitlements.blocking,
            b.entitlements.classifier_sidecar
        ),
        None => println!("policy:        baseline only (no verified cached policy)"),
    }
    println!("active rules:  {}", engine.rules().len());
    println!("signing keys:  {} trusted", ctx.keys.len());
    if let Some(c) = &ctx.cache {
        println!("cache:         {}", c.dir().display());
        println!("spool:         {} bytes pending upload", c.spool_len());
    }
}
