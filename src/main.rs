/// `println!` that ignores a reader that has gone away (`cygularity rules | head`).
/// `println!` panics there, which would also hide the command's own exit code.
macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::write_line(format_args!($($arg)*))
    };
}

mod setup_cli;

use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use cygularity::Firewall;
use cygularity::bundle::TrustedKeys;
use cygularity::cache::{self, Cache};
use cygularity::cloud::CloudClient;
use cygularity::credentials;
use cygularity::ledger::{self, ChainedJsonlSink, VerifyOptions};
use cygularity::policy::{Effect, Mode};
use cygularity::rules::{self, RuleSource};
use cygularity::sink::StderrSink;
use cygularity::sync::{self, Background, SyncOutcome};
use cygularity::telemetry;

fn write_line(line: std::fmt::Arguments) {
    use std::io::Write;
    match writeln!(std::io::stdout(), "{line}") {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            panic!("failed printing to stdout: {e}")
        }
        _ => {}
    }
}

const AFTER_HELP: &str = "\
Examples:
  cygularity setup                                  check what Claude Code, Codex or Cursor do
  cygularity rules                                  see which rules are active
  cygularity exec -- npm test                       check a command, then run it
  cygularity --mode enforce exec -- ./deploy.sh     block, not just warn
  cygularity --rules my-rules.json rules            add your own rules (and check the file)
  cygularity mcp -- npx -y @modelcontextprotocol/server-postgres postgres://localhost/db
  cygularity http -- python agent.py                watch where a script connects

Without an API key everything runs offline on the built-in rules, in monitor
mode (flags, never blocks). See `cygularity <command> --help` for details.

Docs: https://github.com/cygularity/cygularity-proxy#readme";

const DEFAULT_API_URL: &str = "https://api.cygularity.com";

/// Max hook payload we read from stdin (fail-open beyond this).
const MAX_HOOK_INPUT: u64 = 8 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "cygularity",
    version,
    about = "Cygularity AI Action Firewall: checks what AI agents do (MCP tools, shell commands, \
             agent hooks, HTTP) against local rules before it happens",
    after_help = AFTER_HELP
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

    /// Control plane to use. Without it: the one saved with the key, otherwise
    /// https://api.cygularity.com.
    #[arg(long, env = "CYGULARITY_API_URL", global = true)]
    api_url: Option<String>,

    /// Identity recorded on events (defaults to $USER).
    #[arg(long, env = "CYGULARITY_ACTOR", global = true)]
    actor: Option<String>,

    /// Also append sanitized events to this hash-chained JSONL audit log
    /// (check it with `cygularity verify-ledger`).
    #[arg(long, env = "CYGULARITY_AUDIT_LOG", global = true)]
    audit_log: Option<PathBuf>,

    /// Add your own rules from a JSON file (same format as workspace rules).
    /// Local rules can only add checks: one reusing a built-in or workspace
    /// rule id is skipped. Check the file with `cygularity --rules FILE rules`.
    #[arg(
        long = "rules",
        env = "CYGULARITY_RULES",
        global = true,
        value_name = "FILE"
    )]
    rules_file: Option<PathBuf>,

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
    /// Add the hook to Claude Code, Codex or Cursor (or remove it).
    ///
    /// Asks which agents, where it applies and whether to block, shows the
    /// change, then edits the agent's settings file. Keeps your other settings
    /// and saves a copy of the old file. For scripts: --yes.
    Setup(setup_cli::SetupArgs),
    /// Agent hook: reads one hook payload on stdin. `setup` installs it.
    Hook {
        /// Which agent runs this hook; recorded on events.
        #[arg(long, value_enum)]
        agent: Option<cygularity::hook::Agent>,
        /// Keep the default local audit log (unless --audit-log names one).
        #[arg(long)]
        log: bool,
    },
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
        /// Used by `hook` and `exec` right after a flagged or blocked action.
        #[arg(long, hide = true)]
        soon: bool,
    },
    /// List the active rules: built-in, workspace and local.
    ///
    /// Shows what is checked right now, including changes from the synced
    /// workspace policy and rules from --rules. Reads only local state.
    /// Exit 1 if the --rules file could not be used in full.
    Rules {
        /// Print JSON (including each rule's match) instead of a table.
        #[arg(long)]
        json: bool,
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

/// An API key is set but there is nowhere to keep the policy and events.
const NO_CACHE: &str = "no usable data folder, so workspace rules and event upload are off \
     (set CYGULARITY_CACHE_DIR to a writable folder)";

struct Ctx {
    api_key: Option<String>,
    api_url: String,
    /// The key came from the file `setup` wrote.
    key_saved: bool,
    /// A key is saved but could not be read.
    key_error: Option<String>,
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
    let cli = Cli::try_parse().unwrap_or_else(|e| {
        let _ = e.print();
        // Agents take exit code 2 from a hook as "block". A bad option (say, an
        // older binary with newer settings) must not block every action.
        let is_hook = std::env::args_os().any(|a| a == "hook");
        std::process::exit(if is_hook && e.exit_code() != 0 {
            1
        } else {
            e.exit_code()
        });
    });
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
        .or_else(|| std::env::var("USERNAME").ok()) // Windows
        .unwrap_or_else(|| "unknown".into());
    let given_key = cli.api_key.clone().filter(|k| !k.trim().is_empty());
    let given_url = cli.api_url.clone().filter(|u| !u.trim().is_empty());
    if let Cmd::Setup(args) = cli.command {
        return setup_cli::run(args, given_key, given_url);
    }
    // A key that is set but empty means "stay offline", not "use the saved one".
    let (mut key_saved, mut key_error) = (false, None);
    let mut api_key = given_key;
    let mut saved_url = None;
    if cli.api_key.is_none() {
        match credentials::load() {
            Ok(Some(c)) => {
                key_saved = true;
                api_key = Some(c.api_key);
                saved_url = c.api_url;
            }
            Ok(None) => {}
            Err(e) => key_error = Some(e.to_string()),
        }
    }
    let ctx = Ctx {
        cache: api_key.as_deref().and_then(Cache::for_key),
        api_key,
        api_url: given_url
            .or(saved_url)
            .unwrap_or_else(|| DEFAULT_API_URL.into()),
        key_saved,
        key_error,
        keys: TrustedKeys::load(),
    };

    let mut fw = Firewall::new(cli.mode, actor).with_salt(cli.workspace_salt.clone());
    let listing = matches!(cli.command, Cmd::Rules { .. });
    // `rules` reports problems itself; other commands warn and carry on (fail-safe).
    let mut rules_file_error = None;
    if let Some(p) = &cli.rules_file {
        match rules::load_local(p) {
            Ok(specs) => {
                fw = fw.with_local_rules(specs);
                if !listing {
                    for e in fw.local_rule_errors() {
                        eprintln!("[cygularity] warning: {}: skipped {e}", p.display());
                    }
                }
            }
            Err(e) => {
                if !listing {
                    eprintln!(
                        "[cygularity] warning: local rules {} not loaded, using the other rules: {e}",
                        p.display()
                    );
                }
                rules_file_error = Some(e);
            }
        }
    }
    let default_log = match (&cli.audit_log, &cli.command) {
        (None, Cmd::Hook { log: true, .. }) => credentials::default_audit_log(),
        _ => None,
    };
    if let Some(p) = cli.audit_log.as_ref().or(default_log.as_ref()) {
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
        Cmd::Setup(_) => Ok(2), // handled above
        Cmd::Hook { .. } if std::io::stdin().is_terminal() => {
            eprintln!(
                "cygularity hook is run by your AI agent, which sends it each action to check.\n\
                 There is nothing to do here. To add it to an agent: cygularity setup\n\
                 To see where it is installed: cygularity status"
            );
            Ok(1)
        }
        Cmd::Hook { agent, .. } => {
            // stderr of a successful hook is noise for the agent; stay quiet
            // unless the action could not be checked.
            let fw = short_lived(fw, &ctx);
            let mut buf = Vec::new();
            let _ = std::io::stdin().take(MAX_HOOK_INPUT).read_to_end(&mut buf);
            let reply = cygularity::hook::handle_input(&fw, agent, &buf);
            if let Some(w) = reply.warning {
                eprintln!("{w}");
            }
            if let Some(out) = reply.stdout {
                println!("{out}");
            }
            Ok(reply.code)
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
        Cmd::Sync { quiet, soon } => {
            let rt = tokio::runtime::Runtime::new().context("starting runtime")?;
            rt.block_on(run_sync(fw, &ctx, quiet, soon))
        }
        Cmd::Rules { json } => Ok(list_rules(
            &fw,
            &ctx,
            cli.rules_file.as_deref(),
            rules_file_error,
            json,
        )),
        Cmd::Status => {
            status(&fw, &ctx, cli.mode, cli.rules_file.as_deref());
            setup_cli::print_status();
            Ok(0)
        }
        Cmd::VerifyLedger { .. } => Ok(2), // handled above
    }
}

/// `exec` / `hook`: cached policy + spooled telemetry, uploaded by a detached
/// background sync. The network is used here only if the policy was not checked
/// in the last 30s, and then only briefly (see [`sync::load_fresh`]).
fn short_lived(mut fw: Firewall, ctx: &Ctx) -> Firewall {
    if let Some(cache) = &ctx.cache {
        fw = fw.with_sink(Box::new(telemetry::spool_sink(cache)));
        if let Some(key) = &ctx.api_key {
            fw = fw.with_sink(Box::new(sync::BackgroundSync {
                cache: cache.clone(),
                api_key: key.clone(),
                api_url: ctx.api_url.clone(),
            }));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        match (ctx.client(), rt) {
            (Ok(Some(client)), Ok(rt)) => {
                rt.block_on(sync::load_fresh(&fw, &client, cache, &ctx.keys));
                // Dropping it would wait for a DNS lookup that is still running.
                rt.shutdown_background();
            }
            _ => {
                sync::load_cached(&fw, cache, &ctx.keys);
            }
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
    if client.is_some() && ctx.cache.is_none() {
        eprintln!("[cygularity] warning: {NO_CACHE}");
    }
    match (client, &ctx.cache) {
        (Some(client), Some(cache)) => {
            let (sink, rx) = telemetry::channel(Some(cache));
            fw = fw.with_sink(Box::new(sink));
            sync::load_fresh(&fw, &client, cache, &ctx.keys).await;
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

async fn run_sync(fw: Firewall, ctx: &Ctx, quiet: bool, soon: bool) -> Result<i32> {
    let (Some(client), Some(cache)) = (ctx.client()?, &ctx.cache) else {
        if !quiet {
            if ctx.api_key.is_some() {
                eprintln!("cygularity: {NO_CACHE}");
            } else {
                eprintln!("cygularity: no API key configured (set CYGULARITY_API_KEY or --key)");
            }
        }
        return Ok(1);
    };
    sync::load_cached(&fw, cache, &ctx.keys);
    if soon {
        sync::upload_soon(&fw, &client, cache, &ctx.keys).await;
        return Ok(0);
    }
    let result = sync::sync_once(&fw, &client, cache, &ctx.keys).await;
    let uploaded = telemetry::flush_spool(&client, cache).await;
    if quiet {
        return Ok(if result.is_ok() { 0 } else { 1 });
    }
    match result {
        Ok(SyncOutcome::Unchanged) => outln!(
            "policy: up to date (version {})",
            fmt_version(fw.applied_version())
        ),
        Ok(SyncOutcome::Updated {
            version,
            rule_errors,
        }) => {
            outln!("policy: updated to version {version}");
            for e in rule_errors {
                outln!("  skipped invalid rule: {e}");
            }
        }
        Err(e) => {
            outln!("policy: sync failed, keeping current rules: {e:#}");
        }
    }
    outln!("telemetry: uploaded {uploaded} spooled events");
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
                    outln!("ok: {} entries (seq {s}..{hs}), head {hs}:{hh}", r.entries)
                }
                _ => outln!("ok: ledger is empty"),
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

fn effect_name(e: Effect) -> &'static str {
    match e {
        Effect::Alert => "alert",
        Effect::Block => "block",
    }
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Monitor => "monitor",
        Mode::Enforce => "enforce",
    }
}

/// `cygularity rules`: what the engine checks right now.
fn list_rules(
    fw: &Firewall,
    ctx: &Ctx,
    rules_file: Option<&std::path::Path>,
    file_error: Option<String>,
    json: bool,
) -> i32 {
    if let Some(cache) = &ctx.cache {
        sync::load_cached(fw, cache, &ctx.keys);
    }
    let engine = fw.engine();
    let mode = engine.mode();
    let mut problems: Vec<String> = file_error.into_iter().collect();
    problems.extend(fw.local_rule_errors());
    let disabled = fw
        .applied_bundle()
        .map(|b| {
            b.rules
                .iter()
                .filter(|r| !r.enabled && rules::baseline().iter().any(|base| base.id == r.id))
                .count()
        })
        .unwrap_or(0);

    if json {
        let rules: Vec<serde_json::Value> = engine
            .rules()
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "effect": effect_name(r.effect),
                    "source": r.source,
                    "description": r.description,
                    "match": r.match_spec,
                })
            })
            .collect();
        let out = serde_json::json!({
            "mode": mode_name(mode),
            "rules": rules,
            "builtin_disabled_by_workspace": disabled,
            "local_rules_file": rules_file.map(|p| p.display().to_string()),
            "local_rule_problems": problems,
        });
        outln!("{out:#}");
        return i32::from(!problems.is_empty());
    }

    let id_w = engine
        .rules()
        .iter()
        .map(|r| r.id.len())
        .max()
        .unwrap_or(4)
        .max(4);
    outln!(
        "{:<id_w$}  {:<6} {:<10} DESCRIPTION",
        "RULE",
        "EFFECT",
        "SOURCE"
    );
    for r in engine.rules() {
        outln!(
            "{:<id_w$}  {:<6} {:<10} {}",
            r.id,
            effect_name(r.effect),
            r.source.as_str(),
            r.description
        );
    }
    let count = |s: RuleSource| engine.rules().iter().filter(|r| r.source == s).count();
    outln!("");
    outln!(
        "{} active: {} built-in, {} workspace, {} local",
        engine.rules().len(),
        count(RuleSource::Builtin),
        count(RuleSource::Workspace),
        count(RuleSource::Local)
    );
    if disabled > 0 {
        outln!("{disabled} built-in rule(s) switched off by the workspace policy");
    }
    match mode {
        Mode::Monitor => outln!(
            "mode: monitor (block rules only flag; nothing is blocked. Use --mode enforce to block)"
        ),
        Mode::Enforce => outln!("mode: enforce (block rules block; alert rules only flag)"),
    }
    if let Some(p) = rules_file {
        if problems.is_empty() {
            outln!("local rules file: {} (ok)", p.display());
        } else {
            outln!("local rules file: {} has problems:", p.display());
            for e in &problems {
                outln!("  - {e}");
            }
        }
    } else {
        outln!("add your own: cygularity --rules my-rules.json ... (see --help)");
    }
    i32::from(!problems.is_empty())
}

fn status(
    fw: &Firewall,
    ctx: &Ctx,
    local_mode: Option<Mode>,
    rules_file: Option<&std::path::Path>,
) {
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
    outln!("mode:          {:?} ({source})", engine.mode());
    match &ctx.api_key {
        Some(k) => {
            let kind = if k.starts_with("yg_live_") {
                "live"
            } else if k.starts_with("yg_test_") {
                "test"
            } else {
                "unrecognised format"
            };
            let from = if ctx.key_saved {
                ", saved by setup"
            } else {
                ""
            };
            outln!("api key:       configured ({kind}{from})");
        }
        None => outln!("api key:       not configured (offline, baseline rules)"),
    }
    if let Some(e) = &ctx.key_error {
        outln!("warning:       the saved API key could not be read ({e}); run `cygularity setup`");
    }
    outln!("api url:       {}", ctx.api_url);
    match &bundle {
        Some(b) => outln!(
            "policy:        version {} plan={} workspace={} blocking={} sidecar={}",
            b.version,
            b.plan,
            b.workspace_id,
            b.entitlements.blocking,
            b.entitlements.classifier_sidecar
        ),
        None => outln!("policy:        baseline only (no verified cached policy)"),
    }
    if ctx.api_key.is_some() && ctx.cache.is_none() {
        outln!("warning:       {NO_CACHE}");
    }
    outln!(
        "active rules:  {} (list them with `cygularity rules`)",
        engine.rules().len()
    );
    if let Some(p) = rules_file {
        let local = engine
            .rules()
            .iter()
            .filter(|r| r.source == RuleSource::Local)
            .count();
        let skipped = fw.local_rule_errors().len();
        outln!(
            "local rules:   {local} from {}{}",
            p.display(),
            if skipped > 0 {
                format!(" ({skipped} skipped, see `cygularity rules`)")
            } else {
                String::new()
            }
        );
    }
    outln!("signing keys:  {} trusted", ctx.keys.len());
    if let Some(c) = &ctx.cache {
        outln!("cache:         {}", c.dir().display());
        outln!("spool:         {} bytes pending upload", c.spool_len());
    }
}
