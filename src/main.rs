use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use cygularity::Firewall;
use cygularity::audit::Auditor;
use cygularity::policy::{Mode, PolicyEngine};

/// Max hook payload we read from stdin (fail-open beyond this).
const MAX_HOOK_INPUT: u64 = 8 * 1024 * 1024;

#[derive(Parser)]
#[command(name = "cygularity", version, about = "Cygularity AI Action Firewall: local proxy for MCP and CLI agent actions")]
struct Cli {
    /// monitor (default) flags only; enforce blocks matching actions.
    #[arg(long, env = "CYGULARITY_MODE", global = true, value_enum, default_value_t = Mode::Monitor)]
    mode: Mode,

    /// Workspace API key (yg_live_... / yg_test_...). Optional: without it the
    /// proxy runs fully offline on built-in rules.
    #[arg(long = "key", env = "CYGULARITY_API_KEY", global = true, hide_env_values = true)]
    api_key: Option<String>,

    #[arg(long, env = "CYGULARITY_API_URL", global = true, default_value = "https://api.cygularity.com")]
    api_url: String,

    /// Identity recorded on events (defaults to $USER).
    #[arg(long, env = "CYGULARITY_ACTOR", global = true)]
    actor: Option<String>,

    /// Append sanitized events as JSON lines to this file.
    #[arg(long, env = "CYGULARITY_AUDIT_LOG", global = true)]
    audit_log: Option<PathBuf>,

    /// Workspace salt for target hashes (normally delivered by policy sync).
    #[arg(long, env = "CYGULARITY_WORKSPACE_SALT", global = true, hide_env_values = true)]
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
}

fn main() {
    let cli = Cli::parse();
    let actor = cli
        .actor
        .clone()
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "unknown".into());
    // Cloud sync/telemetry land in the next milestone; until then the proxy is
    // fully local. api_key/api_url are accepted now so configs stay stable.
    let _cloud = (&cli.api_key, &cli.api_url);

    let fw = Firewall {
        engine: PolicyEngine::baseline(cli.mode),
        auditor: Auditor::new(
            cli.workspace_salt.clone().unwrap_or_else(|| "local".into()),
            cli.mode,
            cli.audit_log.as_deref(),
            // In hook mode stderr is shown to the agent on failure only; keep it quiet.
            !matches!(cli.command, Cmd::Hook),
        ),
        actor,
    };

    let code = match cli.command {
        Cmd::Exec { command } => match cygularity::exec::run(&fw, &command) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cygularity: {e:#}");
                127
            }
        },
        Cmd::Mcp { command } => {
            let rt = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("cygularity: failed to start runtime: {e}");
                    std::process::exit(1);
                }
            };
            match rt.block_on(cygularity::mcp::run(Arc::new(fw), &command)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("cygularity: {e:#}");
                    1
                }
            }
        }
        Cmd::Hook => {
            let mut buf = Vec::new();
            let _ = std::io::stdin().take(MAX_HOOK_INPUT).read_to_end(&mut buf);
            if let Some(out) = cygularity::hook::handle_input(&fw, &buf) {
                println!("{out}");
            }
            0
        }
    };
    // Exit immediately: a blocking stdin reader thread (MCP mode) must not keep us alive.
    std::process::exit(code);
}
