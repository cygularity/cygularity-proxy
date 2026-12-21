//! `cygularity exec -- <cmd...>`: evaluate a shell command, then run it with
//! inherited stdio (or refuse it in enforce mode).

use anyhow::{Context, Result};

use crate::Firewall;
use crate::adapter;
use crate::event::Verdict;

/// Exit code used when a command is blocked by policy ("cannot execute").
pub const BLOCKED_EXIT: i32 = 126;

pub fn run(fw: &Firewall, argv: &[String]) -> Result<i32> {
    let (prog, args) = argv.split_first().context("missing command")?;
    let ev = adapter::exec_argv(&fw.actor, argv);
    let d = fw.check(&ev);
    if d.verdict == Verdict::Block {
        eprintln!(
            "cygularity: blocked `{}` by rule {} ({}). Running in enforce mode.",
            ev.summary,
            d.matched_rule.as_deref().unwrap_or("-"),
            d.rule_description.as_deref().unwrap_or("policy violation"),
        );
        return Ok(BLOCKED_EXIT);
    }
    let status = std::process::Command::new(prog)
        .args(args)
        .status()
        .with_context(|| format!("failed to run `{prog}`"))?;
    Ok(crate::mcp::exit_code(status))
}
