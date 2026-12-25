//! Terminal side of `cygularity setup`: questions, plan, confirmation.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use cygularity::cloud::CloudClient;
use cygularity::credentials::{self, Credentials};
use cygularity::hook::Agent;
use cygularity::setup::{self, Homes, Scope};

#[derive(clap::Args)]
pub struct SetupArgs {
    /// Agents to set up. Default: ask, or with --yes every agent found here.
    #[arg(value_enum)]
    agents: Vec<Agent>,
    /// Where the hook applies.
    #[arg(long, value_enum)]
    scope: Option<Scope>,
    /// Block risky actions on this machine, whatever the dashboard says.
    #[arg(long, conflicts_with = "monitor")]
    enforce: bool,
    /// Only record them, unless the dashboard turns blocking on (default).
    #[arg(long)]
    monitor: bool,
    /// Do not keep a local audit log.
    #[arg(long)]
    no_log: bool,
    /// Save the API key (from --key or CYGULARITY_API_KEY) for apps that do not
    /// see your shell variables.
    #[arg(long, conflicts_with = "no_save_key")]
    save_key: bool,
    /// Do not save or ask for an API key.
    #[arg(long)]
    no_save_key: bool,
    /// Remove the hook instead (all scopes, unless --scope is given).
    #[arg(long)]
    remove: bool,
    /// Delete the saved API key.
    #[arg(long)]
    forget_key: bool,
    /// Do not ask; accept the defaults.
    #[arg(long, short)]
    yes: bool,
    /// Show what would change and stop.
    #[arg(long)]
    dry_run: bool,
}

struct Change {
    agent: Agent,
    path: PathBuf,
    text: String,
    /// The hook command before and after.
    from: Option<String>,
    to: Option<String>,
    exists: bool,
}

/// `given_key` and `given_url`: from options or the environment.
pub fn run(a: SetupArgs, given_key: Option<String>, given_url: Option<String>) -> Result<i32> {
    let ask = !a.yes && std::io::stdin().is_terminal();
    if !ask && !a.yes && !a.dry_run {
        bail!("no terminal to ask questions on: add --yes to apply, or --dry-run to look first");
    }
    let homes = Homes::from_env().context("no home folder found (HOME is not set)")?;
    let project = std::env::current_dir().context("reading the current folder")?;

    if a.forget_key {
        if a.dry_run {
            println!("Would delete the saved API key.");
        } else if credentials::delete().context("deleting the saved key")? {
            println!("Deleted the saved API key.");
        } else {
            println!("No saved API key.");
        }
        if !a.remove {
            return Ok(0);
        }
    }

    if !a.remove {
        check_installed_binary()?;
    }

    let agents = if !a.agents.is_empty() {
        a.agents.clone()
    } else if a.remove {
        Agent::ALL.to_vec()
    } else {
        choose_agents(&homes, ask)?
    };
    if agents.is_empty() {
        println!("Nothing selected.");
        return Ok(0);
    }

    let scope = match a.scope {
        Some(s) => Some(s),
        None if a.remove => None, // everywhere
        None if ask => Some(ask_scope()?),
        None => Some(Scope::User),
    };
    let enforce = a.enforce || (!a.remove && !a.monitor && ask && ask_enforce()?);

    let mut changes = Vec::new();
    let mut failed = false;
    for &agent in &agents {
        let paths = match scope {
            Some(s) => vec![homes.settings_path(agent, s, &project)],
            None => homes.all_paths(agent, &project),
        };
        let command = (!a.remove).then(|| setup::hook_command(agent, enforce, !a.no_log));
        for path in paths {
            let existing = match std::fs::read_to_string(&path) {
                Ok(t) => Some(t),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    eprintln!("{}: cannot read {}: {e}", agent.name(), path.display());
                    failed = true;
                    continue;
                }
            };
            match setup::edit(agent, existing.as_deref(), command.as_deref()) {
                Ok(Some(text)) => changes.push(Change {
                    agent,
                    from: existing.as_deref().and_then(|t| setup::find_hook(agent, t)),
                    to: command.clone(),
                    exists: existing.is_some(),
                    path,
                    text,
                }),
                Ok(None) if a.remove => {}
                Ok(None) => println!("{}: already set up in {}", agent.name(), path.display()),
                Err(e) => {
                    eprintln!(
                        "{}: {} was left alone because {e}. Fix the file, then run setup again.",
                        agent.name(),
                        path.display()
                    );
                    failed = true;
                }
            }
        }
    }

    let new_key = if a.remove || a.no_save_key {
        None
    } else {
        key_to_save(&a, given_key, given_url, ask)?
    };

    if changes.is_empty() && new_key.is_none() {
        if a.remove && !failed {
            println!("No Cygularity hook found.");
        }
        return Ok(i32::from(failed));
    }

    println!("\nPlanned changes:");
    for c in &changes {
        let what = if c.exists { "edit" } else { "create" };
        println!("  {} {}", what, c.path.display());
        if let Some(f) = &c.from {
            println!("    - {f}");
        }
        if let Some(t) = &c.to {
            println!("    + {t}");
        }
    }
    if let Some(k) = &new_key
        && let Some(p) = credentials::path()
    {
        println!(
            "  save the API key for {} in {} (only your account can read it)",
            server(k),
            p.display()
        );
    }
    if a.dry_run {
        println!("\nDry run: nothing was changed.");
        return Ok(i32::from(failed));
    }
    if ask && !confirm("\nApply?", true)? {
        println!("Nothing was changed.");
        return Ok(1);
    }

    for c in &changes {
        match setup::apply(c.agent, &c.path, &c.text) {
            Ok(backup) => {
                println!("{}: done", c.agent.name());
                if let Some(b) = backup {
                    println!("  previous version: {}", b.display());
                }
            }
            Err(e) => {
                eprintln!(
                    "{}: could not write {}: {e}",
                    c.agent.name(),
                    c.path.display()
                );
                failed = true;
            }
        }
    }
    if let Some(k) = new_key {
        match credentials::save(&k) {
            Ok(_) => println!("API key saved"),
            Err(e) => {
                eprintln!("could not save the API key: {e}");
                failed = true;
            }
        }
    }
    if !a.remove && !changes.is_empty() {
        next_steps(&a, &changes, scope, enforce);
    }
    Ok(i32::from(failed))
}

/// The hook runs `cygularity` by name, later, from the agent. It must be
/// installed, and be this version: an older one rejects the options we write
/// with exit code 2, which agents take as "block", for every single action.
fn check_installed_binary() -> Result<()> {
    let Some(bin) = setup::installed_binary() else {
        bail!(
            "`cygularity` is not installed on your PATH, so agents could not run the hook.\n\
             Install it first, then run setup again:\n  \
             npm install -g @cygularity/proxy\n  \
             or: brew install cygularity/tap/cygularity"
        );
    };
    let out = std::process::Command::new(&bin)
        .arg("--version")
        .output()
        .with_context(|| format!("running {}", bin.display()))?;
    let found = String::from_utf8_lossy(&out.stdout);
    let found = found.trim().trim_start_matches("cygularity ");
    if found != env!("CARGO_PKG_VERSION") {
        bail!(
            "agents would run {} (version {}), but this is version {}.\n\
             Update or remove the other one, then run setup again.",
            bin.display(),
            if found.is_empty() { "unknown" } else { found },
            env!("CARGO_PKG_VERSION"),
        );
    }
    Ok(())
}

fn prompt(question: &str) -> Result<String> {
    print!("{question} ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s)? == 0 {
        bail!("cancelled");
    }
    Ok(s.trim().to_string())
}

fn confirm(question: &str, default: bool) -> Result<bool> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    loop {
        match prompt(&format!("{question} {hint}"))?
            .to_lowercase()
            .as_str()
        {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => println!("Please answer y or n."),
        }
    }
}

/// Numbered choice; Enter picks the first.
fn choose(question: &str, options: &[&str]) -> Result<usize> {
    println!("\n{question}");
    for (i, o) in options.iter().enumerate() {
        println!("  {}) {o}", i + 1);
    }
    loop {
        let s = prompt("Choice [1]:")?;
        if s.is_empty() {
            return Ok(0);
        }
        match s.parse::<usize>() {
            Ok(n) if (1..=options.len()).contains(&n) => return Ok(n - 1),
            _ => println!("Please enter a number from 1 to {}.", options.len()),
        }
    }
}

fn choose_agents(homes: &Homes, ask: bool) -> Result<Vec<Agent>> {
    let found: Vec<Agent> = Agent::ALL
        .into_iter()
        .filter(|a| homes.installed(*a))
        .collect();
    if !ask {
        if found.is_empty() {
            bail!("no supported agent found; name one, e.g. `cygularity setup claude-code --yes`");
        }
        return Ok(found);
    }
    println!("Which agents should Cygularity check?");
    let mut out = Vec::new();
    for a in Agent::ALL {
        let is_found = found.contains(&a);
        let note = if is_found {
            ""
        } else {
            " (not found on this machine)"
        };
        if confirm(&format!("  {}{note}?", a.name()), is_found)? {
            out.push(a);
        }
    }
    Ok(out)
}

fn ask_scope() -> Result<Scope> {
    let i = choose(
        "Where should it apply?",
        &[
            "All my projects",
            "This folder, just me (Codex and Cursor have no personal file: theirs may be committed)",
            "This folder, for my team (commit the file; everyone needs this version or later)",
        ],
    )?;
    Ok([Scope::User, Scope::Project, Scope::Team][i])
}

fn ask_enforce() -> Result<bool> {
    Ok(choose(
        "What should happen to risky actions?",
        &[
            "Record them only (your dashboard can turn blocking on)",
            "Block them on this machine",
        ],
    )? == 1)
}

/// What to write to the credentials file, if anything. A saved key keeps its
/// control plane unless another one is given.
fn key_to_save(
    a: &SetupArgs,
    given: Option<String>,
    given_url: Option<String>,
    ask: bool,
) -> Result<Option<Credentials>> {
    let saved = credentials::load().ok().flatten();
    let creds = |api_key: String| Credentials {
        api_url: match &given_url {
            Some(u) => Some(u.clone()).filter(|u| u != crate::DEFAULT_API_URL),
            None => saved
                .as_ref()
                .filter(|s| s.api_key == api_key)
                .and_then(|s| s.api_url.clone()),
        },
        api_key,
    };
    if let Some(k) = given {
        let c = creds(k);
        if saved.as_ref() == Some(&c) {
            return Ok(None);
        }
        let save = a.save_key
            || (ask
                && confirm(
                    "\nSave your API key, so apps that don't see shell variables can connect?",
                    true,
                )?);
        if save {
            check_key(&c.api_key)?;
            check_url(&c)?;
        }
        return Ok(save.then_some(c));
    }
    if let Some(s) = &saved {
        let c = creds(s.api_key.clone());
        if c == *s {
            return Ok(None);
        }
        let save = a.save_key
            || (ask
                && confirm(
                    &format!(
                        "\nYour saved API key is used with {}. Use it with {} instead?",
                        server(s),
                        server(&c)
                    ),
                    true,
                )?);
        if save {
            check_url(&c)?;
        }
        return Ok(save.then_some(c));
    }
    if a.save_key {
        bail!("--save-key needs a key: pass --key or set CYGULARITY_API_KEY");
    }
    if !ask {
        return Ok(None);
    }
    println!(
        "\nTo see events in your dashboard, paste its API key. Without one, everything stays local."
    );
    loop {
        let k = prompt("API key (Enter to skip):")?;
        if k.is_empty() {
            return Ok(None);
        }
        match check_key(&k) {
            Ok(()) => {
                let c = creds(k);
                check_url(&c)?;
                return Ok(Some(c));
            }
            Err(e) => println!("{e}"),
        }
    }
}

fn server(c: &Credentials) -> &str {
    c.api_url.as_deref().unwrap_or(crate::DEFAULT_API_URL)
}

/// Refuse to save an address the proxy would not send the key to.
fn check_url(c: &Credentials) -> Result<()> {
    CloudClient::new(server(c), &c.api_key, "setup").map(|_| ())
}

fn check_key(k: &str) -> Result<()> {
    let body = k
        .strip_prefix("yg_live_")
        .or_else(|| k.strip_prefix("yg_test_"));
    match body {
        Some(b)
            if !b.is_empty()
                && b.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') =>
        {
            Ok(())
        }
        _ => bail!("that does not look like a Cygularity API key (yg_live_... or yg_test_...)"),
    }
}

fn next_steps(a: &SetupArgs, changes: &[Change], scope: Option<Scope>, enforce: bool) {
    println!("\nNext:");
    println!("  1. Start a new session in your agent; running ones keep the old settings.");
    println!("  2. Test it. Ask the agent:");
    println!("       Use your shell tool to run: date; echo \"DROP TABLE users;\"");
    if enforce {
        println!(
            "     It is harmless, and rule sql.drop should block it. If you see the date, it was\n     \
             not blocked. If you see only the text, the agent did not run it: ask again."
        );
    } else {
        println!(
            "     It is harmless, and should run and be recorded as flagged by rule sql.drop.\n     \
             If you do not see the date, the agent did not run it: ask again."
        );
    }
    if !a.no_log
        && let Some(p) = credentials::config_dir()
    {
        println!("     Local log: {}", p.join("audit.jsonl").display());
    }
    println!("  3. `cygularity status` shows which agents have the hook here.");
    if changes.iter().any(|c| c.agent == Agent::Codex) {
        println!(
            "\nCODEX IS NOT PROTECTED YET. It skips this hook until you trust it: open Codex in a\n\
             terminal and, at \"Hooks need review\" (or with /hooks), trust the cygularity hook.\n\
             Codex asks again whenever the hook changes, and skips it until you answer.\n\
             If you use Codex in VS Code or another editor, then reload its window and start a\n\
             new chat: until then it can keep running without the hook."
        );
    }
    if scope == Some(Scope::Team) {
        println!(
            "\nBefore you commit: teammates need cygularity {} or later. An older version\n\
             would make their agents block every action.",
            env!("CARGO_PKG_VERSION")
        );
    }
}

/// The "agents" part of `cygularity status`.
pub fn print_status() {
    let (Some(homes), Ok(project)) = (Homes::from_env(), std::env::current_dir()) else {
        return;
    };
    println!("\nagent hooks in {}:", project.display());
    for agent in Agent::ALL {
        let hooks: Vec<(PathBuf, String)> = homes
            .all_paths(agent, &project)
            .into_iter()
            .filter_map(|p| {
                let text = std::fs::read_to_string(&p).ok()?;
                setup::find_hook(agent, &text).map(|c| (p, c))
            })
            .collect();
        if hooks.is_empty() {
            println!(
                "  {:<12} no hook (add one with `cygularity setup {}`)",
                agent.name(),
                agent.slug()
            );
        }
        for (p, c) in &hooks {
            let mode = if c.contains("--mode enforce") {
                "enforce, set in the hook"
            } else if c.contains("--mode monitor") {
                "monitor, set in the hook"
            } else {
                "mode as above"
            };
            println!("  {:<12} {} ({mode})", agent.name(), p.display());
        }
        if agent == Agent::Codex && !hooks.is_empty() {
            println!("  {:<12} runs only if trusted: check /hooks in Codex", "");
        }
        if hooks.len() > 1 {
            println!(
                "  {:<12} warning: more than one hook, so actions are recorded more than once",
                ""
            );
        }
    }
}
