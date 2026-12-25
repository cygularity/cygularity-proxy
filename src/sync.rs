//! Policy sync: fetch → verify signature → anti-rollback → cache → apply.
//!
//! Fail-safe throughout: any network, auth, signature or parse failure keeps
//! the currently applied rules (cached bundle or baseline) and never blocks
//! the developer.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::Firewall;
use crate::bundle::TrustedKeys;
use crate::cache::Cache;
use crate::cloud::{CloudClient, PolicyResponse};
use crate::event::SanitizedEvent;
use crate::telemetry;

pub const SYNC_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    Unchanged,
    Updated {
        version: u64,
        rule_errors: Vec<String>,
    },
}

/// Apply the cached bundle at startup if it still verifies. No network.
pub fn load_cached(fw: &Firewall, cache: &Cache, keys: &TrustedKeys) -> Option<u64> {
    let signed = cache.load_bundle()?;
    match keys.verify(&signed) {
        Ok(b) => {
            let v = b.version;
            for e in fw.apply_bundle(b) {
                eprintln!("[cygularity] warning: skipped invalid rule ({e})");
            }
            Some(v)
        }
        Err(e) => {
            eprintln!("[cygularity] warning: ignoring cached policy: {e}");
            None
        }
    }
}

pub async fn sync_once(
    fw: &Firewall,
    client: &CloudClient,
    cache: &Cache,
    keys: &TrustedKeys,
) -> Result<SyncOutcome> {
    let current = fw.applied_version();
    let signed = match client.fetch_policy(current).await? {
        PolicyResponse::NotModified => return Ok(SyncOutcome::Unchanged),
        PolicyResponse::Bundle(b) => b,
    };
    if keys.is_empty() {
        bail!("no trusted policy signing key configured; keeping current rules");
    }
    let bundle = keys.verify(&signed)?;
    if let Some(cur) = current {
        if bundle.version < cur {
            bail!(
                "rejected policy version {} older than applied {cur} (rollback)",
                bundle.version
            );
        }
        if bundle.version == cur {
            return Ok(SyncOutcome::Unchanged);
        }
    }
    let version = bundle.version;
    if let Err(e) = cache.store_bundle(&signed) {
        eprintln!("[cygularity] warning: could not cache policy: {e}");
    }
    let rule_errors = fw.apply_bundle(bundle);
    Ok(SyncOutcome::Updated {
        version,
        rule_errors,
    })
}

/// Long-running background work for the MCP proxy: policy sync every 30s
/// (spool flush on the same tick) plus the telemetry batcher.
pub struct Background {
    stop: Vec<oneshot::Sender<()>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Background {
    pub fn start(
        fw: Arc<Firewall>,
        client: Arc<CloudClient>,
        cache: Cache,
        keys: TrustedKeys,
        events: mpsc::Receiver<SanitizedEvent>,
    ) -> Self {
        let (stop_sync, mut stop_sync_rx) = oneshot::channel();
        let (stop_tel, stop_tel_rx) = oneshot::channel();

        let tel = tokio::spawn(telemetry::run_batcher(
            events,
            Arc::clone(&client),
            Some(cache.clone()),
            stop_tel_rx,
        ));

        let sync = tokio::spawn(async move {
            let mut tick = tokio::time::interval(SYNC_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_err: Option<String> = None;
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = &mut stop_sync_rx => break,
                }
                match sync_once(&fw, &client, &cache, &keys).await {
                    Ok(SyncOutcome::Updated {
                        version,
                        rule_errors,
                    }) => {
                        last_err = None;
                        eprintln!("[cygularity] applied policy version {version}");
                        for e in rule_errors {
                            eprintln!("[cygularity] warning: skipped invalid rule ({e})");
                        }
                    }
                    Ok(SyncOutcome::Unchanged) => last_err = None,
                    Err(e) => {
                        // Log each distinct failure once, not every 30s.
                        let msg = format!("{e:#}");
                        if last_err.as_deref() != Some(msg.as_str()) {
                            eprintln!(
                                "[cygularity] policy sync unavailable, using current rules: {msg}"
                            );
                            last_err = Some(msg);
                        }
                    }
                }
                telemetry::flush_spool(&client, &cache).await;
            }
        });
        Self {
            stop: vec![stop_sync, stop_tel],
            tasks: vec![sync, tel],
        }
    }

    /// Stop both tasks, giving telemetry a brief chance to upload or spool.
    pub async fn stop(self) {
        for s in self.stop {
            let _ = s.send(());
        }
        for t in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), t).await;
        }
    }
}

/// Windows children inherit every inheritable handle, including the stdout pipe
/// an agent gave us: it would then wait for the background sync, not just for
/// `hook`. Also keep the sync from opening a console window or getting Ctrl+C.
#[cfg(windows)]
fn detach_on_windows(cmd: &mut std::process::Command) {
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};

    for h in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        // SAFETY: only changes a flag on our own std handles; a null or invalid
        // handle makes the call fail, which is harmless. `exec` still passes its
        // stdio on: std duplicates inherited handles as inheritable.
        unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) };
    }
    cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
}

/// For short-lived commands (`exec`, `hook`): if no sync ran in the last 30s,
/// spawn a detached `cygularity sync --quiet` so policy refresh and telemetry
/// upload never add latency. The API key travels via environment, not argv
/// (argv is visible to other local users via `ps`).
pub fn spawn_background_sync(cache: &Cache, api_key: &str, api_url: &str) {
    if !cache.claim_sync_slot(SYNC_INTERVAL) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    #[cfg(windows)]
    detach_on_windows(&mut cmd);
    let _ = cmd
        .args(["sync", "--quiet"])
        .env("CYGULARITY_API_KEY", api_key)
        .env("CYGULARITY_API_URL", api_url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}
