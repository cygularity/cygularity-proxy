//! Local on-disk state, per workspace:
//!
//! ```text
//! <base>/proxy_id                  random install id (no hostname/user)
//! <base>/ws-<sha256(key)[..16]>/
//!     policy.json                  last verified SignedBundle (re-verified on load)
//!     spool.jsonl                  sanitized events awaiting upload
//!     spool.lock                   held while the spool is written or claimed
//!     last_sync                    marker; mtime throttles background syncs
//!     policy_checked               marker; mtime is when a policy check last finished
//!     upload_pending               marker; an upload is about to start
//!     upload_failed                marker; mtime delays the next prompt upload
//! ```
//! `<base>` = `$CYGULARITY_CACHE_DIR`, else `$XDG_CACHE_HOME/cygularity`,
//! else `<home>/.cache/cygularity`, where `<home>` is `$HOME`, or on Windows
//! `%USERPROFILE%` (then `%HOME%`). On Unix directories are 0700 and files 0600;
//! on Windows they inherit the user profile's permissions.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use crate::bundle::SignedBundle;
use crate::sink::open_lock_private;

pub fn base_dir() -> Option<PathBuf> {
    base_dir_from(|name| std::env::var_os(name), cfg!(windows))
}

fn base_dir_from(env: impl Fn(&str) -> Option<OsString>, windows: bool) -> Option<PathBuf> {
    let var = |name: &str| env(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(d) = var("CYGULARITY_CACHE_DIR") {
        return Some(d);
    }
    if let Some(d) = var("XDG_CACHE_HOME") {
        return Some(d.join("cygularity"));
    }
    // cmd, PowerShell and desktop apps set USERPROFILE but not HOME. Git Bash
    // sets both, normally to the same folder; preferring USERPROFILE gives one
    // installation the same state whichever way it is started.
    let home = if windows {
        var("USERPROFILE").or_else(|| var("HOME"))
    } else {
        var("HOME")
    };
    home.map(|h| h.join(".cache").join("cygularity"))
}

pub(crate) fn create_private_dir(p: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p)
}

/// Atomically replace `path` with `bytes` (temp file + rename), owner-only.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        std::process::id()
    ));
    {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn younger_than(p: &Path, limit: Duration) -> bool {
    fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < limit)
}

#[derive(Debug, Clone)]
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    /// Cache for the workspace identified by `api_key` (only a hash is used).
    pub fn for_key(api_key: &str) -> Option<Self> {
        Self::in_base(&base_dir()?, api_key)
    }

    pub fn in_base(base: &Path, api_key: &str) -> Option<Self> {
        let h = hex::encode(Sha256::digest(api_key.as_bytes()));
        let dir = base.join(format!("ws-{}", &h[..16]));
        create_private_dir(&dir).ok()?;
        Some(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn policy_path(&self) -> PathBuf {
        self.dir.join("policy.json")
    }

    pub fn spool_path(&self) -> PathBuf {
        self.dir.join("spool.jsonl")
    }

    fn marker_path(&self) -> PathBuf {
        self.dir.join("last_sync")
    }

    /// The cached bundle *unverified*; callers must verify before use.
    pub fn load_bundle(&self) -> Option<SignedBundle> {
        let bytes = fs::read(self.policy_path()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn store_bundle(&self, b: &SignedBundle) -> io::Result<()> {
        let bytes = serde_json::to_vec(b).map_err(io::Error::other)?;
        write_private(&self.policy_path(), &bytes)
    }

    /// True (and the marker is touched) if no sync was attempted within `every`.
    pub fn claim_sync_slot(&self, every: Duration) -> bool {
        let p = self.marker_path();
        if younger_than(&p, every) {
            return false;
        }
        write_private(&p, b"").is_ok()
    }

    /// A policy check finished less than `within` ago. Ask before loading the
    /// cached bundle: the marker is written after the bundle, so a bundle
    /// loaded later is at least as new as the check.
    pub fn policy_checked(&self, within: Duration) -> bool {
        younger_than(&self.dir.join("policy_checked"), within)
    }

    /// Call only once the check has finished. Marking it earlier would let an
    /// action that runs at the same time go ahead with the old rules.
    pub fn set_policy_checked(&self) {
        let _ = write_private(&self.dir.join("policy_checked"), b"");
    }

    /// True if the caller should start an upload now. False while one that has
    /// not read the spool yet is on its way (it will take the caller's event
    /// too, if that was spooled first), and for a while after a failed upload.
    /// The uploader must call [`release_upload`](Self::release_upload) before
    /// it reads the spool.
    pub fn claim_upload(&self) -> bool {
        let p = self.dir.join("upload_pending");
        let create = || {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true).open(&p).is_ok()
        };
        // An old marker belongs to an uploader that never ran.
        create()
            || (!younger_than(&p, Duration::from_secs(10))
                && fs::remove_file(&p).is_ok()
                && create())
    }

    pub fn release_upload(&self) {
        let _ = fs::remove_file(self.dir.join("upload_pending"));
    }

    /// The last upload failed less than `within` ago.
    pub fn upload_failed(&self, within: Duration) -> bool {
        younger_than(&self.dir.join("upload_failed"), within)
    }

    pub fn set_upload_failed(&self, failed: bool) {
        let p = self.dir.join("upload_failed");
        if failed {
            let _ = write_private(&p, b"");
        } else {
            let _ = fs::remove_file(p);
        }
    }

    /// Run `f` while no other process writes or claims the spool. Without
    /// this, an event could be written to a batch that was already read.
    pub fn with_spool_lock<T>(&self, f: impl FnOnce() -> T) -> T {
        let lock = open_lock_private(&self.dir.join("spool.lock")).ok();
        let _held = lock.as_ref().map(|l| l.lock());
        f() // closing the file releases the lock
    }

    pub fn spool_len(&self) -> u64 {
        fs::metadata(self.spool_path())
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Claim spooled events for upload by renaming them out of the way, so new
    /// appends go to a fresh file and concurrent flushers never double-send.
    /// Also reclaims batches left behind by a crashed flusher.
    pub fn claim_spool(&self) -> Vec<PathBuf> {
        let mut claimed = Vec::new();
        let unique = || {
            let n = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{}-{n}", std::process::id())
        };
        let stale = Duration::from_secs(60);
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for e in entries.flatten() {
                let name = e.file_name();
                let name = name.to_string_lossy();
                if !(name.starts_with("spool.") && name.ends_with(".sending")) {
                    continue;
                }
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .is_some_and(|a| a > stale);
                if old {
                    let to = self.dir.join(format!("spool.{}.sending", unique()));
                    if fs::rename(e.path(), &to).is_ok() {
                        claimed.push(to);
                    }
                }
            }
        }
        let to = self.dir.join(format!("spool.{}.sending", unique()));
        if self.with_spool_lock(|| fs::rename(self.spool_path(), &to).is_ok()) {
            claimed.push(to);
        }
        claimed
    }
}

/// Stable random id for this installation (sent as `X-Cygularity-Proxy-Id`
/// so the control plane can count proxies). Contains no host or user info.
pub fn proxy_id() -> String {
    let Some(base) = base_dir() else {
        return "ephemeral".into();
    };
    let path = base.join("proxy_id");
    if let Ok(s) = fs::read_to_string(&path) {
        let s = s.trim();
        if s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            return s.to_string();
        }
    }
    let mut h = Sha256::new();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    h.update(now.as_nanos().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let stack_addr = &h as *const _ as usize;
    h.update(stack_addr.to_le_bytes());
    let id = hex::encode(&h.finalize()[..16]);
    let _ = create_private_dir(&base).and_then(|_| write_private(&path, id.as_bytes()));
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cyg-cache-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn base_dir_per_platform() {
        let dir = |vars: &[(&str, &str)], windows| {
            let vars: Vec<(String, OsString)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), OsString::from(v)))
                .collect();
            base_dir_from(
                |n| vars.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()),
                windows,
            )
        };
        let under = |h: &str| Some(Path::new(h).join(".cache").join("cygularity"));

        // Windows without HOME (cmd, PowerShell, desktop apps).
        assert_eq!(dir(&[("USERPROFILE", "up")], true), under("up"));
        assert_eq!(
            dir(&[("USERPROFILE", "up"), ("HOME", "h")], true),
            under("up")
        );
        assert_eq!(dir(&[("USERPROFILE", ""), ("HOME", "h")], true), under("h"));
        // Elsewhere only HOME counts.
        assert_eq!(
            dir(&[("USERPROFILE", "up"), ("HOME", "h")], false),
            under("h")
        );
        assert_eq!(dir(&[("USERPROFILE", "up")], false), None);
        assert_eq!(dir(&[("HOME", "")], false), None);
        // Explicit locations win on every platform.
        for windows in [true, false] {
            let home = [
                ("USERPROFILE", "up"),
                ("HOME", "h"),
                ("XDG_CACHE_HOME", "x"),
            ];
            assert_eq!(dir(&home, windows), Some(Path::new("x").join("cygularity")));
            let all = [("CYGULARITY_CACHE_DIR", "c"), ("XDG_CACHE_HOME", "x")];
            assert_eq!(dir(&all, windows), Some(PathBuf::from("c")));
        }
    }

    #[test]
    fn per_key_dirs_do_not_contain_the_key() {
        let base = tmp("keys");
        let a = Cache::in_base(&base, "yg_test_aaaaaaaa").unwrap();
        let b = Cache::in_base(&base, "yg_test_bbbbbbbb").unwrap();
        assert_ne!(a.dir(), b.dir());
        assert!(!a.dir().to_string_lossy().contains("yg_test"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(a.dir()).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bundle_roundtrip_and_sync_throttle() {
        let base = tmp("bundle");
        let c = Cache::in_base(&base, "k").unwrap();
        assert!(c.load_bundle().is_none());
        let b = SignedBundle {
            key_id: "k1".into(),
            payload: "cA==".into(),
            signature: "c2ln".into(),
        };
        c.store_bundle(&b).unwrap();
        assert_eq!(c.load_bundle(), Some(b));
        assert!(c.claim_sync_slot(Duration::from_secs(30)));
        assert!(!c.claim_sync_slot(Duration::from_secs(30)));
        assert!(c.claim_sync_slot(Duration::ZERO));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn one_upload_at_a_time() {
        let base = tmp("upload");
        let c = Cache::in_base(&base, "k").unwrap();
        assert!(c.claim_upload());
        assert!(!c.claim_upload(), "one is already on its way");
        c.release_upload();
        assert!(c.claim_upload(), "later events need another one");

        // Left behind by an uploader that never ran.
        let old = SystemTime::now() - Duration::from_secs(60);
        let f = fs::File::options()
            .write(true)
            .open(c.dir().join("upload_pending"))
            .unwrap();
        f.set_modified(old).unwrap();
        assert!(c.claim_upload());

        let within = Duration::from_secs(30);
        assert!(!c.upload_failed(within));
        c.set_upload_failed(true);
        assert!(c.upload_failed(within));
        c.set_upload_failed(false);
        assert!(!c.upload_failed(within));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn spool_claim_moves_file() {
        let base = tmp("spool");
        let c = Cache::in_base(&base, "k").unwrap();
        assert!(c.claim_spool().is_empty());
        fs::write(c.spool_path(), b"{}\n").unwrap();
        let claimed = c.claim_spool();
        assert_eq!(claimed.len(), 1);
        assert!(!c.spool_path().exists());
        assert_eq!(fs::read(&claimed[0]).unwrap(), b"{}\n");
        let _ = fs::remove_dir_all(&base);
    }
}
