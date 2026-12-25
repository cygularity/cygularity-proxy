//! The API key saved by `cygularity setup`, for agents that do not pass on
//! shell variables (apps opened from the Dock or Start menu).
//!
//! Optional: `--key` and `CYGULARITY_API_KEY` always win. Lives in
//! `<config dir>/credentials`: owner-only (0600) on Unix; on Windows encrypted
//! with DPAPI, so only the same Windows account can read it. Either way, a
//! program running as this user can read it. Never written to agent settings,
//! which may be committed to git.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::cache::{create_private_dir, write_private};

/// Credentials, default audit log and settings backups:
/// `$CYGULARITY_CONFIG_DIR`, else `$XDG_CONFIG_HOME/cygularity`, else
/// `~/.config/cygularity`, or `%LOCALAPPDATA%\Cygularity` on Windows.
pub fn config_dir() -> Option<PathBuf> {
    config_dir_from(|n| std::env::var_os(n), cfg!(windows))
}

fn config_dir_from(env: impl Fn(&str) -> Option<OsString>, windows: bool) -> Option<PathBuf> {
    let var = |n: &str| env(n).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(d) = var("CYGULARITY_CONFIG_DIR") {
        return Some(d);
    }
    if windows {
        return var("LOCALAPPDATA").map(|d| d.join("Cygularity"));
    }
    var("XDG_CONFIG_HOME")
        .or_else(|| var("HOME").map(|h| h.join(".config")))
        .map(|d| d.join("cygularity"))
}

/// Audit log used by `cygularity hook --log`.
pub fn default_audit_log() -> Option<PathBuf> {
    let dir = config_dir()?;
    create_private_dir(&dir).ok()?;
    Some(dir.join("audit.jsonl"))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub api_key: String,
    /// Only for a control plane other than the default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
}

pub fn path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("credentials"))
}

/// `Ok(None)` if nothing is saved.
pub fn load() -> io::Result<Option<Credentials>> {
    let Some(p) = path() else { return Ok(None) };
    let bytes = match fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Never include the parse error's text: it can quote the file.
    let c: Credentials = serde_json::from_slice(&protect::open(&bytes)?)
        .map_err(|_| io::Error::other("the file is damaged"))?;
    Ok(Some(c))
}

pub fn save(c: &Credentials) -> io::Result<PathBuf> {
    let p = path().ok_or_else(|| io::Error::other("no home folder found"))?;
    if let Some(dir) = p.parent() {
        create_private_dir(dir)?;
    }
    let bytes = serde_json::to_vec(c).map_err(io::Error::other)?;
    write_private(&p, &protect::seal(&bytes)?)?;
    Ok(p)
}

/// True if there was something to delete.
pub fn delete() -> io::Result<bool> {
    let Some(p) = path() else { return Ok(false) };
    match fs::remove_file(p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Unix: file permissions protect the key.
#[cfg(not(windows))]
mod protect {
    use std::io;
    pub fn seal(b: &[u8]) -> io::Result<Vec<u8>> {
        Ok(b.to_vec())
    }
    pub fn open(b: &[u8]) -> io::Result<Vec<u8>> {
        Ok(b.to_vec())
    }
}

/// Windows: DPAPI, bound to the current user account.
#[cfg(windows)]
mod protect {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    pub fn seal(b: &[u8]) -> io::Result<Vec<u8>> {
        run(b, true)
    }

    pub fn open(b: &[u8]) -> io::Result<Vec<u8>> {
        run(b, false)
    }

    fn run(b: &[u8], protect: bool) -> io::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(b.len()).map_err(io::Error::other)?,
            pbData: b.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let flags = CRYPTPROTECT_UI_FORBIDDEN;
        // SAFETY: `input` points at `b`, which both calls only read and which
        // outlives them; `out` is a valid place for the result; the optional
        // pointers may be null.
        let ok = unsafe {
            if protect {
                CryptProtectData(&input, null(), null(), null(), null(), flags, &mut out)
            } else {
                CryptUnprotectData(&input, null_mut(), null(), null(), null(), flags, &mut out)
            }
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success `out` is a buffer of `cbData` bytes that we own and
        // must release with LocalFree; it is copied first and not used after.
        unsafe {
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData.cast());
            Ok(v)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_dir_per_platform() {
        let dir = |vars: &[(&str, &str)], windows| {
            let vars: Vec<(String, OsString)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), OsString::from(v)))
                .collect();
            config_dir_from(
                |n| vars.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()),
                windows,
            )
        };
        let p = |parts: &[&str]| Some(parts.iter().collect::<PathBuf>());
        assert_eq!(
            dir(&[("HOME", "h")], false),
            p(&["h", ".config", "cygularity"])
        );
        assert_eq!(
            dir(&[("HOME", "h"), ("XDG_CONFIG_HOME", "x")], false),
            p(&["x", "cygularity"])
        );
        assert_eq!(
            dir(&[("HOME", "h"), ("LOCALAPPDATA", "l")], true),
            p(&["l", "Cygularity"])
        );
        assert_eq!(
            dir(
                &[("CYGULARITY_CONFIG_DIR", "c"), ("LOCALAPPDATA", "l")],
                true
            ),
            p(&["c"])
        );
        assert_eq!(dir(&[], false), None);
    }

    #[test]
    fn sealed_bytes_open_again() {
        let secret = b"yg_test_not_a_real_key";
        let sealed = protect::seal(secret).unwrap();
        assert_eq!(protect::open(&sealed).unwrap(), secret);
        // On Windows the file must not contain the key.
        #[cfg(windows)]
        {
            assert!(!sealed.windows(secret.len()).any(|w| w == secret));
            assert!(protect::open(b"garbage").is_err());
        }
    }
}
