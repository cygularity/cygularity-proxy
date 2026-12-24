//! Signed policy bundles.
//!
//! `GET /v1/policies/sync` returns a [`SignedBundle`]: the policy payload as
//! raw JSON bytes (base64) plus an Ed25519 signature over exactly those bytes.
//! Signing raw bytes avoids JSON canonicalization pitfalls. The proxy only
//! applies a bundle whose signature verifies against a trusted key, so a
//! tampered network response or cache file cannot inject or remove rules.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::policy::Mode;
use crate::rules::RuleSpec;

/// Largest payload we accept (decoded).
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Production policy-signing public keys: (key_id, base64 Ed25519 public key).
/// The matching private keys live only in the control plane. Populate before
/// the first public release. `CYGULARITY_POLICY_PUBKEY` adds keys for local
/// development.
///
/// `k1` is the active signer; `k2` is the offline standby.
///
/// Rotation: list the active key *and* a standby key. Bundles name their
/// signer in `key_id`, so the control plane can switch to the standby key
/// without breaking proxies already in the field; drop the old key from this
/// list only once no supported release still depends on it.
pub const BUILTIN_KEYS: &[(&str, &str)] = &[
    ("k1", "URZrBgdk88tDEyPo2Gl4SYhfpgXcjBvmkV0PhydWtmM="),
    ("k2", "0zV/k5gBgtmjE3Na8Lusu6WxtFbB3LCx/PjbLW4A8EU="),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBundle {
    pub key_id: String,
    /// base64 of the UTF-8 JSON [`PolicyBundle`].
    pub payload: String,
    /// base64 Ed25519 signature over the decoded payload bytes.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundle {
    /// Monotonically increasing; older versions are rejected (anti-rollback).
    pub version: u64,
    pub workspace_id: String,
    pub plan: String,
    /// Workspace mode chosen in the dashboard.
    #[serde(default)]
    pub mode: Mode,
    pub workspace_salt: String,
    #[serde(default)]
    pub entitlements: Entitlements,
    /// Paid rule packs and workspace rules, overlaid on the baseline.
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub issued_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entitlements {
    /// Active blocking (team+). Without it the cloud mode is treated as monitor.
    #[serde(default)]
    pub blocking: bool,
    /// Regex PII/secret redaction (team+).
    #[serde(default)]
    pub redaction: bool,
    /// Customer-side classifier sidecar (business).
    #[serde(default)]
    pub classifier_sidecar: bool,
}

impl PolicyBundle {
    /// Local configuration always wins (the proxy is open source; local gating
    /// is advisory). Otherwise use the dashboard mode if the plan allows blocking.
    pub fn effective_mode(&self, local: Option<Mode>) -> Mode {
        local.unwrap_or(if self.entitlements.blocking {
            self.mode
        } else {
            Mode::Monitor
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    UnknownKey(String),
    Encoding(&'static str),
    TooLarge,
    BadSignature,
    BadPayload(String),
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey(k) => write!(f, "policy signed with untrusted key id `{k}`"),
            Self::Encoding(what) => write!(f, "invalid base64 in {what}"),
            Self::TooLarge => write!(f, "policy payload too large"),
            Self::BadSignature => write!(f, "policy signature verification failed"),
            Self::BadPayload(e) => write!(f, "invalid policy payload: {e}"),
        }
    }
}

impl std::error::Error for BundleError {}

#[derive(Clone, Default)]
pub struct TrustedKeys(Vec<(String, VerifyingKey)>);

impl TrustedKeys {
    /// Built-in keys plus `CYGULARITY_POLICY_PUBKEY` (`kid:base64[,kid:base64]`).
    /// Malformed entries are skipped with a warning.
    pub fn load() -> Self {
        let mut keys = Self::from_pairs(BUILTIN_KEYS);
        if let Ok(env) = std::env::var("CYGULARITY_POLICY_PUBKEY") {
            for entry in env.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                match entry.split_once(':') {
                    Some((kid, b64)) => keys.add(kid, b64),
                    None => eprintln!(
                        "[cygularity] warning: ignoring malformed CYGULARITY_POLICY_PUBKEY entry"
                    ),
                }
            }
        }
        keys
    }

    /// Keys from `(key_id, base64)` pairs, as in [`BUILTIN_KEYS`].
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let mut keys = Self::default();
        for (kid, b64) in pairs {
            keys.add(kid, b64);
        }
        keys
    }

    pub fn add(&mut self, kid: &str, b64: &str) {
        let parsed = B64
            .decode(b64.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .and_then(|b| VerifyingKey::from_bytes(&b).ok());
        match parsed {
            Some(k) => self.0.push((kid.to_string(), k)),
            None => eprintln!("[cygularity] warning: invalid policy public key for key id `{kid}`"),
        }
    }

    pub fn from_keys(keys: Vec<(String, VerifyingKey)>) -> Self {
        Self(keys)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Checks the signature against every trusted key with the bundle's
    /// `key_id`. Several keys may share an id (a built-in production key and a
    /// local development key added via `CYGULARITY_POLICY_PUBKEY`); any one of
    /// them may vouch for the bundle.
    pub fn verify(&self, signed: &SignedBundle) -> Result<PolicyBundle, BundleError> {
        let mut candidates = self
            .0
            .iter()
            .filter(|(kid, _)| *kid == signed.key_id)
            .map(|(_, k)| k)
            .peekable();
        if candidates.peek().is_none() {
            return Err(BundleError::UnknownKey(signed.key_id.clone()));
        }
        if signed.payload.len() > MAX_PAYLOAD_BYTES * 4 / 3 + 4 {
            return Err(BundleError::TooLarge);
        }
        let payload = B64
            .decode(&signed.payload)
            .map_err(|_| BundleError::Encoding("payload"))?;
        let sig_bytes = B64
            .decode(&signed.signature)
            .map_err(|_| BundleError::Encoding("signature"))?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| BundleError::BadSignature)?;
        if !candidates.any(|key| key.verify_strict(&payload, &sig).is_ok()) {
            return Err(BundleError::BadSignature);
        }
        serde_json::from_slice(&payload).map_err(|e| BundleError::BadPayload(e.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    pub fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    pub fn trusted() -> TrustedKeys {
        TrustedKeys::from_keys(vec![("k1".into(), signing_key().verifying_key())])
    }

    pub fn sign(payload: &str, kid: &str) -> SignedBundle {
        let sig = signing_key().sign(payload.as_bytes());
        SignedBundle {
            key_id: kid.into(),
            payload: B64.encode(payload),
            signature: B64.encode(sig.to_bytes()),
        }
    }

    const PAYLOAD: &str = r#"{"version":3,"workspace_id":"ws_1","plan":"team","mode":"enforce","workspace_salt":"salty","entitlements":{"blocking":true},"rules":[]}"#;

    #[test]
    fn verifies_good_bundle() {
        let b = trusted().verify(&sign(PAYLOAD, "k1")).unwrap();
        assert_eq!(b.version, 3);
        assert_eq!(b.plan, "team");
        assert_eq!(b.effective_mode(None), Mode::Enforce);
        assert_eq!(b.effective_mode(Some(Mode::Monitor)), Mode::Monitor);
    }

    #[test]
    fn plan_without_blocking_forces_monitor() {
        let p = PAYLOAD.replace(r#""blocking":true"#, r#""blocking":false"#);
        let b = trusted().verify(&sign(&p, "k1")).unwrap();
        assert_eq!(b.effective_mode(None), Mode::Monitor);
        // ...but an explicit local choice is honoured.
        assert_eq!(b.effective_mode(Some(Mode::Enforce)), Mode::Enforce);
    }

    #[test]
    fn rejects_tampering_and_unknown_keys() {
        let mut s = sign(PAYLOAD, "k1");
        s.payload = B64.encode(PAYLOAD.replace("enforce", "monitor"));
        assert_eq!(trusted().verify(&s), Err(BundleError::BadSignature));
        assert!(matches!(
            trusted().verify(&sign(PAYLOAD, "k2")),
            Err(BundleError::UnknownKey(_))
        ));
        assert!(matches!(
            TrustedKeys::default().verify(&sign(PAYLOAD, "k1")),
            Err(BundleError::UnknownKey(_))
        ));
        let mut s = sign(PAYLOAD, "k1");
        s.signature = "!!!".into();
        assert_eq!(
            trusted().verify(&s),
            Err(BundleError::Encoding("signature"))
        );
        let mut s = sign(PAYLOAD, "k1");
        s.signature = B64.encode([0u8; 10]);
        assert_eq!(trusted().verify(&s), Err(BundleError::BadSignature));
        assert!(matches!(
            trusted().verify(&sign("not json", "k1")),
            Err(BundleError::BadPayload(_))
        ));
    }

    #[test]
    fn rotation_active_and_standby_keys_both_verify() {
        // Throwaway keys from fixed bytes: tests never touch real signing keys.
        let active = SigningKey::from_bytes(&[11u8; 32]);
        let standby = SigningKey::from_bytes(&[22u8; 32]);
        let unknown = SigningKey::from_bytes(&[33u8; 32]);
        let pub_b64 = |k: &SigningKey| B64.encode(k.verifying_key().to_bytes());
        let (a, s) = (pub_b64(&active), pub_b64(&standby));
        // Same shape and code path as BUILTIN_KEYS.
        let keys =
            TrustedKeys::from_pairs(&[("2026-active", a.as_str()), ("2027-standby", s.as_str())]);
        assert_eq!(keys.len(), 2);

        let signed_by = |k: &SigningKey, kid: &str| SignedBundle {
            key_id: kid.into(),
            payload: B64.encode(PAYLOAD),
            signature: B64.encode(k.sign(PAYLOAD.as_bytes()).to_bytes()),
        };
        // Before and after the control plane switches signing keys.
        assert_eq!(
            keys.verify(&signed_by(&active, "2026-active"))
                .unwrap()
                .version,
            3
        );
        assert_eq!(
            keys.verify(&signed_by(&standby, "2027-standby"))
                .unwrap()
                .version,
            3
        );
        // A key we do not trust is rejected, whatever id it claims.
        assert!(matches!(
            keys.verify(&signed_by(&unknown, "2028-unknown")),
            Err(BundleError::UnknownKey(_))
        ));
        assert_eq!(
            keys.verify(&signed_by(&unknown, "2026-active")),
            Err(BundleError::BadSignature)
        );
        // Each key only vouches for its own id (no cross-key confusion).
        assert_eq!(
            keys.verify(&signed_by(&standby, "2026-active")),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn keys_sharing_an_id_each_vouch_for_their_own_bundles() {
        // A built-in production `k1` plus a developer's local `k1`.
        let prod = SigningKey::from_bytes(&[11u8; 32]);
        let dev = signing_key();
        let other = SigningKey::from_bytes(&[12u8; 32]);
        let keys = TrustedKeys::from_keys(vec![
            ("k1".into(), prod.verifying_key()),
            ("k1".into(), dev.verifying_key()),
        ]);
        let sign = |sk: &SigningKey| SignedBundle {
            key_id: "k1".into(),
            payload: B64.encode(PAYLOAD),
            signature: B64.encode(sk.sign(PAYLOAD.as_bytes()).to_bytes()),
        };
        assert_eq!(keys.verify(&sign(&prod)).unwrap().version, 3);
        assert_eq!(keys.verify(&sign(&dev)).unwrap().version, 3);
        assert!(matches!(
            keys.verify(&sign(&other)),
            Err(BundleError::BadSignature)
        ));
    }

    #[test]
    fn builtin_keys_parse() {
        // Every shipped production key must be valid, there must be at least an
        // active and a standby key, and key ids must be unique.
        assert_eq!(
            TrustedKeys::from_pairs(BUILTIN_KEYS).len(),
            BUILTIN_KEYS.len()
        );
        assert!(BUILTIN_KEYS.len() >= 2, "ship an active and a standby key");
        let ids: std::collections::HashSet<_> = BUILTIN_KEYS.iter().map(|(k, _)| k).collect();
        assert_eq!(ids.len(), BUILTIN_KEYS.len(), "duplicate key id");
    }

    #[test]
    fn invalid_public_keys_are_skipped() {
        let mut k = TrustedKeys::default();
        k.add("a", "not base64");
        k.add("b", &B64.encode([1u8; 5]));
        assert!(k.is_empty());
        k.add("c", &B64.encode(signing_key().verifying_key().to_bytes()));
        assert_eq!(k.len(), 1);
    }
}
