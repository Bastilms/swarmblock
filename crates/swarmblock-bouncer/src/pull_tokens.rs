//! Pull tokens for reverse proxies and providers (TECH_STACK 2.10 "Security of the
//! pull endpoint").
//!
//! * Token: `swpt1.` + base64url (without padding) of 32 random bytes (256 bits).
//! * Only the BLAKE3 hash (`derive_key`) is stored, per token: name, zone,
//!   permitted consumer networks, expiry date and a revocation time, in
//!   `<state_dir>/pull-tokens.json` (mode 0600, atomically replaced).
//! * The file is checked for changes via `stat` on every authentication and then
//!   re-read: creation and revocation via the CLI take effect immediately,
//!   without restarting the daemon.
//! * The comparison runs in constant time against all stored hashes.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::parse_nets;
use crate::error::{BouncerError, Result};
use crate::fsutil::{file_signature, with_lock};
use swarmblock_core::fsutil::write_atomic;

/// Prefix of the text form.
pub const TOKEN_PREFIX: &str = "swpt1.";
const SECRET_LEN: usize = 32;
const HASH_CONTEXT: &str = "swarmblock pull-token v1";
/// Maximum number of stored tokens (including revoked/expired ones).
pub const MAX_TOKENS: usize = 1024;
/// Longest permitted name.
const MAX_NAME_LEN: usize = 64;

type Secret = [u8; SECRET_LEN];

/// Stored token entry (without secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenRecord {
    /// Short public ID (for `list`/`revoke`).
    pub id: String,
    /// Name of the consumer.
    pub name: String,
    /// Hash of the secret (hex).
    pub hash: String,
    /// Zone for which the token applies.
    pub zone_id: String,
    /// Permitted consumer networks (CIDR).
    pub networks: Vec<String>,
    /// Creation (Unix milliseconds).
    pub created_ms: i64,
    /// Expiry (Unix milliseconds).
    pub expires_ms: i64,
    /// Revocation (Unix milliseconds).
    #[serde(default)]
    pub revoked_ms: Option<i64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TokenFile {
    version: u32,
    tokens: Vec<TokenRecord>,
}

#[derive(Debug, Clone)]
struct Parsed {
    id: String,
    hash: [u8; 32],
    zone_id: String,
    nets: Vec<IpNet>,
    expires_ms: i64,
    revoked: bool,
}

#[derive(Default)]
struct Cache {
    sig: Option<(i64, i64, u64, u64)>,
    loaded: bool,
    tokens: Vec<Parsed>,
}

/// Reason for rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// No valid token (unknown, wrong format, revoked, expired
    /// or other zone).
    Unauthorized,
    /// The token is valid, but not for the network of the consumer.
    Network,
}

/// Token store.
pub struct TokenStore {
    path: PathBuf,
    lock_path: PathBuf,
    cache: RwLock<Cache>,
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hash_secret(secret: &Secret) -> [u8; 32] {
    blake3::derive_key(HASH_CONTEXT, secret)
}

/// Splits the text form; `None` on wrong format.
fn parse_token(text: &str) -> Option<Secret> {
    let body = text.trim().strip_prefix(TOKEN_PREFIX)?;
    if body.len() > 64 {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(body).ok()?;
    <[u8; SECRET_LEN]>::try_from(raw.as_slice()).ok()
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    aws_lc_rs::rand::fill(&mut b)
        .map_err(|_| BouncerError::Config("random number generator failed".into()))?;
    Ok(b)
}

/// Valid name: 1..=64 characters `[A-Za-z0-9_.-]`.
#[must_use]
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_LEN
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

impl TokenStore {
    /// Storage under `<state_dir>/pull-tokens.json`.
    #[must_use]
    pub fn open(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("pull-tokens.json"),
            lock_path: state_dir.join("pull-tokens.lock"),
            cache: RwLock::new(Cache::default()),
        }
    }

    fn read_file(&self) -> Result<TokenFile> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                BouncerError::Config(format!("{} is corrupt: {e}", self.path.display()))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TokenFile::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn write_file(&self, f: &TokenFile) -> Result<()> {
        let data = serde_json::to_vec_pretty(f)
            .map_err(|e| BouncerError::Config(format!("cannot encode the token file: {e}")))?;
        write_atomic(&self.path, &data, 0o600).map_err(BouncerError::from)
    }

    /// Creates a token and returns the text form and entry. The text form is stored
    /// nowhere.
    pub fn create(
        &self,
        name: &str,
        zone_id: &str,
        networks: &[String],
        ttl: Duration,
        now_ms: i64,
    ) -> Result<(String, TokenRecord)> {
        if !valid_name(name) {
            return Err(BouncerError::Config(
                "token name must be 1-64 characters of [A-Za-z0-9_.-]".into(),
            ));
        }
        if networks.is_empty() {
            return Err(BouncerError::Config(
                "at least one allowed network is required".into(),
            ));
        }
        let nets = parse_nets("network", networks)?;
        let ttl_ms = i64::try_from(ttl.as_millis())
            .map_err(|_| BouncerError::Config("ttl too large".into()))?;
        if ttl_ms <= 0 {
            return Err(BouncerError::Config("ttl must be > 0".into()));
        }
        let secret = random_bytes::<SECRET_LEN>()?;
        let id = hex(&random_bytes::<6>()?);
        let rec = TokenRecord {
            id,
            name: name.to_owned(),
            hash: hex(&hash_secret(&secret)),
            zone_id: zone_id.to_owned(),
            networks: nets.iter().map(ToString::to_string).collect(),
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(ttl_ms),
            revoked_ms: None,
        };
        with_lock(&self.lock_path, || {
            let mut f = self.read_file()?;
            if f.tokens.len() >= MAX_TOKENS {
                return Err(BouncerError::Config(format!(
                    "at most {MAX_TOKENS} tokens are stored; remove old ones from {} first",
                    self.path.display()
                )));
            }
            if f.tokens
                .iter()
                .any(|t| t.name == rec.name && t.revoked_ms.is_none())
            {
                return Err(BouncerError::Config(format!(
                    "an active token named {:?} already exists",
                    rec.name
                )));
            }
            f.version = 1;
            f.tokens.push(rec.clone());
            self.write_file(&f)
        })?;
        Ok((
            format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(secret)),
            rec,
        ))
    }

    /// All entries.
    pub fn list(&self) -> Result<Vec<TokenRecord>> {
        Ok(self.read_file()?.tokens)
    }

    /// Revokes the token with this ID or name (only active ones).
    /// Returns the entry.
    pub fn revoke(&self, id_or_name: &str, now_ms: i64) -> Result<TokenRecord> {
        with_lock(&self.lock_path, || {
            let mut f = self.read_file()?;
            let t = f
                .tokens
                .iter_mut()
                .find(|t| t.revoked_ms.is_none() && (t.id == id_or_name || t.name == id_or_name))
                .ok_or_else(|| {
                    BouncerError::Config(format!("no active pull token {id_or_name:?}"))
                })?;
            t.revoked_ms = Some(now_ms);
            let out = t.clone();
            self.write_file(&f)?;
            Ok(out)
        })
    }

    /// Re-reads the file if it has changed.
    fn refresh(&self) {
        let sig = file_signature(&self.path);
        if let Ok(c) = self.cache.read() {
            if c.loaded && c.sig == sig {
                return;
            }
        }
        // Defective file: keeping the previous state would be unsafe (a revocation
        // could be missing); instead no token applies then.
        let tokens = self
            .read_file()
            .map(|f| {
                f.tokens
                    .iter()
                    .filter_map(|r| {
                        Some(Parsed {
                            id: r.id.clone(),
                            hash: unhex32(&r.hash)?,
                            zone_id: r.zone_id.clone(),
                            nets: parse_nets("token network", &r.networks).ok()?,
                            expires_ms: r.expires_ms,
                            revoked: r.revoked_ms.is_some(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(mut c) = self.cache.write() {
            *c = Cache {
                sig,
                loaded: true,
                tokens,
            };
        }
    }

    /// Union of the networks of all active (not revoked, not expired) tokens of the
    /// zone; for the network filter before the handshake.
    pub fn allowed_union(&self, zone_id: &str, now_ms: i64) -> Vec<IpNet> {
        self.refresh();
        let Ok(c) = self.cache.read() else {
            return Vec::new();
        };
        let mut nets: Vec<IpNet> = c
            .tokens
            .iter()
            .filter(|t| !t.revoked && now_ms < t.expires_ms && t.zone_id == zone_id)
            .flat_map(|t| t.nets.iter().copied())
            .collect();
        nets.sort();
        nets.dedup();
        nets
    }

    /// Checks the presented token (value of the `Authorization: Bearer` header).
    /// Returns the token ID.
    pub fn authenticate(
        &self,
        presented: &str,
        peer: IpAddr,
        zone_id: &str,
        now_ms: i64,
    ) -> std::result::Result<String, Denied> {
        let secret = parse_token(presented).ok_or(Denied::Unauthorized)?;
        let h = hash_secret(&secret);
        self.refresh();
        let c = self.cache.read().map_err(|_| Denied::Unauthorized)?;
        let mut found: Option<&Parsed> = None;
        for t in &c.tokens {
            if aws_lc_rs::constant_time::verify_slices_are_equal(&h, &t.hash).is_ok() {
                found = Some(t);
            }
        }
        let t = found.ok_or(Denied::Unauthorized)?;
        if t.revoked || now_ms >= t.expires_ms || t.zone_id != zone_id {
            return Err(Denied::Unauthorized);
        }
        let peer = swarmblock_core::net::normalize_ip(peer);
        if !t.nets.iter().any(|n| n.contains(&peer)) {
            return Err(Denied::Network);
        }
        Ok(t.id.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;

    const NOW: i64 = 1_000_000;
    const H: Duration = Duration::from_secs(3600);

    fn nets(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn token_has_256_bits_and_only_the_hash_is_stored() {
        let d = TempDir::new();
        let s = TokenStore::open(d.path());
        let (tok, rec) = s
            .create("nginx", "z1", &nets(&["10.0.0.0/8"]), H, NOW)
            .unwrap();
        assert!(tok.starts_with(TOKEN_PREFIX));
        assert_eq!(parse_token(&tok).unwrap().len(), 32);
        let file = std::fs::read_to_string(d.path().join("pull-tokens.json")).unwrap();
        assert!(!file.contains(tok.strip_prefix(TOKEN_PREFIX).unwrap()));
        assert!(file.contains(&rec.hash));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(d.path().join("pull-tokens.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn zone_networks_expiry_and_revocation_are_enforced() {
        let d = TempDir::new();
        let s = TokenStore::open(d.path());
        let (tok, rec) = s
            .create("a", "z1", &nets(&["10.0.0.0/8", "2001:db8::/32"]), H, NOW)
            .unwrap();
        let ok =
            |s: &TokenStore, t: &str, p: &str, z: &str, now: i64| s.authenticate(t, ip(p), z, now);
        assert_eq!(ok(&s, &tok, "10.1.2.3", "z1", NOW + 1).unwrap(), rec.id);
        assert_eq!(ok(&s, &tok, "2001:db8::5", "z1", NOW + 1).unwrap(), rec.id);
        // v4-mapped is normalized
        assert!(ok(&s, &tok, "::ffff:10.1.2.3", "z1", NOW + 1).is_ok());
        // network
        assert_eq!(
            ok(&s, &tok, "192.0.2.1", "z1", NOW + 1),
            Err(Denied::Network)
        );
        // zone
        assert_eq!(
            ok(&s, &tok, "10.1.2.3", "z2", NOW + 1),
            Err(Denied::Unauthorized)
        );
        // expiry
        assert_eq!(
            ok(&s, &tok, "10.1.2.3", "z1", NOW + 3_600_000),
            Err(Denied::Unauthorized)
        );
        // unknown / format
        assert_eq!(
            ok(&s, "swpt1.AAAA", "10.1.2.3", "z1", NOW),
            Err(Denied::Unauthorized)
        );
        assert_eq!(
            ok(&s, "x", "10.1.2.3", "z1", NOW),
            Err(Denied::Unauthorized)
        );
        // revocation takes effect immediately (same storage, no restart)
        s.revoke(&rec.id, NOW + 5).unwrap();
        assert_eq!(
            ok(&s, &tok, "10.1.2.3", "z1", NOW + 6),
            Err(Denied::Unauthorized)
        );
        assert!(s.revoke(&rec.id, NOW + 7).is_err());
    }

    #[test]
    fn other_process_changes_are_seen_without_restart() {
        let d = TempDir::new();
        let daemon = TokenStore::open(d.path());
        let cli = TokenStore::open(d.path());
        assert!(daemon
            .authenticate("swpt1.AAAA", ip("10.0.0.1"), "z1", NOW)
            .is_err());
        let (tok, rec) = cli
            .create("a", "z1", &nets(&["10.0.0.0/8"]), H, NOW)
            .unwrap();
        assert!(daemon.authenticate(&tok, ip("10.0.0.1"), "z1", NOW).is_ok());
        cli.revoke(&rec.name, NOW).unwrap();
        assert!(daemon
            .authenticate(&tok, ip("10.0.0.1"), "z1", NOW)
            .is_err());
    }

    #[test]
    fn creation_rules() {
        let d = TempDir::new();
        let s = TokenStore::open(d.path());
        assert!(s
            .create("bad name", "z1", &nets(&["10.0.0.0/8"]), H, NOW)
            .is_err());
        assert!(s.create("a", "z1", &[], H, NOW).is_err());
        assert!(s.create("a", "z1", &nets(&["nope"]), H, NOW).is_err());
        assert!(s
            .create("a", "z1", &nets(&["10.0.0.0/8"]), Duration::ZERO, NOW)
            .is_err());
        s.create("a", "z1", &nets(&["10.0.0.0/8"]), H, NOW).unwrap();
        assert!(s.create("a", "z1", &nets(&["10.0.0.0/8"]), H, NOW).is_err());
        assert_eq!(s.list().unwrap().len(), 1);
    }

    #[test]
    fn corrupt_file_authenticates_nobody() {
        let d = TempDir::new();
        let s = TokenStore::open(d.path());
        let (tok, _) = s.create("a", "z1", &nets(&["10.0.0.0/8"]), H, NOW).unwrap();
        assert!(s.authenticate(&tok, ip("10.0.0.1"), "z1", NOW).is_ok());
        std::fs::write(d.path().join("pull-tokens.json"), b"{broken").unwrap();
        assert!(s.authenticate(&tok, ip("10.0.0.1"), "z1", NOW).is_err());
    }
}
