//! Registration of bouncer agents at the pull endpoint (TECH_STACK 2.10, 5.11).
//!
//! * [`AgentPki`]: small, own CA of the remote bouncer (Ed25519), the hybrid
//!   identity key of the pull endpoint (for the channel binding) and the
//!   server certificate of the agent listener. Everything lives in
//!   `<state_dir>/agents/pki.json` (0600) and is created on first need
//!   (CLI `agent token create` or daemon start, atomically, without overwriting).
//! * [`Registry`]: registered agents and one-time enrollment tokens in
//!   `<state_dir>/agents/agents.json` (0600, atomically replaced, changes under
//!   `flock`). The daemon checks the file on every request via `stat`;
//!   revocation via the CLI therefore takes effect immediately, also on open connections.
//!
//! An agent's certificate carries the identity
//! `urn:swarmblock:bouncer:<zone>:<agent-id>` and is valid only towards the agent
//! listener (only its CA trusts it). It is short-lived and is renewed by the agent
//! via `POST /v1/agent/renew`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey, KeyId};
use swarmblock_core::enroll_token::token_hash;
use swarmblock_core::pki::{cert_serial, cert_validity, CertificateAuthority, Identity};
use swarmblock_core::tls::ReloadableServerCert;

use crate::error::{BouncerError, Result};
use crate::fsutil::{file_signature, with_lock};
use swarmblock_core::fsutil::{ensure_private_dir_root_any_owner, write_atomic};

/// Validity of the server certificate of the agent listener.
const SERVER_CERT_VALIDITY: Duration = Duration::from_secs(90 * 86_400);
/// Maximum number of entries (agents or tokens) in the register.
pub const MAX_ENTRIES: usize = 4096;
/// Expired or used enrollment tokens are removed after this time.
const TOKEN_RETENTION_MS: i64 = 7 * 86_400_000;

fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .map_err(|_| BouncerError::Config("invalid base64 in the agent state".into()))
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    aws_lc_rs::rand::fill(&mut b)
        .map_err(|_| BouncerError::Config("random number generator failed".into()))?;
    Ok(hex(&b))
}

fn cfg_err(what: &str, e: impl std::fmt::Display) -> BouncerError {
    BouncerError::Config(format!("{what}: {e}"))
}

// ---------------------------------------------------------------------------
// PKI
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct PkiFile {
    version: u32,
    ca_cert: String,
    ca_key: String,
    hybrid_seed: String,
    server_cert: String,
    server_key: String,
    server_names: Vec<String>,
}

/// CA, hybrid key and server certificate of the agent listener.
pub struct AgentPki {
    dir: PathBuf,
    ca: CertificateAuthority,
    hybrid: Arc<HybridKeyPair>,
    server_cert: Arc<ReloadableServerCert>,
    server_names: Vec<String>,
}

impl std::fmt::Debug for AgentPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentPki").finish_non_exhaustive()
    }
}

fn issue_server(ca: &CertificateAuthority, names: &[String]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut dns = Vec::new();
    let mut ips: Vec<IpAddr> = Vec::new();
    for n in names {
        match n.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            Ok(ip) => ips.push(ip),
            Err(_) => dns.push(n.clone()),
        }
    }
    let (cert, key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "bouncer-pull".into(),
            },
            &dns,
            &ips,
            SERVER_CERT_VALIDITY,
        )
        .map_err(|e| cfg_err("cannot issue the pull server certificate", e))?;
    Ok((cert, key.to_vec()))
}

impl AgentPki {
    fn pki_path(dir: &Path) -> PathBuf {
        dir.join("pki.json")
    }

    /// Directory of the agent states (`<state_dir>/agents`).
    #[must_use]
    pub fn dir_of(state_dir: &Path) -> PathBuf {
        state_dir.join("agents")
    }

    fn create_file(dir: &Path, names: &[String]) -> Result<()> {
        let ca = CertificateAuthority::generate("bouncer-pull")
            .map_err(|e| cfg_err("cannot create the pull CA", e))?;
        let hybrid = HybridKeyPair::generate().map_err(|e| cfg_err("key generation", e))?;
        let (server_cert, server_key) = issue_server(&ca, names)?;
        let seed = hybrid.to_seed().map_err(|e| cfg_err("key export", e))?;
        let file = PkiFile {
            version: 1,
            ca_cert: b64(ca.cert_der()),
            ca_key: b64(ca.key_pkcs8()),
            hybrid_seed: b64(&*seed),
            server_cert: b64(&server_cert),
            server_key: b64(&server_key),
            server_names: names.to_vec(),
        };
        let data = serde_json::to_vec_pretty(&file).map_err(|e| cfg_err("encoding", e))?;
        // Atomic and without overwriting: temporary file, then `link` (fails
        // if the file already exists).
        let target = Self::pki_path(dir);
        let tmp = dir.join(format!(".pki.json.new-{}", uuid::Uuid::now_v7()));
        write_atomic(&tmp, &data, 0o600)?;
        let linked = std::fs::hard_link(&tmp, &target);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn read_file(dir: &Path) -> Result<PkiFile> {
        let path = Self::pki_path(dir);
        let bytes = std::fs::read(&path)
            .map_err(|e| BouncerError::Config(format!("cannot read {}: {e}", path.display())))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| BouncerError::Config(format!("{} is corrupt: {e}", path.display())))
    }

    /// Loads the PKI or creates it. `server_names`: DNS names and
    /// IP literals under which the agents reach the listener; if they change,
    /// the server certificate is re-issued (CA and key remain).
    /// bleiben).
    pub fn load_or_create(state_dir: &Path, server_names: &[String]) -> Result<Self> {
        if server_names.is_empty() {
            return Err(BouncerError::Config(
                "agent_pull.server_names must name at least one DNS name or IP address".into(),
            ));
        }
        let dir = Self::dir_of(state_dir);
        ensure_private_dir_root_any_owner(&dir)?;
        if !Self::pki_path(&dir).exists() {
            Self::create_file(&dir, server_names)?;
        }
        let mut file = Self::read_file(&dir)?;
        let ca = CertificateAuthority::from_der(&unb64(&file.ca_cert)?, &unb64(&file.ca_key)?)
            .map_err(|e| cfg_err("invalid pull CA", e))?;
        let hybrid = HybridKeyPair::from_seed(&unb64(&file.hybrid_seed)?)
            .map_err(|e| cfg_err("invalid hybrid key", e))?;
        let mut cert = unb64(&file.server_cert)?;
        let mut key = unb64(&file.server_key)?;
        let mut want: Vec<String> = server_names.to_vec();
        want.sort();
        let mut have = file.server_names.clone();
        have.sort();
        let due =
            cert_validity(&cert).map_or(true, |v| v.remaining_ms(now_ms()) < v.total_ms() / 3);
        if want != have || due {
            let (c, k) = issue_server(&ca, server_names)?;
            file.server_cert = b64(&c);
            file.server_key = b64(&k);
            file.server_names = server_names.to_vec();
            let data = serde_json::to_vec_pretty(&file).map_err(|e| cfg_err("encoding", e))?;
            with_lock(&dir.join("pki.lock"), || {
                write_atomic(&Self::pki_path(&dir), &data, 0o600).map_err(BouncerError::from)
            })?;
            cert = c;
            key = k;
        }
        let server_cert = ReloadableServerCert::new(&cert, &key, vec![ca.cert_der().to_vec()])
            .map_err(|e| cfg_err("invalid pull server certificate", e))?;
        Ok(Self {
            dir,
            ca,
            hybrid: Arc::new(hybrid),
            server_cert,
            server_names: server_names.to_vec(),
        })
    }

    /// CA certificate (DER).
    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        self.ca.cert_der()
    }

    /// Fingerprint of the CA (contained in the enrollment token).
    #[must_use]
    pub fn ca_fingerprint(&self) -> [u8; 32] {
        swarmblock_core::channel_binding::cert_fingerprint(self.ca.cert_der())
    }

    /// Hybrid key of the pull endpoint.
    #[must_use]
    pub fn hybrid(&self) -> Arc<HybridKeyPair> {
        self.hybrid.clone()
    }

    /// Key ID of the pull endpoint (contained in the enrollment token).
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.hybrid.key_id()
    }

    /// Server certificate of the listener (replaceable).
    #[must_use]
    pub fn server_cert(&self) -> Arc<ReloadableServerCert> {
        self.server_cert.clone()
    }

    /// Re-issues the server certificate if less than a third of its
    /// lifetime remains. Returns whether it was renewed.
    pub fn renew_server_cert_if_due(&self, now_ms: i64) -> Result<bool> {
        let leaf = self.server_cert.leaf_der();
        let due = cert_validity(&leaf).map_or(true, |v| v.remaining_ms(now_ms) < v.total_ms() / 3);
        if !due {
            return Ok(false);
        }
        let (c, k) = issue_server(&self.ca, &self.server_names)?;
        with_lock(&self.dir.join("pki.lock"), || {
            let mut file = Self::read_file(&self.dir)?;
            file.server_cert = b64(&c);
            file.server_key = b64(&k);
            let data = serde_json::to_vec_pretty(&file).map_err(|e| cfg_err("encoding", e))?;
            write_atomic(&Self::pki_path(&self.dir), &data, 0o600).map_err(BouncerError::from)
        })?;
        self.server_cert
            .replace(&c, &k)
            .map_err(|e| cfg_err("invalid pull server certificate", e))?;
        Ok(true)
    }

    /// Issues an agent certificate from a CSR (identity
    /// `bouncer:<zone>:<agent>`, expiry after `validity`).
    pub fn issue_agent_cert(
        &self,
        csr_der: &[u8],
        zone_id: &str,
        agent_id: &str,
        validity: Duration,
    ) -> Result<Vec<u8>> {
        self.ca
            .issue_from_csr(
                csr_der,
                &Identity::Bouncer {
                    zone_id: zone_id.to_owned(),
                    bouncer_id: agent_id.to_owned(),
                },
                validity,
            )
            .map_err(|e| cfg_err("cannot issue the agent certificate", e))
    }
}

/// Current time (Unix milliseconds).
#[must_use]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------------------
// Register
// ---------------------------------------------------------------------------

/// One-time token for the enrollment of an agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollTokenRecord {
    /// Public ID.
    pub id: String,
    /// Name that the agent receives.
    pub name: String,
    /// Hash of the secret (hex).
    pub hash: String,
    /// Zone.
    pub zone_id: String,
    /// Creation.
    pub created_ms: i64,
    /// Expiry.
    pub expires_ms: i64,
    /// Time of redemption.
    #[serde(default)]
    pub used_ms: Option<i64>,
    /// Agent that redeemed the token.
    #[serde(default)]
    pub used_by: Option<String>,
}

/// Registered agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentRecord {
    /// Agent ID.
    pub id: String,
    /// Name.
    pub name: String,
    /// Hybrid public key (Base64).
    pub public_key: String,
    /// Key ID (hex).
    pub key_id: String,
    /// Zone.
    pub zone_id: String,
    /// Registration.
    pub enrolled_ms: i64,
    /// Serial number of the most recently issued certificate (hex).
    pub cert_serial: String,
    /// Expiry of the most recently issued certificate.
    pub cert_not_after_ms: i64,
    /// Revocation.
    #[serde(default)]
    pub revoked_ms: Option<i64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RegistryFile {
    version: u32,
    #[serde(default)]
    tokens: Vec<EnrollTokenRecord>,
    #[serde(default)]
    agents: Vec<AgentRecord>,
}

/// Active (non-revoked) agent.
#[derive(Debug, Clone)]
pub struct ActiveAgent {
    /// Agent ID.
    pub id: String,
    /// Name.
    pub name: String,
    /// Registered hybrid key.
    pub key: HybridPublicKey,
}

/// Change stamp of a file (`file_signature`).
pub type FileSig = (i64, i64, u64, u64);

#[derive(Default)]
struct Cache {
    sig: Option<FileSig>,
    loaded: bool,
    active: HashMap<String, ActiveAgent>,
    /// Hashes of the enrollment tokens not yet redeemed (pre-check without
    /// lock).
    open_tokens: Vec<[u8; 32]>,
}

/// Error when redeeming an enrollment token.
#[derive(Debug)]
pub enum EnrollError {
    /// Token unknown, used, expired, or for another zone; key already
    /// registered.
    Rejected,
    /// Internal error.
    Internal(BouncerError),
}

impl From<BouncerError> for EnrollError {
    fn from(e: BouncerError) -> Self {
        Self::Internal(e)
    }
}

/// Result of a registration.
#[derive(Debug, Clone)]
pub struct Enrolled {
    /// Assigned agent ID.
    pub agent_id: String,
    /// Issued certificate (DER).
    pub cert_der: Vec<u8>,
}

/// Register of the agents and their enrollment tokens.
pub struct Registry {
    path: PathBuf,
    lock_path: PathBuf,
    cache: RwLock<Cache>,
}

impl Registry {
    /// Register under `<state_dir>/agents/agents.json`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let dir = AgentPki::dir_of(state_dir);
        ensure_private_dir_root_any_owner(&dir)?;
        Ok(Self {
            path: dir.join("agents.json"),
            lock_path: dir.join("agents.lock"),
            cache: RwLock::new(Cache::default()),
        })
    }

    fn read_file(&self) -> Result<RegistryFile> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                BouncerError::Config(format!("{} is corrupt: {e}", self.path.display()))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RegistryFile::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn write_file(&self, f: &mut RegistryFile) -> Result<()> {
        f.version = 1;
        let data = serde_json::to_vec_pretty(f).map_err(|e| cfg_err("encoding", e))?;
        write_atomic(&self.path, &data, 0o600).map_err(BouncerError::from)
    }

    /// Creates a one-time enrollment token and returns the secret.
    pub fn create_enroll_token(
        &self,
        name: &str,
        zone_id: &str,
        ttl: Duration,
        now_ms: i64,
    ) -> Result<[u8; 32]> {
        if !crate::pull_tokens::valid_name(name) {
            return Err(BouncerError::Config(
                "agent name must be 1-64 characters of [A-Za-z0-9_.-]".into(),
            ));
        }
        let ttl_ms = i64::try_from(ttl.as_millis())
            .ok()
            .filter(|t| *t > 0)
            .ok_or_else(|| BouncerError::Config("ttl must be > 0".into()))?;
        let mut secret = [0u8; 32];
        aws_lc_rs::rand::fill(&mut secret)
            .map_err(|_| BouncerError::Config("random number generator failed".into()))?;
        let rec = EnrollTokenRecord {
            id: random_hex(6)?,
            name: name.to_owned(),
            hash: hex(&token_hash(&secret)),
            zone_id: zone_id.to_owned(),
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(ttl_ms),
            used_ms: None,
            used_by: None,
        };
        with_lock(&self.lock_path, || {
            let mut f = self.read_file()?;
            f.tokens
                .retain(|t| t.used_ms.unwrap_or(t.expires_ms) + TOKEN_RETENTION_MS > now_ms);
            // Active names are unique: `revoke <name>` must not be
            // ambiguous.
            if f.agents
                .iter()
                .any(|a| a.revoked_ms.is_none() && a.name == name)
            {
                return Err(BouncerError::Config(format!(
                    "an active agent named {name:?} already exists; revoke it first or pick another name"
                )));
            }
            if f.tokens
                .iter()
                .any(|t| t.name == name && t.used_ms.is_none() && now_ms < t.expires_ms)
            {
                return Err(BouncerError::Config(format!(
                    "an open enrollment token named {name:?} already exists"
                )));
            }
            if f.tokens.len() >= MAX_ENTRIES {
                return Err(BouncerError::Config("too many enrollment tokens".into()));
            }
            f.tokens.push(rec);
            self.write_file(&mut f)
        })?;
        Ok(secret)
    }

    /// Redeems an enrollment token and registers the agent. `issue`
    /// issues the certificate (argument: assigned agent ID).
    pub fn enroll(
        &self,
        token_secret: &[u8],
        zone_id: &str,
        key: &HybridPublicKey,
        now_ms: i64,
        issue: impl FnOnce(&str) -> Result<Vec<u8>>,
    ) -> std::result::Result<Enrolled, EnrollError> {
        let Ok(secret) = <[u8; 32]>::try_from(token_secret) else {
            return Err(EnrollError::Rejected);
        };
        let h = token_hash(&secret);
        // Pre-check against the (stat-loaded) cache without lock and without file
        // access: wrong tokens cost neither `flock` nor reading. The hit is again
        // checked authoritatively under the lock.
        if !self.is_open_token(&h) {
            return Err(EnrollError::Rejected);
        }
        with_lock(&self.lock_path, || {
            let mut f = self.read_file()?;
            // Constant time against all hashes; the last matching token counts.
            let mut idx = None;
            for (i, t) in f.tokens.iter().enumerate() {
                let stored = hex_to_32(&t.hash);
                if let Some(s) = stored {
                    if aws_lc_rs::constant_time::verify_slices_are_equal(&h, &s).is_ok() {
                        idx = Some(i);
                    }
                }
            }
            let Some(i) = idx else {
                return Ok(Err(EnrollError::Rejected));
            };
            let t = &f.tokens[i];
            if t.used_ms.is_some() || now_ms >= t.expires_ms || t.zone_id != zone_id {
                return Ok(Err(EnrollError::Rejected));
            }
            let key_id = hex(key.key_id().as_bytes());
            if f.agents
                .iter()
                .any(|a| a.revoked_ms.is_none() && a.key_id == key_id)
            {
                return Ok(Err(EnrollError::Rejected));
            }
            if f.agents
                .iter()
                .any(|a| a.revoked_ms.is_none() && a.name == t.name)
            {
                tracing::warn!(
                    "enrollment refused: an active agent named {:?} already exists",
                    t.name
                );
                return Ok(Err(EnrollError::Rejected));
            }
            if f.agents.len() >= MAX_ENTRIES {
                return Err(BouncerError::Config("too many agents".into()));
            }
            let agent_id = format!("ag-{}", random_hex(8)?);
            let cert_der = issue(&agent_id)?;
            let validity = cert_validity(&cert_der).map_err(|e| cfg_err("certificate", e))?;
            let serial = cert_serial(&cert_der).map_err(|e| cfg_err("certificate", e))?;
            let name = t.name.clone();
            f.tokens[i].used_ms = Some(now_ms);
            f.tokens[i].used_by = Some(agent_id.clone());
            f.agents.push(AgentRecord {
                id: agent_id.clone(),
                name,
                public_key: b64(&key.to_bytes()),
                key_id,
                zone_id: zone_id.to_owned(),
                enrolled_ms: now_ms,
                cert_serial: hex(&serial),
                cert_not_after_ms: validity.not_after_ms,
                revoked_ms: None,
            });
            self.write_file(&mut f)?;
            Ok(Ok(Enrolled { agent_id, cert_der }))
        })
        .map_err(EnrollError::Internal)?
    }

    /// Renews the certificate of an active agent (`issue` issues it).
    /// `None`: agent unknown or revoked.
    pub fn renew(
        &self,
        agent_id: &str,
        issue: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>> {
        with_lock(&self.lock_path, || {
            let mut f = self.read_file()?;
            let Some(a) = f
                .agents
                .iter_mut()
                .find(|a| a.id == agent_id && a.revoked_ms.is_none())
            else {
                return Ok(None);
            };
            let cert = issue()?;
            let v = cert_validity(&cert).map_err(|e| cfg_err("certificate", e))?;
            a.cert_serial = hex(&cert_serial(&cert).map_err(|e| cfg_err("certificate", e))?);
            a.cert_not_after_ms = v.not_after_ms;
            self.write_file(&mut f)?;
            Ok(Some(cert))
        })
    }

    /// Revokes an agent: by ID exactly that one, by name all active matches
    /// (names are unique on creation; older registers may contain
    /// duplicates). Returns the revoked entries (at least
    /// one).
    pub fn revoke(&self, id_or_name: &str, now_ms: i64) -> Result<Vec<AgentRecord>> {
        with_lock(&self.lock_path, || {
            let mut f = self.read_file()?;
            let mut out = Vec::new();
            let by_id = f
                .agents
                .iter()
                .any(|a| a.revoked_ms.is_none() && a.id == id_or_name);
            for a in f.agents.iter_mut().filter(|a| a.revoked_ms.is_none()) {
                if (by_id && a.id == id_or_name) || (!by_id && a.name == id_or_name) {
                    a.revoked_ms = Some(now_ms);
                    out.push(a.clone());
                }
            }
            if out.is_empty() {
                return Err(BouncerError::Config(format!(
                    "no active agent {id_or_name:?}"
                )));
            }
            self.write_file(&mut f)?;
            Ok(out)
        })
    }

    /// Agents and open enrollment tokens.
    pub fn list(&self) -> Result<(Vec<AgentRecord>, Vec<EnrollTokenRecord>)> {
        let f = self.read_file()?;
        Ok((f.agents, f.tokens))
    }

    fn refresh(&self) {
        let sig = file_signature(&self.path);
        if let Ok(c) = self.cache.read() {
            if c.loaded && c.sig == sig {
                return;
            }
        }
        // Defective file: no agent counts as active, no token as open (fail
        // closed).
        let file = self.read_file().ok();
        let open_tokens = file
            .as_ref()
            .map(|f| {
                f.tokens
                    .iter()
                    .filter(|t| t.used_ms.is_none())
                    .filter_map(|t| hex_to_32(&t.hash))
                    .collect()
            })
            .unwrap_or_default();
        let active = file
            .map(|f| {
                f.agents
                    .iter()
                    .filter(|a| a.revoked_ms.is_none())
                    .filter_map(|a| {
                        let key = HybridPublicKey::from_bytes(&unb64(&a.public_key).ok()?).ok()?;
                        Some((
                            a.id.clone(),
                            ActiveAgent {
                                id: a.id.clone(),
                                name: a.name.clone(),
                                key,
                            },
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(mut c) = self.cache.write() {
            *c = Cache {
                sig,
                loaded: true,
                active,
                open_tokens,
            };
        }
    }

    /// Is `hash` the hash of a not-yet-redeemed token (cache,
    /// constant time over all hashes)?
    fn is_open_token(&self, hash: &[u8; 32]) -> bool {
        self.refresh();
        let Ok(c) = self.cache.read() else {
            return false;
        };
        let mut hit = false;
        for t in &c.open_tokens {
            hit |= aws_lc_rs::constant_time::verify_slices_are_equal(hash, t).is_ok();
        }
        hit
    }

    /// Change stamp of the register file (`stat`); changes with every
    /// change of agents or tokens.
    #[must_use]
    pub fn signature(&self) -> Option<FileSig> {
        self.refresh();
        self.cache.read().ok().and_then(|c| c.sig)
    }

    /// The active agent with this ID (checks the file for changes).
    #[must_use]
    pub fn active(&self, agent_id: &str) -> Option<ActiveAgent> {
        self.refresh();
        self.cache.read().ok()?.active.get(agent_id).cloned()
    }

    /// All active agents.
    #[must_use]
    pub fn active_all(&self) -> Vec<ActiveAgent> {
        self.refresh();
        self.cache
            .read()
            .map(|c| c.active.values().cloned().collect())
            .unwrap_or_default()
    }
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;
    use swarmblock_core::pki::generate_csr;

    const NOW: i64 = 10_000_000;
    const H: Duration = Duration::from_secs(3600);

    fn names() -> Vec<String> {
        vec!["127.0.0.1".into(), "bouncer.example.org".into()]
    }

    fn new_key() -> HybridPublicKey {
        HybridKeyPair::generate().unwrap().public_key().clone()
    }

    fn csr() -> Vec<u8> {
        generate_csr(&Identity::Bouncer {
            zone_id: "z1".into(),
            bouncer_id: "hint".into(),
        })
        .unwrap()
        .0
    }

    #[test]
    fn pki_is_created_once_and_reloaded() {
        let d = TempDir::new();
        let a = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let b = AgentPki::load_or_create(d.path(), &names()).unwrap();
        assert_eq!(a.ca_der(), b.ca_der());
        assert_eq!(a.key_id(), b.key_id());
        use std::os::unix::fs::PermissionsExt;
        let p = d.path().join("agents/pki.json");
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Name change: new server certificate, same CA and key.
        let c = AgentPki::load_or_create(d.path(), &["10.0.0.1".into()]).unwrap();
        assert_eq!(a.ca_der(), c.ca_der());
        assert_ne!(a.server_cert().leaf_der(), c.server_cert().leaf_der());
        assert!(AgentPki::load_or_create(d.path(), &[]).is_err());
        assert!(!c.renew_server_cert_if_due(now_ms()).unwrap());
    }

    #[test]
    fn enrollment_tokens_are_single_use_zone_bound_and_expire() {
        let d = TempDir::new();
        let pki = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let reg = Registry::open(d.path()).unwrap();
        let issue = |id: &str| pki.issue_agent_cert(&csr(), "z1", id, H);
        let secret = reg.create_enroll_token("web-1", "z1", H, NOW).unwrap();
        let key = new_key();
        // wrong zone, expired, wrong secret
        assert!(matches!(
            reg.enroll(&secret, "z2", &key, NOW, issue),
            Err(EnrollError::Rejected)
        ));
        assert!(matches!(
            reg.enroll(&secret, "z1", &key, NOW + 3_600_000, issue),
            Err(EnrollError::Rejected)
        ));
        assert!(matches!(
            reg.enroll(&[7u8; 32], "z1", &key, NOW, issue),
            Err(EnrollError::Rejected)
        ));
        assert!(matches!(
            reg.enroll(&[7u8; 5], "z1", &key, NOW, issue),
            Err(EnrollError::Rejected)
        ));
        let done = reg.enroll(&secret, "z1", &key, NOW, issue).unwrap();
        assert!(done.agent_id.starts_with("ag-"));
        let active = reg.active(&done.agent_id).unwrap();
        assert_eq!(active.name, "web-1");
        assert_eq!(active.key, key);
        // One-time token
        assert!(matches!(
            reg.enroll(&secret, "z1", &new_key(), NOW, issue),
            Err(EnrollError::Rejected)
        ));
        // the same key cannot be registered twice
        let s2 = reg.create_enroll_token("web-2", "z1", H, NOW).unwrap();
        assert!(matches!(
            reg.enroll(&s2, "z1", &key, NOW, issue),
            Err(EnrollError::Rejected)
        ));
    }

    #[test]
    fn revoke_takes_effect_for_another_handle_and_blocks_renewal() {
        let d = TempDir::new();
        let pki = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let daemon = Registry::open(d.path()).unwrap();
        let cli = Registry::open(d.path()).unwrap();
        let secret = cli.create_enroll_token("a", "z1", H, NOW).unwrap();
        let done = daemon
            .enroll(&secret, "z1", &new_key(), NOW, |id| {
                pki.issue_agent_cert(&csr(), "z1", id, H)
            })
            .unwrap();
        assert!(daemon.active(&done.agent_id).is_some());
        assert!(daemon
            .renew(&done.agent_id, || pki.issue_agent_cert(
                &csr(),
                "z1",
                &done.agent_id,
                H
            ))
            .unwrap()
            .is_some());
        cli.revoke("a", NOW + 1).unwrap();
        assert!(daemon.active(&done.agent_id).is_none());
        assert!(daemon
            .renew(&done.agent_id, || pki.issue_agent_cert(
                &csr(),
                "z1",
                &done.agent_id,
                H
            ))
            .unwrap()
            .is_none());
        assert!(cli.revoke("a", NOW + 2).is_err());
        let (agents, tokens) = cli.list().unwrap();
        assert_eq!((agents.len(), tokens.len()), (1, 1));
        assert!(agents[0].revoked_ms.is_some());
    }

    #[test]
    fn active_names_are_unique_and_revoke_by_name_hits_all_active() {
        let d = TempDir::new();
        let pki = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let reg = Registry::open(d.path()).unwrap();
        let issue = |id: &str| pki.issue_agent_cert(&csr(), "z1", id, H);
        let s1 = reg.create_enroll_token("web", "z1", H, NOW).unwrap();
        // open token of the same name: error
        assert!(reg.create_enroll_token("web", "z1", H, NOW).is_err());
        let a1 = reg.enroll(&s1, "z1", &new_key(), NOW, issue).unwrap();
        // active agent of the same name: error
        assert!(reg.create_enroll_token("web", "z1", H, NOW + 1).is_err());
        // an expired open token does not block the name
        let _old = reg
            .create_enroll_token("exp", "z1", Duration::from_secs(1), NOW)
            .unwrap();
        reg.create_enroll_token("exp", "z1", H, NOW + 5_000)
            .unwrap();
        // older register with duplicates: two active agents of the same name
        let path = d.path().join("agents/agents.json");
        let mut f: RegistryFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut dup = f.agents[0].clone();
        dup.id = "ag-dup".into();
        dup.key_id = "00".repeat(32);
        f.agents.push(dup);
        std::fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
        let revoked = reg.revoke("web", NOW + 10).unwrap();
        assert_eq!(revoked.len(), 2);
        assert!(reg.active(&a1.agent_id).is_none());
        assert!(reg.revoke("web", NOW + 11).is_err());
        // after revocation the name is free again
        reg.create_enroll_token("web", "z1", H, NOW + 12).unwrap();
        // exactly one agent by ID
        let s2 = reg.create_enroll_token("other", "z1", H, NOW).unwrap();
        let a2 = reg.enroll(&s2, "z1", &new_key(), NOW, issue).unwrap();
        let one = reg.revoke(&a2.agent_id, NOW + 20).unwrap();
        assert_eq!(one.len(), 1);
    }

    #[test]
    fn enrollment_refuses_a_name_that_is_active_already() {
        let d = TempDir::new();
        let pki = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let reg = Registry::open(d.path()).unwrap();
        let issue = |id: &str| pki.issue_agent_cert(&csr(), "z1", id, H);
        let s1 = reg.create_enroll_token("n", "z1", H, NOW).unwrap();
        reg.enroll(&s1, "z1", &new_key(), NOW, issue).unwrap();
        // Token of the same name injected via file change (past the creation
        // check): the redemption check still applies.
        let path = d.path().join("agents/agents.json");
        let mut f: RegistryFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut t = f.tokens[0].clone();
        let secret = [9u8; 32];
        t.id = "x".into();
        t.hash = hex(&token_hash(&secret));
        t.used_ms = None;
        t.used_by = None;
        t.expires_ms = NOW + 10_000_000;
        f.tokens.push(t);
        std::fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
        assert!(matches!(
            reg.enroll(&secret, "z1", &new_key(), NOW + 1, issue),
            Err(EnrollError::Rejected)
        ));
    }

    #[test]
    fn unknown_tokens_are_rejected_without_taking_the_lock() {
        let d = TempDir::new();
        let pki = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let reg = Registry::open(d.path()).unwrap();
        let issue = |id: &str| pki.issue_agent_cert(&csr(), "z1", id, H);
        let secret = reg.create_enroll_token("a", "z1", H, NOW).unwrap();
        // The lock is held by another instance: a wrong token is still
        // rejected immediately (no waiting for `flock`).
        let guard = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(d.path().join("agents/agents.lock"))
            .unwrap();
        rustix::fs::flock(&guard, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
        let started = std::time::Instant::now();
        for _ in 0..50 {
            assert!(matches!(
                reg.enroll(&[1u8; 32], "z1", &new_key(), NOW, issue),
                Err(EnrollError::Rejected)
            ));
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(guard);
        // the correct token still works
        reg.enroll(&secret, "z1", &new_key(), NOW, issue).unwrap();
    }

    #[test]
    fn corrupt_registry_has_no_active_agents() {
        let d = TempDir::new();
        let pki = AgentPki::load_or_create(d.path(), &names()).unwrap();
        let reg = Registry::open(d.path()).unwrap();
        let secret = reg.create_enroll_token("a", "z1", H, NOW).unwrap();
        let done = reg
            .enroll(&secret, "z1", &new_key(), NOW, |id| {
                pki.issue_agent_cert(&csr(), "z1", id, H)
            })
            .unwrap();
        assert!(reg.active(&done.agent_id).is_some());
        std::fs::write(d.path().join("agents/agents.json"), b"{x").unwrap();
        assert!(reg.active(&done.agent_id).is_none());
    }
}
