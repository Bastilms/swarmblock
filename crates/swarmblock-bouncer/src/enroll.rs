//! Enrollment (role `bouncer`) and loading of the credentials.
//!
//! Flow as for the client: parse the token, locally generate the hybrid key and the TLS
//! key including CSR, enrollment connection with CA pinning by fingerprint from the
//! token and checking of the master key against the `master_key_id`, proof of
//! possession (`CTX_ENROLL`), call `Enroll`. The CA from the response is only adopted
//! if the fingerprint matches. Only then is it stored (key files 0600 under
//! `state_dir/keys`, directories 0700, atomically; pinned values under
//! `state_dir/pinned`). The bouncer is then `pending` until an administrator
//! releases it.

use std::path::Path;
use std::sync::Arc;

use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey, CTX_ENROLL};
use swarmblock_core::enroll_token::EnrollmentToken;
use swarmblock_core::pki::{
    cert_matches_key, cert_validity, generate_csr, identity_from_cert_der, Identity,
};
use swarmblock_core::tls;
use swarmblock_core::transport::connect_enrollment;
use swarmblock_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use swarmblock_proto::v1::EnrollRequest;

use crate::config::{resolve_addrs, BouncerConfig};
use crate::error::{BouncerError, Result};
use swarmblock_core::fsutil::{ensure_private_dir_root_any_owner, sync_dir, write_atomic};

const HYBRID_SEED_FILE: &str = "hybrid.seed";
const TLS_KEY_FILE: &str = "tls.key.der";
const CERT_FILE: &str = "bouncer.crt.der";
/// Intermediate state of a renewal (new key and new certificate) until both are
/// completely written.
const NEXT_SUFFIX: &str = ".next";
const MASTER_KEY_FILE: &str = "master.key";
const CA_FILE: &str = "ca.der";
const ZONE_FILE: &str = "zone";
const ID_FILE: &str = "bouncer_id";

/// Result of a successful enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// Bouncer ID assigned by the master.
    pub bouncer_id: String,
    /// Zone.
    pub zone_id: String,
}

/// Credentials of an enrolled bouncer.
pub struct Credentials {
    /// Hybrid key pair.
    pub hybrid: Arc<HybridKeyPair>,
    /// Certificate (DER).
    pub cert_der: Vec<u8>,
    /// TLS key (PKCS#8, DER).
    pub tls_key_pkcs8: Vec<u8>,
    /// Pinned master CA (DER).
    pub ca_der: Vec<u8>,
    /// Pinned master key.
    pub master_key: HybridPublicKey,
    /// Zone.
    pub zone_id: String,
    /// Bouncer ID.
    pub bouncer_id: String,
}

fn read(dir: &std::path::Path, name: &str) -> Result<Vec<u8>> {
    std::fs::read(dir.join(name)).map_err(|e| {
        BouncerError::Config(format!(
            "cannot read {}: {e} (run `swarmblock-bouncer enroll` first)",
            dir.join(name).display()
        ))
    })
}

fn text(b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(|_| BouncerError::Config("pinned value is not UTF-8".into()))
}

fn next_path(keys_dir: &Path, name: &str) -> std::path::PathBuf {
    keys_dir.join(format!("{name}{NEXT_SUFFIX}"))
}

/// Stores key and certificate of a renewal, so that an abort at any point leaves a
/// matching pair behind: first it is checked that certificate and key belong
/// together, then both are written completely as `*.next` (each atomically, 0600),
/// then key and certificate are renamed (each with `fsync` of the directory).
/// [`recover_pending_renewal`] completes an interrupted exchange on the next load.
pub(crate) fn install_renewed(keys_dir: &Path, cert_der: &[u8], key_pkcs8: &[u8]) -> Result<()> {
    if !cert_matches_key(cert_der, key_pkcs8) {
        return Err(BouncerError::Config(
            "the renewed certificate does not match the renewed key".into(),
        ));
    }
    write_atomic(&next_path(keys_dir, TLS_KEY_FILE), key_pkcs8, 0o600)?;
    write_atomic(&next_path(keys_dir, CERT_FILE), cert_der, 0o600)?;
    recover_pending_renewal(keys_dir)
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(d) => Ok(Some(d)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn rename_synced(from: &Path, to: &Path, dir: &Path) -> Result<()> {
    std::fs::rename(from, to)?;
    sync_dir(dir).map_err(BouncerError::from)
}

fn remove_synced(path: &Path, dir: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    sync_dir(dir).map_err(BouncerError::from)
}

/// Completes an interrupted exchange. Only a matching pair is adopted
/// (`cert_matches_key`):
///
/// * both `*.next` present and matching: adopt key, then certificate;
/// * only `key.next` (write incomplete): discard if the active pair matches;
/// * only `cert.next` (key already adopted): adopt if it matches the active
///   key, otherwise (foreign certificate) discard if the active pair matches;
/// * `*.next` not matching: discard if the active pair matches.
///
/// If neither a `*.next` pair nor the active pair is consistent, the result is an error
/// with a note about re-enrollment; nothing is deleted.
pub(crate) fn recover_pending_renewal(keys_dir: &Path) -> Result<()> {
    let (key_p, cert_p) = (keys_dir.join(TLS_KEY_FILE), keys_dir.join(CERT_FILE));
    let (key_n, cert_n) = (
        next_path(keys_dir, TLS_KEY_FILE),
        next_path(keys_dir, CERT_FILE),
    );
    let (next_key, next_cert) = (read_optional(&key_n)?, read_optional(&cert_n)?);
    if next_key.is_none() && next_cert.is_none() {
        return Ok(());
    }
    let (active_key, active_cert) = (read_optional(&key_p)?, read_optional(&cert_p)?);
    let active_ok = matches!(
        (&active_cert, &active_key),
        (Some(c), Some(k)) if cert_matches_key(c, k)
    );
    let inconsistent = || {
        BouncerError::Config(format!(
            "the key and certificate in {} are inconsistent after an interrupted certificate \
             renewal; re-enrollment is required (remove the state directory and run \
             `swarmblock-bouncer enroll` with a new token)",
            keys_dir.display()
        ))
    };
    match (next_key, next_cert) {
        (Some(nk), Some(nc)) if cert_matches_key(&nc, &nk) => {
            rename_synced(&key_n, &key_p, keys_dir)?;
            rename_synced(&cert_n, &cert_p, keys_dir)?;
        }
        (None, Some(nc))
            if active_key
                .as_deref()
                .is_some_and(|k| cert_matches_key(&nc, k)) =>
        {
            rename_synced(&cert_n, &cert_p, keys_dir)?;
        }
        _ if active_ok => {
            remove_synced(&key_n, keys_dir)?;
            remove_synced(&cert_n, keys_dir)?;
        }
        _ => return Err(inconsistent()),
    }
    Ok(())
}

impl Credentials {
    /// Expiry time of the certificate (Unix milliseconds).
    pub fn not_after_ms(&self) -> Result<i64> {
        Ok(cert_validity(&self.cert_der)
            .map_err(|e| BouncerError::Config(format!("unreadable bouncer certificate: {e}")))?
            .not_after_ms)
    }

    /// Error with a clear note if the certificate has expired at time `now_ms`:
    /// renewal is then no longer possible (it requires a valid certificate), the
    /// bouncer must re-enroll.
    pub fn ensure_not_expired(&self, now_ms: i64) -> Result<()> {
        let not_after = self.not_after_ms()?;
        if now_ms >= not_after {
            return Err(BouncerError::Config(format!(
                "the bouncer certificate expired at unix time {not_after} ms and was not \
                 renewed; re-enrollment is required (remove the state directory and run \
                 `swarmblock-bouncer enroll` with a new token)"
            )));
        }
        Ok(())
    }

    /// Loads the credentials from `state_dir`.
    pub fn load(cfg: &BouncerConfig) -> Result<Self> {
        let (keys, pinned) = (cfg.keys_dir(), cfg.pinned_dir());
        recover_pending_renewal(&keys)?;
        let master_key = HybridPublicKey::from_bytes(&read(&pinned, MASTER_KEY_FILE)?)
            .map_err(|e| BouncerError::Config(format!("invalid pinned master key: {e}")))?;
        let hybrid = HybridKeyPair::from_seed(&read(&keys, HYBRID_SEED_FILE)?)
            .map_err(|e| BouncerError::Config(format!("invalid hybrid key: {e}")))?;
        Ok(Self {
            hybrid: Arc::new(hybrid),
            cert_der: read(&keys, CERT_FILE)?,
            tls_key_pkcs8: read(&keys, TLS_KEY_FILE)?,
            ca_der: read(&pinned, CA_FILE)?,
            master_key,
            zone_id: text(read(&pinned, ZONE_FILE)?)?,
            bouncer_id: text(read(&pinned, ID_FILE)?)?,
        })
    }
}

/// Zone of the enrolled bouncer (read only; for the management CLI).
pub fn read_zone(cfg: &BouncerConfig) -> Result<String> {
    text(read(&cfg.pinned_dir(), ZONE_FILE)?)
}

fn enroll_err(what: &str) -> BouncerError {
    BouncerError::Network(format!("enrollment failed: {what}"))
}

/// Performs the enrollment. `endpoint_override` (`host:port`) replaces the endpoint
/// from the token (for tests).
pub async fn enroll(
    cfg: &BouncerConfig,
    token_text: &str,
    endpoint_override: Option<&str>,
) -> Result<Enrolled> {
    let token = EnrollmentToken::parse(token_text.trim())
        .map_err(|e| BouncerError::Config(format!("invalid enrollment token: {e}")))?;
    ensure_private_dir_root_any_owner(&cfg.state_dir)?;
    let (keys_dir, pinned_dir) = (cfg.keys_dir(), cfg.pinned_dir());
    ensure_private_dir_root_any_owner(&keys_dir)?;
    ensure_private_dir_root_any_owner(&pinned_dir)?;
    if pinned_dir.join(ID_FILE).exists() {
        return Err(BouncerError::Config(format!(
            "already enrolled (state in {}); remove it to enroll again",
            cfg.state_dir.display()
        )));
    }

    let key = Arc::new(
        HybridKeyPair::generate()
            .map_err(|e| BouncerError::Config(format!("key generation: {e}")))?,
    );
    let (csr, tls_key) = generate_csr(&Identity::Bouncer {
        zone_id: token.zone_id.clone(),
        bouncer_id: "hint".into(),
    })
    .map_err(|e| BouncerError::Config(format!("csr generation: {e}")))?;

    let endpoint = endpoint_override.unwrap_or(&token.endpoint);
    let uri = format!("http://{endpoint}");
    let tls_cfg = tls::enrollment_client_config_pinned(token.master_ca_fingerprint)
        .map_err(|e| BouncerError::Tls(e.to_string()))?;
    let mut connected = None;
    let mut last_err = None;
    for addr in resolve_addrs(endpoint).await? {
        match connect_enrollment(
            &uri,
            addr,
            tls_cfg.clone(),
            key.clone(),
            token.master_key_id,
        )
        .await
        {
            Ok(c) => {
                connected = Some(c);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let (channel, master_key, exporter) = connected.ok_or_else(|| {
        BouncerError::Network(format!(
            "cannot connect to the enrollment endpoint {endpoint}: {}",
            last_err.map_or_else(|| "no address".into(), |e| e.to_string())
        ))
    })?;
    if master_key.key_id() != token.master_key_id {
        return Err(enroll_err("master key does not match the token"));
    }

    let pk = key.public_key().to_bytes();
    let mut msg = Vec::with_capacity(64 + pk.len() + exporter.len());
    msg.extend_from_slice(blake3::hash(&*token.secret).as_bytes());
    msg.extend_from_slice(blake3::hash(&csr).as_bytes());
    msg.extend_from_slice(&pk);
    msg.extend_from_slice(&exporter);
    let proof = key
        .sign(CTX_ENROLL, &msg)
        .map_err(|e| BouncerError::Config(format!("signing the enrollment proof: {e}")))?
        .to_bytes();
    let resp = EnrollmentServiceClient::new(channel)
        .enroll(EnrollRequest {
            token: token.secret.to_vec(),
            csr_der: csr,
            hybrid_public_key: pk,
            proof,
        })
        .await
        .map_err(|s| BouncerError::Network(format!("enrollment rejected: {}", s.code())))?
        .into_inner();

    let ca_der = resp
        .ca_chain_der
        .iter()
        .find(|c| cert_fingerprint(c) == token.master_ca_fingerprint)
        .cloned()
        .ok_or_else(|| enroll_err("no CA certificate matches the token fingerprint"))?;
    if resp.master_hybrid_public_key != master_key.to_bytes() {
        return Err(enroll_err(
            "master key in the response differs from the handshake",
        ));
    }
    let (zone_id, bouncer_id) = match identity_from_cert_der(&resp.client_cert_der) {
        Ok(Identity::Bouncer {
            zone_id,
            bouncer_id,
        }) => (zone_id, bouncer_id),
        _ => return Err(enroll_err("certificate does not carry a bouncer identity")),
    };
    if zone_id != token.zone_id {
        return Err(enroll_err("certificate zone differs from the token"));
    }
    tls::client_config(
        &ca_der,
        std::slice::from_ref(&resp.client_cert_der),
        &tls_key,
    )
    .map_err(|e| enroll_err(&format!("certificate/key check: {e}")))?;

    let seed = key
        .to_seed()
        .map_err(|e| BouncerError::Config(format!("exporting the hybrid key: {e}")))?;
    write_atomic(&keys_dir.join(HYBRID_SEED_FILE), &seed[..], 0o600)?;
    write_atomic(&keys_dir.join(TLS_KEY_FILE), &tls_key, 0o600)?;
    write_atomic(&keys_dir.join(CERT_FILE), &resp.client_cert_der, 0o600)?;
    write_atomic(
        &pinned_dir.join(MASTER_KEY_FILE),
        &master_key.to_bytes(),
        0o600,
    )?;
    write_atomic(&pinned_dir.join(CA_FILE), &ca_der, 0o600)?;
    write_atomic(&pinned_dir.join(ZONE_FILE), zone_id.as_bytes(), 0o600)?;
    // Last: only then does the bouncer count as enrolled.
    write_atomic(&pinned_dir.join(ID_FILE), bouncer_id.as_bytes(), 0o600)?;
    Ok(Enrolled {
        bouncer_id,
        zone_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use swarmblock_core::fsutil::ensure_private_dir;

    /// Matching (certificate, key) pair.
    fn pair() -> (Vec<u8>, Vec<u8>) {
        let ca = swarmblock_core::pki::CertificateAuthority::generate("m1").unwrap();
        let id = Identity::Bouncer {
            zone_id: "z".into(),
            bouncer_id: "b".into(),
        };
        let (csr, key) = generate_csr(&id).unwrap();
        let cert = ca
            .issue_from_csr(&csr, &id, std::time::Duration::from_secs(3600))
            .unwrap();
        (cert, key.to_vec())
    }

    fn setup() -> (crate::fsutil::TempDir, std::path::PathBuf, Vec<u8>, Vec<u8>) {
        let t = crate::fsutil::TempDir::new();
        let keys = t.path().join("keys");
        ensure_private_dir(&keys).unwrap();
        let (cert, key) = pair();
        std::fs::write(keys.join(TLS_KEY_FILE), &key).unwrap();
        std::fs::write(keys.join(CERT_FILE), &cert).unwrap();
        (t, keys, cert, key)
    }

    fn state(keys: &Path) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(keys.join(TLS_KEY_FILE)).unwrap(),
            std::fs::read(keys.join(CERT_FILE)).unwrap(),
        )
    }

    fn put_next(keys: &Path, cert: Option<&[u8]>, key: Option<&[u8]>) {
        if let Some(k) = key {
            write_atomic(&next_path(keys, TLS_KEY_FILE), k, 0o600).unwrap();
        }
        if let Some(c) = cert {
            write_atomic(&next_path(keys, CERT_FILE), c, 0o600).unwrap();
        }
    }

    fn no_next(keys: &Path) -> bool {
        !next_path(keys, TLS_KEY_FILE).exists() && !next_path(keys, CERT_FILE).exists()
    }

    #[test]
    fn full_renewal_installs_pair_with_0600() {
        let (_t, keys, _c, _k) = setup();
        let (cert2, key2) = pair();
        install_renewed(&keys, &cert2, &key2).unwrap();
        assert_eq!(state(&keys), (key2, cert2));
        assert!(no_next(&keys));
        for f in [TLS_KEY_FILE, CERT_FILE] {
            let mode = std::fs::metadata(keys.join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn install_renewed_rejects_mismatched_pair() {
        let (_t, keys, cert, key) = setup();
        let (cert2, _key2) = pair();
        assert!(install_renewed(&keys, &cert2, &key).is_err());
        assert_eq!(state(&keys), (key, cert));
        assert!(no_next(&keys));
    }

    #[test]
    fn crash_before_any_rename_completes_with_new_pair() {
        let (_t, keys, _c, _k) = setup();
        let (cert2, key2) = pair();
        put_next(&keys, Some(&cert2), Some(&key2));
        recover_pending_renewal(&keys).unwrap();
        assert_eq!(state(&keys), (key2, cert2));
        assert!(no_next(&keys));
    }

    #[test]
    fn crash_after_first_rename_completes_with_new_pair() {
        let (_t, keys, _c, _k) = setup();
        let (cert2, key2) = pair();
        // Key already adopted, new certificate still as .next.
        std::fs::write(keys.join(TLS_KEY_FILE), &key2).unwrap();
        put_next(&keys, Some(&cert2), None);
        recover_pending_renewal(&keys).unwrap();
        assert_eq!(state(&keys), (key2, cert2));
        assert!(no_next(&keys));
    }

    #[test]
    fn incomplete_next_key_is_discarded_when_active_pair_is_consistent() {
        let (_t, keys, cert, key) = setup();
        let (_c2, key2) = pair();
        put_next(&keys, None, Some(&key2));
        recover_pending_renewal(&keys).unwrap();
        assert_eq!(state(&keys), (key, cert));
        assert!(no_next(&keys));
    }

    #[test]
    fn foreign_next_cert_is_discarded_when_active_pair_is_consistent() {
        let (_t, keys, cert, key) = setup();
        let (foreign, _fk) = pair();
        put_next(&keys, Some(&foreign), None);
        recover_pending_renewal(&keys).unwrap();
        assert_eq!(state(&keys), (key, cert));
        assert!(no_next(&keys));
    }

    #[test]
    fn mismatched_next_pair_is_discarded_when_active_pair_is_consistent() {
        let (_t, keys, cert, key) = setup();
        let ((foreign, _), (_, key2)) = (pair(), pair());
        put_next(&keys, Some(&foreign), Some(&key2));
        recover_pending_renewal(&keys).unwrap();
        assert_eq!(state(&keys), (key, cert));
        assert!(no_next(&keys));
    }

    #[test]
    fn inconsistent_state_is_an_error_and_deletes_nothing() {
        let (_t, keys, _c, _k) = setup();
        // The active key no longer belongs to the active certificate (e.g. key
        // adopted, but the .next certificate is foreign).
        let (_c2, key2) = pair();
        let (foreign, _) = pair();
        std::fs::write(keys.join(TLS_KEY_FILE), &key2).unwrap();
        put_next(&keys, Some(&foreign), None);
        let e = recover_pending_renewal(&keys).unwrap_err().to_string();
        assert!(e.contains("re-enrollment is required"), "{e}");
        assert!(next_path(&keys, CERT_FILE).exists());
        // Only .next key with a defective active pair: likewise an error.
        std::fs::remove_file(next_path(&keys, CERT_FILE)).unwrap();
        put_next(&keys, None, Some(&key2));
        assert!(recover_pending_renewal(&keys).is_err());
        assert!(next_path(&keys, TLS_KEY_FILE).exists());
    }

    #[test]
    fn no_pending_files_is_a_noop() {
        let (_t, keys, cert, key) = setup();
        recover_pending_renewal(&keys).unwrap();
        assert_eq!(state(&keys), (key, cert));
    }
}
