//! Enrollment (TECH_STACK 5.2 "Enrollment") und Laden der Zugangsdaten.
//!
//! Ablauf: Token parsen, hybriden Schlüssel und Ed25519-TLS-Schlüssel samt
//! CSR lokal erzeugen, Enrollment-Verbindung mit CA-Pinning per Fingerprint aus
//! dem Token und Prüfung des Master-Schlüssels gegen die `master_key_id` des
//! Tokens, Proof-of-Possession (`CTX_ENROLL`), `Enroll` aufrufen. Die CA aus
//! der Antwort wird nur übernommen, wenn ihr Fingerprint dem Token entspricht.
//! Erst danach wird gespeichert (Schlüsseldateien 0600 unter `state_dir/keys`,
//! Verzeichnis 0700, atomar; gepinnte Werte in der Datenbank). Der Client ist
//! anschließend `pending`, bis ein Administrator ihn freigibt.
//!
//! `enroll` sollte als root ausgeführt werden: der Master-Schlüssel für den
//! Enforcer (`master_key_file`, Modus 0644) und sein Verzeichnis müssen
//! root-eigen sein. Der Enforcer lehnt die Datei sonst ab (Eigentümer-,
//! Rechte- und Symlink-Prüfung), damit ein kompromittierter Daemon-Benutzer
//! den Vertrauensanker nicht austauschen kann. Als root übergibt
//! [`hand_over_state`] danach `state_dir` samt Inhalt an den Dienstbenutzer
//! (Schlüssel 0600, Verzeichnisse 0700); `master.pub` bleibt root-eigen.

use std::os::unix::fs::PermissionsExt;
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

use crate::config::{resolve_addrs, ClientConfig};
use crate::error::{ClientError, Result};
use crate::fsutil::{ensure_private_dir, process_euid, sync_dir, write_atomic};
use crate::state::{PinnedItem, Store};

const HYBRID_SEED_FILE: &str = "hybrid.seed";
const TLS_KEY_FILE: &str = "tls.key.der";
const CERT_FILE: &str = "client.crt.der";
/// Zwischenstand einer Erneuerung (neuer Schlüssel und neues Zertifikat), bis beide
/// vollständig geschrieben sind.
const NEXT_SUFFIX: &str = ".next";

/// Ergebnis eines erfolgreichen Enrollments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// Vom Master vergebene Client-ID.
    pub client_id: String,
    /// Zone.
    pub zone_id: String,
}

/// Zugangsdaten eines enrollten Clients.
pub struct Credentials {
    /// Hybrides Schlüsselpaar (Signaturen, Kanalbindung).
    pub hybrid: Arc<HybridKeyPair>,
    /// Client-Zertifikat (DER).
    pub cert_der: Vec<u8>,
    /// Ed25519-TLS-Schlüssel (PKCS#8, DER).
    pub tls_key_pkcs8: Vec<u8>,
    /// Gepinnte Master-CA (DER).
    pub ca_der: Vec<u8>,
    /// Gepinnter hybrider Master-Schlüssel.
    pub master_key: HybridPublicKey,
    /// Zone.
    pub zone_id: String,
    /// Client-ID.
    pub client_id: String,
}

async fn pinned(store: &Store, item: PinnedItem, name: &str) -> Result<Vec<u8>> {
    store.get_pinned(item).await?.ok_or_else(|| {
        ClientError::Config(format!(
            "missing pinned {name}: run `swarmblock-client enroll` first"
        ))
    })
}

fn next_path(keys_dir: &Path, name: &str) -> std::path::PathBuf {
    keys_dir.join(format!("{name}{NEXT_SUFFIX}"))
}

/// Legt Schlüssel und Zertifikat einer Erneuerung ab, sodass ein Abbruch an jeder
/// Stelle ein zusammenpassendes Paar hinterlässt: Erst wird geprüft, dass Zertifikat und
/// Schlüssel zusammengehören, dann werden beide als `*.next` vollständig geschrieben
/// (je atomar, 0600), dann Schlüssel und Zertifikat umbenannt (jeweils mit `fsync` des
/// Verzeichnisses). [`recover_pending_renewal`] schließt einen unterbrochenen Austausch
/// beim nächsten Laden ab.
pub(crate) fn install_renewed(keys_dir: &Path, cert_der: &[u8], key_pkcs8: &[u8]) -> Result<()> {
    if !cert_matches_key(cert_der, key_pkcs8) {
        return Err(ClientError::Config(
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
    sync_dir(dir)
}

fn remove_synced(path: &Path, dir: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    sync_dir(dir)
}

/// Schließt einen unterbrochenen Austausch ab. Übernommen wird nur ein
/// zusammenpassendes Paar (`cert_matches_key`):
///
/// * beide `*.next` vorhanden und passend: Schlüssel, dann Zertifikat übernehmen;
/// * nur `key.next` (Schreiben unvollständig): verwerfen, wenn das aktive Paar passt;
/// * nur `cert.next` (Schlüssel schon übernommen): übernehmen, wenn es zum aktiven
///   Schlüssel passt, sonst (fremdes Zertifikat) verwerfen, wenn das aktive Paar passt;
/// * `*.next` unpassend: verwerfen, wenn das aktive Paar passt.
///
/// Ist weder ein `*.next`-Paar noch das aktive Paar konsistent, ist ein Fehler mit
/// Hinweis auf erneutes Enrollment die Folge; nichts wird gelöscht.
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
        ClientError::Config(format!(
            "the key and certificate in {} are inconsistent after an interrupted certificate \
             renewal; re-enrollment is required (remove the state directory and run \
             `swarmblock-client enroll` with a new token)",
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
    /// Zeitpunkt des Ablaufs des Zertifikats (Unix-Millisekunden).
    pub fn not_after_ms(&self) -> Result<i64> {
        Ok(cert_validity(&self.cert_der)
            .map_err(|e| ClientError::Config(format!("unreadable client certificate: {e}")))?
            .not_after_ms)
    }

    /// Fehler mit klarem Hinweis, wenn das Zertifikat zum Zeitpunkt `now_ms` abgelaufen
    /// ist: Eine Erneuerung ist dann nicht mehr möglich (sie braucht ein gültiges
    /// Zertifikat), der Client muss neu enrollt werden.
    pub fn ensure_not_expired(&self, now_ms: i64) -> Result<()> {
        let not_after = self.not_after_ms()?;
        if now_ms >= not_after {
            return Err(ClientError::Config(format!(
                "the client certificate expired at unix time {} ms and was not renewed; \
                 re-enrollment is required (remove the state directory and run \
                 `swarmblock-client enroll` with a new token)",
                not_after
            )));
        }
        Ok(())
    }

    /// Lädt die Zugangsdaten aus `state_dir/keys` und der Datenbank.
    pub async fn load(cfg: &ClientConfig, store: &Store) -> Result<Self> {
        let master_key =
            HybridPublicKey::from_bytes(&pinned(store, PinnedItem::MasterKey, "master key").await?)
                .map_err(|e| ClientError::Config(format!("invalid pinned master key: {e}")))?;
        let ca_der = pinned(store, PinnedItem::CaDer, "CA certificate").await?;
        let text = |b: Vec<u8>| {
            String::from_utf8(b)
                .map_err(|_| ClientError::Config("pinned value is not UTF-8".into()))
        };
        let zone_id = text(pinned(store, PinnedItem::Zone, "zone").await?)?;
        let client_id = text(pinned(store, PinnedItem::ClientId, "client id").await?)?;
        let keys = cfg.keys_dir();
        recover_pending_renewal(&keys)?;
        let read = |name: &str| {
            std::fs::read(keys.join(name)).map_err(|e| {
                ClientError::Config(format!("cannot read {}: {e}", keys.join(name).display()))
            })
        };
        let hybrid = HybridKeyPair::from_seed(&read(HYBRID_SEED_FILE)?)
            .map_err(|e| ClientError::Config(format!("invalid hybrid key: {e}")))?;
        Ok(Self {
            hybrid: Arc::new(hybrid),
            cert_der: read(CERT_FILE)?,
            tls_key_pkcs8: read(TLS_KEY_FILE)?,
            ca_der,
            master_key,
            zone_id,
            client_id,
        })
    }
}

fn enroll_err(what: &str) -> ClientError {
    ClientError::Network(format!("enrollment failed: {what}"))
}

/// Führt das Enrollment durch. `endpoint_override` (`host:port`) ersetzt den
/// Endpunkt aus dem Token (für Tests).
pub async fn enroll(
    cfg: &ClientConfig,
    token_text: &str,
    endpoint_override: Option<&str>,
) -> Result<Enrolled> {
    let token = EnrollmentToken::parse(token_text.trim())
        .map_err(|e| ClientError::Config(format!("invalid enrollment token: {e}")))?;

    // Vorbereiten, bevor das Token verbraucht wird.
    ensure_private_dir(&cfg.state_dir)?;
    let keys_dir = cfg.keys_dir();
    ensure_private_dir(&keys_dir)?;
    if let Some(parent) = cfg.master_key_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let store = Store::open(&cfg.db_path()).await?;
    if store.get_pinned(PinnedItem::ClientId).await?.is_some() {
        store.close().await;
        return Err(ClientError::Config(format!(
            "already enrolled (state in {}); remove it to enroll again",
            cfg.state_dir.display()
        )));
    }

    let key = Arc::new(
        HybridKeyPair::generate()
            .map_err(|e| ClientError::Config(format!("key generation: {e}")))?,
    );
    let (csr, tls_key) = generate_csr(&Identity::Client {
        zone_id: token.zone_id.clone(),
        client_id: "hint".into(),
    })
    .map_err(|e| ClientError::Config(format!("csr generation: {e}")))?;

    let endpoint = endpoint_override.unwrap_or(&token.endpoint);
    let uri = format!("http://{endpoint}");
    let tls_cfg = tls::enrollment_client_config_pinned(token.master_ca_fingerprint)
        .map_err(|e| ClientError::Tls(e.to_string()))?;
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
        ClientError::Network(format!(
            "cannot connect to the enrollment endpoint {endpoint}: {}",
            last_err.map_or_else(|| "no address".into(), |e| e.to_string())
        ))
    })?;
    if master_key.key_id() != token.master_key_id {
        return Err(enroll_err("master key does not match the token"));
    }

    // Proof-of-Possession wie `enroll.rs` des Masters.
    let pk = key.public_key().to_bytes();
    let mut msg = Vec::with_capacity(64 + pk.len() + exporter.len());
    msg.extend_from_slice(blake3::hash(&*token.secret).as_bytes());
    msg.extend_from_slice(blake3::hash(&csr).as_bytes());
    msg.extend_from_slice(&pk);
    msg.extend_from_slice(&exporter);
    let proof = key
        .sign(CTX_ENROLL, &msg)
        .map_err(|e| ClientError::Config(format!("signing the enrollment proof: {e}")))?
        .to_bytes();
    let resp = EnrollmentServiceClient::new(channel)
        .enroll(EnrollRequest {
            token: token.secret.to_vec(),
            csr_der: csr,
            hybrid_public_key: pk,
            proof,
        })
        .await
        .map_err(|s| ClientError::Network(format!("enrollment rejected: {}", s.code())))?
        .into_inner();

    // Antwort prüfen: CA nur bei passendem Fingerprint, Master-Schlüssel wie im Handshake.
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
    let (zone_id, client_id) = match identity_from_cert_der(&resp.client_cert_der) {
        Ok(Identity::Client { zone_id, client_id }) => (zone_id, client_id),
        _ => return Err(enroll_err("certificate does not carry a client identity")),
    };
    if zone_id != token.zone_id {
        return Err(enroll_err("certificate zone differs from the token"));
    }
    // Zertifikat und Schlüssel müssen zusammenpassen und zur CA führen.
    tls::client_config(
        &ca_der,
        std::slice::from_ref(&resp.client_cert_der),
        &tls_key,
    )
    .map_err(|e| enroll_err(&format!("certificate/key check: {e}")))?;

    // Speichern: Schlüsseldateien, Master-Schlüssel für den Enforcer, zuletzt
    // der Datenbankzustand (erst damit gilt der Client als enrollt).
    let seed = key
        .to_seed()
        .map_err(|e| ClientError::Config(format!("exporting the hybrid key: {e}")))?;
    write_atomic(&keys_dir.join(HYBRID_SEED_FILE), &seed[..], 0o600)?;
    write_atomic(&keys_dir.join(TLS_KEY_FILE), &tls_key, 0o600)?;
    write_atomic(&keys_dir.join(CERT_FILE), &resp.client_cert_der, 0o600)?;
    write_atomic(&cfg.master_key_file, &master_key.to_bytes(), 0o644)?;
    store
        .set_pinned(PinnedItem::MasterKey, &master_key.to_bytes())
        .await?;
    store.set_pinned(PinnedItem::CaDer, &ca_der).await?;
    store
        .set_pinned(PinnedItem::Zone, zone_id.as_bytes())
        .await?;
    store
        .set_pinned(PinnedItem::ClientId, client_id.as_bytes())
        .await?;
    store.close().await;
    Ok(Enrolled { client_id, zone_id })
}

/// Benutzer, dem der Zustand nach dem Enrollment gehört.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// UID.
    pub uid: u32,
    /// Primäre GID.
    pub gid: u32,
}

/// Sucht `name` in `passwd`-Text (`name:x:uid:gid:...`).
fn lookup_passwd(text: &str, name: &str) -> Option<Owner> {
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        if f.next()? != name {
            return None;
        }
        let uid = f.nth(1)?.parse().ok()?;
        let gid = f.next()?.parse().ok()?;
        Some(Owner { uid, gid })
    })
}

/// Löst einen Benutzernamen über `/etc/passwd` auf.
pub fn resolve_owner(name: &str) -> Result<Owner> {
    let text = std::fs::read_to_string("/etc/passwd")
        .map_err(|e| ClientError::Config(format!("cannot read /etc/passwd: {e}")))?;
    lookup_passwd(&text, name)
        .ok_or_else(|| ClientError::Config(format!("user {name:?} not found in /etc/passwd")))
}

fn chown_path(path: &Path, owner: &Owner, mode: u32) -> Result<()> {
    std::os::unix::fs::lchown(path, Some(owner.uid), Some(owner.gid))
        .map_err(|e| ClientError::Config(format!("chown {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn chown_tree(dir: &Path, owner: &Owner) -> Result<()> {
    chown_path(dir, owner, 0o700)?;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            chown_tree(&path, owner)?;
        } else if meta.is_file() {
            chown_path(&path, owner, 0o600)?;
        }
        // Symlinks und Sonderdateien werden nicht angefasst.
    }
    Ok(())
}

/// Übergibt `state_dir` samt Inhalt an `owner` (Verzeichnisse 0700, Dateien
/// 0600). `master_key_file` bleibt unverändert (root-eigen, 0644). Nur als
/// root möglich.
pub fn hand_over_state(cfg: &ClientConfig, owner: &Owner) -> Result<()> {
    if process_euid() != 0 {
        return Err(ClientError::Config(
            "changing the owner of the state directory requires root".into(),
        ));
    }
    chown_tree(&cfg.state_dir, owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::os::unix::fs::MetadataExt;

    /// Passendes (Zertifikat, Schlüssel)-Paar.
    fn pair() -> (Vec<u8>, Vec<u8>) {
        let ca = swarmblock_core::pki::CertificateAuthority::generate("m1").unwrap();
        let id = Identity::Client {
            zone_id: "z".into(),
            client_id: "c".into(),
        };
        let (csr, key) = generate_csr(&id).unwrap();
        let cert = ca
            .issue_from_csr(&csr, &id, std::time::Duration::from_secs(3600))
            .unwrap();
        (cert, key.to_vec())
    }

    fn setup() -> (TempDir, std::path::PathBuf, Vec<u8>, Vec<u8>) {
        let t = TempDir::new();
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
        // Schlüssel schon übernommen, neues Zertifikat noch als .next.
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
        // Aktiver Schlüssel gehört nicht mehr zum aktiven Zertifikat (z. B. Schlüssel
        // übernommen, aber .next-Zertifikat ist fremd).
        let (_c2, key2) = pair();
        let (foreign, _) = pair();
        std::fs::write(keys.join(TLS_KEY_FILE), &key2).unwrap();
        put_next(&keys, Some(&foreign), None);
        let e = recover_pending_renewal(&keys).unwrap_err().to_string();
        assert!(e.contains("re-enrollment is required"), "{e}");
        assert!(next_path(&keys, CERT_FILE).exists());
        // Nur .next-Schlüssel bei kaputtem aktiven Paar: ebenfalls Fehler.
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

    #[test]
    fn passwd_lookup() {
        let t = "root:x:0:0:root:/root:/bin/sh\nswarmblock:x:998:997::/var/lib/swarmblock:/usr/sbin/nologin\nbroken:x:abc:1:\n";
        assert_eq!(
            lookup_passwd(t, "swarmblock"),
            Some(Owner { uid: 998, gid: 997 })
        );
        assert_eq!(lookup_passwd(t, "root"), Some(Owner { uid: 0, gid: 0 }));
        assert_eq!(lookup_passwd(t, "broken"), None);
        assert_eq!(lookup_passwd(t, "swarm"), None);
        assert_eq!(lookup_passwd("", "root"), None);
    }

    #[test]
    fn hand_over_requires_root_and_chowns_as_root() {
        let t = TempDir::new();
        let state = t.path().join("state");
        let keys = state.join("keys");
        ensure_private_dir(&keys).unwrap();
        std::fs::write(keys.join("k"), b"x").unwrap();
        std::fs::write(state.join("state.db"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", state.join("link")).unwrap();
        let mk = t.path().join("master.pub");
        std::fs::write(&mk, b"x").unwrap();
        let toml = format!(
            "state_dir = \"{}\"\nmaster_key_file = \"{}\"\nscenario_package = \"/p\"\n[master]\nurl = \"http://h:1\"\naddr = \"h:1\"\n",
            state.display(),
            mk.display()
        );
        let cfg = ClientConfig::parse(&toml).unwrap();
        let me = Owner {
            uid: process_euid(),
            gid: 0,
        };
        if process_euid() != 0 {
            assert!(hand_over_state(&cfg, &me).is_err());
            return;
        }
        // Als root: echtes chown auf einen unprivilegierten Benutzer.
        let Ok(nobody) = resolve_owner("nobody") else {
            return;
        };
        let before = std::fs::metadata(&mk).unwrap().uid();
        hand_over_state(&cfg, &nobody).unwrap();
        for (p, mode) in [
            (state.clone(), 0o700),
            (keys.clone(), 0o700),
            (keys.join("k"), 0o600),
            (state.join("state.db"), 0o600),
        ] {
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!((m.uid(), m.gid()), (nobody.uid, nobody.gid), "{p:?}");
            assert_eq!(m.mode() & 0o777, mode, "{p:?}");
        }
        // Symlink-Ziel und master.pub bleiben unberührt.
        assert_eq!(std::fs::metadata("/etc/passwd").unwrap().uid(), 0);
        assert_eq!(std::fs::metadata(&mk).unwrap().uid(), before);
    }
}
