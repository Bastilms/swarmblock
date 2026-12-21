//! `swarmblock-master init`: legt Datenverzeichnis, Datenbank, CA, Signatur-
//! und TLS-Schluessel sowie die Standardzone an (nur einmal).

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::{HybridKeyPair, KeyId};
use swarmblock_core::pki::{CertificateAuthority, Identity};

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::identity::{STATE_MASTER_ID, STATE_SERVER_CERT};
use crate::keystore::{FileKeyStore, KeyStore};
use crate::store::{AuditLog, NewAuditEvent, SqliteOptions, SqliteStore, StateStore, ZoneStore};
use crate::util::{hex, now_millis};

/// Name der Standardzone.
pub const DEFAULT_ZONE: &str = "default";
/// Name der Marker-Datei, die waehrend `init` im Datenverzeichnis liegt.
pub const INIT_MARKER: &str = ".init-incomplete";
/// Gueltigkeit des Serverzertifikats.
pub(crate) const SERVER_CERT_VALIDITY: Duration = Duration::from_secs(365 * 86_400);

/// Ergebnis von [`init`].
#[derive(Debug, Clone)]
pub struct InitReport {
    /// Master-ID.
    pub master_id: String,
    /// Fingerprint des CA-Zertifikats.
    pub ca_fingerprint: [u8; 32],
    /// Key-ID des hybriden Master-Schluessels.
    pub master_key_id: KeyId,
}

/// Keystore gemaess Konfiguration.
#[must_use]
pub fn open_keystore(cfg: &MasterConfig) -> FileKeyStore {
    FileKeyStore::new(cfg.keystore_dir(), cfg.passphrase_source())
}

/// Oeffnet die vorhandene Datenbank (`NotInitialized`, falls es sie nicht gibt)
/// und prueft die gespeicherte Master-ID gegen die Konfiguration.
pub async fn open_initialized_store(cfg: &MasterConfig) -> Result<SqliteStore, MasterError> {
    if !cfg.db_path().is_file() {
        return Err(MasterError::NotInitialized);
    }
    let store = SqliteStore::open(&cfg.db_path(), SqliteOptions::default()).await?;
    match store.get_state(STATE_MASTER_ID).await? {
        Some(id) if id == cfg.master_id => Ok(store),
        Some(_) => {
            store.close().await;
            Err(MasterError::Invalid(
                "master_id in configuration differs from the initialized master".into(),
            ))
        }
        None => {
            store.close().await;
            Err(MasterError::NotInitialized)
        }
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<(), MasterError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<(), MasterError> {
    std::fs::create_dir_all(dir)?;
    Ok(())
}

fn create_marker(path: &Path) -> Result<(), MasterError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    file.sync_all()?;
    Ok(())
}

async fn remove_database_files(cfg: &MasterConfig) -> Result<(), MasterError> {
    let db = cfg.db_path();
    let names = ["", "-wal", "-shm"].map(|suffix| {
        let mut p = db.clone().into_os_string();
        p.push(suffix);
        PathBuf::from(p)
    });
    tokio::task::spawn_blocking(move || {
        for p in names {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(MasterError::Io(e)),
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| MasterError::Invalid("cleanup task failed".into()))?
}

/// Initialisiert den Master (ohne Aufraeumen, siehe [`init_with`]).
pub async fn init(cfg: &MasterConfig) -> Result<InitReport, MasterError> {
    init_with(cfg, false).await
}

/// Initialisiert den Master. Bricht mit [`MasterError::AlreadyInitialized`]
/// ab, wenn Datenbank oder Schluesselmaterial schon existieren.
///
/// Waehrend der Einrichtung liegt `data_dir/.init-incomplete`; scheitert
/// `init`, bleibt die Datei liegen. Mit `force_cleanup` werden Datenbank und
/// Keystore-Eintraege eines solchen abgebrochenen Laufs entfernt (nur wenn die
/// Marker-Datei existiert) und die Einrichtung beginnt neu.
pub async fn init_with(cfg: &MasterConfig, force_cleanup: bool) -> Result<InitReport, MasterError> {
    cfg.validate()?;
    let keystore = open_keystore(cfg);
    let marker = cfg.data_dir.join(INIT_MARKER);
    let incomplete = marker.exists();
    if incomplete && force_cleanup {
        remove_database_files(cfg).await?;
        keystore.remove_all_entries().await?;
        std::fs::remove_file(&marker)?;
    } else if incomplete {
        return Err(MasterError::Invalid(
            "a previous init did not finish; rerun with --force-cleanup to discard its partial state"
                .into(),
        ));
    } else if cfg.db_path().exists() || keystore.load_ca().await?.is_some() {
        return Err(MasterError::AlreadyInitialized);
    }
    create_private_dir(&cfg.data_dir)?;
    create_marker(&marker)?;

    // Alles Material zuerst erzeugen, dann persistieren.
    let ca = CertificateAuthority::generate(&cfg.master_id)?;
    let signing_key = HybridKeyPair::generate()?;
    let (dns, ips) = cfg.server_sans();
    let (server_cert, tls_key) = ca.issue_server_cert(
        &Identity::Master {
            master_id: cfg.master_id.clone(),
        },
        &dns,
        &ips,
        SERVER_CERT_VALIDITY,
    )?;
    let ca_fingerprint = cert_fingerprint(ca.cert_der());
    let master_key_id = signing_key.key_id();

    keystore.store_ca(&ca).await?;
    keystore.store_signing_key(&signing_key).await?;
    keystore.store_tls_key(&tls_key).await?;
    crate::users::UserKey::load_or_create(&keystore).await?;

    let store = SqliteStore::open(&cfg.db_path(), SqliteOptions::default()).await?;
    let now = now_millis();
    store.set_state(STATE_MASTER_ID, &cfg.master_id).await?;
    store
        .set_state(STATE_SERVER_CERT, &STANDARD.encode(&server_cert))
        .await?;
    store.create_zone(DEFAULT_ZONE, "{}", now).await?;
    store
        .append(&NewAuditEvent {
            at: now,
            actor: "cli".into(),
            action: "master.init".into(),
            target: Some(cfg.master_id.clone()),
            details: serde_json::json!({
                "ca_fingerprint": hex(&ca_fingerprint),
                "master_key_id": master_key_id.to_string(),
                "default_zone": DEFAULT_ZONE,
            }),
        })
        .await?;
    store.close().await;
    std::fs::remove_file(&marker)?;
    Ok(InitReport {
        master_id: cfg.master_id.clone(),
        ca_fingerprint,
        master_key_id,
    })
}

/// CA-Zertifikat des Masters als PEM (oeffentliche Daten; zum Pinnen durch Clients/CLI).
pub async fn export_ca_pem(cfg: &MasterConfig) -> Result<String, MasterError> {
    let ca = open_keystore(cfg)
        .load_ca()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    let b64 = STANDARD.encode(ca.cert_der());
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(chunk));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Ok(pem)
}
