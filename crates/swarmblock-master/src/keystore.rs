//! Schluesselspeicher (Trait `KeyStore`, 2.3): CA, hybride Master-Signatur-
//! identitaet und TLS-Schluessel liegen in getrennten Eintraegen.
//!
//! `FileKeyStore`: je Eintrag eine Datei, AES-256-GCM, Schluessel per
//! Argon2id aus einer Passphrase (zufaelliges Salt je Datei).
//!
//! Dateiformat (alle Zahlen big-endian):
//! `"SWBK" | version u8 | m_cost_kib u32 | t_cost u32 | p_cost u32 |
//!  salt[16] | nonce[12] | ciphertext || tag[16]`.
//! Der gesamte Header und der Eintragsname sind als AAD authentifiziert
//! (Dateien lassen sich weder manipulieren noch zwischen Eintraegen tauschen).
//!
//! Passphrase: mindestens [`MIN_PASSPHRASE_CHARS`] Zeichen. Bevorzugt wird eine
//! Datei (`passphrase_file`, z. B. ein systemd-Credential); die Umgebungsvariable
//! ist ueber `/proc/<pid>/environ` fuer gleichnamige Nutzer lesbar und vererbt sich
//! an Kindprozesse.
//!
//! Dateipruefungen (Unix): Eintragsdateien, Passphrase-Datei und Keystore-
//! Verzeichnis werden mit `O_NOFOLLOW` geoeffnet (Symlinks werden abgelehnt) und
//! per `fstat` am offenen Handle geprueft: Eigentuemer root oder eigene UID;
//! Dateien ohne Rechte fuer Gruppe/Andere, das Verzeichnis nicht group-/world-writable.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::rand;
use swarmblock_core::crypto::{HybridKeyPair, HYBRID_SEED_LEN};
use swarmblock_core::pki::CertificateAuthority;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"SWBK";
const FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 4 + 1 + 12 + SALT_LEN + NONCE_LEN;
const MAX_FILE_LEN: u64 = 1024 * 1024;
/// Mindestlaenge der Passphrase in Zeichen.
pub const MIN_PASSPHRASE_CHARS: usize = 16;
const MAX_M_COST_KIB: u32 = 256 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 16;
/// Namen aller Eintraege (Dateien `<name>.enc`).
const ENTRY_NAMES: [&str; 4] = ["ca", "signing", "tls", "usersecret"];

/// Fehler des Schluesselspeichers.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// Dateisystemfehler.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Passphrase nicht verfuegbar oder unzulaessig.
    #[error("passphrase unavailable: {0}")]
    Passphrase(&'static str),
    /// Falsche Passphrase oder manipulierte Datei.
    #[error("decryption failed (wrong passphrase or corrupted file)")]
    Decrypt,
    /// Dateiformat ungueltig.
    #[error("invalid key file format: {0}")]
    Format(&'static str),
    /// Dateirechte zu weit (erwartet: keine Rechte fuer Gruppe/Andere).
    #[error("insecure permissions on {0}")]
    InsecurePermissions(PathBuf),
    /// Eigentuemer ist weder root noch der eigene Benutzer.
    #[error("{0} is not owned by root or the current user")]
    InsecureOwner(PathBuf),
    /// Kryptografischer Fehler (KDF, Zufall, AEAD).
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    /// Entschluesselter Inhalt ist kein gueltiger Schluessel.
    #[error("stored key material invalid")]
    InvalidKey,
    /// Hintergrund-Task fehlgeschlagen.
    #[error("background task failed")]
    Task,
}

/// Ergebnis des Schluesselspeichers.
pub type Result<T> = std::result::Result<T, KeyStoreError>;

/// Abstrakter Schluesselspeicher.
#[async_trait]
pub trait KeyStore: Send + Sync {
    /// Laedt die CA; `None`, falls nicht vorhanden.
    async fn load_ca(&self) -> Result<Option<CertificateAuthority>>;
    /// Speichert (ersetzt atomar) die CA.
    async fn store_ca(&self, ca: &CertificateAuthority) -> Result<()>;
    /// Laedt die hybride Master-Signaturidentitaet.
    async fn load_signing_key(&self) -> Result<Option<HybridKeyPair>>;
    /// Speichert die hybride Master-Signaturidentitaet.
    async fn store_signing_key(&self, key: &HybridKeyPair) -> Result<()>;
    /// Laedt den privaten TLS-Schluessel des Servers (PKCS#8, DER).
    async fn load_tls_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Speichert den privaten TLS-Schluessel (PKCS#8, DER).
    async fn store_tls_key(&self, pkcs8: &[u8]) -> Result<()>;
    /// Laedt den 256-Bit-Schluessel, mit dem Benutzergeheimnisse (TOTP) in der
    /// Datenbank verschluesselt werden.
    async fn load_user_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Legt diesen Schluessel (genau 32 Byte) exklusiv an: existiert bereits einer,
    /// bleibt er unveraendert und das Ergebnis ist `false`.
    async fn create_user_key(&self, key: &[u8]) -> Result<bool>;
}

/// Herkunft der Passphrase (bei jedem Zugriff frisch gelesen).
#[derive(Debug, Clone)]
pub enum PassphraseSource {
    /// Name einer Umgebungsvariable (weniger sicher als `File`: der Wert ist in
    /// `/proc/<pid>/environ` lesbar).
    Env(String),
    /// Datei (bevorzugt; unter Unix ohne Rechte fuer Gruppe/Andere, Eigentuemer root
    /// oder eigener Benutzer, kein Symlink); ein abschliessender Zeilenumbruch wird
    /// entfernt.
    File(PathBuf),
}

impl PassphraseSource {
    fn resolve(&self) -> Result<Zeroizing<Vec<u8>>> {
        let raw = match self {
            Self::Env(name) => Zeroizing::new(
                std::env::var(name)
                    .map_err(|_| KeyStoreError::Passphrase("environment variable not set"))?
                    .into_bytes(),
            ),
            Self::File(path) => Zeroizing::new(read_file(path)?),
        };
        let mut end = raw.len();
        while end > 0 && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r') {
            end -= 1;
        }
        if end == 0 {
            return Err(KeyStoreError::Passphrase("passphrase is empty"));
        }
        let pass = &raw[..end];
        let chars = std::str::from_utf8(pass).map_or(pass.len(), |t| t.chars().count());
        if chars < MIN_PASSPHRASE_CHARS {
            return Err(KeyStoreError::Passphrase(
                "passphrase must be at least 16 characters long",
            ));
        }
        Ok(Zeroizing::new(pass.to_vec()))
    }
}

/// Argon2id-Parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    fn validate(self) -> Result<()> {
        let ok = (1..=MAX_P_COST).contains(&self.p_cost)
            && (1..=MAX_T_COST).contains(&self.t_cost)
            && (8 * self.p_cost..=MAX_M_COST_KIB).contains(&self.m_cost_kib);
        if ok {
            Ok(())
        } else {
            Err(KeyStoreError::Format("kdf parameters out of range"))
        }
    }

    fn derive(self, passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        self.validate()?;
        let params = argon2::Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| KeyStoreError::Crypto("argon2 params"))?;
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(passphrase, salt, key.as_mut())
            .map_err(|_| KeyStoreError::Crypto("argon2"))?;
        Ok(key)
    }
}

/// Verschluesselter Dateispeicher.
#[derive(Debug, Clone)]
pub struct FileKeyStore {
    dir: Arc<PathBuf>,
    passphrase: Arc<PassphraseSource>,
    kdf: KdfParams,
}

impl FileKeyStore {
    /// Erzeugt den Speicher (Verzeichnis wird beim ersten Schreiben mit 0700 angelegt).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, passphrase: PassphraseSource) -> Self {
        Self {
            dir: Arc::new(dir.into()),
            passphrase: Arc::new(passphrase),
            kdf: KdfParams::default(),
        }
    }

    #[cfg(test)]
    fn with_test_kdf(mut self) -> Self {
        self.kdf = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        self
    }

    /// Entfernt alle Eintraege des Speichers (Aufraeumen nach abgebrochenem `init`).
    /// Fehlende Dateien sind kein Fehler.
    pub async fn remove_all_entries(&self) -> Result<()> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            for name in ENTRY_NAMES {
                match std::fs::remove_file(entry_path(&dir, name)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(KeyStoreError::Io(e)),
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| KeyStoreError::Task)?
    }

    async fn read_entry(&self, name: &'static str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let (dir, pass) = (self.dir.clone(), self.passphrase.clone());
        tokio::task::spawn_blocking(move || {
            let path = entry_path(&dir, name);
            match check_dir(&dir) {
                Ok(()) => {}
                Err(KeyStoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(None)
                }
                Err(e) => return Err(e),
            }
            let data = match read_file(&path) {
                Ok(d) => d,
                Err(KeyStoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(None)
                }
                Err(e) => return Err(e),
            };
            let passphrase = pass.resolve()?;
            decrypt(&data, name, &passphrase).map(Some)
        })
        .await
        .map_err(|_| KeyStoreError::Task)?
    }

    async fn write_entry(&self, name: &'static str, plaintext: Zeroizing<Vec<u8>>) -> Result<()> {
        let (dir, pass, kdf) = (self.dir.clone(), self.passphrase.clone(), self.kdf);
        tokio::task::spawn_blocking(move || {
            let passphrase = pass.resolve()?;
            let blob = encrypt(&plaintext, name, &passphrase, kdf)?;
            ensure_dir(&dir)?;
            check_dir(&dir)?;
            write_atomic(&dir, &entry_path(&dir, name), &blob)
        })
        .await
        .map_err(|_| KeyStoreError::Task)?
    }
}

fn entry_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.enc"))
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    rand::fill(buf).map_err(|_| KeyStoreError::Crypto("random"))
}

fn aead_key(key: &[u8; 32]) -> Result<LessSafeKey> {
    let unbound =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| KeyStoreError::Crypto("aead key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn aad_for(header: &[u8], name: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + name.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(name.as_bytes());
    aad
}

fn encrypt(plaintext: &[u8], name: &str, passphrase: &[u8], kdf: KdfParams) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
    out.extend_from_slice(&kdf.t_cost.to_be_bytes());
    out.extend_from_slice(&kdf.p_cost.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let key = kdf.derive(passphrase, &salt)?;
    let aad = aad_for(&out, name);
    let mut buf = Zeroizing::new(plaintext.to_vec());
    aead_key(&key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_slice()),
            &mut *buf,
        )
        .map_err(|_| KeyStoreError::Crypto("seal"))?;
    out.extend_from_slice(&buf);
    Ok(out)
}

fn decrypt(data: &[u8], name: &str, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(KeyStoreError::Format("file too short"));
    }
    if &data[..4] != MAGIC {
        return Err(KeyStoreError::Format("bad magic"));
    }
    if data[4] != FORMAT_VERSION {
        return Err(KeyStoreError::Format("unsupported version"));
    }
    let be = |o: usize| u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let kdf = KdfParams {
        m_cost_kib: be(5),
        t_cost: be(9),
        p_cost: be(13),
    };
    let salt = &data[17..17 + SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[17 + SALT_LEN..HEADER_LEN]);
    let key = kdf.derive(passphrase, salt)?;
    let aad = aad_for(&data[..HEADER_LEN], name);
    let mut buf = Zeroizing::new(data[HEADER_LEN..].to_vec());
    let plain_len = aead_key(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_slice()),
            &mut buf,
        )
        .map_err(|_| KeyStoreError::Decrypt)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Oeffnet `path` ohne Symlinks zu folgen (`O_NOFOLLOW`).
fn open_nofollow(path: &Path, directory: bool) -> Result<std::fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = OFlags::NOFOLLOW;
        if directory {
            flags |= OFlags::DIRECTORY;
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(i32::try_from(flags.bits()).unwrap_or(0))
            .open(path)
            .map_err(|e| {
                // Symlink: ELOOP (Datei) bzw. ENOTDIR (mit O_DIRECTORY).
                let code = e.raw_os_error();
                if code == Some(rustix::io::Errno::LOOP.raw_os_error())
                    || (directory && code == Some(rustix::io::Errno::NOTDIR.raw_os_error()))
                {
                    KeyStoreError::Format("symlinks are not allowed for key store paths")
                } else {
                    KeyStoreError::Io(e)
                }
            })
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        Ok(std::fs::File::open(path)?)
    }
}

/// Eigentuemer muss root oder der eigene (effektive) Benutzer sein.
#[cfg(unix)]
fn check_owner(meta: &std::fs::Metadata, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let uid = meta.uid();
    if uid != 0 && uid != rustix::process::geteuid().as_raw() {
        return Err(KeyStoreError::InsecureOwner(path.to_path_buf()));
    }
    Ok(())
}

/// Pruefung am offenen Handle: Eigentuemer, keine Rechte fuer Gruppe/Andere.
#[cfg(unix)]
fn check_file_meta(meta: &std::fs::Metadata, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    check_owner(meta, path)?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(KeyStoreError::InsecurePermissions(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_file_meta(_meta: &std::fs::Metadata, _path: &Path) -> Result<()> {
    Ok(())
}

/// Das Keystore-Verzeichnis: kein Symlink, Eigentuemer root oder eigener Benutzer,
/// nicht group-/world-writable. Fehlt es, kommt `Io(NotFound)`.
fn check_dir(dir: &Path) -> Result<()> {
    let handle = open_nofollow(dir, true)?;
    let meta = handle.metadata()?;
    if !meta.is_dir() {
        return Err(KeyStoreError::Format("key store path is not a directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        check_owner(&meta, dir)?;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(KeyStoreError::InsecurePermissions(dir.to_path_buf()));
        }
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = open_nofollow(path, false)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_FILE_LEN {
        return Err(KeyStoreError::Format("not a regular file or too large"));
    }
    check_file_meta(&meta, path)?;
    let mut data = Vec::new();
    file.take(MAX_FILE_LEN).read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(unix)]
fn ensure_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    Ok(())
}

fn write_atomic(dir: &Path, target: &Path, data: &[u8]) -> Result<()> {
    write_tmp_then(dir, data, |tmp| {
        std::fs::rename(tmp, target)?;
        Ok(true)
    })
    .map(|_| ())
}

/// Legt `target` exklusiv an (temporaere Datei + `link()`, das nie ueberschreibt).
/// `false`, wenn `target` bereits existiert (Inhalt bleibt unveraendert).
fn write_new(dir: &Path, target: &Path, data: &[u8]) -> Result<bool> {
    write_tmp_then(dir, data, |tmp| match std::fs::hard_link(tmp, target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e.into()),
    })
}

/// Schreibt `data` in eine neue temporaere Datei (0600), ruft `publish` auf und
/// entfernt die temporaere Datei bei Fehler bzw. nach dem Veroeffentlichen per `link`.
fn write_tmp_then(
    dir: &Path,
    data: &[u8],
    publish: impl FnOnce(&Path) -> Result<bool>,
) -> Result<bool> {
    let mut suffix = [0u8; 8];
    fill_random(&mut suffix)?;
    let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".tmp-{hex}"));
    let result = (|| -> Result<bool> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        let published = publish(&tmp)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(published)
    })();
    // Nach `rename` existiert `tmp` nicht mehr (NotFound ist ok); nach `link` bleibt es.
    let _ = std::fs::remove_file(&tmp);
    result
}

fn encode_ca(ca: &CertificateAuthority) -> Result<Zeroizing<Vec<u8>>> {
    let cert = ca.cert_der();
    let key = ca.key_pkcs8();
    let len = u32::try_from(cert.len()).map_err(|_| KeyStoreError::InvalidKey)?;
    let mut out = Zeroizing::new(Vec::with_capacity(4 + cert.len() + key.len()));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(cert);
    out.extend_from_slice(key);
    Ok(out)
}

fn decode_ca(data: &[u8]) -> Result<CertificateAuthority> {
    let len_bytes: [u8; 4] = data
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(KeyStoreError::InvalidKey)?;
    let len =
        usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| KeyStoreError::InvalidKey)?;
    let cert = data.get(4..4 + len).ok_or(KeyStoreError::InvalidKey)?;
    let key = data.get(4 + len..).ok_or(KeyStoreError::InvalidKey)?;
    CertificateAuthority::from_der(cert, key).map_err(|_| KeyStoreError::InvalidKey)
}

#[async_trait]
impl KeyStore for FileKeyStore {
    async fn load_ca(&self) -> Result<Option<CertificateAuthority>> {
        self.read_entry("ca")
            .await?
            .map(|d| decode_ca(&d))
            .transpose()
    }

    async fn store_ca(&self, ca: &CertificateAuthority) -> Result<()> {
        self.write_entry("ca", encode_ca(ca)?).await
    }

    async fn load_signing_key(&self) -> Result<Option<HybridKeyPair>> {
        self.read_entry("signing")
            .await?
            .map(|d| {
                if d.len() != HYBRID_SEED_LEN {
                    return Err(KeyStoreError::InvalidKey);
                }
                HybridKeyPair::from_seed(&d).map_err(|_| KeyStoreError::InvalidKey)
            })
            .transpose()
    }

    async fn store_signing_key(&self, key: &HybridKeyPair) -> Result<()> {
        let seed = key.to_seed().map_err(|_| KeyStoreError::InvalidKey)?;
        self.write_entry("signing", Zeroizing::new(seed.to_vec()))
            .await
    }

    async fn load_tls_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.read_entry("tls").await
    }

    async fn store_tls_key(&self, pkcs8: &[u8]) -> Result<()> {
        if pkcs8.is_empty() {
            return Err(KeyStoreError::InvalidKey);
        }
        self.write_entry("tls", Zeroizing::new(pkcs8.to_vec()))
            .await
    }

    async fn load_user_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self.read_entry("usersecret").await? {
            Some(k) if k.len() != 32 => Err(KeyStoreError::InvalidKey),
            other => Ok(other),
        }
    }

    async fn create_user_key(&self, key: &[u8]) -> Result<bool> {
        if key.len() != 32 {
            return Err(KeyStoreError::InvalidKey);
        }
        let (dir, pass, kdf) = (self.dir.clone(), self.passphrase.clone(), self.kdf);
        let plaintext = Zeroizing::new(key.to_vec());
        tokio::task::spawn_blocking(move || {
            let passphrase = pass.resolve()?;
            let blob = encrypt(&plaintext, "usersecret", &passphrase, kdf)?;
            ensure_dir(&dir)?;
            check_dir(&dir)?;
            write_new(&dir, &entry_path(&dir, "usersecret"), &blob)
        })
        .await
        .map_err(|_| KeyStoreError::Task)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let mut r = [0u8; 8];
            rand::fill(&mut r).unwrap();
            let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
            let p = std::env::temp_dir().join(format!("swb-ks-{hex}"));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pass_file(root: &Path, content: &str) -> PassphraseSource {
        let p = root.join("pass");
        write_atomic(root, &p, content.as_bytes()).unwrap();
        PassphraseSource::File(p)
    }

    fn store(t: &TempDir, pass: &str) -> FileKeyStore {
        FileKeyStore::new(t.0.join("keys"), pass_file(&t.0, pass)).with_test_kdf()
    }

    #[tokio::test]
    async fn user_key_is_created_exclusively() {
        let t = TempDir::new();
        let ks = store(&t, "correct horse battery\n");
        assert!(ks.create_user_key(&[1u8; 32]).await.unwrap());
        assert!(!ks.create_user_key(&[2u8; 32]).await.unwrap());
        assert_eq!(
            ks.load_user_key().await.unwrap().unwrap().as_slice(),
            &[1u8; 32]
        );
        assert!(ks.create_user_key(&[1u8; 5]).await.is_err());
        let leftovers = std::fs::read_dir(t.0.join("keys"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".tmp-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[tokio::test]
    async fn concurrent_user_key_creators_share_one_key() {
        let t = TempDir::new();
        let ks = Arc::new(store(&t, "correct horse battery\n"));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let ks = ks.clone();
            tasks.push(tokio::spawn(async move {
                crate::users::UserKey::load_or_create(&*ks).await.unwrap()
            }));
        }
        let mut keys = Vec::new();
        for task in tasks {
            keys.push(task.await.unwrap());
        }
        let blob = keys[0].seal("alice", b"secret-bytes-20-long").unwrap();
        for k in &keys {
            assert!(k.open("alice", &blob).is_some());
        }
    }

    #[tokio::test]
    async fn missing_entries_are_none() {
        let t = TempDir::new();
        let ks = store(&t, "correct horse battery\n");
        assert!(ks.load_ca().await.unwrap().is_none());
        assert!(ks.load_signing_key().await.unwrap().is_none());
        assert!(ks.load_tls_key().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn roundtrip_all_entries() {
        let t = TempDir::new();
        let ks = store(&t, "correct horse battery\n");
        let ca = CertificateAuthority::generate("master-1").unwrap();
        let signing = HybridKeyPair::generate().unwrap();
        ks.store_ca(&ca).await.unwrap();
        ks.store_signing_key(&signing).await.unwrap();
        ks.store_tls_key(b"tls-pkcs8-bytes").await.unwrap();

        let ca2 = ks.load_ca().await.unwrap().unwrap();
        assert_eq!(ca2.cert_der(), ca.cert_der());
        assert_eq!(ca2.key_pkcs8().as_slice(), ca.key_pkcs8().as_slice());
        let s2 = ks.load_signing_key().await.unwrap().unwrap();
        assert_eq!(s2.key_id(), signing.key_id());
        assert_eq!(
            ks.load_tls_key().await.unwrap().unwrap().as_slice(),
            b"tls-pkcs8-bytes"
        );
        // Ersetzen funktioniert (Rotation).
        ks.store_tls_key(b"new").await.unwrap();
        assert_eq!(ks.load_tls_key().await.unwrap().unwrap().as_slice(), b"new");
    }

    #[tokio::test]
    async fn default_kdf_params_work() {
        let t = TempDir::new();
        let ks = FileKeyStore::new(t.0.join("keys"), pass_file(&t.0, "secret-passphrase-1"));
        ks.store_tls_key(b"x").await.unwrap();
        assert_eq!(ks.load_tls_key().await.unwrap().unwrap().as_slice(), b"x");
    }

    #[tokio::test]
    async fn wrong_passphrase_fails() {
        let t = TempDir::new();
        store(&t, "right-passphrase-1")
            .store_tls_key(b"secret")
            .await
            .unwrap();
        let other = FileKeyStore::new(t.0.join("keys"), {
            let p = t.0.join("pass2");
            write_atomic(&t.0, &p, b"wrong-passphrase-1").unwrap();
            PassphraseSource::File(p)
        });
        assert!(matches!(
            other.load_tls_key().await,
            Err(KeyStoreError::Decrypt)
        ));
    }

    #[tokio::test]
    async fn tampered_file_fails() {
        let t = TempDir::new();
        let ks = store(&t, "right-passphrase-1");
        ks.store_tls_key(b"secret").await.unwrap();
        let path = t.0.join("keys").join("tls.enc");
        let orig = std::fs::read(&path).unwrap();
        // jede Position (Header, Salt, Nonce, Ciphertext, Tag) manipulieren
        for i in [5usize, 9, 17, 20, 40, HEADER_LEN, orig.len() - 1] {
            let mut data = orig.clone();
            data[i] ^= 0x01;
            std::fs::write(&path, &data).unwrap();
            assert!(ks.load_tls_key().await.is_err(), "byte {i} not detected");
        }
        // abgeschnitten
        std::fs::write(&path, &orig[..orig.len() - 3]).unwrap();
        assert!(ks.load_tls_key().await.is_err());
    }

    #[tokio::test]
    async fn entries_cannot_be_swapped() {
        let t = TempDir::new();
        let ks = store(&t, "right-passphrase-1");
        ks.store_tls_key(b"secret").await.unwrap();
        let dir = t.0.join("keys");
        std::fs::copy(dir.join("tls.enc"), dir.join("ca.enc")).unwrap();
        assert!(matches!(ks.load_ca().await, Err(KeyStoreError::Decrypt)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn permissions_are_strict() {
        use std::os::unix::fs::PermissionsExt;
        let t = TempDir::new();
        let ks = store(&t, "right-passphrase-1");
        ks.store_tls_key(b"secret").await.unwrap();
        let dir = t.0.join("keys");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("tls.enc")), 0o600);
        // keine Temp-Reste
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // zu weite Rechte werden beim Laden abgelehnt
        std::fs::set_permissions(dir.join("tls.enc"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(matches!(
            ks.load_tls_key().await,
            Err(KeyStoreError::InsecurePermissions(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn world_readable_passphrase_file_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let t = TempDir::new();
        let ks = store(&t, "right-passphrase-1");
        std::fs::set_permissions(t.0.join("pass"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ks.store_tls_key(b"x").await.is_err());
    }

    #[tokio::test]
    async fn short_passphrase_rejected() {
        let t = TempDir::new();
        for short in ["abc\n", "123456789012345\n"] {
            let ks = store(&t, short);
            assert!(matches!(
                ks.store_tls_key(b"x").await,
                Err(KeyStoreError::Passphrase(_))
            ));
        }
        // genau 16 Zeichen (Mehrbyte zaehlt als ein Zeichen) sind erlaubt
        let ks = store(&t, "\u{00e4}123456789012345\n");
        ks.store_tls_key(b"x").await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_and_writable_dirs_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let t = TempDir::new();
        let ks = store(&t, "right-passphrase-1");
        ks.store_tls_key(b"secret").await.unwrap();
        let dir = t.0.join("keys");

        // Eintragsdatei als Symlink
        std::fs::rename(dir.join("tls.enc"), t.0.join("real.enc")).unwrap();
        std::os::unix::fs::symlink(t.0.join("real.enc"), dir.join("tls.enc")).unwrap();
        assert!(matches!(
            ks.load_tls_key().await,
            Err(KeyStoreError::Format(_))
        ));
        std::fs::remove_file(dir.join("tls.enc")).unwrap();
        std::fs::rename(t.0.join("real.enc"), dir.join("tls.enc")).unwrap();
        assert!(ks.load_tls_key().await.unwrap().is_some());

        // Passphrase-Datei als Symlink
        let link = t.0.join("pass-link");
        std::os::unix::fs::symlink(t.0.join("pass"), &link).unwrap();
        let linked = FileKeyStore::new(dir.clone(), PassphraseSource::File(link)).with_test_kdf();
        assert!(matches!(
            linked.load_tls_key().await,
            Err(KeyStoreError::Format(_))
        ));

        // Verzeichnis als Symlink
        let dlink = t.0.join("keys-link");
        std::os::unix::fs::symlink(&dir, &dlink).unwrap();
        let by_link = FileKeyStore::new(dlink, pass_file(&t.0, "right-passphrase-1"));
        assert!(by_link.load_tls_key().await.is_err());

        // Verzeichnis group-/world-writable
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            ks.load_tls_key().await,
            Err(KeyStoreError::InsecurePermissions(_))
        ));
        assert!(ks.store_tls_key(b"x").await.is_ok());
    }

    #[tokio::test]
    async fn empty_passphrase_rejected_and_env_source() {
        let t = TempDir::new();
        let ks = store(&t, "\n");
        assert!(matches!(
            ks.store_tls_key(b"x").await,
            Err(KeyStoreError::Passphrase(_))
        ));
        let env_name = "SWARMBLOCK_TEST_KEYSTORE_PASS_4A";
        std::env::set_var(env_name, "from-env-passphrase-1");
        let ks = FileKeyStore::new(t.0.join("keys-env"), PassphraseSource::Env(env_name.into()))
            .with_test_kdf();
        ks.store_tls_key(b"y").await.unwrap();
        assert_eq!(ks.load_tls_key().await.unwrap().unwrap().as_slice(), b"y");
        let missing = FileKeyStore::new(
            t.0.join("keys-env"),
            PassphraseSource::Env("SWARMBLOCK_TEST_UNSET_VAR".into()),
        );
        assert!(matches!(
            missing.load_tls_key().await,
            Err(KeyStoreError::Passphrase(_))
        ));
    }
}
