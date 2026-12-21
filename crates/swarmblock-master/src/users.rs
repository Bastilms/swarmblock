//! Lokale Panel-Benutzer (TECH_STACK 5.9): Passwort (Argon2id) + TOTP, TOTP-Geheimnis
//! mit einem Keystore-Schluessel verschluesselt in der Datenbank.

use std::sync::OnceLock;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::init::{open_initialized_store, open_keystore};
use crate::keystore::KeyStore;
use crate::store::{
    ApiRole, ApiScope, AuditLog, Millis, NewAuditEvent, NewUser, StoreError, UserStore, ZoneStore,
};
use crate::totp;
use crate::util::now_millis;

/// Mindestlaenge eines Passworts in Zeichen.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Hoechstlaenge eines Passworts in Bytes (begrenzt den Argon2-Aufwand).
pub const MAX_PASSWORD_BYTES: usize = 1024;

const M_COST_KIB: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 1;
/// Obergrenzen beim Lesen gespeicherter Hashes.
const MAX_M_COST_KIB: u32 = 256 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 16;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

/// Prueft einen Benutzernamen (`[a-z0-9._-]{1,64}`).
pub fn validate_user_name(name: &str) -> Result<(), MasterError> {
    let ok = (1..=64).contains(&name.len())
        && name != "."
        && name != ".."
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        });
    if ok {
        Ok(())
    } else {
        Err(MasterError::Invalid(
            "user name must match [a-z0-9._-]{1,64}".into(),
        ))
    }
}

/// Prueft ein neues Passwort (mindestens 12 Zeichen, hoechstens 1024 Bytes).
pub fn validate_password(password: &str) -> Result<(), MasterError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(MasterError::Invalid(format!(
            "password must be at least {MIN_PASSWORD_CHARS} characters long"
        )));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(MasterError::Invalid(format!(
            "password must be at most {MAX_PASSWORD_BYTES} bytes long"
        )));
    }
    Ok(())
}

fn argon2(m: u32, t: u32, p: u32) -> Option<argon2::Argon2<'static>> {
    let params = argon2::Params::new(m, t, p, Some(HASH_LEN)).ok()?;
    Some(argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    ))
}

/// Argon2id-Hash (`$argon2id$v=19$m=..,t=..,p=..$<salt>$<hash>`, Base64 ohne Padding).
/// Rechenintensiv: nicht auf einem Async-Worker aufrufen.
pub fn hash_password_blocking(password: &str) -> Result<String, MasterError> {
    let mut salt = [0u8; SALT_LEN];
    aws_lc_rs::rand::fill(&mut salt)
        .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
    let a = argon2(M_COST_KIB, T_COST, P_COST)
        .ok_or_else(|| MasterError::Invalid("argon2 parameters".into()))?;
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    a.hash_password_into(password.as_bytes(), &salt, out.as_mut())
        .map_err(|_| MasterError::Invalid("argon2 failed".into()))?;
    Ok(format!(
        "$argon2id$v=19$m={M_COST_KIB},t={T_COST},p={P_COST}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(*out)
    ))
}

/// `(m_cost_kib, t_cost, p_cost, salt, hash)`.
type ParsedHash = (u32, u32, u32, Vec<u8>, Vec<u8>);

fn parse_hash(stored: &str) -> Option<ParsedHash> {
    let mut it = stored.split('$');
    let head = [it.next()?, it.next()?, it.next()?];
    if head != ["", "argon2id", "v=19"] {
        return None;
    }
    let mut cost = [0u32; 3];
    let params = it.next()?;
    let mut parts = params.split(',');
    for (slot, key) in cost.iter_mut().zip(["m=", "t=", "p="]) {
        *slot = parts.next()?.strip_prefix(key)?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let salt = STANDARD_NO_PAD.decode(it.next()?).ok()?;
    let hash = STANDARD_NO_PAD.decode(it.next()?).ok()?;
    if it.next().is_some() || salt.len() < 8 || hash.len() != HASH_LEN {
        return None;
    }
    let [m, t, p] = cost;
    let ok = (8..=MAX_M_COST_KIB).contains(&m)
        && (1..=MAX_T_COST).contains(&t)
        && (1..=MAX_P_COST).contains(&p)
        && m >= 8 * p;
    ok.then_some((m, t, p, salt, hash))
}

/// Hash, gegen den bei unbekanntem Benutzer verglichen wird (gleicher Zeitaufwand).
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password_blocking("swarmblock dummy password for timing equalization")
            .unwrap_or_default()
    })
}

/// Prueft `password` gegen `stored`; ohne `stored` (unbekannter Benutzer) wird gegen
/// einen Dummy-Hash gerechnet und `false` geliefert. Rechenintensiv.
#[must_use]
pub fn verify_password_blocking(password: &str, stored: Option<&str>) -> bool {
    let real = stored.is_some();
    let Some((m, t, p, salt, expected)) = parse_hash(stored.unwrap_or_else(|| dummy_hash())) else {
        return false;
    };
    let Some(a) = argon2(m, t, p) else {
        return false;
    };
    let mut got = Zeroizing::new([0u8; HASH_LEN]);
    if a.hash_password_into(password.as_bytes(), &salt, got.as_mut())
        .is_err()
    {
        return false;
    }
    let eq = aws_lc_rs::constant_time::verify_slices_are_equal(got.as_ref(), &expected).is_ok();
    real && eq
}

/// Asynchrone Huelle um [`hash_password_blocking`].
pub async fn hash_password(password: &str) -> Result<String, MasterError> {
    let pw = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || hash_password_blocking(&pw))
        .await
        .map_err(|_| MasterError::Invalid("hashing task failed".into()))?
}

/// Schluessel zum Verschluesseln der TOTP-Geheimnisse (AES-256-GCM).
pub struct UserKey {
    key: Zeroizing<[u8; 32]>,
    /// Praefix der zusaetzlich authentifizierten Daten: trennt die Verwendungen auch dann,
    /// wenn ein Name zufaellig gleich waere.
    aad_prefix: &'static str,
}

/// AAD-Praefix der TOTP-Geheimnisse (unveraendert).
const TOTP_AAD_PREFIX: &str = "swarmblock user totp v1:";

impl std::fmt::Debug for UserKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserKey(..)")
    }
}

impl UserKey {
    /// Laedt den Schluessel aus dem Keystore; fehlt er, wird er erzeugt und exklusiv
    /// gespeichert. Hat ein paralleler Erzeuger den Schluessel zuerst angelegt, wird
    /// dieser geladen (alle Erzeuger nutzen denselben Schluessel).
    pub async fn load_or_create(ks: &(impl KeyStore + ?Sized)) -> Result<Self, MasterError> {
        if let Some(k) = ks.load_user_key().await? {
            return Ok(Self::from_bytes(&k));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(key.as_mut())
            .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
        if ks.create_user_key(key.as_ref()).await? {
            return Ok(Self::new(key));
        }
        let k = ks
            .load_user_key()
            .await?
            .ok_or_else(|| MasterError::Invalid("user key vanished".into()))?;
        Ok(Self::from_bytes(&k))
    }

    fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            key,
            aad_prefix: TOTP_AAD_PREFIX,
        }
    }

    fn from_bytes(k: &[u8]) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(k);
        Self::new(key)
    }

    /// Eigener Teilschluessel mit eigenem AAD-Praefix fuer einen anderen Zweck (z. B.
    /// Portal-Daten): ein Fund in diesen Daten oeffnet weder TOTP-Geheimnisse, und das
    /// Wurzelmaterial des Schluesselspeichers wird nicht direkt verwendet.
    #[must_use]
    pub(crate) fn derived(&self, context: &str, aad_prefix: &'static str) -> Self {
        Self {
            key: Zeroizing::new(self.derive(context)),
            aad_prefix,
        }
    }

    /// Leitet aus dem Schluessel einen Teilschluessel fuer einen anderen Zweck ab
    /// (BLAKE3 `derive_key`; der Kontext trennt die Verwendungen kryptografisch).
    #[must_use]
    pub(crate) fn derive(&self, context: &str) -> [u8; 32] {
        blake3::derive_key(context, self.key.as_ref())
    }

    fn aead(&self) -> Result<LessSafeKey, MasterError> {
        UnboundKey::new(&AES_256_GCM, self.key.as_ref())
            .map(LessSafeKey::new)
            .map_err(|_| MasterError::Invalid("aead key".into()))
    }

    fn aad(&self, name: &str) -> Vec<u8> {
        let mut aad = self.aad_prefix.as_bytes().to_vec();
        aad.extend_from_slice(name.as_bytes());
        aad
    }

    /// `nonce || ciphertext || tag`; an den Benutzernamen gebunden.
    pub fn seal(&self, name: &str, secret: &[u8]) -> Result<Vec<u8>, MasterError> {
        let mut nonce = [0u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce)
            .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
        let mut buf = Zeroizing::new(secret.to_vec());
        self.aead()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(name).as_slice()),
                &mut *buf,
            )
            .map_err(|_| MasterError::Invalid("seal failed".into()))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Entschluesselt ein Geheimnis; `None` bei Manipulation oder falschem Benutzer.
    #[must_use]
    pub fn open(&self, name: &str, blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if blob.len() < NONCE_LEN + 16 {
            return None;
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(nonce);
        let mut buf = Zeroizing::new(ct.to_vec());
        let len = self
            .aead()
            .ok()?
            .open_in_place(
                Nonce::assume_unique_for_key(n),
                Aad::from(self.aad(name).as_slice()),
                &mut buf,
            )
            .ok()?
            .len();
        buf.truncate(len);
        Some(buf)
    }
}

/// TOTP-Einrichtungsdaten (nur einmal bei Anlage/Reset sichtbar).
#[derive(Debug, Clone)]
pub struct TotpEnrollment {
    /// `otpauth://`-URI.
    pub uri: String,
    /// Geheimnis in Base32 (zur manuellen Eingabe).
    pub secret_base32: String,
}

/// Aussteller im `otpauth://`-URI.
#[must_use]
pub fn totp_issuer(master_id: &str) -> String {
    format!("swarmblock-{master_id}")
}

fn new_totp(
    key: &UserKey,
    issuer: &str,
    name: &str,
) -> Result<(Vec<u8>, TotpEnrollment), MasterError> {
    let mut secret = Zeroizing::new([0u8; totp::SECRET_LEN]);
    aws_lc_rs::rand::fill(secret.as_mut())
        .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
    let sealed = key.seal(name, secret.as_ref())?;
    let enrollment = TotpEnrollment {
        uri: totp::otpauth_uri(issuer, name, secret.as_ref()),
        secret_base32: totp::base32_encode(secret.as_ref()),
    };
    secret.zeroize();
    Ok((sealed, enrollment))
}

/// Legt einen Benutzer an und liefert die TOTP-Einrichtungsdaten.
#[allow(clippy::too_many_arguments)]
pub async fn create_user<S: UserStore + ZoneStore>(
    store: &S,
    key: &UserKey,
    issuer: &str,
    name: &str,
    password: &str,
    role: ApiRole,
    scope: &ApiScope,
    now: Millis,
) -> Result<TotpEnrollment, MasterError> {
    validate_user_name(name)?;
    validate_password(password)?;
    if let ApiScope::Zone(z) = scope {
        if store.get_zone(z).await?.is_none() {
            return Err(MasterError::Invalid(format!("unknown zone '{z}'")));
        }
    }
    let password_hash = hash_password(password).await?;
    let (sealed, enrollment) = new_totp(key, issuer, name)?;
    store
        .create_user(&NewUser {
            name: name.to_owned(),
            password_hash,
            role,
            scope: scope.clone(),
            totp_secret: sealed,
            created_at: now,
        })
        .await
        .map_err(|e| match e {
            StoreError::AlreadyExists => MasterError::Invalid("user already exists".into()),
            other => other.into(),
        })?;
    Ok(enrollment)
}

/// Erzeugt ein neues TOTP-Geheimnis fuer einen Benutzer (beendet dessen Sessions).
pub async fn reset_totp<S: UserStore>(
    store: &S,
    key: &UserKey,
    issuer: &str,
    name: &str,
) -> Result<TotpEnrollment, MasterError> {
    validate_user_name(name)?;
    let (sealed, enrollment) = new_totp(key, issuer, name)?;
    if !store.replace_user_totp(name, &sealed).await? {
        return Err(StoreError::NotFound.into());
    }
    Ok(enrollment)
}

async fn cli_audit<S: AuditLog>(
    store: &S,
    action: &str,
    name: &str,
    details: serde_json::Value,
) -> Result<(), MasterError> {
    store
        .append(&NewAuditEvent {
            at: now_millis(),
            actor: "cli".into(),
            action: action.into(),
            target: Some(format!("user:{name}")),
            details,
        })
        .await?;
    Ok(())
}

/// `swarmblock-master user create`.
pub async fn create_user_cli(
    cfg: &MasterConfig,
    name: &str,
    password: &str,
    role: ApiRole,
    scope: &ApiScope,
) -> Result<TotpEnrollment, MasterError> {
    let store = open_initialized_store(cfg).await?;
    let result = async {
        let key = UserKey::load_or_create(&open_keystore(cfg)).await?;
        let e = create_user(
            &store,
            &key,
            &totp_issuer(&cfg.master_id),
            name,
            password,
            role,
            scope,
            now_millis(),
        )
        .await?;
        cli_audit(
            &store,
            "user.create",
            name,
            serde_json::json!({ "user_role": role.as_str(), "user_scope": scope.to_text() }),
        )
        .await?;
        Ok(e)
    }
    .await;
    store.close().await;
    result
}

/// `swarmblock-master user reset-totp`.
pub async fn reset_totp_cli(cfg: &MasterConfig, name: &str) -> Result<TotpEnrollment, MasterError> {
    let store = open_initialized_store(cfg).await?;
    let result = async {
        let key = UserKey::load_or_create(&open_keystore(cfg)).await?;
        let e = reset_totp(&store, &key, &totp_issuer(&cfg.master_id), name).await?;
        cli_audit(&store, "user.reset_totp", name, serde_json::json!({})).await?;
        Ok(e)
    }
    .await;
    store.close().await;
    result
}

/// `swarmblock-master user disable`. Ohne `force` wird abgelehnt, wenn der Benutzer der
/// letzte aktive `admin@master` ist (Notfall/Break-Glass: `force`).
pub async fn disable_user_cli(
    cfg: &MasterConfig,
    name: &str,
    force: bool,
) -> Result<(), MasterError> {
    validate_user_name(name)?;
    let store = open_initialized_store(cfg).await?;
    let result = async {
        match store.set_user_disabled(name, true, !force).await {
            Ok(true) => {}
            Ok(false) => return Err(StoreError::NotFound.into()),
            Err(StoreError::LastAdmin) => {
                return Err(MasterError::Invalid(
                    "this is the last active admin with master scope; nobody could sign in \
                     to the panel afterwards (use --force to disable it anyway)"
                        .into(),
                ))
            }
            Err(e) => return Err(e.into()),
        }
        cli_audit(&store, "user.disable", name, serde_json::json!({})).await
    }
    .await;
    store.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_passwords() {
        for ok in ["a", "alice.b_c-1", &"a".repeat(64)] {
            assert!(validate_user_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "Alice", "a b", "a/b", &"a".repeat(65)] {
            assert!(validate_user_name(bad).is_err(), "{bad}");
        }
        assert!(validate_password("elf-zeichen").is_err());
        assert!(validate_password("zwoelf-zeichen").is_ok());
        assert!(validate_password(&"x".repeat(MAX_PASSWORD_BYTES + 1)).is_err());
    }

    #[test]
    fn hash_roundtrip_and_malformed() {
        let h = hash_password_blocking("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(verify_password_blocking("correct horse battery", Some(&h)));
        assert!(!verify_password_blocking("correct horse batter", Some(&h)));
        assert!(!verify_password_blocking("x", None));
        for bad in [
            "",
            "$argon2id$v=19$m=1,t=1,p=1$AAAA$AAAA",
            "plain",
            "$argon2i$v=19$m=8,t=1,p=1$AAAAAAAAAAA$AAAA",
        ] {
            assert!(!verify_password_blocking("x", Some(bad)), "{bad}");
        }
    }

    #[test]
    fn totp_secret_is_bound_to_user() {
        let mut k = [0u8; 32];
        k[0] = 1;
        let key = UserKey::new(Zeroizing::new(k));
        let blob = key.seal("alice", b"secret-bytes-20-long").unwrap();
        assert_eq!(&*key.open("alice", &blob).unwrap(), b"secret-bytes-20-long");
        assert!(key.open("bob", &blob).is_none());
        let mut bad = blob.clone();
        bad[20] ^= 1;
        assert!(key.open("alice", &bad).is_none());
    }

    #[test]
    fn a_derived_key_is_separated_from_the_root_key_in_key_and_aad() {
        let mut k = [0u8; 32];
        k[0] = 7;
        let root = UserKey::new(Zeroizing::new(k));
        let sub = root.derived("swarmblock test seal v1", "swarmblock test seal v1:");
        // Beide Richtungen scheitern: anderer Schluessel UND anderer AAD-Praefix.
        let from_root = root.seal("n", b"payload-payload-payload").unwrap();
        let from_sub = sub.seal("n", b"payload-payload-payload").unwrap();
        assert!(sub.open("n", &from_root).is_none());
        assert!(root.open("n", &from_sub).is_none());
        assert_eq!(
            &*sub.open("n", &from_sub).unwrap(),
            b"payload-payload-payload"
        );
        // Gleicher Schluessel, nur anderer Praefix: ebenfalls getrennt.
        let same_key_other_aad = UserKey {
            key: Zeroizing::new(root.derive("swarmblock test seal v1")),
            aad_prefix: "another prefix:",
        };
        assert!(same_key_other_aad.open("n", &from_sub).is_none());
    }
}
