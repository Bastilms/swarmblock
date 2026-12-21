//! Signierte Szenario-Pakete: Erzeugen (`scenario sign`) und Pruefen
//! (`scenario verify`).
//!
//! Das Paket ist ein prost-kodiertes `Signed`, dessen Payload das Szenario-TOML
//! (UTF-8) ist, hybrid signiert mit dem Master-Signaturschluessel im Kontext
//! `CTX_SCENARIO_SET`. Validierung und Pruefung laufen ueber dieselbe Bibliothek
//! wie auf dem Client (`swarmblock_scenario`), also mit exakt denselben
//! Regeln.
//!
//! Die Eingabedatei enthaelt nur `[[scenario]]`-Tabellen; `version` und
//! `issued_at` setzt das Werkzeug als Kopf davor (Standard: aktuelle Unix-Zeit in
//! Sekunden, damit spaetere Pakete monoton hoeher liegen; der Client lehnt
//! kleinere Versionen als die zuletzt akzeptierte ab).

use std::io::Read;
use std::path::{Path, PathBuf};

use prost::Message;
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey, CTX_SCENARIO_SET};
use swarmblock_proto::v1::Signed;
use swarmblock_scenario::{load_signed_scenarios, ScenarioSet, MAX_PACKAGE_BYTES};

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::init::{open_initialized_store, open_keystore};
use crate::keystore::KeyStore;
use crate::store::{AuditLog, NewAuditEvent};
use crate::util::{hex, now_millis};

/// Ergebnis von [`sign_scenarios`].
#[derive(Debug)]
pub struct SignedPackage {
    /// Kodiertes Paket (prost-`Signed`).
    pub bytes: Vec<u8>,
    /// Verwendete Version.
    pub version: u64,
    /// Ausstellungszeit (Unix-Sekunden).
    pub issued_at: i64,
    /// Namen der enthaltenen Szenarien.
    pub scenario_names: Vec<String>,
    /// BLAKE3-Hash des signierten Payloads (hex).
    pub payload_hash: String,
}

/// Standardversion: aktuelle Unix-Zeit in Sekunden.
#[must_use]
pub fn default_version(now_secs: i64) -> u64 {
    u64::try_from(now_secs).unwrap_or(0)
}

fn now_secs() -> i64 {
    now_millis() / 1000
}

/// Setzt `version`/`issued_at` vor `input`, validiert das Ergebnis mit den
/// Regeln des Clients, signiert es und prueft das Paket gegen den eigenen
/// oeffentlichen Schluessel (Round-Trip, inkl. Groessenlimit).
pub fn sign_scenarios(
    key: &HybridKeyPair,
    input: &str,
    version: u64,
    issued_at: i64,
) -> Result<SignedPackage, MasterError> {
    let text = format!("version = {version}\nissued_at = {issued_at}\n\n{input}");
    let set = ScenarioSet::parse_toml(&text).map_err(|e| {
        MasterError::Invalid(format!(
            "invalid scenario file (it must not set `version`/`issued_at` itself): {e}"
        ))
    })?;
    let payload = text.into_bytes();
    let signature = key.sign(CTX_SCENARIO_SET, &payload)?;
    let payload_hash = hex(blake3::hash(&payload).as_bytes());
    let bytes = Signed {
        payload,
        key_id: key.key_id().as_bytes().to_vec(),
        signature: signature.to_bytes(),
    }
    .encode_to_vec();
    load_signed_scenarios(&bytes, key.public_key(), version)
        .map_err(|e| MasterError::Invalid(format!("signed package failed self-check: {e}")))?;
    Ok(SignedPackage {
        bytes,
        version,
        issued_at,
        scenario_names: set.scenarios.into_iter().map(|s| s.name).collect(),
        payload_hash,
    })
}

/// Pruefung wie auf dem Client (Groesse, Key-ID, Signatur, Inhalt,
/// `version >= min_version`).
pub fn verify_package(
    bytes: &[u8],
    pinned: &HybridPublicKey,
    min_version: u64,
) -> Result<ScenarioSet, MasterError> {
    load_signed_scenarios(bytes, pinned, min_version)
        .map_err(|e| MasterError::Invalid(format!("scenario package rejected: {e}")))
}

fn read_limited(path: &Path) -> Result<Vec<u8>, MasterError> {
    let limit = u64::try_from(MAX_PACKAGE_BYTES).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_PACKAGE_BYTES {
        return Err(MasterError::Invalid(format!(
            "{} exceeds the maximum size of {MAX_PACKAGE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

/// Schreibt `data` atomar (temporaere Datei im Zielverzeichnis, fsync, `rename`).
fn write_atomic(target: &Path, data: &[u8]) -> Result<(), MasterError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let file_name = target
        .file_name()
        .ok_or_else(|| MasterError::Invalid("output path has no file name".into()))?;
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::fill(&mut rnd)
        .map_err(|_| MasterError::Invalid("random number generator failed".into()))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".{}.tmp", hex(&rnd)));
    let tmp = dir.join(tmp_name);
    let result = (|| -> Result<(), MasterError> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, target)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// `scenario sign`: liest `input`, signiert mit dem Master-Schluessel aus dem
/// Keystore, schreibt `output` atomar und protokolliert `scenario.signed`.
/// Fail-closed: scheitert das Audit, wird nichts geschrieben.
pub async fn sign_cli(
    cfg: &MasterConfig,
    input: &Path,
    output: &Path,
    version: Option<u64>,
) -> Result<SignedPackage, MasterError> {
    let raw = read_limited(input)?;
    let text = String::from_utf8(raw)
        .map_err(|_| MasterError::Invalid("scenario file is not valid UTF-8".into()))?;
    let key = open_keystore(cfg)
        .load_signing_key()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    let issued_at = now_secs();
    let version = version.unwrap_or_else(|| default_version(issued_at));
    let pkg = sign_scenarios(&key, &text, version, issued_at)?;

    let store = open_initialized_store(cfg).await?;
    let audited = store
        .append(&NewAuditEvent {
            at: now_millis(),
            actor: "cli".into(),
            action: "scenario.signed".into(),
            target: Some(output.display().to_string()),
            details: serde_json::json!({
                "version": pkg.version,
                "issued_at": pkg.issued_at,
                "scenarios": pkg.scenario_names,
                "payload_blake3": pkg.payload_hash,
                "key_id": key.key_id().to_string(),
            }),
        })
        .await;
    store.close().await;
    audited?;
    write_atomic(output, &pkg.bytes)?;
    Ok(pkg)
}

/// `scenario verify`: prueft ein Paket gegen den Master-Schluessel aus dem
/// Keystore wie der Client (ohne Rollback-Grenze).
pub async fn verify_cli(cfg: &MasterConfig, input: &Path) -> Result<ScenarioSet, MasterError> {
    let bytes = read_limited(input)?;
    let key = open_keystore(cfg)
        .load_signing_key()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    verify_package(&bytes, key.public_key(), 0)
}
