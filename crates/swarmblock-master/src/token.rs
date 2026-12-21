//! Enrollment-Tokens: `swarmblock-master token create` und REST-API.

use std::time::Duration;

use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::enroll_token::{EnrollmentToken, SECRET_LEN, TOKEN_VERSION};
use zeroize::Zeroizing;

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::identity::MasterIdentity;
use crate::init::{open_initialized_store, open_keystore};
use crate::store::{
    validate_id, AuditLog, ClientKind, Millis, NewAuditEvent, TokenStore, ZoneStore,
};
use crate::util::now_millis;

/// Erzeugt ein Token (Zone muss existieren), speichert nur dessen Hash, schreibt den
/// Audit-Eintrag mit `actor` und liefert die Textform.
#[allow(clippy::too_many_arguments)]
pub async fn issue_enrollment_token<S: TokenStore + AuditLog + ZoneStore>(
    store: &S,
    identity: &MasterIdentity,
    endpoint: &str,
    zone_id: &str,
    kind: ClientKind,
    ttl: Duration,
    actor: &str,
    now: Millis,
) -> Result<String, MasterError> {
    validate_id(zone_id)?;
    let ttl_ms = Millis::try_from(ttl.as_millis())
        .ok()
        .filter(|ms| *ms > 0)
        .ok_or_else(|| MasterError::Invalid("ttl must be positive and representable".into()))?;
    let expires_at = now
        .checked_add(ttl_ms)
        .ok_or_else(|| MasterError::Invalid("ttl too large".into()))?;
    if store.get_zone(zone_id).await?.is_none() {
        return Err(MasterError::Invalid(format!("unknown zone '{zone_id}'")));
    }
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    aws_lc_rs::rand::fill(&mut *secret)
        .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
    let token = EnrollmentToken {
        version: TOKEN_VERSION,
        secret,
        zone_id: zone_id.to_owned(),
        master_ca_fingerprint: cert_fingerprint(identity.ca.cert_der()),
        master_key_id: identity.signing_key.key_id(),
        endpoint: endpoint.to_owned(),
    };
    let text = token.encode()?;
    store
        .create_token(&token.token_hash(), zone_id, kind, expires_at, actor)
        .await?;
    store
        .append(&NewAuditEvent {
            at: now,
            actor: actor.to_owned(),
            action: "token.create".into(),
            target: Some(zone_id.to_owned()),
            details: serde_json::json!({
                "kind": match kind { ClientKind::Client => "client", ClientKind::Bouncer => "bouncer" },
                "expires_at_ms": expires_at,
            }),
        })
        .await?;
    Ok(text)
}

/// Erzeugt ein Token, speichert nur dessen Hash und liefert die Textform.
pub async fn create_enrollment_token(
    cfg: &MasterConfig,
    zone_id: &str,
    kind: ClientKind,
    ttl: Duration,
) -> Result<String, MasterError> {
    validate_id(zone_id)?;
    let store = open_initialized_store(cfg).await?;
    let result = async {
        let identity = MasterIdentity::load(&open_keystore(cfg), &store).await?;
        issue_enrollment_token(
            &store,
            &identity,
            &cfg.enroll_public_endpoint,
            zone_id,
            kind,
            ttl,
            "cli",
            now_millis(),
        )
        .await
    }
    .await;
    store.close().await;
    result
}
