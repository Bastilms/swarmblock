//! `PeerResolver` fuer den Client-Listener (Strict-mTLS): Identitaet aus dem
//! Zertifikat, Zustand aus der Datenbank. Akzeptiert die aktuelle und die
//! vorherige Zertifikats-Seriennummer (Uebergang nach einer Erneuerung), diese aber nur
//! bis `cert_renewed_at + prev_cert_grace` und nur, solange sich der Teilnehmer noch
//! nicht mit der neuen Seriennummer verbunden hat (dann wird sie geloescht). Ist die
//! aktuelle Seriennummer widerrufen, gilt auch die vorherige nicht mehr.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::pki::{cert_serial, identity_from_cert_der, Identity};
use swarmblock_core::transport::{PeerResolver, ResolvedPeer, TransportError};

use crate::clock::Clock;
use crate::store::{
    AccessStatus, AccessStore, ClientKind, ClientStatus, ClientStore, RevocationKind,
    RevocationStore,
};

/// Loest Client-/Bouncer-Zertifikate gegen den Store auf.
pub struct StoreResolver<S> {
    store: Arc<S>,
    clock: Arc<dyn Clock>,
    prev_cert_grace: Duration,
}

impl<S> StoreResolver<S> {
    /// Neuer Resolver; `prev_cert_grace` ist die Weitergeltung der vorherigen
    /// Seriennummer nach einer Erneuerung.
    #[must_use]
    pub fn new(store: Arc<S>, clock: Arc<dyn Clock>, prev_cert_grace: Duration) -> Self {
        Self {
            store,
            clock,
            prev_cert_grace,
        }
    }
}

/// Gilt die vorherige Seriennummer noch? (`cert_renewed_at + grace > now`.)
#[must_use]
pub fn prev_serial_in_grace(renewed_at: Option<i64>, now: i64, grace: Duration) -> bool {
    let grace = i64::try_from(grace.as_millis()).unwrap_or(i64::MAX);
    renewed_at.is_some_and(|at| now < at.saturating_add(grace))
}

fn deny(reason: &str) -> TransportError {
    tracing::warn!(reason, "peer rejected");
    TransportError::UnknownPeer
}

impl<S> StoreResolver<S>
where
    S: ClientStore + RevocationStore + AccessStore + Send + Sync + 'static,
{
    /// Zertifikate kleiner Master (`small_setup`, Access-Master): Account `active`,
    /// Schluessel registriert und nicht widerrufen, Seriennummer aktuell (oder, im
    /// Uebergang nach einer Erneuerung, die vorherige), nichts auf der Sperrliste.
    async fn resolve_small_setup(
        &self,
        identity: Identity,
        account_id: &str,
        peer_cert_der: &[u8],
    ) -> Result<ResolvedPeer, TransportError> {
        let internal = |e: crate::store::StoreError| {
            tracing::error!(error = %e, "access lookup failed");
            TransportError::UnknownPeer
        };
        let account = self
            .store
            .get_access_account(account_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| deny("unknown account"))?;
        if account.status != AccessStatus::Active {
            return Err(deny("account not active"));
        }
        let serial = cert_serial(peer_cert_der)?;
        let key = self
            .store
            .find_access_key_by_serial(&serial)
            .await
            .map_err(internal)?
            .ok_or_else(|| deny("unknown certificate serial"))?;
        if key.account_id != account_id || key.revoked_at.is_some() {
            return Err(deny("key not registered for the account or revoked"));
        }
        let current = key.cert_serial.as_deref() == Some(serial.as_slice());
        let previous = key.prev_cert_serial.as_deref() == Some(serial.as_slice())
            && prev_serial_in_grace(
                key.cert_renewed_at,
                self.clock.now_millis(),
                self.prev_cert_grace,
            );
        if !current && !previous {
            return Err(deny("certificate serial does not match"));
        }
        let mut checks = vec![
            (RevocationKind::CertSerial, serial),
            (RevocationKind::KeyId, key.key_id.to_vec()),
        ];
        if previous {
            if let Some(cur) = key.cert_serial.clone() {
                checks.push((RevocationKind::CertSerial, cur));
            }
        }
        for (kind, value) in checks {
            if self
                .store
                .is_revoked(kind, &value)
                .await
                .map_err(internal)?
            {
                return Err(deny("certificate or key revoked"));
            }
        }
        let expected_key = HybridPublicKey::from_bytes(&key.public_key)?;
        if expected_key.key_id().as_bytes() != &key.key_id {
            return Err(deny("stored key inconsistent"));
        }
        if current && key.prev_cert_serial.is_some() {
            if let Some(cur) = &key.cert_serial {
                if let Err(e) = self
                    .store
                    .clear_prev_access_cert_serial(&key.key_id, cur)
                    .await
                {
                    tracing::warn!(error = %e, "clearing previous access certificate serial failed");
                }
            }
        }
        Ok(ResolvedPeer {
            identity,
            expected_key,
        })
    }
}

#[async_trait]
impl<S> PeerResolver for StoreResolver<S>
where
    S: ClientStore + RevocationStore + AccessStore + Send + Sync + 'static,
{
    async fn resolve(&self, peer_cert_der: &[u8]) -> Result<ResolvedPeer, TransportError> {
        let identity = identity_from_cert_der(peer_cert_der)?;
        if let Identity::SmallSetup { account_id } = &identity {
            return self
                .resolve_small_setup(identity.clone(), account_id, peer_cert_der)
                .await;
        }
        let (zone_id, client_id, kind) = match &identity {
            Identity::Client { zone_id, client_id } => (zone_id, client_id, ClientKind::Client),
            Identity::Bouncer {
                zone_id,
                bouncer_id,
            } => (zone_id, bouncer_id, ClientKind::Bouncer),
            _ => return Err(deny("identity kind not allowed")),
        };
        let record = self
            .store
            .get_client(zone_id, client_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "client lookup failed");
                TransportError::UnknownPeer
            })?
            .ok_or_else(|| deny("unknown client"))?;
        if record.kind != kind {
            return Err(deny("client kind mismatch"));
        }
        if record.status != ClientStatus::Active {
            return Err(deny("client not active"));
        }
        let serial = cert_serial(peer_cert_der)?;
        // Aktuelle Seriennummer oder, waehrend des Uebergangs nach einer Erneuerung,
        // die vorherige (das alte Zertifikat laeuft ueber seine Gueltigkeit ab).
        let current = record.cert_serial.as_deref() == Some(serial.as_slice());
        let previous = record.prev_cert_serial.as_deref() == Some(serial.as_slice())
            && prev_serial_in_grace(
                record.cert_renewed_at,
                self.clock.now_millis(),
                self.prev_cert_grace,
            );
        if !current && !previous {
            return Err(deny("certificate serial does not match"));
        }
        let revoked = |kind: RevocationKind, value: Vec<u8>| {
            let store = self.store.clone();
            async move {
                store.is_revoked(kind, &value).await.map_err(|e| {
                    tracing::error!(error = %e, "revocation lookup failed");
                    TransportError::UnknownPeer
                })
            }
        };
        if revoked(RevocationKind::CertSerial, serial).await? {
            return Err(deny("certificate revoked"));
        }
        if previous {
            // Das vorherige Zertifikat gilt nur, solange das aktuelle nicht widerrufen ist.
            let Some(cur) = record.cert_serial.clone() else {
                return Err(deny("no current certificate serial"));
            };
            if revoked(RevocationKind::CertSerial, cur).await? {
                return Err(deny("current certificate revoked"));
            }
        }
        if revoked(RevocationKind::KeyId, record.key_id.to_vec()).await? {
            return Err(deny("key revoked"));
        }
        let expected_key = HybridPublicKey::from_bytes(&record.hybrid_public_key)?;
        if expected_key.key_id().as_bytes() != &record.key_id {
            return Err(deny("stored key inconsistent"));
        }
        if current && record.prev_cert_serial.is_some() {
            // Erste Verbindung mit der neuen Seriennummer: das alte Zertifikat entfaellt.
            if let Some(cur) = &record.cert_serial {
                if let Err(e) = self
                    .store
                    .clear_prev_cert_serial(zone_id, client_id, cur)
                    .await
                {
                    tracing::warn!(error = %e, "clearing previous certificate serial failed");
                }
            }
        }
        Ok(ResolvedPeer {
            identity,
            expected_key,
        })
    }
}
