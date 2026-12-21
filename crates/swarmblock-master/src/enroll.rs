//! Enrollment-Dienst (TECH_STACK 5.2 "Enrollment", Prueffolge 5.2).
//!
//! Vor dem TLS-Handshake begrenzt [`pre_handshake_check`] die Verbindungen pro
//! Quell-IP. Reihenfolge je Anfrage (frueh abbrechen, teure Pruefungen zuletzt):
//! 1. Rate-Limit pro Quell-IP (`governor`)
//! 2. Groessenpruefungen (Token, CSR, Public Key, Proof)
//! 3. `hybrid_public_key` == in der Kanalbindung geprueftem Schluessel
//! 4. Proof-of-Possession (Kontext `CTX_ENROLL`)
//! 5. Key-ID nicht widerrufen und noch nicht registriert
//! 6. CSR pruefen (Struktur, Signatur, Ed25519), damit eine kaputte CSR das Token nicht verbraucht
//! 7. Token atomar einloesen (Zone/Art aus dem Token-Datensatz)
//! 8. Client-ID serverseitig erzeugen, Zertifikat ausstellen, Client als `pending` anlegen
//! 9. Audit-Eintrag, Antwort
//!
//! Nach aussen gibt es nur generische Fehler; Details stehen im Log.

use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use swarmblock_core::crypto::{
    HybridSignature, CTX_ENROLL, HYBRID_PUBLIC_KEY_LEN, HYBRID_SIGNATURE_LEN,
};
use swarmblock_core::enroll_token::{token_hash, SECRET_LEN};
use swarmblock_core::pki::{cert_serial, validate_csr, CertificateAuthority, Identity, PkiError};
use swarmblock_core::transport::{PeerInfo, PreHandshakeCheck};
use swarmblock_proto::v1::enrollment_service_server::EnrollmentService;
use swarmblock_proto::v1::{EnrollRequest, EnrollResponse, EnrollStatus};
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

use crate::config::MasterConfig;
use crate::identity::MasterIdentity;
use crate::store::{
    AuditLog, ClientKind, ClientStore, NewAuditEvent, NewClient, RevocationKind, RevocationStore,
    StoreError, TokenStore,
};
use crate::util::{hex, now_millis};

/// Maximale CSR-Groesse.
pub const MAX_CSR_LEN: usize = 8 * 1024;
/// Ab dieser Zahl getrackter IPs wird der Limiter aufgeraeumt.
const LIMITER_CLEANUP_THRESHOLD: usize = 10_000;
/// Faktor des Vor-Handshake-Limits gegenueber dem Handler-Limit.
const PRE_HANDSHAKE_FACTOR: NonZeroU32 = match NonZeroU32::new(4) {
    Some(n) => n,
    None => unreachable!(),
};

type KeyedLimiter = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>;

/// Interne Ablehnungsgruende (nur fuer das Log; nach aussen generisch).
#[derive(Debug)]
pub(crate) enum Reject {
    RateLimited,
    Invalid(&'static str),
    Denied(&'static str),
    Internal(String),
}

impl Reject {
    pub(crate) fn reason(&self) -> &str {
        match self {
            Self::RateLimited => "rate limited",
            Self::Invalid(r) | Self::Denied(r) => r,
            Self::Internal(r) => r,
        }
    }
}

impl From<Reject> for Status {
    fn from(r: Reject) -> Self {
        match r {
            Reject::RateLimited => Status::resource_exhausted("rate limit exceeded"),
            Reject::Invalid(_) => Status::invalid_argument("invalid request"),
            Reject::Denied(_) => Status::permission_denied("enrollment denied"),
            Reject::Internal(_) => Status::internal("internal error"),
        }
    }
}

pub(crate) fn internal(e: impl std::fmt::Display) -> Reject {
    Reject::Internal(e.to_string())
}

/// Rate-Limit-Schluessel: IPv6 wird auf das /64-Praefix gekuerzt.
fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
            u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000,
        )),
        v4 => v4,
    }
}

/// Rate-Limiter pro Quell-IP (IPv6 auf /64 gekuerzt).
pub(crate) struct IpRateLimiter(KeyedLimiter);

impl IpRateLimiter {
    pub(crate) fn new(per_minute: NonZeroU32, burst: NonZeroU32) -> Self {
        Self(RateLimiter::keyed(
            Quota::per_minute(per_minute).allow_burst(burst),
        ))
    }

    /// `true`, wenn die Anfrage zugelassen ist.
    pub(crate) fn check(&self, ip: IpAddr) -> bool {
        if self.0.len() > LIMITER_CLEANUP_THRESHOLD {
            self.0.retain_recent();
            self.0.shrink_to_fit();
        }
        self.0.check_key(&limiter_key(ip)).is_ok()
    }
}

pub(crate) fn limits(
    cfg: &MasterConfig,
) -> Result<(NonZeroU32, NonZeroU32), crate::error::MasterError> {
    let per_minute = NonZeroU32::new(cfg.limits.enroll_per_minute)
        .ok_or_else(|| crate::error::MasterError::Invalid("enroll_per_minute is 0".into()))?;
    let burst = NonZeroU32::new(cfg.limits.enroll_burst)
        .ok_or_else(|| crate::error::MasterError::Invalid("enroll_burst is 0".into()))?;
    Ok((per_minute, burst))
}

/// Vorpruefung pro Quell-IP vor dem TLS-Handshake (zaehlt Verbindungen, nicht
/// Anfragen). Das Limit ist das [`PRE_HANDSHAKE_FACTOR`]-fache des
/// Handler-Limits, damit der strengere Handler-Limiter weiter greift.
pub fn pre_handshake_check(
    cfg: &MasterConfig,
) -> Result<PreHandshakeCheck, crate::error::MasterError> {
    let (per_minute, burst) = limits(cfg)?;
    let limiter = IpRateLimiter::new(
        per_minute.saturating_mul(PRE_HANDSHAKE_FACTOR),
        burst.saturating_mul(PRE_HANDSHAKE_FACTOR),
    );
    Ok(Arc::new(move |ip| {
        let allowed = limiter.check(ip);
        if !allowed {
            crate::metrics::enrollment("rate_limited");
        }
        allowed
    }))
}

/// Implementierung des `EnrollmentService`.
pub struct EnrollService<S> {
    store: Arc<S>,
    ca: Arc<CertificateAuthority>,
    master_public_key: Vec<u8>,
    cert_validity: Duration,
    limiter: IpRateLimiter,
}

impl<S> EnrollService<S> {
    /// Erzeugt den Dienst aus Master-Identitaet und Konfiguration.
    pub fn new(
        store: Arc<S>,
        identity: &MasterIdentity,
        cfg: &MasterConfig,
    ) -> Result<Self, crate::error::MasterError> {
        let (per_minute, burst) = limits(cfg)?;
        Ok(Self {
            store,
            ca: identity.ca.clone(),
            master_public_key: identity.public_key().to_bytes(),
            cert_validity: cfg.cert_validity_client,
            limiter: IpRateLimiter::new(per_minute, burst),
        })
    }

    fn check_rate(&self, ip: IpAddr) -> Result<(), Reject> {
        if self.limiter.check(ip) {
            Ok(())
        } else {
            Err(Reject::RateLimited)
        }
    }
}

impl<S> EnrollService<S>
where
    S: ClientStore + TokenStore + RevocationStore + AuditLog + Send + Sync + 'static,
{
    async fn enroll_inner(
        &self,
        peer: &PeerInfo,
        req: EnrollRequest,
    ) -> Result<EnrollResponse, Reject> {
        // 1. Rate-Limit
        self.check_rate(peer.remote_addr.ip())?;

        // 2. Groessen
        let token: Zeroizing<[u8; SECRET_LEN]> = Zeroizing::new(
            req.token
                .as_slice()
                .try_into()
                .map_err(|_| Reject::Invalid("token length"))?,
        );
        if req.csr_der.is_empty() || req.csr_der.len() > MAX_CSR_LEN {
            return Err(Reject::Invalid("csr length"));
        }
        if req.hybrid_public_key.len() != HYBRID_PUBLIC_KEY_LEN {
            return Err(Reject::Invalid("public key length"));
        }
        if req.proof.len() != HYBRID_SIGNATURE_LEN {
            return Err(Reject::Invalid("proof length"));
        }

        // 3. Schluessel muss dem in der Kanalbindung geprueften entsprechen
        if req.hybrid_public_key != peer.public_key.to_bytes() {
            return Err(Reject::Denied("public key differs from channel binding"));
        }

        // 4. Proof-of-Possession (reines BLAKE3, siehe enrollment.proto)
        let mut msg = Vec::with_capacity(64 + req.hybrid_public_key.len() + peer.exporter.len());
        msg.extend_from_slice(blake3::hash(&*token).as_bytes());
        msg.extend_from_slice(blake3::hash(&req.csr_der).as_bytes());
        msg.extend_from_slice(&req.hybrid_public_key);
        msg.extend_from_slice(&peer.exporter);
        let proof =
            HybridSignature::from_bytes(&req.proof).map_err(|_| Reject::Invalid("proof format"))?;
        peer.public_key
            .verify(CTX_ENROLL, &msg, &proof)
            .map_err(|_| Reject::Denied("proof invalid"))?;

        // 5. Key-ID: nicht widerrufen, nicht bereits registriert
        let key_id = peer.key_id.as_bytes();
        if self
            .store
            .is_revoked(RevocationKind::KeyId, key_id)
            .await
            .map_err(internal)?
        {
            return Err(Reject::Denied("key revoked"));
        }
        if self
            .store
            .get_client_by_key_id(key_id)
            .await
            .map_err(internal)?
            .is_some()
        {
            return Err(Reject::Denied("key already registered"));
        }

        // 5a. CSR pruefen, bevor das Token verbraucht wird
        validate_csr(&req.csr_der).map_err(|_| Reject::Invalid("csr invalid"))?;

        // 6. Token atomar einloesen; Zone und Art stammen aus dem Datensatz
        let redeemed = match self
            .store
            .redeem_token(&token_hash(&token), now_millis())
            .await
        {
            Ok(r) => r,
            Err(StoreError::TokenInvalid) => return Err(Reject::Denied("token invalid")),
            Err(e) => return Err(internal(e)),
        };

        // 7. Client-ID, Zertifikat, Datensatz
        let mut id_bytes = [0u8; 8];
        aws_lc_rs::rand::fill(&mut id_bytes).map_err(|_| internal("random generator failed"))?;
        let (prefix, identity, client_id) = {
            let suffix = hex(&id_bytes);
            match redeemed.kind {
                ClientKind::Client => {
                    let id = format!("c-{suffix}");
                    (
                        "c",
                        Identity::Client {
                            zone_id: redeemed.zone_id.clone(),
                            client_id: id.clone(),
                        },
                        id,
                    )
                }
                ClientKind::Bouncer => {
                    let id = format!("b-{suffix}");
                    (
                        "b",
                        Identity::Bouncer {
                            zone_id: redeemed.zone_id.clone(),
                            bouncer_id: id.clone(),
                        },
                        id,
                    )
                }
            }
        };
        debug_assert!(client_id.starts_with(prefix));
        let cert_der = match self
            .ca
            .issue_from_csr(&req.csr_der, &identity, self.cert_validity)
        {
            Ok(c) => c,
            Err(PkiError::InvalidCsr) => return Err(Reject::Invalid("csr invalid")),
            Err(e) => return Err(internal(e)),
        };
        let serial = cert_serial(&cert_der).map_err(internal)?;
        match self
            .store
            .add_client(&NewClient {
                zone_id: redeemed.zone_id.clone(),
                client_id: client_id.clone(),
                kind: redeemed.kind,
                hybrid_public_key: req.hybrid_public_key.clone(),
                cert_serial: Some(serial.clone()),
                enrolled_at: now_millis(),
            })
            .await
        {
            Ok(_) => {}
            Err(StoreError::AlreadyExists) => return Err(Reject::Denied("client exists")),
            Err(e) => return Err(internal(e)),
        }

        // 8. Audit
        let audit = NewAuditEvent {
            at: now_millis(),
            actor: "enrollment".into(),
            action: "client.enroll".into(),
            target: Some(format!("{}/{client_id}", redeemed.zone_id)),
            details: serde_json::json!({
                "kind": match redeemed.kind { ClientKind::Client => "client", ClientKind::Bouncer => "bouncer" },
                "key_id": peer.key_id.to_string(),
                "cert_serial": hex(&serial),
                "remote_ip": peer.remote_addr.ip().to_string(),
            }),
        };
        // Fail-closed: ohne Audit-Eintrag kein Enrollment. Der Datensatz wird wieder
        // entfernt; das Token ist zu diesem Zeitpunkt bereits eingeloest (atomar in
        // Schritt 6) und muss neu ausgestellt werden.
        if let Err(e) = self.store.append(&audit).await {
            tracing::error!(error = %e, "audit write failed for enrollment");
            if let Err(e2) = self
                .store
                .remove_client(&redeemed.zone_id, &client_id)
                .await
            {
                tracing::error!(error = %e2, "rollback of enrollment failed");
            }
            return Err(internal(e));
        }

        Ok(EnrollResponse {
            client_cert_der: cert_der,
            ca_chain_der: vec![self.ca.cert_der().to_vec()],
            master_hybrid_public_key: self.master_public_key.clone(),
            status: EnrollStatus::Pending as i32,
        })
    }
}

#[tonic::async_trait]
impl<S> EnrollmentService for EnrollService<S>
where
    S: ClientStore + TokenStore + RevocationStore + AuditLog + Send + Sync + 'static,
{
    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let peer = request
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| Status::from(internal("peer info missing")))?;
        if peer.identity.is_some() {
            tracing::warn!(remote = %peer.remote_addr, "enrollment with client certificate rejected");
            crate::metrics::enrollment("denied");
            return Err(Reject::Denied("client certificate presented").into());
        }
        match self.enroll_inner(&peer, request.into_inner()).await {
            Ok(resp) => {
                crate::metrics::enrollment("success");
                Ok(Response::new(resp))
            }
            Err(reject) => {
                crate::metrics::enrollment(match reject {
                    Reject::RateLimited => "rate_limited",
                    Reject::Invalid(_) => "invalid",
                    Reject::Denied(_) => "denied",
                    Reject::Internal(_) => "internal",
                });
                tracing::warn!(remote = %peer.remote_addr, reason = reject.reason(), "enrollment rejected");
                Err(reject.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_key_masks_ipv6_to_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:1111:2222:3333:4444".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(limiter_key(a), limiter_key(b));
        assert_ne!(limiter_key(a), limiter_key(c));
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(limiter_key(v4), v4);
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(limiter_key(mapped), v4);
    }
}
