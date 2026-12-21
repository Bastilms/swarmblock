//! Enrollment service (TECH_STACK 5.2 "Enrollment", check sequence 5.2).
//!
//! Before the TLS handshake, [`pre_handshake_check`] limits the connections per
//! source IP. Order per request (abort early, expensive checks last):
//! 1. rate limit per source IP (`governor`)
//! 2. size checks (token, CSR, public key, proof)
//! 3. `hybrid_public_key` == key checked in the channel binding
//! 4. proof of possession (context `CTX_ENROLL`)
//! 5. key ID not revoked and not yet registered
//! 6. check CSR (structure, signature, Ed25519) so a broken CSR does not use up the token
//! 7. redeem the token atomically (zone/kind from the token record)
//! 8. generate the client ID server-side, issue certificate, create client as `pending`
//! 9. audit entry, response
//!
//! Externally there are only generic errors; details are in the log.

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

/// Maximum CSR size.
pub const MAX_CSR_LEN: usize = 8 * 1024;
/// From this number of tracked IPs on, the limiter is cleaned up.
const LIMITER_CLEANUP_THRESHOLD: usize = 10_000;
/// Factor of the pre-handshake limit relative to the handler limit.
const PRE_HANDSHAKE_FACTOR: NonZeroU32 = match NonZeroU32::new(4) {
    Some(n) => n,
    None => unreachable!(),
};

type KeyedLimiter = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>;

/// Internal rejection reasons (only for the log; generic externally).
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

/// Rate-limit key: IPv6 is truncated to the /64 prefix.
fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
            u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000,
        )),
        v4 => v4,
    }
}

/// Rate limiter per source IP (IPv6 truncated to /64).
pub(crate) struct IpRateLimiter(KeyedLimiter);

impl IpRateLimiter {
    pub(crate) fn new(per_minute: NonZeroU32, burst: NonZeroU32) -> Self {
        Self(RateLimiter::keyed(
            Quota::per_minute(per_minute).allow_burst(burst),
        ))
    }

    /// `true` if the request is allowed.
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

/// Pre-check per source IP before the TLS handshake (counts connections, not
/// requests). The limit is [`PRE_HANDSHAKE_FACTOR`] times the handler limit, so that the
/// stricter handler limiter still applies.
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

/// Implementation of the `EnrollmentService`.
pub struct EnrollService<S> {
    store: Arc<S>,
    ca: Arc<CertificateAuthority>,
    master_public_key: Vec<u8>,
    cert_validity: Duration,
    limiter: IpRateLimiter,
}

impl<S> EnrollService<S> {
    /// Creates the service from the master identity and configuration.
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
        // 1. Rate limit
        self.check_rate(peer.remote_addr.ip())?;

        // 2. Sizes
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

        // 3. Key must correspond to the one checked in the channel binding
        if req.hybrid_public_key != peer.public_key.to_bytes() {
            return Err(Reject::Denied("public key differs from channel binding"));
        }

        // 4. Proof of possession (plain BLAKE3, see enrollment.proto)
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

        // 5. Key ID: not revoked, not already registered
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

        // 5a. Check CSR before the token is consumed
        validate_csr(&req.csr_der).map_err(|_| Reject::Invalid("csr invalid"))?;

        // 6. Redeem token atomically; zone and kind come from the record
        let redeemed = match self
            .store
            .redeem_token(&token_hash(&token), now_millis())
            .await
        {
            Ok(r) => r,
            Err(StoreError::TokenInvalid) => return Err(Reject::Denied("token invalid")),
            Err(e) => return Err(internal(e)),
        };

        // 7. Client ID, certificate, record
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
        // Fail-closed: without an audit entry there is no enrollment. The record is removed
        // again; the token has at this point already been redeemed (atomically in
        // step 6) and must be reissued.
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
