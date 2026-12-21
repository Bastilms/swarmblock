//! Server-Seite von Join und Erneuerung (TECH_STACK 2.12 "Join und
//! Schluesselregistrierung", 5.2).
//!
//! Pruefreihenfolge je `Join` (frueh abbrechen, Teures zuletzt), nach aussen nur
//! generische Fehler:
//! 1. Rate-Limit pro Quell-IP
//! 2. Groessen (Token, CSR, Schluessel, Proof)
//! 3. Schluessel == in der Kanalbindung geprueftem Schluessel
//! 4. Token existiert und ist einloesbar (billig, vor jeder Signaturpruefung)
//! 5. Proof-of-Possession (`CTX_ACCESS_JOIN`, bindet Token-Hash, CSR, Schluessel,
//!    TLS-Exporter; auf einem Blocking-Thread)
//! 6. Schluessel nicht widerrufen; ein schon registrierter Schluessel nur desselben
//!    Accounts (Neubeitritt nach `community leave` oder einem Fehler)
//! 7. CSR pruefen (eine kaputte CSR verbraucht das Token nicht)
//! 8. Zertifikat (`small_setup` + `account_id`) ausstellen, Absicht auditieren (fail-closed)
//! 9. Token atomar einloesen, Schluessel-Grenze erzwingen, Schluessel registrieren bzw.
//!    beim Neubeitritt die Zeile auf das neue Zertifikat umstellen
//! 10. Peer-Zeile (`small_setup`) anlegen (bei einem Fehler wird der neue Schluessel
//!     wieder entfernt), Audit, Antwort

use swarmblock_core::access_token::{token_hash, SECRET_LEN};
use swarmblock_core::crypto::{
    HybridPublicKey, HybridSignature, CTX_ACCESS_JOIN, CTX_RENEW, HYBRID_PUBLIC_KEY_LEN,
    HYBRID_SIGNATURE_LEN,
};
use swarmblock_core::pki::{cert_serial, cert_validity, validate_csr, Identity, PkiError};
use swarmblock_core::renewal::renew_proof_message;
use swarmblock_core::transport::PeerInfo;
use swarmblock_proto::v1::{JoinRequest, JoinResponse, RenewRequest, RenewResponse};
use tonic::Status;
use zeroize::Zeroizing;

use super::service::AccessServiceImpl;
use super::small_peer_id;
use crate::enroll::{internal, Reject, MAX_CSR_LEN};
use crate::resolver::prev_serial_in_grace;
use crate::state::MasterStore;
use crate::store::{
    AccessKey, CertRenewal, PeerRecord, PeerRole, ReceiveMode, RevocationKind, StoreError,
    TrustLevel,
};
use crate::util::hex;

/// Join-Proof-Text: `token_hash || BLAKE3(csr) || hybrid_public_key || tls_exporter`.
#[must_use]
pub fn join_proof_message(
    token_hash: &[u8; 32],
    csr_der: &[u8],
    public_key: &[u8],
    exporter: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + public_key.len() + exporter.len());
    msg.extend_from_slice(token_hash);
    msg.extend_from_slice(blake3::hash(csr_der).as_bytes());
    msg.extend_from_slice(public_key);
    msg.extend_from_slice(exporter);
    msg
}

impl<S: MasterStore> AccessServiceImpl<S> {
    pub(super) async fn join_inner(
        &self,
        peer: &PeerInfo,
        req: JoinRequest,
    ) -> Result<JoinResponse, Reject> {
        let st = &self.state;
        if !st.access.cfg.enabled {
            return Err(Reject::Denied("access role disabled"));
        }
        if !self.limiter.check(peer.remote_addr.ip()) {
            return Err(Reject::RateLimited);
        }
        let secret: Zeroizing<[u8; SECRET_LEN]> = Zeroizing::new(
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
        if req.hybrid_public_key != peer.public_key.to_bytes() {
            return Err(Reject::Denied("public key differs from channel binding"));
        }
        let hash = token_hash(&secret);
        let now = st.now();
        // Billig zuerst: das Token muss existieren, gueltig und einloesbar sein. Erst danach
        // die teure Proof-Pruefung (unbekannte Tokens verursachen keine Signaturpruefung).
        // Nach aussen kein Unterschied zwischen unbekannt, abgelaufen und verbraucht.
        let account_id = st
            .store
            .peek_access_token(&hash, now)
            .await
            .map_err(internal)?
            .ok_or(Reject::Denied("token invalid"))?;
        let msg = join_proof_message(&hash, &req.csr_der, &req.hybrid_public_key, &peer.exporter);
        let proof =
            HybridSignature::from_bytes(&req.proof).map_err(|_| Reject::Invalid("proof format"))?;
        let public_key = peer.public_key.clone();
        let proof_ok =
            tokio::task::spawn_blocking(move || public_key.verify(CTX_ACCESS_JOIN, &msg, &proof))
                .await
                .map_err(internal)?
                .is_ok();
        if !proof_ok {
            return Err(Reject::Denied("proof invalid"));
        }

        let key_id = *peer.key_id.as_bytes();
        if st
            .store
            .is_revoked(RevocationKind::KeyId, &key_id)
            .await
            .map_err(internal)?
        {
            return Err(Reject::Denied("key revoked"));
        }
        // Ein registrierter Schluessel darf mit einem neuen Token desselben Accounts erneut
        // beitreten (nach `community leave` oder einem Fehler nach dem Einloesen); der eines
        // anderen Accounts oder ein widerrufener nie.
        match st.store.get_access_key(&key_id).await.map_err(internal)? {
            Some(k) if k.revoked_at.is_some() => return Err(Reject::Denied("key revoked")),
            Some(k) if k.account_id != account_id => {
                return Err(Reject::Denied("key already registered"))
            }
            _ => {}
        }
        validate_csr(&req.csr_der).map_err(|_| Reject::Invalid("csr invalid"))?;

        let community = st
            .access_community_peer()
            .map_err(|e| internal(format!("community peer: {e}")))?;
        let cert_der = match st.identity.ca.issue_from_csr(
            &req.csr_der,
            &Identity::SmallSetup {
                account_id: account_id.clone(),
            },
            st.client_cert_validity,
        ) {
            Ok(c) => c,
            Err(PkiError::InvalidCsr) => return Err(Reject::Invalid("csr invalid")),
            Err(e) => return Err(internal(e)),
        };
        let serial = cert_serial(&cert_der).map_err(internal)?;
        let peer_id = small_peer_id(&key_id);
        let grace = i64::try_from(st.access.cfg.key_grace.as_millis()).unwrap_or(i64::MAX);
        let grace_until = now.saturating_add(grace);
        let key = AccessKey {
            key_id,
            account_id: account_id.clone(),
            public_key: req.hybrid_public_key.clone(),
            peer_id: peer_id.clone(),
            cert_serial: Some(serial.clone()),
            prev_cert_serial: None,
            cert_renewed_at: None,
            registered_at: now,
            grace_until,
            revoked_at: None,
        };
        // Absicht zuerst und fail-closed: ohne Audit-Eintrag wird das Token nicht eingeloest.
        st.audit_checked(
            "access-join",
            "access.join_intended",
            Some(account_id.clone()),
            serde_json::json!({
                "token_ref": hex(&hash[..8]),
                "key_id": hex(&key_id),
                "remote_ip": peer.remote_addr.ip().to_string(),
            }),
        )
        .await
        .map_err(internal)?;
        let redeemed = match st
            .store
            .redeem_access_token(&hash, now, &key, st.access.cfg.max_keys_per_account)
            .await
        {
            Ok(r) => r,
            Err(StoreError::TokenInvalid) => return Err(Reject::Denied("token invalid")),
            Err(StoreError::LimitReached(_)) => return Err(Reject::Denied("key limit reached")),
            Err(StoreError::AlreadyExists) => return Err(Reject::Denied("key already registered")),
            Err(e) => return Err(internal(e)),
        };
        let grace_until = redeemed.key.grace_until;
        if redeemed.rejoined {
            // Der alte Zugang (Zertifikat, laufende Verbindung) gilt nicht mehr; die
            // Peer-Zeile bleibt (Sequenzen, Zaehler). Fehlt sie, wird sie neu angelegt.
            if st.peers.registry.get(&peer_id).is_none() {
                self.add_small_peer(&req, key_id, &peer_id, &account_id, now)
                    .await
                    .map_err(|(_, e)| e)?;
            }
            st.peers.terminate(&peer_id);
        } else {
            // Ab hier ist das Token verbraucht: bei einem Fehler wird der neue Schluessel
            // wieder entfernt (kein blockierender Eintrag; mit einem neuen Token ist ein
            // erneuter Beitritt moeglich). Eine fremde Zeile gleicher ID bleibt unberuehrt.
            if let Err((added, e)) = self
                .add_small_peer(&req, key_id, &peer_id, &account_id, now)
                .await
            {
                let _ = st.store.delete_access_key(&key_id, &serial).await;
                if added {
                    let _ = st.store.remove_peer(&peer_id).await;
                    let _ = st.reload_peers().await;
                }
                tracing::error!(reason = e.reason(), "join rolled back");
                return Err(e);
            }
        }
        // Stimmen des Accounts zaehlen wieder (ein widerrufener letzter Schluessel hatte sie
        // gesperrt).
        st.access.unbar_account(&account_id);
        st.audit(
            "access-join",
            "access.token_redeemed",
            Some(account_id.clone()),
            serde_json::json!({
                "token_ref": hex(&hash[..8]),
                "remote_ip": peer.remote_addr.ip().to_string(),
            }),
        )
        .await;
        st.audit(
            "access-join",
            "access.key_registered",
            Some(account_id.clone()),
            serde_json::json!({
                "key_id": hex(&key_id),
                "cert_serial": hex(&serial),
                "grace_until_ms": grace_until,
                "rejoined": redeemed.rejoined,
                "remote_ip": peer.remote_addr.ip().to_string(),
            }),
        )
        .await;
        // Benachrichtigung des Inhabers (Portal-Ereignis und E-Mail, falls konfiguriert).
        st.access_notify(&account_id, "token_redeemed", "owner", true)
            .await;
        if !redeemed.rejoined {
            st.access_notify(&account_id, "key_registered", "owner", true)
                .await;
        }
        Ok(JoinResponse {
            cert_der,
            ca_chain_der: vec![st.identity.ca.cert_der().to_vec()],
            account_id,
            access_master_id: st.master_id.clone(),
            community_public_key: community.public_key.clone(),
            community_master_id: community.peer_id.clone(),
            grace_until_ms: grace_until,
            data_endpoint: st.access.cfg.data_endpoint.clone(),
        })
    }

    /// Legt die Peer-Zeile (`small_setup`) des Schluessels an und laedt die Peer-Tabelle.
    /// Im Fehlerfall sagt das erste Feld, ob die Zeile schon angelegt wurde.
    async fn add_small_peer(
        &self,
        req: &JoinRequest,
        key_id: [u8; 32],
        peer_id: &str,
        account_id: &str,
        now: crate::store::Millis,
    ) -> Result<(), (bool, Reject)> {
        let st = &self.state;
        let record = PeerRecord {
            peer_id: peer_id.to_owned(),
            endpoint: "-".into(),
            tls_server_name: "-".into(),
            ca_cert_der: st.identity.ca.cert_der().to_vec(),
            cert_fingerprint: None,
            public_key: req.hybrid_public_key.clone(),
            key_id,
            operator_id: None,
            canary: false,
            role: PeerRole::SmallSetup,
            trust_level: TrustLevel::Observer,
            trust_score: 0.0,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            accept_policy_json: "{}".into(),
            // Durchgereicht werden nur Community-Vorschlaege (siehe `peer/forward.rs`).
            forward_policy_json: r#"{"only_local":false}"#.into(),
            rate_limits_json: "{}".into(),
            enabled: true,
            created_at: now,
            account_id: Some(account_id.to_owned()),
        };
        st.store
            .add_peer(&record)
            .await
            .map_err(|e| (false, internal(e)))?;
        st.reload_peers().await.map_err(|e| (true, internal(e)))?;
        Ok(())
    }

    /// Erneuerung des `small_setup`-Zertifikats (Strict-mTLS-Listener). Identitaet und
    /// Schluessel stammen aus Zertifikat und Store, nie aus dem CSR.
    pub(super) async fn renew_inner(
        &self,
        peer: &PeerInfo,
        account_id: &str,
        req: RenewRequest,
    ) -> Result<RenewResponse, Status> {
        let st = &self.state;
        let unauth = |why: &str| {
            tracing::warn!(reason = why, "access renewal denied");
            Status::unauthenticated("unauthenticated")
        };
        let invalid = || Status::invalid_argument("invalid request");
        if req.csr_der.is_empty()
            || req.csr_der.len() > MAX_CSR_LEN
            || req.proof.len() != HYBRID_SIGNATURE_LEN
        {
            return Err(invalid());
        }
        let key = st
            .store
            .get_access_key(peer.key_id.as_bytes())
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .filter(|k| k.account_id == account_id && k.revoked_at.is_none())
            .ok_or_else(|| unauth("unknown or revoked key"))?;
        let now = st.now();
        let presented = peer
            .peer_cert_der
            .as_deref()
            .ok_or_else(|| unauth("no client certificate"))?;
        let serial = cert_serial(presented).map_err(|_| unauth("bad certificate"))?;
        let is_current = key.cert_serial.as_deref() == Some(serial.as_slice());
        let is_previous = key.prev_cert_serial.as_deref() == Some(serial.as_slice())
            && prev_serial_in_grace(key.cert_renewed_at, now, st.cfg.prev_cert_grace);
        let (true, Some(current)) = (is_current || is_previous, key.cert_serial.clone()) else {
            return Err(unauth("certificate serial is not current"));
        };
        let mut checks = vec![
            (RevocationKind::CertSerial, serial.clone()),
            (RevocationKind::KeyId, key.key_id.to_vec()),
        ];
        if is_previous {
            checks.push((RevocationKind::CertSerial, current.clone()));
        }
        for (kind, value) in checks {
            if st
                .store
                .is_revoked(kind, &value)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
            {
                return Err(unauth("certificate or key revoked"));
            }
        }
        let msg = renew_proof_message(&req.csr_der, &peer.exporter);
        let verified = match (
            HybridSignature::from_bytes(&req.proof),
            HybridPublicKey::from_bytes(&key.public_key),
        ) {
            (Ok(sig), Ok(pk)) => {
                tokio::task::spawn_blocking(move || pk.verify(CTX_RENEW, &msg, &sig))
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?
                    .is_ok()
            }
            _ => false,
        };
        if !verified {
            return Err(unauth("renewal proof invalid"));
        }
        validate_csr(&req.csr_der).map_err(|_| invalid())?;
        let cert_der = st
            .identity
            .ca
            .issue_from_csr(
                &req.csr_der,
                &Identity::SmallSetup {
                    account_id: account_id.to_owned(),
                },
                st.client_cert_validity,
            )
            .map_err(|e| Status::internal(e.to_string()))?;
        let new_serial = cert_serial(&cert_der).map_err(|e| Status::internal(e.to_string()))?;
        let not_after_ms = cert_validity(&cert_der)
            .map_err(|e| Status::internal(e.to_string()))?
            .not_after_ms;
        let details = serde_json::json!({
            "key_id": hex(&key.key_id),
            "old_serial": hex(&current),
            "new_serial": hex(&new_serial),
            "not_after_ms": not_after_ms,
            "remote_ip": peer.remote_addr.ip().to_string(),
        });
        st.audit_checked(
            "small-setup",
            "access.cert_renew_intended",
            Some(account_id.to_owned()),
            details.clone(),
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        let min_interval = if is_current {
            i64::try_from(st.cfg.cert_renew_min_interval.as_millis()).unwrap_or(i64::MAX)
        } else {
            0
        };
        match st
            .store
            .renew_access_key_cert(&key.key_id, &current, &new_serial, now, min_interval)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
        {
            CertRenewal::Renewed => {}
            CertRenewal::RateLimited => {
                return Err(Status::resource_exhausted("rate limit exceeded"))
            }
            CertRenewal::Conflict => return Err(Status::aborted("conflict")),
        }
        st.audit(
            "small-setup",
            "access.cert_renewed",
            Some(account_id.to_owned()),
            details,
        )
        .await;
        Ok(RenewResponse {
            cert_der,
            ca_chain_der: vec![st.identity.ca.cert_der().to_vec()],
            not_after_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use swarmblock_core::crypto::HybridKeyPair;

    use super::*;
    use crate::clock::SystemClock;
    use crate::config::MasterConfig;
    use crate::identity::MasterIdentity;
    use crate::init::{init, open_initialized_store, open_keystore};
    use crate::state::MasterState;

    /// Ein unbekanntes Token wird vor der teuren Proof-Pruefung abgewiesen: mit einem
    /// kaputten Proof lautet der Grund `token invalid`, nicht `proof invalid`/`proof format`.
    #[tokio::test]
    async fn an_unknown_token_is_rejected_before_the_proof_is_verified() {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("swb-join-unit-{}", hex(&r)));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = MasterConfig::for_tests("acc-unit", dir.join("data"));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.peer_listen = Some(listener.local_addr().unwrap());
        cfg.peer.public_endpoint = Some(format!(
            "127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        ));
        cfg.peer.tls_server_name = Some("localhost".into());
        cfg.enroll_public_endpoint = "127.0.0.1:1".into();
        cfg.access.enabled = true;
        cfg.access.data_endpoint = "127.0.0.1:1".into();
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let state = MasterState::new(store, identity, &cfg, Arc::new(SystemClock)).unwrap();
        let svc = AccessServiceImpl::new(state, &cfg).unwrap();

        let pair = HybridKeyPair::generate().unwrap();
        let info = PeerInfo {
            identity: None,
            key_id: pair.key_id(),
            public_key: pair.public_key().clone(),
            remote_addr: "127.0.0.1:4000".parse().unwrap(),
            exporter: [7u8; swarmblock_core::channel_binding::EXPORTER_LEN],
            peer_cert_der: None,
        };
        let req = JoinRequest {
            token: vec![9u8; SECRET_LEN],
            csr_der: vec![1u8; 8],
            hybrid_public_key: pair.public_key().to_bytes(),
            proof: vec![0u8; HYBRID_SIGNATURE_LEN],
        };
        let res = svc.join_inner(&info, req).await;
        assert!(
            matches!(res, Err(Reject::Denied("token invalid"))),
            "{res:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
