//! Kleiner Master: Beitritt zu einem Access-Master und Verbindung (TECH_STACK 2.12
//! "Join und Schluesselregistrierung", 5.11).
//!
//! # Join
//!
//! [`MasterState::join_community`] (Admin-API `POST /api/v1/community/join`,
//! `swarmblockctl community join --token-file`) parst das Token und pinnt Access-Master-CA,
//! hybriden Access-Master-Schluessel und hybriden Community-Master-Schluessel (Fingerprints
//! aus dem Token). Der hybride **Master-Schluessel dieses Masters** (`signing_key`) verlaesst
//! den Master nie; registriert wird nur sein Public Key. Das Token wird erst nach dem
//! Audit-Eintrag der Absicht (fail-closed) eingeloest. Das Ergebnis:
//! eine Peer-Zeile mit Rolle `access` (gepinnt: Access-CA, Access-Schluessel) und eine
//! Verbindungszeile `access_links` mit dem Zertifikat der Access-Master-CA (`small_setup`),
//! dem verschluesselten TLS-Schluessel und dem Community-Schluessel als Verzeichnis-Pin.
//!
//! # Verbindung
//!
//! [`spawn_access_dialer`] haelt je Verbindung einen Strom `AccessService.Exchange`
//! (mTLS, X25519MLKEM768, hybride Kanalbindung) und erneuert das Zertifikat vor Ablauf
//! (`AccessService.Renew`). Danach laeuft dieselbe Session-Schleife wie bei Peers.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::access_token::AccessToken;
use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::{HybridPublicKey, CTX_ACCESS_JOIN, CTX_RENEW};
use swarmblock_core::pki::{
    cert_matches_key, cert_validity, generate_csr, identity_from_cert_der, Identity,
};
use swarmblock_core::renewal::{random_unit, renew_proof_message, renewal_delay};
use swarmblock_core::tls::{self, verify_client_cert_with_ca};
use swarmblock_core::transport::{connect, connect_enrollment, connect_with_exporter};
use swarmblock_proto::v1::access_service_client::AccessServiceClient;
use swarmblock_proto::v1::{JoinRequest, RenewRequest, Signed};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;
use zeroize::Zeroizing;

use super::join::join_proof_message;
use crate::admin::{Actor, AdminError, Role};
use crate::error::MasterError;
use crate::peer::{backoff_delay, run_session, PeerInbox};
use crate::state::{MasterState, MasterStore};
use crate::store::{
    validate_id, AccessLink, PeerRecord, PeerRole, ReceiveMode, StoreError, TrustLevel,
};
use crate::users::UserKey;
use crate::util::hex;

/// Zeitlimit fuer Join und Erneuerung.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Einstellungen der neuen Verbindung (Standardwerte restriktiv wie beim Peer-Import).
#[derive(Debug, Clone)]
pub struct JoinParams {
    /// Decisions an den Access-Master senden.
    pub send_enabled: bool,
    /// Empfangsmodus fuer Community-Vorschlaege.
    pub receive_mode: ReceiveMode,
    /// Annahme-Policy (JSON-Objekt) fuer die durchgereichten Vorschlaege.
    pub accept_policy_json: String,
}

impl Default for JoinParams {
    fn default() -> Self {
        Self {
            send_enabled: false,
            receive_mode: ReceiveMode::Off,
            accept_policy_json: "{}".into(),
        }
    }
}

/// Ergebnis eines Beitritts.
#[derive(Debug, Clone)]
pub struct JoinOutcome {
    /// Account beim Access-Master.
    pub account_id: String,
    /// Peer-ID (Master-ID) des Access-Masters.
    pub access_master_id: String,
    /// Master-ID des Community-Masters.
    pub community_master_id: String,
    /// Ende der Karenzzeit des Schluessels (Unix-ms).
    pub grace_until_ms: i64,
}

/// Gepinnter Community-Schluessel einer Verbindung (Verzeichnis-Pin).
#[derive(Debug, Clone)]
pub struct CommunityPin {
    /// Master-ID des Community-Masters (Aussteller des Verzeichnisses).
    pub master_id: String,
    /// Gepinnter hybrider Public Key.
    pub key: HybridPublicKey,
}

fn invalid(m: impl Into<String>) -> AdminError {
    AdminError::Invalid(m.into())
}

fn link_key_name(peer_id: &str) -> String {
    format!("access-link:{peer_id}")
}

fn split_endpoint(endpoint: &str) -> Result<(&str, u16), MasterError> {
    endpoint
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h, p)))
        .ok_or_else(|| MasterError::Invalid("endpoint is not host:port".into()))
}

fn uri_for(name: &str, port: u16) -> String {
    if name.contains(':') {
        format!("http://[{name}]:{port}")
    } else {
        format!("http://{name}:{port}")
    }
}

impl<S: MasterStore> MasterState<S> {
    async fn user_key(&self) -> Result<UserKey, MasterError> {
        UserKey::load_or_create(&*self.server_cert_issuer.keystore).await
    }

    /// Tritt mit einem Access-Token einem Access-Master bei (siehe Moduldoku).
    pub async fn join_community(
        &self,
        actor: &Actor,
        token_text: &str,
        params: JoinParams,
    ) -> Result<JoinOutcome, AdminError> {
        if actor.role != Role::Admin {
            return Err(AdminError::Forbidden(
                "joining requires a master-wide admin",
            ));
        }
        if self.access.cfg.enabled {
            return Err(AdminError::InvalidState(
                "an access master cannot join another access master",
            ));
        }
        // Hoechstens ein Beitritt zugleich (und damit hoechstens eine Verbindung): ein
        // zweiter paralleler Aufruf wird abgewiesen, statt zwei Links anzulegen.
        let Some(_join_guard) = self.access.try_join_lock() else {
            return Err(AdminError::InvalidState(
                "another join to an access master is already in progress",
            ));
        };
        crate::peer::AcceptPolicy::parse(&params.accept_policy_json).map_err(invalid)?;
        let token = AccessToken::parse(token_text.trim())
            .map_err(|e| invalid(format!("invalid access token: {e}")))?;
        if !self.store.list_access_links().await?.is_empty() {
            return Err(AdminError::InvalidState(
                "this master has already joined an access master",
            ));
        }
        let (host, port) = split_endpoint(&token.endpoint)?;
        let addr = tokio::time::timeout(CALL_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| invalid("endpoint lookup timed out"))?
            .map_err(|e| invalid(format!("cannot resolve the endpoint: {e}")))?
            .next()
            .ok_or_else(|| invalid("endpoint does not resolve"))?;
        let tls_cfg = tls::enrollment_client_config_pinned(token.access_ca_fingerprint)
            .map_err(MasterError::from)?;
        let key = self.identity.signing_key.clone();
        let (csr, tls_key) = generate_csr(&Identity::SmallSetup {
            account_id: "hint".into(),
        })
        .map_err(MasterError::from)?;
        let (channel, access_key, exporter) = tokio::time::timeout(
            CALL_TIMEOUT,
            connect_enrollment(
                &uri_for(host, port),
                addr,
                tls_cfg,
                key.clone(),
                token.access_key_id,
            ),
        )
        .await
        .map_err(|_| invalid("connecting to the access master timed out"))?
        .map_err(|e| invalid(format!("cannot connect to the access master: {e}")))?;
        if access_key.key_id() != token.access_key_id {
            return Err(invalid("the access master key does not match the token"));
        }
        let pk = key.public_key().to_bytes();
        let proof = key
            .sign(
                CTX_ACCESS_JOIN,
                &join_proof_message(&token.token_hash(), &csr, &pk, &exporter),
            )
            .map_err(MasterError::from)?
            .to_bytes();
        // Absicht zuerst und fail-closed: ohne Audit-Eintrag wird das Token nicht eingeloest.
        self.audit_checked(
            &actor.name,
            "community.join_intended",
            Some(token.endpoint.clone()),
            serde_json::json!({
                "access_key_id": hex(token.access_key_id.as_bytes()),
                "community_key_id": hex(token.community_key_id.as_bytes()),
                "access_ca_fingerprint": hex(&token.access_ca_fingerprint),
            }),
        )
        .await?;
        let resp = tokio::time::timeout(
            CALL_TIMEOUT,
            AccessServiceClient::new(channel).join(JoinRequest {
                token: token.secret.to_vec(),
                csr_der: csr,
                hybrid_public_key: pk,
                proof,
            }),
        )
        .await
        .map_err(|_| invalid("join timed out"))?
        .map_err(|s| invalid(format!("the access master rejected the join: {}", s.code())))?
        .into_inner();

        // Antwort pruefen: nichts wird uebernommen, was nicht zu den Pins passt.
        let ca_der = resp
            .ca_chain_der
            .iter()
            .find(|c| cert_fingerprint(c) == token.access_ca_fingerprint)
            .cloned()
            .ok_or_else(|| invalid("the response carries no CA matching the pinned fingerprint"))?;
        let identity = identity_from_cert_der(&resp.cert_der)
            .map_err(|_| invalid("the certificate carries no identity"))?;
        if identity
            != (Identity::SmallSetup {
                account_id: resp.account_id.clone(),
            })
        {
            return Err(invalid(
                "the certificate identity does not match the account",
            ));
        }
        if !cert_matches_key(&resp.cert_der, &tls_key) {
            return Err(invalid("the certificate does not match the generated key"));
        }
        verify_client_cert_with_ca(&ca_der, &resp.cert_der, rustls_now(self.now()))
            .map_err(|_| invalid("the certificate is not issued by the pinned CA"))?;
        let community_key = HybridPublicKey::from_bytes(&resp.community_public_key)
            .map_err(|_| invalid("the community key is invalid"))?;
        if community_key.key_id() != token.community_key_id {
            return Err(invalid("the community key does not match the token"));
        }
        for id in [
            &resp.account_id,
            &resp.access_master_id,
            &resp.community_master_id,
        ] {
            validate_id(id).map_err(|_| invalid("the response carries an invalid id"))?;
        }
        if resp.access_master_id == self.master_id
            || resp.community_master_id == self.master_id
            || self.store.get_peer(&resp.access_master_id).await?.is_some()
        {
            return Err(invalid(
                "the access master id collides with an existing peer",
            ));
        }

        let (data_host, _) = split_endpoint(&resp.data_endpoint)?;
        let data_host = data_host.to_owned();
        let user_key = self.user_key().await?;
        let sealed = user_key.seal(&link_key_name(&resp.access_master_id), &tls_key)?;
        let now = self.now();
        let access_key_bytes = access_key.to_bytes();
        let peer = PeerRecord {
            peer_id: resp.access_master_id.clone(),
            endpoint: resp.data_endpoint.clone(),
            tls_server_name: data_host,
            ca_cert_der: ca_der,
            cert_fingerprint: None,
            public_key: access_key_bytes,
            key_id: *access_key.key_id().as_bytes(),
            operator_id: None,
            canary: false,
            role: PeerRole::Access,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: params.send_enabled,
            receive_mode: params.receive_mode,
            accept_policy_json: params.accept_policy_json,
            // Ein kleiner Master sendet Aggregate (`k = 1`-Decisions sind nicht teilbar und
            // verlassen ihn nie): ohne `send_aggregates` waere er wirkungslos.
            forward_policy_json: if params.send_enabled {
                r#"{"send_aggregates":true}"#.into()
            } else {
                "{}".into()
            },
            rate_limits_json: "{}".into(),
            enabled: true,
            created_at: now,
            account_id: None,
        };
        self.store.add_peer(&peer).await.map_err(|e| match e {
            StoreError::AlreadyExists => AdminError::InvalidState(
                "a peer with this id or key already exists (the token is consumed; ask for a new one)",
            ),
            other => other.into(),
        })?;
        if let Err(e) = self
            .store
            .put_access_link(&AccessLink {
                peer_id: resp.access_master_id.clone(),
                account_id: resp.account_id.clone(),
                cert_der: resp.cert_der,
                tls_key_sealed: sealed,
                community_master_id: resp.community_master_id.clone(),
                community_public_key: resp.community_public_key,
                grace_until: resp.grace_until_ms,
                joined_at: now,
            })
            .await
        {
            let _ = self.store.remove_peer(&peer.peer_id).await;
            return Err(e.into());
        }
        self.reload_peers().await?;
        self.audit(
            &actor.name,
            "community.joined",
            Some(resp.access_master_id.clone()),
            serde_json::json!({
                "account_id": resp.account_id,
                "community_master_id": resp.community_master_id,
                "grace_until_ms": resp.grace_until_ms,
                "send_enabled": params.send_enabled,
                "receive_mode": params.receive_mode.as_str(),
            }),
        )
        .await;
        Ok(JoinOutcome {
            account_id: resp.account_id,
            access_master_id: resp.access_master_id,
            community_master_id: resp.community_master_id,
            grace_until_ms: resp.grace_until_ms,
        })
    }

    /// Verlaesst den Access-Master: Verbindung, Peer-Zeile, Zugangsdaten und das beim Beitritt
    /// gepinnte Community-Verzeichnis werden geloescht, die ueber den Access-Master
    /// uebernommenen Decisions zurueckgezogen (wie bei `remove_peer`). Der Schluessel des
    /// Access-Masters kommt nicht auf die Sperrliste und der am Access-Master registrierte
    /// Schluessel dieses Masters bleibt bis zum Widerruf dort stehen: ein erneuter Beitritt
    /// mit einem neuen Token desselben Accounts bleibt moeglich.
    pub async fn leave_community(&self, actor: &Actor) -> Result<(), AdminError> {
        if actor.role != Role::Admin {
            return Err(AdminError::Forbidden(
                "leaving requires a master-wide admin",
            ));
        }
        // Kein Beitritt parallel zum Austritt.
        let Some(_join_guard) = self.access.try_join_lock() else {
            return Err(AdminError::InvalidState(
                "a join to an access master is in progress",
            ));
        };
        let links = self.store.list_access_links().await?;
        if links.is_empty() {
            return Err(AdminError::NotFound);
        }
        for l in links {
            self.audit_checked(
                &actor.name,
                "community.left",
                Some(l.peer_id.clone()),
                serde_json::json!({ "account_id": l.account_id }),
            )
            .await?;
            // Zuerst deaktivieren (Flag), dann unter `decide_lock` zurueckziehen, damit eine
            // laufende Bewertung nach dem Zurueckziehen nichts mehr schreibt.
            if let Some(p) = self.store.get_peer(&l.peer_id).await? {
                if p.enabled {
                    let mut off = p;
                    off.enabled = false;
                    self.store.update_peer(&off).await?;
                    self.reload_peers().await?;
                }
            }
            self.peers.terminate(&l.peer_id);
            self.withdraw_peer_decisions(&l.peer_id, &actor.name)
                .await?;
            self.store.remove_access_link(&l.peer_id).await?;
            match self.store.remove_peer(&l.peer_id).await {
                Ok(()) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            // Verzeichnis des gepinnten Community-Masters (persistiert; der Speicher folgt
            // dem Neuladen der Peer-Tabelle).
            if self.store.get_peer(&l.community_master_id).await?.is_none() {
                self.store
                    .delete_key_directory(&l.community_master_id)
                    .await?;
            }
            self.peers.terminate(&l.peer_id);
        }
        self.reload_peers().await?;
        Ok(())
    }
}

fn rustls_now(ms: i64) -> tokio_rustls::rustls::pki_types::UnixTime {
    tokio_rustls::rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_millis(
        u64::try_from(ms).unwrap_or(0),
    ))
}

/// Dial-relevanter Teil einer Verbindung (bei Aenderung wird neu verbunden).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DialKey {
    endpoint: String,
    tls_server_name: String,
    ca_cert_der: Vec<u8>,
    public_key: Vec<u8>,
    /// Eine Aenderung des Empfangsmodus wirkt ueber einen Neuaufbau (Abonnement-Wunsch).
    receive_mode: ReceiveMode,
}

impl From<&PeerRecord> for DialKey {
    fn from(p: &PeerRecord) -> Self {
        Self {
            endpoint: p.endpoint.clone(),
            tls_server_name: p.tls_server_name.clone(),
            ca_cert_der: p.ca_cert_der.clone(),
            public_key: p.public_key.clone(),
            receive_mode: p.receive_mode,
        }
    }
}

/// Startet den Dialer fuer die Verbindungen zu Access-Mastern. Er folgt Aenderungen
/// der Peer-Tabelle und endet beim Herunterfahren.
pub fn spawn_access_dialer<S: MasterStore>(
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let hub = state.peers.clone();
        let mut changes = hub.registry.subscribe();
        let mut shutdown = state.shutdown_watch();
        let mut tasks: HashMap<String, (DialKey, JoinHandle<()>)> = HashMap::new();
        loop {
            let desired: Vec<_> = hub
                .registry
                .all()
                .into_iter()
                .filter(|p| p.enabled && p.role == PeerRole::Access)
                .collect();
            tasks.retain(|id, (key, handle)| {
                let keep = desired
                    .iter()
                    .any(|p| &p.peer_id == id && DialKey::from(p.as_ref()) == *key);
                if !keep {
                    handle.abort();
                }
                keep && !handle.is_finished()
            });
            for p in desired {
                if !tasks.contains_key(&p.peer_id) {
                    let key = DialKey::from(p.as_ref());
                    let handle =
                        tokio::spawn(dial_loop(state.clone(), inbox.clone(), p.peer_id.clone()));
                    tasks.insert(p.peer_id.clone(), (key, handle));
                }
            }
            tokio::select! {
                r = changes.changed() => if r.is_err() { break },
                () = async { let _ = shutdown.wait_for(|s| *s).await; } => break,
            }
        }
        for (_, (_, handle)) in tasks {
            handle.abort();
        }
    })
}

async fn dial_loop<S: MasterStore>(
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
    peer_id: String,
) {
    let cfg = state.peers.cfg.clone();
    let mut attempt: u32 = 0;
    loop {
        let started = std::time::Instant::now();
        let outcome = dial_once(&state, &inbox, &peer_id).await;
        match &outcome {
            Ok(()) => tracing::info!(peer = %peer_id, "access connection ended"),
            Err(e) => tracing::warn!(peer = %peer_id, error = %e, "access connection failed"),
        }
        if outcome.is_ok() && started.elapsed() >= Duration::from_secs(10) {
            attempt = 0;
        } else {
            attempt = attempt.saturating_add(1);
        }
        let delay = backoff_delay(
            cfg.dial_backoff_min,
            cfg.dial_backoff_max,
            attempt.saturating_sub(1),
            random_unit(),
        );
        tokio::time::sleep(delay).await;
    }
}

/// Zugangsdaten der Verbindung (Zertifikat und entschluesselter TLS-Schluessel).
struct Credentials {
    cert_der: Vec<u8>,
    tls_key: Zeroizing<Vec<u8>>,
}

async fn dial_once<S: MasterStore>(
    state: &Arc<MasterState<S>>,
    inbox: &Arc<dyn PeerInbox>,
    peer_id: &str,
) -> Result<(), MasterError> {
    let hub = &state.peers;
    let peer = hub
        .registry
        .get(peer_id)
        .filter(|p| p.enabled && p.role == PeerRole::Access)
        .ok_or_else(|| MasterError::Invalid("access peer not enabled".into()))?;
    let link = state
        .store
        .list_access_links()
        .await?
        .into_iter()
        .find(|l| l.peer_id == peer_id)
        .ok_or_else(|| MasterError::Invalid("no access link".into()))?;
    let user_key = state.user_key().await?;
    let tls_key = user_key
        .open(&link_key_name(peer_id), &link.tls_key_sealed)
        .ok_or_else(|| MasterError::Invalid("cannot decrypt the access link key".into()))?;
    let (host, port) = split_endpoint(&peer.endpoint)?;
    let addr = tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| MasterError::Invalid("access endpoint does not resolve".into()))?;
    let uri = uri_for(&peer.tls_server_name, port);
    let pinned = HybridPublicKey::from_bytes(&peer.public_key)?;
    let mut creds = Credentials {
        cert_der: link.cert_der.clone(),
        tls_key,
    };
    let mut wait = renewal_delay(
        &cert_validity(&creds.cert_der)?,
        state.now(),
        state.access.cfg.renew_fraction,
        random_unit(),
    );
    if wait.is_zero() {
        creds = renew(state, &peer, &creds, addr, &uri, &pinned).await?;
        let sealed = user_key.seal(&link_key_name(peer_id), &creds.tls_key)?;
        state
            .store
            .update_access_link_cert(peer_id, &creds.cert_der, &sealed)
            .await?;
        state
            .audit(
                "system",
                "community.cert_renewed",
                Some(peer_id.to_owned()),
                serde_json::json!({}),
            )
            .await;
        wait = renewal_delay(
            &cert_validity(&creds.cert_der)?,
            state.now(),
            state.access.cfg.renew_fraction,
            random_unit(),
        );
        if wait.is_zero() {
            return Err(MasterError::Invalid(
                "the renewed certificate is already due for renewal".into(),
            ));
        }
    }
    let tls = tls::client_config(
        &peer.ca_cert_der,
        std::slice::from_ref(&creds.cert_der),
        &creds.tls_key,
    )?;
    let channel = connect(
        &uri,
        addr,
        tls,
        state.identity.signing_key.clone(),
        &creds.cert_der,
        pinned,
    )
    .await
    .map_err(|e| MasterError::Invalid(format!("connect failed: {e}")))?;
    let max = hub.cfg.max_message_bytes + crate::peer::SIGNED_OVERHEAD;
    let mut client = AccessServiceClient::new(channel)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    let (session, rx) = hub.open_session(peer_id);
    let mut request = Request::new(ReceiverStream::new(rx));
    if let Ok(v) = peer.receive_mode.as_str().parse() {
        request
            .metadata_mut()
            .insert(super::service::RECEIVE_MODE_HEADER, v);
    }
    let response = client
        .exchange(request)
        .await
        .map_err(|e| MasterError::Invalid(format!("exchange failed: {}", e.code())))?;
    let inbound: tonic::Streaming<Signed> = response.into_inner();
    // Vor Ablauf des Zertifikats die Session beenden: der naechste Aufbau erneuert zuerst.
    tokio::select! {
        () = run_session(state.clone(), inbox.clone(), peer.clone(), inbound, session) => {}
        () = tokio::time::sleep(wait) => {}
    }
    Ok(())
}

/// Erneuert das Zertifikat ueber eine kurze Verbindung mit dem aktuellen Zertifikat.
async fn renew<S: MasterStore>(
    state: &Arc<MasterState<S>>,
    peer: &PeerRecord,
    creds: &Credentials,
    addr: std::net::SocketAddr,
    uri: &str,
    pinned: &HybridPublicKey,
) -> Result<Credentials, MasterError> {
    let tls = tls::client_config(
        &peer.ca_cert_der,
        std::slice::from_ref(&creds.cert_der),
        &creds.tls_key,
    )?;
    let (channel, exporter) = connect_with_exporter(
        uri,
        addr,
        tls,
        state.identity.signing_key.clone(),
        &creds.cert_der,
        pinned.clone(),
    )
    .await
    .map_err(|e| MasterError::Invalid(format!("connect for renewal failed: {e}")))?;
    let identity = identity_from_cert_der(&creds.cert_der)?;
    let (csr, new_key) = generate_csr(&identity)?;
    let proof = state
        .identity
        .signing_key
        .sign(CTX_RENEW, &renew_proof_message(&csr, &exporter))?
        .to_bytes();
    let resp = tokio::time::timeout(
        CALL_TIMEOUT,
        AccessServiceClient::new(channel).renew(RenewRequest {
            csr_der: csr,
            proof,
        }),
    )
    .await
    .map_err(|_| MasterError::Invalid("renewal timed out".into()))?
    .map_err(|s| MasterError::Invalid(format!("renewal rejected: {}", s.code())))?
    .into_inner();
    let pinned_fp = cert_fingerprint(&peer.ca_cert_der);
    if !resp
        .ca_chain_der
        .iter()
        .any(|c| cert_fingerprint(c) == pinned_fp)
    {
        return Err(MasterError::Invalid(
            "renewal response carries no pinned CA".into(),
        ));
    }
    if identity_from_cert_der(&resp.cert_der)? != identity
        || !cert_matches_key(&resp.cert_der, &new_key)
    {
        return Err(MasterError::Invalid(
            "renewal response does not match the request".into(),
        ));
    }
    verify_client_cert_with_ca(&peer.ca_cert_der, &resp.cert_der, rustls_now(state.now()))
        .map_err(|_| {
            MasterError::Invalid("renewed certificate is not from the pinned CA".into())
        })?;
    Ok(Credentials {
        cert_der: resp.cert_der,
        tls_key: new_key,
    })
}
