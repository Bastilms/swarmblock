//! Verwaltung der Access-Accounts (TECH_STACK 2.11, 2.12, 5.9, 6.7): anlegen, Tokens
//! ausstellen und invalidieren, sperren, entfernen, Schluessel widerrufen. Alle
//! schreibenden Aktionen sind master-weiten `admin`s vorbehalten und werden vor der
//! Ausfuehrung im Audit-Log festgehalten (fail-closed).

use std::sync::Arc;

use swarmblock_core::access_token::{AccessToken, SECRET_LEN, TOKEN_VERSION};
use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::HybridPublicKey;
use zeroize::Zeroizing;

use super::{mask_identity, parse_email, AccountStats};
use crate::admin::{Actor, AdminError, Role};
use crate::state::{MasterState, MasterStore};
use crate::store::{
    AccessAccount, AccessKey, AccessStatus, Millis, NewAccessAccount, PeerRecord, PeerRole,
    RevocationKind, StoreError,
};
use crate::util::hex;

/// Ausgestelltes Token (Klartext nur hier und in der Antwort der Ausstellung).
#[derive(Debug, Clone)]
pub struct IssuedAccessToken {
    /// Textform `swba1....`.
    pub token: String,
    /// Ablaufzeitpunkt (Unix-ms).
    pub expires_at: Millis,
}

/// Account samt Schluesseln, offenen Tokens, Verbindungen und Zaehlern.
#[derive(Debug, Clone)]
pub struct AccountDetail {
    /// Account.
    pub account: AccessAccount,
    /// Schluessel (auch widerrufene).
    pub keys: Vec<AccessKey>,
    /// Zahl offener Tokens.
    pub open_tokens: u64,
    /// Key-IDs (hex) mit aktiver Verbindung.
    pub connected_keys: Vec<String>,
    /// Zaehler.
    pub stats: AccountStats,
}

fn require_admin(actor: &Actor) -> Result<(), AdminError> {
    if actor.role == Role::Admin {
        Ok(())
    } else {
        Err(AdminError::Forbidden(
            "access accounts require a master-wide admin",
        ))
    }
}

/// Art des Handelnden fuer die Ereignisliste des Inhabers: Aktionen des Inhabers im Portal
/// (`portal:<account>`) gegen die von Administratoren.
fn actor_kind(actor: &Actor) -> &'static str {
    if actor.name.starts_with("portal:") {
        "owner"
    } else {
        "admin"
    }
}

fn store_err(e: StoreError) -> AdminError {
    match e {
        StoreError::LimitReached(m) => AdminError::InvalidState(m),
        StoreError::AlreadyExists => AdminError::InvalidState("already exists"),
        other => other.into(),
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Audit-Eintrag VOR der Aktion; scheitert er, wird nichts ausgefuehrt.
    pub(crate) async fn access_audit(
        &self,
        actor: &Actor,
        action: &str,
        target: String,
        mut details: serde_json::Value,
    ) -> Result<i64, AdminError> {
        if let Some(o) = details.as_object_mut() {
            o.insert("role".into(), format!("{:?}", actor.role).into());
            o.insert(
                "source_ip".into(),
                actor.source_ip.map(|i| i.to_string()).into(),
            );
        }
        Ok(self
            .audit_checked(&actor.name, action, Some(target), details)
            .await?)
    }

    fn require_access_enabled(&self) -> Result<(), AdminError> {
        if self.access.cfg.enabled {
            Ok(())
        } else {
            Err(AdminError::InvalidState("the access role is not enabled"))
        }
    }

    /// Legt einen Account an. `login_identity` ist optional und wird nie im Klartext in
    /// Datenbank, Audit oder API gespeichert (nur geheimer Hash, Maske und verschluesselte
    /// Zustelladresse fuer Benachrichtigungen). Steht die
    /// Identitaet auf der Sperrliste, braucht die Neuanlage `approve_banned`.
    pub async fn access_create_account(
        &self,
        actor: &Actor,
        login_identity: Option<&str>,
        approve_banned: bool,
    ) -> Result<AccessAccount, AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let (hash, masked, delivery) = match login_identity {
            Some(raw) => {
                let parsed = parse_email(raw, &self.access.rules).ok_or_else(|| {
                    AdminError::Invalid("login_identity must look like local@domain".into())
                })?;
                (
                    Some(self.access_identity_hash(&parsed.canonical).await?),
                    Some(mask_identity(&parsed.canonical)),
                    Some(parsed.delivery),
                )
            }
            None => (None, None, None),
        };
        let now = self.now();
        let banned = match &hash {
            Some(h) => self.store.is_access_banned(h, now).await?,
            None => false,
        };
        if banned && !approve_banned {
            return Err(AdminError::InvalidState(
                "this login identity is banned; a master-wide admin must approve the registration",
            ));
        }
        let mut id = [0u8; 8];
        aws_lc_rs::rand::fill(&mut id)
            .map_err(|_| AdminError::Invalid("random generator failed".into()))?;
        let account_id = format!("a-{}", hex(&id));
        self.access_audit(
            actor,
            "access.account_created",
            account_id.clone(),
            serde_json::json!({ "identity": masked, "ban_override": banned }),
        )
        .await?;
        // Sperrliste, Eindeutigkeit und Einfuegen laufen im Store in einer Transaktion.
        self.store
            .create_access_account(&NewAccessAccount {
                account_id: account_id.clone(),
                identity_hash: hash,
                identity_masked: masked,
                trust: self.access.cfg.initial_trust,
                created_at: now,
                approve_banned,
                oidc_identity_hash: None,
            })
            .await
            .map_err(|e| match e {
                StoreError::Banned => AdminError::InvalidState(
                    "this login identity is banned; a master-wide admin must approve the registration",
                ),
                StoreError::AlreadyExists => AdminError::InvalidState(
                    "an account with this login identity already exists",
                ),
                other => store_err(other),
            })?;
        // Die Zustelladresse (verschluesselt) dient nur den Benachrichtigungen des Inhabers.
        if let Some(d) = delivery {
            let sealed = self.access_seal_contact(&account_id, &d).await?;
            self.store
                .set_access_contact(&account_id, Some(&sealed))
                .await?;
        }
        self.store
            .get_access_account(&account_id)
            .await?
            .ok_or(AdminError::NotFound)
    }

    /// Der (einzige) aktivierte Community-Peer, dessen Schluessel ins Token kommt.
    pub(crate) fn access_community_peer(&self) -> Result<Arc<PeerRecord>, AdminError> {
        let wanted = self.access.cfg.community_peer.as_deref();
        let mut found = self.peers.registry.all().into_iter().filter(|p| {
            p.enabled
                && p.role == PeerRole::UpstreamCommunity
                && wanted.is_none_or(|w| w == p.peer_id)
        });
        match (found.next(), found.next()) {
            (Some(p), None) => Ok(p),
            (None, _) => Err(AdminError::InvalidState(
                "no enabled upstream_community peer is configured",
            )),
            _ => Err(AdminError::InvalidState(
                "several upstream_community peers; set access.community_peer",
            )),
        }
    }

    /// Stellt ein Enrollment-Token fuer den Account aus (einmalig, kurzlebig, an den
    /// Account gebunden; offene Tokens sind pro Account begrenzt).
    pub async fn access_issue_token(
        &self,
        actor: &Actor,
        account_id: &str,
    ) -> Result<IssuedAccessToken, AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if account.status != AccessStatus::Active {
            return Err(AdminError::InvalidState("the account is not active"));
        }
        let community = self.access_community_peer()?;
        let community_key = HybridPublicKey::from_bytes(&community.public_key)
            .map_err(|e| AdminError::Invalid(format!("community key: {e}")))?;
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        aws_lc_rs::rand::fill(&mut *secret)
            .map_err(|_| AdminError::Invalid("random generator failed".into()))?;
        let token = AccessToken {
            version: TOKEN_VERSION,
            secret,
            access_ca_fingerprint: cert_fingerprint(self.identity.ca.cert_der()),
            access_key_id: self.identity.signing_key.key_id(),
            community_key_id: community_key.key_id(),
            endpoint: self.access.endpoint.clone(),
        };
        let text = token
            .encode()
            .map_err(|e| AdminError::Invalid(e.to_string()))?;
        let now = self.now();
        let ttl = i64::try_from(self.access.cfg.token_ttl.as_millis()).unwrap_or(i64::MAX);
        let expires_at = now.saturating_add(ttl);
        let hash = token.token_hash();
        self.access_audit(
            actor,
            "access.token_issued",
            account_id.to_owned(),
            serde_json::json!({
                "expires_at_ms": expires_at,
                "token_ref": hex(&hash[..8]),
            }),
        )
        .await?;
        self.store
            .create_access_token(
                &hash,
                account_id,
                expires_at,
                &actor.name,
                self.access.cfg.max_open_tokens,
                now,
            )
            .await
            .map_err(store_err)?;
        self.access_notify(account_id, "token_issued", actor_kind(actor), true)
            .await;
        Ok(IssuedAccessToken {
            token: text,
            expires_at,
        })
    }

    /// Macht alle offenen Tokens eines Accounts unbrauchbar; liefert die Anzahl.
    pub async fn access_invalidate_tokens(
        &self,
        actor: &Actor,
        account_id: &str,
    ) -> Result<u64, AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        self.store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        self.access_audit(
            actor,
            "access.tokens_invalidated",
            account_id.to_owned(),
            serde_json::json!({}),
        )
        .await?;
        let n = self
            .store
            .invalidate_access_tokens(account_id, self.now())
            .await?;
        self.access_notify(account_id, "tokens_invalidated", actor_kind(actor), false)
            .await;
        Ok(n)
    }

    /// Sperrt den Account (`suspended`): Verbindungen werden beendet und abgelehnt.
    pub async fn access_suspend(&self, actor: &Actor, account_id: &str) -> Result<(), AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let _status = self.access.lock_status().await;
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if account.status != AccessStatus::Active {
            return Err(AdminError::InvalidState("the account is not active"));
        }
        self.access_audit(
            actor,
            "access.account_suspended",
            account_id.to_owned(),
            serde_json::json!({}),
        )
        .await?;
        self.store
            .set_access_account_status(account_id, AccessStatus::Suspended, self.now())
            .await?;
        self.access_disconnect_account(account_id).await?;
        // Eine laufende Portal-Sitzung endet mit der Sperre (der Inhaber kann sich danach
        // wieder anmelden und sieht den Status, bekommt aber keine Tokens).
        self.access.end_portal_sessions(account_id);
        self.withdraw_account_decisions(account_id, "account_suspended")
            .await?;
        Ok(())
    }

    /// Gibt einen gesperrten Account (`suspended`) wieder frei. Seine Verbindungen bauen
    /// die kleinen Master selbst wieder auf; entfernte Accounts bleiben entfernt.
    pub async fn access_resume(&self, actor: &Actor, account_id: &str) -> Result<(), AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let _status = self.access.lock_status().await;
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if account.status != AccessStatus::Suspended {
            return Err(AdminError::InvalidState("the account is not suspended"));
        }
        self.access_audit(
            actor,
            "access.account_resumed",
            account_id.to_owned(),
            serde_json::json!({}),
        )
        .await?;
        self.store
            .set_access_account_status(account_id, AccessStatus::Active, self.now())
            .await?;
        self.access.unbar_account(account_id);
        Ok(())
    }

    /// Beendet alle Verbindungen des Accounts und nimmt seine Beitraege aus der
    /// Quorum-Berechnung; seine Stimmen zaehlen danach nicht mehr, bis er freigegeben wird.
    async fn access_disconnect_account(&self, account_id: &str) -> Result<(), AdminError> {
        self.access.bar_account(account_id);
        for k in self.store.list_access_keys(account_id).await? {
            self.peers.terminate(&k.peer_id);
        }
        Ok(())
    }

    /// Widerruft einen Schluessel samt Zertifikaten (Sperrliste), entfernt die Peer-Zeile
    /// und beendet die Verbindung.
    async fn access_revoke_key_inner(
        &self,
        key: &AccessKey,
        reason: &str,
    ) -> Result<(), AdminError> {
        let now = self.now();
        self.store
            .revoke(RevocationKind::KeyId, &key.key_id, reason, now)
            .await?;
        for serial in [&key.cert_serial, &key.prev_cert_serial]
            .into_iter()
            .flatten()
        {
            self.store
                .revoke(RevocationKind::CertSerial, serial, reason, now)
                .await?;
        }
        self.store.revoke_access_key(&key.key_id, now).await?;
        match self.store.remove_peer(&key.peer_id).await {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
        self.reload_peers().await?;
        self.peers.terminate(&key.peer_id);
        Ok(())
    }

    /// Widerruft einen Schluessel des Accounts (Zertifikat und Schluessel auf die
    /// Sperrliste, Verbindung getrennt).
    pub async fn access_revoke_key(
        &self,
        actor: &Actor,
        account_id: &str,
        key_id: &[u8; 32],
    ) -> Result<(), AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let key = self
            .store
            .get_access_key(key_id)
            .await?
            .filter(|k| k.account_id == account_id)
            .ok_or(AdminError::NotFound)?;
        if key.revoked_at.is_some() {
            return Err(AdminError::InvalidState("the key is already revoked"));
        }
        self.access_audit(
            actor,
            "access.key_revoked",
            account_id.to_owned(),
            serde_json::json!({ "key_id": hex(key_id) }),
        )
        .await?;
        self.access_revoke_key_inner(&key, "access key revoked")
            .await?;
        // Hat der Account danach keinen gueltigen Schluessel mehr, tragen seine Stimmen nicht
        // mehr (ein neuer Schluessel gibt sie wieder frei).
        let has_valid_key = self
            .store
            .list_access_keys(account_id)
            .await?
            .iter()
            .any(|k| k.revoked_at.is_none());
        if !has_valid_key {
            self.access.bar_account(account_id);
            self.withdraw_account_decisions(account_id, "account_without_key")
                .await?;
        }
        // Widerruft ein Admin einen Schluessel, endet auch die Portal-Sitzung des Inhabers
        // (er meldet sich neu an und sieht den Hinweis); der eigene Widerruf beendet sie nicht.
        if actor_kind(actor) == "admin" {
            self.access.end_portal_sessions(account_id);
        }
        self.access_notify(account_id, "key_revoked", actor_kind(actor), false)
            .await;
        Ok(())
    }

    /// Entfernt den Account: alle Schluessel und Zertifikate auf die Sperrliste, Tokens
    /// ungueltig, Verbindungen getrennt, Identitaet geloescht. Mit `ban` bleibt ein
    /// Sperreintrag mit dem Hash der kanonisierten Identitaet bestehen (bei Altaccounts ohne
    /// Hash siehe [`Self::access_remove_with_identity`]).
    pub async fn access_remove(
        &self,
        actor: &Actor,
        account_id: &str,
        ban: bool,
    ) -> Result<(), AdminError> {
        self.access_remove_with_identity(actor, account_id, ban, None)
            .await
    }

    /// Wie [`Self::access_remove`]; `login_identity` ist nur mit `ban` zulaessig und liefert
    /// bei Altaccounts (ohne Hash seit der Umstellung auf den geheimen Hash, Migration 0014)
    /// die Adresse, aus der der Sperrhash berechnet wird. Hat der Account einen Hash, muss
    /// die Adresse zu ihm passen. Die Adresse gelangt nie in Audit, Log oder Datenbank.
    pub async fn access_remove_with_identity(
        &self,
        actor: &Actor,
        account_id: &str,
        ban: bool,
        login_identity: Option<&str>,
    ) -> Result<(), AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let _status = self.access.lock_status().await;
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if account.status == AccessStatus::Removed {
            return Err(AdminError::InvalidState("the account is already removed"));
        }
        if login_identity.is_some() && !ban {
            return Err(AdminError::Invalid(
                "login_identity is only used together with ban".into(),
            ));
        }
        let supplied = match login_identity {
            Some(raw) => {
                let parsed = parse_email(raw, &self.access.rules).ok_or_else(|| {
                    AdminError::Invalid("login_identity must look like local@domain".into())
                })?;
                Some(self.access_identity_hash(&parsed.canonical).await?)
            }
            None => None,
        };
        let ban_hash = if ban {
            match (account.identity_hash, supplied) {
                (Some(known), Some(given)) if known != given => {
                    return Err(AdminError::InvalidState(
                        "the login identity does not match the account",
                    ));
                }
                (Some(h), _) | (None, Some(h)) => Some(h),
                (None, None) => {
                    return Err(AdminError::InvalidState(
                        "the account has no login identity to ban; pass the login identity (legacy account)",
                    ));
                }
            }
        } else {
            None
        };
        self.access_audit(
            actor,
            "access.account_removed",
            account_id.to_owned(),
            serde_json::json!({
                "ban": ban,
                "identity_supplied": supplied.is_some(),
                "identity_hash_legacy": account.identity_hash_legacy,
            }),
        )
        .await?;
        self.access_remove_inner(&account, ban_hash).await
    }

    /// Traegt die Identitaet eines Altaccounts nach (Hash, Maske, Kontaktadresse), damit
    /// Sperrliste und Portal-Login greifen. Nur fuer Accounts ohne Identitaet; die Adresse
    /// wird nie im Klartext gespeichert oder auditiert.
    pub async fn access_set_identity(
        &self,
        actor: &Actor,
        account_id: &str,
        login_identity: &str,
    ) -> Result<AccessAccount, AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if account.status == AccessStatus::Removed {
            return Err(AdminError::InvalidState("the account is already removed"));
        }
        if account.identity_hash.is_some() {
            return Err(AdminError::InvalidState(
                "the account already has a login identity",
            ));
        }
        let parsed = parse_email(login_identity, &self.access.rules).ok_or_else(|| {
            AdminError::Invalid("login_identity must look like local@domain".into())
        })?;
        let hash = self.access_identity_hash(&parsed.canonical).await?;
        if self.store.is_access_banned(&hash, self.now()).await? {
            return Err(AdminError::InvalidState(
                "this login identity is banned; a master-wide admin must approve the registration",
            ));
        }
        let masked = mask_identity(&parsed.canonical);
        self.access_audit(
            actor,
            "access.identity_set",
            account_id.to_owned(),
            serde_json::json!({
                "identity": masked,
                "was_legacy": account.identity_hash_legacy,
            }),
        )
        .await?;
        self.store
            .set_access_identity(account_id, &hash, &masked)
            .await
            .map_err(|e| match e {
                StoreError::AlreadyExists => {
                    AdminError::InvalidState("an account with this login identity already exists")
                }
                StoreError::NotFound => {
                    AdminError::InvalidState("the account already has a login identity")
                }
                other => store_err(other),
            })?;
        let sealed = self
            .access_seal_contact(account_id, &parsed.delivery)
            .await?;
        self.store
            .set_access_contact(account_id, Some(&sealed))
            .await?;
        self.store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)
    }

    /// Hebt den Sperreintrag einer Adresse auf (nur `admin@master`). Entfernt den Eintrag
    /// samt allen OIDC-Zuordnungen, danach sind Adresse und zugehoerige Anbieter-Konten wieder
    /// anlegbar. Die Adresse wird zum Hash kanonisiert, nie gespeichert oder auditiert. Ohne
    /// Sperreintrag: `NotFound`. Eine Wartezeit nach Selbstloeschung
    /// (`access_reregister_cooldowns`) bleibt unberuehrt.
    pub async fn access_unban(
        &self,
        actor: &Actor,
        login_identity: &str,
    ) -> Result<(), AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        // Pruefung und Aufhebung unter dem Statuslock; Sperreintraege entstehen nur dort.
        let _status = self.access.lock_status().await;
        let parsed = parse_email(login_identity, &self.access.rules).ok_or_else(|| {
            AdminError::Invalid("login_identity must look like local@domain".into())
        })?;
        let hash = self.access_identity_hash(&parsed.canonical).await?;
        if !self.store.access_ban_exists(&hash).await? {
            return Err(AdminError::NotFound);
        }
        // Nur ein Hash-Praefix, nie die Adresse (wie bei der Selbstloeschung).
        let reference = hex(&hash[..8]);
        self.access_audit(
            actor,
            "access.ban_removed",
            format!("ban:{reference}"),
            serde_json::json!({ "identity_ref": reference }),
        )
        .await?;
        self.store.remove_access_ban(&hash).await?;
        Ok(())
    }

    /// Entfernt den Account auf Wunsch seines Inhabers (Portal): wie die Entfernung durch
    /// einen Admin (Schluessel und Zertifikate auf die Sperrliste, Tokens ungueltig,
    /// Verbindungen getrennt, Decisions zurueckgezogen, alle personenbezogenen Daten
    /// geloescht), aber OHNE Sperreintrag. Ein gesperrter (`suspended`) Account kann sich
    /// nicht selbst loeschen: sonst liesse sich eine laufende Sanktion durch Loeschen und
    /// Neuregistrieren umgehen. Nach der Loeschung gilt fuer dieselbe Identitaet eine
    /// Wartezeit (`[access.portal] reregister_cooldown`, eigener Eintrag mit Identitaets-HMAC,
    /// kein Sperreintrag; er verfaellt von selbst).
    pub async fn access_self_delete(&self, account_id: &str) -> Result<(), AdminError> {
        self.require_access_enabled()?;
        // Pruefung des Status und Entfernung laufen unter dem Statuslock, damit eine Sperre
        // nicht zwischen Pruefung und Entfernung greifen kann.
        let _status = self.access.lock_status().await;
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if account.status == AccessStatus::Removed {
            return Err(AdminError::InvalidState("the account is already removed"));
        }
        if account.status == AccessStatus::Suspended {
            return Err(AdminError::InvalidState(
                "a suspended account cannot be deleted by its owner; contact the operator",
            ));
        }
        let now = self.now();
        let cooldown = self.access.cfg.portal.reregister_cooldown;
        let until = (!cooldown.is_zero())
            .then(|| now.saturating_add(i64::try_from(cooldown.as_millis()).unwrap_or(i64::MAX)));
        self.audit_checked(
            &format!("portal:{account_id}"),
            "access.account_self_deleted",
            Some(account_id.to_owned()),
            // Nur ein Hash-Praefix, nie die Adresse.
            serde_json::json!({
                "cooldown_until_ms": until.filter(|_| account.identity_hash.is_some()),
                "identity_ref": account.identity_hash.map(|h| hex(&h[..8])),
            }),
        )
        .await?;
        if let (Some(h), Some(until)) = (&account.identity_hash, until) {
            self.store.put_access_cooldown(h, now, until).await?;
        }
        // Ein OIDC-Konto unterliegt derselben Wartezeit (eigener Eintrag mit seinem Hash).
        if let (Some(o), Some(until)) = (&account.oidc_identity_hash, until) {
            self.store.put_access_cooldown(o, now, until).await?;
        }
        self.access_remove_inner(&account, None).await
    }

    /// Gemeinsamer Ablauf der Entfernung (Admin und Selbstloeschung); das Audit ist
    /// bereits geschrieben.
    async fn access_remove_inner(
        &self,
        account: &AccessAccount,
        ban_hash: Option<[u8; 32]>,
    ) -> Result<(), AdminError> {
        let account_id = account.account_id.as_str();
        // Ab hier zaehlen die Stimmen des Accounts nicht mehr (auch laufende Meldungen nicht).
        self.access.bar_account(account_id);
        self.access.end_portal_sessions(account_id);
        let now = self.now();
        if let Some(h) = &ban_hash {
            let expires_at = self
                .access
                .cfg
                .ban_retention
                .map(|d| now.saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)));
            self.store
                .add_access_ban(
                    h,
                    account.oidc_identity_hash.as_ref(),
                    now,
                    expires_at,
                    "removed because of abuse",
                )
                .await?;
        }
        for key in self.store.list_access_keys(account_id).await? {
            if key.revoked_at.is_none() {
                self.access_revoke_key_inner(&key, "access account removed")
                    .await?;
            }
        }
        self.store.invalidate_access_tokens(account_id, now).await?;
        // Offene Anmelde-Links der Adresse, Kontaktadresse und Ereignisse gehen mit.
        if let Some(h) = &account.identity_hash {
            self.store.delete_portal_links(h).await?;
        }
        self.store.purge_access_account_data(account_id).await?;
        self.store
            .set_access_account_status(account_id, AccessStatus::Removed, now)
            .await?;
        self.withdraw_account_decisions(account_id, "account_removed")
            .await?;
        Ok(())
    }

    /// Account mit Schluesseln, Verbindungen und Zaehlern.
    pub async fn access_account_detail(
        &self,
        account_id: &str,
    ) -> Result<AccountDetail, AdminError> {
        let account = self
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        let keys = self.store.list_access_keys(account_id).await?;
        let connected_keys = keys
            .iter()
            .filter(|k| k.revoked_at.is_none() && self.peers.is_connected(&k.peer_id))
            .map(|k| hex(&k.key_id))
            .collect();
        Ok(AccountDetail {
            open_tokens: self
                .store
                .count_open_access_tokens(account_id, self.now())
                .await?,
            stats: self.access.stats(account_id),
            account,
            keys,
            connected_keys,
        })
    }
}
