//! Management of access accounts (TECH_STACK 2.11, 2.12, 5.9, 6.7): create, issue
//! tokens and invalidate them, block, remove, revoke keys. All
//! write actions are reserved for master-wide `admin`s and are recorded in the audit log
//! before execution (fail-closed).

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

/// Issued token (plaintext only here and in the response to the issuance).
#[derive(Debug, Clone)]
pub struct IssuedAccessToken {
    /// Textform `swba1....`.
    pub token: String,
    /// Expiry point in time (Unix ms).
    pub expires_at: Millis,
}

/// Account including keys, open tokens, connections and counters.
#[derive(Debug, Clone)]
pub struct AccountDetail {
    /// Account.
    pub account: AccessAccount,
    /// Keys (including revoked ones).
    pub keys: Vec<AccessKey>,
    /// Number of open tokens.
    pub open_tokens: u64,
    /// Key IDs (hex) with an active connection.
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

/// Kind of the actor for the owner's event list: actions of the owner in the portal
/// (`portal:<account>`) versus those of administrators.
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
    /// Audit entry BEFORE the action; if it fails, nothing is executed.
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

    /// Creates an account. `login_identity` is optional and is never stored in plaintext in
    /// database, audit or API (only a secret hash, mask and encrypted
    /// delivery address for notifications). If the
    /// identity is on the block list, creating it again requires `approve_banned`.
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
        // Block list, uniqueness and insertion run in the store in one transaction.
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
        // The delivery address (encrypted) serves only the owner's notifications.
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

    /// The (only) activated community peer whose key goes into the token.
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

    /// Issues an enrollment token for the account (one-time, short-lived, bound to the
    /// account; open tokens are limited per account).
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

    /// Makes all open tokens of an account unusable; returns the count.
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

    /// Suspends the account (`suspended`): connections are ended and rejected.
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
        // A running portal session ends with the suspension (the owner can then
        // sign in again and sees the status, but gets no tokens).
        self.access.end_portal_sessions(account_id);
        self.withdraw_account_decisions(account_id, "account_suspended")
            .await?;
        Ok(())
    }

    /// Releases a suspended account (`suspended`). Its connections are re-established
    /// by the small masters themselves; removed accounts remain removed.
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

    /// Ends all connections of the account and removes its contributions from the
    /// quorum calculation; its votes do not count afterwards until it is released.
    async fn access_disconnect_account(&self, account_id: &str) -> Result<(), AdminError> {
        self.access.bar_account(account_id);
        for k in self.store.list_access_keys(account_id).await? {
            self.peers.terminate(&k.peer_id);
        }
        Ok(())
    }

    /// Revokes a key including certificates (revocation list), removes the peer row
    /// and ends the connection.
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

    /// Revokes a key of the account (certificate and key onto the revocation list,
    /// connection disconnected).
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
        // If the account then has no valid key any more, its votes no longer count
        // (a new key makes them count again).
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
        // If an admin revokes a key, the owner's portal session also ends
        // (they sign in again and see the notice); the owner's own revocation does not end it.
        if actor_kind(actor) == "admin" {
            self.access.end_portal_sessions(account_id);
        }
        self.access_notify(account_id, "key_revoked", actor_kind(actor), false)
            .await;
        Ok(())
    }

    /// Removes the account: all keys and certificates onto the revocation list, tokens
    /// invalid, connections disconnected, identity deleted. With `ban` a
    /// block entry with the hash of the canonicalized identity remains (for old accounts without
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

    /// As [`Self::access_remove`]; `login_identity` is only permitted with `ban` and supplies
    /// for old accounts (without hash since the switch to the secret hash, migration 0014)
    /// the address from which the block hash is computed. If the account has a hash, the
    /// address must match it. The address never gets into audit, log or database.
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

    /// Adds the identity of an old account (hash, mask, contact address), so that the
    /// block list and portal login apply. Only for accounts without identity; the address
    /// is never stored or audited in plaintext.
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

    /// Lifts the block entry of an address (only `admin@master`). Removes the entry
    /// including all OIDC assignments; afterwards the address and associated provider accounts can
    /// be
    /// created again. The address is canonicalized to the hash, never stored or audited. Without a
    /// block entry: `NotFound`. A waiting time after self-deletion
    /// (`access_reregister_cooldowns`) remains untouched.
    pub async fn access_unban(
        &self,
        actor: &Actor,
        login_identity: &str,
    ) -> Result<(), AdminError> {
        require_admin(actor)?;
        self.require_access_enabled()?;
        // Check and lifting under the status lock; block entries are only created there.
        let _status = self.access.lock_status().await;
        let parsed = parse_email(login_identity, &self.access.rules).ok_or_else(|| {
            AdminError::Invalid("login_identity must look like local@domain".into())
        })?;
        let hash = self.access_identity_hash(&parsed.canonical).await?;
        if !self.store.access_ban_exists(&hash).await? {
            return Err(AdminError::NotFound);
        }
        // Only a hash prefix, never the address (as with self-deletion).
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

    /// Removes the account at the request of its owner (portal): like the removal by
    /// an admin (keys and certificates onto the revocation list, tokens invalid,
    /// connections disconnected, decisions withdrawn, all personal data
    /// deleted), but WITHOUT a block entry. A blocked (`suspended`) account cannot
    /// delete itself: otherwise a running sanction could be circumvented by deleting and
    /// re-registering. After deletion a waiting time applies to the same identity
    /// (`[access.portal] reregister_cooldown`, own entry with identity HMAC,
    /// no block entry; it expires by itself).
    pub async fn access_self_delete(&self, account_id: &str) -> Result<(), AdminError> {
        self.require_access_enabled()?;
        // Check of the status and removal run under the status lock, so that a block
        // cannot take effect between check and removal.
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
            // Only a hash prefix, never the address.
            serde_json::json!({
                "cooldown_until_ms": until.filter(|_| account.identity_hash.is_some()),
                "identity_ref": account.identity_hash.map(|h| hex(&h[..8])),
            }),
        )
        .await?;
        if let (Some(h), Some(until)) = (&account.identity_hash, until) {
            self.store.put_access_cooldown(h, now, until).await?;
        }
        // An OIDC account is subject to the same waiting time (own entry with its hash).
        if let (Some(o), Some(until)) = (&account.oidc_identity_hash, until) {
            self.store.put_access_cooldown(o, now, until).await?;
        }
        self.access_remove_inner(&account, None).await
    }

    /// Common flow of the removal (admin and self-deletion); the audit
    /// has already been written.
    async fn access_remove_inner(
        &self,
        account: &AccessAccount,
        ban_hash: Option<[u8; 32]>,
    ) -> Result<(), AdminError> {
        let account_id = account.account_id.as_str();
        // From here on the account's votes no longer count (even running reports do not).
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
        // Open sign-in links of the address, contact address and events go along.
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

    /// Account with keys, connections and counters.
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
