//! Sequences of the portal: sign-in link, confirmation, sessions, self-service and
//! notification of the owner. The functions on `MasterState` also apply to the
//! admin API and the join (notification); those on [`PortalState`] only to the portal.

use std::net::IpAddr;

use super::mail::{Mail, SignInKind};
use super::oidc::{BOUND_MSG, OTHER_SUBJECT_MSG};
use super::{
    ip_key, net_key, raise_alarm, LimitKind, PortalState, EVENTS_KEPT, MAX_LINKS_PER_ADDRESS,
    MAX_OPEN_LINKS,
};
use crate::access::{mask_identity, parse_email, AccessKeys};
use crate::admin::{Actor, AdminError, Role};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::{
    AccessAccount, AccessStatus, AccessStore, Millis, NewAccessAccount, PortalEvent, PortalLink,
    StoreError,
};
use crate::util::hex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

fn link_hash(raw: &[u8]) -> [u8; 32] {
    blake3::derive_key("swarmblock portal link v1", raw)
}

fn link_name(token_hash: &[u8; 32]) -> String {
    format!("portal-link:{}", hex(token_hash))
}

fn contact_name(account_id: &str) -> String {
    format!("portal-contact:{account_id}")
}

/// Actor of the portal actions in the audit (`portal:<account>`; without IP address).
#[must_use]
pub(crate) fn portal_actor(account_id: &str) -> Actor {
    Actor {
        name: format!("portal:{account_id}"),
        role: Role::Admin,
        source_ip: None,
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Key of the access master (identity hash, sealed addresses).
    pub async fn access_keys(&self) -> Result<&AccessKeys, MasterError> {
        self.access.keys(&*self.server_cert_issuer.keystore).await
    }

    /// Secret hash of a canonicalized identity (see `access::identity`).
    pub async fn access_identity_hash(&self, canonical: &str) -> Result<[u8; 32], MasterError> {
        Ok(self.access_keys().await?.identity.hash(canonical))
    }

    pub(crate) async fn access_seal_contact(
        &self,
        account_id: &str,
        delivery: &str,
    ) -> Result<Vec<u8>, MasterError> {
        self.access_keys()
            .await?
            .seal
            .seal(&contact_name(account_id), delivery.as_bytes())
    }

    async fn access_open_contact(&self, account_id: &str, sealed: &[u8]) -> Option<String> {
        let keys = self.access_keys().await.ok()?;
        let plain = keys.seal.open(&contact_name(account_id), sealed)?;
        String::from_utf8(plain.to_vec()).ok()
    }

    /// Records an event for the owner (notice in the portal) and notifies them
    /// by email on request, if the portal runs, mail is configured and an address is
    /// known. Best effort: an error is logged, never passed on (the
    /// triggering action has already happened); no token gets into mail or log.
    pub async fn access_notify(
        &self,
        account_id: &str,
        kind: &'static str,
        by: &'static str,
        mail: bool,
    ) {
        if !self.access.cfg.portal.enabled {
            return;
        }
        if let Err(e) = self
            .store
            .add_portal_event(account_id, self.now(), kind, by, EVENTS_KEPT)
            .await
        {
            tracing::warn!(error = %e, kind, "portal: cannot record account event");
        }
        if !mail {
            return;
        }
        let (subject, what) = match kind {
            "token_issued" => (
                "Enrollment-Token ausgestellt",
                "Für Ihren Account wurde ein Enrollment-Token ausgestellt",
            ),
            "token_redeemed" => (
                "Enrollment-Token eingelöst",
                "Ein Enrollment-Token Ihres Accounts wurde eingelöst (ein kleiner Master ist beigetreten)",
            ),
            "key_registered" => (
                "Master-Schlüssel registriert",
                "Für Ihren Account wurde ein Master-Schlüssel registriert",
            ),
            _ => return,
        };
        let who = match by {
            "owner" => "durch Sie",
            "admin" => "durch einen Administrator dieses Access-Masters",
            _ => "automatisch",
        };
        let body = format!(
            "Hallo,\n\n{what} ({who}).\n\nWar das nicht Ihre Absicht, melden Sie sich im Portal an, \
             machen Sie offene Tokens ungültig und widerrufen Sie unbekannte Schlüssel:\n\n{}\n\n\
             Diese Nachricht enthält kein Token.\n",
            self.access.cfg.portal.public_url
        );
        self.mail_contact(account_id, subject, body).await;
    }

    /// Sends a notification to the contact address of the account, with priority over the
    /// sign-in links. Without a contact address or without a mail queue nothing happens; errors are
    /// logged, never passed on.
    async fn mail_contact(&self, account_id: &str, subject: &str, body: String) {
        let Some(queue) = self.access.mail() else {
            return;
        };
        let sealed = match self.store.get_access_contact(account_id).await {
            Ok(Some(s)) => s,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, "portal: cannot read the contact address");
                return;
            }
        };
        let Some(to) = self.access_open_contact(account_id, &sealed).await else {
            tracing::warn!("portal: contact address cannot be decrypted");
            return;
        };
        // Notifications have priority over sign-in links (see `MailQueue`).
        queue.enqueue_priority(Mail {
            to,
            subject: format!("[swarmblock] {subject}"),
            body,
        });
    }

    /// First OIDC binding to an existing account: notice to the contact address. Without
    /// subject, hash or token; best effort as with the other notifications.
    async fn notify_oidc_bound(&self, account_id: &str, provider: &str) {
        let body = format!(
            "Hallo,\n\nIhr Account kann jetzt auch über den OIDC-Anbieter \"{provider}\" angemeldet \
             werden.\n\nWar das nicht Ihre Absicht, wenden Sie sich an den Betreiber dieses \
             Access-Masters.\n\nDiese Nachricht enthält kein Token.\n"
        );
        self.mail_contact(account_id, "OIDC-Anmeldung eingerichtet", body)
            .await;
    }
}

/// Notice when there is a waiting time after a self-deletion (sign-in link and OIDC).
const COOLDOWN_MSG: &str = "Dieser Account wurde vor Kurzem gelöscht. Eine neue Registrierung mit derselben Adresse ist erst nach Ablauf einer Wartezeit möglich.";
/// Notice when the registration limits of the source (per IP and per network) are exhausted.
const RATE_LIMITED_MSG: &str =
    "Zu viele Versuche in kurzer Zeit. Bitte versuchen Sie es später erneut.";

/// The checked details of a sign-in, independent of the sign-in path.
pub(crate) struct LoginIdentity<'a> {
    /// Secret hash of the canonical address (account and block list).
    pub hash: [u8; 32],
    /// Masked display for account and audit.
    pub masked: String,
    /// Delivery address (stored encrypted for notifications).
    pub delivery: &'a str,
    /// Hash of issuer + subject (OIDC only).
    pub oidc: Option<[u8; 32]>,
    /// Sign-in path for the audit: `link` or `oidc`.
    pub method: &'static str,
    /// Provider (OIDC only).
    pub provider: Option<&'a str>,
    /// Address accepted without `email_verified`: reason for the audit (`provider_policy`).
    pub email_trust: Option<&'static str>,
}

/// Result of a request for a sign-in link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkOutcome {
    /// No valid address (the input is shown again).
    InvalidAddress,
    /// Throwaway domain (not permitted).
    Disposable,
    /// Neutral response: whether a link was sent remains hidden.
    Neutral,
}

/// Erfolgreiche Anmeldung.
#[derive(Debug)]
pub(crate) struct Login {
    pub cookie: String,
}

/// Error of a portal action.
#[derive(Debug)]
pub(crate) enum PortalError {
    /// The action is not allowed or not possible (text for the user).
    Rejected(&'static str),
    /// The account no longer exists (an admin removed it): the session ends.
    Gone,
    /// Internal error (database, audit, key): only a general message.
    Internal,
}

impl From<MasterError> for PortalError {
    fn from(e: MasterError) -> Self {
        tracing::error!(error = %e, "portal: internal error");
        Self::Internal
    }
}

impl From<StoreError> for PortalError {
    fn from(e: StoreError) -> Self {
        MasterError::from(e).into()
    }
}

impl From<AdminError> for PortalError {
    fn from(e: AdminError) -> Self {
        match e {
            AdminError::NotFound => Self::Rejected("Nicht gefunden."),
            AdminError::InvalidState(_) => {
                Self::Rejected("Die Aktion ist im aktuellen Zustand des Accounts nicht möglich.")
            }
            other => {
                tracing::error!(error = %other, "portal: internal error");
                Self::Internal
            }
        }
    }
}

/// Data of the account page.
#[derive(Debug)]
pub(crate) struct AccountView {
    pub account: AccessAccount,
    pub keys: Vec<crate::store::AccessKey>,
    pub connected: Vec<String>,
    pub open_tokens: u64,
    pub events: Vec<PortalEvent>,
}

impl PortalState {
    fn now(&self) -> Millis {
        self.master.now()
    }

    /// Request of a sign-in link for `raw` (registration and login are the same
    /// request). It is never revealed whether the address is known, blocked or limited.
    pub(crate) async fn request_link(&self, ip: IpAddr, raw: &str) -> LinkOutcome {
        let Some(p) = parse_email(raw, &self.master.access.rules) else {
            return LinkOutcome::InvalidAddress;
        };
        if self.disposable.contains(&p.domain) || self.disposable.contains(&p.canonical_domain) {
            return LinkOutcome::Disposable;
        }
        let Ok(hash) = self.master.access_identity_hash(&p.canonical).await else {
            return LinkOutcome::Neutral;
        };
        // Before the limits and for every request the same: the kind of mail determines the share
        // of the
        // hourly limit, so the query never leads to a different timing.
        let kind = self.sign_in_kind(&hash).await;
        // The limits are checked in this order and aborted at the first rejection:
        // a client that is already limited does not consume the address limit of foreign
        // addresses. The response remains neutral in any case.
        let allowed = self
            .limits
            .allow(LimitKind::LinkIp, &ip_key(ip).to_string())
            && self.limits.allow(LimitKind::LinkNet, &net_key(ip))
            && self.limits.allow(LimitKind::LinkAddress, &hex(&hash));
        if !allowed {
            return LinkOutcome::Neutral;
        }
        // The domain is only observed (metric + throttled alarm), never blocked.
        self.limits.observe_domain(&p.canonical_domain);
        if self.issue_link(&p.delivery, &hash, kind).await.is_none() {
            tracing::warn!("portal: sign-in link could not be issued");
        }
        LinkOutcome::Neutral
    }

    /// [`SignInKind::Known`] only for an identity with a not removed, not blocked
    /// account; otherwise (also on a store error) [`SignInKind::New`]. Both queries run
    /// always, independent of the result.
    async fn sign_in_kind(&self, hash: &[u8; 32]) -> SignInKind {
        let account = self
            .master
            .store
            .find_access_account_by_identity(hash)
            .await;
        let banned = self.master.store.is_access_banned(hash, self.now()).await;
        match (account, banned) {
            (Ok(Some(_)), Ok(false)) => SignInKind::Known,
            _ => SignInKind::New,
        }
    }

    /// Queues the mail and then creates the link. Known, new and blocked
    /// identities go through the same path (same effort, no timing differences): the
    /// block list is only checked on confirmation, where the link is anyway ineffective.
    /// If the mail is discarded (limit or full queue), no link arises: it would
    /// only occupy space in the table without a mail and displace valid links.
    /// `None` on an error or a discarded mail.
    async fn issue_link(&self, delivery: &str, hash: &[u8; 32], kind: SignInKind) -> Option<()> {
        let now = self.now();
        let mut raw = zeroize::Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(raw.as_mut()).ok()?;
        let token_hash = link_hash(raw.as_ref());
        let sealed = self
            .master
            .access_keys()
            .await
            .ok()?
            .seal
            .seal(&link_name(&token_hash), delivery.as_bytes())
            .ok()?;
        let url = format!(
            "{}/confirm?t={}",
            self.cfg.public_url,
            URL_SAFE_NO_PAD.encode(*raw)
        );
        let minutes = self.cfg.link_ttl.as_secs() / 60;
        let accepted = self.mail.enqueue(
            Mail {
                to: delivery.to_owned(),
                subject: "[swarmblock] Ihr Anmelde-Link".to_owned(),
                body: format!(
                    "Hallo,\n\nmit diesem Link melden Sie sich im swarmblock-Portal an (oder legen Ihren \
                     Account an):\n\n{url}\n\nDer Link ist {minutes} Minuten gültig und nur einmal \
                     verwendbar. Auf der Seite bestätigen Sie die Anmeldung mit einem Knopf.\n\n\
                     Haben Sie das nicht angefordert, ignorieren Sie diese Nachricht.\n"
                ),
            },
            kind,
        );
        if !accepted {
            return None;
        }
        let ttl = i64::try_from(self.cfg.link_ttl.as_millis()).unwrap_or(i64::MAX);
        let evicted = self
            .master
            .store
            .put_portal_link(
                &PortalLink {
                    token_hash,
                    email_hash: *hash,
                    email_sealed: sealed,
                    created_at: now,
                    expires_at: now.saturating_add(ttl),
                },
                MAX_OPEN_LINKS,
                MAX_LINKS_PER_ADDRESS,
            )
            .await
            .ok()?;
        if evicted > 0 {
            raise_alarm(
                &self.links_alarm,
                "links_evicted",
                "the table of open sign-in links is full; the oldest valid links were evicted",
            );
        }
        Some(())
    }

    /// Checks a link without consuming it (the confirmation page then shows the
    /// button); `false` for an unknown or expired link.
    pub(crate) fn link_shape_ok(token: &str) -> bool {
        token.len() <= 64 && URL_SAFE_NO_PAD.decode(token).is_ok_and(|r| r.len() == 32)
    }

    /// Redeems a sign-in link: create or find the account and begin a new session.
    /// `Ok(None)`: the link is unknown, expired, used, or the identity
    /// is blocked (all the same neutral response).
    pub(crate) async fn confirm_link(&self, token: &str) -> Result<Option<Login>, PortalError> {
        if !Self::link_shape_ok(token) {
            return Ok(None);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| PortalError::Internal)?;
        let token_hash = link_hash(&raw);
        let now = self.now();
        let Some(link) = self.master.store.take_portal_link(&token_hash, now).await? else {
            return Ok(None);
        };
        let keys = self.master.access_keys().await?;
        let Some(delivery) = keys
            .seal
            .open(&link_name(&token_hash), &link.email_sealed)
            .and_then(|p| String::from_utf8(p.to_vec()).ok())
        else {
            return Ok(None);
        };
        let Some(p) = parse_email(&delivery, &self.master.access.rules) else {
            return Ok(None);
        };
        let hash = keys.identity.hash(&p.canonical);
        let id = LoginIdentity {
            hash,
            masked: mask_identity(&p.canonical),
            delivery: &p.delivery,
            oidc: None,
            method: "link",
            provider: None,
            email_trust: None,
        };
        self.log_in(&id, None).await
    }

    /// Common path of sign-in (sign-in link and OIDC): check the block, find the account
    /// or create it, begin the session. `Ok(None)`: blocked or unknown (neutral).
    /// `client_ip` is the source of the request; it is only needed for the registration limits of a
    /// new OIDC account.
    pub(crate) async fn log_in(
        &self,
        id: &LoginIdentity<'_>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<Login>, PortalError> {
        let now = self.now();
        let hash = id.hash;
        let oidc_banned = match &id.oidc {
            Some(o) => self.master.store.is_access_oidc_banned(o, now).await?,
            None => false,
        };
        if oidc_banned || self.master.store.is_access_banned(&hash, now).await? {
            // At most one audit entry per identity per hour: whoever redeems links repeatedly
            // does not fill the audit log.
            if self.banned_audit_due(&hash, now) {
                self.master
                    .audit_checked(
                        "portal",
                        "access.portal_banned_attempt",
                        Some(format!("identity:{}", hex(&hash[..8]))),
                        serde_json::json!({
                            "hint": "the identity is banned; a master-wide admin must approve the registration (approve_banned)",
                        }),
                    )
                    .await
                    .map_err(PortalError::from)?;
            }
            return Ok(None);
        }
        let by_identity = self
            .master
            .store
            .find_access_account_by_identity(&hash)
            .await?;
        let (account, new_account) = match (id.oidc, by_identity) {
            (None, Some(a)) => (a, false),
            (None, None) => {
                // Waiting time after a self-deletion (no block entry): the owner of the
                // address may be told.
                if self
                    .master
                    .store
                    .access_cooldown_until(&hash, now)
                    .await?
                    .is_some()
                {
                    return Err(PortalError::Rejected(COOLDOWN_MSG));
                }
                match self.register(id, now).await? {
                    Some(a) => (a, true),
                    None => return Ok(None),
                }
            }
            (Some(sub), by_identity) => match self
                .resolve_oidc(id, sub, by_identity, now, client_ip)
                .await?
            {
                Some(found) => found,
                None => return Ok(None),
            },
        };
        self.master
            .audit_checked(
                "portal",
                "access.portal_login",
                Some(account.account_id.clone()),
                serde_json::json!({
                    "new_account": new_account,
                    "suspended": account.status == AccessStatus::Suspended,
                    "method": id.method,
                    "provider": id.provider,
                    "email_trust": id.email_trust,
                }),
            )
            .await
            .map_err(PortalError::from)?;
        // The last confirmed delivery address applies for notifications.
        let sealed = self
            .master
            .access_seal_contact(&account.account_id, id.delivery)
            .await?;
        self.master
            .store
            .set_access_contact(&account.account_id, Some(&sealed))
            .await?;
        // Always a NEW session ID (no existing one is adopted: session fixation).
        let (cookie, _csrf) = self.sessions.create(&account.account_id, now)?;
        if new_account {
            crate::metrics::portal_registration();
        }
        crate::metrics::portal_login();
        let _ = self
            .master
            .store
            .add_portal_event(&account.account_id, now, "login", "owner", EVENTS_KEPT)
            .await;
        Ok(Some(Login { cookie }))
    }

    /// Account for an OIDC sign-in. A provider account (issuer + subject) belongs exactly
    /// to one address: if it is bound to another, nothing is created (audit,
    /// notice). If the address is already known without a provider account being bound,
    /// the provider account is bound to this account (sign-in to the same account). If there is
    /// neither account nor binding, the waiting time applies to address and provider account.
    /// `Ok(None)`: account was removed in the meantime (neutral). A NEW account (neither account
    /// nor binding) counts against the registration limits of the source (`LinkIp`, `LinkNet`),
    /// like the sign-in links; sign-ins and bindings to existing accounts do not.
    async fn resolve_oidc(
        &self,
        id: &LoginIdentity<'_>,
        sub: [u8; 32],
        by_identity: Option<AccessAccount>,
        now: Millis,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<(AccessAccount, bool)>, PortalError> {
        if let Some(a) = self.master.store.find_access_account_by_oidc(&sub).await? {
            if a.identity_hash != Some(id.hash) {
                return Err(self
                    .oidc_rejected(id, "subject_bound_elsewhere", Some(a.account_id), BOUND_MSG)
                    .await);
            }
            return Ok(Some((a, false)));
        }
        match by_identity {
            Some(stale) => {
                // Binding under `status_lock` (like all status changes in `accounts.rs`): a
                // concurrent removal reads its snapshot either before the bind (then
                // the subject does not end up in the ban/cooldown) or after it (then it sees the
                // subject). Therefore the account is re-read only under the lock.
                let status = self.master.access.lock_status().await;
                let Some(mut a) = self
                    .master
                    .store
                    .get_access_account(&stale.account_id)
                    .await?
                else {
                    return Ok(None);
                };
                if a.status == AccessStatus::Removed {
                    return Ok(None);
                }
                if a.oidc_identity_hash.is_some() {
                    return Err(self
                        .oidc_rejected(
                            id,
                            "account_bound_other_subject",
                            Some(a.account_id),
                            OTHER_SUBJECT_MSG,
                        )
                        .await);
                }
                // A subject in waiting time (account itself deleted) may not be bound to another
                // account. The address waiting time is omitted here: the account
                // exists and is active.
                if self
                    .master
                    .store
                    .access_cooldown_until(&sub, now)
                    .await?
                    .is_some()
                {
                    return Err(self.oidc_rejected(id, "cooldown", None, COOLDOWN_MSG).await);
                }
                match self
                    .master
                    .store
                    .set_access_oidc_identity(&a.account_id, &sub)
                    .await
                {
                    Ok(()) => {}
                    Err(StoreError::NotFound) => return Ok(None),
                    Err(StoreError::AlreadyExists) => {
                        return Err(self
                            .oidc_rejected(id, "subject_bound_elsewhere", None, BOUND_MSG)
                            .await)
                    }
                    Err(e) => return Err(e.into()),
                }
                self.master
                    .audit_checked(
                        "portal",
                        "access.oidc_bound",
                        Some(a.account_id.clone()),
                        serde_json::json!({
                            "provider": id.provider,
                            "identity_ref": hex(&sub[..8]),
                        }),
                    )
                    .await
                    .map_err(PortalError::from)?;
                drop(status);
                if let Some(provider) = id.provider {
                    self.master.notify_oidc_bound(&a.account_id, provider).await;
                }
                a.oidc_identity_hash = Some(sub);
                Ok(Some((a, false)))
            }
            None => {
                let cooled = self
                    .master
                    .store
                    .access_cooldown_until(&id.hash, now)
                    .await?
                    .is_some()
                    || self
                        .master
                        .store
                        .access_cooldown_until(&sub, now)
                        .await?
                        .is_some();
                if cooled {
                    return Err(self.oidc_rejected(id, "cooldown", None, COOLDOWN_MSG).await);
                }
                // Without a source no limit can be checked: better abort than create unchecked
                // (fail-closed). The OIDC path always passes the source.
                let Some(ip) = client_ip else {
                    return Err(PortalError::Internal);
                };
                // The same limits as for the sign-in link, in the same order and with
                // abort at the first rejection.
                let allowed = self
                    .limits
                    .allow(LimitKind::LinkIp, &ip_key(ip).to_string())
                    && self.limits.allow(LimitKind::LinkNet, &net_key(ip));
                if !allowed {
                    return Err(self
                        .oidc_rejected(id, "rate_limited", None, RATE_LIMITED_MSG)
                        .await);
                }
                Ok(self.register(id, now).await?.map(|a| (a, true)))
            }
        }
    }

    /// Records a rejected OIDC sign-in in the audit (never the address) and returns the
    /// message for the user.
    async fn oidc_rejected(
        &self,
        id: &LoginIdentity<'_>,
        reason: &'static str,
        target: Option<String>,
        message: &'static str,
    ) -> PortalError {
        match self
            .master
            .audit_checked(
                "portal",
                "access.oidc_rejected",
                target,
                serde_json::json!({
                    "provider": id.provider,
                    "reason": reason,
                    "identity_ref": hex(&id.hash[..8]),
                }),
            )
            .await
        {
            Ok(_) => PortalError::Rejected(message),
            Err(e) => e.into(),
        }
    }

    /// Is an audit entry due now for the blocked identity (at most one per
    /// hour)? The table is bounded; if it is full, no throttling happens (rather one
    /// entry too many than one too few).
    fn banned_audit_due(&self, hash: &[u8; 32], now: Millis) -> bool {
        const INTERVAL_MS: Millis = 3_600_000;
        const MAX_TRACKED: usize = 10_000;
        let mut map = self
            .banned_audit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(last) = map.get(hash) {
            if now.saturating_sub(*last) < INTERVAL_MS {
                return false;
            }
        }
        if map.len() >= MAX_TRACKED {
            map.retain(|_, last| now.saturating_sub(*last) < INTERVAL_MS);
        }
        if map.len() < MAX_TRACKED {
            map.insert(*hash, now);
        }
        true
    }

    /// Does the account of the session still exist (not removed)? It is checked on every use of a
    /// session so that even a missed sign-out (admin removal) stays ineffective.
    /// On a database error the session counts as invalid (fail-closed).
    pub(crate) async fn session_account_ok(&self, account_id: &str) -> bool {
        matches!(
            self.master.store.get_access_account(account_id).await,
            Ok(Some(a)) if a.status != AccessStatus::Removed
        )
    }

    /// Creates the account for the identity (audit first, fail-closed). `Ok(None)` if the
    /// block list struck at the same moment.
    async fn register(
        &self,
        identity: &LoginIdentity<'_>,
        now: Millis,
    ) -> Result<Option<AccessAccount>, PortalError> {
        let (hash, masked) = (&identity.hash, identity.masked.as_str());
        let mut id = [0u8; 8];
        aws_lc_rs::rand::fill(&mut id)
            .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
        let account_id = format!("a-{}", hex(&id));
        self.master
            .audit_checked(
                "portal",
                "access.portal_registered",
                Some(account_id.clone()),
                serde_json::json!({ "identity": masked }),
            )
            .await
            .map_err(PortalError::from)?;
        let created = self
            .master
            .store
            .create_access_account(&NewAccessAccount {
                account_id: account_id.clone(),
                identity_hash: Some(*hash),
                identity_masked: Some(masked.to_owned()),
                trust: self.master.access.cfg.initial_trust,
                created_at: now,
                approve_banned: false,
                oidc_identity_hash: identity.oidc,
            })
            .await;
        match created {
            Ok(()) => {}
            Err(StoreError::Banned) => return Ok(None),
            // A parallel login has already created the account.
            Err(StoreError::AlreadyExists) => {
                let existing = self
                    .master
                    .store
                    .find_access_account_by_identity(hash)
                    .await?;
                // The intent entry above names an account that was never created: record why.
                self.master
                    .audit_checked(
                        "portal",
                        "access.portal_registration_dropped",
                        existing.as_ref().map(|a| a.account_id.clone()),
                        serde_json::json!({ "identity": masked, "dropped_account": account_id }),
                    )
                    .await
                    .map_err(PortalError::from)?;
                return Ok(existing);
            }
            Err(e) => return Err(e.into()),
        }
        let _ = self
            .master
            .store
            .add_portal_event(&account_id, now, "registered", "owner", EVENTS_KEPT)
            .await;
        Ok(self.master.store.get_access_account(&account_id).await?)
    }

    /// Data of the account page.
    pub(crate) async fn account_view(&self, account_id: &str) -> Result<AccountView, PortalError> {
        let detail = self.master.access_account_detail(account_id).await?;
        if detail.account.status == AccessStatus::Removed {
            self.sessions.delete_account(account_id);
            return Err(PortalError::Gone);
        }
        let events = self
            .master
            .store
            .list_portal_events(account_id, EVENTS_KEPT)
            .await?;
        Ok(AccountView {
            account: detail.account,
            keys: detail.keys,
            connected: detail.connected_keys,
            open_tokens: detail.open_tokens,
            events,
        })
    }

    /// Issues an enrollment token for one's own account.
    pub(crate) async fn issue_token(
        &self,
        account_id: &str,
        ip: IpAddr,
    ) -> Result<crate::access::accounts::IssuedAccessToken, PortalError> {
        if !(self.limits.allow(LimitKind::TokenAccount, account_id)
            & self
                .limits
                .allow(LimitKind::TokenIp, &ip_key(ip).to_string()))
        {
            return Err(PortalError::Rejected(
                "Zu viele Tokens in kurzer Zeit. Bitte versuchen Sie es später erneut.",
            ));
        }
        let account = self
            .master
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(PortalError::Rejected("Nicht gefunden."))?;
        if account.status != AccessStatus::Active {
            return Err(PortalError::Rejected(
                "Ihr Account ist gesperrt. Es werden keine Tokens ausgestellt; wenden Sie sich an den Betreiber.",
            ));
        }
        let open = self
            .master
            .store
            .count_open_access_tokens(account_id, self.now())
            .await?;
        if open >= u64::from(self.master.access.cfg.max_open_tokens) {
            return Err(PortalError::Rejected(
                "Es sind bereits zu viele offene Tokens vorhanden. Lösen Sie eines ein oder machen Sie die offenen Tokens ungültig.",
            ));
        }
        Ok(self
            .master
            .access_issue_token(&portal_actor(account_id), account_id)
            .await?)
    }

    /// Invalidates the open tokens of one's own account.
    pub(crate) async fn invalidate_tokens(&self, account_id: &str) -> Result<u64, PortalError> {
        Ok(self
            .master
            .access_invalidate_tokens(&portal_actor(account_id), account_id)
            .await?)
    }

    /// Revokes a key of one's own account.
    pub(crate) async fn revoke_key(
        &self,
        account_id: &str,
        key_hex: &str,
    ) -> Result<(), PortalError> {
        let mut raw = [0u8; 32];
        let ok = key_hex.len() == 64
            && key_hex.is_ascii()
            && (0..32).all(|i| {
                u8::from_str_radix(&key_hex[2 * i..2 * i + 2], 16)
                    .map(|b| raw[i] = b)
                    .is_ok()
            });
        if !ok {
            return Err(PortalError::Rejected("Ungültige Schlüssel-ID."));
        }
        match self
            .master
            .access_revoke_key(&portal_actor(account_id), account_id, &raw)
            .await
        {
            Ok(()) => Ok(()),
            Err(AdminError::NotFound) => Err(PortalError::Rejected("Schlüssel nicht gefunden.")),
            Err(AdminError::InvalidState(_)) => Err(PortalError::Rejected(
                "Der Schlüssel ist bereits widerrufen.",
            )),
            Err(e) => Err(e.into()),
        }
    }

    /// Deletes one's own account (see `MasterState::access_self_delete`).
    pub(crate) async fn delete_account(&self, account_id: &str) -> Result<(), PortalError> {
        let account = self
            .master
            .store
            .get_access_account(account_id)
            .await?
            .ok_or(PortalError::Rejected("Nicht gefunden."))?;
        if account.status == AccessStatus::Suspended {
            return Err(PortalError::Rejected(
                "Ihr Account ist gesperrt und kann nicht selbst gelöscht werden. Bitte wenden Sie sich an den Betreiber.",
            ));
        }
        self.master.access_self_delete(account_id).await?;
        self.sessions.delete_account(account_id);
        Ok(())
    }
}
