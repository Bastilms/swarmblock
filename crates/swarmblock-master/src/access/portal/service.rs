//! Abfolgen des Portals: Anmelde-Link, Bestaetigung, Sessions, Self-Service und
//! Benachrichtigung des Inhabers. Die Funktionen auf `MasterState` gelten auch fuer die
//! Admin-API und den Join (Benachrichtigung), die auf [`PortalState`] nur fuer das Portal.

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

/// Akteur der Portal-Aktionen im Audit (`portal:<account>`; ohne IP-Adresse).
#[must_use]
pub(crate) fn portal_actor(account_id: &str) -> Actor {
    Actor {
        name: format!("portal:{account_id}"),
        role: Role::Admin,
        source_ip: None,
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Schluessel des Access-Masters (Identitaets-Hash, versiegelte Adressen).
    pub async fn access_keys(&self) -> Result<&AccessKeys, MasterError> {
        self.access.keys(&*self.server_cert_issuer.keystore).await
    }

    /// Geheimer Hash einer kanonisierten Identitaet (siehe `access::identity`).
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

    /// Haelt ein Ereignis fuer den Inhaber fest (Hinweis im Portal) und benachrichtigt ihn
    /// auf Wunsch per E-Mail, sofern das Portal laeuft, Mail konfiguriert und eine Adresse
    /// bekannt ist. Beste Bemuehung: ein Fehler wird geloggt, nie weitergegeben (die
    /// ausloesende Aktion ist bereits geschehen); es gelangt kein Token in Mail oder Log.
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

    /// Schickt eine Benachrichtigung an die Kontaktadresse des Kontos, mit Vorrang vor den
    /// Anmelde-Links. Ohne Kontaktadresse oder ohne Mailqueue geschieht nichts; Fehler werden
    /// geloggt, nie weitergegeben.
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
        // Benachrichtigungen haben Vorrang vor Anmelde-Links (siehe `MailQueue`).
        queue.enqueue_priority(Mail {
            to,
            subject: format!("[swarmblock] {subject}"),
            body,
        });
    }

    /// Erste OIDC-Bindung an ein bestehendes Konto: Hinweis an die Kontaktadresse. Ohne
    /// Subject, Hash oder Token; beste Bemühung wie bei den übrigen Benachrichtigungen.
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

/// Meldung bei Wartezeit nach einer Selbstloeschung (Anmelde-Link und OIDC).
const COOLDOWN_MSG: &str = "Dieser Account wurde vor Kurzem gelöscht. Eine neue Registrierung mit derselben Adresse ist erst nach Ablauf einer Wartezeit möglich.";
/// Meldung, wenn die Registrierungs-Limits der Quelle (je IP und je Netz) erschöpft sind.
const RATE_LIMITED_MSG: &str =
    "Zu viele Versuche in kurzer Zeit. Bitte versuchen Sie es später erneut.";

/// Die geprueften Angaben einer Anmeldung, unabhaengig vom Anmeldeweg.
pub(crate) struct LoginIdentity<'a> {
    /// Geheimer Hash der kanonischen Adresse (Konto und Sperrliste).
    pub hash: [u8; 32],
    /// Maskierte Anzeige fuer Konto und Audit.
    pub masked: String,
    /// Zustelladresse (verschluesselt fuer Benachrichtigungen gespeichert).
    pub delivery: &'a str,
    /// Hash von Aussteller + Subject (nur OIDC).
    pub oidc: Option<[u8; 32]>,
    /// Anmeldeweg fuer Audit: `link` oder `oidc`.
    pub method: &'static str,
    /// Anbieter (nur OIDC).
    pub provider: Option<&'a str>,
    /// Ohne `email_verified` akzeptierte Adresse: Grund fuer Audit (`provider_policy`).
    pub email_trust: Option<&'static str>,
}

/// Ergebnis einer Anfrage nach einem Anmelde-Link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkOutcome {
    /// Keine gueltige Adresse (die Eingabe wird erneut angezeigt).
    InvalidAddress,
    /// Wegwerf-Domain (nicht zugelassen).
    Disposable,
    /// Neutrale Antwort: ob ein Link gesendet wurde, bleibt verborgen.
    Neutral,
}

/// Erfolgreiche Anmeldung.
#[derive(Debug)]
pub(crate) struct Login {
    pub cookie: String,
}

/// Fehler einer Portal-Aktion.
#[derive(Debug)]
pub(crate) enum PortalError {
    /// Die Aktion ist nicht erlaubt oder nicht moeglich (Text fuer den Nutzer).
    Rejected(&'static str),
    /// Der Account existiert nicht mehr (ein Admin hat ihn entfernt): die Sitzung endet.
    Gone,
    /// Interner Fehler (Datenbank, Audit, Schluessel): nur eine allgemeine Meldung.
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

/// Daten der Konto-Seite.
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

    /// Anfrage eines Anmelde-Links fuer `raw` (Registrierung und Login sind dieselbe
    /// Anfrage). Es wird nie verraten, ob die Adresse bekannt, gesperrt oder limitiert ist.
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
        // Vor den Limits und fuer jede Anfrage gleich: die Art der Mail bestimmt den Anteil am
        // Stundenlimit, die Abfrage fuehrt also nie zu einem anderen Zeitverlauf.
        let kind = self.sign_in_kind(&hash).await;
        // Die Limits werden in dieser Reihenfolge geprueft und bei der ersten Ablehnung
        // abgebrochen: Ein schon limitierter Client verbraucht das Adress-Limit fremder
        // Adressen nicht. Die Antwort bleibt in jedem Fall neutral.
        let allowed = self
            .limits
            .allow(LimitKind::LinkIp, &ip_key(ip).to_string())
            && self.limits.allow(LimitKind::LinkNet, &net_key(ip))
            && self.limits.allow(LimitKind::LinkAddress, &hex(&hash));
        if !allowed {
            return LinkOutcome::Neutral;
        }
        // Die Domain wird nur beobachtet (Metrik + gedrosselter Alarm), nie gesperrt.
        self.limits.observe_domain(&p.canonical_domain);
        if self.issue_link(&p.delivery, &hash, kind).await.is_none() {
            tracing::warn!("portal: sign-in link could not be issued");
        }
        LinkOutcome::Neutral
    }

    /// [`SignInKind::Known`] nur fuer eine Identitaet mit nicht entferntem, nicht gesperrtem
    /// Account; sonst (auch bei einem Store-Fehler) [`SignInKind::New`]. Beide Abfragen laufen
    /// immer, unabhaengig vom Ergebnis.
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

    /// Reiht die Mail ein und legt danach den Link an. Bekannte, neue und gesperrte
    /// Identitaeten durchlaufen denselben Weg (gleicher Aufwand, keine Zeitunterschiede): die
    /// Sperrliste wird erst beim Bestaetigen geprueft, wo der Link ohnehin wirkungslos ist.
    /// Wird die Mail verworfen (Limit oder volle Warteschlange), entsteht kein Link: er
    /// wuerde ohne Mail nur Platz in der Tabelle belegen und gueltige Links verdraengen.
    /// `None` bei einem Fehler oder einer verworfenen Mail.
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

    /// Prueft einen Link, ohne ihn zu verbrauchen (die Bestaetigungsseite zeigt dann den
    /// Knopf); `false` bei unbekanntem oder abgelaufenem Link.
    pub(crate) fn link_shape_ok(token: &str) -> bool {
        token.len() <= 64 && URL_SAFE_NO_PAD.decode(token).is_ok_and(|r| r.len() == 32)
    }

    /// Loest einen Anmelde-Link ein: Account anlegen bzw. finden und eine neue Session
    /// beginnen. `Ok(None)`: der Link ist unbekannt, abgelaufen, verbraucht oder die Identitaet
    /// ist gesperrt (alles dieselbe neutrale Antwort).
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

    /// Gemeinsamer Weg der Anmeldung (Anmelde-Link und OIDC): Sperre pruefen, Konto finden
    /// oder anlegen, Session beginnen. `Ok(None)`: gesperrt oder unbekannt (neutral).
    /// `client_ip` ist die Quelle der Anfrage; sie wird nur fuer die Registrierungs-Limits
    /// eines neuen OIDC-Kontos gebraucht.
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
            // Je Identitaet hoechstens ein Audit-Eintrag je Stunde: wer wiederholt Links einloest,
            // fuellt das Audit-Log nicht.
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
                // Wartezeit nach einer Selbstloeschung (kein Sperreintrag): der Inhaber der
                // Adresse darf es erfahren.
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
        // Die zuletzt bestaetigte Zustelladresse gilt fuer Benachrichtigungen.
        let sealed = self
            .master
            .access_seal_contact(&account.account_id, id.delivery)
            .await?;
        self.master
            .store
            .set_access_contact(&account.account_id, Some(&sealed))
            .await?;
        // Immer eine NEUE Session-ID (keine vorhandene wird uebernommen: Session-Fixation).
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

    /// Konto fuer eine OIDC-Anmeldung. Ein Anbieter-Konto (Aussteller + Subject) gehoert genau
    /// zu einer Adresse: ist es an eine andere gebunden, wird nichts angelegt (Audit,
    /// Meldung). Ist die Adresse schon bekannt, ohne dass ein Anbieter-Konto gebunden ist,
    /// wird das Anbieter-Konto an dieses Konto gebunden (Anmeldung am selben Konto). Gibt es
    /// weder Konto noch Bindung, gilt die Wartezeit fuer Adresse und Anbieter-Konto.
    /// `Ok(None)`: Konto ist unterwegs entfernt worden (neutral). Ein NEUES Konto (weder Konto
    /// noch Bindung) zaehlt gegen die Registrierungs-Limits der Quelle (`LinkIp`, `LinkNet`),
    /// wie die Anmelde-Links; Anmeldungen und Bindungen an bestehende Konten nicht.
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
                // Bindung unter `status_lock` (wie alle Statuswechsel in `accounts.rs`): ein
                // gleichzeitiges Entfernen liest seinen Snapshot entweder vor dem Bind (dann
                // landet das Subject nicht im Ban/Cooldown) oder danach (dann sieht es das
                // Subject). Deshalb wird der Account erst unter dem Lock neu gelesen.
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
                // Ein Subject in Wartezeit (Konto selbst geloescht) darf nicht an ein anderes
                // Konto gebunden werden. Die Adressen-Wartezeit entfaellt hier: das Konto
                // existiert und ist aktiv.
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
                // Ohne Quelle kann kein Limit geprueft werden: lieber abbrechen als ungeprueft
                // anlegen (fail-closed). Der OIDC-Weg uebergibt die Quelle immer.
                let Some(ip) = client_ip else {
                    return Err(PortalError::Internal);
                };
                // Dieselben Limits wie beim Anmelde-Link, in derselben Reihenfolge und mit
                // Abbruch bei der ersten Ablehnung.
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

    /// Haelt eine abgelehnte OIDC-Anmeldung im Audit fest (nie die Adresse) und liefert die
    /// Meldung fuer den Nutzer.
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

    /// Ist fuer die gesperrte Identitaet jetzt ein Audit-Eintrag faellig (hoechstens einer je
    /// Stunde)? Die Tabelle ist begrenzt; ist sie voll, wird nicht gedrosselt (lieber ein
    /// Eintrag zu viel als einer zu wenig).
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

    /// Existiert der Account der Session noch (nicht entfernt)? Wird bei jeder Nutzung einer
    /// Session geprueft, damit auch eine verpasste Abmeldung (Admin-Entfernung) wirkungslos
    /// bleibt. Bei einem Datenbankfehler gilt die Session als ungueltig (fail-closed).
    pub(crate) async fn session_account_ok(&self, account_id: &str) -> bool {
        matches!(
            self.master.store.get_access_account(account_id).await,
            Ok(Some(a)) if a.status != AccessStatus::Removed
        )
    }

    /// Legt den Account zur Identitaet an (Audit zuerst, fail-closed). `Ok(None)`, wenn die
    /// Sperrliste im selben Augenblick zugeschlagen hat.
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
            // Ein paralleler Login hat den Account schon angelegt.
            Err(StoreError::AlreadyExists) => {
                return Ok(self
                    .master
                    .store
                    .find_access_account_by_identity(hash)
                    .await?);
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

    /// Daten der Konto-Seite.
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

    /// Stellt ein Enrollment-Token fuer den eigenen Account aus.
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

    /// Macht die offenen Tokens des eigenen Accounts ungueltig.
    pub(crate) async fn invalidate_tokens(&self, account_id: &str) -> Result<u64, PortalError> {
        Ok(self
            .master
            .access_invalidate_tokens(&portal_actor(account_id), account_id)
            .await?)
    }

    /// Widerruft einen Schluessel des eigenen Accounts.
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

    /// Loescht den eigenen Account (siehe `MasterState::access_self_delete`).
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
