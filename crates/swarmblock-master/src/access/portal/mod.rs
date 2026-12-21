//! Oeffentliches Access-Portal (TECH_STACK 2.12, 5.9, 5.10, 5.11), Meilenstein 7c3b Teil 1:
//! Selbstregistrierung und Token-Ausgabe fuer kleine Setups, ohne OIDC.
//!
//! # Aufbau
//!
//! * [`listener`]: eigener oeffentlicher HTTPS-Listener (TLS 1.3, `X25519MLKEM768`
//!   bevorzugt mit klassischem Fallback, Zertifikat der Web-PKI aus Dateien mit
//!   Neuladen), eigene Router-Instanz ohne Admin-Routen.
//! * [`http`] und [`html`]: serverseitig gerendertes HTML ohne JavaScript (Formulare +
//!   POST), strikte CSP, alle Ausgaben escaped.
//! * [`service`]: die Abfolgen Anmelde-Link -> Bestaetigung -> Session, Self-Service
//!   (nur der eigene Account), Benachrichtigung des Inhabers. Account-, Token- und
//!   Schluesselaktionen nutzen die Logik der Admin-Verwaltung (`access/accounts.rs`).
//! * [`mail`]: Mail-Abstraktion, SMTP-Relay (lettre + rustls/aws-lc-rs), Warteschlange.
//! * [`disposable`]: pflegbare Wegwerf-Domain-Liste.
//!
//! Die Identitaet ist die E-Mail-Adresse. Es gibt zwei Datenhaltungen davon: den
//! geheimen Hash der kanonisierten Adresse (Login, Eindeutigkeit, Sperrliste) und die
//! verschluesselte Zustelladresse (nur fuer Benachrichtigungen). Beide Wege sind so
//! angelegt, dass `login_identity` spaeter auch Issuer + Subject aus OIDC aufnehmen kann:
//! Konten haengen nur an einem undurchsichtigen Hash.

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use zeroize::Zeroizing;

use crate::config::PortalConfig;
use crate::error::MasterError;
use crate::state::MasterState;
use crate::store::{Millis, SqliteStore};

pub mod disposable;
pub mod html;
pub mod http;
pub mod listener;
pub mod mail;
pub mod oidc;
pub mod service;

use super::identity;
use disposable::DisposableDomains;
use mail::MailQueue;

/// Name des Session-Cookies (`__Host-`: nur `Secure`, `Path=/`, ohne `Domain`).
pub const SESSION_COOKIE: &str = "__Host-swb_portal";
/// Anzahl der je Account gehaltenen Ereignisse.
pub(crate) const EVENTS_KEPT: u32 = 50;
/// Hoechstzahl gleichzeitig offener Anmelde-Links. Ist die Tabelle voll, werden zuerst
/// abgelaufene Links geloescht, dann die aeltesten verdraengt (Metrik + Alarm), nie die
/// Anmeldung blockiert.
pub(crate) const MAX_OPEN_LINKS: u32 = 100_000;
/// Hoechstzahl gleichzeitig offener Anmelde-Links je Adresse (der aelteste weicht). Alte
/// Links bleiben bis zum Ablauf gueltig, damit ein Dritter den Link des Inhabers nicht mit
/// eigenen Anfragen fuer dessen Adresse verdraengen kann; das Adress-Limit haelt die Zahl
/// ohnehin klein.
pub(crate) const MAX_LINKS_PER_ADDRESS: u32 = 3;
/// Hoechstzahl gleichzeitiger Sessions je Account (die aelteste weicht).
const MAX_SESSIONS_PER_ACCOUNT: usize = 5;
/// Harte Obergrenze getrackter Schluessel je Limiter. Ist sie erreicht und auch ein
/// Aufraeumen schafft keinen Platz, werden neue Schluessel abgelehnt (das Limit greift;
/// der Speicher waechst nicht weiter). Ein Angreifer mit sehr vielen Quelladressen kann so
/// die Anmeldung verlangsamen, aber nicht den Speicher fuellen; Metrik und Alarm zeigen es.
const LIMITER_MAX_KEYS: usize = 100_000;
/// Kleinster Abstand zweier Aufraeumlaeufe eines Limiters, die wegen erreichter Obergrenze
/// ausgeloest werden (begrenzt die CPU-Last an der Grenze).
const LIMITER_SWEEP_MIN_INTERVAL_MS: Millis = 1_000;
/// Kleinster Abstand zweier Alarm-Logzeilen je Art.
const ALARM_INTERVAL_MS: Millis = 60_000;

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

/// Gedrosselter Alarm: hoechstens eine Logzeile je Intervall (die Metrik zaehlt jedes
/// Ereignis).
pub(crate) struct AlarmThrottle {
    interval_ms: Millis,
    last: AtomicI64,
}

impl AlarmThrottle {
    pub(crate) const fn new(interval_ms: Millis) -> Self {
        Self {
            interval_ms,
            last: AtomicI64::new(i64::MIN),
        }
    }

    /// `true`, wenn jetzt alarmiert werden darf (und merkt sich den Zeitpunkt).
    pub(crate) fn fire(&self, now: Millis) -> bool {
        let last = self.last.load(Ordering::Relaxed);
        (last == i64::MIN || now.saturating_sub(last) >= self.interval_ms)
            && self
                .last
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

/// Zaehlt das Ereignis in der Metrik und schreibt gedrosselt eine Alarm-Logzeile.
/// Nie personenbezogene Angaben.
pub(crate) fn raise_alarm(throttle: &AlarmThrottle, kind: &'static str, what: &'static str) {
    crate::metrics::portal_alarm(kind);
    if throttle.fire(crate::util::now_millis()) {
        tracing::error!(alarm = kind, "portal alarm: {what}");
    }
}

fn per_hour(n: u32) -> Result<Quota, MasterError> {
    NonZeroU32::new(n)
        .map(Quota::per_hour)
        .ok_or_else(|| MasterError::Invalid("access.portal rate limit is 0".into()))
}

/// Ein Limiter mit harter Schluesselgrenze.
struct Guarded {
    inner: KeyedLimiter,
    max_keys: usize,
    last_sweep: AtomicI64,
}

/// Ergebnis einer Pruefung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Allowed,
    /// Das Limit des Schluessels ist erreicht.
    Limited,
    /// Die Schluesselgrenze des Limiters ist erreicht (Schluessel abgelehnt).
    Full,
}

impl Guarded {
    fn new(quota: Quota, max_keys: usize) -> Self {
        Self {
            inner: RateLimiter::keyed(quota),
            max_keys,
            last_sweep: AtomicI64::new(i64::MIN),
        }
    }

    /// Aufgeraeumt wird hoechstens alle [`LIMITER_SWEEP_MIN_INTERVAL_MS`] und nur an der
    /// Grenze; sonst (periodisch) in [`Self::cleanup`].
    fn check(&self, key: &str, now: Millis) -> Check {
        if self.inner.len() >= self.max_keys {
            let last = self.last_sweep.load(Ordering::Relaxed);
            if (last == i64::MIN || now.saturating_sub(last) >= LIMITER_SWEEP_MIN_INTERVAL_MS)
                && self
                    .last_sweep
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                self.cleanup();
            }
            if self.inner.len() >= self.max_keys {
                return Check::Full;
            }
        }
        if self.inner.check_key(&key.to_owned()).is_ok() {
            Check::Allowed
        } else {
            Check::Limited
        }
    }

    fn cleanup(&self) {
        self.inner.retain_recent();
        self.inner.shrink_to_fit();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.len()
    }
}

/// Rate-Limits des Portals (je echter Client-IP, Client-Netz, Adresse, Domain und Account).
pub(crate) struct Limits {
    link_ip: Guarded,
    link_net: Guarded,
    link_address: Guarded,
    /// Nur Alarmschwelle je Domain (sperrt nie); `None` = aus.
    link_domain: Option<Guarded>,
    token_account: Guarded,
    token_ip: Guarded,
    request_ip: Guarded,
    full_alarm: AlarmThrottle,
    domain_alarm: AlarmThrottle,
}

/// Welches Limit hat angeschlagen (fuer Metrik-Labels; nie personenbezogen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LimitKind {
    LinkIp,
    LinkNet,
    LinkAddress,
    TokenAccount,
    TokenIp,
    RequestIp,
}

impl LimitKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::LinkIp => "link_ip",
            Self::LinkNet => "link_net",
            Self::LinkAddress => "link_address",
            Self::TokenAccount => "token_account",
            Self::TokenIp => "token_ip",
            Self::RequestIp => "request_ip",
        }
    }
}

impl Limits {
    fn new(cfg: &PortalConfig) -> Result<Self, MasterError> {
        Self::with_max_keys(cfg, LIMITER_MAX_KEYS)
    }

    fn with_max_keys(cfg: &PortalConfig, max_keys: usize) -> Result<Self, MasterError> {
        let req = NonZeroU32::new(cfg.request_ip_per_minute)
            .map(Quota::per_minute)
            .ok_or_else(|| MasterError::Invalid("access.portal rate limit is 0".into()))?;
        let g = |q| Guarded::new(q, max_keys);
        Ok(Self {
            link_ip: g(per_hour(cfg.link_ip_per_hour)?),
            link_net: g(per_hour(cfg.link_net_per_hour)?),
            link_address: g(per_hour(cfg.link_address_per_hour)?),
            link_domain: NonZeroU32::new(cfg.link_domain_per_hour).map(|n| g(Quota::per_hour(n))),
            token_account: g(per_hour(cfg.token_account_per_hour)?),
            token_ip: g(per_hour(cfg.token_ip_per_hour)?),
            request_ip: g(req),
            full_alarm: AlarmThrottle::new(ALARM_INTERVAL_MS),
            domain_alarm: AlarmThrottle::new(ALARM_INTERVAL_MS),
        })
    }

    /// Prueft und verbraucht ein Limit; ein Treffer wird gezaehlt. Ist die Schluesselgrenze
    /// des Limiters erreicht, wird abgelehnt (Metrik + Alarm), nur bei [`LimitKind::LinkAddress`]
    /// wird durchgelassen (siehe dort).
    pub(crate) fn allow(&self, kind: LimitKind, key: &str) -> bool {
        let l = match kind {
            LimitKind::LinkIp => &self.link_ip,
            LimitKind::LinkNet => &self.link_net,
            LimitKind::LinkAddress => &self.link_address,
            LimitKind::TokenAccount => &self.token_account,
            LimitKind::TokenIp => &self.token_ip,
            LimitKind::RequestIp => &self.request_ip,
        };
        match l.check(key, crate::util::now_millis()) {
            Check::Allowed => true,
            Check::Limited => {
                crate::metrics::portal_rate_limited(kind.label());
                false
            }
            Check::Full => {
                crate::metrics::portal_rate_limited(kind.label());
                raise_alarm(
                    &self.full_alarm,
                    "limiter_full",
                    "a rate limiter reached its key limit; new keys are rejected",
                );
                // Die Adress-Tabelle sperrt nie: Die Limits je IP und je Netz begrenzen einen
                // Angreifer bereits, und eine volle Adress-Tabelle (durch viele Adressen
                // aus wenigen Quellen) darf nicht alle Anmelde-Links verhindern.
                kind == LimitKind::LinkAddress
            }
        }
    }

    /// Zaehlt einen Anmelde-Link fuer die Ziel-Domain. Sperrt nie: ueberschreitet eine Domain
    /// die Schwelle (`link_domain_per_hour`), gibt es nur Metrik und einen gedrosselten
    /// Alarm. Ein hartes Limit je Domain sperrte bei grossen Anbietern alle ihre Nutzer.
    /// Liefert `true`, wenn die Schwelle ueberschritten ist.
    pub(crate) fn observe_domain(&self, domain: &str) -> bool {
        let Some(l) = &self.link_domain else {
            return false;
        };
        match l.check(domain, crate::util::now_millis()) {
            Check::Allowed => false,
            Check::Limited | Check::Full => {
                raise_alarm(
                    &self.domain_alarm,
                    "link_domain",
                    "sign-in links for one target domain exceed the alert threshold",
                );
                true
            }
        }
    }

    pub(crate) fn cleanup(&self) {
        for l in [
            &self.link_ip,
            &self.link_net,
            &self.link_address,
            &self.token_account,
            &self.token_ip,
            &self.request_ip,
        ]
        .into_iter()
        .chain(self.link_domain.as_ref())
        {
            l.cleanup();
        }
    }
}

/// Schluessel einer Quelladresse fuer Limits: IPv4 exakt, IPv6 als /64.
#[must_use]
pub(crate) fn ip_key(ip: IpAddr) -> IpAddr {
    match swarmblock_core::net::normalize_ip(ip) {
        v4 @ IpAddr::V4(_) => v4,
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
    }
}

/// Schluessel eines Client-Netzes fuer das Netz-Limit: IPv4 /24, IPv6 /48 (wie die
/// Quorum-Subnetze). `ip_key` allein (IPv6 /64) liesse sich mit einem /48 oder /32 des
/// Angreifers beliebig vervielfachen.
#[must_use]
pub(crate) fn net_key(ip: IpAddr) -> String {
    crate::access::subnet_of(ip).to_string()
}

/// Eine Portal-Sitzung (nur im Speicher; ein Neustart meldet alle ab).
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub account_id: String,
    pub csrf: String,
    pub created_at: Millis,
    pub last_seen: Millis,
}

/// Serverseitige Sessions, getrennt von den Panel-Sessions der Admin-API.
pub(crate) struct Sessions {
    map: Mutex<HashMap<[u8; 32], Session>>,
    max: usize,
    ttl_ms: Millis,
    idle_ms: Millis,
}

fn session_hash(raw: &[u8]) -> [u8; 32] {
    blake3::derive_key("swarmblock portal session v1", raw)
}

fn random_b64() -> Result<String, MasterError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(raw.as_mut())
        .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(*raw))
}

impl Sessions {
    fn new(cfg: &PortalConfig) -> Self {
        let ms = |d: std::time::Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Self {
            map: Mutex::new(HashMap::new()),
            max: cfg.max_sessions,
            ttl_ms: ms(cfg.session_ttl),
            idle_ms: ms(cfg.session_idle),
        }
    }

    fn live(&self, s: &Session, now: Millis) -> bool {
        now.saturating_sub(s.created_at) < self.ttl_ms
            && now.saturating_sub(s.last_seen) < self.idle_ms
    }

    /// Legt eine NEUE Session an (frische ID, nie die einer vorhandenen) und liefert
    /// Cookie-Wert und CSRF-Token.
    pub(crate) fn create(
        &self,
        account_id: &str,
        now: Millis,
    ) -> Result<(String, String), MasterError> {
        let cookie = random_b64()?;
        let csrf = random_b64()?;
        let raw = URL_SAFE_NO_PAD
            .decode(&cookie)
            .map_err(|_| MasterError::Invalid("session id".into()))?;
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, s| self.live(s, now));
        let mine: Vec<[u8; 32]> = {
            let mut v: Vec<_> = map
                .iter()
                .filter(|(_, s)| s.account_id == account_id)
                .map(|(k, s)| (*k, s.created_at))
                .collect();
            v.sort_by_key(|(_, at)| *at);
            v.into_iter().map(|(k, _)| k).collect()
        };
        if mine.len() >= MAX_SESSIONS_PER_ACCOUNT {
            for k in &mine[..=mine.len() - MAX_SESSIONS_PER_ACCOUNT] {
                map.remove(k);
            }
        }
        while map.len() >= self.max {
            let oldest = map
                .iter()
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => map.remove(&k),
                None => break,
            };
        }
        map.insert(
            session_hash(&raw),
            Session {
                account_id: account_id.to_owned(),
                csrf: csrf.clone(),
                created_at: now,
                last_seen: now,
            },
        );
        Ok((cookie, csrf))
    }

    /// Sucht die Session zum Cookie-Wert und verlaengert den Leerlauf.
    pub(crate) fn get(&self, cookie: &str, now: Millis) -> Option<Session> {
        let raw = (cookie.len() <= 64)
            .then(|| URL_SAFE_NO_PAD.decode(cookie).ok())
            .flatten()
            .filter(|r| r.len() == 32)?;
        let key = session_hash(&raw);
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let s = map.get_mut(&key)?;
        if !(now.saturating_sub(s.created_at) < self.ttl_ms
            && now.saturating_sub(s.last_seen) < self.idle_ms)
        {
            map.remove(&key);
            return None;
        }
        s.last_seen = now;
        Some(s.clone())
    }

    /// Beendet die Session zum Cookie-Wert.
    pub(crate) fn delete(&self, cookie: &str) {
        if let Some(raw) = URL_SAFE_NO_PAD
            .decode(cookie)
            .ok()
            .filter(|r| r.len() == 32)
        {
            self.map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&session_hash(&raw));
        }
    }

    /// Beendet alle Sessions des Accounts.
    pub(crate) fn delete_account(&self, account_id: &str) {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, s| s.account_id != account_id);
    }

    pub(crate) fn prune(&self, now: Millis) {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, s| self.live(s, now));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Zustand des Portals (hinter dem Router und dem Listener).
pub struct PortalState {
    /// Gemeinsamer Master-Zustand.
    pub master: Arc<MasterState<SqliteStore>>,
    /// Konfiguration `[access.portal]`.
    pub cfg: PortalConfig,
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) disposable: DisposableDomains,
    pub(crate) mail: MailQueue,
    pub(crate) limits: Limits,
    pub(crate) sessions: Arc<Sessions>,
    /// Gedrosselter Alarm bei verdraengten Anmelde-Links.
    pub(crate) links_alarm: AlarmThrottle,
    /// Letzter Audit-Eintrag je gesperrter Identitaet (Drosselung).
    pub(crate) banned_audit: Mutex<HashMap<[u8; 32], Millis>>,
    /// OIDC-Anbieter des Logins (`[[access.portal.oidc]]`; leer = aus).
    pub(crate) oidc: oidc::OidcRuntime,
}

/// Darf das Portal starten? `false`, wenn der Stand der E-Mail-Kanonisierung nicht zum
/// gespeicherten passt oder nicht geprueft werden kann. Dann startet nur das Portal nicht
/// (Fehler im Log und Audit); der Master laeuft weiter.
pub async fn portal_may_start(master: &MasterState<SqliteStore>) -> bool {
    match identity::check_canonical_email_state(master.store.as_ref()).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(
                error = %e,
                "access portal NOT started; the rest of the master keeps running"
            );
            if let Err(ae) = master
                .audit_checked(
                    "portal",
                    "access.portal_refused",
                    None,
                    serde_json::json!({
                        "reason": "canonical_email_changed_or_unverified",
                        "canonical_email_version": identity::CANONICAL_EMAIL_VERSION,
                    }),
                )
                .await
            {
                tracing::error!(error = %ae, "portal refusal: cannot write the audit entry");
            }
            false
        }
    }
}

impl std::fmt::Debug for PortalState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalState").finish_non_exhaustive()
    }
}

impl PortalState {
    /// Baut den Zustand. Die Mail-Warteschlange `mail` wird zugleich beim Master
    /// registriert, damit auch Ereignisse ausserhalb des Portals (Admin-API, Join)
    /// den Inhaber benachrichtigen. Eine konfigurierte, aber fehlende oder ungueltige
    /// Wegwerf-Domain-Datei ist ein Fehler.
    pub fn new(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &PortalConfig,
        mail: MailQueue,
    ) -> Result<Arc<Self>, MasterError> {
        Self::build(master, cfg, mail, &[], false)
    }

    /// Wie [`Self::new`], mit zusaetzlichen Vertrauensankern fuer die OIDC-Anbieter. Nur fuer
    /// Tests (eine Test-CA fuer den Anbieter); im Betrieb gelten die Web-PKI-Wurzeln. Dieser
    /// Hook erlaubt zusaetzlich Loopback-Ziele der Anbieter (Test-Anbieter auf 127.0.0.1);
    /// Link-Local bleibt immer gesperrt. Die Konfiguration kennt dafuer kein Feld.
    #[doc(hidden)]
    pub fn new_with_oidc_roots(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &PortalConfig,
        mail: MailQueue,
        oidc_roots: &[rustls::pki_types::CertificateDer<'static>],
    ) -> Result<Arc<Self>, MasterError> {
        Self::build(master, cfg, mail, oidc_roots, true)
    }

    fn build(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &PortalConfig,
        mail: MailQueue,
        oidc_roots: &[rustls::pki_types::CertificateDer<'static>],
        allow_loopback_for_tests: bool,
    ) -> Result<Arc<Self>, MasterError> {
        let disposable = match &cfg.disposable_domains_file {
            Some(path) => DisposableDomains::from_file(path)?,
            None => DisposableDomains::empty(),
        };
        master.access.set_mail(mail.clone());
        let sessions = Arc::new(Sessions::new(cfg));
        // Admin-Aktionen (Sperre, Entfernung, Schluesselwiderruf) beenden die Sessions.
        master.access.set_portal_sessions(sessions.clone());
        Ok(Arc::new(Self {
            trusted_proxies: cfg
                .trusted_proxy_nets()
                .map_err(|e| MasterError::Invalid(e.to_string()))?,
            disposable,
            mail,
            limits: Limits::new(cfg)?,
            sessions,
            links_alarm: AlarmThrottle::new(ALARM_INTERVAL_MS),
            banned_audit: Mutex::new(HashMap::new()),
            oidc: oidc::OidcRuntime::new(
                &cfg.oidc,
                &cfg.public_url,
                oidc_roots,
                allow_loopback_for_tests,
            )?,
            cfg: cfg.clone(),
            master,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sessions(max: usize) -> Sessions {
        Sessions {
            map: Mutex::new(HashMap::new()),
            max,
            ttl_ms: 10_000,
            idle_ms: 2_000,
        }
    }

    #[test]
    fn sessions_expire_idle_and_absolute_and_are_never_reused() {
        let s = sessions(100);
        let (c1, csrf1) = s.create("a-1", 0).unwrap();
        let (c2, _) = s.create("a-1", 0).unwrap();
        assert_ne!(c1, c2, "every login gets a fresh id");
        assert_eq!(s.get(&c1, 1_000).unwrap().csrf, csrf1);
        // Leerlauf: 2 s ohne Zugriff.
        assert!(s.get(&c1, 2_999).is_some());
        assert!(s.get(&c1, 5_000).is_none());
        // Absolute Dauer trotz Aktivitaet.
        let (c3, _) = s.create("a-2", 0).unwrap();
        for t in (1_500..=9_000).step_by(1_500) {
            assert!(s.get(&c3, t).is_some(), "{t}");
        }
        assert!(s.get(&c3, 10_500).is_none());
        assert!(s.get("not base64!", 0).is_none());
    }

    #[test]
    fn sessions_are_bounded_per_account_and_in_total() {
        let s = sessions(8);
        let first = s.create("a-1", 0).unwrap().0;
        for t in 1..=5 {
            s.create("a-1", t).unwrap();
        }
        assert!(
            s.get(&first, 6).is_none(),
            "the oldest session of the account gave way"
        );
        assert_eq!(s.len(), MAX_SESSIONS_PER_ACCOUNT);
        for n in 0..20 {
            s.create(&format!("a-{n}x"), 10 + n).unwrap();
        }
        assert!(s.len() <= 8);
        s.delete_account("a-1");
        assert!(!s
            .map
            .lock()
            .unwrap()
            .values()
            .any(|v| v.account_id == "a-1"));
    }

    #[test]
    fn a_limiter_has_a_hard_key_cap_and_sweeps_only_when_asked_at_the_cap() {
        let g = Guarded::new(
            Quota::with_period(std::time::Duration::from_millis(50)).unwrap(),
            3,
        );
        for k in ["a", "b", "c"] {
            assert_eq!(g.check(k, 0), Check::Allowed);
        }
        let g2 = Guarded::new(Quota::per_hour(NonZeroU32::new(1).unwrap()), 10);
        assert_eq!(g2.check("a", 0), Check::Allowed);
        assert_eq!(
            g2.check("a", 0),
            Check::Limited,
            "below the cap: normal limit"
        );
        // An der Grenze werden neue Schluessel abgelehnt (Speicher waechst nicht).
        // Am Rand ist auch ein bekannter Schluessel abgelehnt (der Limiter kann sie nicht
        // unterscheiden): das Limit greift.
        assert_eq!(g.check("a", 5), Check::Full);
        assert_eq!(g.check("d", 10), Check::Full);
        assert_eq!(g.check("e", 20), Check::Full);
        assert_eq!(g.len(), 3);
        // Nach Ablauf der Sperrzeit raeumt der naechste Lauf an der Grenze auf.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(g.check("d", 5_000), Check::Allowed);
        assert!(g.len() <= 3);
    }

    #[test]
    fn the_limiter_does_not_sweep_on_every_call_at_the_cap() {
        let g = Guarded::new(Quota::per_hour(NonZeroU32::new(1).unwrap()), 2);
        assert_eq!(g.check("a", 0), Check::Allowed);
        assert_eq!(g.check("b", 0), Check::Allowed);
        assert_eq!(g.check("c", 5_000), Check::Full);
        let first = g.last_sweep.load(Ordering::Relaxed);
        assert_eq!(first, 5_000);
        // Innerhalb des Mindestabstands bleibt der Zeitpunkt des letzten Laufs unveraendert.
        assert_eq!(g.check("c", 5_500), Check::Full);
        assert_eq!(g.last_sweep.load(Ordering::Relaxed), first);
        assert_eq!(g.check("c", 6_100), Check::Full);
        assert_eq!(g.last_sweep.load(Ordering::Relaxed), 6_100);
    }

    #[test]
    fn at_the_key_cap_only_the_address_limit_fails_open() {
        let l = Limits::with_max_keys(&PortalConfig::default(), 2).unwrap();
        assert!(l.allow(LimitKind::LinkIp, "a"));
        assert!(l.allow(LimitKind::LinkIp, "b"));
        assert!(!l.allow(LimitKind::LinkIp, "c"), "a full IP table rejects");
        assert!(!l.allow(LimitKind::LinkIp, "a"), "and so do known keys");
        assert_eq!(l.link_ip.len(), 2);

        assert!(l.allow(LimitKind::LinkAddress, "x"));
        assert!(l.allow(LimitKind::LinkAddress, "y"));
        assert!(
            l.allow(LimitKind::LinkAddress, "z"),
            "a full address table fails open"
        );
        assert_eq!(l.link_address.len(), 2, "the new key is not stored");
    }

    #[test]
    fn alarms_are_throttled() {
        let t = AlarmThrottle::new(1_000);
        assert!(t.fire(0));
        assert!(!t.fire(999));
        assert!(t.fire(1_000));
        assert!(!t.fire(1_001));
    }

    #[test]
    fn net_keys_aggregate_ipv4_24_and_ipv6_48() {
        assert_eq!(
            net_key("203.0.113.5".parse().unwrap()),
            net_key("203.0.113.200".parse().unwrap())
        );
        assert_ne!(
            net_key("203.0.113.5".parse().unwrap()),
            net_key("203.0.114.5".parse().unwrap())
        );
        assert_eq!(
            net_key("2001:db8:1:2::1".parse().unwrap()),
            net_key("2001:db8:1:ffff::9".parse().unwrap())
        );
        assert_ne!(
            net_key("2001:db8:1::1".parse().unwrap()),
            net_key("2001:db8:2::1".parse().unwrap())
        );
    }

    #[test]
    fn ipv6_limits_use_the_64_bit_prefix() {
        let a = ip_key("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = ip_key("2001:db8:1:2:bbbb::2".parse().unwrap());
        let c = ip_key("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(
            ip_key("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }
}
