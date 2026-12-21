//! Access-Master (TECH_STACK 2.12, 5.4, 5.8, 6.4, 6.7), Meilenstein 7c3a: Kern und
//! Join kleiner Master; 7c3b Teil 1: oeffentliches Portal mit E-Mail-Registrierung
//! ([`portal`], ohne OIDC).
//!
//! # Rollen
//!
//! * **Access-Master** (`[access] enabled`): ein normaler Sub-Master mit einem
//!   `upstream_community`-Peer. Er verwaltet Accounts, Schluessel und Enrollment-Tokens
//!   ([`accounts`]), nimmt kleine Master ueber [`join`] auf, bewertet deren Meldungen
//!   je Account ([`aggregate`]) und reicht Community-Vorschlaege und das Verzeichnis
//!   des Community-Masters unveraendert weiter (`peer/forward.rs`).
//! * **Kleiner Master**: tritt per `swarmblock-master`-Admin-API/`swarmblockctl community
//!   join` bei ([`client`]). Der hybride Master-Schluessel verlaesst den Master nie; die
//!   Verbindung zum Access-Master baut ein eigener Dialer auf.
//!
//! # Verbindungen
//!
//! Die Verbindung kleiner Master -> Access-Master laeuft ueber den Strict-mTLS-Listener
//! (`grpc_listen`) mit dem Zertifikat der Access-Master-CA (Identitaet `small_setup`);
//! Account und Schluessel stammen aus Zertifikat und Store, nie aus Nachrichten. Jede
//! registrierte Verbindung hat eine Zeile in `peers` (Rolle `small_setup`, `account_id`),
//! damit Huellen, Sequenzen, Limits und Sessions die vorhandene Peer-Infrastruktur nutzen.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard};

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::{AccessConfig, MasterConfig};
use crate::error::MasterError;
use crate::state::SeenSignals;
use crate::store::Millis;

pub mod accounts;
pub mod aggregate;
pub mod client;
pub mod identity;
pub mod join;
pub mod portal;
pub mod service;

pub use identity::{
    canonical_identity, mask_identity, parse_email, CanonRules, IdentityKey, ParsedEmail,
};

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

/// Ableitungskontext des Schluessels fuer Kontaktadressen und Anmelde-Links.
const SEAL_CONTEXT: &str = "swarmblock access seal v1";
/// AAD-Praefix der versiegelten Portal-Daten (nicht der der TOTP-Geheimnisse).
const SEAL_AAD_PREFIX: &str = "swarmblock access seal v1:";

/// Hoechstzahl gemerkter Konten in den Laufzeittabellen.
const MAX_TRACKED: usize = 100_000;

/// Kleinster Abstand zweier Aufraeumlaeufe, die wegen erreichter Grenze der Zaehl-Schluessel
/// ausgeloest werden (ein Angreifer an der Grenze erzeugt so nur begrenzte CPU-Last).
const SWEEP_MIN_INTERVAL_MS: Millis = 1_000;

/// Zaehler eines Accounts (im Speicher, geht beim Neustart verloren).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AccountStats {
    /// Angenommene Meldungen.
    pub accepted: u64,
    /// Verworfene Meldungen nach Grund.
    pub rejected: std::collections::BTreeMap<String, u64>,
    /// Aus Beitraegen dieses Accounts entstandene (oder mitgetragene) Decisions.
    pub decisions: u64,
    /// Zeitpunkt der letzten angenommenen Meldung.
    pub last_accepted_at: Option<Millis>,
}

/// Letzte Meldung eines Accounts zu einem Zaehl-Schluessel.
#[derive(Debug, Clone)]
pub(crate) struct Report {
    pub at: Millis,
    /// Wirksames Gewicht (Trust, in der Karenzzeit das Minimalgewicht).
    pub weight: f64,
    /// Schluessel noch in der Karenzzeit.
    pub graced: bool,
    /// Subnetz der Verbindungs-IP (/24 bzw. /48).
    pub subnet: IpNet,
    pub scenarios: BTreeSet<String>,
}

/// Beitragstabelle (Ziel -> Account -> letzte Meldung) samt Accounts, deren Stimmen nicht
/// mehr zaehlen duerfen (gesperrt, entfernt, ohne gueltigen Schluessel). Beides liegt unter
/// demselben Lock: wer eine Stimme einlegt, prueft die Sperre unter dem Lock, unter dem
/// er sie einlegt.
#[derive(Debug, Default)]
pub(crate) struct Contrib {
    pub targets: HashMap<IpNet, HashMap<String, Report>>,
    barred: HashSet<String>,
}

impl Contrib {
    /// Zaehlen die Stimmen des Accounts nicht (mehr)?
    pub(crate) fn is_barred(&self, account: &str) -> bool {
        self.barred.contains(account)
    }
}

/// Entfernt abgelaufene Beitraege und leere Ziele; liefert die Zahl entfernter Beitraege.
pub(crate) fn sweep_targets(
    targets: &mut HashMap<IpNet, HashMap<String, Report>>,
    now: Millis,
    window_ms: Millis,
) -> usize {
    let mut removed = 0;
    for m in targets.values_mut() {
        let before = m.len();
        m.retain(|_, r| now.saturating_sub(r.at) < window_ms);
        removed += before - m.len();
    }
    targets.retain(|_, m| !m.is_empty());
    removed
}

/// Laufzeitzustand des Access-Masters (Teil von `MasterState`).
pub struct AccessRuntime {
    /// Konfiguration `[access]`.
    pub cfg: AccessConfig,
    /// Oeffentlicher Endpunkt des Enrollment-Listeners (kommt ins Token).
    pub endpoint: String,
    rate: KeyedLimiter,
    seen: Mutex<HashMap<String, SeenSignals>>,
    new_targets: Mutex<HashMap<String, VecDeque<Millis>>>,
    /// Adresse der laufenden Session je Peer (mit der Session-Kennung, die sie gesetzt hat).
    addrs: Mutex<HashMap<String, (u64, IpAddr)>>,
    contrib: Mutex<Contrib>,
    stats: Mutex<HashMap<String, AccountStats>>,
    /// Peer-IDs kleiner Master, die den Downstream abbestellt haben (`receive_mode = none`),
    /// mit der Session-Kennung, die den Wunsch gemeldet hat.
    no_downstream: Mutex<HashMap<String, u64>>,
    /// Zeitpunkt des letzten Aufraeumens der Beitragstabelle (Drosselung an der Grenze).
    last_sweep: AtomicI64,
    /// Schliesst parallele Beitritte am kleinen Master aus.
    join_lock: tokio::sync::Mutex<()>,
    /// Serialisiert Statuswechsel (Sperren, Freigeben, Entfernen, Selbstloeschung): Status
    /// pruefen und schreiben geschieht unter diesem Lock, damit kein Wechsel dazwischen liegt.
    status_lock: tokio::sync::Mutex<()>,
    /// Kanonisierungsregeln der Login-Identitaet (`[access.portal] dot_insensitive_domains`, `plus_insensitive`).
    pub rules: CanonRules,
    /// Schluessel fuer Identitaets-Hash und versiegelte Kontaktadressen (beim ersten
    /// Zugriff aus dem Keystore geladen bzw. erzeugt).
    keys: tokio::sync::OnceCell<AccessKeys>,
    /// Warteschlange fuer Benachrichtigungs-Mails (gesetzt, wenn das Portal laeuft).
    mail: std::sync::OnceLock<portal::mail::MailQueue>,
    /// Sessions des Portals (gesetzt, wenn das Portal laeuft): Admin-Aktionen beenden sie.
    portal_sessions: std::sync::OnceLock<std::sync::Arc<portal::Sessions>>,
}

/// Schluessel des Access-Masters, abgeleitet aus dem Schluesselspeicher (nie geloggt).
pub struct AccessKeys {
    /// Geheimer Schluessel des Identitaets-Hashes.
    pub identity: IdentityKey,
    /// Eigener Schluessel fuer den Hash von Aussteller + Subject eines OIDC-Kontos (eigener
    /// Ableitungskontext, nicht der E-Mail-Schluessel).
    pub oidc: IdentityKey,
    /// Eigener Teilschluessel fuer verschluesselte Kontaktadressen und Anmelde-Links.
    pub seal: crate::users::UserKey,
}

impl std::fmt::Debug for AccessKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessKeys(..)")
    }
}

impl std::fmt::Debug for AccessRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessRuntime").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl AccessRuntime {
    /// Neuer Zustand aus der Konfiguration.
    pub fn new(master: &MasterConfig) -> Result<Self, MasterError> {
        let cfg = &master.access;
        let per_minute = NonZeroU32::new(cfg.account_decisions_per_minute)
            .ok_or_else(|| MasterError::Invalid("access rate limit is 0".into()))?;
        let burst = NonZeroU32::new(cfg.account_decision_burst)
            .ok_or_else(|| MasterError::Invalid("access burst limit is 0".into()))?;
        Ok(Self {
            cfg: cfg.clone(),
            endpoint: master.enroll_public_endpoint.clone(),
            rate: RateLimiter::keyed(Quota::per_minute(per_minute).allow_burst(burst)),
            seen: Mutex::new(HashMap::new()),
            new_targets: Mutex::new(HashMap::new()),
            addrs: Mutex::new(HashMap::new()),
            contrib: Mutex::new(Contrib::default()),
            stats: Mutex::new(HashMap::new()),
            no_downstream: Mutex::new(HashMap::new()),
            last_sweep: AtomicI64::new(0),
            join_lock: tokio::sync::Mutex::new(()),
            status_lock: tokio::sync::Mutex::new(()),
            rules: CanonRules::new(
                &cfg.portal.dot_insensitive_domains,
                cfg.portal.plus_insensitive,
            ),
            keys: tokio::sync::OnceCell::new(),
            mail: std::sync::OnceLock::new(),
            portal_sessions: std::sync::OnceLock::new(),
        })
    }

    /// Schluessel des Access-Masters; beim ersten Zugriff aus dem Keystore geladen, sonst
    /// dort erzeugt.
    pub async fn keys(
        &self,
        keystore: &(impl crate::keystore::KeyStore + ?Sized),
    ) -> Result<&AccessKeys, MasterError> {
        self.keys
            .get_or_try_init(|| async {
                let user = crate::users::UserKey::load_or_create(keystore).await?;
                Ok(AccessKeys {
                    identity: IdentityKey::from_bytes(
                        user.derive("swarmblock access identity-hmac v1"),
                    ),
                    oidc: IdentityKey::from_bytes(
                        user.derive("swarmblock access oidc-identity-hmac v1"),
                    ),
                    // Eigener Teilschluessel und eigener AAD-Praefix: Portal-Daten und
                    // TOTP-Geheimnisse teilen weder Schluessel noch Kontext.
                    seal: user.derived(SEAL_CONTEXT, SEAL_AAD_PREFIX),
                })
            })
            .await
    }

    /// Registriert die Mail-Warteschlange (einmalig; spaetere Aufrufe bleiben wirkungslos).
    pub(crate) fn set_mail(&self, q: portal::mail::MailQueue) {
        let _ = self.mail.set(q);
    }

    /// Registriert die Portal-Sessions (einmalig; spaetere Aufrufe bleiben wirkungslos).
    pub(crate) fn set_portal_sessions(&self, s: std::sync::Arc<portal::Sessions>) {
        let _ = self.portal_sessions.set(s);
    }

    /// Beendet alle Portal-Sessions des Accounts (Sperre, Entfernung, Widerruf durch einen
    /// Admin). Ohne laufendes Portal ohne Wirkung.
    pub(crate) fn end_portal_sessions(&self, account_id: &str) {
        if let Some(s) = self.portal_sessions.get() {
            s.delete_account(account_id);
        }
    }

    pub(crate) fn mail(&self) -> Option<&portal::mail::MailQueue> {
        self.mail.get()
    }

    pub(crate) fn rate_ok(&self, account: &str) -> bool {
        if self.rate.len() > MAX_TRACKED / 10 {
            self.rate.retain_recent();
            self.rate.shrink_to_fit();
        }
        self.rate.check_key(&account.to_owned()).is_ok()
    }

    /// Merkt die `decision_id`; `false`, wenn der Account sie schon gemeldet hat.
    pub(crate) fn first_sight(
        &self,
        account: &str,
        id: [u8; 16],
        now: Millis,
        window_ms: Millis,
        capacity: usize,
    ) -> bool {
        let mut map = lock(&self.seen);
        if map.len() >= MAX_TRACKED && !map.contains_key(account) {
            return true;
        }
        map.entry(account.to_owned())
            .or_default()
            .insert(id, now, window_ms, capacity)
    }

    /// Quellen-Limit: hoechstens `max` neue Ziele je Account und Stunde.
    pub(crate) fn new_target_allowed(&self, account: &str, now: Millis) -> bool {
        const HOUR: Millis = 3_600_000;
        let mut map = lock(&self.new_targets);
        if map.len() >= MAX_TRACKED && !map.contains_key(account) {
            return false;
        }
        let q = map.entry(account.to_owned()).or_default();
        while q.front().is_some_and(|at| now.saturating_sub(*at) >= HOUR) {
            q.pop_front();
        }
        if q.len() >= usize::try_from(self.cfg.account_new_targets_per_hour).unwrap_or(usize::MAX) {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Merkt den Abonnement-Wunsch der Session `session` des kleinen Masters.
    pub(crate) fn set_downstream(&self, peer_id: &str, session: u64, wanted: bool) {
        let mut map = lock(&self.no_downstream);
        if wanted {
            map.remove(peer_id);
        } else if map.len() < MAX_TRACKED || map.contains_key(peer_id) {
            map.insert(peer_id.to_owned(), session);
        }
    }

    /// Vergisst den Wunsch, aber nur den der Session `session`: eine neuere Session
    /// desselben Peers behaelt ihren.
    pub(crate) fn forget_downstream(&self, peer_id: &str, session: u64) {
        let mut map = lock(&self.no_downstream);
        if map.get(peer_id) == Some(&session) {
            map.remove(peer_id);
        }
    }

    /// Hat der kleine Master den Downstream abbestellt?
    pub(crate) fn downstream_declined(&self, peer_id: &str) -> bool {
        lock(&self.no_downstream).contains_key(peer_id)
    }

    pub(crate) fn set_addr(&self, peer_id: &str, session: u64, ip: IpAddr) {
        let mut map = lock(&self.addrs);
        if map.len() < MAX_TRACKED || map.contains_key(peer_id) {
            map.insert(peer_id.to_owned(), (session, ip));
        }
    }

    /// Vergisst die Adresse, aber nur die der Session `session`.
    pub(crate) fn forget_addr(&self, peer_id: &str, session: u64) {
        let mut map = lock(&self.addrs);
        if map.get(peer_id).is_some_and(|(s, _)| *s == session) {
            map.remove(peer_id);
        }
    }

    pub(crate) fn addr_of(&self, peer_id: &str) -> Option<IpAddr> {
        lock(&self.addrs).get(peer_id).map(|(_, ip)| *ip)
    }

    pub(crate) fn contrib(&self) -> MutexGuard<'_, Contrib> {
        lock(&self.contrib)
    }

    /// Nimmt alle Beitraege eines Accounts aus der Quorum-Berechnung und sperrt seine
    /// Stimmen, bis [`Self::unbar_account`] sie freigibt (auch laufende Meldungen, die
    /// ihre Stimme noch einlegen wollen, scheitern dann unter demselben Lock).
    pub(crate) fn bar_account(&self, account: &str) {
        let mut c = lock(&self.contrib);
        for m in c.targets.values_mut() {
            m.remove(account);
        }
        c.targets.retain(|_, m| !m.is_empty());
        if c.barred.len() < MAX_TRACKED || c.barred.contains(account) {
            c.barred.insert(account.to_owned());
        }
    }

    /// Gibt die Stimmen eines Accounts wieder frei (Freigabe, neuer Schluessel).
    pub(crate) fn unbar_account(&self, account: &str) {
        lock(&self.contrib).barred.remove(account);
    }

    /// Zaehlen die Stimmen des Accounts nicht (mehr)?
    pub(crate) fn is_barred(&self, account: &str) -> bool {
        lock(&self.contrib).is_barred(account)
    }

    /// Zahl der Ziele in der Beitragstabelle (Anzeige und Tests).
    #[must_use]
    pub fn tracked_targets(&self) -> usize {
        lock(&self.contrib).targets.len()
    }

    /// Entfernt abgelaufene Beitraege und leere Ziele (periodischer Wartungslauf).
    pub(crate) fn sweep(&self, now: Millis, window_ms: Millis) -> usize {
        self.last_sweep.store(now, Ordering::Relaxed);
        sweep_targets(&mut lock(&self.contrib).targets, now, window_ms)
    }

    /// Raeumt auf Anforderung (Grenze der Ziele erreicht) hoechstens alle
    /// [`SWEEP_MIN_INTERVAL_MS`] auf; `None`, wenn gedrosselt.
    pub(crate) fn sweep_throttled(
        &self,
        targets: &mut HashMap<IpNet, HashMap<String, Report>>,
        now: Millis,
        window_ms: Millis,
    ) -> Option<usize> {
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now.saturating_sub(last) < SWEEP_MIN_INTERVAL_MS
            || self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        Some(sweep_targets(targets, now, window_ms))
    }

    /// Schliesst parallele Beitritte aus; `None`, wenn schon einer laeuft.
    pub(crate) fn try_join_lock(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.join_lock.try_lock().ok()
    }

    /// Lock fuer Statuswechsel eines Accounts (siehe `status_lock`).
    pub(crate) async fn lock_status(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.status_lock.lock().await
    }

    pub(crate) fn count(&self, account: &str, f: impl FnOnce(&mut AccountStats)) {
        let mut map = lock(&self.stats);
        if map.len() >= MAX_TRACKED && !map.contains_key(account) {
            return;
        }
        f(map.entry(account.to_owned()).or_default());
    }

    /// Zaehler eines Accounts.
    #[must_use]
    pub fn stats(&self, account: &str) -> AccountStats {
        lock(&self.stats).get(account).cloned().unwrap_or_default()
    }
}

/// Peer-ID der Zeile in `peers` zu einem registrierten Schluessel.
#[must_use]
pub fn small_peer_id(key_id: &[u8; 32]) -> String {
    format!("ss-{}", &crate::util::hex(key_id)[..24])
}

/// Subnetz (/24 bzw. /48) einer Verbindungs-IP.
#[must_use]
pub(crate) fn subnet_of(addr: IpAddr) -> IpNet {
    use ipnet::{Ipv4Net, Ipv6Net};
    match swarmblock_core::net::normalize_ip(addr) {
        IpAddr::V4(v4) => Ipv4Net::new(v4, 24)
            .map_or_else(|_| IpNet::V4(Ipv4Net::from(v4)), |n| IpNet::V4(n.trunc())),
        IpAddr::V6(v6) => Ipv6Net::new(v6, 48)
            .map_or_else(|_| IpNet::V6(Ipv6Net::from(v6)), |n| IpNet::V6(n.trunc())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> AccessRuntime {
        let cfg = MasterConfig::for_tests("acc-unit", std::env::temp_dir().join("swb-mod-unit"));
        AccessRuntime::new(&cfg).unwrap()
    }

    #[test]
    fn an_old_session_only_forgets_what_it_set() {
        let rt = runtime();
        let (old_ip, new_ip): (IpAddr, IpAddr) = (
            "203.0.113.5".parse().unwrap(),
            "198.51.100.9".parse().unwrap(),
        );
        // Reconnect: die neue Session (2) ist registriert, bevor die alte (1) endet.
        rt.set_addr("ss-1", 1, old_ip);
        rt.set_downstream("ss-1", 1, false);
        rt.set_addr("ss-1", 2, new_ip);
        rt.set_downstream("ss-1", 2, false);
        rt.forget_addr("ss-1", 1);
        rt.forget_downstream("ss-1", 1);
        assert_eq!(rt.addr_of("ss-1"), Some(new_ip), "the new address stays");
        assert!(rt.downstream_declined("ss-1"), "receive_mode none stays");
        // Die neue Session raeumt ihr Eigenes ab.
        rt.forget_addr("ss-1", 2);
        rt.forget_downstream("ss-1", 2);
        assert_eq!(rt.addr_of("ss-1"), None);
        assert!(!rt.downstream_declined("ss-1"));
    }

    #[test]
    fn the_sweep_removes_expired_reports_and_empty_targets() {
        let rt = runtime();
        let report = |at: Millis| Report {
            at,
            weight: 0.5,
            graced: false,
            subnet: "192.0.2.0/24".parse().unwrap(),
            scenarios: BTreeSet::new(),
        };
        {
            let mut c = rt.contrib();
            c.targets
                .entry("192.0.2.1/32".parse().unwrap())
                .or_default()
                .insert("a".into(), report(1_000));
            let both = c
                .targets
                .entry("192.0.2.2/32".parse().unwrap())
                .or_default();
            both.insert("a".into(), report(1_000));
            both.insert("b".into(), report(9_500));
        }
        assert_eq!(rt.sweep(10_000, 1_000), 2);
        let c = rt.contrib();
        assert_eq!(c.targets.len(), 1, "the empty target is gone");
        let left = c.targets.values().next().unwrap();
        assert!(left.contains_key("b") && !left.contains_key("a"));
    }

    #[test]
    fn small_peer_ids_are_valid_ids() {
        let id = small_peer_id(&[0xab; 32]);
        assert!(crate::store::validate_id(&id).is_ok());
        assert_eq!(id, format!("ss-{}", "ab".repeat(12)));
    }

    #[test]
    fn subnets_are_24_and_48() {
        let v4 = subnet_of("203.0.113.77".parse().unwrap());
        assert_eq!(v4.to_string(), "203.0.113.0/24");
        let v6 = subnet_of("2001:db8:1:2::9".parse().unwrap());
        assert_eq!(v6.to_string(), "2001:db8:1::/48");
    }
}
