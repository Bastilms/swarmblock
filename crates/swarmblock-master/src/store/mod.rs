//! Persistenzschicht des Masters: Traits und gemeinsame Typen.
//! Die Small-Implementierung (SQLite) liegt in [`sqlite`].

use async_trait::async_trait;
use swarmblock_proto::v1::{DecisionBody, IpPrefix};

mod sqlite;

pub use sqlite::{SqliteOptions, SqliteStore};

/// Unix-Millisekunden.
pub type Millis = i64;

/// Maximale Laenge von IDs (wie in `swarmblock_core::pki`).
pub const MAX_ID_LEN: usize = 64;

/// Fehler der Persistenzschicht.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Datenbankfehler.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Migrationsfehler.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// Dateisystemfehler beim Oeffnen der Datenbank.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Eingabe ungueltig (Validierung).
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// Datensatz nicht gefunden.
    #[error("not found")]
    NotFound,
    /// Datensatz existiert bereits.
    #[error("already exists")]
    AlreadyExists,
    /// Die Aktion wuerde den letzten aktiven Benutzer mit `admin@master` entfernen.
    #[error("operation would remove the last active master admin")]
    LastAdmin,
    /// Token unbekannt, abgelaufen, bereits benutzt, widerrufen oder falsche Zone.
    #[error("token invalid")]
    TokenInvalid,
    /// Gespeicherte Daten nicht dekodierbar.
    #[error("stored data corrupt: {0}")]
    Corrupt(&'static str),
    /// Eine konfigurierte Obergrenze ist erreicht (z. B. offene Tokens, Schluessel).
    #[error("limit reached: {0}")]
    LimitReached(&'static str),
    /// Die Login-Identitaet steht auf der Sperrliste und die Anlage ist nicht freigegeben.
    #[error("login identity is banned")]
    Banned,
}

/// Ergebnis der Persistenzschicht.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Prueft eine ID gegen `[a-z0-9-]{1,64}`.
pub fn validate_id(id: &str) -> Result<()> {
    let ok = (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(StoreError::InvalidInput("id must match [a-z0-9-]{1,64}"))
    }
}

/// Art eines Teilnehmers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    /// Client-Daemon.
    Client,
    /// Remote-Bouncer.
    Bouncer,
}

/// Freigabestatus eines Teilnehmers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientStatus {
    /// Nach Enrollment, noch nicht freigegeben.
    Pending,
    /// Freigegeben.
    Active,
    /// Gesperrt.
    Suspended,
}

/// Ergebnis von [`TokenStore::redeem_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedToken {
    /// Zone, an die das Token gebunden ist.
    pub zone_id: String,
    /// Art des Teilnehmers.
    pub kind: ClientKind,
}

/// Zone.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneRecord {
    /// Zone-ID.
    pub zone_id: String,
    /// Policy als JSON-Text.
    pub policy_json: String,
    /// Dry-Run der Zone.
    pub dry_run: bool,
    /// Ablauf des Dry-Runs.
    pub dry_run_until: Option<Millis>,
    /// Erstellzeitpunkt.
    pub created_at: Millis,
    /// Aktuelle (letzte vergebene) Decision-Version.
    pub version: u64,
}

/// Neuer Teilnehmer (Status wird immer `pending`).
#[derive(Debug, Clone)]
pub struct NewClient {
    /// Zone.
    pub zone_id: String,
    /// Client-/Bouncer-ID.
    pub client_id: String,
    /// Art.
    pub kind: ClientKind,
    /// Serialisierter hybrider Public Key (`HybridPublicKey::to_bytes`).
    pub hybrid_public_key: Vec<u8>,
    /// Seriennummer des ausgestellten Zertifikats.
    pub cert_serial: Option<Vec<u8>>,
    /// Enrollment-Zeitpunkt.
    pub enrolled_at: Millis,
}

/// Gespeicherter Teilnehmer.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientRecord {
    /// Zone.
    pub zone_id: String,
    /// Client-/Bouncer-ID.
    pub client_id: String,
    /// Art.
    pub kind: ClientKind,
    /// Serialisierter hybrider Public Key.
    pub hybrid_public_key: Vec<u8>,
    /// `KeyId` des Public Keys (32 Byte).
    pub key_id: [u8; 32],
    /// Zertifikats-Seriennummer.
    pub cert_serial: Option<Vec<u8>>,
    /// Seriennummer des Zertifikats vor der letzten Erneuerung; bleibt bis zu dessen
    /// Ablauf als Uebergang gueltig.
    pub prev_cert_serial: Option<Vec<u8>>,
    /// Zeitpunkt der letzten Zertifikatserneuerung.
    pub cert_renewed_at: Option<Millis>,
    /// Status.
    pub status: ClientStatus,
    /// Trust-Wert.
    pub trust: f64,
    /// Dry-Run des Clients.
    pub dry_run: bool,
    /// Ablauf des Client-Dry-Runs.
    pub dry_run_until: Option<Millis>,
    /// Enrollment-Zeitpunkt.
    pub enrolled_at: Millis,
    /// Zuletzt gesehen.
    pub last_seen: Option<Millis>,
    /// Zuletzt gesehene Remote-Adresse (nur IP, normalisiert).
    pub last_addr: Option<String>,
}

/// Ergebnis von [`ClientStore::renew_client_cert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertRenewal {
    /// Seriennummer ausgetauscht.
    Renewed,
    /// Die letzte Erneuerung liegt noch keine Mindestzeit zurueck.
    RateLimited,
    /// Status oder aktuelle Seriennummer passen nicht (parallele Aenderung).
    Conflict,
}

/// Art eines Eintrags der Sperrliste.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationKind {
    /// Zertifikats-Seriennummer.
    CertSerial,
    /// `KeyId` eines hybriden Public Keys.
    KeyId,
    /// BLAKE3-Hash eines Tokens.
    TokenHash,
}

/// Eintrag der Sperrliste.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// Art.
    pub kind: RevocationKind,
    /// Wert (Seriennummer, Key-ID oder Token-Hash).
    pub value: Vec<u8>,
    /// Grund.
    pub reason: String,
    /// Zeitpunkt.
    pub revoked_at: Millis,
}

/// Eine Aenderung im Decision-Log.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// Decision neu oder geaendert (mit vergebener `version`).
    Upsert(DecisionBody),
    /// Decision entfernt oder abgelaufen.
    Remove {
        /// Decision-ID (16 Byte).
        decision_id: Vec<u8>,
        /// Version, mit der die Entfernung vergeben wurde.
        version: u64,
    },
}

impl Change {
    /// Version der Aenderung.
    #[must_use]
    pub fn version(&self) -> u64 {
        match self {
            Self::Upsert(d) => d.version,
            Self::Remove { version, .. } => *version,
        }
    }
}

/// Delta ab einem Cursor (je Decision nur die letzte Aenderung, nach Version sortiert).
#[derive(Debug, Clone, PartialEq)]
pub struct Changes {
    /// Zone.
    pub zone_id: String,
    /// Angefragter Cursor.
    pub from_version: u64,
    /// Aktuelle Zonenversion (neuer Cursor).
    pub to_version: u64,
    /// Aenderungen mit `version > from_version`.
    pub entries: Vec<Change>,
}

/// Ergebnis von [`DecisionStore::changes_since`].
#[derive(Debug, Clone, PartialEq)]
pub enum ChangesResult {
    /// Delta verfuegbar.
    Changes(Changes),
    /// Cursor zu alt (Log kompaktiert) oder ungueltig: Snapshot holen.
    NeedSnapshot,
}

/// Konsistenter Stand einer Zone.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    /// Zone.
    pub zone_id: String,
    /// Zonenversion zum Zeitpunkt des Snapshots (Cursor).
    pub version: u64,
    /// Aktive Decisions.
    pub decisions: Vec<DecisionBody>,
}

/// Durch [`DecisionStore::expire`] entfernte Decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    /// Zone.
    pub zone_id: String,
    /// Decision-ID.
    pub decision_id: Vec<u8>,
    /// Vergebene Version der Entfernung.
    pub version: u64,
}

/// Strike-Zustand fuer den Backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strike {
    /// Stufe (0..=255).
    pub strike: u8,
    /// Ablauf der letzten Decision.
    pub last_expires_at: Millis,
}

/// Audit-Ereignis (zum Anhaengen).
#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    /// Zeitpunkt.
    pub at: Millis,
    /// Handelnder (Admin, Token-ID, `system`).
    pub actor: String,
    /// Aktion.
    pub action: String,
    /// Betroffenes Objekt.
    pub target: Option<String>,
    /// Details.
    pub details: serde_json::Value,
}

/// Gespeichertes Audit-Ereignis.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    /// Laufende ID.
    pub id: i64,
    /// Zeitpunkt.
    pub at: Millis,
    /// Handelnder.
    pub actor: String,
    /// Aktion.
    pub action: String,
    /// Betroffenes Objekt.
    pub target: Option<String>,
    /// Details.
    pub details: serde_json::Value,
}

/// Zonenverwaltung.
#[async_trait]
pub trait ZoneStore: Send + Sync {
    /// Legt eine Zone an (Version 0). `AlreadyExists`, falls vorhanden.
    async fn create_zone(&self, zone_id: &str, policy_json: &str, now: Millis) -> Result<()>;
    /// Liest eine Zone.
    async fn get_zone(&self, zone_id: &str) -> Result<Option<ZoneRecord>>;
    /// Alle Zonen.
    async fn list_zones(&self) -> Result<Vec<ZoneRecord>>;
    /// Setzt den Dry-Run der Zone.
    async fn set_zone_dry_run(
        &self,
        zone_id: &str,
        dry_run: bool,
        until: Option<Millis>,
    ) -> Result<()>;
    /// Ersetzt die Policy (JSON-Text) einer Zone. `NotFound`, falls unbekannt.
    async fn set_zone_policy(&self, zone_id: &str, policy_json: &str) -> Result<()>;
}

/// Client-/Bouncer-Verwaltung.
#[async_trait]
pub trait ClientStore: Send + Sync {
    /// Legt einen Teilnehmer mit Status `pending` an; die Key-ID wird aus dem
    /// Public Key abgeleitet. `AlreadyExists` bei doppelter ID oder doppeltem Key.
    async fn add_client(&self, new: &NewClient) -> Result<ClientRecord>;
    /// Liest einen Teilnehmer.
    async fn get_client(&self, zone_id: &str, client_id: &str) -> Result<Option<ClientRecord>>;
    /// Liest einen Teilnehmer ueber seine Key-ID.
    async fn get_client_by_key_id(&self, key_id: &[u8; 32]) -> Result<Option<ClientRecord>>;
    /// Alle Teilnehmer einer Zone.
    async fn list_clients(&self, zone_id: &str) -> Result<Vec<ClientRecord>>;
    /// Setzt den Status. `NotFound`, falls unbekannt.
    async fn set_client_status(
        &self,
        zone_id: &str,
        client_id: &str,
        status: ClientStatus,
    ) -> Result<()>;
    /// Setzt den Dry-Run des Teilnehmers.
    async fn set_client_dry_run(
        &self,
        zone_id: &str,
        client_id: &str,
        dry_run: bool,
        until: Option<Millis>,
    ) -> Result<()>;
    /// Setzt die Zertifikats-Seriennummer.
    async fn set_client_cert_serial(
        &self,
        zone_id: &str,
        client_id: &str,
        serial: &[u8],
    ) -> Result<()>;
    /// Erneuert die Zertifikats-Seriennummer atomar: `cert_serial` wird `new_serial`,
    /// die bisherige wird `prev_cert_serial`. Nur wenn der Teilnehmer `active` ist,
    /// seine aktuelle Seriennummer `expected_serial` ist und die letzte Erneuerung
    /// mindestens `min_interval_ms` zurueckliegt. `NotFound`, falls unbekannt.
    async fn renew_client_cert(
        &self,
        zone_id: &str,
        client_id: &str,
        expected_serial: &[u8],
        new_serial: &[u8],
        now: Millis,
        min_interval_ms: Millis,
    ) -> Result<CertRenewal>;
    /// Loescht `prev_cert_serial`, sofern die aktuelle Seriennummer `current_serial` ist
    /// (der Teilnehmer hat sich mit dem neuen Zertifikat verbunden). Liefert `true`,
    /// wenn ein Wert geloescht wurde.
    async fn clear_prev_cert_serial(
        &self,
        zone_id: &str,
        client_id: &str,
        current_serial: &[u8],
    ) -> Result<bool>;
    /// Setzt den Trust-Wert (muss endlich und >= 0 sein).
    async fn set_client_trust(&self, zone_id: &str, client_id: &str, trust: f64) -> Result<()>;
    /// Speichert die zuletzt gesehene Remote-Adresse (IP-Text).
    async fn set_client_last_addr(&self, zone_id: &str, client_id: &str, addr: &str) -> Result<()>;
    /// Aktualisiert `last_seen`.
    async fn touch_client(&self, zone_id: &str, client_id: &str, now: Millis) -> Result<()>;
    /// Entfernt einen Teilnehmer (Sperrlisteneintrag setzt der Aufrufer).
    async fn remove_client(&self, zone_id: &str, client_id: &str) -> Result<()>;
}

/// Enrollment-Tokens.
#[async_trait]
pub trait TokenStore: Send + Sync {
    /// Legt ein Token an (nur der BLAKE3-Hash wird gespeichert).
    async fn create_token(
        &self,
        token_hash: &[u8; 32],
        zone_id: &str,
        kind: ClientKind,
        expires_at: Millis,
        created_by: &str,
    ) -> Result<()>;
    /// Loest ein Token atomar und genau einmal ein; liefert Zone und Art aus
    /// dem gespeicherten Token-Datensatz (nie aus dem Request).
    /// `TokenInvalid` bei unbekannt, abgelaufen, benutzt oder widerrufen.
    async fn redeem_token(&self, token_hash: &[u8; 32], now: Millis) -> Result<RedeemedToken>;
    /// Loescht Tokens, die vor `before` abgelaufen sind. Liefert die Anzahl.
    async fn prune_tokens(&self, before: Millis) -> Result<u64>;
}

/// Sperrliste.
#[async_trait]
pub trait RevocationStore: Send + Sync {
    /// Traegt einen Wert ein (idempotent).
    async fn revoke(
        &self,
        kind: RevocationKind,
        value: &[u8],
        reason: &str,
        now: Millis,
    ) -> Result<()>;
    /// Ist der Wert gesperrt?
    async fn is_revoked(&self, kind: RevocationKind, value: &[u8]) -> Result<bool>;
    /// Alle Eintraege.
    async fn list_revocations(&self) -> Result<Vec<Revocation>>;
}

/// Decisions (Trait `DecisionStore`, 4.1).
#[async_trait]
pub trait DecisionStore: Send + Sync {
    /// Speichert eine Decision (neu oder Ersatz bei gleicher `decision_id`) und
    /// vergibt atomar die naechste Version der Zone. `zone_id` und `version`
    /// der Rueckgabe sind gesetzt.
    async fn put_decision(&self, zone_id: &str, body: DecisionBody) -> Result<DecisionBody>;
    /// Entfernt eine aktive Decision; liefert die vergebene Version oder `None`.
    async fn remove_decision(
        &self,
        zone_id: &str,
        decision_id: &[u8],
        now: Millis,
    ) -> Result<Option<u64>>;
    /// Aktive (nicht entfernte, nicht abgelaufene) Decisions.
    async fn active_decisions(&self, zone_id: &str, now: Millis) -> Result<Vec<DecisionBody>>;
    /// Aktive Decisions, die das Netz `net` ueberlappen (gleich, enthaltend oder
    /// enthalten), sowie alle aktiven Allow-Decisions der Zone. Es werden nur die
    /// in Frage kommenden Zeilen dekodiert (kein Vollscan der Bodies).
    async fn active_decisions_overlapping(
        &self,
        zone_id: &str,
        now: Millis,
        net: &ipnet::IpNet,
    ) -> Result<Vec<DecisionBody>>;
    /// Assigns the next version of the zone without a decision row and without a log entry.
    /// Used for every effective allowlist change, so receivers see the new state at a higher
    /// version (the same version is never reused for different content).
    async fn bump_version(&self, zone_id: &str) -> Result<u64>;
    /// Konsistenter Snapshot (Version + aktive Decisions).
    async fn snapshot(&self, zone_id: &str, now: Millis) -> Result<Snapshot>;
    /// Delta ab Cursor; zu alte oder ungueltige Cursor liefern `NeedSnapshot`.
    async fn changes_since(&self, zone_id: &str, from_version: u64) -> Result<ChangesResult>;
    /// Entfernt abgelaufene Decisions (mit Log-Eintrag je Zone).
    async fn expire(&self, now: Millis) -> Result<Vec<Expired>>;
    /// Kompaktiert das Log aller Zonen gemaess Aufbewahrung; liefert geloeschte Log-Eintraege.
    async fn compact_log(&self) -> Result<u64>;
}

/// Strikes fuer den Backoff.
#[async_trait]
pub trait StrikeStore: Send + Sync {
    /// Liest den Strike eines Ziels.
    async fn get_strike(&self, target: &IpPrefix) -> Result<Option<Strike>>;
    /// Setzt den Strike eines Ziels.
    async fn set_strike(&self, target: &IpPrefix, strike: Strike) -> Result<()>;
    /// Loescht Strikes, deren `last_expires_at` vor `before` liegt.
    async fn prune_strikes(&self, before: Millis) -> Result<u64>;
}

/// Replay-Schutz fuer Signal-Batches.
#[async_trait]
pub trait ReplayStore: Send + Sync {
    /// Nur lesend: wurde der Batch schon gesehen?
    async fn has_seen_batch(&self, client_id: &str, batch_id: &[u8]) -> Result<bool>;
    /// Merkt den Batch (nach erfolgreicher Signaturpruefung); `true`, wenn neu.
    async fn record_batch(&self, client_id: &str, batch_id: &[u8], now: Millis) -> Result<bool>;
    /// Entfernt die Markierung eines Batches wieder (nach einem internen Fehler in der
    /// Verarbeitung, damit eine Wiederholung nicht als Replay abgewiesen wird); `true`,
    /// wenn ein Eintrag entfernt wurde.
    async fn forget_batch(&self, client_id: &str, batch_id: &[u8]) -> Result<bool>;
    /// Loescht Eintraege mit `seen_at < before`.
    async fn prune_seen_batches(&self, before: Millis) -> Result<u64>;
}

/// Serverseitige Filter fuer das Audit-Log (alle gesetzten Filter gelten zugleich).
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Genau diese Aktion.
    pub action: Option<String>,
    /// Genau dieser Handelnde.
    pub actor: Option<String>,
    /// Zone: Ziel ist die Zone selbst oder liegt unter `<zone>/...`.
    pub zone: Option<String>,
    /// Nur Ereignisse mit `at >= since`.
    pub since: Option<Millis>,
    /// Nur Ereignisse mit `at <= until`.
    pub until: Option<Millis>,
}

/// Append-only Audit-Log.
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Haengt ein Ereignis an; liefert die ID.
    async fn append(&self, event: &NewAuditEvent) -> Result<i64>;
    /// Neueste zuerst; `before_id` fuer Paginierung.
    async fn list(&self, limit: u32, before_id: Option<i64>) -> Result<Vec<AuditEvent>> {
        self.list_filtered(&AuditFilter::default(), limit, before_id)
            .await
    }
    /// Wie [`Self::list`], mit serverseitigen Filtern.
    async fn list_filtered(
        &self,
        filter: &AuditFilter,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Vec<AuditEvent>>;
    /// Aufbewahrung: loescht Ereignisse mit `at < before`.
    async fn prune(&self, before: Millis) -> Result<u64>;
}

/// Schluessel/Wert-Zustand des Masters (z. B. `master_id`).
#[async_trait]
pub trait StateStore: Send + Sync {
    /// Liest einen Wert.
    async fn get_state(&self, key: &str) -> Result<Option<String>>;
    /// Setzt einen Wert.
    async fn set_state(&self, key: &str, value: &str) -> Result<()>;
}

/// Rolle eines API-Tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApiRole {
    /// Nur lesen.
    Viewer,
    /// Decisions, Overrides, Client-Freigabe.
    Operator,
    /// Zonen, Konfiguration, Tokens.
    Admin,
}

impl ApiRole {
    /// Textform (`viewer`, `operator`, `admin`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

impl std::str::FromStr for ApiRole {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "viewer" => Ok(Self::Viewer),
            "operator" => Ok(Self::Operator),
            "admin" => Ok(Self::Admin),
            _ => Err(StoreError::InvalidInput(
                "role must be viewer, operator or admin",
            )),
        }
    }
}

/// Geltungsbereich eines API-Tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiScope {
    /// Master-weit.
    Master,
    /// Eine Zone.
    Zone(String),
}

impl ApiScope {
    /// Textform (`master` oder `zone:<id>`).
    #[must_use]
    pub fn to_text(&self) -> String {
        match self {
            Self::Master => "master".to_owned(),
            Self::Zone(z) => format!("zone:{z}"),
        }
    }

    /// Darf der Bereich auf `zone_id` zugreifen?
    #[must_use]
    pub fn covers_zone(&self, zone_id: &str) -> bool {
        match self {
            Self::Master => true,
            Self::Zone(z) => z == zone_id,
        }
    }
}

impl std::str::FromStr for ApiScope {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        if s == "master" {
            return Ok(Self::Master);
        }
        match s.strip_prefix("zone:") {
            Some(z) => {
                validate_id(z)?;
                Ok(Self::Zone(z.to_owned()))
            }
            None => Err(StoreError::InvalidInput(
                "scope must be master or zone:<id>",
            )),
        }
    }
}

/// Neues API-Token (nur der Hash wird gespeichert).
#[derive(Debug, Clone)]
pub struct NewApiToken {
    /// Oeffentliche Token-ID.
    pub token_id: String,
    /// BLAKE3-`derive_key`-Hash des Geheimnisses.
    pub hash: [u8; 32],
    /// Name (Audit-Akteur).
    pub name: String,
    /// Rolle.
    pub role: ApiRole,
    /// Geltungsbereich.
    pub scope: ApiScope,
    /// Ablaufzeitpunkt.
    pub expires_at: Millis,
    /// Erstellzeitpunkt.
    pub created_at: Millis,
}

/// Gespeichertes API-Token.
#[derive(Debug, Clone)]
pub struct ApiTokenRecord {
    /// Token-ID.
    pub token_id: String,
    /// Hash des Geheimnisses.
    pub hash: [u8; 32],
    /// Name.
    pub name: String,
    /// Rolle.
    pub role: ApiRole,
    /// Geltungsbereich.
    pub scope: ApiScope,
    /// Ablaufzeitpunkt.
    pub expires_at: Millis,
    /// Erstellzeitpunkt.
    pub created_at: Millis,
    /// Letzte Verwendung.
    pub last_used_at: Option<Millis>,
    /// Widerruf.
    pub revoked_at: Option<Millis>,
}

/// API-Tokens der Admin-API.
#[async_trait]
pub trait ApiTokenStore: Send + Sync {
    /// Legt ein Token an. `AlreadyExists` bei doppelter ID oder doppeltem aktivem Namen.
    async fn create_api_token(&self, token: &NewApiToken) -> Result<()>;
    /// Liest ein Token.
    async fn get_api_token(&self, token_id: &str) -> Result<Option<ApiTokenRecord>>;
    /// Alle Tokens (neueste zuerst).
    async fn list_api_tokens(&self) -> Result<Vec<ApiTokenRecord>>;
    /// Widerruft ein Token; `false`, wenn unbekannt oder schon widerrufen.
    async fn revoke_api_token(&self, token_id: &str, now: Millis) -> Result<bool>;
    /// Setzt `last_used_at`.
    async fn touch_api_token(&self, token_id: &str, now: Millis) -> Result<()>;
}

/// Neuer Panel-Benutzer.
#[derive(Debug, Clone)]
pub struct NewUser {
    /// Name (`[a-z0-9._-]{1,64}`).
    pub name: String,
    /// Argon2id-Hash des Passworts.
    pub password_hash: String,
    /// Rolle.
    pub role: ApiRole,
    /// Geltungsbereich.
    pub scope: ApiScope,
    /// Verschluesseltes TOTP-Geheimnis.
    pub totp_secret: Vec<u8>,
    /// Erstellzeitpunkt.
    pub created_at: Millis,
}

/// Gespeicherter Panel-Benutzer.
#[derive(Debug, Clone)]
pub struct UserRecord {
    /// Name.
    pub name: String,
    /// Argon2id-Hash des Passworts.
    pub password_hash: String,
    /// Rolle.
    pub role: ApiRole,
    /// Geltungsbereich.
    pub scope: ApiScope,
    /// Verschluesseltes TOTP-Geheimnis.
    pub totp_secret: Vec<u8>,
    /// Zuletzt akzeptierter TOTP-Zeitschritt.
    pub totp_last_step: i64,
    /// Gesperrt.
    pub disabled: bool,
    /// Erstellzeitpunkt.
    pub created_at: Millis,
    /// Letzter erfolgreicher Login.
    pub last_login: Option<Millis>,
}

/// Neue Browser-Session (nur der Hash der Session-ID wird gespeichert).
#[derive(Debug, Clone)]
pub struct NewSession {
    /// BLAKE3-Hash der Session-ID.
    pub session_hash: [u8; 32],
    /// Benutzer.
    pub user_name: String,
    /// CSRF-Token.
    pub csrf_token: String,
    /// Beginn.
    pub created_at: Millis,
    /// Absolutes Ablaufdatum.
    pub expires_at: Millis,
    /// Quell-IP beim Login.
    pub ip: String,
    /// User-Agent beim Login (gekuerzt).
    pub user_agent: String,
}

/// Session samt Rolle und Status des Benutzers.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// BLAKE3-Hash der Session-ID.
    pub session_hash: [u8; 32],
    /// Benutzer.
    pub user_name: String,
    /// CSRF-Token.
    pub csrf_token: String,
    /// Beginn.
    pub created_at: Millis,
    /// Letzte Aktivitaet.
    pub last_seen: Millis,
    /// Absolutes Ablaufdatum.
    pub expires_at: Millis,
    /// Rolle des Benutzers.
    pub role: ApiRole,
    /// Geltungsbereich des Benutzers.
    pub scope: ApiScope,
    /// Benutzer gesperrt.
    pub disabled: bool,
}

/// Panel-Benutzer und Browser-Sessions.
#[async_trait]
pub trait UserStore: Send + Sync {
    /// Legt einen Benutzer an (`AlreadyExists` bei doppeltem Namen).
    async fn create_user(&self, user: &NewUser) -> Result<()>;
    /// Liest einen Benutzer.
    async fn get_user(&self, name: &str) -> Result<Option<UserRecord>>;
    /// Alle Benutzer (nach Name).
    async fn list_users(&self) -> Result<Vec<UserRecord>>;
    /// Loescht einen Benutzer samt Sessions; `false`, wenn unbekannt. Mit `keep_admin`
    /// wird atomar (eine Transaktion) `LastAdmin` geliefert, wenn danach kein aktiver
    /// Benutzer mit Rolle `admin` und Scope `master` uebrig bliebe.
    async fn delete_user(&self, name: &str, keep_admin: bool) -> Result<bool>;
    /// Sperrt/entsperrt einen Benutzer (Sperren beendet alle Sessions); `false`, wenn
    /// unbekannt. `keep_admin` wie bei [`UserStore::delete_user`] (nur beim Sperren).
    async fn set_user_disabled(&self, name: &str, disabled: bool, keep_admin: bool)
        -> Result<bool>;
    /// Ersetzt das TOTP-Geheimnis, setzt den Replay-Zaehler zurueck und beendet alle
    /// Sessions; `false`, wenn unbekannt.
    async fn replace_user_totp(&self, name: &str, secret: &[u8]) -> Result<bool>;
    /// Merkt den TOTP-Zeitschritt, falls er groesser als der zuletzt akzeptierte ist;
    /// `false` bei Replay.
    async fn consume_totp_step(&self, name: &str, step: i64) -> Result<bool>;
    /// Setzt `last_login`.
    async fn record_login(&self, name: &str, now: Millis) -> Result<()>;
    /// Legt eine Session an.
    async fn create_session(&self, session: &NewSession) -> Result<()>;
    /// Liest eine Session samt Benutzerdaten.
    async fn get_session(&self, session_hash: &[u8; 32]) -> Result<Option<SessionRecord>>;
    /// Setzt `last_seen`.
    async fn touch_session(&self, session_hash: &[u8; 32], now: Millis) -> Result<()>;
    /// Beendet eine Session; `false`, wenn unbekannt.
    async fn delete_session(&self, session_hash: &[u8; 32]) -> Result<bool>;
    /// Loescht abgelaufene Sessions (absolut oder `last_seen < idle_before`).
    async fn prune_sessions(&self, now: Millis, idle_before: Millis) -> Result<u64>;
}

/// Per API gepflegte Allowlists (`global` oder `zone:<id>`).
#[async_trait]
pub trait AllowlistStore: Send + Sync {
    /// Eintraege des Geltungsbereichs; `None`, wenn nie per API gesetzt.
    async fn get_allowlist(&self, scope: &str) -> Result<Option<Vec<String>>>;
    /// Ersetzt die Eintraege eines Geltungsbereichs.
    async fn set_allowlist(
        &self,
        scope: &str,
        entries: &[String],
        now: Millis,
        updated_by: &str,
    ) -> Result<()>;
    /// Alle per API gesetzten Listen.
    async fn list_allowlists(&self) -> Result<Vec<(String, Vec<String>)>>;
}

/// Rolle eines Peers (6.4); ausschliesslich aus der lokalen Peer-Tabelle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Gleichberechtigter Peer.
    Peer,
    /// Community-Master oberhalb dieses Masters.
    UpstreamCommunity,
    /// Sub-Master unterhalb dieses (Community-)Masters.
    DownstreamSubmaster,
    /// Access-Master (aus Sicht des kleinen Masters, 2.12).
    Access,
    /// Kleiner Master eines Access-Accounts (aus Sicht des Access-Masters, 2.12).
    SmallSetup,
}

impl PeerRole {
    /// Textform (`peer`, `upstream_community`, `downstream_submaster`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::UpstreamCommunity => "upstream_community",
            Self::DownstreamSubmaster => "downstream_submaster",
            Self::Access => "access",
            Self::SmallSetup => "small_setup",
        }
    }
}

impl std::str::FromStr for PeerRole {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "peer" => Ok(Self::Peer),
            "upstream_community" => Ok(Self::UpstreamCommunity),
            "downstream_submaster" => Ok(Self::DownstreamSubmaster),
            "access" => Ok(Self::Access),
            "small_setup" => Ok(Self::SmallSetup),
            _ => Err(StoreError::InvalidInput(
                "role must be peer, upstream_community, downstream_submaster, access or small_setup",
            )),
        }
    }
}

/// Vertrauensstufe eines Peers (6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustLevel {
    /// Nicht vertraut.
    Untrusted,
    /// Nur beobachtet.
    Observer,
    /// Vertraut.
    Trusted,
    /// Kern.
    Core,
}

impl TrustLevel {
    /// Textform.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Observer => "observer",
            Self::Trusted => "trusted",
            Self::Core => "core",
        }
    }
}

impl std::str::FromStr for TrustLevel {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "untrusted" => Ok(Self::Untrusted),
            "observer" => Ok(Self::Observer),
            "trusted" => Ok(Self::Trusted),
            "core" => Ok(Self::Core),
            _ => Err(StoreError::InvalidInput(
                "trust_level must be untrusted, observer, trusted or core",
            )),
        }
    }
}

/// Empfangsmodus eines Peers (5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveMode {
    /// Anwenden (Eingabe fuer die eigene Bewertung).
    Apply,
    /// Nur speichern/anzeigen.
    Observe,
    /// Nicht abonniert: Eingehendes wird sofort verworfen (Textform `none`).
    Off,
}

impl ReceiveMode {
    /// Textform (`apply`, `observe`, `none`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Observe => "observe",
            Self::Off => "none",
        }
    }
}

impl std::str::FromStr for ReceiveMode {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "apply" => Ok(Self::Apply),
            "observe" => Ok(Self::Observe),
            "none" => Ok(Self::Off),
            _ => Err(StoreError::InvalidInput(
                "receive_mode must be apply, observe or none",
            )),
        }
    }
}

/// Peer (Zeile der Tabelle `peers`).
#[derive(Debug, Clone, PartialEq)]
pub struct PeerRecord {
    /// Peer-ID = `master_id` des Peers.
    pub peer_id: String,
    /// `host:port` des Peer-Listeners.
    pub endpoint: String,
    /// Erwarteter TLS-Servername.
    pub tls_server_name: String,
    /// Gepinnte CA (DER).
    pub ca_cert_der: Vec<u8>,
    /// Optionaler Fingerprint des Leaf-Zertifikats (informativ).
    pub cert_fingerprint: Option<[u8; 32]>,
    /// Gepinnter hybrider Public Key (`HybridPublicKey::to_bytes`).
    pub public_key: Vec<u8>,
    /// Key-ID des Public Keys.
    pub key_id: [u8; 32],
    /// Betreiber-ID (optional).
    pub operator_id: Option<String>,
    /// Freiwillige Canary-Teilmenge (nur `downstream_submaster`): erhaelt neue
    /// Community-Decisions zuerst mit `action = observe` (5.8).
    pub canary: bool,
    /// Rolle.
    pub role: PeerRole,
    /// Vertrauensstufe.
    pub trust_level: TrustLevel,
    /// Dynamischer Trust-Wert.
    pub trust_score: f64,
    /// Senden an diesen Peer.
    pub send_enabled: bool,
    /// Empfangsmodus.
    pub receive_mode: ReceiveMode,
    /// Annahme-Policy (JSON-Objekt; Auswertung in 7b).
    pub accept_policy_json: String,
    /// Weiterleitungs-Policy (JSON-Objekt; Auswertung in 7b).
    pub forward_policy_json: String,
    /// Rate-Limits (JSON-Objekt).
    pub rate_limits_json: String,
    /// Aktiviert.
    pub enabled: bool,
    /// Importzeitpunkt.
    pub created_at: Millis,
    /// Nur bei `role = small_setup`: Access-Account (6.7).
    pub account_id: Option<String>,
}

/// Sequenznummern eines Peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerSeq {
    /// Zuletzt vergebene eigene ausgehende Sequenznummer.
    pub out_seq: u64,
    /// Hoechste gesehene eingehende Sequenznummer.
    pub in_seq: u64,
}

/// Art einer Nachricht in der Eingangsablage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboxKind {
    /// `PeerEnvelope.decision`.
    Decision,
    /// `PeerEnvelope.aggregates`.
    Aggregates,
}

impl InboxKind {
    /// Textform.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Aggregates => "aggregates",
        }
    }
}

/// Neuer Eintrag der Eingangsablage.
#[derive(Debug, Clone)]
pub struct NewInboxEntry {
    /// Absender laut Peer-Tabelle.
    pub peer_id: String,
    /// Empfangszeitpunkt.
    pub received_at: Millis,
    /// Sequenznummer der Huelle.
    pub sequence: u64,
    /// Art.
    pub kind: InboxKind,
    /// Ungepruefte Ursprungsbehauptung aus der Payload.
    pub origin_claimed: String,
    /// Anzahl Hops der Herkunftskette.
    pub hops: u32,
    /// Empfangsmodus des Peers zum Zeitpunkt des Empfangs.
    pub receive_mode: ReceiveMode,
    /// Groesse der prost-Kodierung von `Decision` bzw. `AggregateBatch`.
    pub payload_size: u64,
    /// BLAKE3-Hash der prost-Kodierung.
    pub payload_hash: [u8; 32],
    /// Volle prost-Kodierung; nur fuer uebernommene bzw. beobachtete Decisions,
    /// sonst `None` (nur Metadaten).
    pub payload: Option<Vec<u8>>,
}

/// Gespeicherter Eintrag der Eingangsablage.
#[derive(Debug, Clone, PartialEq)]
pub struct InboxEntry {
    /// Laufende ID.
    pub id: i64,
    /// Absender laut Peer-Tabelle.
    pub peer_id: String,
    /// Empfangszeitpunkt.
    pub received_at: Millis,
    /// Sequenznummer.
    pub sequence: u64,
    /// Art (`decision` oder `aggregates`).
    pub kind: String,
    /// Ungepruefte Ursprungsbehauptung.
    pub origin_claimed: String,
    /// Anzahl Hops.
    pub hops: u32,
    /// Empfangsmodus beim Empfang.
    pub receive_mode: String,
    /// prost-Kodierung der Nachricht; leer, wenn nur Metadaten abgelegt wurden.
    pub payload: Vec<u8>,
    /// Groesse der Original-Payload in Bytes.
    pub payload_size: u64,
    /// BLAKE3-Hash der Original-Payload (bei Altzeilen `None`).
    pub payload_hash: Option<Vec<u8>>,
}

/// Peers, Sequenznummern und Eingangsablage.
#[async_trait]
pub trait PeerStore: Send + Sync {
    /// Legt einen Peer samt Sequenzzeile an. `AlreadyExists` bei doppelter ID oder doppeltem Key.
    async fn add_peer(&self, peer: &PeerRecord) -> Result<()>;
    /// Liest einen Peer.
    async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>>;
    /// Alle Peers (nach ID).
    async fn list_peers(&self) -> Result<Vec<PeerRecord>>;
    /// Ersetzt die aenderbaren Felder (alle ausser Identitaet/Pins: ID, CA,
    /// Public Key, Key-ID, Erstellzeit). `NotFound`, falls unbekannt.
    async fn update_peer(&self, peer: &PeerRecord) -> Result<()>;
    /// Entfernt einen Peer samt Sequenzen (Sperrlisteneintrag setzt der Aufrufer).
    async fn remove_peer(&self, peer_id: &str) -> Result<()>;
    /// Vergibt atomar die naechste ausgehende Sequenznummer (beginnt bei 1).
    async fn next_out_seq(&self, peer_id: &str) -> Result<u64>;
    /// Liest die Sequenznummern eines Peers.
    async fn get_peer_seq(&self, peer_id: &str) -> Result<PeerSeq>;
    /// Hebt die eingehende Sequenznummer atomar an (Compare-and-set). `false`,
    /// wenn `seq` nicht groesser als der gespeicherte Wert ist.
    async fn advance_in_seq(&self, peer_id: &str, seq: u64) -> Result<bool>;
    /// Legt eine eingehende Nachricht ab; liefert die ID.
    async fn add_peer_inbox(&self, entry: &NewInboxEntry) -> Result<i64>;
    /// Eintraege der Eingangsablage (aelteste zuerst), optional eines Peers.
    async fn list_peer_inbox(&self, peer_id: Option<&str>, limit: u32) -> Result<Vec<InboxEntry>>;
    /// Anzahl der Eintraege eines Peers.
    async fn count_peer_inbox(&self, peer_id: &str) -> Result<u64>;
    /// Loescht Eintraege mit `received_at < before`.
    async fn prune_peer_inbox(&self, before: Millis) -> Result<u64>;
    /// Behaelt von `peer_id` hoechstens die `keep` neuesten Eintraege; liefert die
    /// Zahl verdraengter (aeltester zuerst) Zeilen.
    async fn trim_peer_inbox(&self, peer_id: &str, keep: u64) -> Result<u64>;
    /// Verschiebt `trust_score` um `delta`, begrenzt auf `[min, max]` (ein Wert
    /// ausserhalb des Bereichs wird nur in Richtung des Bereichs bewegt, nie
    /// ueber ihn hinaus). Liefert den neuen Wert; `None`, wenn der Peer fehlt.
    async fn adjust_peer_trust(
        &self,
        peer_id: &str,
        delta: f64,
        min: f64,
        max: f64,
    ) -> Result<Option<f64>>;
    /// Legt eine Revocation an; `false`, wenn `(origin, decision_id, version)` schon existiert.
    async fn add_peer_revocation(&self, r: &NewPeerRevocation) -> Result<bool>;
    /// Revocations, deren Decision noch nicht abgelaufen ist (`expires_at > now`).
    async fn active_peer_revocations(&self, now: Millis) -> Result<Vec<PeerRevocationRecord>>;
    /// Loescht Revocations und Tombstones mit `expires_at < before`.
    async fn prune_peer_revocations(&self, before: Millis) -> Result<u64>;
    /// Merkt `(origin, decision_id, version)` einer verifizierten Revocation bis
    /// `expires_at` (Tombstone). Je `source_peer_id` bleiben hoechstens `max_per_source`
    /// Tombstones; darueber werden die aeltesten verdraengt. Idempotent.
    async fn add_revocation_tombstone(
        &self,
        t: &NewRevocationTombstone,
        max_per_source: u64,
    ) -> Result<()>;
    /// Gibt es einen nicht abgelaufenen Tombstone zu `(origin, decision_id, version)`?
    async fn has_revocation_tombstone(
        &self,
        origin_master_id: &str,
        remote_decision_id: &[u8],
        version: u64,
        now: Millis,
    ) -> Result<bool>;
    /// Liest das gespeicherte Verzeichnis eines Ausstellers.
    async fn get_key_directory(&self, issuer: &str) -> Result<Option<StoredKeyDirectory>>;
    /// Speichert ein Verzeichnis, wenn `version` groesser als die gespeicherte ist
    /// oder `issuer_key_id` von der gespeicherten abweicht (Compare-and-set);
    /// `false` sonst.
    async fn put_key_directory(&self, dir: &StoredKeyDirectory, now: Millis) -> Result<bool>;
    /// Loescht das gespeicherte Verzeichnis eines Ausstellers (nichts zu tun, wenn es fehlt).
    async fn delete_key_directory(&self, issuer: &str) -> Result<()>;
}

/// Neuer Revocation-Tombstone (siehe Tabelle `revocation_tombstones`).
#[derive(Debug, Clone)]
pub struct NewRevocationTombstone {
    /// Ursprungs-Master der zurueckgenommenen Decision.
    pub origin_master_id: String,
    /// `decision_id` der Ursprungs-Decision (16 Byte).
    pub remote_decision_id: Vec<u8>,
    /// `DecisionBody.version` der Ursprungs-Decision.
    pub version: u64,
    /// Direkter Absender der Revocation.
    pub source_peer_id: String,
    /// Zeitpunkt der Ruecknahme (aus der signierten Revocation).
    pub revoked_at: Millis,
    /// Ende der Gueltigkeit des Tombstones.
    pub expires_at: Millis,
}

/// Neue Revocation (siehe Tabelle `peer_revocations`).
#[derive(Debug, Clone)]
pub struct NewPeerRevocation {
    /// Ursprungs-Master der zurueckgenommenen Decision.
    pub origin_master_id: String,
    /// `decision_id` der Ursprungs-Decision (16 Byte).
    pub remote_decision_id: Vec<u8>,
    /// `DecisionBody.version` der Ursprungs-Decision.
    pub version: u64,
    /// Absender (`None`: eigene Revocation).
    pub received_from: Option<String>,
    /// Zeitpunkt der Ruecknahme.
    pub revoked_at: Millis,
    /// Ablauf der zurueckgenommenen Decision (danach nicht mehr gesendet).
    pub expires_at: Millis,
    /// Kodierte, Origin-signierte `Signed`.
    pub signed: Vec<u8>,
    /// Kodierte `DecisionBody` (lokal, fuer die Policy-Filter).
    pub body: Vec<u8>,
    /// Peer-IDs, die die Revocation nie erhalten.
    pub exclude: Vec<String>,
}

/// Gespeicherte Revocation.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerRevocationRecord {
    /// Zeilen-ID.
    pub id: i64,
    /// Ursprungs-Master.
    pub origin_master_id: String,
    /// `decision_id` der Ursprungs-Decision.
    pub remote_decision_id: Vec<u8>,
    /// Version der Ursprungs-Decision.
    pub version: u64,
    /// Absender (`None`: eigene).
    pub received_from: Option<String>,
    /// Zeitpunkt der Ruecknahme.
    pub revoked_at: Millis,
    /// Ablauf der zurueckgenommenen Decision.
    pub expires_at: Millis,
    /// Kodierte `Signed`.
    pub signed: Vec<u8>,
    /// Kodierte `DecisionBody` (kann leer sein).
    pub body: Vec<u8>,
    /// Peer-IDs, die die Revocation nie erhalten.
    pub exclude: Vec<String>,
}

/// Gespeichertes Schluesselverzeichnis eines Ausstellers.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredKeyDirectory {
    /// Aussteller (Community-Master).
    pub issuer_master_id: String,
    /// Schluessel-ID des Ausstellers, mit der das Verzeichnis geprueft wurde (der
    /// Rollback-Schutz gilt nur fuer denselben Schluessel); leer beim eigenen
    /// Verzeichnis.
    pub issuer_key_id: Vec<u8>,
    /// Zuletzt akzeptierte Version.
    pub version: u64,
    /// Ende der Gueltigkeit.
    pub valid_until: Millis,
    /// Kodierte `Signed`.
    pub signed: Vec<u8>,
}

/// Neue fremde Decision (siehe Tabelle `peer_decisions`).
#[derive(Debug, Clone)]
pub struct NewPeerDecision {
    /// Lokale Zone.
    pub zone_id: String,
    /// Ursprungs-Master (verifiziert).
    pub origin_master_id: String,
    /// `decision_id` der Ursprungs-Decision.
    pub remote_decision_id: Vec<u8>,
    /// Absender des ausloesenden Beitrags.
    pub peer_id: String,
    /// Alle beteiligten Peer-/Origin-IDs.
    pub contributors: Vec<String>,
    /// Lokale Decision-ID (nur durchgesetzt).
    pub local_decision_id: Option<Vec<u8>>,
    /// Durchgesetzt (`apply`) oder nur beobachtet (`observe`).
    pub enforced: bool,
    /// Ziel als `ip/laenge`.
    pub target: String,
    /// Abgedeckte Adress-Einheiten.
    pub covered: u64,
    /// Zeitpunkt der Uebernahme.
    pub created_at: Millis,
    /// Lokaler Ablauf.
    pub expires_at: Millis,
    /// Verifizierte `Decision` (kodiert) fuer die Weiterleitung.
    pub foreign_decision: Vec<u8>,
    /// Lokal gespeicherte `DecisionBody` (kodiert).
    pub body: Vec<u8>,
}

/// Gespeicherte fremde Decision.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerDecisionRecord {
    /// Zeilen-ID.
    pub id: i64,
    /// Lokale Zone.
    pub zone_id: String,
    /// Ursprungs-Master.
    pub origin_master_id: String,
    /// `decision_id` der Ursprungs-Decision.
    pub remote_decision_id: Vec<u8>,
    /// Absender des ausloesenden Beitrags.
    pub peer_id: String,
    /// Alle beteiligten Peer-/Origin-IDs.
    pub contributors: Vec<String>,
    /// Lokale Decision-ID (nur durchgesetzt).
    pub local_decision_id: Option<Vec<u8>>,
    /// Durchgesetzt oder nur beobachtet.
    pub enforced: bool,
    /// Ziel als `ip/laenge`.
    pub target: String,
    /// Abgedeckte Adress-Einheiten.
    pub covered: u64,
    /// Zeitpunkt der Uebernahme.
    pub created_at: Millis,
    /// Lokaler Ablauf.
    pub expires_at: Millis,
    /// Zurueckgezogen am.
    pub removed_at: Option<Millis>,
    /// Grund des Zurueckziehens.
    pub removed_reason: Option<String>,
    /// Zeitpunkt der lokalen Bestaetigung (Trust-Zuwachs).
    pub confirmed_at: Option<Millis>,
    /// Verifizierte `Decision` (kodiert).
    pub foreign_decision: Vec<u8>,
    /// Lokal gespeicherte `DecisionBody` (kodiert).
    pub body: Vec<u8>,
}

/// Quellen-Nutzung eines Absenders (siehe [`PeerDecisionStore::peer_source_usage`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerSourceUsage {
    /// Seit dem Stichzeitpunkt angelegte Eintraege (auch zurueckgezogene).
    pub new_since: u64,
    /// Abgedeckte Adress-Einheiten aktiver Eintraege.
    pub active_units: u64,
}

/// Ablage fremder Decisions (Meilenstein 7b).
#[async_trait]
pub trait PeerDecisionStore: Send + Sync {
    /// Legt an; `false`, wenn `(zone, origin, remote_decision_id)` schon existiert.
    async fn add_peer_decision(&self, d: &NewPeerDecision) -> Result<bool>;
    /// Eintrag zu `(zone, origin, remote_decision_id)` (auch zurueckgezogene).
    async fn get_peer_decision_by_remote(
        &self,
        zone_id: &str,
        origin_master_id: &str,
        remote_decision_id: &[u8],
    ) -> Result<Option<PeerDecisionRecord>>;
    /// Aktiver durchgesetzter Eintrag zur lokalen Decision.
    async fn get_peer_decision_by_local(
        &self,
        zone_id: &str,
        local_decision_id: &[u8],
    ) -> Result<Option<PeerDecisionRecord>>;
    /// Aktive Eintraege (nicht zurueckgezogen, nicht abgelaufen), optional einer Zone.
    async fn active_peer_decisions(
        &self,
        now: Millis,
        zone_id: Option<&str>,
    ) -> Result<Vec<PeerDecisionRecord>>;
    /// Aktive Eintraege (nicht zurueckgezogen, nicht abgelaufen) zu `(origin, decision_id)`
    /// ueber alle Zonen (indexiert).
    async fn active_peer_decisions_by_remote(
        &self,
        origin_master_id: &str,
        remote_decision_id: &[u8],
        now: Millis,
    ) -> Result<Vec<PeerDecisionRecord>>;
    /// Anzahl der seit `since` fuer `peer_id` angelegten Eintraege (auch zurueckgezogene).
    async fn count_peer_decisions_since(&self, peer_id: &str, since: Millis) -> Result<u64>;
    /// Zieht einen aktiven Eintrag zurueck; `false`, wenn er nicht aktiv war.
    async fn mark_peer_decision_removed(&self, id: i64, now: Millis, reason: &str) -> Result<bool>;
    /// Markiert die Bestaetigung; `false`, wenn schon bestaetigt.
    async fn mark_peer_decision_confirmed(&self, id: i64, now: Millis) -> Result<bool>;
    /// Loescht abgelaufene bzw. vor `before` zurueckgezogene Eintraege.
    async fn prune_peer_decisions(&self, before: Millis) -> Result<u64>;
    /// Quellen-Nutzung eines Absenders per SQL-Aggregat (ohne BLOBs zu laden):
    /// seit `since` angelegte Eintraege und Summe der abgedeckten Adress-Einheiten
    /// aktiver Eintraege (nicht zurueckgezogen, nicht abgelaufen).
    async fn peer_source_usage(
        &self,
        peer_id: &str,
        since: Millis,
        now: Millis,
    ) -> Result<PeerSourceUsage>;
    /// Gibt es aktive Eintraege, die `peer_id` als Absender, Ursprung oder
    /// Beteiligten fuehren?
    async fn has_active_peer_decisions_involving(&self, peer_id: &str, now: Millis)
        -> Result<bool>;
}

/// Zustand einer Community-Decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityState {
    /// Canary-Stufe: nur an Canary-Peers (`action = observe`).
    Canary,
    /// Hochgestuft: `action = block` an alle sendeberechtigten Sub-Master.
    Distributed,
    /// Zurueckgezogen (Dispute-Quorum).
    Withdrawn,
}

impl CommunityState {
    /// Textform.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Distributed => "distributed",
            Self::Withdrawn => "withdrawn",
        }
    }
}

impl std::str::FromStr for CommunityState {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "canary" => Ok(Self::Canary),
            "distributed" => Ok(Self::Distributed),
            "withdrawn" => Ok(Self::Withdrawn),
            _ => Err(StoreError::Corrupt("community state")),
        }
    }
}

/// Art eines Community-Ereignisses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityEventKind {
    /// Einspruch gegen die Decision.
    Dispute,
    /// Spaete unabhaengige Bestaetigung nach einem Dispute.
    Confirm,
}

impl CommunityEventKind {
    /// Textform.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dispute => "dispute",
            Self::Confirm => "confirm",
        }
    }
}

/// Neue Community-Decision (Tabelle `community_decisions`).
#[derive(Debug, Clone)]
pub struct NewCommunityDecision {
    /// `decision_id` der Canary-Fassung.
    pub observe_id: Vec<u8>,
    /// `decision_id` der hochgestuften Fassung.
    pub block_id: Vec<u8>,
    /// Ziel als `ip/laenge`.
    pub target: String,
    /// Zeitpunkt der Entstehung.
    pub created_at: Millis,
    /// Ende der Beobachtungszeit.
    pub canary_until: Millis,
    /// Ablauf.
    pub expires_at: Millis,
    /// Score.
    pub score: f32,
    /// Konfidenz.
    pub confidence: f32,
    /// Szenarien.
    pub scenarios: Vec<String>,
    /// `operator_id`s der beteiligten Stimmen.
    pub contributors: Vec<String>,
    /// Die zaehlenden Stimmen (Betreiber, Gewicht, Absender, Ursprung).
    pub votes: Vec<CommunityVote>,
    /// Abgedeckte Adress-Einheiten des Ziels (IPv4 /32 = 1, /24 = 256).
    pub covered: u64,
    /// Kodierte, Origin-signierte Canary-Fassung (`Signed`).
    pub signed_observe: Vec<u8>,
}

/// Eine zaehlende Stimme einer Community-Decision (zur Neubewertung, wenn ein
/// Sub-Master wegfaellt).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CommunityVote {
    /// `operator_id` der Stimme.
    pub operator: String,
    /// Gewicht der Stimme (bereits gedeckelt).
    pub weight: f64,
    /// Beitrag ohne `single_source` (zaehlt auf `k_c`).
    pub strong: bool,
    /// Direkter Absender (Sub-Master).
    pub sender: String,
    /// Verifizierter Ursprungs-Master.
    pub origin: String,
}

/// Nutzung der Community-Limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommunityUsage {
    /// Seit `since` entstandene Decisions (auch zurueckgezogene).
    pub new_since: u64,
    /// Abgedeckte Adress-Einheiten der aktiven Decisions.
    pub active_units: u64,
}

/// Zustellung einer Community-Decision an einen Sub-Master (Versandprotokoll).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityDelivery {
    /// Sub-Master.
    pub peer_id: String,
    /// `observe` (Canary-Fassung) oder `block` (hochgestufte Fassung).
    pub kind: String,
    /// Zeitpunkt der Zustellung.
    pub at: Millis,
}

/// Gespeicherte Community-Decision.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityDecisionRecord {
    /// Zeilen-ID.
    pub id: i64,
    /// `decision_id` der Canary-Fassung.
    pub observe_id: Vec<u8>,
    /// `decision_id` der hochgestuften Fassung.
    pub block_id: Vec<u8>,
    /// Ziel als `ip/laenge`.
    pub target: String,
    /// Zustand.
    pub state: CommunityState,
    /// Entstehung.
    pub created_at: Millis,
    /// Ende der Beobachtungszeit.
    pub canary_until: Millis,
    /// Hochstufung.
    pub promoted_at: Option<Millis>,
    /// Ablauf.
    pub expires_at: Millis,
    /// Score.
    pub score: f32,
    /// Konfidenz.
    pub confidence: f32,
    /// Szenarien.
    pub scenarios: Vec<String>,
    /// `operator_id`s der beteiligten Stimmen.
    pub contributors: Vec<String>,
    /// Die zaehlenden Stimmen (leer bei Altbestand).
    pub votes: Vec<CommunityVote>,
    /// Abgedeckte Adress-Einheiten.
    pub covered: u64,
    /// Erster Dispute.
    pub disputed_at: Option<Millis>,
    /// Verteilung pausiert bis.
    pub paused_until: Millis,
    /// Spaete Bestaetigung.
    pub confirmed_at: Option<Millis>,
    /// Zurueckgezogen am.
    pub withdrawn_at: Option<Millis>,
    /// Grund des Zurueckziehens.
    pub withdrawn_reason: Option<String>,
    /// Kodierte Canary-Fassung.
    pub signed_observe: Vec<u8>,
    /// Kodierte hochgestufte Fassung.
    pub signed_block: Option<Vec<u8>>,
    /// Bestaetigt, aber durch manuelles Dispute-Quorum markiert: Admin-Pruefung noetig
    /// (nicht zurueckgezogen).
    pub review_needed: bool,
}

/// Neues Community-Ereignis (Dispute oder Bestaetigung).
#[derive(Debug, Clone)]
pub struct NewCommunityEvent {
    /// Zeilen-ID der Community-Decision.
    pub decision_id: i64,
    /// Art.
    pub kind: CommunityEventKind,
    /// `operator_id` der Stimme.
    pub operator_id: String,
    /// Direkter Absender.
    pub peer_id: String,
    /// Zeitpunkt.
    pub at: Millis,
    /// Grund (nur Dispute).
    pub reason: String,
    /// Gewicht der Stimme zum Zeitpunkt.
    pub weight: f64,
    /// Automatischer Dispute (Hinweis; nur bei Disputes).
    pub automatic: bool,
}

/// Gespeichertes Community-Ereignis.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityEventRecord {
    /// Zeilen-ID.
    pub id: i64,
    /// Zeilen-ID der Community-Decision.
    pub decision_id: i64,
    /// `dispute` oder `confirm`.
    pub kind: String,
    /// `operator_id` der Stimme.
    pub operator_id: String,
    /// Direkter Absender.
    pub peer_id: String,
    /// Zeitpunkt.
    pub at: Millis,
    /// Grund.
    pub reason: String,
    /// Gewicht.
    pub weight: f64,
    /// Wegen eines falschen Disputes bereits mit Trust-Abzug belegt.
    pub penalized: bool,
    /// Automatischer Dispute (Hinweis, siehe `NewCommunityEvent::automatic`).
    pub automatic: bool,
}

/// Ablage der Community-Decisions und ihrer Disputes (Meilenstein 7c2).
#[async_trait]
pub trait CommunityStore: Send + Sync {
    /// Legt eine Decision im Zustand `canary` an; liefert die Zeilen-ID.
    async fn add_community_decision(&self, d: &NewCommunityDecision) -> Result<i64>;
    /// Nicht zurueckgezogene, nicht abgelaufene Decisions.
    async fn active_community_decisions(&self, now: Millis)
        -> Result<Vec<CommunityDecisionRecord>>;
    /// Neueste Decisions (auch zurueckgezogene und abgelaufene), neueste zuerst.
    async fn list_community_decisions(&self, limit: u32) -> Result<Vec<CommunityDecisionRecord>>;
    /// Decision zu einer der beiden Wire-`decision_id`s (nicht abgelaufen).
    async fn get_community_decision_by_wire_id(
        &self,
        wire_id: &[u8],
        now: Millis,
    ) -> Result<Option<CommunityDecisionRecord>>;
    /// Hochstufung `canary` -> `distributed`; `false`, wenn nicht im Zustand `canary`.
    async fn promote_community_decision(
        &self,
        id: i64,
        now: Millis,
        signed_block: &[u8],
    ) -> Result<bool>;
    /// Markiert einen Dispute: setzt `disputed_at` (einmalig) und verlaengert die
    /// Pause bis mindestens `paused_until`.
    /// Die Pause endet nie spaeter als `max_total` nach dem ersten Dispute.
    async fn pause_community_decision(
        &self,
        id: i64,
        now: Millis,
        paused_until: Millis,
        max_total: Millis,
    ) -> Result<()>;
    /// Zieht zurueck; `false`, wenn schon zurueckgezogen.
    async fn withdraw_community_decision(&self, id: i64, now: Millis, reason: &str)
        -> Result<bool>;
    /// Markiert die spaete Bestaetigung; `false`, wenn schon bestaetigt.
    async fn confirm_community_decision(&self, id: i64, now: Millis) -> Result<bool>;
    /// Markiert eine bestaetigte Decision als `review_needed`; `false`, wenn schon
    /// markiert oder zurueckgezogen.
    async fn mark_community_review_needed(&self, id: i64) -> Result<bool>;
    /// Legt ein Ereignis an; `false`, wenn `(decision, kind, operator)` schon existiert.
    async fn add_community_event(&self, e: &NewCommunityEvent) -> Result<bool>;
    /// Ereignisse einer Decision.
    async fn community_events(&self, decision_id: i64) -> Result<Vec<CommunityEventRecord>>;
    /// Markiert ein Ereignis als mit Trust-Abzug belegt; `false`, wenn schon geschehen.
    async fn mark_community_event_penalized(&self, id: i64) -> Result<bool>;
    /// Loescht Decisions (samt Ereignissen), die vor `before` abgelaufen oder
    /// zurueckgezogen wurden.
    async fn prune_community(&self, before: Millis) -> Result<u64>;
    /// Community-weite Nutzung: seit `since` entstandene Decisions und abgedeckte
    /// Adress-Einheiten der aktiven Decisions (Stand `now`).
    async fn community_usage(&self, since: Millis, now: Millis) -> Result<CommunityUsage>;
    /// Seit `since` entstandene Decisions, an denen der Betreiber beteiligt war.
    async fn community_operator_new_since(&self, operator: &str, since: Millis) -> Result<u64>;
    /// Ziele der seit `since` mit dem Grund `reason` zurueckgezogenen Decisions.
    async fn withdrawn_community_targets(&self, since: Millis, reason: &str)
        -> Result<Vec<String>>;
    /// Vermerkt die Zustellung; `false`, wenn bereits vermerkt.
    async fn record_community_delivery(
        &self,
        decision_id: i64,
        peer_id: &str,
        kind: &str,
        at: Millis,
    ) -> Result<bool>;
    /// Zustellungen einer Decision.
    async fn community_deliveries(&self, decision_id: i64) -> Result<Vec<CommunityDelivery>>;
}

// ------------------------------------------------------------ Access-Master

/// Status eines Access-Accounts (6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessStatus {
    /// Aktiv.
    Active,
    /// Gesperrt: Verbindungen werden abgelehnt.
    Suspended,
    /// Entfernt (nur noch Tombstone ohne Identitaet).
    Removed,
}

impl AccessStatus {
    /// Textform.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Removed => "removed",
        }
    }
}

impl std::str::FromStr for AccessStatus {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "removed" => Ok(Self::Removed),
            _ => Err(StoreError::InvalidInput(
                "status must be active, suspended or removed",
            )),
        }
    }
}

/// Neuer Access-Account.
#[derive(Debug, Clone)]
pub struct NewAccessAccount {
    /// Account-ID (`[a-z0-9-]{1,64}`).
    pub account_id: String,
    /// Hash der kanonisierten `login_identity` (kein Klartext).
    pub identity_hash: Option<[u8; 32]>,
    /// Maskierte Anzeige der `login_identity`.
    pub identity_masked: Option<String>,
    /// Start-Trust.
    pub trust: f64,
    /// Zeitpunkt.
    pub created_at: Millis,
    /// Die Anlage trotz Sperreintrag der Identitaet ist freigegeben.
    pub approve_banned: bool,
    /// Hash von Aussteller + Subject eines OIDC-Kontos (nur bei OIDC-Anmeldung).
    pub oidc_identity_hash: Option<[u8; 32]>,
}

/// Access-Account (Zeile von `access_accounts`).
#[derive(Debug, Clone, PartialEq)]
pub struct AccessAccount {
    /// Account-ID.
    pub account_id: String,
    /// Hash der kanonisierten `login_identity`.
    pub identity_hash: Option<[u8; 32]>,
    /// Maskierte Anzeige der `login_identity`.
    pub identity_masked: Option<String>,
    /// Hash von Aussteller + Subject des gebundenen OIDC-Kontos (`None`: keines gebunden).
    pub oidc_identity_hash: Option<[u8; 32]>,
    /// Trust.
    pub trust: f64,
    /// Status.
    pub status: AccessStatus,
    /// Registrierungszeitpunkt.
    pub created_at: Millis,
    /// Zeitpunkt der Entfernung.
    pub removed_at: Option<Millis>,
    /// Altaccount: sein ungesalzener Identitaets-Hash wurde bei der Umstellung auf den
    /// geheimen Hash entfernt (Migration 0014); die Identitaet kann nachgetragen werden.
    pub identity_hash_legacy: bool,
}

/// Registrierter hybrider Master-Schluessel eines Accounts.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessKey {
    /// Key-ID.
    pub key_id: [u8; 32],
    /// Account.
    pub account_id: String,
    /// Hybrider Public Key.
    pub public_key: Vec<u8>,
    /// Peer-ID der zugehoerigen Zeile in `peers`.
    pub peer_id: String,
    /// Aktuelle Zertifikats-Seriennummer.
    pub cert_serial: Option<Vec<u8>>,
    /// Vorherige Seriennummer (Uebergang nach einer Erneuerung).
    pub prev_cert_serial: Option<Vec<u8>>,
    /// Zeitpunkt der letzten Erneuerung.
    pub cert_renewed_at: Option<Millis>,
    /// Registrierungszeitpunkt.
    pub registered_at: Millis,
    /// Ende der Karenzzeit (Minimalgewicht davor).
    pub grace_until: Millis,
    /// Zeitpunkt des Widerrufs.
    pub revoked_at: Option<Millis>,
}

/// Verbindung eines kleinen Masters zum Access-Master (Zugangsdaten).
#[derive(Debug, Clone, PartialEq)]
pub struct AccessLink {
    /// Peer-ID des Access-Masters (Zeile in `peers`, Rolle `access`).
    pub peer_id: String,
    /// Eigener Account.
    pub account_id: String,
    /// Zertifikat der Access-Master-CA (DER).
    pub cert_der: Vec<u8>,
    /// Verschluesselter TLS-Schluessel.
    pub tls_key_sealed: Vec<u8>,
    /// Master-ID des Community-Masters (Aussteller des durchgereichten Verzeichnisses).
    pub community_master_id: String,
    /// Gepinnter hybrider Public Key des Community-Masters (Verzeichnis-Pin).
    pub community_public_key: Vec<u8>,
    /// Ende der Karenzzeit des Schluessels.
    pub grace_until: Millis,
    /// Zeitpunkt des Beitritts.
    pub joined_at: Millis,
}

/// Ergebnis der Einloesung eines Enrollment-Tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessRedeem {
    /// Account des Tokens.
    pub account_id: String,
    /// Wirksame Schluesselzeile: bei einem Neubeitritt die bestehende (mit dem neuen
    /// Zertifikat, urspruenglicher Registrierung und Karenzzeit).
    pub key: AccessKey,
    /// `true`: der Schluessel war schon registriert und tritt erneut bei.
    pub rejoined: bool,
}

/// Eine an einer Access-Decision beteiligte Stimme (nur Account-ID und Gewicht).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AccessVote {
    /// Account der Stimme.
    pub account: String,
    /// Gewicht der Stimme (bereits gedeckelt).
    pub weight: f64,
    /// Unabhaengiger Beitrag (nicht in der Karenzzeit, Gewicht ueber der Vertrauensschwelle).
    pub strong: bool,
}

/// Die Stimmen hinter einer ausgestellten Access-Decision. Sie werden nur so lange
/// gehalten, wie die Decision lebt (Datenschutz, TECH_STACK 5.10).
#[derive(Debug, Clone, PartialEq)]
pub struct AccessDecisionVotes {
    /// Decision-ID.
    pub decision_id: Vec<u8>,
    /// Zone der Decision.
    pub zone_id: String,
    /// Ablauf der Decision.
    pub expires_at: Millis,
    /// Die Decision hat nur den Rang `single_source` (kein Quorum).
    pub single_source: bool,
    /// Beteiligte Stimmen.
    pub votes: Vec<AccessVote>,
}

/// Anmelde-Link des Portals (nur Hashes; die Zustelladresse liegt verschluesselt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalLink {
    /// Hash des Link-Tokens.
    pub token_hash: [u8; 32],
    /// HMAC der kanonisierten Adresse.
    pub email_hash: [u8; 32],
    /// Verschluesselte Zustelladresse.
    pub email_sealed: Vec<u8>,
    /// Ausstellungszeitpunkt.
    pub created_at: Millis,
    /// Ablaufzeitpunkt.
    pub expires_at: Millis,
}

/// Ereignis eines Accounts (Hinweis im Portal; ohne Adressen, Tokens und IPs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalEvent {
    /// Zeitpunkt.
    pub at: Millis,
    /// Art (`token_issued`, `token_redeemed`, `key_registered`, ...).
    pub kind: String,
    /// Wer die Aktion ausgeloest hat: `owner`, `admin` oder `system`.
    pub actor_kind: String,
}

/// Persistenz des Access-Masters (Accounts, Schluessel, Tokens, Sperreintraege) und
/// der Verbindung kleiner Master (`access_links`).
#[async_trait]
pub trait AccessStore: Send + Sync {
    /// Legt einen Account an. Sperrliste (`Banned`, ausser mit `approve_banned`) und
    /// Eindeutigkeit der Login-Identitaet unter nicht entfernten Accounts
    /// (`AlreadyExists`) werden in derselben Transaktion wie das Einfuegen geprueft.
    async fn create_access_account(&self, a: &NewAccessAccount) -> Result<()>;
    /// Account lesen.
    async fn get_access_account(&self, account_id: &str) -> Result<Option<AccessAccount>>;
    /// Nicht entfernter Account zu einem Identitaets-Hash (HMAC).
    async fn find_access_account_by_identity(
        &self,
        identity_hash: &[u8; 32],
    ) -> Result<Option<AccessAccount>>;
    /// Nicht entfernter Account mit gebundenem OIDC-Konto (Hash von Aussteller + Subject).
    async fn find_access_account_by_oidc(
        &self,
        oidc_identity_hash: &[u8; 32],
    ) -> Result<Option<AccessAccount>>;
    /// Bindet ein OIDC-Konto (Hash von Aussteller + Subject) an einen Account, der noch keines
    /// hat. `AlreadyExists`, wenn ein anderer nicht entfernter Account den Hash hat,
    /// `NotFound`, wenn der Account fehlt, entfernt ist oder schon ein OIDC-Konto hat.
    async fn set_access_oidc_identity(
        &self,
        account_id: &str,
        oidc_identity_hash: &[u8; 32],
    ) -> Result<()>;
    /// Setzt (oder loescht mit `None`) die verschluesselte Kontakt-Adresse des Accounts.
    async fn set_access_contact(&self, account_id: &str, sealed: Option<&[u8]>) -> Result<()>;
    /// Verschluesselte Kontakt-Adresse des Accounts.
    async fn get_access_contact(&self, account_id: &str) -> Result<Option<Vec<u8>>>;
    /// Legt einen Anmelde-Link an. Offene Links derselben Adresse (`email_hash`) bleiben bis
    /// zu ihrem Ablauf gueltig, hoechstens aber `max_per_address` (der aelteste weicht), damit
    /// ein Dritter den Link des Inhabers nicht durch eigene Anfragen verdraengt. Sind
    /// insgesamt `max_total` Links offen, werden zuerst abgelaufene geloescht, dann die
    /// aeltesten verdraengt (nie ein Fehler: die Anmeldung blockiert nicht). Liefert die
    /// Zahl der wegen voller Tabelle verdraengten, noch gueltigen Links.
    async fn put_portal_link(
        &self,
        link: &PortalLink,
        max_total: u32,
        max_per_address: u32,
    ) -> Result<u64>;
    /// Verbraucht den Link atomar (er ist danach weg, auch wenn er abgelaufen war);
    /// `None`, wenn er fehlt, schon verbraucht oder abgelaufen ist.
    async fn take_portal_link(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<PortalLink>>;
    /// Loescht alle Links einer Adresse.
    async fn delete_portal_links(&self, email_hash: &[u8; 32]) -> Result<u64>;
    /// Setzt die Identitaet eines Accounts ohne Identitaet nach (Altaccount): Hash und Maske;
    /// loescht die Kennzeichnung `identity_hash_legacy`. `AlreadyExists`, wenn ein anderer
    /// nicht entfernter Account den Hash hat, `NotFound`, wenn der Account fehlt, entfernt
    /// ist oder schon eine Identitaet hat.
    async fn set_access_identity(
        &self,
        account_id: &str,
        identity_hash: &[u8; 32],
        masked: &str,
    ) -> Result<()>;
    /// Haelt die Wartezeit nach einer Selbstloeschung fest (Identitaets-HMAC; kein
    /// Sperreintrag). Ein vorhandener Eintrag wird ersetzt.
    async fn put_access_cooldown(
        &self,
        identity_hash: &[u8; 32],
        now: Millis,
        until: Millis,
    ) -> Result<()>;
    /// Ende der laufenden Wartezeit der Identitaet (`None`, wenn keine laeuft).
    async fn access_cooldown_until(
        &self,
        identity_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<Millis>>;
    /// Loescht abgelaufene Wartezeiten; liefert die Anzahl.
    async fn prune_access_cooldowns(&self, now: Millis) -> Result<u64>;
    /// Loescht abgelaufene Links; liefert die Anzahl.
    async fn prune_portal_links(&self, now: Millis) -> Result<u64>;
    /// Haengt ein Ereignis an und behaelt je Account nur die juengsten `keep`.
    async fn add_portal_event(
        &self,
        account_id: &str,
        at: Millis,
        kind: &str,
        actor_kind: &str,
        keep: u32,
    ) -> Result<()>;
    /// Juengste Ereignisse eines Accounts (neueste zuerst).
    async fn list_portal_events(&self, account_id: &str, limit: u32) -> Result<Vec<PortalEvent>>;
    /// Loescht Kontakt-Adresse und Ereignisse eines Accounts (Selbstloeschung).
    async fn purge_access_account_data(&self, account_id: &str) -> Result<()>;
    /// Alle Accounts.
    async fn list_access_accounts(&self) -> Result<Vec<AccessAccount>>;
    /// Anzahl aktiver Accounts.
    async fn count_active_access_accounts(&self) -> Result<u32>;
    /// Setzt den Status. Bei `Removed` werden `login_identity_*` geloescht und
    /// `removed_at` gesetzt. `false`, wenn der Account fehlt.
    async fn set_access_account_status(
        &self,
        account_id: &str,
        status: AccessStatus,
        now: Millis,
    ) -> Result<bool>;
    /// Setzt den Trust des Accounts.
    async fn set_access_account_trust(&self, account_id: &str, trust: f64) -> Result<()>;
    /// Legt einen Token-Hash an, wenn der Account aktiv ist und weniger als
    /// `max_open` offene Tokens hat (`LimitReached`).
    async fn create_access_token(
        &self,
        token_hash: &[u8; 32],
        account_id: &str,
        expires_at: Millis,
        created_by: &str,
        max_open: u32,
        now: Millis,
    ) -> Result<()>;
    /// Account eines noch einloesbaren Tokens (ohne ihn zu verbrauchen).
    async fn peek_access_token(&self, token_hash: &[u8; 32], now: Millis)
        -> Result<Option<String>>;
    /// Loest das Token atomar ein und registriert den Schluessel: Token muss gueltig
    /// sein, der Account aktiv, die Zahl nicht widerrufener Schluessel unter
    /// `max_keys` (`LimitReached`; das Token bleibt dann einloesbar). Ein schon
    /// registrierter, nicht widerrufener Schluessel desselben Accounts tritt erneut bei:
    /// die bestehende Zeile erhaelt die neue Seriennummer (die bisherigen werden
    /// ungueltig), Registrierung und Karenzzeit bleiben, das Schluessel-Limit wird nicht
    /// beruehrt. Ein Schluessel eines anderen Accounts oder ein widerrufener bleibt
    /// `AlreadyExists`.
    async fn redeem_access_token(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
        key: &AccessKey,
        max_keys: u32,
    ) -> Result<AccessRedeem>;
    /// Loescht die Zeile eines frisch registrierten Schluessels (Rollback eines
    /// fehlgeschlagenen Beitritts); nur wenn die Seriennummer noch `cert_serial` ist.
    async fn delete_access_key(&self, key_id: &[u8; 32], cert_serial: &[u8]) -> Result<bool>;
    /// Macht alle offenen Tokens des Accounts unbrauchbar; liefert die Anzahl.
    async fn invalidate_access_tokens(&self, account_id: &str, now: Millis) -> Result<u64>;
    /// Anzahl offener (nicht eingeloester, nicht invalidierter, nicht abgelaufener) Tokens.
    async fn count_open_access_tokens(&self, account_id: &str, now: Millis) -> Result<u64>;
    /// Schluessel anhand der Key-ID.
    async fn get_access_key(&self, key_id: &[u8; 32]) -> Result<Option<AccessKey>>;
    /// Schluessel, dessen aktuelle oder vorherige Zertifikats-Seriennummer `serial` ist.
    async fn find_access_key_by_serial(&self, serial: &[u8]) -> Result<Option<AccessKey>>;
    /// Schluessel eines Accounts (auch widerrufene).
    async fn list_access_keys(&self, account_id: &str) -> Result<Vec<AccessKey>>;
    /// Widerruft einen Schluessel; `false`, wenn er fehlt oder schon widerrufen ist.
    async fn revoke_access_key(&self, key_id: &[u8; 32], now: Millis) -> Result<bool>;
    /// Tauscht die Seriennummer (Erneuerung); Semantik wie `renew_client_cert`.
    async fn renew_access_key_cert(
        &self,
        key_id: &[u8; 32],
        current_serial: &[u8],
        new_serial: &[u8],
        now: Millis,
        min_interval: Millis,
    ) -> Result<CertRenewal>;
    /// Loescht die vorherige Seriennummer, wenn die aktuelle `current` ist.
    async fn clear_prev_access_cert_serial(&self, key_id: &[u8; 32], current: &[u8]) -> Result<()>;
    /// Legt einen Sperreintrag an (Hash der kanonisierten Identitaet, optional zusaetzlich der
    /// OIDC-Hash von Aussteller + Subject). Ein vorhandener Eintrag desselben Hashs wird ersetzt.
    async fn add_access_ban(
        &self,
        identity_hash: &[u8; 32],
        oidc_identity_hash: Option<&[u8; 32]>,
        now: Millis,
        expires_at: Option<Millis>,
        reason: &str,
    ) -> Result<()>;
    /// Entfernt einen Sperreintrag samt seinen OIDC-Zuordnungen (einzige Stelle, die eine
    /// Sperre aufhebt; eine erneute Sperre verkuerzt nie).
    async fn remove_access_ban(&self, identity_hash: &[u8; 32]) -> Result<()>;
    /// Gibt es einen Sperreintrag zu diesem Hash (auch abgelaufen, bis die Bereinigung ihn
    /// loescht)? Dient der Pruefung vor dem Aufheben, damit fehlende Eintraege 404 liefern.
    async fn access_ban_exists(&self, identity_hash: &[u8; 32]) -> Result<bool>;
    /// Loescht abgelaufene Sperreintraege; liefert die Anzahl.
    async fn prune_access_bans(&self, now: Millis) -> Result<u64>;
    /// Steht die Identitaet auf der Sperrliste (nicht abgelaufen)?
    async fn is_access_banned(&self, identity_hash: &[u8; 32], now: Millis) -> Result<bool>;
    /// Steht das OIDC-Konto (Hash von Aussteller + Subject) auf der Sperrliste (nicht abgelaufen)?
    async fn is_access_oidc_banned(
        &self,
        oidc_identity_hash: &[u8; 32],
        now: Millis,
    ) -> Result<bool>;
    /// Haelt die Stimmen hinter einer Access-Decision fest (ersetzt vorhandene).
    async fn put_access_decision_votes(&self, v: &AccessDecisionVotes) -> Result<()>;
    /// Stimmen aller noch aktiven Access-Decisions (nicht entfernt, nicht abgelaufen).
    async fn list_access_decision_votes(&self, now: Millis) -> Result<Vec<AccessDecisionVotes>>;
    /// Loescht die Stimmen einer Decision.
    async fn delete_access_decision_votes(&self, decision_id: &[u8]) -> Result<()>;
    /// Loescht die Stimmen aller Decisions, die nicht mehr aktiv sind; liefert die Anzahl.
    async fn prune_access_decision_votes(&self, now: Millis) -> Result<u64>;
    /// Speichert die Verbindung zum Access-Master (kleiner Master).
    async fn put_access_link(&self, link: &AccessLink) -> Result<()>;
    /// Alle Verbindungen (kleiner Master).
    async fn list_access_links(&self) -> Result<Vec<AccessLink>>;
    /// Ersetzt Zertifikat und Schluessel einer Verbindung (Erneuerung).
    async fn update_access_link_cert(
        &self,
        peer_id: &str,
        cert_der: &[u8],
        tls_key_sealed: &[u8],
    ) -> Result<()>;
    /// Entfernt eine Verbindung.
    async fn remove_access_link(&self, peer_id: &str) -> Result<()>;
}
