//! Anfrage- und Antworttypen der Admin-API (JSON, OpenAPI-Schemas).

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::error::ApiError;
use crate::store::{
    ApiTokenRecord, ClientKind, ClientRecord, ClientStatus, PeerRecord, PeerSeq, UserRecord,
    ZoneRecord,
};
use crate::util::hex;

/// JSON-Body mit generischer Fehlerantwort.
pub struct ApiJson<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(v)) => Ok(Self(v)),
            Err(JsonRejection::MissingJsonContentType(_)) => Err(ApiError::bad_request(
                "content-type must be application/json",
            )),
            Err(_) => Err(ApiError::bad_request("invalid json body")),
        }
    }
}

/// Query-Parameter mit generischer Fehlerantwort.
pub struct ApiQuery<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(v)) => Ok(Self(v)),
            Err(_) => Err(ApiError::bad_request("invalid query parameters")),
        }
    }
}

/// Antwort von `GET /health`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Health {
    /// Immer `ok`, wenn der Master antwortet.
    pub status: String,
    /// Master-ID.
    pub master_id: String,
}

/// Zone.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ZoneView {
    /// Zone-ID.
    pub zone_id: String,
    /// Zonen-Dry-Run.
    pub dry_run: bool,
    /// Ablauf des Dry-Runs (Unix-ms).
    pub dry_run_until: Option<i64>,
    /// Erstellzeitpunkt (Unix-ms).
    pub created_at: i64,
    /// Aktuelle Decision-Version.
    pub version: u64,
}

impl From<ZoneRecord> for ZoneView {
    fn from(z: ZoneRecord) -> Self {
        Self {
            zone_id: z.zone_id,
            dry_run: z.dry_run,
            dry_run_until: z.dry_run_until,
            created_at: z.created_at,
            version: z.version,
        }
    }
}

/// Anfrage `POST /zones`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateZone {
    /// Neue Zone-ID (`[a-z0-9-]{1,64}`).
    pub zone_id: String,
    /// Policy (Standard-Policy, wenn ausgelassen).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub policy: Option<serde_json::Value>,
}

/// Anfrage der Dry-Run-Endpunkte.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DryRunRequest {
    /// Ein- oder ausschalten.
    pub enabled: bool,
    /// Ablaufzeitpunkt beim Einschalten (Unix-ms, in der Zukunft).
    #[serde(default)]
    pub until_ms: Option<i64>,
}

/// Client oder Bouncer.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientView {
    /// ID.
    pub client_id: String,
    /// `client` oder `bouncer`.
    pub kind: String,
    /// `pending`, `active` oder `suspended`.
    pub status: String,
    /// Trust-Wert.
    pub trust: f64,
    /// Dry-Run des Clients.
    pub dry_run: bool,
    /// Ablauf des Client-Dry-Runs (Unix-ms).
    pub dry_run_until: Option<i64>,
    /// Enrollment-Zeitpunkt (Unix-ms).
    pub enrolled_at: i64,
    /// Zuletzt gesehen (Unix-ms).
    pub last_seen: Option<i64>,
    /// Zuletzt gesehene Adresse (nur ab Rolle `operator`).
    pub last_addr: Option<String>,
}

impl ClientView {
    pub(crate) fn new(c: ClientRecord, with_addr: bool) -> Self {
        Self {
            client_id: c.client_id,
            kind: match c.kind {
                ClientKind::Client => "client",
                ClientKind::Bouncer => "bouncer",
            }
            .into(),
            status: match c.status {
                ClientStatus::Pending => "pending",
                ClientStatus::Active => "active",
                ClientStatus::Suspended => "suspended",
            }
            .into(),
            trust: c.trust,
            dry_run: c.dry_run,
            dry_run_until: c.dry_run_until,
            enrolled_at: c.enrolled_at,
            last_seen: c.last_seen,
            last_addr: if with_addr { c.last_addr } else { None },
        }
    }
}

/// Anfrage `POST /zones/{zone}/enrollment-tokens`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnrollmentTokenRequest {
    /// `client` oder `bouncer`.
    pub kind: String,
    /// Gueltigkeit in Sekunden (hoechstens 7 Tage).
    pub ttl_secs: u64,
}

/// Antwort mit einem Token (der Klartext ist nur in dieser Antwort enthalten).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnrollmentTokenResponse {
    /// Das Enrollment-Token.
    pub token: String,
    /// Ablaufzeitpunkt (Unix-ms).
    pub expires_at_ms: i64,
}

/// Decision.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecisionView {
    /// Decision-ID (hex, 16 Byte).
    pub decision_id: String,
    /// Zonenversion.
    pub version: u64,
    /// Ziel (`ip/praefixlaenge`).
    pub target: String,
    /// `block`, `allow` oder `observe`.
    pub action: String,
    /// `local`, `peer`, `community` oder `manual`.
    pub source: String,
    /// `none` oder `admin_wide`.
    pub override_class: String,
    /// Score.
    pub score: f32,
    /// Konfidenz.
    pub confidence: f32,
    /// Beteiligte Szenarien.
    pub scenarios: Vec<String>,
    /// Erzeugt (Unix-ms).
    pub created_at_ms: i64,
    /// Ablauf (Unix-ms).
    pub expires_at_ms: i64,
    /// Backoff-Stufe.
    pub strike: u32,
    /// Audit-Eintrag (bei manuellen Decisions).
    pub audit_id: String,
    /// Ursprungs-Master.
    pub origin_master_id: String,
    /// `false` bei beobachteten (`receive_mode = observe`) Peer-Decisions: sie werden
    /// nie durchgesetzt oder verteilt.
    pub enforced: bool,
}

impl From<swarmblock_proto::v1::DecisionBody> for DecisionView {
    fn from(d: swarmblock_proto::v1::DecisionBody) -> Self {
        use swarmblock_proto::v1::{Action, DecisionSource, OverrideClass};
        let target = d
            .target
            .as_ref()
            .and_then(|t| swarmblock_core::blocklist::ip_prefix_to_net(t).ok())
            .map_or_else(String::new, |n| n.to_string());
        Self {
            decision_id: hex(&d.decision_id),
            version: d.version,
            target,
            action: match Action::try_from(d.action) {
                Ok(Action::Block) => "block",
                Ok(Action::Allow) => "allow",
                Ok(Action::Observe) => "observe",
                _ => "unspecified",
            }
            .into(),
            source: match DecisionSource::try_from(d.source) {
                Ok(DecisionSource::Local) => "local",
                Ok(DecisionSource::Peer) => "peer",
                Ok(DecisionSource::Community) => "community",
                Ok(DecisionSource::Manual) => "manual",
                _ => "unspecified",
            }
            .into(),
            override_class: match OverrideClass::try_from(d.override_class) {
                Ok(OverrideClass::AdminWide) => "admin_wide",
                _ => "none",
            }
            .into(),
            score: d.score,
            confidence: d.confidence,
            scenarios: d.scenarios,
            created_at_ms: d.created_at_ms,
            expires_at_ms: d.expires_at_ms,
            strike: d.strike,
            audit_id: d.audit_id,
            origin_master_id: d.origin_master_id,
            enforced: true,
        }
    }
}

/// Filter und Paging fuer `GET /zones/{zone}/decisions`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DecisionQuery {
    /// Nur `block`, `allow` oder `observe`.
    pub action: Option<String>,
    /// Nur `local`, `peer`, `community` oder `manual`.
    pub source: Option<String>,
    /// Nur Decisions, die dieses Netz (CIDR oder Adresse) enthalten oder darin liegen.
    pub target: Option<String>,
    /// Nur durchgesetzte (`true`) bzw. nur beobachtete (`false`) Decisions.
    pub enforced: Option<bool>,
    /// Nur Decisions mit hoeherer Version (Cursor aus `next_after_version`).
    pub after_version: Option<u64>,
    /// Seitengroesse (Standard 100, hoechstens 1000).
    pub limit: Option<usize>,
}

/// Seite von Decisions (aufsteigend nach Version).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecisionPage {
    /// Decisions der Seite.
    pub decisions: Vec<DecisionView>,
    /// Cursor fuer die naechste Seite, wenn es weitere gibt.
    pub next_after_version: Option<u64>,
}

/// Anfrage fuer manuelle Blocks und Allows.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ManualDecisionRequest {
    /// Adresse oder CIDR-Netz.
    pub target: String,
    /// Gueltigkeit in Sekunden (Pflicht).
    pub ttl_secs: u64,
    /// Begruendung (Pflicht bei breiten Blocks).
    #[serde(default)]
    pub reason: String,
}

/// Antwort `POST .../decisions/block`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct BlockResponse {
    /// Angelegte Decisions (mehrere, wenn geschuetzte Bereiche ausgeschnitten wurden).
    pub decisions: Vec<DecisionView>,
    /// Ausgeschnittene (geschuetzte) Bereiche.
    pub cut_out: Vec<String>,
    /// Audit-Eintrag.
    pub audit_id: i64,
}

/// Antwort `PUT /allowlist` (global und zonal): die neue Allowlist und die Zahl der
/// dadurch angepassten bestehenden Block-Decisions.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AllowlistChangeBody {
    /// Eintraege.
    pub entries: Vec<String>,
    /// Zurueckgezogene Decisions (vollstaendig geschuetzt, zu viele Teile oder Peer-Quelle).
    pub decisions_revoked: u64,
    /// Durch Teilnetze ersetzte Decisions.
    pub decisions_cut: u64,
    /// Teile ersetzter Decisions, die nicht gespeichert werden konnten (siehe Audit
    /// `allowlist.adjust_part_failed`).
    pub parts_failed: u64,
}

/// Antwort `POST .../decisions/allow`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AllowResponse {
    /// Die Allow-Decision.
    pub decision: DecisionView,
    /// IDs (hex) der entfernten, vollstaendig ueberdeckten Blocks.
    pub removed_blocks: Vec<String>,
    /// Audit-Eintrag.
    pub audit_id: i64,
}

/// Allowlist (IP-Adressen oder CIDR-Netze).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AllowlistBody {
    /// Eintraege.
    pub entries: Vec<String>,
    /// Begruendung (nur Request; Pflicht fuer Eintraege breiter als /24 bzw. /64,
    /// die nur `admin` setzen darf).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Parameter fuer `GET /zones/{zone}/stats`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct StatsQuery {
    /// Zeitraum der Signalzaehler in Sekunden (Standard und Hoechstwert 86400).
    pub since_secs: Option<u64>,
}

/// Zahl der Clients je Status.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientCounts {
    /// Wartend auf Freigabe.
    pub pending: u32,
    /// Freigegeben.
    pub active: u32,
    /// Gesperrt.
    pub suspended: u32,
}

/// Zahl aktiver Decisions.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecisionCounts {
    /// Alle aktiven Decisions.
    pub total: u32,
    /// Davon Blocks.
    pub block: u32,
    /// Davon Allows.
    pub allow: u32,
    /// Davon breite Admin-Blocks.
    pub admin_wide: u32,
}

/// Eintrag der Top-Liste.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TopTarget {
    /// Ziel.
    pub target: String,
    /// Score.
    pub score: f32,
    /// Ablauf (Unix-ms).
    pub expires_at_ms: i64,
    /// Szenarien.
    pub scenarios: Vec<String>,
}

/// Signalzaehler.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignalCount {
    /// Client.
    pub client_id: String,
    /// Szenario.
    pub scenario: String,
    /// Zahl akzeptierter Signale im Zeitraum.
    pub count: u64,
}

/// Statistik einer Zone.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StatsView {
    /// Zone.
    pub zone_id: String,
    /// Erzeugt (Unix-ms).
    pub generated_at_ms: i64,
    /// Beginn des Zeitraums der Signalzaehler (Unix-ms, Bucket-genau).
    pub since_ms: i64,
    /// Clients je Status.
    pub clients: ClientCounts,
    /// Aktive Decisions.
    pub decisions: DecisionCounts,
    /// Top-Ziele aktiver Blocks nach Score (leer fuer `viewer`: nur Zaehler).
    pub top_targets: Vec<TopTarget>,
    /// Akzeptierte Signale je Client und Szenario (In-Memory, 10-Minuten-Buckets,
    /// hoechstens 24 Stunden, geht beim Neustart verloren).
    pub signals: Vec<SignalCount>,
    /// Summe der Signale.
    pub signals_total: u64,
}

/// Audit-Eintrag.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuditView {
    /// ID.
    pub id: i64,
    /// Zeitpunkt (Unix-ms).
    pub at: i64,
    /// Handelnder (Token-Name, `cli`, `system`).
    pub actor: String,
    /// Aktion.
    pub action: String,
    /// Betroffenes Objekt.
    pub target: Option<String>,
    /// Details.
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
}

/// Parameter fuer `DELETE /peers/{id}`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct RemovePeerQuery {
    /// Schluessel nicht sperren (vorlaeufige Trennung; ein erneuter Import ist danach moeglich).
    #[serde(default)]
    pub keep_key: bool,
}

/// Parameter fuer `GET /audit`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AuditQuery {
    /// Anzahl (Standard 100, hoechstens 500).
    pub limit: Option<u32>,
    /// Nur Eintraege mit kleinerer ID (Cursor aus `next_before_id`).
    pub before_id: Option<i64>,
    /// Nur diese Aktion (exakt, z. B. `decision.block`).
    pub action: Option<String>,
    /// Nur dieser Handelnde (exakt).
    pub actor: Option<String>,
    /// Nur Eintraege dieser Zone (Ziel ist die Zone oder liegt darunter).
    pub zone: Option<String>,
    /// Nur Eintraege ab diesem Zeitpunkt (Unix-ms, inklusive).
    pub since: Option<i64>,
    /// Nur Eintraege bis zu diesem Zeitpunkt (Unix-ms, inklusive).
    pub until: Option<i64>,
}

/// Seite des Audit-Logs (neueste zuerst).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuditPage {
    /// Eintraege.
    pub events: Vec<AuditView>,
    /// Cursor fuer die naechste Seite.
    pub next_before_id: Option<i64>,
}

/// API-Token (ohne Geheimnis).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiTokenView {
    /// Token-ID.
    pub token_id: String,
    /// Name.
    pub name: String,
    /// `viewer`, `operator` oder `admin`.
    pub role: String,
    /// `master` oder `zone:<id>`.
    pub scope: String,
    /// Ablauf (Unix-ms).
    pub expires_at: i64,
    /// Erstellt (Unix-ms).
    pub created_at: i64,
    /// Zuletzt verwendet (Unix-ms).
    pub last_used_at: Option<i64>,
    /// Widerrufen (Unix-ms).
    pub revoked_at: Option<i64>,
}

impl From<ApiTokenRecord> for ApiTokenView {
    fn from(t: ApiTokenRecord) -> Self {
        Self {
            token_id: t.token_id,
            name: t.name,
            role: t.role.as_str().into(),
            scope: t.scope.to_text(),
            expires_at: t.expires_at,
            created_at: t.created_at,
            last_used_at: t.last_used_at,
            revoked_at: t.revoked_at,
        }
    }
}

/// Anfrage `POST /api-tokens`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateApiToken {
    /// Name (`[a-z0-9][a-z0-9._-]{0,63}`, Audit-Akteur).
    pub name: String,
    /// `viewer`, `operator` oder `admin`.
    pub role: String,
    /// `master` oder `zone:<id>`.
    pub scope: String,
    /// Gueltigkeit in Sekunden (hoechstens 365 Tage).
    pub ttl_secs: u64,
}

/// Antwort `POST /api-tokens` (der Klartext ist nur hier enthalten).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreatedApiToken {
    /// Der Token-Klartext.
    pub token: String,
    /// Metadaten.
    pub info: ApiTokenView,
}

/// Peer (Master-zu-Master-Verbindung, 6.4). Die gepinnten Daten (CA, Public Key)
/// erscheinen nur als Fingerprints zum Out-of-band-Abgleich.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PeerView {
    /// Peer-ID (= Master-ID des Peers).
    pub peer_id: String,
    /// `host:port` des Peer-Listeners.
    pub endpoint: String,
    /// Erwarteter TLS-Servername.
    pub tls_server_name: String,
    /// Betreiber-ID.
    pub operator_id: Option<String>,
    /// Freiwillige Canary-Teilmenge (nur `downstream_submaster`, 5.8).
    #[serde(default)]
    pub canary: bool,
    /// `peer`, `upstream_community` oder `downstream_submaster`.
    pub role: String,
    /// `untrusted`, `observer`, `trusted` oder `core`.
    pub trust_level: String,
    /// Dynamischer Trust-Wert.
    pub trust_score: f64,
    /// Senden an den Peer.
    pub send_enabled: bool,
    /// `apply`, `observe` oder `none`.
    pub receive_mode: String,
    /// Annahme-Policy.
    #[schema(value_type = Object)]
    pub accept_policy: serde_json::Value,
    /// Weiterleitungs-Policy.
    #[schema(value_type = Object)]
    pub forward_policy: serde_json::Value,
    /// Rate-Limits.
    #[schema(value_type = Object)]
    pub rate_limits: serde_json::Value,
    /// Aktiviert.
    pub enabled: bool,
    /// Importzeitpunkt (Unix-ms).
    pub created_at: i64,
    /// BLAKE3-Fingerprint der gepinnten CA (hex) zum Out-of-band-Abgleich.
    pub ca_fingerprint: String,
    /// Key-ID des gepinnten hybriden Public Keys (hex) zum Out-of-band-Abgleich.
    pub key_id: String,
    /// Fingerprint des Leaf-Zertifikats aus dem Angebot (hex; informativ).
    pub cert_fingerprint: Option<String>,
    /// Besteht gerade eine Session?
    pub connected: bool,
    /// Zuletzt vergebene ausgehende Sequenznummer.
    pub out_seq: u64,
    /// Hoechste gesehene eingehende Sequenznummer.
    pub in_seq: u64,
    /// Bewertete eingehende Decisions seit dem Start nach Ergebnis (`applied`,
    /// `observed`, `pending`, `duplicate` oder Ablehnungsgrund).
    pub decision_results: std::collections::BTreeMap<String, u64>,
    /// Aktive, von diesem Peer durchgesetzte Decisions.
    pub active_applied: u64,
    /// Aktive, nur beobachtete Decisions dieses Peers.
    pub active_observed: u64,
    /// Hinweise zur Konfiguration, z. B. `receive_mode = apply` ohne `operator_id`
    /// (der Peer zaehlt im Quorum als eigene Stimme).
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl PeerView {
    /// Sicht auf einen Peer samt Laufzeitinformationen.
    #[must_use]
    pub fn new(
        p: &PeerRecord,
        connected: bool,
        seq: PeerSeq,
        stats: &crate::peer::PeerStats,
        active: (u64, u64),
    ) -> Self {
        let json = |t: &str| serde_json::from_str(t).unwrap_or(serde_json::Value::Null);
        Self {
            peer_id: p.peer_id.clone(),
            endpoint: p.endpoint.clone(),
            tls_server_name: p.tls_server_name.clone(),
            operator_id: p.operator_id.clone(),
            canary: p.canary,
            role: p.role.as_str().into(),
            trust_level: p.trust_level.as_str().into(),
            trust_score: p.trust_score,
            send_enabled: p.send_enabled,
            receive_mode: p.receive_mode.as_str().into(),
            accept_policy: json(&p.accept_policy_json),
            forward_policy: json(&p.forward_policy_json),
            rate_limits: json(&p.rate_limits_json),
            enabled: p.enabled,
            created_at: p.created_at,
            ca_fingerprint: hex(&swarmblock_core::channel_binding::cert_fingerprint(
                &p.ca_cert_der,
            )),
            key_id: hex(&p.key_id),
            cert_fingerprint: p.cert_fingerprint.as_ref().map(|f| hex(f)),
            connected,
            out_seq: seq.out_seq,
            in_seq: seq.in_seq,
            decision_results: stats
                .decisions
                .iter()
                .map(|(k, v)| ((*k).to_owned(), *v))
                .collect(),
            active_applied: active.0,
            active_observed: active.1,
            warnings: crate::peer::apply_without_operator(p)
                .map(str::to_owned)
                .into_iter()
                .collect(),
        }
    }
}

/// Anfrage `POST /peers`: importiert ein Peer-Angebot (`swarmblock-master peer export`).
/// Nicht angegebene Einstellungen sind restriktiv: Rolle `peer`, `untrusted`,
/// kein Senden, Empfang `none`; `enabled` ist standardmaessig `true`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImportPeerRequest {
    /// Das Peer-Angebot (base64-JSON oder JSON), oeffentlich, nicht geheim.
    pub offer: String,
    /// Rolle.
    #[serde(default)]
    pub role: Option<String>,
    /// Vertrauensstufe.
    #[serde(default)]
    pub trust_level: Option<String>,
    /// Trust-Wert.
    #[serde(default)]
    pub trust_score: Option<f64>,
    /// Senden an den Peer.
    #[serde(default)]
    pub send_enabled: Option<bool>,
    /// Empfangsmodus.
    #[serde(default)]
    pub receive_mode: Option<String>,
    /// Betreiber-ID.
    #[serde(default)]
    pub operator_id: Option<String>,
    /// Canary-Teilmenge (nur `downstream_submaster`).
    #[serde(default)]
    pub canary: Option<bool>,
    /// Annahme-Policy (JSON-Objekt).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub accept_policy: Option<serde_json::Value>,
    /// Weiterleitungs-Policy (JSON-Objekt).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub forward_policy: Option<serde_json::Value>,
    /// Rate-Limits (JSON-Objekt).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rate_limits: Option<serde_json::Value>,
    /// Aktiviert.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Anfrage `PUT /peers/{id}`: nur angegebene Felder werden geaendert. Ein leerer
/// `operator_id` loescht die Betreiber-ID.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdatePeerRequest {
    /// Neuer Endpoint `host:port`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Neuer TLS-Servername.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Betreiber-ID.
    #[serde(default)]
    pub operator_id: Option<String>,
    /// Canary-Teilmenge (nur `downstream_submaster`).
    #[serde(default)]
    pub canary: Option<bool>,
    /// Rolle.
    #[serde(default)]
    pub role: Option<String>,
    /// Vertrauensstufe.
    #[serde(default)]
    pub trust_level: Option<String>,
    /// Trust-Wert.
    #[serde(default)]
    pub trust_score: Option<f64>,
    /// Senden.
    #[serde(default)]
    pub send_enabled: Option<bool>,
    /// Empfangsmodus.
    #[serde(default)]
    pub receive_mode: Option<String>,
    /// Annahme-Policy.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub accept_policy: Option<serde_json::Value>,
    /// Weiterleitungs-Policy.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub forward_policy: Option<serde_json::Value>,
    /// Rate-Limits.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rate_limits: Option<serde_json::Value>,
}

/// Anfrage `POST /peers/{id}/dispute`: Einspruch gegen eine Community-Decision
/// (Gegen-Evidenz, 5.8); der Peer muss die Rolle `upstream_community` haben.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DisputeRequest {
    /// Betroffene IP oder CIDR-Netz (muss im Ziel der Community-Decision liegen).
    pub target: String,
    /// `decision_id` der Community-Decision (hex, 16 Byte).
    pub community_decision_id: String,
    /// Grund (hoechstens 256 Zeichen).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request for `POST /community/decisions/{id}/withdraw`: admin withdrawal of a
/// community decision (without trust penalties for the contributors).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityWithdrawRequest {
    /// Reason recorded in the audit log (at most 256 characters).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Offener Kandidat der Community (noch kein Quorum).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityCandidateView {
    /// Ziel.
    pub target: String,
    /// Zahl unabhaengiger Stimmen.
    pub voters: usize,
    /// Summe der gewichteten Stimmen.
    pub weight: f64,
}

/// Ein Dispute zu einer Community-Decision.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityDisputeView {
    /// Betreiber des Einspruchs.
    pub operator_id: String,
    /// Direkter Absender.
    pub peer_id: String,
    /// Zeitpunkt (Unix-ms).
    pub at: i64,
    /// Grund.
    pub reason: String,
    /// Gewicht der Stimme.
    pub weight: f64,
    /// Wegen eines falschen Disputes mit Trust-Abzug belegt.
    pub penalized: bool,
    /// Automatischer Dispute (lokaler Treffer des Absenders): nur Hinweis, zaehlt nicht.
    #[serde(default)]
    pub automatic: bool,
}

/// Community-Decision (Canary, verteilt oder zurueckgezogen).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityDecisionView {
    /// `decision_id` der Canary-Fassung (hex).
    pub observe_id: String,
    /// `decision_id` der hochgestuften Fassung (hex).
    pub block_id: String,
    /// Ziel.
    pub target: String,
    /// `canary`, `distributed` oder `withdrawn`.
    pub state: String,
    /// Entstehung (Unix-ms).
    pub created_at: i64,
    /// Ende der Beobachtungszeit (Unix-ms).
    pub canary_until: i64,
    /// Hochstufung (Unix-ms).
    pub promoted_at: Option<i64>,
    /// Ablauf (Unix-ms).
    pub expires_at: i64,
    /// Score.
    pub score: f32,
    /// Konfidenz.
    pub confidence: f32,
    /// Szenarien.
    pub scenarios: Vec<String>,
    /// `operator_id`s der beteiligten Stimmen.
    pub contributors: Vec<String>,
    /// Erster Dispute (Unix-ms).
    pub disputed_at: Option<i64>,
    /// Verteilung pausiert bis (Unix-ms; 0 = nicht pausiert).
    pub paused_until: i64,
    /// Spaete unabhaengige Bestaetigung nach einem Dispute (Unix-ms).
    pub confirmed_at: Option<i64>,
    /// Zurueckgezogen (Unix-ms).
    pub withdrawn_at: Option<i64>,
    /// Grund des Zurueckziehens.
    pub withdrawn_reason: Option<String>,
    /// Disputes.
    pub disputes: Vec<CommunityDisputeView>,
    /// Zahl spaeter Bestaetigungen.
    pub confirmations: usize,
    /// Bestaetigt, aber durch manuelles Dispute-Quorum markiert: Admin-Pruefung noetig.
    #[serde(default)]
    pub review_needed: bool,
}

/// Antwort `GET /community`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityStatusView {
    /// Rolle `community` aktiv?
    pub enabled: bool,
    /// Offene Kandidaten.
    pub candidates: Vec<CommunityCandidateView>,
    /// Community-Decisions (neueste zuerst).
    pub decisions: Vec<CommunityDecisionView>,
}

impl From<crate::peer::CommunityStatus> for CommunityStatusView {
    fn from(s: crate::peer::CommunityStatus) -> Self {
        Self {
            enabled: s.enabled,
            candidates: s
                .candidates
                .into_iter()
                .map(|c| CommunityCandidateView {
                    target: c.target,
                    voters: c.voters,
                    weight: c.weight,
                })
                .collect(),
            decisions: s
                .decisions
                .into_iter()
                .map(|d| CommunityDecisionView {
                    observe_id: hex(&d.record.observe_id),
                    block_id: hex(&d.record.block_id),
                    target: d.record.target,
                    state: d.record.state.as_str().into(),
                    created_at: d.record.created_at,
                    canary_until: d.record.canary_until,
                    promoted_at: d.record.promoted_at,
                    expires_at: d.record.expires_at,
                    score: d.record.score,
                    confidence: d.record.confidence,
                    scenarios: d.record.scenarios,
                    contributors: d.record.contributors,
                    disputed_at: d.record.disputed_at,
                    paused_until: d.record.paused_until,
                    confirmed_at: d.record.confirmed_at,
                    withdrawn_at: d.record.withdrawn_at,
                    withdrawn_reason: d.record.withdrawn_reason,
                    disputes: d
                        .disputes
                        .into_iter()
                        .map(|e| CommunityDisputeView {
                            operator_id: e.operator_id,
                            peer_id: e.peer_id,
                            at: e.at,
                            reason: e.reason,
                            weight: e.weight,
                            penalized: e.penalized,
                            automatic: e.automatic,
                        })
                        .collect(),
                    confirmations: d.confirmations,
                    review_needed: d.record.review_needed,
                })
                .collect(),
        }
    }
}

/// Antwort `POST /peers/{id}/withdraw`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WithdrawResponse {
    /// Zahl zurueckgezogener Decisions.
    pub withdrawn: usize,
}

/// Anfrage `PUT /peers/{id}/enabled`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PeerEnabledRequest {
    /// Aktivieren oder deaktivieren (Deaktivieren trennt laufende Streams).
    pub enabled: bool,
}

/// Anmeldedaten (`POST /session/login`).
#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    /// Benutzername.
    pub name: String,
    /// Passwort.
    pub password: String,
    /// TOTP-Code (6 Stellen).
    pub totp_code: String,
}

/// Der authentifizierte Aufrufer (`GET /me`, Antwort von `POST /session/login`).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Me {
    /// `token` oder `session`.
    pub kind: String,
    /// Token- bzw. Benutzername.
    pub name: String,
    /// `viewer`, `operator` oder `admin`.
    pub role: String,
    /// `master` oder `zone:<id>`.
    pub scope: String,
    /// Ablauf des Tokens bzw. (absolut) der Session (Unix-ms).
    pub expires_at: i64,
    /// Inaktivitaets-Timeout der Session in Sekunden (nur Sessions).
    pub idle_timeout_secs: Option<i64>,
    /// CSRF-Token fuer schreibende Anfragen (nur Sessions): Header `X-CSRF-Token`.
    pub csrf_token: Option<String>,
}

/// Effektiver Master-Dry-Run (`GET /master/dry-run`).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MasterDryRun {
    /// Eingeschaltet.
    pub enabled: bool,
    /// Ablaufzeitpunkt (Unix-ms), falls gesetzt.
    pub until_ms: Option<i64>,
}

/// Panel-Benutzer (ohne Geheimnisse).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UserView {
    /// Name.
    pub name: String,
    /// `viewer`, `operator` oder `admin`.
    pub role: String,
    /// `master` oder `zone:<id>`.
    pub scope: String,
    /// Gesperrt.
    pub disabled: bool,
    /// Erstellt (Unix-ms).
    pub created_at: i64,
    /// Letzter Login (Unix-ms).
    pub last_login: Option<i64>,
}

impl From<UserRecord> for UserView {
    fn from(u: UserRecord) -> Self {
        Self {
            name: u.name,
            role: u.role.as_str().into(),
            scope: u.scope.to_text(),
            disabled: u.disabled,
            created_at: u.created_at,
            last_login: u.last_login,
        }
    }
}

/// Anfrage `POST /users`.
#[derive(Deserialize, ToSchema)]
pub struct CreateUser {
    /// Name (`[a-z0-9._-]{1,64}`).
    pub name: String,
    /// Anfangspasswort (mindestens 12 Zeichen).
    pub password: String,
    /// `viewer`, `operator` oder `admin`.
    pub role: String,
    /// `master` oder `zone:<id>`.
    pub scope: String,
}

/// Antwort `POST /users` (TOTP-Daten sind nur hier sichtbar).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreatedUser {
    /// Der angelegte Benutzer.
    pub user: UserView,
    /// `otpauth://`-URI fuer die Authenticator-App.
    pub totp_uri: String,
    /// TOTP-Geheimnis in Base32.
    pub totp_secret: String,
}

/// Anfrage `PUT /users/{name}/disabled`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DisabledRequest {
    /// Benutzer sperren (`true`) oder entsperren (`false`).
    pub disabled: bool,
}
