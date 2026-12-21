//! Scoring-Modell (TECH_STACK 5.3 bis 5.6): reine Domänenlogik ohne IO.
//!
//! Zeit wird immer als Parameter übergeben ([`UnixSecs`], Sekunden seit
//! Unix-Epoche); das Modul liest keine Uhr und ist deterministisch testbar.
//!
//! Bausteine:
//! * [`ZonePolicy`] - Konfiguration mit Defaults und Validierung.
//! * [`KTracker`] - Quorum-`k` aus der Zahl aktiver Clients, mit Hysterese.
//! * [`ScoreBoard`] - Beobachtungen, Dedup, Score, Decision-Vorschläge,
//!   harte Schlüsselobergrenze.
//! * [`next_ttl`] - exponentieller Backoff.
//! * [`aggregate_prefixes`] - Präfix-Aggregation (nie breiter /24 bzw. /64).
//! * [`TrustLedger`] - Client-Reputation.
//!
//! # Definitionen
//!
//! * Score eines Schlüssels:
//!   `Σ_c min(cap, Σ_s count_s * w_s * 0.5^(age_s / half_life_s)) * trust(c)`
//!   über Beobachtungen im Fenster; `trust(c)` wird auf `[0, max_trust]`
//!   begrenzt. Nur Clients mit Beitrag > 0 zählen als `distinct_clients`.
//! * `confidence`: Clients werden zu Unabhängigkeitsgruppen zusammengefasst
//!   (gleiches Client-Subnetz ODER gleiches bekanntes ASN, transitiv).
//!   `confidence = 1 - (Score der stärksten Gruppe / Gesamtscore)` in
//!   `[0, 1]`: 0, wenn alles aus einer Gruppe stammt; nähert sich 1 bei
//!   vielen gleich starken, unabhängigen Gruppen.
//! * Hysterese (`KTracker`): Wechsel auf eine höhere Stufe sofort, sobald
//!   `active >= Stufen-Minimum`. Wechsel nach unten erst, wenn `active`
//!   mindestens `k_hysteresis` unter dem Minimum der aktuellen Stufe liegt
//!   (`min - active >= k_hysteresis`); dann gilt die höchste Stufe, deren
//!   Minimum `<= active` ist.
//! * Blockumfang: Gezählt wird immer pro [`aggregation_key`] (IPv6: /64).
//!   Bei IPv6 wird das /64 nur vorgeschlagen, wenn ALLE beitragenden
//!   Szenarien `Slash64` sind; sonst gilt `Single`. Bei `Single` enthält
//!   [`DecisionProposal::targets`] alle im Fenster beobachteten, beitragenden
//!   Einzeladressen (/128) des Schlüssels, dedupliziert und sortiert. Es sind
//!   höchstens `max_targets_per_key` Adressen (Auswahl nach höchstem
//!   Beitrag, Tie-Break nach Adresse). Jeder Beobachtungseintrag hält
//!   höchstens `max_targets_per_key` Adressen mit Meldungszähler; sein Beitrag
//!   wird anteilig nach Meldungen je Adresse verteilt (Score/Zählung bleiben
//!   pro /64 und Dedup-Bucket unverändert). Werden Adressen verworfen oder
//!   gekürzt, ist
//!   [`DecisionProposal::targets_truncated`] gesetzt. Nie werden größere
//!   Netze als das /64 vorgeschlagen.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::net::{aggregation_key, normalize_ip};

/// Sekunden seit Unix-Epoche.
pub type UnixSecs = i64;

/// Größter zulässiger Dauerwert in Sekunden (rund 10 Jahre); verhindert
/// Überläufe.
const MAX_SECS: u64 = 315_360_000;

/// Fehler des Scoring-Moduls.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ScoringError {
    /// Policy verletzt eine Invariante.
    #[error("ungültige Policy: {0}")]
    InvalidPolicy(String),
    /// Szenario ist in der Policy nicht definiert.
    #[error("unbekanntes Szenario: {0}")]
    UnknownScenario(String),
    /// Ein Gleitkommawert ist nicht endlich (NaN/Inf).
    #[error("nicht endlicher Wert: {0}")]
    NonFinite(&'static str),
}

fn secs_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// Sperrumfang eines Szenarios (relevant bei IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockScope {
    /// Nur die Einzeladresse sperren.
    #[default]
    Single,
    /// Das gesamte /64 (IPv6) sperren.
    Slash64,
}

/// Parameter eines Szenarios.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioPolicy {
    /// Basisgewicht `w_s` (> 0).
    pub weight: f64,
    /// Halbwertszeit des Decays in Sekunden.
    pub half_life_secs: u64,
    /// Sperrumfang.
    #[serde(default)]
    pub block_scope: BlockScope,
}

/// Trust-Parameter (5.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustPolicy {
    /// Start-Trust eines neuen Clients.
    pub initial_trust: f64,
    /// Zuwachs pro zählender Bestätigung (gleicher Betreiber).
    pub gain_per_confirmation: f64,
    /// Faktor auf den Zuwachs bei Bestätigung durch anderen Betreiber.
    pub other_operator_factor: f64,
    /// Maximaler Zuwachs pro Zeitraum und Client.
    pub gain_cap_per_period: f64,
    /// Länge des Zeitraums in Sekunden (feste Raster-Perioden).
    pub period_secs: u64,
    /// Höchstzahl zählender Bestätigungen pro bestätigender Quelle
    /// (`client_id`) je Zeitraum und bestätigtem Client.
    pub max_confirmations_per_source: u32,
    /// Sperrfrist nach Anomalie in Sekunden (kein Trust-Zuwachs).
    pub lockout_secs: u64,
    /// Trust-Abzug pro Anomalie.
    pub penalty: f64,
    /// `true`: Bestätigung zählt nur bei anderem Subnetz UND anderem ASN;
    /// `false`: Subnetz ODER ASN genügt.
    pub require_both: bool,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            initial_trust: 0.1,
            gain_per_confirmation: 0.02,
            other_operator_factor: 2.0,
            gain_cap_per_period: 0.1,
            period_secs: 86_400,
            max_confirmations_per_source: 3,
            lockout_secs: 7 * 86_400,
            penalty: 0.2,
            require_both: false,
        }
    }
}

/// Zonen-Policy (5.3 bis 5.6). Alle Dauern in Sekunden.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ZonePolicy {
    /// Score-Schwelle `T_local`.
    pub t_local: f64,
    /// Stufen `(min_active_clients, k)`, aufsteigend; erste Stufe ab 0.
    pub k_tiers: Vec<(u32, u32)>,
    /// Hysterese in Clients (siehe Moduldoku).
    pub k_hysteresis: u32,
    /// Bewertungsfenster.
    pub window_secs: u64,
    /// Mindestverteilung der Beobachtungen im Fenster.
    pub min_span_secs: u64,
    /// Deckel des Beitrags eines Clients (vor Trust-Gewichtung).
    pub per_client_cap: f64,
    /// Länge eines Dedup-Buckets.
    pub dedup_bucket_secs: u64,
    /// Zählende Meldungen je `(client, key, scenario, bucket)`.
    pub max_count_per_bucket: u32,
    /// Szenario-Tabelle.
    pub scenarios: BTreeMap<String, ScenarioPolicy>,
    /// Basis-TTL der ersten Decision.
    pub ttl_base_secs: u64,
    /// Maximale TTL.
    pub ttl_max_secs: u64,
    /// Backoff-Faktor (>= 2; Standard 4: 1 h, 4 h, 16 h).
    pub backoff_factor: u32,
    /// Ab diesem Trust gilt ein Client als "nicht neu" (Sybil-Schutz).
    pub new_client_trust_threshold: f64,
    /// Obergrenze des Trusts.
    pub max_trust: f64,
    /// Trust-Parameter.
    pub trust: TrustPolicy,
    /// Mindestzahl Einzel-IPs mit Decision je Präfix für Aggregation.
    pub min_distinct_ips_per_prefix: u32,
    /// Faktor auf `t_local` für die Summen-Schwelle der Aggregation.
    pub prefix_threshold_factor: f64,
    /// Harte Obergrenze für Schlüssel pro Board.
    pub max_keys: usize,
    /// Mindest-`k` und Mindestzahl Clients für ein volles Quorum
    /// (`single_source = false`); laut 5.3 mindestens 2.
    pub full_quorum_k: u32,
    /// Höchstzahl vorgeschlagener Einzeladressen je Schlüssel (>= 1).
    pub max_targets_per_key: usize,
    /// Einzel-Client-Modus (Opt-in, Standard `false`): Ein einzelner lokaler
    /// Client darf allein eine Decision auslösen (nur sinnvoll für Zonen mit
    /// einem Host). Dafür muss `max_trust * per_client_cap >= t_local` gelten;
    /// die Kopplung `aggregate_max_score + max_trust * per_client_cap < t_local`
    /// entfällt. Fremdsignale (Peer-Aggregate) zählen in diesem Modus nie zum
    /// Score, unabhängig von der Anzahl lokaler Clients. Solche Decisions haben `k = 1`, sind nicht
    /// `shareable` und verlassen die Zone nie. Wächst die Zone in eine
    /// `k_tiers`-Stufe mit `k >= 2`, lösen einzelne Clients nichts mehr aus.
    pub allow_single_client: bool,
    /// Bewertung fremder Decisions von Peers (5.7, Quorum auf Peer-Ebene).
    pub peer: PeerPolicy,
}

/// Quorum auf Peer-Ebene je Zone (5.7): wann fremde Decisions von Peers in
/// diese Zone übernommen werden.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeerPolicy {
    /// Mindestzahl unabhängiger Stimmen (Betreiber bzw. Origin-Master) ohne
    /// `single_source`.
    pub k_peer: u32,
    /// Schwelle `T_peer` für die Summe der gewichteten Beiträge.
    pub t_peer: f64,
    /// Höchstgewicht eines Beitrags mit `single_source = true`.
    pub single_source_weight: f64,
    /// Zeitfenster, in dem Beiträge zusammen zählen.
    pub window_secs: u64,
    /// Höchste TTL übernommener Peer-Decisions dieser Zone.
    pub max_ttl_secs: u64,
    /// Höchstzahl gleichzeitig gesammelter Beiträge (Speicherbegrenzung).
    pub max_entries: usize,
    /// Lokaler Score desselben Ziels wird zur Summe addiert.
    pub include_local_score: bool,
    /// Gewicht eines Aggregats (Faktor auf `trust(peer)`), siehe
    /// [`ScoreBoard::evaluate_with_external`].
    pub aggregate_weight: f64,
    /// Obergrenze des gesamten Fremd-Aggregat-Beitrags je Ziel im lokalen Score.
    pub aggregate_max_score: f64,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self {
            k_peer: 2,
            t_peer: 1.0,
            single_source_weight: 0.1,
            window_secs: 3_600,
            max_ttl_secs: 86_400,
            max_entries: 10_000,
            include_local_score: false,
            aggregate_weight: 0.5,
            aggregate_max_score: 1.0,
        }
    }
}

impl PeerPolicy {
    /// Prüft die Invarianten.
    ///
    /// # Errors
    /// [`ScoringError::InvalidPolicy`] bzw. [`ScoringError::NonFinite`].
    pub fn validate(&self) -> Result<(), ScoringError> {
        check_pos("peer.t_peer", self.t_peer)?;
        if !self.single_source_weight.is_finite() {
            return Err(ScoringError::NonFinite("peer.single_source_weight"));
        }
        if self.single_source_weight < 0.0 {
            return Err(invalid("peer.single_source_weight muss >= 0 sein"));
        }
        if self.k_peer == 0 {
            return Err(invalid("peer.k_peer muss >= 1 sein"));
        }
        check_secs("peer.window_secs", self.window_secs)?;
        check_secs("peer.max_ttl_secs", self.max_ttl_secs)?;
        if self.max_entries == 0 {
            return Err(invalid("peer.max_entries muss >= 1 sein"));
        }
        for (name, v) in [
            ("peer.aggregate_weight", self.aggregate_weight),
            ("peer.aggregate_max_score", self.aggregate_max_score),
        ] {
            if !v.is_finite() {
                return Err(ScoringError::NonFinite(name));
            }
            if v < 0.0 {
                return Err(invalid("peer.aggregate_* muss >= 0 sein"));
            }
        }
        Ok(())
    }
}

impl Default for ZonePolicy {
    fn default() -> Self {
        let mut scenarios = BTreeMap::new();
        // Platzhalter-Szenarien; echte Tabelle kommt aus der Zonen-Konfiguration.
        scenarios.insert(
            "ssh-bruteforce".to_owned(),
            ScenarioPolicy {
                weight: 1.0,
                half_life_secs: 3_600,
                block_scope: BlockScope::Single,
            },
        );
        scenarios.insert(
            "http-exploit".to_owned(),
            ScenarioPolicy {
                weight: 2.0,
                half_life_secs: 7_200,
                block_scope: BlockScope::Slash64,
            },
        );
        Self {
            t_local: 3.0,
            k_tiers: vec![(0, 1), (5, 2), (20, 3)],
            k_hysteresis: 2,
            window_secs: 3_600,
            min_span_secs: 300,
            per_client_cap: 2.0,
            dedup_bucket_secs: 300,
            max_count_per_bucket: 3,
            scenarios,
            ttl_base_secs: 3_600,
            ttl_max_secs: 7 * 86_400,
            backoff_factor: 4,
            new_client_trust_threshold: 0.3,
            max_trust: 0.9,
            trust: TrustPolicy::default(),
            min_distinct_ips_per_prefix: 5,
            prefix_threshold_factor: 2.0,
            max_keys: 100_000,
            full_quorum_k: 2,
            max_targets_per_key: 16,
            allow_single_client: false,
            peer: PeerPolicy::default(),
        }
    }
}

fn invalid(msg: &str) -> ScoringError {
    ScoringError::InvalidPolicy(msg.to_owned())
}

fn check_pos(name: &'static str, v: f64) -> Result<(), ScoringError> {
    if !v.is_finite() {
        return Err(ScoringError::NonFinite(name));
    }
    if v <= 0.0 {
        return Err(ScoringError::InvalidPolicy(format!("{name} muss > 0 sein")));
    }
    Ok(())
}

fn check_secs(name: &str, v: u64) -> Result<(), ScoringError> {
    if v == 0 || v > MAX_SECS {
        return Err(ScoringError::InvalidPolicy(format!(
            "{name} muss in 1..={MAX_SECS} liegen"
        )));
    }
    Ok(())
}

impl ZonePolicy {
    /// Prüft alle Invarianten.
    ///
    /// # Errors
    /// [`ScoringError::InvalidPolicy`] bzw. [`ScoringError::NonFinite`].
    pub fn validate(&self) -> Result<(), ScoringError> {
        check_pos("t_local", self.t_local)?;
        check_pos("per_client_cap", self.per_client_cap)?;
        check_pos("max_trust", self.max_trust)?;
        check_pos(
            "new_client_trust_threshold",
            self.new_client_trust_threshold,
        )?;
        check_pos(
            "trust.gain_per_confirmation",
            self.trust.gain_per_confirmation,
        )?;
        check_pos("trust.gain_cap_per_period", self.trust.gain_cap_per_period)?;
        check_pos("trust.penalty", self.trust.penalty)?;
        if !self.trust.initial_trust.is_finite() {
            return Err(ScoringError::NonFinite("trust.initial_trust"));
        }
        if !self.trust.other_operator_factor.is_finite() {
            return Err(ScoringError::NonFinite("trust.other_operator_factor"));
        }
        if !self.prefix_threshold_factor.is_finite() {
            return Err(ScoringError::NonFinite("prefix_threshold_factor"));
        }

        // k-Stufen
        let Some(first) = self.k_tiers.first() else {
            return Err(invalid("k_tiers darf nicht leer sein"));
        };
        if first.0 != 0 {
            return Err(invalid("erste k-Stufe muss bei 0 aktiven Clients beginnen"));
        }
        for w in self.k_tiers.windows(2) {
            if w[1].0 <= w[0].0 {
                return Err(invalid("k_tiers müssen strikt aufsteigend sein"));
            }
            if w[1].1 < w[0].1 {
                return Err(invalid("k darf über die Stufen nicht sinken"));
            }
        }
        if self.k_tiers.iter().any(|t| t.1 == 0) {
            return Err(invalid("k muss >= 1 sein"));
        }

        check_secs("window_secs", self.window_secs)?;
        check_secs("dedup_bucket_secs", self.dedup_bucket_secs)?;
        check_secs("ttl_base_secs", self.ttl_base_secs)?;
        check_secs("ttl_max_secs", self.ttl_max_secs)?;
        check_secs("trust.period_secs", self.trust.period_secs)?;
        if self.min_span_secs > self.window_secs {
            return Err(invalid(
                "min_span_secs darf window_secs nicht überschreiten",
            ));
        }
        if self.ttl_max_secs < self.ttl_base_secs {
            return Err(invalid("ttl_max_secs muss >= ttl_base_secs sein"));
        }
        if self.trust.lockout_secs > MAX_SECS {
            return Err(invalid("trust.lockout_secs zu groß"));
        }
        if self.backoff_factor < 2 {
            return Err(invalid("backoff_factor muss >= 2 sein"));
        }
        if self.max_count_per_bucket == 0 {
            return Err(invalid("max_count_per_bucket muss >= 1 sein"));
        }
        if self.max_keys == 0 {
            return Err(invalid("max_keys muss >= 1 sein"));
        }
        if self.full_quorum_k < 2 {
            return Err(invalid("full_quorum_k muss >= 2 sein"));
        }
        if self.min_distinct_ips_per_prefix < 2 {
            return Err(invalid("min_distinct_ips_per_prefix muss >= 2 sein"));
        }
        if self.prefix_threshold_factor < 1.0 {
            return Err(invalid("prefix_threshold_factor muss >= 1 sein"));
        }
        if self.trust.max_confirmations_per_source == 0 {
            return Err(invalid("trust.max_confirmations_per_source muss >= 1 sein"));
        }
        if self.trust.other_operator_factor < 1.0 {
            return Err(invalid("trust.other_operator_factor muss >= 1 sein"));
        }
        if !(0.0..=1.0).contains(&self.max_trust) {
            return Err(invalid("max_trust muss in (0, 1] liegen"));
        }
        if self.new_client_trust_threshold > self.max_trust {
            return Err(invalid(
                "new_client_trust_threshold darf max_trust nicht überschreiten",
            ));
        }
        if !(0.0..=self.max_trust).contains(&self.trust.initial_trust) {
            return Err(invalid("trust.initial_trust muss in [0, max_trust] liegen"));
        }

        if self.max_targets_per_key == 0 {
            return Err(invalid("max_targets_per_key muss >= 1 sein"));
        }
        self.peer.validate()?;
        let single_client_max = self.max_trust * self.per_client_cap;
        if self.allow_single_client {
            // Einzel-Client-Modus: Ein Client muss die Schwelle allein erreichen können,
            // sonst bleibt der Schalter wirkungslos. Fremdsignale werden bei < 2 lokalen
            // Clients in der Bewertung ignoriert, auch bei zwei oder mehr lokalen Clients
            // (siehe `evaluate_with_external`).
            if single_client_max < self.t_local {
                return Err(invalid(&format!(
                    "allow_single_client: max_trust * per_client_cap ({single_client_max}) muss >= t_local ({}) sein; per_client_cap oder max_trust erhöhen bzw. t_local senken",
                    self.t_local
                )));
            }
        } else if self.peer.aggregate_max_score + single_client_max >= self.t_local {
            // Fremd-Aggregate dürfen zusammen mit dem stärksten einzelnen lokalen Client
            // (`per_client_cap * max_trust`) die Schwelle nie erreichen: Ein Fremdsignal
            // ersetzt so nie die lokale Evidenz.
            return Err(invalid(&format!(
                "peer.aggregate_max_score ({}) + max_trust * per_client_cap ({}) muss < t_local ({}) sein",
                self.peer.aggregate_max_score, single_client_max, self.t_local
            )));
        }
        if self.scenarios.is_empty() {
            return Err(invalid("mindestens ein Szenario erforderlich"));
        }
        for (name, s) in &self.scenarios {
            if name.is_empty() {
                return Err(invalid("Szenario-Name darf nicht leer sein"));
            }
            check_pos("scenario.weight", s.weight)?;
            check_secs("scenario.half_life_secs", s.half_life_secs)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// KTracker
// ---------------------------------------------------------------------------

/// Leitet das Quorum `k` aus der Zahl aktiver Clients ab (mit Hysterese).
#[derive(Debug, Clone)]
pub struct KTracker {
    tiers: Vec<(u32, u32)>,
    hysteresis: u32,
    idx: usize,
}

impl KTracker {
    /// Erzeugt einen Tracker auf der untersten Stufe.
    ///
    /// # Errors
    /// Bei ungültigen Stufen (leer, nicht aufsteigend, erste Stufe != 0,
    /// `k == 0`).
    pub fn new(tiers: Vec<(u32, u32)>, hysteresis: u32) -> Result<Self, ScoringError> {
        let p = ZonePolicy {
            k_tiers: tiers.clone(),
            ..ZonePolicy::default()
        };
        p.validate()?;
        Ok(Self {
            tiers,
            hysteresis,
            idx: 0,
        })
    }

    fn plain_index(&self, active: u32) -> usize {
        self.tiers.iter().rposition(|t| t.0 <= active).unwrap_or(0)
    }

    /// Aktuelles `k`.
    #[must_use]
    pub fn k(&self) -> u32 {
        self.tiers.get(self.idx).map_or(1, |t| t.1)
    }

    /// Aktualisiert die Stufe anhand der Zahl aktiver Clients und gibt `k`
    /// zurück. Regel: siehe Moduldokumentation (Hysterese).
    pub fn update(&mut self, active: u32) -> u32 {
        let target = self.plain_index(active);
        if target > self.idx {
            self.idx = target;
        } else if target < self.idx {
            let cur_min = self.tiers.get(self.idx).map_or(0, |t| t.0);
            if active < cur_min && cur_min - active >= self.hysteresis {
                self.idx = target;
            }
        }
        self.k()
    }
}

// ---------------------------------------------------------------------------
// Backoff
// ---------------------------------------------------------------------------

/// Nächste TTL (Sekunden) und Strike.
///
/// `previous_strike = None`: erste Decision (`ttl_base`, Strike 0).
/// `Some(s)`: Strike `s + 1`, TTL `ttl_base * backoff_factor^(s+1)`,
/// gedeckelt auf `ttl_max`.
#[must_use]
pub fn next_ttl(previous_strike: Option<u32>, policy: &ZonePolicy) -> (u64, u32) {
    let strike = previous_strike.map_or(0, |s| s.saturating_add(1));
    let factor = u64::from(policy.backoff_factor);
    let mut ttl = policy.ttl_base_secs;
    for _ in 0..strike {
        ttl = ttl.saturating_mul(factor);
        if ttl >= policy.ttl_max_secs {
            break;
        }
    }
    (ttl.min(policy.ttl_max_secs), strike)
}

// ---------------------------------------------------------------------------
// Beobachtungen und ScoreBoard
// ---------------------------------------------------------------------------

/// Eine Beobachtung eines Clients.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    /// Melder.
    pub client_id: String,
    /// Aktueller Trust des Melders (wird auf `[0, max_trust]` begrenzt).
    pub client_trust: f64,
    /// Subnetz des Clients (/24 bzw. /48).
    pub client_subnet: IpNet,
    /// ASN des Clients, falls bekannt.
    pub client_asn: Option<u32>,
    /// Szenario.
    pub scenario: String,
    /// Gemeldete IP.
    pub target: IpAddr,
    /// Zeitpunkt der Beobachtung.
    pub observed_at: UnixSecs,
}

/// Ergebnis von [`ScoreBoard::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserveReport {
    /// `false`, wenn die Meldung wegen des Dedup-Limits nicht zählte.
    pub counted: bool,
    /// Wegen der Schlüsselobergrenze verdrängte Schlüssel.
    pub evicted_keys: usize,
}

/// Ergebnis von [`ScoreBoard::prune`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneReport {
    /// Entfernte Beobachtungseinträge.
    pub removed_entries: usize,
    /// Entfernte (leere) Schlüssel.
    pub removed_keys: usize,
}

/// Vorschlag für eine Decision.
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionProposal {
    /// Zu sperrende Netze (nie leer): bei `Single` die beitragenden
    /// Einzeladressen (sortiert, dedupliziert), sonst das /64 bzw. die
    /// IPv4-Adresse.
    pub targets: Vec<IpNet>,
    /// Die Liste wurde auf `max_targets_per_key` gekürzt.
    pub targets_truncated: bool,
    /// Beitragende Szenarien (sortiert).
    pub scenarios: Vec<String>,
    /// Score.
    pub score: f64,
    /// Unabhängigkeits-Anteil, siehe Moduldoku.
    pub confidence: f64,
    /// TTL in Sekunden.
    pub ttl_secs: u64,
    /// Strike (0 = erste Decision).
    pub strike: u32,
    /// Darf die Zone verlassen (`k >= 2`).
    pub shareable: bool,
    /// Volles Diversitäts-Quorum nicht erfüllt.
    pub single_source: bool,
}

/// Ergebnis von [`ScoreBoard::evaluate`].
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    /// Score (endlich).
    pub score: f64,
    /// Clients mit positivem Beitrag.
    pub distinct_clients: u32,
    /// Nur `score >= t_local` (ohne Quorum/Spanne/Trust-Prüfung).
    pub meets_threshold: bool,
    /// Aktuelles `k` der Zone.
    pub k: u32,
    /// Verteilung der beitragenden Beobachtungen in Sekunden.
    pub span_secs: u64,
    /// Mindestens ein Beitrag von einem Client über der Neuling-Schwelle.
    pub trusted_contributor: bool,
    /// Vorschlag, falls alle Bedingungen erfüllt sind.
    pub decision: Option<DecisionProposal>,
}

/// Exportierbare Zusammenfassung eines Schlüssels je Szenario (TECH_STACK 5.10:
/// nur Präfix, Szenario, Zeitfenster und Zähler; keine Client-IDs).
#[derive(Debug, Clone, PartialEq)]
pub struct AggregateSummary {
    /// Zähl-Schlüssel (IPv4 /32, IPv6 /64).
    pub key: IpNet,
    /// Szenario.
    pub scenario: String,
    /// Erste Beobachtung im Fenster.
    pub first_seen: UnixSecs,
    /// Letzte Beobachtung im Fenster.
    pub last_seen: UnixSecs,
    /// Anzahl verschiedener Clients des Szenarios (ohne Identitäten).
    pub distinct_clients: u32,
    /// Summe der Meldungen im Fenster.
    pub count: u32,
    /// Gesamtscore des Schlüssels (nur zur Sortierung/Filterung).
    pub score: f64,
    /// Volles Diversitäts-Quorum nicht erfüllt.
    pub single_source: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EntryKey {
    client_id: String,
    scenario: String,
    bucket: i64,
}

#[derive(Debug, Clone)]
struct Entry {
    count: u32,
    first_at: UnixSecs,
    last_at: UnixSecs,
    trust: f64,
    subnet: IpNet,
    asn: Option<u32>,
    /// Gemeldete Einzeladressen mit Anzahl der Meldungen je Adresse (höchstens
    /// `max_targets_per_key` Adressen je Eintrag).
    targets: BTreeMap<IpAddr, u32>,
    /// Weitere Adressen wurden wegen der Obergrenze nicht gespeichert.
    targets_overflow: bool,
}

impl Entry {
    /// Merkt eine Zieladresse; bei voller Menge wird nur das Überlauf-Flag
    /// gesetzt (Speicher bleibt durch `max_targets_per_key` begrenzt).
    fn record_target(&mut self, ip: IpAddr, max: usize) {
        if let Some(n) = self.targets.get_mut(&ip) {
            *n = n.saturating_add(1);
        } else if self.targets.len() < max {
            self.targets.insert(ip, 1);
        } else {
            self.targets_overflow = true;
        }
    }
}

#[derive(Debug, Clone, Default)]
struct KeyState {
    entries: HashMap<EntryKey, Entry>,
}

#[derive(Debug, Clone, Copy)]
struct StrikeRecord {
    strike: u32,
    expires_at: UnixSecs,
}

struct ClientAgg {
    raw: f64,
    trust: f64,
    trust_at: UnixSecs,
    subnet: IpNet,
    asn: Option<u32>,
    first: UnixSecs,
    last: UnixSecs,
}

struct Analysis {
    score: f64,
    distinct: u32,
    span: u64,
    trusted: bool,
    confidence: f64,
    scenarios: BTreeSet<String>,
    /// Alle beitragenden Szenarien sind `Slash64` (und es gibt mindestens eins).
    all_slash64: bool,
    /// Beitrag je beobachteter Einzeladresse (nur beitragende Clients).
    addr_contrib: BTreeMap<IpAddr, f64>,
    /// Mindestens ein beitragender Eintrag hat Adressen verworfen.
    targets_overflow: bool,
    last_seen: UnixSecs,
}

/// Bewertungstafel einer Zone.
#[derive(Debug, Clone)]
pub struct ScoreBoard {
    policy: ZonePolicy,
    ktracker: KTracker,
    keys: HashMap<IpNet, KeyState>,
    strikes: HashMap<IpNet, StrikeRecord>,
    evictions_total: u64,
}

fn find(parent: &mut [usize], i: usize) -> usize {
    let mut root = i;
    while parent[root] != root {
        root = parent[root];
    }
    let mut cur = i;
    while parent[cur] != root {
        let next = parent[cur];
        parent[cur] = root;
        cur = next;
    }
    root
}

impl ScoreBoard {
    /// Erzeugt ein Board.
    ///
    /// # Errors
    /// Wenn die Policy ungültig ist.
    pub fn new(policy: ZonePolicy) -> Result<Self, ScoringError> {
        policy.validate()?;
        let ktracker = KTracker::new(policy.k_tiers.clone(), policy.k_hysteresis)?;
        Ok(Self {
            policy,
            ktracker,
            keys: HashMap::new(),
            strikes: HashMap::new(),
            evictions_total: 0,
        })
    }

    /// Verwendete Policy.
    #[must_use]
    pub fn policy(&self) -> &ZonePolicy {
        &self.policy
    }

    /// Anzahl gespeicherter Schlüssel.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Summe aller Verdrängungen seit Erzeugung.
    #[must_use]
    pub fn evictions_total(&self) -> u64 {
        self.evictions_total
    }

    /// Fasst Schlüssel mit `score >= min_score` je Szenario zu exportierbaren
    /// Aggregaten zusammen (höchstens `max`, stärkste zuerst). Enthält keine
    /// Client-IDs, Subnetze oder ASNs der Melder.
    pub fn export_aggregates(
        &mut self,
        now: UnixSecs,
        active_clients: u32,
        min_score: f64,
        max: usize,
    ) -> Vec<AggregateSummary> {
        let window = secs_i64(self.policy.window_secs);
        let full_k = self.policy.full_quorum_k;
        let mut keys: Vec<IpNet> = self.keys.keys().copied().collect();
        keys.sort();
        let mut out: Vec<AggregateSummary> = Vec::new();
        for key in keys {
            let ev = self.evaluate(key, now, active_clients);
            if ev.distinct_clients == 0 || ev.score < min_score {
                continue;
            }
            let single_source = !(ev.k >= full_k && ev.distinct_clients >= full_k);
            let Some(state) = self.keys.get(&key) else {
                continue;
            };
            let mut per: BTreeMap<&str, (UnixSecs, UnixSecs, u32, BTreeSet<&str>)> =
                BTreeMap::new();
            for (ek, e) in &state.entries {
                if now.saturating_sub(e.last_at).max(0) >= window {
                    continue;
                }
                let p = per.entry(ek.scenario.as_str()).or_insert((
                    e.first_at,
                    e.last_at,
                    0,
                    BTreeSet::new(),
                ));
                p.0 = p.0.min(e.first_at);
                p.1 = p.1.max(e.last_at);
                p.2 = p.2.saturating_add(e.count);
                p.3.insert(ek.client_id.as_str());
            }
            for (scenario, (first, last, count, clients)) in per {
                out.push(AggregateSummary {
                    key,
                    scenario: scenario.to_owned(),
                    first_seen: first,
                    last_seen: last,
                    distinct_clients: u32::try_from(clients.len()).unwrap_or(u32::MAX),
                    count,
                    score: ev.score,
                    single_source,
                });
            }
        }
        out.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then(a.key.cmp(&b.key))
                .then(a.scenario.cmp(&b.scenario))
        });
        out.truncate(max);
        out
    }

    /// Zähl-Schlüssel einer IP (IPv6: /64).
    #[must_use]
    pub fn key_for(ip: IpAddr) -> IpNet {
        aggregation_key(ip)
    }

    /// Erfasst eine Beobachtung.
    ///
    /// # Errors
    /// Unbekanntes Szenario oder nicht endlicher Trust.
    pub fn observe(&mut self, obs: &Observation) -> Result<ObserveReport, ScoringError> {
        if !obs.client_trust.is_finite() {
            return Err(ScoringError::NonFinite("client_trust"));
        }
        if !self.policy.scenarios.contains_key(&obs.scenario) {
            return Err(ScoringError::UnknownScenario(obs.scenario.clone()));
        }
        let trust = obs.client_trust.clamp(0.0, self.policy.max_trust);
        let key = aggregation_key(obs.target);
        let mut evicted = 0;
        if !self.keys.contains_key(&key) {
            evicted = self.evict_for_insert(obs.observed_at);
        }
        let bucket = obs
            .observed_at
            .div_euclid(secs_i64(self.policy.dedup_bucket_secs));
        let ek = EntryKey {
            client_id: obs.client_id.clone(),
            scenario: obs.scenario.clone(),
            bucket,
        };
        let max_count = self.policy.max_count_per_bucket;
        let max_targets = self.policy.max_targets_per_key;
        let target = normalize_ip(obs.target);
        let state = self.keys.entry(key).or_default();
        let counted = match state.entries.get_mut(&ek) {
            Some(e) => {
                // Adressen werden unabhängig von der Zählgrenze gemerkt; nur
                // Score und Zählung bleiben durch `max_count` begrenzt.
                e.record_target(target, max_targets);
                if e.count >= max_count {
                    false
                } else {
                    e.count += 1;
                    e.first_at = e.first_at.min(obs.observed_at);
                    if obs.observed_at >= e.last_at {
                        e.last_at = obs.observed_at;
                        e.trust = trust;
                        e.subnet = obs.client_subnet;
                        e.asn = obs.client_asn;
                    }
                    true
                }
            }
            None => {
                let mut e = Entry {
                    count: 1,
                    first_at: obs.observed_at,
                    last_at: obs.observed_at,
                    trust,
                    subnet: obs.client_subnet,
                    asn: obs.client_asn,
                    targets: BTreeMap::new(),
                    targets_overflow: false,
                };
                e.record_target(target, max_targets);
                state.entries.insert(ek, e);
                true
            }
        };
        Ok(ObserveReport {
            counted,
            evicted_keys: evicted,
        })
    }

    /// Entfernt Beobachtungen außerhalb des Fensters und abgelaufene
    /// Strike-Einträge.
    pub fn prune(&mut self, now: UnixSecs) -> PruneReport {
        let window = secs_i64(self.policy.window_secs);
        let mut report = PruneReport::default();
        for state in self.keys.values_mut() {
            let before = state.entries.len();
            state
                .entries
                .retain(|_, e| now.saturating_sub(e.last_at).max(0) < window);
            report.removed_entries += before - state.entries.len();
        }
        let before = self.keys.len();
        self.keys.retain(|_, s| !s.entries.is_empty());
        report.removed_keys = before - self.keys.len();
        let keep = secs_i64(self.policy.ttl_max_secs);
        self.strikes
            .retain(|_, r| now < r.expires_at.saturating_add(keep));
        report
    }

    /// Merkt eine ausgegebene Decision (Strike/Ablauf) für den Backoff.
    pub fn commit_decision(&mut self, proposal: &DecisionProposal, now: UnixSecs) {
        let Some(first) = proposal.targets.first() else {
            return;
        };
        let key = aggregation_key(first.addr());
        let max = self.policy.max_keys;
        if self.strikes.len() >= max && !self.strikes.contains_key(&key) {
            let oldest = self
                .strikes
                .iter()
                .min_by_key(|(k, r)| (r.expires_at, **k))
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.strikes.remove(&k);
            }
        }
        self.strikes.insert(
            key,
            StrikeRecord {
                strike: proposal.strike,
                expires_at: now.saturating_add(secs_i64(proposal.ttl_secs)),
            },
        );
    }

    /// Bewertet einen Schlüssel (siehe Moduldoku). `active_clients` ist die
    /// Zahl der Clients im Status `active`.
    pub fn evaluate(&mut self, key: IpNet, now: UnixSecs, active_clients: u32) -> Evaluation {
        self.evaluate_with_external(key, now, active_clients, 0.0)
    }

    /// Wie [`Self::evaluate`], zusätzlich fließt ein bereits gewichteter und
    /// gedeckelter Beitrag fremder Aggregate (`external_score`, Fremdsignale
    /// 5.7) in den Score ein. Der Beitrag erhöht nur den Score: `k` (verschiedene
    /// lokale Clients), Zeitspanne und vertrauenswürdiger Beitrag werden
    /// ausschließlich aus lokalen Beobachtungen bestimmt, ein Fremdsignal kann
    /// daher nie allein eine Decision auslösen. Im Einzel-Client-Modus
    /// (`allow_single_client`) wird `external_score` unabhängig von der Anzahl
    /// lokaler Clients ignoriert. Nicht endliche/negative Werte zählen als 0.
    pub fn evaluate_with_external(
        &mut self,
        key: IpNet,
        now: UnixSecs,
        active_clients: u32,
        external_score: f64,
    ) -> Evaluation {
        let k = self.ktracker.update(active_clients);
        let empty = KeyState::default();
        let state = self.keys.get(&key).unwrap_or(&empty);
        let mut a = self.analyze(state, now);
        // Im Einzel-Client-Modus zählt ein Fremdsignal nie zum Score, auch nicht
        // bei zwei oder mehr lokalen Clients (keine Obergrenze gegenüber `t_local`).
        let external_allowed = !self.policy.allow_single_client;
        if a.distinct > 0 && external_allowed {
            a.score = finite_or_zero(a.score + finite_or_zero(external_score).max(0.0));
        }

        let meets_threshold = a.score >= self.policy.t_local;
        let ok =
            meets_threshold && a.distinct >= k && a.span >= self.policy.min_span_secs && a.trusted;

        let decision = if ok {
            let prev = self
                .strikes
                .get(&key)
                .filter(|r| {
                    now < r
                        .expires_at
                        .saturating_add(secs_i64(self.policy.ttl_max_secs))
                })
                .map(|r| r.strike);
            let (ttl_secs, strike) = next_ttl(prev, &self.policy);
            let (targets, targets_truncated) = match key {
                IpNet::V6(_) if !a.all_slash64 && !a.addr_contrib.is_empty() => {
                    let max = self.policy.max_targets_per_key;
                    let mut ranked: Vec<(IpAddr, f64)> =
                        a.addr_contrib.iter().map(|(ip, c)| (*ip, *c)).collect();
                    let truncated = ranked.len() > max || a.targets_overflow;
                    if ranked.len() > max {
                        ranked.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(&y.0)));
                        ranked.truncate(max);
                    }
                    let mut v: Vec<IpNet> = ranked.iter().map(|(ip, _)| IpNet::from(*ip)).collect();
                    v.sort();
                    (v, truncated)
                }
                _ => (vec![key], false),
            };
            let full = k >= self.policy.full_quorum_k && a.distinct >= self.policy.full_quorum_k;
            Some(DecisionProposal {
                targets,
                targets_truncated,
                scenarios: a.scenarios.iter().cloned().collect(),
                score: a.score,
                confidence: a.confidence,
                ttl_secs,
                strike,
                shareable: k >= 2,
                single_source: !full,
            })
        } else {
            None
        };

        Evaluation {
            score: a.score,
            distinct_clients: a.distinct,
            meets_threshold,
            k,
            span_secs: a.span,
            trusted_contributor: a.trusted,
            decision,
        }
    }

    fn analyze(&self, state: &KeyState, now: UnixSecs) -> Analysis {
        let window = secs_i64(self.policy.window_secs);
        let window_start = now.saturating_sub(window);
        let max_trust = self.policy.max_trust;

        let mut clients: HashMap<&str, ClientAgg> = HashMap::new();
        let mut last_seen = i64::MIN;
        for (ek, e) in &state.entries {
            let age = now.saturating_sub(e.last_at).max(0);
            if age >= window {
                continue;
            }
            let Some(sc) = self.policy.scenarios.get(&ek.scenario) else {
                continue;
            };
            last_seen = last_seen.max(e.last_at);
            let decay = 0.5_f64.powf(age as f64 / sc.half_life_secs as f64);
            let raw = finite_or_zero(f64::from(e.count) * sc.weight * decay);
            let agg = clients.entry(ek.client_id.as_str()).or_insert(ClientAgg {
                raw: 0.0,
                trust: e.trust,
                trust_at: e.last_at,
                subnet: e.subnet,
                asn: e.asn,
                first: e.first_at,
                last: e.last_at,
            });
            agg.raw += raw;
            agg.first = agg.first.min(e.first_at);
            agg.last = agg.last.max(e.last_at);
            if e.last_at >= agg.trust_at {
                agg.trust_at = e.last_at;
                agg.trust = e.trust;
                agg.subnet = e.subnet;
                agg.asn = e.asn;
            }
        }

        // Beiträge je Client.
        let mut counted: Vec<(&str, f64, &ClientAgg)> = Vec::new();
        for (id, agg) in &clients {
            let trust = finite_or_zero(agg.trust).clamp(0.0, max_trust);
            let contrib = finite_or_zero(agg.raw.min(self.policy.per_client_cap) * trust);
            if contrib > 0.0 {
                counted.push((id, contrib, agg));
            }
        }
        counted.sort_by(|a, b| a.0.cmp(b.0));

        let score = finite_or_zero(counted.iter().map(|c| c.1).sum());
        let distinct = u32::try_from(counted.len()).unwrap_or(u32::MAX);
        let trusted = counted
            .iter()
            .any(|c| c.2.trust >= self.policy.new_client_trust_threshold);

        let span = if counted.is_empty() {
            0
        } else {
            let min_first = counted
                .iter()
                .map(|c| c.2.first.max(window_start))
                .min()
                .unwrap_or(now);
            let max_last = counted.iter().map(|c| c.2.last).max().unwrap_or(now);
            u64::try_from(max_last.saturating_sub(min_first)).unwrap_or(0)
        };

        // Unabhängigkeitsgruppen (gleiches Subnetz oder gleiches ASN).
        let n = counted.len();
        let mut parent: Vec<usize> = (0..n).collect();
        for i in 0..n {
            for j in (i + 1)..n {
                let (a, b) = (counted[i].2, counted[j].2);
                let same_asn = matches!((a.asn, b.asn), (Some(x), Some(y)) if x == y);
                if a.subnet == b.subnet || same_asn {
                    let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                    if ri != rj {
                        parent[rj] = ri;
                    }
                }
            }
        }
        let mut group_scores: HashMap<usize, f64> = HashMap::new();
        for (i, c) in counted.iter().enumerate() {
            *group_scores.entry(find(&mut parent, i)).or_insert(0.0) += c.1;
        }
        let max_group = group_scores.values().copied().fold(0.0_f64, f64::max);
        let confidence = if score > 0.0 {
            finite_or_zero(1.0 - max_group / score).clamp(0.0, 1.0)
        } else {
            0.0
        };

        // Szenarien/Adressen nur aus beitragenden Clients.
        let counted_ids: BTreeSet<&str> = counted.iter().map(|c| c.0).collect();
        let mut scenarios = BTreeSet::new();
        let mut any_single = false;
        let mut any_slash64 = false;
        let mut addr_contrib: BTreeMap<IpAddr, f64> = BTreeMap::new();
        let mut targets_overflow = false;
        for (ek, e) in &state.entries {
            let age = now.saturating_sub(e.last_at).max(0);
            if age >= window || !counted_ids.contains(ek.client_id.as_str()) {
                continue;
            }
            let Some(sc) = self.policy.scenarios.get(&ek.scenario) else {
                continue;
            };
            scenarios.insert(ek.scenario.clone());
            let decay = 0.5_f64.powf(age as f64 / sc.half_life_secs as f64);
            let raw = finite_or_zero(f64::from(e.count) * sc.weight * decay);
            targets_overflow |= e.targets_overflow;
            // Beitrag des Eintrags anteilig nach Meldungen je Adresse.
            let reports: f64 = e.targets.values().map(|n| f64::from(*n)).sum();
            if reports > 0.0 {
                for (ip, n) in &e.targets {
                    *addr_contrib.entry(*ip).or_insert(0.0) += raw * f64::from(*n) / reports;
                }
            }
            match sc.block_scope {
                BlockScope::Slash64 => any_slash64 = true,
                BlockScope::Single => any_single = true,
            }
        }

        Analysis {
            score,
            distinct,
            span,
            trusted,
            confidence,
            scenarios,
            all_slash64: any_slash64 && !any_single,
            addr_contrib,
            targets_overflow,
            last_seen,
        }
    }

    /// Verdrängt bei Erreichen von `max_keys` die Schlüssel mit niedrigstem
    /// Score (Batch bis auf 90 %), damit der Aufwand amortisiert bleibt.
    fn evict_for_insert(&mut self, now: UnixSecs) -> usize {
        let max = self.policy.max_keys;
        if self.keys.len() < max {
            return 0;
        }
        let target = (max - max / 10).min(max - 1);
        let mut scored: Vec<(f64, i64, IpNet)> = self
            .keys
            .iter()
            .map(|(k, s)| {
                let a = self.analyze(s, now);
                (a.score, a.last_seen, *k)
            })
            .collect();
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
        let n = scored.len().saturating_sub(target);
        for (_, _, k) in scored.into_iter().take(n) {
            self.keys.remove(&k);
        }
        self.evictions_total = self.evictions_total.saturating_add(n as u64);
        n
    }
}

// ---------------------------------------------------------------------------
// Präfix-Aggregation
// ---------------------------------------------------------------------------

/// Aggregiert Einzel-IP-Decisions `(IpNet /32 bzw. /128, Score)` zu /24
/// (IPv4) bzw. /64 (IPv6).
///
/// Ein Präfix wird nur ausgegeben, wenn es mindestens
/// `min_distinct_ips_per_prefix` verschiedene Einzel-IPs enthält UND deren
/// Summen-Score `>= t_local * prefix_threshold_factor` ist. Eingaben, die
/// keine Einzeladressen sind (breitere Netze), werden ignoriert; die
/// Ausgabe ist nie breiter als /24 bzw. /64. Einträge mit nicht endlichem Score werden ignoriert.
#[must_use]
pub fn aggregate_prefixes(decisions: &[(IpNet, f64)], policy: &ZonePolicy) -> Vec<IpNet> {
    let mut groups: BTreeMap<IpNet, BTreeMap<IpAddr, f64>> = BTreeMap::new();
    for (net, score) in decisions {
        let (prefix, addr) = match net {
            IpNet::V4(n) if n.prefix_len() == 32 => {
                let Ok(p) = Ipv4Net::new(n.addr(), 24) else {
                    continue;
                };
                (IpNet::V4(p.trunc()), IpAddr::V4(n.addr()))
            }
            IpNet::V6(n) if n.prefix_len() == 128 => {
                let Ok(p) = Ipv6Net::new(n.addr(), 64) else {
                    continue;
                };
                (IpNet::V6(p.trunc()), IpAddr::V6(n.addr()))
            }
            _ => continue,
        };
        if !score.is_finite() {
            continue;
        }
        let s = score.max(0.0);
        let slot = groups.entry(prefix).or_default().entry(addr).or_insert(0.0);
        *slot = slot.max(s);
    }
    let min_ips = usize::try_from(policy.min_distinct_ips_per_prefix).unwrap_or(usize::MAX);
    let threshold = policy.t_local * policy.prefix_threshold_factor;
    groups
        .into_iter()
        .filter(|(_, ips)| {
            ips.len() >= min_ips && finite_or_zero(ips.values().sum::<f64>()) >= threshold
        })
        .map(|(p, _)| p)
        .collect()
}

// ---------------------------------------------------------------------------
// Trust
// ---------------------------------------------------------------------------

/// Identität eines Clients für die Trust-Bewertung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    /// Client-ID.
    pub client_id: String,
    /// Subnetz (/24 bzw. /48).
    pub subnet: IpNet,
    /// ASN, falls bekannt.
    pub asn: Option<u32>,
    /// Betreiber.
    pub operator_id: String,
}

/// Anlass eines Trust-Abzugs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenaltyReason {
    /// Fehlalarm / Allowlist-Treffer.
    FalsePositive,
    /// Rate-Limit-Verstoß.
    RateLimitViolation,
    /// Wiederholt ungültige Signaturen.
    InvalidSignature,
}

/// Ergebnis von [`TrustLedger::confirm`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConfirmOutcome {
    /// Trust um diesen Betrag gestiegen.
    Gained(f64),
    /// Bestätigung vom selben Client.
    SameClient,
    /// Gleiches Subnetz/ASN (je nach `require_both`): zählt nicht.
    NotIndependent,
    /// Sperrfrist nach Anomalie aktiv.
    Locked,
    /// `max_trust` bereits erreicht.
    AtMaxTrust,
    /// Quellen-Deckel erreicht.
    SourceCapReached,
    /// Zeitraum-Deckel erreicht.
    PeriodCapReached,
}

#[derive(Debug, Clone)]
struct TrustState {
    trust: f64,
    period: i64,
    gained: f64,
    locked_until: UnixSecs,
    per_source: HashMap<String, u32>,
    last_penalty: Option<(PenaltyReason, UnixSecs)>,
}

/// Trust-Konto je Client.
#[derive(Debug, Clone)]
pub struct TrustLedger {
    policy: ZonePolicy,
    clients: HashMap<String, TrustState>,
}

impl TrustLedger {
    /// Erzeugt ein Ledger.
    ///
    /// # Errors
    /// Wenn die Policy ungültig ist.
    pub fn new(policy: &ZonePolicy) -> Result<Self, ScoringError> {
        policy.validate()?;
        Ok(Self {
            policy: policy.clone(),
            clients: HashMap::new(),
        })
    }

    fn fresh(&self, now: UnixSecs) -> TrustState {
        TrustState {
            trust: self.policy.trust.initial_trust,
            period: now.div_euclid(secs_i64(self.policy.trust.period_secs)),
            gained: 0.0,
            locked_until: i64::MIN,
            per_source: HashMap::new(),
            last_penalty: None,
        }
    }

    /// Aktueller Trust (Start-Trust, falls unbekannt).
    #[must_use]
    pub fn trust(&self, client_id: &str) -> f64 {
        self.clients
            .get(client_id)
            .map_or(self.policy.trust.initial_trust, |s| s.trust)
    }

    /// Setzt den Trust eines Clients (z. B. aus der Persistenz); Wert wird auf
    /// `[0, max_trust]` begrenzt, nicht endliche Werte zählen als 0. Sperrfrist
    /// und Zeitraum-Zähler bleiben unberührt.
    pub fn set_trust(&mut self, client_id: &str, trust: f64, now: UnixSecs) {
        let trust = if trust.is_finite() {
            trust.clamp(0.0, self.policy.max_trust)
        } else {
            0.0
        };
        let fresh = self.fresh(now);
        self.clients
            .entry(client_id.to_owned())
            .or_insert(fresh)
            .trust = trust;
    }

    /// Letzter Abzug (Grund, Zeitpunkt).
    #[must_use]
    pub fn last_penalty(&self, client_id: &str) -> Option<(PenaltyReason, UnixSecs)> {
        self.clients.get(client_id).and_then(|s| s.last_penalty)
    }

    fn independent(&self, a: &ClientInfo, b: &ClientInfo) -> bool {
        let subnet_differs = a.subnet != b.subnet;
        let asn_differs = matches!((a.asn, b.asn), (Some(x), Some(y)) if x != y);
        if self.policy.trust.require_both {
            subnet_differs && asn_differs
        } else {
            subnet_differs || asn_differs
        }
    }

    /// `confirming` bestätigt eine Meldung von `confirmed`.
    pub fn confirm(
        &mut self,
        confirmed: &ClientInfo,
        confirming: &ClientInfo,
        now: UnixSecs,
    ) -> ConfirmOutcome {
        if confirmed.client_id == confirming.client_id {
            return ConfirmOutcome::SameClient;
        }
        if !self.independent(confirmed, confirming) {
            return ConfirmOutcome::NotIndependent;
        }
        let tp = self.policy.trust.clone();
        let max_trust = self.policy.max_trust;
        let fresh = self.fresh(now);
        let st = self
            .clients
            .entry(confirmed.client_id.clone())
            .or_insert(fresh);

        let idx = now.div_euclid(secs_i64(tp.period_secs));
        if st.period != idx {
            st.period = idx;
            st.gained = 0.0;
            st.per_source.clear();
        }
        if now < st.locked_until {
            return ConfirmOutcome::Locked;
        }
        if st.trust >= max_trust {
            return ConfirmOutcome::AtMaxTrust;
        }
        let used = st
            .per_source
            .get(&confirming.client_id)
            .copied()
            .unwrap_or(0);
        if used >= tp.max_confirmations_per_source {
            return ConfirmOutcome::SourceCapReached;
        }
        let mut gain = tp.gain_per_confirmation;
        if confirmed.operator_id != confirming.operator_id {
            gain *= tp.other_operator_factor;
        }
        let room = tp.gain_cap_per_period - st.gained;
        if room <= 0.0 {
            return ConfirmOutcome::PeriodCapReached;
        }
        let gain = finite_or_zero(gain).min(room).min(max_trust - st.trust);
        st.trust += gain;
        st.gained += gain;
        st.per_source.insert(confirming.client_id.clone(), used + 1);
        ConfirmOutcome::Gained(gain)
    }

    /// Senkt den Trust und startet die Sperrfrist. Gibt den neuen Trust
    /// zurück.
    pub fn penalize(&mut self, client_id: &str, reason: PenaltyReason, now: UnixSecs) -> f64 {
        let penalty = self.policy.trust.penalty;
        let lock = secs_i64(self.policy.trust.lockout_secs);
        let fresh = self.fresh(now);
        let st = self.clients.entry(client_id.to_owned()).or_insert(fresh);
        st.trust = (st.trust - penalty).max(0.0);
        st.locked_until = now.saturating_add(lock);
        st.last_penalty = Some((reason, now));
        st.trust
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    const H: i64 = 3_600;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn policy() -> ZonePolicy {
        let mut p = ZonePolicy {
            t_local: 1.0,
            per_client_cap: 2.0,
            dedup_bucket_secs: 60,
            max_count_per_bucket: 3,
            ..ZonePolicy::default()
        };
        p.scenarios.clear();
        p.scenarios.insert(
            "ssh".into(),
            ScenarioPolicy {
                weight: 1.0,
                half_life_secs: 3_600,
                block_scope: BlockScope::Single,
            },
        );
        p.scenarios.insert(
            "web".into(),
            ScenarioPolicy {
                weight: 1.0,
                half_life_secs: 3_600,
                block_scope: BlockScope::Slash64,
            },
        );
        p
    }

    fn obs(client: u8, trust: f64, scenario: &str, target: &str, t: i64) -> Observation {
        Observation {
            client_id: format!("c{client}"),
            client_trust: trust,
            client_subnet: net(&format!("10.0.{client}.0/24")),
            client_asn: Some(64_000 + u32::from(client)),
            scenario: scenario.into(),
            target: ip(target),
            observed_at: t,
        }
    }

    fn key(s: &str) -> IpNet {
        aggregation_key(ip(s))
    }

    // ---- Policy ----

    #[test]
    fn default_policy_is_valid_and_deserializes_from_empty() {
        let p = ZonePolicy::default();
        p.validate().unwrap();
        let de = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
            std::iter::empty::<(&str, &str)>(),
        );
        let q = ZonePolicy::deserialize(de).unwrap();
        assert_eq!(p, q);
    }

    #[test]
    fn policy_validation_rejects_bad_values() {
        let mut p = ZonePolicy::default();
        p.t_local = f64::NAN;
        assert!(matches!(p.validate(), Err(ScoringError::NonFinite(_))));
        let mut p = ZonePolicy::default();
        p.k_tiers = vec![(1, 1)];
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.k_tiers = vec![(0, 1), (5, 2), (5, 3)];
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.k_tiers = vec![(0, 0)];
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.backoff_factor = 1;
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.ttl_max_secs = 10;
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.min_span_secs = p.window_secs + 1;
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.scenarios.clear();
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.window_secs = u64::MAX;
        assert!(p.validate().is_err());
        assert!(ScoreBoard::new(p).is_err());
    }

    #[test]
    fn aggregate_max_score_is_bound_to_t_local() {
        // Default: 1.0 + 0.9 * 2.0 = 2.8 < 3.0.
        ZonePolicy::default().validate().unwrap();
        let mut p = ZonePolicy::default();
        p.peer.aggregate_max_score = 0.2; // 0.2 + 1.8 = 2.0 < 3.0
        p.validate().unwrap();
        p.peer.aggregate_max_score = 1.2; // 1.2 + 1.8 = 3.0, nicht < t_local
        let err = p.validate().unwrap_err().to_string();
        assert!(
            err.contains("aggregate_max_score") && err.contains("t_local"),
            "{err}"
        );
        p.peer.aggregate_max_score = 50.0;
        assert!(p.validate().is_err());
        // t_local abgesenkt: dieselbe Aggregat-Grenze ist nun zu hoch.
        let mut p = ZonePolicy::default();
        p.t_local = 2.5;
        assert!(p.validate().is_err());
    }

    #[test]
    fn allow_single_client_defaults_off_and_old_policies_load() {
        assert!(!ZonePolicy::default().allow_single_client);
        // Das Laden alter JSON-Policies ohne Feld prüft der Master-Test
        // `policy_without_single_client_field_still_loads`.
        ZonePolicy::default().validate().unwrap();
    }

    #[test]
    fn allow_single_client_validation() {
        // Schalter an, Standardwerte: 0.9 * 2.0 = 1.8 < 3.0 -> wirkungslos -> Fehler.
        let mut p = ZonePolicy::default();
        p.allow_single_client = true;
        let err = p.validate().unwrap_err().to_string();
        assert!(
            err.contains("allow_single_client") && err.contains("per_client_cap"),
            "{err}"
        );
        // Passende Werte: 0.9 * 4.0 = 3.6 >= 3.0; die Aggregat-Kopplung entfällt.
        p.per_client_cap = 4.0;
        p.validate().unwrap();
        // Dieselben Werte ohne Schalter bleiben verboten.
        p.allow_single_client = false;
        assert!(p.validate().is_err());
        // Knapp darunter bleibt ein Fehler.
        p.allow_single_client = true;
        p.t_local = 3.7;
        assert!(p.validate().is_err());
    }

    #[test]
    fn single_client_mode_decides_alone_but_stays_in_zone() {
        let mut p = policy();
        p.allow_single_client = true;
        p.per_client_cap = 2.0;
        p.t_local = 1.0;
        p.validate().unwrap();
        let mut b = ScoreBoard::new(p).unwrap();
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", t, 400)).unwrap();
        let ev = b.evaluate(key(t), 500, 2);
        assert_eq!(ev.k, 1);
        assert_eq!(ev.distinct_clients, 1);
        let d = ev.decision.expect("ein Client allein löst aus");
        assert!(!d.shareable);
        assert!(d.single_source);
    }

    #[test]
    fn single_client_mode_stops_in_tier_with_k2() {
        let mut p = policy();
        p.allow_single_client = true;
        let mut b = ScoreBoard::new(p).unwrap();
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", t, 400)).unwrap();
        let ev = b.evaluate(key(t), 500, 10); // k = 2
        assert_eq!(ev.k, 2);
        assert!(ev.decision.is_none());
    }

    #[test]
    fn single_client_mode_ignores_external_score() {
        let mut p = policy();
        p.allow_single_client = true;
        p.t_local = 1.5;
        p.per_client_cap = 2.0; // 0.9 * 2.0 >= 1.5
        let mut b = ScoreBoard::new(p.clone()).unwrap();
        let t = "203.0.113.5";
        // Ein lokaler Client allein liefert < t_local (ein Treffer, Trust 0.5).
        b.observe(&obs(1, 0.5, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.5, "ssh", t, 400)).unwrap();
        let own = b.evaluate(key(t), 500, 2).score;
        assert!(own < 1.5, "{own}");
        let ev = b.evaluate_with_external(key(t), 500, 2, 5.0);
        assert!(
            (ev.score - own).abs() < 1e-9,
            "Fremdscore darf nicht zählen"
        );
        assert!(ev.decision.is_none());
        // Auch mit zwei lokalen Clients zählt der Fremdscore im Modus nicht.
        b.observe(&obs(2, 0.5, "ssh", t, 400)).unwrap();
        let own2 = b.evaluate(key(t), 500, 2).score;
        let ev = b.evaluate_with_external(key(t), 500, 2, 5.0);
        assert!(ev.distinct_clients >= 2);
        assert!(
            (ev.score - own2).abs() < 1e-9,
            "Fremdscore darf auch mit zwei Clients nicht zählen"
        );
    }

    #[test]
    fn external_score_counts_with_two_clients_when_single_client_mode_off() {
        let mut p = policy();
        p.t_local = 3.0;
        p.per_client_cap = 2.0; // 0.0 + 0.9 * 2.0 < 3.0
        p.peer.aggregate_max_score = 0.0;
        assert!(!p.allow_single_client);
        let mut b = ScoreBoard::new(p).unwrap();
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.5, "ssh", t, 0)).unwrap();
        b.observe(&obs(2, 0.5, "ssh", t, 400)).unwrap();
        let own = b.evaluate(key(t), 500, 2).score;
        let ev = b.evaluate_with_external(key(t), 500, 2, 5.0);
        assert!(ev.distinct_clients >= 2);
        assert!(ev.score > own + 4.9, "Fremdscore muss bei Modus aus zählen");
    }

    // ---- KTracker ----

    #[test]
    fn k_hysteresis_no_flapping() {
        let mut t = KTracker::new(vec![(0, 1), (5, 2), (20, 3)], 2).unwrap();
        assert_eq!(t.update(4), 1);
        assert_eq!(t.update(5), 2, "hoch sofort");
        for a in [4, 5, 4, 5, 4] {
            assert_eq!(t.update(a), 2, "kein Flattern bei {a}");
        }
        assert_eq!(t.update(3), 1, "runter erst bei min - active >= hysteresis");
        assert_eq!(t.update(4), 1, "kein Hochschalten unterhalb der Stufe");
        assert_eq!(t.update(5), 2);
        assert_eq!(t.update(20), 3);
        assert_eq!(t.update(19), 3);
        assert_eq!(t.update(18), 2);
    }

    #[test]
    fn k_tracker_rejects_bad_tiers() {
        assert!(KTracker::new(vec![], 1).is_err());
        assert!(KTracker::new(vec![(2, 1)], 1).is_err());
    }

    // ---- Backoff ----

    #[test]
    fn backoff_1h_4h_16h_capped() {
        let mut p = ZonePolicy::default();
        p.ttl_max_secs = 40 * 3_600;
        assert_eq!(next_ttl(None, &p), (3_600, 0));
        assert_eq!(next_ttl(Some(0), &p), (4 * 3_600, 1));
        assert_eq!(next_ttl(Some(1), &p), (16 * 3_600, 2));
        assert_eq!(next_ttl(Some(2), &p), (40 * 3_600, 3), "Deckel");
        assert_eq!(next_ttl(Some(u32::MAX), &p).0, 40 * 3_600);
    }

    // ---- Score ----

    /// Board ohne `ZonePolicy::validate`: viele Tests brauchen absichtlich einen
    /// einzelnen Client oberhalb von `t_local` (um `k`/Spanne/Trust zu pruefen),
    /// was die Kopplung `aggregate_max_score` <-> `t_local` verbietet.
    fn board(p: ZonePolicy) -> ScoreBoard {
        let ktracker = KTracker::new(p.k_tiers.clone(), p.k_hysteresis).unwrap();
        ScoreBoard {
            policy: p,
            ktracker,
            keys: HashMap::new(),
            strikes: HashMap::new(),
            evictions_total: 0,
        }
    }

    #[test]
    fn single_client_never_reaches_quorum_with_k2() {
        let mut b = board(policy());
        let target = "203.0.113.5";
        for i in 0..20 {
            b.observe(&obs(1, 0.9, "ssh", target, i * 120)).unwrap();
        }
        let ev = b.evaluate(key(target), 20 * 120, 10); // k = 2
        assert_eq!(ev.k, 2);
        assert!(ev.meets_threshold);
        assert_eq!(ev.distinct_clients, 1);
        assert!(ev.decision.is_none());
    }

    #[test]
    fn burst_without_min_span_triggers_nothing() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 1_000)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", t, 1_000)).unwrap();
        let ev = b.evaluate(key(t), 1_001, 10);
        assert!(ev.meets_threshold);
        assert_eq!(ev.distinct_clients, 2);
        assert_eq!(ev.span_secs, 0);
        assert!(ev.decision.is_none());
        b.observe(&obs(2, 0.9, "ssh", t, 1_400)).unwrap();
        let ev = b.evaluate(key(t), 1_401, 10);
        assert!(ev.span_secs >= 300);
        assert!(ev.decision.is_some());
    }

    #[test]
    fn only_new_clients_cannot_trigger() {
        let mut p = policy();
        p.t_local = 0.1;
        let mut b = board(p);
        let t = "203.0.113.5";
        for (c, tm) in [(1, 0), (2, 0), (1, 600), (2, 600)] {
            b.observe(&obs(c, 0.1, "ssh", t, tm)).unwrap();
        }
        let ev = b.evaluate(key(t), 700, 10);
        assert!(ev.meets_threshold);
        assert_eq!(ev.distinct_clients, 2);
        assert!(!ev.trusted_contributor);
        assert!(ev.decision.is_none());
        b.observe(&obs(3, 0.5, "ssh", t, 650)).unwrap();
        let ev = b.evaluate(key(t), 700, 10);
        assert!(ev.trusted_contributor);
        assert!(ev.decision.is_some());
    }

    #[test]
    fn external_score_raises_score_but_never_triggers_alone() {
        let mut p = policy();
        p.t_local = 100.0;
        let mut b = board(p);
        let t = "203.0.113.5";
        // Ohne lokale Beobachtung: Fremdsignal allein bewirkt nichts.
        let ev = b.evaluate_with_external(key(t), 1_000, 10, 1_000.0);
        assert_eq!(ev.score, 0.0);
        assert!(!ev.meets_threshold && ev.decision.is_none());
        // Ein einzelner lokaler Client erreicht k = 2 nie, auch nicht mit Fremdscore.
        for i in 0..5 {
            b.observe(&obs(1, 0.9, "ssh", t, i * 120)).unwrap();
        }
        let ev = b.evaluate_with_external(key(t), 600, 10, 1_000.0);
        assert!(ev.meets_threshold);
        assert!(ev.decision.is_none());
        // Mit zwei lokalen Clients und Zeitspanne hebt der Fremdscore ueber die Schwelle.
        for i in 0..5 {
            b.observe(&obs(2, 0.9, "ssh", t, i * 120)).unwrap();
        }
        let local = b.evaluate(key(t), 600, 10);
        assert!(!local.meets_threshold && local.decision.is_none());
        let with = b.evaluate_with_external(key(t), 600, 10, 1_000.0);
        assert!(with.decision.is_some());
        // Nicht endliche und negative Werte zaehlen als 0.
        for bad in [f64::NAN, f64::INFINITY, -5.0] {
            let ev = b.evaluate_with_external(key(t), 600, 10, bad);
            assert!((ev.score - local.score).abs() < 1e-9);
        }
    }

    #[test]
    fn export_aggregates_has_no_client_identities() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        for c in 1..=2 {
            for i in 0..3 {
                b.observe(&obs(c, 0.9, "ssh", t, i * 200)).unwrap();
            }
        }
        b.observe(&obs(3, 0.9, "ssh", "198.51.100.9", 10)).unwrap();
        let out = b.export_aggregates(700, 10, 1.0, 10);
        assert_eq!(out.len(), 1, "{out:?}");
        let a = &out[0];
        assert_eq!(a.key, key(t));
        assert_eq!(a.scenario, "ssh");
        assert_eq!((a.distinct_clients, a.count), (2, 6));
        assert!(a.first_seen == 0 && a.last_seen == 400);
        assert!(b.export_aggregates(700, 10, 1.0, 0).is_empty());
    }

    #[test]
    fn per_client_cap_limits_contribution() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        for i in 0..30 {
            b.observe(&obs(1, 0.5, "ssh", t, i * 60)).unwrap();
        }
        let ev = b.evaluate(key(t), 30 * 60, 1);
        // Cap 2.0 * trust 0.5
        assert!((ev.score - 1.0).abs() < 1e-9, "score {}", ev.score);
    }

    #[test]
    fn trust_is_clamped_to_max_trust() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        for i in 0..5 {
            b.observe(&obs(1, 5.0, "ssh", t, i * 60)).unwrap();
        }
        let ev = b.evaluate(key(t), 300, 1);
        assert!((ev.score - 2.0 * 0.9).abs() < 1e-9);
        assert!(b.observe(&obs(1, f64::NAN, "ssh", t, 0)).is_err());
        assert!(matches!(
            b.observe(&obs(1, 0.5, "nope", t, 0)),
            Err(ScoringError::UnknownScenario(_))
        ));
    }

    #[test]
    fn decay_halves_after_half_life_and_window_is_enforced() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.8, "ssh", t, 0)).unwrap();
        let ev0 = b.evaluate(key(t), 0, 1);
        assert!((ev0.score - 0.8).abs() < 1e-9);
        let ev1 = b.evaluate(key(t), H - 1, 1);
        assert!(ev1.score > 0.4 && ev1.score < 0.41, "{}", ev1.score);
        let ev2 = b.evaluate(key(t), H, 1);
        assert_eq!(ev2.score, 0.0, "außerhalb des Fensters");
        assert!(ev2.score.is_finite());
        // Zukunfts-Zeitstempel: Alter wird auf 0 geklemmt.
        let ev3 = b.evaluate(key(t), -500, 1);
        assert!((ev3.score - 0.8).abs() < 1e-9);
    }

    #[test]
    fn dedup_limits_repeat_counts_per_bucket() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        let mut counted = 0;
        for i in 0..10 {
            if b.observe(&obs(1, 0.5, "ssh", t, 10 + i)).unwrap().counted {
                counted += 1;
            }
        }
        assert_eq!(counted, 3);
        let ev = b.evaluate(key(t), 20, 1);
        assert!((ev.score - 1.0).abs() < 0.01, "{}", ev.score);
        // anderer Bucket zählt wieder
        assert!(b.observe(&obs(1, 0.5, "ssh", t, 130)).unwrap().counted);
        // anderes Szenario ebenfalls
        assert!(b.observe(&obs(1, 0.5, "web", t, 20)).unwrap().counted);
    }

    // ---- k / shareable / single_source ----

    fn two_client_decision(b: &mut ScoreBoard, active: u32) -> Evaluation {
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", t, 400)).unwrap();
        b.evaluate(key(t), 500, active)
    }

    #[test]
    fn k1_is_not_shareable_and_single_source() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", t, 400)).unwrap();
        let ev = b.evaluate(key(t), 500, 2);
        assert_eq!(ev.k, 1);
        let d = ev.decision.unwrap();
        assert!(!d.shareable);
        assert!(d.single_source);
    }

    #[test]
    fn k2_is_shareable_without_single_source() {
        let mut b = board(policy());
        let d = two_client_decision(&mut b, 6).decision.unwrap();
        assert!(d.shareable);
        assert!(!d.single_source);
        assert_eq!(d.scenarios, vec!["ssh".to_string()]);
        assert_eq!(d.strike, 0);
        assert_eq!(d.ttl_secs, 3_600);
        assert_eq!(d.targets, vec![net("203.0.113.5/32")]);
        assert!(!d.targets_truncated);
        assert!(d.confidence > 0.0 && d.confidence <= 1.0);
    }

    #[test]
    fn single_source_below_full_quorum_threshold() {
        // Zone verlangt Mindest-k 3 für volles Quorum; k = 2 reicht für
        // eine Decision, aber nicht für ein volles Quorum.
        let mut p = policy();
        p.full_quorum_k = 3;
        let mut b = board(p);
        let d = two_client_decision(&mut b, 6).decision.unwrap();
        assert!(d.shareable, "k = 2");
        assert!(d.single_source);
    }

    #[test]
    fn confidence_reflects_independence() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        // Zwei Clients im selben Subnetz: eine Gruppe -> confidence 0.
        let mut o1 = obs(1, 0.9, "ssh", t, 0);
        let mut o2 = obs(2, 0.9, "ssh", t, 400);
        o2.client_subnet = o1.client_subnet;
        b.observe(&o1).unwrap();
        b.observe(&o2).unwrap();
        let d = b.evaluate(key(t), 500, 10).decision.unwrap();
        assert!(d.confidence.abs() < 1e-9);
        // Gleiches ASN verbindet ebenfalls.
        let t2 = "203.0.113.6";
        o1.target = ip(t2);
        o2.target = ip(t2);
        o2.client_subnet = net("10.9.9.0/24");
        o2.client_asn = o1.client_asn;
        b.observe(&o1).unwrap();
        b.observe(&o2).unwrap();
        let d = b.evaluate(key(t2), 500, 10).decision.unwrap();
        assert!(d.confidence.abs() < 1e-9);
        // Unabhängige Clients: 2 gleiche Gruppen -> 0.5.
        let t3 = "203.0.113.7";
        b.observe(&obs(5, 0.9, "ssh", t3, 0)).unwrap();
        b.observe(&obs(6, 0.9, "ssh", t3, 400)).unwrap();
        let d = b.evaluate(key(t3), 500, 10).decision.unwrap();
        assert!(
            d.confidence > 0.4 && d.confidence <= 0.5,
            "{}",
            d.confidence
        );
    }

    // ---- IPv6 ----

    #[test]
    fn ipv6_counted_per_slash64_blocked_per_scenario() {
        let mut b = board(policy());
        let a1 = "2001:db8:1:2::1";
        let a2 = "2001:db8:1:2::ffff";
        // Zwei Clients, zwei Adressen im selben /64 zählen zusammen.
        b.observe(&obs(1, 0.9, "ssh", a1, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", a2, 400)).unwrap();
        let k = key(a1);
        assert_eq!(k, net("2001:db8:1:2::/64"));
        assert_eq!(key(a2), k);
        let ev = b.evaluate(k, 500, 10);
        assert_eq!(ev.distinct_clients, 2);
        let d = ev.decision.unwrap();
        assert_eq!(
            d.targets,
            vec![net("2001:db8:1:2::1/128"), net("2001:db8:1:2::ffff/128")],
            "alle beitragenden Einzeladressen, sortiert"
        );
        assert!(!d.targets_truncated);

        // Nur Szenario Slash64: ein /64.
        let b6 = "2001:db8:7:8::5";
        b.observe(&obs(1, 0.9, "web", b6, 0)).unwrap();
        b.observe(&obs(2, 0.9, "web", "2001:db8:7:8::6", 400))
            .unwrap();
        let d = b.evaluate(key(b6), 500, 10).decision.unwrap();
        assert_eq!(d.targets, vec![net("2001:db8:7:8::/64")]);
        assert!(!d.targets_truncated);
    }

    #[test]
    fn ipv6_mixed_scenarios_fall_back_to_single() {
        let mut b = board(policy());
        let a1 = "2001:db8:9:9::1";
        let a2 = "2001:db8:9:9::2";
        b.observe(&obs(1, 0.9, "web", a1, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", a2, 400)).unwrap();
        let d = b.evaluate(key(a1), 500, 10).decision.unwrap();
        assert_eq!(
            d.targets,
            vec![net("2001:db8:9:9::1/128"), net("2001:db8:9:9::2/128")]
        );
    }

    #[test]
    fn ipv6_single_targets_limited_by_max_targets_per_key() {
        let mut p = policy();
        p.max_targets_per_key = 2;
        let mut b = board(p);
        let k = "2001:db8:5:5::1";
        // ::1 und ::3 erhalten mehr Beitrag (zwei Clients), ::2 nur einen.
        // Verschiedene Dedup-Buckets, damit jede Adresse erhalten bleibt.
        let a3 = "2001:db8:5:5::3";
        b.observe(&obs(1, 0.9, "ssh", a3, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", a3, 400)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", k, 120)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", k, 520)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", "2001:db8:5:5::2", 240))
            .unwrap();
        let d = b.evaluate(key(k), 600, 10).decision.unwrap();
        assert!(d.targets_truncated);
        assert_eq!(
            d.targets,
            vec![net("2001:db8:5:5::1/128"), net("2001:db8:5:5::3/128")]
        );
    }

    #[test]
    fn one_client_many_addresses_in_same_bucket_all_targeted() {
        let mut b = board(policy());
        let k = "2001:db8:6:6::1";
        // Client 1: fünf Adressen im selben Bucket; Client 2 liefert Quorum.
        for i in 1..=5 {
            b.observe(&obs(
                1,
                0.9,
                "ssh",
                &format!("2001:db8:6:6::{i}"),
                i64::from(i),
            ))
            .unwrap();
        }
        b.observe(&obs(2, 0.9, "ssh", k, 400)).unwrap();
        let d = b.evaluate(key(k), 500, 10).decision.unwrap();
        assert_eq!(d.targets.len(), 5);
        assert!(!d.targets_truncated);

        // Score wie bei einer einzelnen Adresse (Zählung pro /64 + Bucket).
        let mut b2 = board(policy());
        for i in 1..=5 {
            b2.observe(&obs(1, 0.9, "ssh", k, i64::from(i))).unwrap();
        }
        b2.observe(&obs(2, 0.9, "ssh", k, 400)).unwrap();
        let s1 = b.evaluate(key(k), 500, 10).score;
        let s2 = b2.evaluate(key(k), 500, 10).score;
        assert!((s1 - s2).abs() < 1e-9);
    }

    #[test]
    fn entry_address_limit_sets_truncated() {
        let mut p = policy();
        p.max_targets_per_key = 3;
        let mut b = board(p);
        let k = "2001:db8:6:7::1";
        for i in 1..=5 {
            b.observe(&obs(
                1,
                0.9,
                "ssh",
                &format!("2001:db8:6:7::{i}"),
                i64::from(i),
            ))
            .unwrap();
        }
        b.observe(&obs(2, 0.9, "ssh", k, 400)).unwrap();
        let d = b.evaluate(key(k), 500, 10).decision.unwrap();
        assert!(d.targets_truncated);
        assert!(d.targets.len() <= 3);
    }

    #[test]
    fn max_targets_per_key_zero_is_invalid() {
        let p = ZonePolicy {
            max_targets_per_key: 0,
            ..ZonePolicy::default()
        };
        assert!(p.validate().is_err());
    }

    // ---- Eviction / prune ----

    #[test]
    fn hard_cap_evicts_lowest_score() {
        let mut p = policy();
        p.max_keys = 10;
        let mut b = board(p);
        // Hoher Score
        for c in 1..=3 {
            b.observe(&obs(c, 0.9, "ssh", "198.51.100.1", 0)).unwrap();
        }
        let mut total_evicted = 0;
        for i in 0..40u8 {
            let r = b
                .observe(&obs(9, 0.1, "ssh", &format!("192.0.2.{}", i + 10), 10))
                .unwrap();
            total_evicted += r.evicted_keys;
            assert!(b.key_count() <= 10);
        }
        assert!(total_evicted > 0);
        assert_eq!(b.evictions_total(), total_evicted as u64);
        let ev = b.evaluate(key("198.51.100.1"), 20, 1);
        assert!(ev.score > 0.0, "hochwertiger Schlüssel bleibt");
    }

    #[test]
    fn max_keys_one_works() {
        let mut p = policy();
        p.max_keys = 1;
        let mut b = board(p);
        b.observe(&obs(1, 0.5, "ssh", "192.0.2.1", 0)).unwrap();
        let r = b.observe(&obs(1, 0.5, "ssh", "192.0.2.2", 0)).unwrap();
        assert_eq!(r.evicted_keys, 1);
        assert_eq!(b.key_count(), 1);
    }

    #[test]
    fn prune_removes_out_of_window() {
        let mut b = board(policy());
        b.observe(&obs(1, 0.5, "ssh", "192.0.2.1", 0)).unwrap();
        b.observe(&obs(1, 0.5, "ssh", "192.0.2.2", 3_000)).unwrap();
        let r = b.prune(3_700);
        assert_eq!(r.removed_entries, 1);
        assert_eq!(r.removed_keys, 1);
        assert_eq!(b.key_count(), 1);
    }

    #[test]
    fn commit_decision_drives_backoff_and_prune_forgets() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        let d1 = two_client_decision(&mut b, 6).decision.unwrap();
        assert_eq!(d1.strike, 0);
        b.commit_decision(&d1, 500);
        let ev = b.evaluate(key(t), 600, 6);
        let d2 = ev.decision.unwrap();
        assert_eq!((d2.strike, d2.ttl_secs), (1, 4 * 3_600));
        b.commit_decision(&d2, 600);
        let d3 = b.evaluate(key(t), 700, 6).decision.unwrap();
        assert_eq!((d3.strike, d3.ttl_secs), (2, 16 * 3_600));
        // Lange nach Ablauf + ttl_max vergessen.
        let far = 600 + 4 * 3_600 + 8 * 86_400;
        b.prune(far);
        b.observe(&obs(1, 0.9, "ssh", t, far)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", t, far + 400)).unwrap();
        let d = b.evaluate(key(t), far + 500, 6).decision.unwrap();
        assert_eq!(d.strike, 0);
    }

    // ---- Präfix-Aggregation ----

    #[test]
    fn prefix_aggregation_rules() {
        let p = ZonePolicy::default(); // min 5 IPs, Schwelle 3.0 * 2.0 = 6.0
        let v4: Vec<(IpNet, f64)> = (1..=5)
            .map(|i| (net(&format!("192.0.2.{i}/32")), 1.5))
            .collect();
        assert_eq!(aggregate_prefixes(&v4, &p), vec![net("192.0.2.0/24")]);

        // zu wenige IPs
        assert!(aggregate_prefixes(&v4[..4], &p).is_empty());
        // Score zu niedrig
        let low: Vec<_> = v4.iter().map(|(n, _)| (*n, 1.0)).collect();
        assert!(aggregate_prefixes(&low, &p).is_empty());
        // Duplikate zählen nicht doppelt
        let dup: Vec<_> = std::iter::repeat_n((net("192.0.2.1/32"), 5.0), 6).collect();
        assert!(aggregate_prefixes(&dup, &p).is_empty());
        // NaN zählt 0
        let mut nan = v4.clone();
        nan[0].1 = f64::NAN;
        assert!(aggregate_prefixes(&nan, &p).is_empty());

        // IPv6: /128 -> /64
        let v6: Vec<_> = (1..=5)
            .map(|i| (net(&format!("2001:db8:1:2::{i}/128")), 1.5))
            .collect();
        assert_eq!(aggregate_prefixes(&v6, &p), vec![net("2001:db8:1:2::/64")]);

        // Breitere Eingaben werden ignoriert, Ausgabe nie breiter.
        let wide = vec![(net("10.0.0.0/16"), 100.0), (net("2001:db8::/32"), 100.0)];
        assert!(aggregate_prefixes(&wide, &p).is_empty());
        let mut all = v4.clone();
        all.extend(v6);
        all.extend(wide);
        for n in aggregate_prefixes(&all, &p) {
            match n {
                IpNet::V4(x) => assert!(x.prefix_len() >= 24),
                IpNet::V6(x) => assert!(x.prefix_len() >= 64),
            }
        }
    }

    // ---- Trust ----

    fn ci(id: &str, subnet: &str, asn: Option<u32>, op: &str) -> ClientInfo {
        ClientInfo {
            client_id: id.into(),
            subnet: net(subnet),
            asn,
            operator_id: op.into(),
        }
    }

    fn ledger() -> TrustLedger {
        TrustLedger::new(&ZonePolicy::default()).unwrap()
    }

    #[test]
    fn trust_same_subnet_and_asn_gives_nothing() {
        let mut l = ledger();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.1.0/24", Some(1), "op");
        assert_eq!(l.confirm(&a, &b, 0), ConfirmOutcome::NotIndependent);
        assert_eq!(l.confirm(&a, &a, 0), ConfirmOutcome::SameClient);
        assert!((l.trust("a") - 0.1).abs() < 1e-12);
    }

    #[test]
    fn trust_other_subnet_counts_other_operator_counts_more() {
        let mut l = ledger();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(1), "op");
        let c = ci("c", "10.0.3.0/24", Some(2), "other");
        let ConfirmOutcome::Gained(g1) = l.confirm(&a, &b, 0) else {
            panic!("kein Zuwachs");
        };
        let ConfirmOutcome::Gained(g2) = l.confirm(&a, &c, 0) else {
            panic!("kein Zuwachs");
        };
        assert!((g1 - 0.02).abs() < 1e-12);
        assert!((g2 - 0.04).abs() < 1e-12);
        assert!(g2 > g1);
        assert!((l.trust("a") - 0.16).abs() < 1e-12);
    }

    #[test]
    fn trust_asn_only_and_require_both() {
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.1.0/24", Some(2), "op"); // gleiches Subnetz, anderes ASN
        let c = ci("c", "10.0.9.0/24", None, "op"); // anderes Subnetz, ASN unbekannt
        let mut l = ledger();
        assert!(matches!(l.confirm(&a, &b, 0), ConfirmOutcome::Gained(_)));
        let mut p = ZonePolicy::default();
        p.trust.require_both = true;
        let mut l = TrustLedger::new(&p).unwrap();
        assert_eq!(l.confirm(&a, &b, 0), ConfirmOutcome::NotIndependent);
        assert_eq!(l.confirm(&a, &c, 0), ConfirmOutcome::NotIndependent);
        let d = ci("d", "10.0.8.0/24", Some(3), "op");
        assert!(matches!(l.confirm(&a, &d, 0), ConfirmOutcome::Gained(_)));
    }

    #[test]
    fn trust_period_and_source_caps() {
        let mut p = ZonePolicy::default();
        p.trust.gain_cap_per_period = 0.05;
        p.trust.max_confirmations_per_source = 2;
        let mut l = TrustLedger::new(&p).unwrap();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(2), "op");
        assert!(matches!(l.confirm(&a, &b, 0), ConfirmOutcome::Gained(_)));
        assert!(matches!(l.confirm(&a, &b, 1), ConfirmOutcome::Gained(_)));
        assert_eq!(l.confirm(&a, &b, 2), ConfirmOutcome::SourceCapReached);
        let c = ci("c", "10.0.3.0/24", Some(3), "op");
        // 0.04 gewonnen, Rest 0.01 -> teilweise
        let ConfirmOutcome::Gained(g) = l.confirm(&a, &c, 3) else {
            panic!("kein Zuwachs");
        };
        assert!((g - 0.01).abs() < 1e-12);
        let d = ci("d", "10.0.4.0/24", Some(4), "op");
        assert_eq!(l.confirm(&a, &d, 4), ConfirmOutcome::PeriodCapReached);
        assert!((l.trust("a") - 0.15).abs() < 1e-12);
        // Neuer Zeitraum: wieder möglich.
        assert!(matches!(
            l.confirm(&a, &b, 86_400 + 1),
            ConfirmOutcome::Gained(_)
        ));
    }

    #[test]
    fn trust_lockout_after_penalty() {
        let mut l = ledger();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(2), "op");
        assert!(matches!(l.confirm(&a, &b, 0), ConfirmOutcome::Gained(_)));
        let t = l.penalize("a", PenaltyReason::FalsePositive, 100);
        assert!((t - 0.0).abs() < 1e-12, "0.12 - 0.2 geklemmt auf 0");
        assert_eq!(
            l.last_penalty("a"),
            Some((PenaltyReason::FalsePositive, 100))
        );
        assert_eq!(l.confirm(&a, &b, 200), ConfirmOutcome::Locked);
        let after = 100 + 7 * 86_400;
        assert_eq!(l.confirm(&a, &b, after - 1), ConfirmOutcome::Locked);
        assert!(matches!(
            l.confirm(&a, &b, after),
            ConfirmOutcome::Gained(_)
        ));
    }

    #[test]
    fn trust_never_exceeds_max_trust() {
        let mut p = ZonePolicy::default();
        p.trust.gain_cap_per_period = 10.0;
        p.trust.max_confirmations_per_source = 1_000;
        p.trust.gain_per_confirmation = 0.3;
        let mut l = TrustLedger::new(&p).unwrap();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(2), "other");
        let mut last = ConfirmOutcome::SameClient;
        for i in 0..10 {
            last = l.confirm(&a, &b, i);
            assert!(l.trust("a") <= p.max_trust + 1e-12);
        }
        assert_eq!(last, ConfirmOutcome::AtMaxTrust);
        assert!((l.trust("a") - p.max_trust).abs() < 1e-12);
    }
    #[test]
    fn set_trust_clamps_and_keeps_penalty_state() {
        let p = ZonePolicy::default();
        let mut l = TrustLedger::new(&p).unwrap();
        l.set_trust("a", 0.5, 0);
        assert!((l.trust("a") - 0.5).abs() < 1e-12);
        l.set_trust("a", 5.0, 0);
        assert!((l.trust("a") - p.max_trust).abs() < 1e-12);
        l.set_trust("a", f64::NAN, 0);
        assert!(l.trust("a").abs() < 1e-12);
        l.penalize("a", PenaltyReason::FalsePositive, 10);
        l.set_trust("a", 0.4, 11);
        assert!(l.last_penalty("a").is_some());
    }
}
