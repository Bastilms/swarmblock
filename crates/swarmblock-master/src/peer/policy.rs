//! Typisierte Peer-Policies (`accept_policy_json`, `forward_policy_json`,
//! TECH_STACK 5.7, 6.4), streng geparst und beim Import/Update validiert.

use serde::{Deserialize, Serialize};

use crate::store::{validate_id, TrustLevel};

/// Hoechstzahl Eintraege in den Listen einer Policy.
const MAX_LIST: usize = 64;
/// Laengste Szenario-Bezeichnung (wie bei Signalen).
const MAX_SCENARIO_LEN: usize = 64;
/// Pseudo-Szenario fuer Decisions ohne Szenarien (manuelle Blocks, `single_source`).
pub const MANUAL_SCENARIO: &str = "manual";
/// Groesste TTL in Sekunden, die eine Policy setzen darf (10 Jahre).
const MAX_SECS: u64 = 315_360_000;

/// Annahme-Policy eines Peers (`receive_mode = apply|observe`). Alles, was nicht
/// ausdruecklich erlaubt ist, wird abgelehnt: ohne `scenarios` wird kein Szenario
/// angenommen, ohne `target_zones` fliesst nichts in eine Zone.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcceptPolicy {
    /// Erlaubte Szenarien; jede Szenario-Angabe der fremden Decision muss darin stehen.
    pub scenarios: Vec<String>,
    /// Hoechste uebernommene TTL in Sekunden (zusaetzlich zum Zonen-Maximum).
    pub max_ttl_secs: Option<u64>,
    /// Mindest-Score der fremden Decision.
    pub min_score: f32,
    /// Mindest-Trust-Stufe des Absenders (`untrusted`, `observer`, `trusted`, `core`).
    pub min_trust_level: Option<String>,
    /// Lokale Zonen, in die Decisions dieses Peers einfliessen duerfen (leer = keine).
    pub target_zones: Vec<String>,
    /// Aggregate dieses Peers als Fremdsignal in den lokalen Score der Zielzonen
    /// einrechnen (nur bei `receive_mode = apply`; Standard: nein). Aggregate
    /// loesen nie allein eine Decision aus (siehe `ScoreBoard::evaluate_with_external`).
    pub accept_aggregates: bool,
}

impl AcceptPolicy {
    /// Parst und validiert den JSON-Text.
    pub fn parse(json: &str) -> Result<Self, String> {
        require_object("accept_policy", json)?;
        let p: Self =
            serde_json::from_str(json).map_err(|e| format!("invalid accept_policy: {e}"))?;
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), String> {
        check_scenarios("accept_policy.scenarios", &self.scenarios)?;
        if self.max_ttl_secs.is_some_and(|t| t == 0 || t > MAX_SECS) {
            return Err("accept_policy.max_ttl_secs must be between 1 and 315360000".into());
        }
        if !self.min_score.is_finite() || self.min_score < 0.0 {
            return Err("accept_policy.min_score must be a finite number >= 0".into());
        }
        if let Some(l) = &self.min_trust_level {
            l.parse::<TrustLevel>()
                .map_err(|_| "accept_policy.min_trust_level is invalid".to_owned())?;
        }
        if self.target_zones.len() > MAX_LIST {
            return Err("accept_policy.target_zones has too many entries".into());
        }
        for z in &self.target_zones {
            validate_id(z).map_err(|_| "accept_policy.target_zones: invalid zone id".to_owned())?;
        }
        Ok(())
    }

    /// Mindest-Trust-Stufe (`None`: keine Anforderung).
    #[must_use]
    pub fn min_trust(&self) -> Option<TrustLevel> {
        self.min_trust_level.as_deref().and_then(|l| l.parse().ok())
    }

    /// Ist das Szenario erlaubt?
    #[must_use]
    pub fn allows_scenario(&self, scenario: &str) -> bool {
        self.scenarios.iter().any(|s| s == scenario)
    }

    /// Sind die Szenarien einer eingehenden Decision erlaubt? Ohne Szenarien (manueller
    /// Block) gilt das Pseudo-Szenario `manual`; sonst muessen alle Szenarien erlaubt sein.
    #[must_use]
    pub fn allows_decision(&self, scenarios: &[String]) -> bool {
        if scenarios.is_empty() {
            return self.allows_scenario(MANUAL_SCENARIO);
        }
        scenarios.iter().all(|s| self.allows_scenario(s))
    }
}

/// Weiterleitungs-/Sende-Policy eines Peers (`send_enabled`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardPolicy {
    /// Nur eigene lokale Decisions senden (Standard). `false`: zusaetzlich
    /// uebernommene fremde Decisions mit angehaengtem Hop weiterleiten.
    pub only_local: bool,
    /// Mindest-Score der zu sendenden Decision.
    pub min_score: f32,
    /// Erlaubte Szenarien (leer = keine Einschraenkung).
    pub scenarios: Vec<String>,
    /// Hoechste Gesamt-TTL (`expires - created`) einer weitergeleiteten fremden
    /// Decision; laengere werden nicht weitergeleitet (die signierte TTL laesst
    /// sich nicht kuerzen). Ohne Wert keine Grenze.
    pub max_ttl_secs: Option<u64>,
    /// Periodisch eigene Aggregate (aus dem ScoreBoard, ohne Client-Informationen)
    /// an diesen Peer senden; `min_score` und `scenarios` filtern. Standard: nein.
    pub send_aggregates: bool,
}

impl Default for ForwardPolicy {
    fn default() -> Self {
        Self {
            only_local: true,
            min_score: 0.0,
            scenarios: Vec::new(),
            max_ttl_secs: None,
            send_aggregates: false,
        }
    }
}

impl ForwardPolicy {
    /// Parst und validiert den JSON-Text.
    pub fn parse(json: &str) -> Result<Self, String> {
        require_object("forward_policy", json)?;
        let p: Self =
            serde_json::from_str(json).map_err(|e| format!("invalid forward_policy: {e}"))?;
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), String> {
        check_scenarios("forward_policy.scenarios", &self.scenarios)?;
        if self.max_ttl_secs.is_some_and(|t| t == 0 || t > MAX_SECS) {
            return Err("forward_policy.max_ttl_secs must be between 1 and 315360000".into());
        }
        if !self.min_score.is_finite() || self.min_score < 0.0 {
            return Err("forward_policy.min_score must be a finite number >= 0".into());
        }
        Ok(())
    }

    /// Erfuellt eine Decision mit diesen Szenarien/Score die Filter?
    #[must_use]
    pub fn permits(&self, score: f32, scenarios: &[String]) -> bool {
        // Ohne Szenarien gilt das Pseudo-Szenario `manual` (wie bei `AcceptPolicy`).
        let manual = [MANUAL_SCENARIO.to_owned()];
        let scenarios = if scenarios.is_empty() {
            &manual[..]
        } else {
            scenarios
        };
        score >= self.min_score
            && (self.scenarios.is_empty() || scenarios.iter().all(|s| self.scenarios.contains(s)))
    }
}

fn require_object(name: &str, json: &str) -> Result<(), String> {
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(v) if v.is_object() => Ok(()),
        _ => Err(format!("{name} must be a JSON object")),
    }
}

fn check_scenarios(name: &str, list: &[String]) -> Result<(), String> {
    if list.len() > MAX_LIST {
        return Err(format!("{name} has too many entries"));
    }
    for s in list {
        if s.is_empty() || s.len() > MAX_SCENARIO_LEN || s.chars().any(char::is_control) {
            return Err(format!("{name}: invalid scenario name"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_policy_is_strict() {
        let p = AcceptPolicy::parse("{}").unwrap();
        assert!(p.target_zones.is_empty() && p.scenarios.is_empty());
        let p = AcceptPolicy::parse(
            r#"{"scenarios":["a"],"max_ttl_secs":60,"min_score":1.5,
                "min_trust_level":"trusted","target_zones":["z1"]}"#,
        )
        .unwrap();
        assert_eq!(p.min_trust(), Some(TrustLevel::Trusted));
        assert!(p.allows_scenario("a") && !p.allows_scenario("b"));
        assert!(p.allows_decision(&["a".into()]) && !p.allows_decision(&["a".into(), "b".into()]));
        assert!(!p.allows_decision(&[]));
        let p = AcceptPolicy::parse(r#"{"scenarios":["manual"]}"#).unwrap();
        assert!(p.allows_decision(&[]) && !p.allows_decision(&["a".into()]));
        for bad in [
            r#"{"bogus":1}"#,
            r#"{"max_ttl_secs":0}"#,
            r#"{"min_score":-1}"#,
            r#"{"min_trust_level":"god"}"#,
            r#"{"target_zones":["Bad Zone"]}"#,
            r#"{"scenarios":[""]}"#,
            "[]",
        ] {
            assert!(AcceptPolicy::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn forward_policy_defaults_to_local_only() {
        let p = ForwardPolicy::parse("{}").unwrap();
        assert!(p.only_local && p.permits(0.0, &["x".into()]));
        let p = ForwardPolicy::parse(r#"{"min_score":2,"scenarios":["a"]}"#).unwrap();
        assert!(!p.permits(1.0, &["a".into()]));
        assert!(p.permits(2.0, &["a".into()]));
        assert!(!p.permits(2.0, &["b".into()]));
        assert!(ForwardPolicy::parse(r#"{"x":1}"#).is_err());
        // Manuelle Blocks (ohne Szenario) brauchen `manual` in einer nicht leeren Liste.
        assert!(!p.permits(2.0, &[]));
        let p = ForwardPolicy::parse(r#"{"scenarios":["a","manual"]}"#).unwrap();
        assert!(p.permits(0.0, &[]));
        assert!(!ForwardPolicy::parse(r#"{"scenarios":["a"]}"#)
            .unwrap()
            .permits(0.0, &[]));
    }
}
