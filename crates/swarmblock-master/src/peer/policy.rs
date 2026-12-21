//! Typed peer policies (`accept_policy_json`, `forward_policy_json`,
//! TECH_STACK 5.7, 6.4), parsed strictly and validated on import/update.

use serde::{Deserialize, Serialize};

use crate::store::{validate_id, TrustLevel};

/// Maximum number of entries in the lists of a policy.
const MAX_LIST: usize = 64;
/// Longest scenario name (as for signals).
const MAX_SCENARIO_LEN: usize = 64;
/// Pseudo-scenario for decisions without scenarios (manual blocks, `single_source`).
pub const MANUAL_SCENARIO: &str = "manual";
/// Largest TTL in seconds that a policy may set (10 years).
const MAX_SECS: u64 = 315_360_000;

/// Acceptance policy of a peer (`receive_mode = apply|observe`). Everything that is not
/// explicitly allowed is rejected: without `scenarios` no scenario is
/// accepted; without `target_zones` nothing flows into a zone.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcceptPolicy {
    /// Permitted scenarios; every scenario entry of the foreign decision must be in it.
    pub scenarios: Vec<String>,
    /// Highest adopted TTL in seconds (in addition to the zone maximum).
    pub max_ttl_secs: Option<u64>,
    /// Minimum score of the foreign decision.
    pub min_score: f32,
    /// Minimum trust level of the sender (`untrusted`, `observer`, `trusted`, `core`).
    pub min_trust_level: Option<String>,
    /// Local zones into which decisions of this peer may flow (empty = none).
    pub target_zones: Vec<String>,
    /// Count this peer's aggregates as foreign signal in the local score of the target
    /// zones (only with `receive_mode = apply`; default: no). Aggregates
    /// never trigger a decision alone (see `ScoreBoard::evaluate_with_external`).
    pub accept_aggregates: bool,
}

impl AcceptPolicy {
    /// Parses and validates the JSON text.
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

    /// Minimum trust level (`None`: no requirement).
    #[must_use]
    pub fn min_trust(&self) -> Option<TrustLevel> {
        self.min_trust_level.as_deref().and_then(|l| l.parse().ok())
    }

    /// Is the scenario permitted?
    #[must_use]
    pub fn allows_scenario(&self, scenario: &str) -> bool {
        self.scenarios.iter().any(|s| s == scenario)
    }

    /// Are the scenarios of an incoming decision permitted? Without scenarios (manual
    /// block) the pseudo-scenario `manual` applies; otherwise all scenarios must be permitted.
    #[must_use]
    pub fn allows_decision(&self, scenarios: &[String]) -> bool {
        if scenarios.is_empty() {
            return self.allows_scenario(MANUAL_SCENARIO);
        }
        scenarios.iter().all(|s| self.allows_scenario(s))
    }
}

/// Forwarding/send policy of a peer (`send_enabled`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardPolicy {
    /// Send only own local decisions (default). `false`: additionally
    /// forward adopted foreign decisions with an appended hop.
    pub only_local: bool,
    /// Minimum score of the decision to send.
    pub min_score: f32,
    /// Permitted scenarios (empty = no restriction).
    pub scenarios: Vec<String>,
    /// Highest total TTL (`expires - created`) of a forwarded foreign
    /// decision; longer ones are not forwarded (the signed TTL cannot be
    /// shortened). Without a value no limit.
    pub max_ttl_secs: Option<u64>,
    /// Periodically send own aggregates (from the score board, without client information)
    /// to this peer; `min_score` and `scenarios` filter. Default: no.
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
    /// Parses and validates the JSON text.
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

    /// Does a decision with these scenarios/score satisfy the filters?
    #[must_use]
    pub fn permits(&self, score: f32, scenarios: &[String]) -> bool {
        // Without scenarios the pseudo-scenario `manual` applies (as for `AcceptPolicy`).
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
        // Manual blocks (without scenario) need `manual` in a non-empty list.
        assert!(!p.permits(2.0, &[]));
        let p = ForwardPolicy::parse(r#"{"scenarios":["a","manual"]}"#).unwrap();
        assert!(p.permits(0.0, &[]));
        assert!(!ForwardPolicy::parse(r#"{"scenarios":["a"]}"#)
            .unwrap()
            .permits(0.0, &[]));
    }
}
