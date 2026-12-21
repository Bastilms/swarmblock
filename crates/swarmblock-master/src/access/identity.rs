//! Login identity (email address) of the access master (TECH_STACK 2.12, 5.10, 6.7):
//! canonicalization and secret hash (security finding F4).
//!
//! The canonicalization turns all spellings of one mailbox into the same string,
//! so that one person cannot create several accounts with variants of their address:
//! Unicode NFKC, domain to ASCII via IDNA, trailing dot of the domain removed,
//! lowercase, plus suffix removed (configurable, default on) and -- only for
//! configured providers -- the dots in the local part removed (`gmail.com`;
//! `googlemail.com` is an alias there).
//!
//! # Grenzen
//!
//! An email identity does not prevent Sybil attacks in principle: whoever runs their own
//! domain with catch-all has any number of valid addresses. The canonicalization
//! only closes the cheap variants of a mailbox. The real protection comes from the
//! quorum, trust and grace period (TECH_STACK 5.8), not from the identity.
//!
//! The hash is a BLAKE3 keyed hash (HMAC-like) with a secret key derived from
//! the key store: without the key, an address cannot be back-computed from a
//! stolen database by dictionary attack.

use std::collections::HashSet;
use std::net::IpAddr;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::MasterError;
use crate::store::StateStore;

/// Longest accepted address (RFC 5321).
const MAX_ADDRESS_LEN: usize = 254;
/// Longest local part.
const MAX_LOCAL_LEN: usize = 64;
/// Upfront limit on the raw length (bounds the work of the normalization).
const MAX_RAW_LEN: usize = 1024;
/// Provider aliases: domain -> canonical domain (only for canonicalization; delivery
/// goes to the domain entered).
const DOMAIN_ALIASES: [(&str, &str); 1] = [("googlemail.com", "gmail.com")];

/// Secret key of the identity hash.
pub struct IdentityKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityKey(..)")
    }
}

impl IdentityKey {
    /// Key from 32 bytes of key material.
    #[must_use]
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// Secret hash of the canonicalized identity (no plaintext is stored).
    #[must_use]
    pub fn hash(&self, canonical: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.0, canonical.as_bytes()).as_bytes()
    }
}

/// Anbieterspezifische Kanonisierungsregeln.
#[derive(Debug, Clone, Default)]
pub struct CanonRules {
    dot_insensitive: HashSet<String>,
    /// `+tag` is removed for all domains.
    plus_insensitive: bool,
}

impl CanonRules {
    /// Rules from the list of domains for which dots in the local part are meaningless,
    /// and the setting whether `+tag` is an alias for all domains.
    #[must_use]
    pub fn new(dot_insensitive_domains: &[String], plus_insensitive: bool) -> Self {
        Self {
            plus_insensitive,
            dot_insensitive: dot_insensitive_domains
                .iter()
                .filter_map(|d| normalize_domain(d))
                .collect(),
        }
    }

    /// Normalized dot-insensitive domains, sorted (order and letter case of the
    /// configuration do not matter).
    #[must_use]
    pub fn dot_insensitive_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self.dot_insensitive.iter().cloned().collect();
        domains.sort();
        domains
    }

    /// Whether `+tag` is an alias for all domains.
    #[must_use]
    pub fn plus_insensitive(&self) -> bool {
        self.plus_insensitive
    }
}

/// Parsed and canonicalized address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEmail {
    /// Canonical identity (`local@domain`), basis of hash and mask.
    pub canonical: String,
    /// Delivery address: as entered (NFKC, domain as ASCII), without the canonicalization.
    pub delivery: String,
    /// Domain of the delivery address (ASCII, lowercase).
    pub domain: String,
    /// Canonical domain (after alias rule).
    pub canonical_domain: String,
}

fn normalize_domain(raw: &str) -> Option<String> {
    let nfkc: String = raw.trim().nfkc().collect();
    let d = nfkc.strip_suffix('.').unwrap_or(&nfkc);
    if d.is_empty() || d.ends_with('.') || d.len() > 253 {
        return None;
    }
    let ascii = idna::domain_to_ascii_strict(d).ok()?;
    let valid = crate::config::valid_dns_name(&ascii)
        && ascii.contains('.')
        && ascii.parse::<IpAddr>().is_err()
        // A purely numeric last label does not occur with any real TLD.
        && ascii
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    valid.then_some(ascii)
}

/// Only `[A-Za-z0-9._+-]` are allowed. The other characters of the `dot-atom` (`%`, `!`, `/`,
/// `|`, ...) are formally valid, but with some relays trigger source routing to foreign
/// targets (`user%foreign.example@relay`) and so bypass address and domain limits.
fn local_char_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._+-".contains(c)
}

/// Local part, only `[A-Za-z0-9._+-]`, without a dot at the start or end and without `..`;
/// quotation marks, comments and Unicode local parts are rejected (delivery via
/// SMTP without SMTPUTF8, no header injection).
fn local_ok(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= MAX_LOCAL_LEN
        && local.chars().all(local_char_ok)
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
}

/// Parses and canonicalizes an address; `None` if it is not a valid `local@domain`.
#[must_use]
pub fn parse_email(raw: &str, rules: &CanonRules) -> Option<ParsedEmail> {
    let raw = raw.trim();
    if raw.len() > MAX_RAW_LEN {
        return None;
    }
    let nfkc: String = raw.nfkc().collect();
    if nfkc.len() > MAX_ADDRESS_LEN || nfkc.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (local, domain) = nfkc.split_once('@')?;
    if domain.contains('@') || !local_ok(local) {
        return None;
    }
    let domain = normalize_domain(domain)?;
    let canonical_domain = DOMAIN_ALIASES
        .iter()
        .find(|(from, _)| *from == domain)
        .map_or_else(|| domain.clone(), |(_, to)| (*to).to_owned());
    let lower: String = local.to_lowercase().nfkc().collect();
    if !local_ok(&lower) {
        return None;
    }
    let mut canon_local = if rules.plus_insensitive {
        lower.split('+').next().unwrap_or("").to_owned()
    } else {
        lower.clone()
    };
    if rules.dot_insensitive.contains(&canonical_domain) {
        canon_local.retain(|c| c != '.');
    }
    if canon_local.is_empty() {
        return None;
    }
    let canonical = format!("{canon_local}@{canonical_domain}");
    let delivery = format!("{local}@{domain}");
    (canonical.len() <= MAX_ADDRESS_LEN && delivery.len() <= MAX_ADDRESS_LEN).then_some(
        ParsedEmail {
            canonical,
            delivery,
            domain,
            canonical_domain,
        },
    )
}

/// Canonical identity (see module docs); `None` if it is not a `local@domain`.
#[must_use]
pub fn canonical_identity(raw: &str, rules: &CanonRules) -> Option<String> {
    parse_email(raw, rules).map(|p| p.canonical)
}

/// Version of the canonicalization ([`canonical_identity`]). If the results change (rules,
/// aliases, normalization), existing accounts and blocks no longer match each other; then
/// a migration is needed. The portal start checks this via [`check_canonical_email_state`].
pub const CANONICAL_EMAIL_VERSION: u32 = 1;

/// Key of the stored canonicalization state in `master_state`.
const CANONICAL_STATE_KEY: &str = "access.canonical_email";

/// Fixed sample addresses for the fingerprint: aliases, plus suffix, dots, Unicode,
/// IDNA, valid and rejected inputs.
const CANONICAL_SAMPLES: [&str; 8] = [
    "Alice+spam@Example.COM",
    "alice@example.com.",
    "a.l.i.c.e@gmail.com",
    "Alice+tag@googlemail.com",
    "\u{ff41}\u{ff4c}ice@example.com",
    "alice@b\u{fc}cher.example",
    "+tag@example.com",
    "not an address",
];

/// Hash of the canonical forms of the fixed samples under the given rules.
fn sample_hash(rules: &CanonRules) -> String {
    let mut hasher = blake3::Hasher::new();
    for sample in CANONICAL_SAMPLES {
        hasher.update(sample.as_bytes());
        hasher.update(b"\n");
        match canonical_identity(sample, rules) {
            Some(canonical) => {
                hasher.update(b"ok:");
                hasher.update(canonical.as_bytes());
            }
            None => {
                hasher.update(b"rejected");
            }
        }
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

/// Canonicalization state stored at the portal start (as JSON, so that the rules stay
/// readable in the database). Two parts are compared separately, so that the error can say
/// whether the implementation or the configuration differs:
///
/// * `version` and `implementation` (fixed samples under fixed rules) change only when the
///   code changes. `samples` (fixed samples under the configured rules) also catches a
///   changed implementation.
/// * `dot_insensitive_domains` and `plus_insensitive` are the effective configured rules.
///   The domains are normalized and sorted, so their order and letter case do not count.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CanonicalState {
    version: u32,
    implementation: String,
    dot_insensitive_domains: Vec<String>,
    plus_insensitive: bool,
    samples: String,
}

impl CanonicalState {
    fn current(rules: &CanonRules) -> Self {
        let fixed = CanonRules::new(&["gmail.com".to_owned()], true);
        Self {
            version: CANONICAL_EMAIL_VERSION,
            implementation: sample_hash(&fixed),
            dot_insensitive_domains: rules.dot_insensitive_domains(),
            plus_insensitive: rules.plus_insensitive(),
            samples: sample_hash(rules),
        }
    }
}

/// Fingerprint of the canonicalization implementation (fixed samples under fixed rules,
/// independent of the configuration). Catches a code change even when
/// [`CANONICAL_EMAIL_VERSION`] was not raised.
#[must_use]
pub fn canonical_fingerprint() -> String {
    CanonicalState::current(&CanonRules::new(&["gmail.com".to_owned()], true)).implementation
}

/// Stored value for the rules: `CanonicalState` as JSON.
fn canonical_state_value(rules: &CanonRules) -> Result<String, MasterError> {
    serde_json::to_string(&CanonicalState::current(rules)).map_err(|e| {
        MasterError::Invalid(format!(
            "access portal: cannot encode the canonicalization state: {e}"
        ))
    })
}

/// Stored value of the format before the JSON state: `v<version>:<64 hex digits>`.
fn is_legacy_format(stored: &str) -> bool {
    stored.strip_prefix('v').is_some_and(|rest| {
        rest.split_once(':').is_some_and(|(version, hex)| {
            !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_digit())
                && hex.len() == 64
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
        })
    })
}

/// Legacy value that matches the current implementation (same version and fingerprint). The
/// software is unreleased, so only this value counts as "no value" once and is replaced.
fn is_current_legacy_value(stored: &str) -> bool {
    stored == format!("v{CANONICAL_EMAIL_VERSION}:{}", canonical_fingerprint())
}

/// Reason for refusing a canonicalization state of another implementation.
const IMPLEMENTATION_CHANGED: &str = "the canonicalization implementation changed (version or \
    fingerprint differ from the stored value); existing accounts and bans would no longer \
    match. A migration is required before the portal can start";

/// Checks the canonicalization state at the portal start, against the configured `rules`:
/// without an entry the current is stored. If the stored state differs, that is an error and
/// the portal does not start: a changed implementation needs a migration of the accounts and
/// bans; a changed configuration is reverted by setting the named keys back.
pub async fn check_canonical_email_state<S: StateStore + ?Sized>(
    store: &S,
    rules: &CanonRules,
) -> Result<(), MasterError> {
    let current_value = canonical_state_value(rules)?;
    let Some(stored_value) = store.get_state(CANONICAL_STATE_KEY).await? else {
        store.set_state(CANONICAL_STATE_KEY, &current_value).await?;
        return Ok(());
    };
    let stored: CanonicalState = match serde_json::from_str(&stored_value) {
        Ok(state) => state,
        Err(_) if is_current_legacy_value(&stored_value) => {
            store.set_state(CANONICAL_STATE_KEY, &current_value).await?;
            return Ok(());
        }
        Err(_) if is_legacy_format(&stored_value) => {
            return Err(MasterError::Invalid(format!(
                "access portal: the email canonicalization differs from the stored state. {IMPLEMENTATION_CHANGED}"
            )))
        }
        Err(_) => {
            return Err(MasterError::Invalid(
                "access portal: the stored email canonicalization state is unreadable; the \
                 portal does not start"
                    .into(),
            ))
        }
    };
    let current = CanonicalState::current(rules);
    let config_changed = stored.dot_insensitive_domains != current.dot_insensitive_domains
        || stored.plus_insensitive != current.plus_insensitive;
    let implementation_changed = stored.version != current.version
        || stored.implementation != current.implementation
        || (!config_changed && stored.samples != current.samples);
    if !implementation_changed && !config_changed {
        return Ok(());
    }
    let mut problems = Vec::new();
    if implementation_changed {
        problems.push(IMPLEMENTATION_CHANGED.to_owned());
    }
    if config_changed {
        let mut keys = Vec::new();
        if stored.dot_insensitive_domains != current.dot_insensitive_domains {
            keys.push(format!(
                "`access.portal.dot_insensitive_domains` back to {:?} (currently {:?})",
                stored.dot_insensitive_domains, current.dot_insensitive_domains
            ));
        }
        if stored.plus_insensitive != current.plus_insensitive {
            keys.push(format!(
                "`access.portal.plus_insensitive` back to {} (currently {})",
                stored.plus_insensitive, current.plus_insensitive
            ));
        }
        problems.push(format!(
            "the email canonicalization configuration changed; set {} to restore the stored \
             rules, then the portal starts again",
            keys.join(" and ")
        ));
    }
    Err(MasterError::Invalid(format!(
        "access portal: the email canonicalization differs from the stored state. {}",
        problems.join(". ")
    )))
}

/// Masked display (`a***@e***.com`), for `viewer`/`operator` and lists.
#[must_use]
pub fn mask_identity(canonical: &str) -> String {
    let (local, domain) = canonical.split_once('@').unwrap_or((canonical, ""));
    let first = |s: &str| s.chars().next().map(String::from).unwrap_or_default();
    let (host, tld) = domain.rsplit_once('.').unwrap_or((domain, ""));
    format!("{}***@{}***.{}", first(local), first(host), tld)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> CanonRules {
        CanonRules::new(&["gmail.com".to_owned()], true)
    }

    fn canon(raw: &str) -> Option<String> {
        canonical_identity(raw, &rules())
    }

    #[test]
    fn variants_of_one_mailbox_share_one_identity() {
        let c = canon("  Alice+spam@Example.COM ").unwrap();
        assert_eq!(c, "alice@example.com");
        assert_eq!(mask_identity(&c), "a***@e***.com");
        for same in [
            "alice@example.com.",
            "ALICE@EXAMPLE.COM",
            "alice+x+y@example.com",
            "\u{ff41}\u{ff4c}ice@example.com",
        ] {
            assert_eq!(canon(same).as_deref(), Some("alice@example.com"), "{same}");
        }
        assert_eq!(
            canon("a.l.i.c.e@example.com").unwrap(),
            "a.l.i.c.e@example.com"
        );
        assert_eq!(
            canon("alice@b\u{fc}cher.example").unwrap(),
            "alice@xn--bcher-kva.example"
        );
        assert_eq!(
            canon("alice@BÜCHER.example"),
            canon("alice@xn--bcher-kva.example")
        );
    }

    #[test]
    fn dots_only_count_for_configured_providers_and_googlemail_is_an_alias() {
        for same in [
            "a.l.i.c.e@gmail.com",
            "Alice+tag@gmail.com",
            "al.ice@googlemail.com",
            "alice@googlemail.com.",
        ] {
            assert_eq!(canon(same).as_deref(), Some("alice@gmail.com"), "{same}");
        }
        let p = parse_email("Al.ice@googlemail.com", &rules()).unwrap();
        assert_eq!(p.delivery, "Al.ice@googlemail.com");
        assert_eq!(p.domain, "googlemail.com");
        assert_eq!(p.canonical_domain, "gmail.com");
        assert_ne!(canon("a.lice@example.com"), canon("alice@example.com"));
        let none = CanonRules::new(&[], true);
        assert_ne!(
            canonical_identity("a.lice@gmail.com", &none),
            canonical_identity("alice@gmail.com", &none)
        );
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        for bad in [
            "",
            "no-at",
            "@x.com",
            "a@b",
            "a b@c.com",
            "a@b@c.com",
            "+tag@example.com",
            "a..b@example.com",
            ".a@example.com",
            "a.@example.com",
            "\"a b\"@example.com",
            "a<b>@example.com",
            "a@exa_mple.com",
            "a@[127.0.0.1]",
            "a@127.0.0.1",
            "a@example.123",
            "a@example.com..",
            "a@.example.com",
            "\u{e4}lice@example.com",
            "a\r\nBcc: x@y.z@example.com",
            // Source-routing characters and other special characters of the dot-atom.
            "user%other.example@example.com",
            "a!b@example.com",
            "a/b@example.com",
            "a|b@example.com",
            "a=b@example.com",
            "a'b@example.com",
            "a&b@example.com",
            "a{b}@example.com",
        ] {
            assert!(canon(bad).is_none(), "{bad:?}");
        }
        assert!(canon(&format!("{}@example.com", "a".repeat(65))).is_none());
        assert!(canon(&format!("a@{}.com", "b".repeat(300))).is_none());
        assert!(canon(&"x".repeat(5000)).is_none());
    }

    #[test]
    fn the_plus_suffix_is_only_an_alias_when_configured() {
        let off = CanonRules::new(&[], false);
        let on = CanonRules::new(&[], true);
        assert_eq!(
            canonical_identity("Alice+Shop@example.com", &off).as_deref(),
            Some("alice+shop@example.com")
        );
        assert_ne!(
            canonical_identity("alice+shop@example.com", &off),
            canonical_identity("alice@example.com", &off)
        );
        assert_eq!(
            canonical_identity("alice+shop@example.com", &on),
            canonical_identity("alice@example.com", &on)
        );
        // Without an alias, a local part with a leading plus is also its own mailbox.
        assert!(canonical_identity("+tag@example.com", &off).is_some());
        assert!(canonical_identity("+tag@example.com", &on).is_none());
    }

    async fn memory_store() -> crate::store::SqliteStore {
        crate::store::SqliteStore::open_in_memory(crate::store::SqliteOptions::default())
            .await
            .unwrap()
    }

    fn rules_of(domains: &[&str], plus: bool) -> CanonRules {
        let domains: Vec<String> = domains.iter().map(|d| (*d).to_owned()).collect();
        CanonRules::new(&domains, plus)
    }

    /// Stored value with one field replaced (to simulate a state from another configuration).
    fn stored_with(rules: &CanonRules, field: &str, value: serde_json::Value) -> String {
        let mut v: serde_json::Value =
            serde_json::from_str(&canonical_state_value(rules).unwrap()).unwrap();
        v[field] = value;
        v.to_string()
    }

    #[tokio::test]
    async fn first_start_stores_the_canonical_state_with_readable_rules() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com", "example.org"], false);
        assert!(store
            .get_state(CANONICAL_STATE_KEY)
            .await
            .unwrap()
            .is_none());
        check_canonical_email_state(&store, &rules).await.unwrap();
        let stored = store.get_state(CANONICAL_STATE_KEY).await.unwrap().unwrap();
        assert_eq!(stored, canonical_state_value(&rules).unwrap());
        assert!(stored.contains(r#""dot_insensitive_domains":["example.org","gmail.com"]"#));
        assert!(stored.contains(r#""plus_insensitive":false"#));
    }

    #[tokio::test]
    async fn unchanged_rules_start() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com"], true);
        check_canonical_email_state(&store, &rules).await.unwrap();
        check_canonical_email_state(&store, &rules).await.unwrap();
    }

    #[tokio::test]
    async fn reordered_domains_and_letter_case_start() {
        let store = memory_store().await;
        check_canonical_email_state(&store, &rules_of(&["gmail.com", "Example.ORG"], true))
            .await
            .unwrap();
        check_canonical_email_state(&store, &rules_of(&["EXAMPLE.org", "Gmail.com"], true))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_changed_domain_list_refuses_and_names_the_key() {
        let store = memory_store().await;
        check_canonical_email_state(&store, &rules_of(&["gmail.com"], true))
            .await
            .unwrap();
        let err = check_canonical_email_state(&store, &rules_of(&[], true))
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("configuration changed"), "{msg}");
        assert!(
            msg.contains("access.portal.dot_insensitive_domains` back to [\"gmail.com\"]"),
            "{msg}"
        );
        assert!(!msg.contains("plus_insensitive"), "{msg}");
        assert!(!msg.contains("implementation changed"), "{msg}");
    }

    #[tokio::test]
    async fn a_changed_plus_setting_refuses_and_names_the_key() {
        let store = memory_store().await;
        check_canonical_email_state(&store, &rules_of(&["gmail.com"], true))
            .await
            .unwrap();
        let err = check_canonical_email_state(&store, &rules_of(&["gmail.com"], false))
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("access.portal.plus_insensitive` back to true (currently false)"),
            "{msg}"
        );
        assert!(!msg.contains("dot_insensitive_domains"), "{msg}");
    }

    #[tokio::test]
    async fn a_changed_implementation_version_refuses() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com"], true);
        store
            .set_state(
                CANONICAL_STATE_KEY,
                &stored_with(&rules, "version", 0.into()),
            )
            .await
            .unwrap();
        let err = check_canonical_email_state(&store, &rules)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("implementation changed"), "{msg}");
        assert!(msg.contains("migration is required"), "{msg}");
        assert!(!msg.contains("configuration changed"), "{msg}");
    }

    #[tokio::test]
    async fn a_changed_implementation_fingerprint_refuses() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com"], true);
        store
            .set_state(
                CANONICAL_STATE_KEY,
                &stored_with(&rules, "implementation", "0".repeat(64).into()),
            )
            .await
            .unwrap();
        let err = check_canonical_email_state(&store, &rules)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("implementation changed"));
    }

    #[tokio::test]
    async fn a_legacy_value_of_the_same_implementation_counts_as_no_value_once() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com"], true);
        // Format before the JSON state: `v1:` and the fingerprint of the same implementation.
        let legacy = format!("v1:{}", canonical_fingerprint());
        store.set_state(CANONICAL_STATE_KEY, &legacy).await.unwrap();
        check_canonical_email_state(&store, &rules).await.unwrap();
        assert_eq!(
            store.get_state(CANONICAL_STATE_KEY).await.unwrap(),
            Some(canonical_state_value(&rules).unwrap())
        );
    }

    #[tokio::test]
    async fn a_legacy_value_with_another_fingerprint_refuses() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com"], true);
        let legacy = format!("v1:{}", "a".repeat(64));
        store.set_state(CANONICAL_STATE_KEY, &legacy).await.unwrap();
        let err = check_canonical_email_state(&store, &rules)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("implementation changed"), "{err}");
        // The stored value is left untouched.
        assert_eq!(
            store.get_state(CANONICAL_STATE_KEY).await.unwrap(),
            Some(legacy)
        );
    }

    #[tokio::test]
    async fn a_legacy_value_with_another_version_refuses() {
        let store = memory_store().await;
        let rules = rules_of(&["gmail.com"], true);
        let legacy = format!("v0:{}", canonical_fingerprint());
        store.set_state(CANONICAL_STATE_KEY, &legacy).await.unwrap();
        let err = check_canonical_email_state(&store, &rules)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("implementation changed"), "{err}");
    }

    #[tokio::test]
    async fn an_unreadable_stored_value_refuses_to_start() {
        let store = memory_store().await;
        store
            .set_state(CANONICAL_STATE_KEY, "v0:manipulated")
            .await
            .unwrap();
        let err = check_canonical_email_state(&store, &rules_of(&["gmail.com"], true))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unreadable"), "{err}");
    }

    #[test]
    fn the_fingerprint_is_stable_and_covers_the_samples() {
        assert_eq!(canonical_fingerprint(), canonical_fingerprint());
        assert_eq!(canonical_fingerprint().len(), 64);
    }

    #[test]
    fn the_hash_is_keyed() {
        let (k1, k2) = (
            IdentityKey::from_bytes([1; 32]),
            IdentityKey::from_bytes([2; 32]),
        );
        assert_eq!(k1.hash("a@example.com"), k1.hash("a@example.com"));
        assert_ne!(k1.hash("a@example.com"), k2.hash("a@example.com"));
        assert_ne!(k1.hash("a@example.com"), k1.hash("b@example.com"));
        assert_eq!(format!("{k1:?}"), "IdentityKey(..)");
    }
}
