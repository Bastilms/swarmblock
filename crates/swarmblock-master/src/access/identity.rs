//! Login-Identitaet (E-Mail-Adresse) des Access-Masters (TECH_STACK 2.12, 5.10, 6.7):
//! Kanonisierung und geheimer Hash (Sicherheitsbefund F4).
//!
//! Die Kanonisierung macht aus allen Schreibweisen einer Mailbox dieselbe Zeichenkette,
//! damit eine Person nicht mit Varianten ihrer Adresse mehrere Accounts anlegen kann:
//! Unicode NFKC, Domain per IDNA nach ASCII, abschliessender Punkt der Domain entfernt,
//! Kleinschreibung, Plus-Suffix entfernt (konfigurierbar, Standard an) und -- nur fuer
//! konfigurierte Anbieter -- die Punkte im lokalen Teil entfernt (`gmail.com`;
//! `googlemail.com` ist dort ein Alias).
//!
//! # Grenzen
//!
//! Eine E-Mail-Identitaet verhindert Sybil-Angriffe grundsaetzlich nicht: wer eine eigene
//! Domain mit Catch-All betreibt, hat beliebig viele gueltige Adressen. Die Kanonisierung
//! schliesst nur die billigen Varianten einer Mailbox. Der eigentliche Schutz kommt aus
//! Quorum, Trust und Karenzzeit (TECH_STACK 5.8), nicht aus der Identitaet.
//!
//! Der Hash ist ein BLAKE3-Keyed-Hash (HMAC-artig) mit einem geheimen Schluessel, der aus
//! dem Schluesselspeicher abgeleitet wird: ohne den Schluessel laesst sich aus einer
//! gestohlenen Datenbank keine Adresse per Woerterbuch zurueckrechnen.

use std::collections::HashSet;
use std::net::IpAddr;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Laengste akzeptierte Adresse (RFC 5321).
const MAX_ADDRESS_LEN: usize = 254;
/// Laengster lokaler Teil.
const MAX_LOCAL_LEN: usize = 64;
/// Vorab-Grenze der Rohlaenge (begrenzt die Arbeit der Normalisierung).
const MAX_RAW_LEN: usize = 1024;
/// Anbieter-Aliase: Domain -> kanonische Domain (nur fuer die Kanonisierung; zugestellt
/// wird an die eingegebene Domain).
const DOMAIN_ALIASES: [(&str, &str); 1] = [("googlemail.com", "gmail.com")];

/// Geheimer Schluessel des Identitaets-Hashes.
pub struct IdentityKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityKey(..)")
    }
}

impl IdentityKey {
    /// Schluessel aus 32 Byte Schluesselmaterial.
    #[must_use]
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// Geheimer Hash der kanonisierten Identitaet (es wird kein Klartext gespeichert).
    #[must_use]
    pub fn hash(&self, canonical: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.0, canonical.as_bytes()).as_bytes()
    }
}

/// Anbieterspezifische Kanonisierungsregeln.
#[derive(Debug, Clone, Default)]
pub struct CanonRules {
    dot_insensitive: HashSet<String>,
    /// `+tag` wird bei allen Domains entfernt.
    plus_insensitive: bool,
}

impl CanonRules {
    /// Regeln aus der Liste der Domains, bei denen Punkte im lokalen Teil bedeutungslos sind,
    /// und der Einstellung, ob `+tag` bei allen Domains ein Alias ist.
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
}

/// Zerlegte und kanonisierte Adresse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEmail {
    /// Kanonische Identitaet (`lokal@domain`), Grundlage von Hash und Maske.
    pub canonical: String,
    /// Zustelladresse: wie eingegeben (NFKC, Domain als ASCII), ohne die Kanonisierung.
    pub delivery: String,
    /// Domain der Zustelladresse (ASCII, kleingeschrieben).
    pub domain: String,
    /// Kanonische Domain (nach Alias-Regel).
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
        // Eine rein numerische letzte Marke gibt es bei keiner echten TLD.
        && ascii
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    valid.then_some(ascii)
}

/// Erlaubt sind nur `[A-Za-z0-9._+-]`. Die weiteren Zeichen des `dot-atom` (`%`, `!`, `/`,
/// `|`, ...) sind formal gueltig, loesen bei manchen Relays aber Quell-Routing an fremde
/// Ziele aus (`user%fremd.example@relay`) und umgingen so Adress- und Domain-Limits.
fn local_char_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._+-".contains(c)
}

/// Lokaler Teil, nur `[A-Za-z0-9._+-]` ohne Punkt am Anfang oder Ende und ohne `..`;
/// Anfuehrungszeichen, Kommentare und Unicode-Lokalteile werden abgelehnt (Zustellung per
/// SMTP ohne SMTPUTF8, keine Header-Einschleusung).
fn local_ok(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= MAX_LOCAL_LEN
        && local.chars().all(local_char_ok)
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
}

/// Zerlegt und kanonisiert eine Adresse; `None`, wenn sie kein gueltiges `lokal@domain` ist.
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

/// Kanonisierte Identitaet (siehe Moduldoku); `None`, wenn sie kein `lokal@domain` ist.
#[must_use]
pub fn canonical_identity(raw: &str, rules: &CanonRules) -> Option<String> {
    parse_email(raw, rules).map(|p| p.canonical)
}

/// Maskierte Anzeige (`a***@e***.com`), fuer `viewer`/`operator` und Listen.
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
            // Quell-Routing-Zeichen und weitere Sonderzeichen des dot-atom.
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
        // Ohne Alias ist auch ein Lokalteil mit fuehrendem Plus eine eigene Mailbox.
        assert!(canonical_identity("+tag@example.com", &off).is_some());
        assert!(canonical_identity("+tag@example.com", &on).is_none());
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
