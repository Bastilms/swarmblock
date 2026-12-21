//! Allowlists (TECH_STACK 5.5): eingebaute Schutzliste (private/reservierte
//! Netze, IANA-Spezialnetze) plus konfigurierbare globale und zonale
//! Allowlist. Adressen daraus werden nie signalisiert oder gesperrt.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;
use swarmblock_core::net::{normalize_ip, normalize_net, ProtectedSet};

use crate::config::AllowlistConfig;

/// Eingebaute Netze (IPv4 und IPv6): ausschliesslich reservierte, private und
/// Spezialnetze (RFC 1918, CGNAT, Loopback, Link-Local, Dokumentation, Multicast, ULA
/// usw.). Oeffentliche Dienste (Suchmaschinen, CDNs, Rootserver, grosse Resolver)
/// sind NICHT eingebaut; sie muessen die Betreiber ueber die globale Allowlist bzw.
/// (Community) `[community] allowlist`/`allowlist_file` pflegen.
const BUILTIN: &[&str] = &[
    // IPv4
    "0.0.0.0/8",       // "dieses" Netz
    "10.0.0.0/8",      // RFC 1918
    "100.64.0.0/10",   // CGNAT
    "127.0.0.0/8",     // Loopback
    "169.254.0.0/16",  // Link-Local
    "172.16.0.0/12",   // RFC 1918
    "192.0.0.0/24",    // IETF-Protokollzuweisungen
    "192.0.2.0/24",    // Dokumentation (TEST-NET-1)
    "192.88.99.0/24",  // 6to4-Relay (veraltet)
    "192.168.0.0/16",  // RFC 1918
    "198.18.0.0/15",   // Benchmarking
    "198.51.100.0/24", // Dokumentation (TEST-NET-2)
    "203.0.113.0/24",  // Dokumentation (TEST-NET-3)
    "224.0.0.0/4",     // Multicast
    "240.0.0.0/4",     // reserviert, inkl. Broadcast
    // IPv6
    "::/128",        // unspezifiziert
    "::1/128",       // Loopback
    "100::/64",      // Discard-Only
    "2001:2::/48",   // Benchmarking
    "2001:db8::/32", // Dokumentation
    "3fff::/20",     // Dokumentation (RFC 9637)
    "fc00::/7",      // ULA
    "fe80::/10",     // Link-Local
    "fec0::/10",     // Site-Local (veraltet)
    "ff00::/8",      // Multicast
];

/// Menge geschuetzter Netze samt Liste (fuer die Anzeige ausgeschnittener Bereiche).
#[derive(Debug, Clone, Default)]
pub struct AllowSet {
    set: ProtectedSet,
    nets: Vec<IpNet>,
}

impl AllowSet {
    /// Fuegt ein Netz hinzu.
    pub fn insert(&mut self, net: IpNet) {
        let net = normalize_net(net);
        self.set.insert(net);
        self.nets.push(net);
    }

    /// Menge aus den Netzen `nets`.
    #[must_use]
    pub fn from_nets(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut s = Self::default();
        for n in nets {
            s.insert(n);
        }
        s
    }

    /// Die eingetragenen Netze (in Eintragsreihenfolge).
    #[must_use]
    pub fn nets(&self) -> &[IpNet] {
        &self.nets
    }

    /// Ueberlappt `net` mit der Menge?
    #[must_use]
    pub fn overlaps(&self, net: &IpNet) -> bool {
        self.set.overlaps(net)
    }

    /// Eingetragene Netze, die sich mit `net` ueberschneiden (auf `net` begrenzt:
    /// ein breiteres geschuetztes Netz wird als `net` selbst gemeldet).
    #[must_use]
    pub fn overlapping(&self, net: &IpNet) -> Vec<IpNet> {
        let net = normalize_net(*net);
        let mut out: Vec<IpNet> = self
            .nets
            .iter()
            .filter(|n| n.contains(&net) || net.contains(*n))
            .map(|n| if n.contains(&net) { net } else { *n })
            .collect();
        out.sort();
        out.dedup();
        let all = out.clone();
        out.retain(|n| !all.iter().any(|m| m != n && m.contains(n)));
        out
    }

    /// Die Menge als `ProtectedSet`.
    #[must_use]
    pub fn protected(&self) -> &ProtectedSet {
        &self.set
    }
}

/// Die eingebaute Schutzliste.
#[must_use]
pub fn builtin() -> AllowSet {
    let mut s = AllowSet::default();
    for n in BUILTIN {
        // Konstante Liste; ein Parsefehler waere ein Programmierfehler und wird
        // durch den Test `builtin_parses` abgefangen.
        if let Ok(net) = n.parse::<IpNet>() {
            s.insert(net);
        }
    }
    s
}

/// Parst eine Adresse oder ein CIDR-Netz.
pub fn parse_entry(text: &str) -> Result<IpNet, String> {
    let text = text.trim();
    let net = match text.parse::<IpNet>() {
        Ok(n) => n,
        Err(_) => text
            .parse::<IpAddr>()
            .map(IpNet::from)
            .map_err(|_| format!("'{text}' is neither an address nor a CIDR network"))?,
    };
    if net.prefix_len() == 0 {
        return Err(format!("'{text}' would allow everything"));
    }
    Ok(normalize_net(net))
}

/// Hoechstzahl Eintraege je API-gepflegter Liste.
pub const MAX_ALLOWLIST_ENTRIES: usize = 1_000;

/// Parst und bereinigt eine Eintragsliste (sortiert, ohne Duplikate, Hoechstzahl).
pub fn parse_entries(entries: &[String]) -> Result<Vec<IpNet>, String> {
    if entries.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(format!(
            "at most {MAX_ALLOWLIST_ENTRIES} entries are allowed"
        ));
    }
    let mut nets = entries
        .iter()
        .map(|e| parse_entry(e))
        .collect::<Result<Vec<_>, _>>()?;
    nets.sort();
    nets.dedup();
    Ok(nets)
}

/// Eingebaute, globale und zonale Allowlist.
#[derive(Debug, Clone)]
pub struct Allowlists {
    builtin: AllowSet,
    global: AllowSet,
    zones: HashMap<String, AllowSet>,
}

impl Default for Allowlists {
    fn default() -> Self {
        Self {
            builtin: builtin(),
            global: AllowSet::default(),
            zones: HashMap::new(),
        }
    }
}

impl Allowlists {
    /// Baut die Listen aus der Konfiguration.
    pub fn from_config(cfg: &AllowlistConfig) -> Result<Self, String> {
        let mut out = Self::default();
        for e in &cfg.global {
            out.global.insert(parse_entry(e)?);
        }
        for (zone, entries) in &cfg.zones {
            let set = out.zones.entry(zone.clone()).or_default();
            for e in entries {
                set.insert(parse_entry(e)?);
            }
        }
        Ok(out)
    }

    /// Ersetzt die globale Liste.
    pub fn set_global(&mut self, nets: Vec<IpNet>) {
        self.global = AllowSet::from_nets(nets);
    }

    /// Ersetzt die Liste einer Zone.
    pub fn set_zone(&mut self, zone_id: &str, nets: Vec<IpNet>) {
        self.zones
            .insert(zone_id.to_owned(), AllowSet::from_nets(nets));
    }

    /// Die konfigurierten globalen Netze.
    #[must_use]
    pub fn global_nets(&self) -> Vec<IpNet> {
        self.global.nets().to_vec()
    }

    /// Die konfigurierten Netze der Zone.
    #[must_use]
    pub fn zone_nets(&self, zone_id: &str) -> Vec<IpNet> {
        self.zones
            .get(zone_id)
            .map_or_else(Vec::new, |z| z.nets().to_vec())
    }

    /// Ist die Adresse in der eingebauten, globalen oder zonalen Liste?
    #[must_use]
    pub fn is_protected_ip(&self, zone_id: &str, ip: IpAddr) -> bool {
        self.overlaps(zone_id, &IpNet::from(normalize_ip(ip)))
    }

    /// Ueberlappt das Netz mit der (konfigurierten bzw. API-gepflegten) globalen Liste?
    #[must_use]
    pub fn global_overlaps(&self, net: &IpNet) -> bool {
        self.global.overlaps(net)
    }

    /// Ueberlappt das Netz mit einer der Listen?
    #[must_use]
    pub fn overlaps(&self, zone_id: &str, net: &IpNet) -> bool {
        self.builtin.overlaps(net)
            || self.global.overlaps(net)
            || self.zones.get(zone_id).is_some_and(|z| z.overlaps(net))
    }

    /// Alle geschuetzten Netze der Zone, die sich mit `net` ueberschneiden.
    #[must_use]
    pub fn overlapping(&self, zone_id: &str, net: &IpNet) -> Vec<IpNet> {
        let mut out = self.builtin.overlapping(net);
        out.extend(self.global.overlapping(net));
        if let Some(z) = self.zones.get(zone_id) {
            out.extend(z.overlapping(net));
        }
        out.sort();
        out.dedup();
        let all = out.clone();
        out.retain(|n| !all.iter().any(|m| m != n && m.contains(n)));
        out
    }

    /// Vereinigte Menge fuer eine Zone (zum Ausschneiden).
    #[must_use]
    pub fn protected_set(&self, zone_id: &str) -> ProtectedSet {
        let mut set = self.builtin.protected().clone();
        for n in self
            .global
            .nets
            .iter()
            .chain(self.zones.get(zone_id).map_or(&[][..], |z| &z.nets[..]))
        {
            set.insert(*n);
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn builtin_parses() {
        for n in BUILTIN {
            n.parse::<IpNet>().unwrap();
        }
        assert_eq!(builtin().nets.len(), BUILTIN.len());
    }

    #[test]
    fn builtin_protects_reserved_and_allows_public() {
        let a = Allowlists::default();
        for p in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "198.19.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(a.is_protected_ip("z", ip(p)), "{p} must be protected");
        }
        for p in ["45.33.32.156", "8.8.8.8", "172.32.0.1", "2606:4700::1111"] {
            assert!(!a.is_protected_ip("z", ip(p)), "{p} must not be protected");
        }
    }

    #[test]
    fn configured_global_and_zone_lists() {
        let mut cfg = AllowlistConfig::default();
        cfg.global.push("45.33.32.0/24".into());
        cfg.zones.insert("zone-a".into(), vec!["8.8.8.8".into()]);
        let a = Allowlists::from_config(&cfg).unwrap();
        assert!(a.is_protected_ip("zone-a", ip("45.33.32.156")));
        assert!(a.is_protected_ip("zone-b", ip("45.33.32.156")));
        assert!(a.is_protected_ip("zone-a", ip("8.8.8.8")));
        assert!(!a.is_protected_ip("zone-b", ip("8.8.8.8")));
        assert!(a
            .protected_set("zone-a")
            .overlaps(&"8.8.8.0/24".parse().unwrap()));
        assert!(!a
            .protected_set("zone-b")
            .overlaps(&"8.8.8.0/24".parse().unwrap()));
    }

    #[test]
    fn lists_can_be_replaced_at_runtime() {
        let mut a = Allowlists::default();
        assert!(!a.is_protected_ip("z", ip("45.33.32.156")));
        a.set_global(parse_entries(&["45.33.32.0/24".into(), "45.33.32.0/24".into()]).unwrap());
        assert_eq!(a.global_nets().len(), 1);
        assert!(a.is_protected_ip("z", ip("45.33.32.156")));
        a.set_global(Vec::new());
        assert!(!a.is_protected_ip("z", ip("45.33.32.156")));
        a.set_zone("z", parse_entries(&["8.8.8.8".into()]).unwrap());
        assert!(a.is_protected_ip("z", ip("8.8.8.8")));
        assert!(!a.is_protected_ip("y", ip("8.8.8.8")));
        assert_eq!(a.zone_nets("z").len(), 1);
    }

    #[test]
    fn invalid_entries_rejected() {
        for bad in ["nope", "1.2.3.4/33", "0.0.0.0/0", "::/0", ""] {
            assert!(parse_entry(bad).is_err(), "{bad}");
        }
        let mut cfg = AllowlistConfig::default();
        cfg.global.push("x".into());
        assert!(Allowlists::from_config(&cfg).is_err());
    }

    #[test]
    fn overlapping_reports_clipped_nets() {
        let mut cfg = AllowlistConfig::default();
        cfg.global.push("45.33.32.0/24".into());
        cfg.global.push("45.0.0.0/8".into());
        let a = Allowlists::from_config(&cfg).unwrap();
        let wide: IpNet = "45.33.0.0/16".parse().unwrap();
        let o = a.overlapping("z", &wide);
        assert_eq!(o, vec![wide]);
        let o = a.overlapping("z", &"46.0.0.0/8".parse().unwrap());
        assert!(o.is_empty());
        let o = a.overlapping("z", &"10.1.0.0/16".parse().unwrap());
        assert_eq!(o.len(), 1);
    }
}
