//! OIDC-Login am Access-Portal (TECH_STACK 2.12, 5.10, 6.7; Meilenstein 7c3b Teil 2).
//!
//! Authorization Code mit PKCE (S256), `state` und `nonce`; die ID-Token-Pruefung
//! (Signatur ueber die JWKS des Anbieters, `iss`, `aud`, `exp`, `nonce`) uebernimmt
//! `openidconnect`. Nur asymmetrische Algorithmen sind zugelassen (kein `none`, kein HMAC).
//!
//! Die Identitaet bleibt die kanonische E-Mail-Adresse: Ein Anbieter-Login mit einer vom
//! Anbieter bestaetigten Adresse meldet sich am Konto dieser Adresse an, gleich ob es per
//! Anmelde-Link angelegt wurde. Zusaetzlich wird der Hash von Aussteller + Subject am Konto
//! gehalten (`oidc_identity_hash`), damit ein Anbieter-Konto nicht an zwei Konten haengt.
//!
//! Die Verbindung zum Anbieter ist "extern, best effort": TLS 1.3 mit `X25519MLKEM768`
//! bevorzugt, klassischer Fallback erlaubt (wie das Portal), Web-PKI-Wurzeln, keine
//! Weiterleitungen, Zeitlimits. Dieses Modul nutzt ausschliesslich aws-lc-rs (kein `ring`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, HttpRequest, HttpResponse, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse as _,
};
use rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

use super::service::{Login, LoginIdentity, PortalError};
use super::{ip_key, random_b64, PortalState};
use crate::access::{mask_identity, parse_email};
use crate::config::{normalize_email_domain, OidcProviderConfig};
use crate::error::MasterError;
use crate::store::Millis;
use crate::util::{hex, read_secret_file};

/// Name des Cookies, das Login-Versuch (`state`) und Browser verbindet. `__Host-`: nur
/// `Secure`, `Path=/`, ohne `Domain`.
pub const OIDC_COOKIE: &str = "__Host-swb_oidc";
/// Lebensdauer eines Login-Versuchs (`state`, Cookie).
pub(crate) const STATE_TTL_MS: Millis = 600_000;
/// Harte Obergrenze gleichzeitig offener Login-Versuche. Ist sie voll und raeumt auch das
/// Ablaufen nichts frei, wird ein neuer Versuch abgelehnt (wie beim Limiter der Portals).
const STATE_MAX: usize = 10_000;
/// Hoechstzahl gleichzeitig offener Login-Versuche je Client-IP (Schluessel wie bei den
/// Portal-Limitern, [`ip_key`]). Ohne diese Grenze fuellen wenige Quell-IPs die globale
/// Tabelle und sperren damit den Login aller Nutzer aus.
const MAX_OPEN_PER_IP: usize = 10;
/// Zeitlimit je Verbindung zum Anbieter (Verbindung und Gesamtdauer).
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Groesste Antwort eines Anbieters (Discovery, JWKS, Token), die gelesen wird. Groessere
/// Antworten brechen ab, damit ein Anbieter den Speicher nicht fuellen kann.
const MAX_PROVIDER_RESPONSE_BYTES: usize = 1024 * 1024;
/// Groesste Secret-Datei (eine Zeile).
const MAX_SECRET_FILE_BYTES: u64 = 4 * 1024;
/// Abstand der Discovery-Auffrischung, solange ein Stand vorliegt.
const REFRESH_EVERY_MS: Millis = 3_600_000;
/// Abstand neuer Versuche, solange noch kein Stand vorliegt.
const RETRY_EVERY_MS: Millis = 60_000;
/// Kontext des Hashs der Login-Versuch-Schluessel (nicht geheim; nur Indexierung).
const STATE_KEY_CONTEXT: &str = "swarmblock portal oidc state v1";
/// Kontext des Hashs des Cookie-Werts (Bindung des Login-Versuchs an den Browser).
const BINDING_CONTEXT: &str = "swarmblock portal oidc binding v1";

/// Meldung bei einem Anbieter-Konto, das an eine andere Adresse gebunden ist.
pub(crate) const BOUND_MSG: &str =
    "Dieses Anbieter-Konto ist an eine andere Adresse gebunden. Wenden Sie sich an den Betreiber.";
/// Meldung bei einem Account, der schon mit einem anderen Anbieter-Konto verbunden ist.
pub(crate) const OTHER_SUBJECT_MSG: &str = "Dieser Account ist bereits mit einem anderen Anbieter-Konto verbunden. Wenden Sie sich an den Betreiber.";

/// Fehler eines OIDC-Schritts.
#[derive(Debug)]
pub(crate) enum OidcError {
    /// Anbieter nicht verfuegbar (keine gueltige Discovery bisher, Versuchstabelle voll).
    Unavailable,
    /// Anmeldung fehlgeschlagen; die Seite bleibt neutral (Grund steht nur im Audit).
    Failed,
    /// Anmeldung abgelehnt; der Text darf dem Nutzer gezeigt werden.
    Rejected(&'static str),
    /// Interner Fehler.
    Internal,
}

impl From<PortalError> for OidcError {
    fn from(e: PortalError) -> Self {
        match e {
            PortalError::Rejected(m) => Self::Rejected(m),
            PortalError::Gone | PortalError::Internal => Self::Internal,
        }
    }
}

impl From<MasterError> for OidcError {
    fn from(e: MasterError) -> Self {
        tracing::error!(error = %e, "portal oidc: internal error");
        Self::Internal
    }
}

/// Ergebnis des Starts: Ziel beim Anbieter und der Wert des Bindungs-Cookies.
pub(crate) struct OidcStart {
    pub url: String,
    pub binding: String,
}

/// Ein Login-Versuch zwischen Start und Rueckkehr (nur im Speicher).
struct Pending {
    provider: String,
    /// Hash des Cookie-Werts; der Rueckruf muss denselben Browser haben.
    binding: [u8; 32],
    nonce: String,
    verifier: Zeroizing<String>,
    created_at: Millis,
    /// Client-IP des Starts, als Schluessel ([`ip_key`]) fuer [`MAX_OPEN_PER_IP`].
    ip: IpAddr,
}

fn pending_live(p: &Pending, now: Millis) -> bool {
    now.saturating_sub(p.created_at) < STATE_TTL_MS
}

/// Warum ein Login-Versuch nicht angelegt wurde.
enum Refused {
    /// Die Tabelle ist voll (auch nach dem Entfernen abgelaufener Versuche).
    Full,
    /// Diese Client-IP hat schon [`MAX_OPEN_PER_IP`] offene Versuche.
    IpBusy,
}

/// Ein Anbieter aus `[[access.portal.oidc]]` mit seinem letzten gueltigen Discovery-Stand.
struct Provider {
    name: String,
    issuer: String,
    client_id: String,
    secret: Zeroizing<String>,
    scopes: Vec<String>,
    /// `true` bei `allowed_email_domains = ["*"]`: alle Domains erlaubt.
    allow_all_domains: bool,
    /// Erlaubte Domains (normalisiert), nur wenn nicht `allow_all_domains`.
    allowed_domains: Vec<String>,
    /// `trust_unverified_email`: fehlendes oder falsches `email_verified` wird akzeptiert.
    trust_unverified_email: bool,
    redirect_uri: String,
    /// Eigener Client je Anbieter: sein Resolver kennt den Issuer-Host dieses Anbieters.
    http: reqwest::Client,
    policy: Arc<HostPolicy>,
    known: Mutex<Known>,
}

impl Provider {
    /// Ob die Adresse-Domain (wie eingegeben oder kanonisch) bei diesem Anbieter erlaubt ist.
    fn allows_domain(&self, domain: &str, canonical_domain: &str) -> bool {
        self.allow_all_domains
            || self
                .allowed_domains
                .iter()
                .any(|d| d == domain || d == canonical_domain)
    }
}

/// Discovery-Stand: letzte gueltige Metadaten (mit JWKS) und Zeitpunkte der Versuche.
#[derive(Default)]
struct Known {
    metadata: Option<Arc<CoreProviderMetadata>>,
    good_at: Option<Millis>,
    attempted_at: Option<Millis>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Das Secret erscheint nie in Debug-Ausgaben.
        f.debug_struct("Provider")
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// Laufzeitzustand aller OIDC-Anbieter des Portals.
pub(crate) struct OidcRuntime {
    providers: Vec<Provider>,
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    /// Ein Discovery-Lauf ist im Gang (keine ueberlappenden Laeufe).
    busy: AtomicBool,
}

impl std::fmt::Debug for OidcRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcRuntime")
            .field("providers", &self.providers)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Schluessel eines Login-Versuchs: Hash des `state`-Werts (der Wert selbst liegt nie im
/// Speicher).
fn state_key(state: &str) -> [u8; 32] {
    blake3::derive_key(STATE_KEY_CONTEXT, state.as_bytes())
}

fn binding_hash(cookie: &str) -> [u8; 32] {
    blake3::derive_key(BINDING_CONTEXT, cookie.as_bytes())
}

/// Algorithmen fuer ID-Token: nur asymmetrisch. `none` und HMAC sind nicht enthalten.
fn asymmetric_algs() -> [CoreJwsSigningAlgorithm; 10] {
    [
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
        CoreJwsSigningAlgorithm::EcdsaP256Sha256,
        CoreJwsSigningAlgorithm::EcdsaP384Sha384,
        CoreJwsSigningAlgorithm::EcdsaP521Sha512,
        CoreJwsSigningAlgorithm::RsaSsaPssSha256,
        CoreJwsSigningAlgorithm::RsaSsaPssSha384,
        CoreJwsSigningAlgorithm::RsaSsaPssSha512,
        CoreJwsSigningAlgorithm::EdDsa,
    ]
}

/// HTTP-Client zu einem Anbieter: rustls mit aws-lc-rs, TLS 1.3, `X25519MLKEM768` bevorzugt
/// mit klassischem Fallback, Web-PKI-Wurzeln (wie SMTP), keine Weiterleitungen, Zeitlimits.
/// `extra` sind zusaetzliche Vertrauensanker; nur Tests nutzen sie (siehe
/// [`PortalState::new_with_oidc_roots`]). Der Resolver prueft jede Zieladresse ([`PolicyResolver`]).
fn http_client(
    extra: &[CertificateDer<'static>],
    policy: Arc<HostPolicy>,
    use_proxy: bool,
) -> Result<reqwest::Client, MasterError> {
    let bad = |m: &str| MasterError::Invalid(format!("access.portal.oidc: {m}"));
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in extra {
        roots
            .add(c.clone())
            .map_err(|_| bad("extra trust anchor is invalid"))?;
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| bad("TLS parameters"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let builder = reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_TIMEOUT)
        .timeout(HTTP_TIMEOUT)
        .dns_resolver(Arc::new(PolicyResolver { policy }));
    // Ohne `use_proxy` ignoriert der Client HTTP(S)_PROXY: der Resolver prueft dann jedes Ziel.
    let builder = if use_proxy {
        builder
    } else {
        builder.no_proxy()
    };
    builder
        .build()
        .map_err(|_| bad("cannot build the HTTP client"))
}

/// Einordnung einer Zieladresse der Anbieter-Verbindung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Oeffentliche Adresse.
    Public,
    /// Privat oder sonst nicht oeffentlich (RFC1918, CGNAT, ULA, reserviert, ...).
    Private,
    /// Loopback (127.0.0.0/8, ::1); nur im Test-Opt-out erlaubt.
    Loopback,
    /// Link-Local (169.254.0.0/16, fe80::/10), etwa Cloud-Metadaten; nie erlaubt.
    LinkLocal,
}

/// IPv4-abgebildete IPv6-Adressen (`::ffff:a.b.c.d`) gelten als IPv4.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn classify(ip: IpAddr) -> Class {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(a: Ipv4Addr) -> Class {
    let o = a.octets();
    if a.is_loopback() {
        return Class::Loopback;
    }
    if a.is_link_local() {
        return Class::LinkLocal;
    }
    let private = a.is_private()                          // 10/8, 172.16/12, 192.168/16
        || o[0] == 0                                      // 0/8 (dieses Netz)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)           // 100.64/10 (CGNAT)
        || a.is_multicast()                               // 224/4
        || a.is_documentation()                           // 192.0.2/24, 198.51.100/24, 203.0.113/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)        // 192.0.0/24 (IETF-Protokolle)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)      // 192.88.99/24 (6to4-Relay)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)           // 198.18/15 (Benchmarking)
        || (o[0] & 0xf0) == 0xf0; // 240/4 (reserviert, inkl. Broadcast)
    if private {
        Class::Private
    } else {
        Class::Public
    }
}

fn classify_v6(a: Ipv6Addr) -> Class {
    let s = a.segments();
    if a.is_loopback() {
        return Class::Loopback;
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Class::LinkLocal;
    }
    // Eingebettete IPv4-Adressen: 6to4 (2002::/16) und NAT64 (64:ff9b::/96) werden nach
    // ihrer IPv4-Einordnung beurteilt.
    if s[0] == 0x2002 {
        return classify_v4(v4_of(s[1], s[2]));
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return classify_v4(v4_of(s[6], s[7]));
    }
    // Nur 2000::/3 ist globaler Unicast; alles uebrige gilt nicht als oeffentlich.
    let private = a.is_unspecified()                               // ::
        || (s[0] & 0xfe00) == 0xfc00                               // fc00::/7 (ULA)
        || (s[0] & 0xffc0) == 0xfec0                               // fec0::/10 (Site-Local, veraltet)
        || a.is_multicast()                                        // ff00::/8
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 (Discard)
        || (s[0] == 0x2001 && s[1] == 0x0db8)                      // 2001:db8::/32 (Dokumentation)
        || (s[0] == 0x2001 && s[1] == 0)                           // 2001::/32 (Teredo)
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0)         // 2001:2::/48 (Benchmarking)
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010)           // 2001:10::/28 (ORCHID)
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020); // 2001:20::/28 (ORCHIDv2)
    if private || (s[0] & 0xe000) != 0x2000 {
        Class::Private
    } else {
        Class::Public
    }
}

fn v4_of(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// Ob eine Verbindung zu einer Adresse erlaubt ist. Loopback nur mit dem Test-Opt-out,
/// Link-Local nie, private Adressen nur fuer den Issuer-Host (`issuer_host`), oeffentliche immer.
fn target_allowed(ip: IpAddr, issuer_host: bool, allow_loopback_for_tests: bool) -> bool {
    match classify(ip) {
        Class::Public => true,
        Class::Private => issuer_host,
        Class::Loopback => allow_loopback_for_tests,
        Class::LinkLocal => false,
    }
}

/// Ein Host der Anbieter-Verbindung: Name oder IP-Literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostKey {
    Name(String),
    Ip(IpAddr),
}

impl HostKey {
    /// Schluessel eines Hosts, mit oder ohne Klammern eines IPv6-Literals. Namen sind
    /// kleingeschrieben und ohne abschliessenden Punkt.
    fn of(host: &str) -> Self {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        match bare.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(canonical_ip(ip)),
            Err(_) => Self::Name(bare.trim_end_matches('.').to_ascii_lowercase()),
        }
    }
}

/// Richtlinie eines Anbieters. Private Ziele sind nur fuer dessen Issuer-Host erlaubt.
#[derive(Debug)]
struct HostPolicy {
    provider: String,
    issuer_host: Option<HostKey>,
    /// Nur Tests (Hook `new_with_oidc_roots`): Loopback erlaubt. Kein Konfigurationsfeld.
    allow_loopback_for_tests: bool,
}

impl HostPolicy {
    fn new(provider: &str, issuer_url: &str, allow_loopback_for_tests: bool) -> Self {
        Self {
            provider: provider.to_owned(),
            issuer_host: reqwest::Url::parse(issuer_url)
                .ok()
                .and_then(|u| u.host_str().map(HostKey::of)),
            allow_loopback_for_tests,
        }
    }

    /// Ob eine Verbindung zum Host `host` mit der Adresse `ip` erlaubt ist.
    fn allows(&self, host: &HostKey, ip: IpAddr) -> bool {
        let issuer = self.issuer_host.as_ref() == Some(host);
        target_allowed(canonical_ip(ip), issuer, self.allow_loopback_for_tests)
    }
}

type DynError = Box<dyn std::error::Error + Send + Sync>;

/// Loest den Namen einer Anbieter-Verbindung auf und behaelt nur erlaubte Adressen. Geprueft
/// werden die Adressen, mit denen die Verbindung tatsaechlich aufgebaut wird; so greift das
/// auch bei DNS-Rebinding (jede Namensaufloesung der Verbindung laeuft hier durch).
async fn resolve_allowed(
    policy: Arc<HostPolicy>,
    name: String,
) -> Result<reqwest::dns::Addrs, DynError> {
    let host = HostKey::of(&name);
    let mut refused = 0usize;
    let allowed: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
        .await?
        .filter(|a| {
            let ok = policy.allows(&host, a.ip());
            refused += usize::from(!ok);
            ok
        })
        .collect();
    if refused > 0 {
        tracing::warn!(provider = %policy.provider, refused, "oidc: forbidden address refused");
    }
    if allowed.is_empty() {
        return Err("the provider name resolves to no allowed address".into());
    }
    Ok(Box::new(allowed.into_iter()))
}

/// Resolver des Anbieter-Clients (siehe [`resolve_allowed`]).
struct PolicyResolver {
    policy: Arc<HostPolicy>,
}

impl reqwest::dns::Resolve for PolicyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(resolve_allowed(
            self.policy.clone(),
            name.as_str().to_owned(),
        ))
    }
}

/// Fehler einer Anbieter-Anfrage. Er enthaelt bewusst weder Adresse noch Antwortinhalt.
#[derive(Debug, thiserror::Error)]
enum ProviderHttpError {
    #[error("the provider request failed")]
    Request,
    #[error("the provider response is too large")]
    TooLarge,
    #[error("the provider address is not allowed")]
    Refused,
}

/// Ein IP-Literal im Ziel umgeht den Resolver, daher wird es vor dem Senden geprueft.
fn check_literal(policy: &HostPolicy, url: &reqwest::Url) -> Result<(), ProviderHttpError> {
    let host = HostKey::of(url.host_str().unwrap_or_default());
    if let HostKey::Ip(ip) = &host {
        if !policy.allows(&host, *ip) {
            tracing::warn!(provider = %policy.provider, "oidc: forbidden address refused");
            return Err(ProviderHttpError::Refused);
        }
    }
    Ok(())
}

/// Fuehrt eine Anfrage ueber den gehaerteten Client aus (https, keine Weiterleitungen,
/// Zeitlimits, geprueftes Ziel) und liest die Antwort hoechstens bis [`MAX_PROVIDER_RESPONSE_BYTES`].
async fn send_capped(
    client: reqwest::Client,
    policy: Arc<HostPolicy>,
    request: HttpRequest,
) -> Result<HttpResponse, ProviderHttpError> {
    let (parts, body) = request.into_parts();
    let url =
        reqwest::Url::parse(&parts.uri.to_string()).map_err(|_| ProviderHttpError::Request)?;
    check_literal(&policy, &url)?;
    let mut response = client
        .request(parts.method, url)
        .headers(parts.headers)
        .body(body)
        .send()
        .await
        .map_err(|_| ProviderHttpError::Request)?;
    if response
        .content_length()
        .is_some_and(|n| n > MAX_PROVIDER_RESPONSE_BYTES as u64)
    {
        return Err(ProviderHttpError::TooLarge);
    }
    let status = response.status();
    let headers = response.headers().clone();
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ProviderHttpError::Request)?
    {
        if chunk.len() > MAX_PROVIDER_RESPONSE_BYTES - bytes.len() {
            return Err(ProviderHttpError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut out = HttpResponse::new(bytes);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    Ok(out)
}

impl OidcRuntime {
    /// Baut den Laufzeitzustand aus der Konfiguration. Liest die Secret-Dateien (ein Fehler
    /// ist ein Startfehler, das Secret landet nie in einer Meldung).
    pub(crate) fn new(
        cfg: &[OidcProviderConfig],
        public_url: &str,
        extra_roots: &[CertificateDer<'static>],
        allow_loopback_for_tests: bool,
    ) -> Result<Self, MasterError> {
        let mut providers = Vec::with_capacity(cfg.len());
        for p in cfg {
            let path = &p.client_secret_file;
            let secret = read_secret_file(path, MAX_SECRET_FILE_BYTES).map_err(|e| {
                MasterError::Invalid(format!(
                    "access.portal.oidc '{}': client_secret_file {}: {e}",
                    p.name,
                    path.display()
                ))
            })?;
            let policy = Arc::new(HostPolicy::new(
                &p.name,
                &p.issuer_url,
                allow_loopback_for_tests,
            ));
            if let Some(HostKey::Ip(ip)) = &policy.issuer_host {
                if !target_allowed(*ip, true, allow_loopback_for_tests) {
                    tracing::warn!(
                        provider = %p.name,
                        "oidc: the issuer address is forbidden; discovery will fail"
                    );
                }
            }
            if p.use_proxy {
                tracing::warn!(
                    provider = %p.name,
                    "oidc: use_proxy is set; HTTP(S)_PROXY is used and the SSRF protection \
                     against internal targets is the proxy's responsibility, because the proxy \
                     resolves the target hostnames"
                );
            }
            // Die Konfiguration ist geprueft; eine nicht normalisierbare Domain fiele weg
            // (Ablehnung statt Erlaubnis).
            providers.push(Provider {
                name: p.name.clone(),
                issuer: p.issuer_url.clone(),
                client_id: p.client_id.clone(),
                secret,
                scopes: p.scopes.clone(),
                allow_all_domains: p.allowed_email_domains.iter().any(|d| d == "*"),
                allowed_domains: p
                    .allowed_email_domains
                    .iter()
                    .filter_map(|d| normalize_email_domain(d))
                    .collect(),
                trust_unverified_email: p.trust_unverified_email,
                redirect_uri: format!("{public_url}/oidc/{}/callback", p.name),
                http: http_client(extra_roots, policy.clone(), p.use_proxy)?,
                policy,
                known: Mutex::new(Known::default()),
            });
        }
        Ok(Self {
            providers,
            pending: Mutex::new(HashMap::new()),
            busy: AtomicBool::new(false),
        })
    }

    /// Namen der konfigurierten Anbieter (Reihenfolge der Konfiguration).
    pub(crate) fn names(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.name.as_str()).collect()
    }

    fn provider(&self, name: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.name == name)
    }

    /// Holt die Discovery aller Anbieter, deren Stand fehlt oder veraltet ist. Schlaegt ein
    /// Versuch fehl, bleibt der letzte gueltige Stand (Metadaten und JWKS) erhalten.
    pub(crate) async fn refresh_due(&self, now: Millis) {
        if self.providers.is_empty() || self.busy.swap(true, Ordering::AcqRel) {
            return;
        }
        for p in &self.providers {
            let (due, has_good) = {
                let k = lock(&p.known);
                let interval = if k.good_at.is_some() {
                    REFRESH_EVERY_MS
                } else {
                    RETRY_EVERY_MS
                };
                let due = k
                    .attempted_at
                    .is_none_or(|at| now.saturating_sub(at) >= interval);
                (due, k.good_at.is_some())
            };
            if !due {
                continue;
            }
            let issuer = match IssuerUrl::new(p.issuer.clone()) {
                Ok(i) => i,
                Err(_) => {
                    tracing::warn!(provider = %p.name, "oidc: issuer URL is invalid");
                    continue;
                }
            };
            let (client, policy) = (p.http.clone(), p.policy.clone());
            let http = |req: HttpRequest| send_capped(client.clone(), policy.clone(), req);
            let result = CoreProviderMetadata::discover_async(issuer, &http).await;
            let mut k = lock(&p.known);
            k.attempted_at = Some(now);
            match result {
                Ok(meta) => {
                    k.metadata = Some(Arc::new(meta));
                    k.good_at = Some(now);
                }
                Err(e) => {
                    tracing::warn!(
                        provider = %p.name,
                        error = %e,
                        keeps_last_good = has_good,
                        "oidc: discovery failed"
                    );
                }
            }
        }
        self.busy.store(false, Ordering::Release);
    }

    /// Letzter gueltiger Discovery-Stand eines Anbieters.
    fn metadata(&self, p: &Provider) -> Option<Arc<CoreProviderMetadata>> {
        lock(&p.known).metadata.clone()
    }

    /// Wartungslauf: abgelaufene Login-Versuche entfernen.
    pub(crate) fn sweep(&self, now: Millis) {
        lock(&self.pending).retain(|_, p| pending_live(p, now));
    }

    /// Legt einen Login-Versuch an. Die offenen Versuche je IP werden bei jedem Aufruf aus
    /// der Tabelle gezaehlt; ein verbrauchter oder abgelaufener Versuch zaehlt damit nicht mehr.
    fn insert(&self, key: [u8; 32], pending: Pending, now: Millis) -> Result<(), Refused> {
        let mut map = lock(&self.pending);
        let open_for_ip = map
            .values()
            .filter(|p| p.ip == pending.ip && pending_live(p, now))
            .count();
        if open_for_ip >= MAX_OPEN_PER_IP {
            return Err(Refused::IpBusy);
        }
        if map.len() >= STATE_MAX {
            map.retain(|_, p| pending_live(p, now));
            if map.len() >= STATE_MAX {
                return Err(Refused::Full);
            }
        }
        map.insert(key, pending);
        Ok(())
    }

    /// Verbraucht einen Login-Versuch (einmalig, auch bei Fehlern); `None`, wenn er fehlt
    /// oder abgelaufen ist.
    fn take(&self, key: &[u8; 32], now: Millis) -> Option<Pending> {
        let p = lock(&self.pending).remove(key)?;
        pending_live(&p, now).then_some(p)
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        lock(&self.pending).len()
    }
}

/// Baut den OIDC-Client eines Anbieters aus dem Discovery-Stand.
macro_rules! client_of {
    ($p:expr, $meta:expr) => {{
        let client = CoreClient::from_provider_metadata(
            ($meta).as_ref().clone(),
            ClientId::new($p.client_id.clone()),
            Some(ClientSecret::new(($p.secret).as_str().to_owned())),
        )
        .set_redirect_uri(
            RedirectUrl::new($p.redirect_uri.clone()).map_err(|_| OidcError::Internal)?,
        );
        client
    }};
}

impl PortalState {
    /// Startet einen Login-Versuch: PKCE, `state`, `nonce`; liefert die Adresse beim
    /// Anbieter und den Wert des Bindungs-Cookies. `ip` ist die aufgeloeste Client-IP.
    pub(crate) async fn oidc_start(&self, name: &str, ip: IpAddr) -> Result<OidcStart, OidcError> {
        let oidc = &self.oidc;
        let p = oidc.provider(name).ok_or(OidcError::Unavailable)?;
        let meta = oidc.metadata(p).ok_or(OidcError::Unavailable)?;
        let now = self.master.now();

        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let state = random_b64()?;
        let nonce = random_b64()?;
        let binding = random_b64()?;

        let client = client_of!(p, meta);
        let (state_url, nonce_url) = (state.clone(), nonce.clone());
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state_url),
                move || Nonce::new(nonce_url),
            )
            .set_pkce_challenge(challenge);
        // `openid` setzt die Bibliothek selbst; die uebrigen Scopes kommen hinzu.
        for s in p.scopes.iter().filter(|s| s.as_str() != "openid") {
            request = request.add_scope(Scope::new(s.clone()));
        }
        let (url, _, _) = request.url();

        let pending = Pending {
            provider: name.to_owned(),
            binding: binding_hash(&binding),
            nonce,
            verifier: Zeroizing::new(verifier.secret().clone()),
            created_at: now,
            ip: ip_key(ip),
        };
        match oidc.insert(state_key(&state), pending, now) {
            Ok(()) => {}
            Err(Refused::Full) => {
                tracing::warn!("portal oidc: too many open sign-in attempts; new attempt refused");
                crate::metrics::portal_alarm("oidc_states_full");
                return Err(OidcError::Unavailable);
            }
            Err(Refused::IpBusy) => {
                tracing::warn!("portal oidc: too many open sign-in attempts from this address");
                return Err(OidcError::Unavailable);
            }
        }
        Ok(OidcStart {
            url: url.to_string(),
            binding,
        })
    }

    /// Schluesselt den Rueckruf des Anbieters: Versuch, Bindung und Anbieter pruefen, Code
    /// einloesen, ID-Token pruefen, E-Mail bestaetigt, Anmeldung am Konto. Jeder Fehler wird
    /// im Audit festgehalten, ohne Adresse und ohne Anbieter-Antwort.
    pub(crate) async fn oidc_finish(
        &self,
        name: &str,
        client_ip: IpAddr,
        cookie: Option<&str>,
        state: &str,
        code: &str,
    ) -> Result<Login, OidcError> {
        let oidc = &self.oidc;
        let now = self.master.now();
        // Der Versuch wird in jedem Fall verbraucht (einmalig).
        let Some(pending) = oidc.take(&state_key(state), now) else {
            return Err(self.failed(name, "state_unknown", None).await);
        };
        if pending.provider != name {
            return Err(self.failed(name, "provider_mismatch", None).await);
        }
        let Some(cookie) = cookie else {
            return Err(self.failed(name, "binding_missing", None).await);
        };
        let bound = aws_lc_rs::constant_time::verify_slices_are_equal(
            &binding_hash(cookie),
            &pending.binding,
        )
        .is_ok();
        if !bound {
            return Err(self.failed(name, "binding_mismatch", None).await);
        }
        let Some(p) = oidc.provider(name) else {
            return Err(OidcError::Unavailable);
        };
        let Some(meta) = oidc.metadata(p) else {
            return Err(self.failed(name, "provider_unavailable", None).await);
        };

        let client = client_of!(p, meta);
        let http = |req: HttpRequest| send_capped(p.http.clone(), p.policy.clone(), req);
        let token = match client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|_| OidcError::Internal)?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.verifier.as_str().to_owned()))
            .request_async(&http)
            .await
        {
            Ok(t) => t,
            Err(_) => return Err(self.failed(name, "token_exchange", None).await),
        };
        let Some(id_token) = token.id_token() else {
            return Err(self.failed(name, "no_id_token", None).await);
        };
        let verifier = client
            .id_token_verifier()
            .set_allowed_algs(asymmetric_algs());
        let nonce = Nonce::new(pending.nonce.clone());
        let claims = match id_token.claims(&verifier, &nonce) {
            Ok(c) => c,
            Err(_) => return Err(self.failed(name, "id_token_invalid", None).await),
        };
        let Some(email) = claims.email() else {
            return Err(self.failed(name, "email_missing", None).await);
        };
        // Ohne `email_verified = true` nur, wenn der Anbieter per Konfiguration vertraut; die
        // Domain-Liste (unten) gilt in jedem Fall.
        let email_trust = if claims.email_verified() == Some(true) {
            None
        } else if p.trust_unverified_email {
            Some("provider_policy")
        } else {
            return Err(self.failed(name, "email_unverified", None).await);
        };
        let keys = self.master.access_keys().await?;
        let issuer = claims.issuer().as_str();
        let subject = claims.subject().as_str();
        let oidc_hash = keys.oidc.hash(&format!("{issuer}\n{subject}"));
        let Some(parsed) = parse_email(email.as_str(), &self.master.access.rules) else {
            return Err(self.failed(name, "email_invalid", None).await);
        };
        let identity_ref = Some(hex(&keys.identity.hash(&parsed.canonical)[..8]));
        if !p.allows_domain(&parsed.domain, &parsed.canonical_domain) {
            return Err(self.failed(name, "domain_not_allowed", identity_ref).await);
        }
        if self.disposable.contains(&parsed.domain)
            || self.disposable.contains(&parsed.canonical_domain)
        {
            return Err(self
                .reject(
                    name,
                    "disposable",
                    identity_ref,
                    "Wegwerf-Adressen werden nicht akzeptiert. Bitte verwenden Sie eine dauerhafte Adresse.",
                )
                .await);
        }
        let hash = keys.identity.hash(&parsed.canonical);
        let id = LoginIdentity {
            hash,
            masked: mask_identity(&parsed.canonical),
            delivery: &parsed.delivery,
            oidc: Some(oidc_hash),
            method: "oidc",
            provider: Some(name),
            email_trust,
        };
        match self.log_in(&id, Some(client_ip)).await {
            Ok(Some(login)) => Ok(login),
            // Gesperrt (E-Mail oder Konto): neutral; die Sperrung ist im Audit vermerkt.
            Ok(None) => Err(OidcError::Failed),
            Err(e) => Err(e.into()),
        }
    }

    /// Haelt einen fehlgeschlagenen Login-Versuch im Audit fest (ohne Adresse) und liefert die
    /// neutrale Antwort.
    async fn failed(
        &self,
        provider: &str,
        reason: &'static str,
        identity_ref: Option<String>,
    ) -> OidcError {
        self.audit_oidc(provider, reason, identity_ref).await;
        OidcError::Failed
    }

    /// Wie [`Self::failed`], mit einer Meldung fuer den Nutzer.
    async fn reject(
        &self,
        provider: &str,
        reason: &'static str,
        identity_ref: Option<String>,
        message: &'static str,
    ) -> OidcError {
        self.audit_oidc(provider, reason, identity_ref).await;
        OidcError::Rejected(message)
    }

    /// Ein abgebrochener Anbieter-Dialog (der Anbieter meldet einen Fehler oder fehlende
    /// Parameter) wird ebenfalls auditiert.
    pub(crate) async fn oidc_note_failure(&self, provider: &str, reason: &'static str) {
        self.audit_oidc(provider, reason, None).await;
    }

    async fn audit_oidc(&self, provider: &str, reason: &'static str, identity_ref: Option<String>) {
        if let Err(e) = self
            .master
            .audit_checked(
                "portal",
                "access.oidc_rejected",
                None,
                serde_json::json!({
                    "provider": provider,
                    "reason": reason,
                    "identity_ref": identity_ref,
                }),
            )
            .await
        {
            tracing::warn!(error = %e, reason, "portal oidc: cannot write the audit entry");
        }
    }

    /// Discovery-Lauf fuer alle faelligen Anbieter (Startlauf und Wartung).
    pub(crate) async fn oidc_refresh(&self) {
        let now = self.master.now();
        self.oidc.refresh_due(now).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asymmetric_algorithms_exclude_none_and_hmac() {
        for alg in asymmetric_algs() {
            let s = format!("{alg:?}");
            assert!(!s.contains("Hmac"), "{s}");
        }
    }

    #[test]
    fn the_state_store_is_capped_and_single_use() {
        let oidc = OidcRuntime {
            providers: Vec::new(),
            pending: Mutex::new(HashMap::new()),
            busy: AtomicBool::new(false),
        };
        let mk = |t: Millis, ip: IpAddr| Pending {
            provider: "p".into(),
            binding: [0; 32],
            nonce: "n".into(),
            verifier: Zeroizing::new("v".into()),
            created_at: t,
            ip,
        };
        // Jeder Versuch kommt von einer eigenen IP, damit nur die Tabellen-Grenze greift.
        for i in 0..STATE_MAX {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let ip = IpAddr::from(((i as u32) + 1).to_be_bytes());
            assert!(oidc.insert(k, mk(0, ip), 0).is_ok());
        }
        let fresh = IpAddr::from([198, 51, 100, 1]);
        assert!(
            matches!(oidc.insert([0xff; 32], mk(0, fresh), 1), Err(Refused::Full)),
            "a full table refuses"
        );
        assert_eq!(oidc.pending_len(), STATE_MAX);
        // Abgelaufene Versuche geben Platz frei.
        assert!(oidc
            .insert([0xfe; 32], mk(STATE_TTL_MS + 10, fresh), STATE_TTL_MS + 10)
            .is_ok());
        // Verbrauchen: einmalig, und abgelaufen gilt nicht.
        let key = [0xfe; 32];
        assert!(oidc.take(&key, STATE_TTL_MS + 11).is_some());
        assert!(oidc.take(&key, STATE_TTL_MS + 11).is_none(), "single use");
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(oidc.take(&k, STATE_TTL_MS + 11).is_none(), "expired");
    }

    #[test]
    fn one_ip_holds_at_most_max_open_attempts() {
        let oidc = OidcRuntime {
            providers: Vec::new(),
            pending: Mutex::new(HashMap::new()),
            busy: AtomicBool::new(false),
        };
        let mk = |ip: IpAddr| Pending {
            provider: "p".into(),
            binding: [0; 32],
            nonce: "n".into(),
            verifier: Zeroizing::new("v".into()),
            created_at: 0,
            ip,
        };
        let key = |i: u64| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&i.to_be_bytes());
            k
        };
        let a = IpAddr::from([198, 51, 100, 1]);
        let b = IpAddr::from([198, 51, 100, 2]);
        for i in 0..MAX_OPEN_PER_IP as u64 {
            assert!(oidc.insert(key(i), mk(a), 0).is_ok(), "attempt {i}");
        }
        assert!(
            matches!(oidc.insert(key(100), mk(a), 0), Err(Refused::IpBusy)),
            "the cap per IP refuses an 11th open attempt"
        );
        assert!(
            oidc.insert(key(101), mk(b), 0).is_ok(),
            "another IP still gets an attempt"
        );
        // Ein verbrauchter Versuch zaehlt nicht mehr: die erste IP darf wieder starten.
        assert!(oidc.take(&key(0), 1).is_some());
        assert!(oidc.insert(key(102), mk(a), 1).is_ok());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_is_forbidden_unless_the_test_opt_out_is_set() {
        for s in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(classify(ip(s)), Class::Loopback, "{s}");
            assert!(!target_allowed(ip(s), true, false), "{s} without opt-out");
            assert!(!target_allowed(ip(s), false, false), "{s} without opt-out");
            assert!(
                target_allowed(ip(s), false, true),
                "{s} with the test opt-out"
            );
        }
    }

    #[test]
    fn link_local_is_always_forbidden_even_with_the_test_opt_out() {
        for s in [
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "febf::1",
            "::ffff:169.254.1.1",
        ] {
            assert_eq!(classify(ip(s)), Class::LinkLocal, "{s}");
            assert!(!target_allowed(ip(s), true, false), "{s}");
            assert!(
                !target_allowed(ip(s), true, true),
                "{s} with the test opt-out"
            );
        }
    }

    #[test]
    fn rfc1918_is_private() {
        for s in ["10.0.0.1", "172.16.5.5", "172.31.255.255", "192.168.1.1"] {
            assert_eq!(classify(ip(s)), Class::Private, "{s}");
        }
    }

    #[test]
    fn cgnat_is_private() {
        for s in ["100.64.0.1", "100.127.255.254"] {
            assert_eq!(classify(ip(s)), Class::Private, "{s}");
        }
        assert_eq!(classify(ip("100.128.0.1")), Class::Public);
    }

    #[test]
    fn ula_is_private() {
        for s in ["fc00::1", "fd12:3456::1"] {
            assert_eq!(classify(ip(s)), Class::Private, "{s}");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_judged_as_ipv4() {
        assert_eq!(classify(ip("::ffff:10.0.0.1")), Class::Private);
        assert_eq!(classify(ip("::ffff:127.0.0.1")), Class::Loopback);
        assert_eq!(classify(ip("::ffff:8.8.8.8")), Class::Public);
        assert!(!target_allowed(ip("::ffff:10.0.0.1"), false, true));
    }

    #[test]
    fn public_addresses_are_allowed() {
        for s in ["8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            assert_eq!(classify(ip(s)), Class::Public, "{s}");
            assert!(target_allowed(ip(s), false, false), "{s}");
        }
    }

    #[test]
    fn private_addresses_are_allowed_only_for_the_issuer_host() {
        let policy = HostPolicy::new("idp", "https://idp.internal:8443/realms/x", false);
        let host = |h: &str| HostKey::of(h);
        assert!(
            policy.allows(&host("idp.internal"), ip("10.0.0.5")),
            "issuer host"
        );
        assert!(
            policy.allows(&host("IDP.internal."), ip("10.0.0.5")),
            "normalized name"
        );
        assert!(
            !policy.allows(&host("other.internal"), ip("10.0.0.5")),
            "another host"
        );
        assert!(!policy.allows(&host("idp.internal"), ip("169.254.169.254")));
        assert!(!policy.allows(&host("idp.internal"), ip("127.0.0.1")));
        let literal = HostPolicy::new("idp", "https://10.0.0.5/", false);
        assert!(literal.allows(&HostKey::of("10.0.0.5"), ip("10.0.0.5")));
        assert!(!literal.allows(&HostKey::of("10.0.0.6"), ip("10.0.0.6")));
    }
}
