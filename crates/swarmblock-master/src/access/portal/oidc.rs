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
use std::net::IpAddr;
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
use crate::config::OidcProviderConfig;
use crate::error::MasterError;
use crate::store::Millis;
use crate::util::{hex, read_regular_file_to_string};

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
    redirect_uri: String,
    known: Mutex<Known>,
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
    http: reqwest::Client,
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

/// HTTP-Client zu den Anbietern: rustls mit aws-lc-rs, TLS 1.3, `X25519MLKEM768` bevorzugt
/// mit klassischem Fallback, Web-PKI-Wurzeln (wie SMTP), keine Weiterleitungen, Zeitlimits.
/// `extra` sind zusaetzliche Vertrauensanker; nur Tests nutzen sie (siehe
/// [`PortalState::new_with_oidc_roots`]).
fn http_client(extra: &[CertificateDer<'static>]) -> Result<reqwest::Client, MasterError> {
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
    reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_TIMEOUT)
        .timeout(HTTP_TIMEOUT)
        .build()
        .map_err(|_| bad("cannot build the HTTP client"))
}

/// Fehler einer Anbieter-Anfrage. Er enthaelt bewusst weder Adresse noch Antwortinhalt.
#[derive(Debug, thiserror::Error)]
enum ProviderHttpError {
    #[error("the provider request failed")]
    Request,
    #[error("the provider response is too large")]
    TooLarge,
}

/// Fuehrt eine Anfrage ueber den gehaerteten Client aus (https, keine Weiterleitungen,
/// Zeitlimits) und liest die Antwort hoechstens bis [`MAX_PROVIDER_RESPONSE_BYTES`].
async fn send_capped(
    client: reqwest::Client,
    request: HttpRequest,
) -> Result<HttpResponse, ProviderHttpError> {
    let (parts, body) = request.into_parts();
    let mut response = client
        .request(parts.method, parts.uri.to_string())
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
    ) -> Result<Self, MasterError> {
        let mut providers = Vec::with_capacity(cfg.len());
        for p in cfg {
            let path = &p.client_secret_file;
            let secret = read_regular_file_to_string(path, MAX_SECRET_FILE_BYTES).map_err(|e| {
                MasterError::Invalid(format!(
                    "access.portal.oidc '{}': client_secret_file {}: {e}",
                    p.name,
                    path.display()
                ))
            })?;
            let secret = secret.trim_end_matches(['\n', '\r']).to_owned();
            if secret.is_empty() {
                return Err(MasterError::Invalid(format!(
                    "access.portal.oidc '{}': client_secret_file is empty",
                    p.name
                )));
            }
            providers.push(Provider {
                name: p.name.clone(),
                issuer: p.issuer_url.clone(),
                client_id: p.client_id.clone(),
                secret: Zeroizing::new(secret),
                scopes: p.scopes.clone(),
                redirect_uri: format!("{public_url}/oidc/{}/callback", p.name),
                known: Mutex::new(Known::default()),
            });
        }
        Ok(Self {
            providers,
            http: http_client(extra_roots)?,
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
            let http = |req: HttpRequest| send_capped(self.http.clone(), req);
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
        let http = |req: HttpRequest| send_capped(oidc.http.clone(), req);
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
        if claims.email_verified() != Some(true) {
            return Err(self.failed(name, "email_unverified", None).await);
        }
        let keys = self.master.access_keys().await?;
        let issuer = claims.issuer().as_str();
        let subject = claims.subject().as_str();
        let oidc_hash = keys.oidc.hash(&format!("{issuer}\n{subject}"));
        let Some(parsed) = parse_email(email.as_str(), &self.master.access.rules) else {
            return Err(self.failed(name, "email_invalid", None).await);
        };
        let identity_ref = Some(hex(&keys.identity.hash(&parsed.canonical)[..8]));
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
        };
        match self.log_in(&id).await {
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
            http: http_client(&[]).unwrap(),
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
            http: http_client(&[]).unwrap(),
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
}
