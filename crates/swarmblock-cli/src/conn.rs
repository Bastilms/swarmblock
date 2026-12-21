//! Verbindung zur Admin-API: Konfiguration, Token-Quellen, gepinnte CA, TLS 1.3
//! mit ausschliesslich X25519MLKEM768.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::Value;

use crate::cli::Cli;

/// Umgebungsvariable mit dem API-Token.
pub const TOKEN_ENV: &str = "SWARMBLOCK_TOKEN";

/// Inhalt von `ctl.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// URL der Admin-API.
    pub url: Option<String>,
    /// CA-Zertifikat.
    pub ca: Option<PathBuf>,
    /// Token-Datei.
    pub token_file: Option<PathBuf>,
}

fn expand_home(p: &Path) -> PathBuf {
    match (p.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => p.to_path_buf(),
    }
}

/// Laedt die Konfigurationsdatei (fehlt die Standarddatei, ist sie leer).
pub fn load_file_config(explicit: Option<&Path>) -> anyhow::Result<FileConfig> {
    let (path, required) = match explicit {
        Some(p) => (expand_home(p), true),
        None => match std::env::var_os("HOME") {
            Some(h) => (PathBuf::from(h).join(".config/swarmblock/ctl.toml"), false),
            None => return Ok(FileConfig::default()),
        },
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).with_context(|| format!("invalid {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => {
            Ok(FileConfig::default())
        }
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

#[cfg(unix)]
fn check_private(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} must not be accessible by group or others (chmod 600)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// Liest das Token: stdin, sonst Umgebungsvariable, sonst Datei.
pub fn read_token(cli: &Cli, file: &FileConfig) -> anyhow::Result<String> {
    let raw = if cli.token_stdin {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("cannot read token from stdin")?;
        line
    } else if let Ok(v) = std::env::var(TOKEN_ENV) {
        v
    } else {
        let path = cli
            .token_file
            .clone()
            .or_else(|| file.token_file.clone())
            .map(|p| expand_home(&p))
            .ok_or_else(|| anyhow!("no token: use --token-file, --token-stdin or {TOKEN_ENV}"))?;
        check_private(&path).with_context(|| format!("token file {}", path.display()))?;
        std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?
    };
    let token = raw.trim().to_owned();
    if token.is_empty() {
        bail!("token is empty");
    }
    Ok(token)
}

/// Liest ein CA-Zertifikat (PEM oder DER) als DER.
pub fn load_ca(path: &Path) -> anyhow::Result<Vec<u8>> {
    let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    ca_from_bytes(&data)
}

/// PEM oder DER nach DER.
pub fn ca_from_bytes(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(data.to_vec());
    };
    let Some(start) = text.find("-----BEGIN CERTIFICATE-----") else {
        return Ok(data.to_vec());
    };
    let body = &text[start + "-----BEGIN CERTIFICATE-----".len()..];
    let end = body
        .find("-----END CERTIFICATE-----")
        .ok_or_else(|| anyhow!("unterminated PEM certificate"))?;
    let b64: String = body[..end].split_whitespace().collect();
    STANDARD.decode(b64).context("invalid PEM certificate")
}

/// TLS-Konfiguration: TLS 1.3, nur X25519MLKEM768, gepinnte CA, keine Wiederaufnahme.
pub fn tls_config(ca_der: &[u8]) -> anyhow::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .context("invalid CA certificate")?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        swarmblock_core::tls::crypto_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .context("tls configuration")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// Client der Admin-API.
pub struct ApiClient {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl ApiClient {
    /// Baut den Client aus Argumenten und Konfigurationsdatei.
    pub fn from_cli(cli: &Cli) -> anyhow::Result<Self> {
        let file = load_file_config(cli.config.as_deref())?;
        let url = cli
            .url
            .clone()
            .or_else(|| file.url.clone())
            .ok_or_else(|| anyhow!("no url: use --url or `url` in ctl.toml"))?;
        let ca = cli
            .ca
            .clone()
            .or_else(|| file.ca.clone())
            .map(|p| expand_home(&p))
            .ok_or_else(|| anyhow!("no CA: use --ca or `ca` in ctl.toml"))?;
        let token = read_token(cli, &file)?;
        Self::new(&url, &load_ca(&ca)?, token)
    }

    /// Baut den Client direkt.
    pub fn new(url: &str, ca_der: &[u8], token: String) -> anyhow::Result<Self> {
        if !url.starts_with("https://") {
            bail!("the admin API url must start with https://");
        }
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config(ca_der)?)
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .context("cannot build http client")?;
        Ok(Self {
            http,
            base: url.trim_end_matches('/').to_owned(),
            token,
        })
    }

    /// Fuehrt einen Aufruf aus; `Null` bei leerer Antwort.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<Value> {
        let body = body
            .map(|b| serde_json::to_vec(&b).context("cannot encode request"))
            .transpose()?;
        self.send(method, path, body).await
    }

    /// Wie [`ApiClient::call`], aber mit bereits serialisiertem JSON-Body, der Geheimnisse
    /// enthaelt (der eigene Puffer wird nach dem Senden genullt; die vom HTTP-Client
    /// gehaltene Kopie liegt ausserhalb unserer Kontrolle).
    pub async fn call_secret(
        &self,
        method: Method,
        path: &str,
        body: zeroize::Zeroizing<Vec<u8>>,
    ) -> anyhow::Result<Value> {
        self.send(method, path, Some(body.to_vec())).await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<Value> {
        let mut req = self
            .http
            .request(method, format!("{}/api/v1{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(b);
        }
        let resp = req.send().await.context("request failed")?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("cannot read response")?;
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(value);
        }
        let code = value["error"].as_str().unwrap_or("error");
        let msg = value["message"].as_str().unwrap_or("");
        let extra = value["protected"]
            .as_array()
            .map(|a| {
                format!(
                    " (protected: {})",
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .unwrap_or_default();
        if status == StatusCode::UNAUTHORIZED {
            bail!("authentication failed (401)");
        }
        bail!(
            "{} {code}{}{extra}",
            status.as_u16(),
            if msg.is_empty() {
                String::new()
            } else {
                format!(": {msg}")
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_and_der_are_accepted() {
        let der = vec![1u8, 2, 3, 4, 5, 6];
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&der)
        );
        assert_eq!(ca_from_bytes(pem.as_bytes()).unwrap(), der);
        assert_eq!(
            ca_from_bytes(&[0xff, 0xfe, 0x01]).unwrap(),
            vec![0xff, 0xfe, 0x01]
        );
        assert!(ca_from_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA").is_err());
    }

    #[test]
    fn config_rejects_unknown_keys() {
        assert!(toml::from_str::<FileConfig>("url = \"https://x\"\nbogus = 1").is_err());
        let c: FileConfig =
            toml::from_str("url = \"https://x\"\nca = \"/a\"\ntoken_file = \"/t\"").unwrap();
        assert_eq!(c.url.as_deref(), Some("https://x"));
    }

    #[test]
    fn plain_http_is_refused() {
        assert!(ApiClient::new("http://x", &[], "t".into()).is_err());
    }
}
