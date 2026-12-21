//! Syslog-Empfänger: nur TCP, nur von konfigurierten Absender-IPs.
//!
//! * Nicht gelistete Absender werden vor jedem Lesen/Handshake getrennt.
//! * TLS nur 1.3. Mit Client-CA (mTLS, Pflicht-Client-Zertifikat) gilt
//!   [`SourceTrust::SyslogTls`]; TLS ohne Client-CA und Klartext gelten als
//!   [`SourceTrust::SyslogPlain`] (keine lokale Sofortsperre). Schlüsselaustausch
//!   standardmäßig X25519MLKEM768 und X25519, mit `pq_only` nur X25519MLKEM768.
//! * Framing nach RFC 6587: octet-counting (`<len> <msg>`) und LF-getrennt, je
//!   Nachricht automatisch erkannt (erstes Zeichen eine Ziffer = octet-counting).
//!   Verletzungen (ungültige/zu große Längenangabe) beenden die Verbindung;
//!   überlange LF-Zeilen werden verworfen.
//! * Rate-Limit pro Absender-IP (Token-Bucket, `governor`); Überschreitung
//!   verwirft einzelne Nachrichten.
//! * UDP wird nicht unterstützt.
//! * `source_id` ist `syslog:<programm>` (Programmname aus der Nachricht, auf
//!   `[A-Za-z0-9._-]{1,48}` geprüft, sonst `unknown`). Er ist vom Absender
//!   frei wählbar; deshalb hat Syslog nie mehr Vertrauen als `SyslogTls`.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use swarmblock_core::net::normalize_ip;
use time::OffsetDateTime;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use super::{read_line_limited, LineRead, LogLine, SourceTrust};
use crate::config::SyslogSection;
use crate::error::{ClientError, Result};
use crate::fsutil::read_private_key;
use crate::scenario::valid_app_name;

const MAX_LEN_DIGITS: usize = 7;

/// Konfiguration des Syslog-Empfängers.
#[derive(Clone)]
pub struct SyslogConfig {
    /// Lauschadresse (TCP).
    pub listen: SocketAddr,
    /// Erlaubte Absender-IPs (Pflicht, nicht leer).
    pub allowed_senders: Vec<IpAddr>,
    /// TLS-Konfiguration (siehe [`build_tls_config`]); `None`: Klartext.
    pub tls: Option<SyslogTls>,
    /// Maximale Nachrichtenlänge in Bytes.
    pub max_message_len: usize,
    /// Nachrichten pro Sekunde und Absender.
    pub rate_per_sec: u32,
    /// Gleichzeitige Verbindungen insgesamt.
    pub max_connections: usize,
    /// Leerlauf-Timeout je Verbindung.
    pub idle_timeout: Duration,
    /// Timeout für den TLS-Handshake.
    pub handshake_timeout: Duration,
}

impl SyslogConfig {
    /// Standardwerte: 8 KiB, 500 Nachrichten/s, 64 Verbindungen, 5 min Leerlauf.
    #[must_use]
    pub fn new(listen: SocketAddr, allowed_senders: Vec<IpAddr>) -> Self {
        Self {
            listen,
            allowed_senders,
            tls: None,
            max_message_len: 8192,
            rate_per_sec: 500,
            max_connections: 64,
            idle_timeout: Duration::from_secs(300),
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// TLS-Konfiguration des Empfängers.
#[derive(Clone)]
pub struct SyslogTls {
    /// rustls-Serverkonfiguration.
    pub server: Arc<ServerConfig>,
    /// Ob Absender ein Client-Zertifikat vorzeigen müssen (mTLS).
    pub client_auth: bool,
}

/// Baut eine TLS-1.3-Server-Konfiguration. Mit nicht leerer `client_ca_der`
/// ist ein Client-Zertifikat Pflicht (mTLS), sonst gibt es keine
/// Client-Authentisierung. Schlüsselaustausch: X25519MLKEM768 und X25519,
/// mit `pq_only` nur X25519MLKEM768.
pub fn build_tls_config(
    cert_chain_der: &[Vec<u8>],
    key: PrivateKeyDer<'static>,
    client_ca_der: &[Vec<u8>],
    pq_only: bool,
) -> Result<SyslogTls> {
    let tls = |m: &str| ClientError::Tls(m.to_owned());
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if pq_only {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![kx_group::X25519MLKEM768, kx_group::X25519]
    };
    let provider = Arc::new(provider);
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| tls("unsupported protocol versions"))?;
    let client_auth = !client_ca_der.is_empty();
    let builder = if client_auth {
        let mut roots = RootCertStore::empty();
        for ca in client_ca_der {
            roots
                .add(CertificateDer::from(ca.clone()))
                .map_err(|_| tls("invalid client CA"))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| tls("cannot build client verifier"))?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let chain: Vec<CertificateDer<'static>> = cert_chain_der
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let config = builder
        .with_single_cert(chain, key)
        .map_err(|_| tls("invalid server certificate or key"))?;
    Ok(SyslogTls {
        server: Arc::new(config),
        client_auth,
    })
}

fn read_pem_certs(path: &std::path::Path, what: &str) -> Result<Vec<Vec<u8>>> {
    let data = std::fs::read(path)
        .map_err(|e| ClientError::Config(format!("cannot read {what} {}: {e}", path.display())))?;
    let certs: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&data)
        .map(|c| c.map(|c| c.as_ref().to_vec()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| ClientError::Config(format!("invalid PEM in {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(ClientError::Config(format!(
            "no certificate found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

/// Lädt die TLS-Dateien aus der Konfiguration (`None` ohne `tls_cert_file`).
/// Der Schlüssel durchläuft die Rechteprüfung von `read_private_key`.
pub fn load_tls(sys: &SyslogSection) -> Result<Option<SyslogTls>> {
    let (Some(cert), Some(key)) = (&sys.tls_cert_file, &sys.tls_key_file) else {
        return Ok(None);
    };
    let chain = read_pem_certs(cert, "syslog certificate")?;
    let key_pem = read_private_key(key)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| ClientError::Config(format!("no valid private key in {}", key.display())))?;
    let ca = match &sys.tls_client_ca_file {
        Some(p) => read_pem_certs(p, "syslog client CA")?,
        None => Vec::new(),
    };
    build_tls_config(&chain, key, &ca, sys.tls_pq_only).map(Some)
}

/// Ergebnis von [`read_frame`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    /// Eine Nachricht.
    Message(Vec<u8>),
    /// Leere/überlange Zeile, nichts auszuliefern.
    Skipped,
    /// Ende des Stroms.
    Eof,
    /// Framing-Verletzung: Verbindung schließen.
    Violation,
}

/// Liest einen Frame (octet-counting oder LF).
pub(crate) async fn read_frame<R>(r: &mut R, max: usize) -> io::Result<Frame>
where
    R: AsyncBufRead + AsyncRead + Unpin,
{
    let first = {
        let buf = r.fill_buf().await?;
        match buf.first() {
            Some(b) => *b,
            None => return Ok(Frame::Eof),
        }
    };
    if first.is_ascii_digit() {
        let mut len = 0usize;
        let mut digits = 0usize;
        loop {
            let b = match r.read_u8().await {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Frame::Eof),
                Err(e) => return Err(e),
            };
            if b.is_ascii_digit() {
                digits += 1;
                if digits > MAX_LEN_DIGITS {
                    return Ok(Frame::Violation);
                }
                len = len * 10 + usize::from(b - b'0');
            } else if b == b' ' && digits > 0 {
                break;
            } else {
                return Ok(Frame::Violation);
            }
        }
        if len == 0 || len > max {
            return Ok(Frame::Violation);
        }
        let mut msg = vec![0u8; len];
        return match r.read_exact(&mut msg).await {
            Ok(_) => Ok(Frame::Message(msg)),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(Frame::Eof),
            Err(e) => Err(e),
        };
    }
    Ok(match read_line_limited(r, max).await? {
        LineRead::Line(mut l) => {
            if l.last() == Some(&b'\r') {
                l.pop();
            }
            if l.is_empty() {
                Frame::Skipped
            } else {
                Frame::Message(l)
            }
        }
        LineRead::TooLong => Frame::Skipped,
        LineRead::Eof => Frame::Eof,
    })
}

/// Wandelt eine rohe Syslog-Nachricht (RFC 3164/5424) in eine [`LogLine`].
#[must_use]
pub fn parse_syslog_message(
    raw: &[u8],
    sender: IpAddr,
    trust: SourceTrust,
    received_at: OffsetDateTime,
) -> Option<LogLine> {
    let s = std::str::from_utf8(raw).ok()?;
    let m = syslog_loose::parse_message(s, syslog_loose::Variant::Either);
    let app = m.appname.filter(|a| valid_app_name(a)).unwrap_or("unknown");
    let mut fields = BTreeMap::new();
    fields.insert("sender".to_owned(), sender.to_string());
    Some(LogLine {
        source_id: format!("syslog:{app}"),
        text: m.msg.to_owned(),
        fields: Some(fields),
        received_at,
        trust,
    })
}

struct Shared {
    allowed: Vec<IpAddr>,
    acceptor: Option<TlsAcceptor>,
    tls_trust: SourceTrust,
    limiter: DefaultKeyedRateLimiter<IpAddr>,
    max_message_len: usize,
    idle_timeout: Duration,
    handshake_timeout: Duration,
}

/// Gebundener Syslog-Empfänger.
pub struct SyslogReceiver {
    listener: TcpListener,
    shared: Arc<Shared>,
    conns: Arc<Semaphore>,
}

impl SyslogReceiver {
    /// Bindet den Listener.
    pub async fn bind(cfg: SyslogConfig) -> Result<Self> {
        if cfg.allowed_senders.is_empty() {
            return Err(ClientError::Config(
                "syslog: allowed_senders must not be empty".into(),
            ));
        }
        let rate = NonZeroU32::new(cfg.rate_per_sec)
            .ok_or_else(|| ClientError::Config("syslog: rate_per_sec must be > 0".into()))?;
        if cfg.max_message_len == 0 || cfg.max_connections == 0 {
            return Err(ClientError::Config("syslog: limits must be > 0".into()));
        }
        let listener = TcpListener::bind(cfg.listen).await?;
        let shared = Shared {
            allowed: cfg
                .allowed_senders
                .iter()
                .map(|ip| normalize_ip(*ip))
                .collect(),
            tls_trust: match &cfg.tls {
                Some(t) if t.client_auth => SourceTrust::SyslogTls,
                _ => SourceTrust::SyslogPlain,
            },
            acceptor: cfg.tls.map(|t| TlsAcceptor::from(t.server)),
            limiter: RateLimiter::keyed(Quota::per_second(rate)),
            max_message_len: cfg.max_message_len,
            idle_timeout: cfg.idle_timeout,
            handshake_timeout: cfg.handshake_timeout,
        };
        Ok(Self {
            listener,
            shared: Arc::new(shared),
            conns: Arc::new(Semaphore::new(cfg.max_connections)),
        })
    }

    /// Lokale Adresse.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Nimmt Verbindungen an, bis `shutdown` gesetzt wird.
    pub async fn run(self, tx: mpsc::Sender<LogLine>, mut shutdown: watch::Receiver<bool>) {
        loop {
            let (stream, peer) = tokio::select! {
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() {
                        return;
                    }
                    continue;
                }
                r = self.listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        warn!(error = %e, "syslog accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let ip = normalize_ip(peer.ip());
            if !self.shared.allowed.contains(&ip) {
                debug!(%ip, "syslog sender not allowed, closing");
                drop(stream);
                continue;
            }
            let Ok(permit) = self.conns.clone().try_acquire_owned() else {
                warn!(%ip, "syslog connection limit reached, closing");
                drop(stream);
                continue;
            };
            let shared = self.shared.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                handle_connection(stream, ip, &shared, tx).await;
                drop(permit);
            });
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    ip: IpAddr,
    shared: &Shared,
    tx: mpsc::Sender<LogLine>,
) {
    match &shared.acceptor {
        Some(acceptor) => {
            let hs = tokio::time::timeout(shared.handshake_timeout, acceptor.accept(stream)).await;
            match hs {
                Ok(Ok(tls)) => {
                    serve(BufReader::new(tls), ip, shared.tls_trust, shared, &tx).await;
                }
                _ => debug!(%ip, "syslog tls handshake failed"),
            }
        }
        None => {
            serve(
                BufReader::new(stream),
                ip,
                SourceTrust::SyslogPlain,
                shared,
                &tx,
            )
            .await
        }
    }
}

async fn serve<R>(
    mut reader: R,
    ip: IpAddr,
    trust: SourceTrust,
    shared: &Shared,
    tx: &mpsc::Sender<LogLine>,
) where
    R: AsyncBufRead + AsyncRead + Unpin,
{
    loop {
        let frame = tokio::time::timeout(
            shared.idle_timeout,
            read_frame(&mut reader, shared.max_message_len),
        )
        .await;
        match frame {
            Ok(Ok(Frame::Message(raw))) => {
                if shared.limiter.check_key(&ip).is_err() {
                    debug!(%ip, "syslog rate limit exceeded, message dropped");
                    continue;
                }
                if let Some(line) = parse_syslog_message(&raw, ip, trust, OffsetDateTime::now_utc())
                {
                    if tx.send(line).await.is_err() {
                        return;
                    }
                }
            }
            Ok(Ok(Frame::Skipped)) => {}
            Ok(Ok(Frame::Eof | Frame::Violation) | Err(_)) | Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    const SSH_MSG: &str =
        "<34>Oct 11 22:14:15 host sshd[1234]: Failed password for root from 45.33.32.156 port 22 ssh2";

    async fn frames(data: &[u8], max: usize) -> Vec<Frame> {
        let mut r = BufReader::with_capacity(8, data);
        let mut out = Vec::new();
        loop {
            let f = read_frame(&mut r, max).await.unwrap();
            let end = matches!(f, Frame::Eof | Frame::Violation);
            out.push(f);
            if end {
                return out;
            }
        }
    }

    #[tokio::test]
    async fn lf_framing() {
        let f = frames(b"abc\r\n\nxyz\n<0123456789012\nlast\n", 10).await;
        assert_eq!(
            f,
            [
                Frame::Message(b"abc".to_vec()),
                Frame::Skipped,
                Frame::Message(b"xyz".to_vec()),
                Frame::Skipped, // zu lang
                Frame::Message(b"last".to_vec()),
                Frame::Eof
            ]
        );
    }

    #[tokio::test]
    async fn octet_counting_framing() {
        let f = frames(b"5 hello3 abc\n6 world!", 100).await;
        assert_eq!(
            f,
            [
                Frame::Message(b"hello".to_vec()),
                Frame::Message(b"abc".to_vec()),
                Frame::Skipped, // Zeilenende nach der Nachricht
                Frame::Message(b"world!".to_vec()),
                Frame::Eof
            ]
        );
        assert_eq!(frames(b"500 x", 100).await, [Frame::Violation]);
        assert_eq!(frames(b"0 x", 100).await, [Frame::Violation]);
        assert_eq!(frames(b"12345678 x", 100).await, [Frame::Violation]);
        assert_eq!(frames(b"5x", 100).await, [Frame::Violation]);
        assert_eq!(frames(b"10 short", 100).await, [Frame::Eof]);
    }

    #[test]
    fn parses_rfc3164_and_rfc5424() {
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let now = OffsetDateTime::now_utc();
        let l =
            parse_syslog_message(SSH_MSG.as_bytes(), ip, SourceTrust::SyslogPlain, now).unwrap();
        assert_eq!(l.source_id, "syslog:sshd");
        assert_eq!(
            l.text,
            "Failed password for root from 45.33.32.156 port 22 ssh2"
        );
        assert_eq!(l.fields.unwrap()["sender"], "192.0.2.7");
        let rfc5424 = "<165>1 2003-10-11T22:14:15.003Z host evntslog - ID47 - An application event";
        let l = parse_syslog_message(rfc5424.as_bytes(), ip, SourceTrust::SyslogTls, now).unwrap();
        assert_eq!(l.source_id, "syslog:evntslog");
        assert_eq!(l.text, "An application event");
        assert_eq!(l.trust, SourceTrust::SyslogTls);
        // Ungültiger Programmname wird nicht übernommen.
        let l = parse_syslog_message(
            b"<34>Oct 11 22:14:15 h a/b[1]: x",
            ip,
            SourceTrust::SyslogPlain,
            now,
        )
        .unwrap();
        assert_eq!(l.source_id, "syslog:unknown");
        assert!(parse_syslog_message(&[0xff, 0xfe], ip, SourceTrust::SyslogPlain, now).is_none());
    }

    async fn start(
        allowed: Vec<IpAddr>,
    ) -> (SocketAddr, mpsc::Receiver<LogLine>, watch::Sender<bool>) {
        let mut cfg = SyslogConfig::new("127.0.0.1:0".parse().unwrap(), allowed);
        cfg.rate_per_sec = 1000;
        let rx_srv = SyslogReceiver::bind(cfg).await.unwrap();
        let addr = rx_srv.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(16);
        let (sd_tx, sd_rx) = watch::channel(false);
        tokio::spawn(rx_srv.run(tx, sd_rx));
        (addr, rx, sd_tx)
    }

    #[tokio::test]
    async fn accepts_listed_sender_both_framings() {
        let (addr, mut rx, _sd) = start(vec!["127.0.0.1".parse().unwrap()]).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(format!("{SSH_MSG}\n{} {SSH_MSG}", SSH_MSG.len()).as_bytes())
            .await
            .unwrap();
        for _ in 0..2 {
            let l = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(l.source_id, "syslog:sshd");
            assert_eq!(l.trust, SourceTrust::SyslogPlain);
            assert!(!l.trust.allows_immediate_block());
        }
    }

    #[tokio::test]
    async fn rejects_unlisted_sender() {
        let (addr, mut rx, _sd) = start(vec!["10.9.9.9".parse().unwrap()]).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let _ = c.write_all(format!("{SSH_MSG}\n").as_bytes()).await;
        let mut buf = [0u8; 1];
        // Server schließt sofort: Lesen liefert EOF oder Reset.
        let r = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        assert!(tokio::time::timeout(Duration::from_millis(300), rx.recv())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn bind_validates_config() {
        let bad = SyslogConfig::new("127.0.0.1:0".parse().unwrap(), vec![]);
        assert!(SyslogReceiver::bind(bad).await.is_err());
    }

    struct Pki {
        ca: swarmblock_core::pki::CertificateAuthority,
        srv_cert: Vec<u8>,
        srv_key: Vec<u8>,
        cli_cert: Vec<u8>,
        cli_key: Vec<u8>,
    }

    fn pki() -> Pki {
        use swarmblock_core::pki::{generate_csr, CertificateAuthority, Identity};
        const DAY: Duration = Duration::from_secs(86_400);
        let ca = CertificateAuthority::generate("m1").unwrap();
        let (srv_cert, srv_key) = ca
            .issue_server_cert(
                &Identity::Master {
                    master_id: "m1".into(),
                },
                &[],
                &["127.0.0.1".parse().unwrap()],
                DAY,
            )
            .unwrap();
        let id = Identity::Client {
            zone_id: "z1".into(),
            client_id: "c1".into(),
        };
        let (csr, cli_key) = generate_csr(&id).unwrap();
        let cli_cert = ca.issue_from_csr(&csr, &id, DAY).unwrap();
        Pki {
            ca,
            srv_cert,
            srv_key: srv_key.to_vec(),
            cli_cert,
            cli_key: cli_key.to_vec(),
        }
    }

    async fn start_tls(
        p: &Pki,
        with_client_ca: bool,
        pq_only: bool,
    ) -> (SocketAddr, mpsc::Receiver<LogLine>, watch::Sender<bool>) {
        let ca = if with_client_ca {
            vec![p.ca.cert_der().to_vec()]
        } else {
            vec![]
        };
        let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            p.srv_key.clone(),
        ));
        let tls = build_tls_config(std::slice::from_ref(&p.srv_cert), key, &ca, pq_only).unwrap();
        assert_eq!(tls.client_auth, with_client_ca);
        let mut cfg = SyslogConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        cfg.tls = Some(tls);
        let srv = SyslogReceiver::bind(cfg).await.unwrap();
        let addr = srv.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(8);
        let (sd_tx, sd_rx) = watch::channel(false);
        tokio::spawn(srv.run(tx, sd_rx));
        (addr, rx, sd_tx)
    }

    /// TLS-1.3-Client mit den angegebenen Schlüsselaustausch-Gruppen.
    fn client_cfg(
        p: &Pki,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        with_cert: bool,
    ) -> Arc<rustls::ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(p.ca.cert_der().to_vec()))
            .unwrap();
        let b = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
        Arc::new(if with_cert {
            b.with_client_auth_cert(
                vec![CertificateDer::from(p.cli_cert.clone())],
                PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                    p.cli_key.clone(),
                )),
            )
            .unwrap()
        } else {
            b.with_no_client_auth()
        })
    }

    /// Verbindet, sendet eine Nachricht und liefert, ob der Empfänger sie
    /// geliefert hat (und mit welcher Vertrauensstufe).
    async fn send_tls(
        addr: SocketAddr,
        rx: &mut mpsc::Receiver<LogLine>,
        conf: Arc<rustls::ClientConfig>,
    ) -> Option<SourceTrust> {
        let name = rustls::pki_types::ServerName::IpAddress(rustls::pki_types::IpAddr::from(
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ));
        let tcp = TcpStream::connect(addr).await.unwrap();
        if let Ok(mut c) = tokio_rustls::TlsConnector::from(conf)
            .connect(name, tcp)
            .await
        {
            let _ = c.write_all(format!("{SSH_MSG}\n").as_bytes()).await;
            let _ = c.flush().await;
            if let Ok(Some(l)) = tokio::time::timeout(Duration::from_millis(800), rx.recv()).await {
                return Some(l.trust);
            }
        }
        None
    }

    fn hybrid_and_x25519() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
        vec![kx_group::X25519MLKEM768, kx_group::X25519]
    }

    #[tokio::test]
    async fn mtls_requires_client_certificate_and_sets_tls_trust() {
        let p = pki();
        let (addr, mut rx, _sd) = start_tls(&p, true, false).await;
        let t = send_tls(addr, &mut rx, client_cfg(&p, hybrid_and_x25519(), true)).await;
        assert_eq!(t, Some(SourceTrust::SyslogTls));
        assert!(SourceTrust::SyslogTls.allows_immediate_block());
        // Ohne Client-Zertifikat: nichts wird geliefert.
        let t = send_tls(addr, &mut rx, client_cfg(&p, hybrid_and_x25519(), false)).await;
        assert_eq!(t, None);
    }

    #[tokio::test]
    async fn tls_without_client_ca_has_no_immediate_block() {
        let p = pki();
        let (addr, mut rx, _sd) = start_tls(&p, false, false).await;
        let t = send_tls(addr, &mut rx, client_cfg(&p, hybrid_and_x25519(), false)).await;
        assert_eq!(t, Some(SourceTrust::SyslogPlain));
        assert!(!t.unwrap().allows_immediate_block());
    }

    #[tokio::test]
    async fn default_accepts_x25519_only_but_pq_only_rejects_it() {
        let p = pki();
        let classic = || client_cfg(&p, vec![kx_group::X25519], true);
        let (addr, mut rx, _sd) = start_tls(&p, true, false).await;
        assert_eq!(
            send_tls(addr, &mut rx, classic()).await,
            Some(SourceTrust::SyslogTls)
        );
        let (addr, mut rx, _sd) = start_tls(&p, true, true).await;
        assert_eq!(send_tls(addr, &mut rx, classic()).await, None);
        // Hybrid-Clients funktionieren auch im pq_only-Modus.
        let pq = client_cfg(&p, vec![kx_group::X25519MLKEM768], true);
        assert_eq!(
            send_tls(addr, &mut rx, pq).await,
            Some(SourceTrust::SyslogTls)
        );
    }

    #[test]
    fn tls_config_rejects_garbage() {
        let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(vec![4, 5]));
        assert!(build_tls_config(&[vec![1, 2, 3]], key, &[vec![6]], false).is_err());
    }

    fn section(dir: &std::path::Path) -> SyslogSection {
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        std::fs::write(dir.join("c.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("k.pem"), kp.serialize_pem()).unwrap();
        std::fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
        std::fs::set_permissions(
            dir.join("k.pem"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        SyslogSection {
            listen: "127.0.0.1:0".parse().unwrap(),
            allowed_senders: vec!["127.0.0.1".parse().unwrap()],
            tls_cert_file: Some(dir.join("c.pem")),
            tls_key_file: Some(dir.join("k.pem")),
            tls_client_ca_file: None,
            tls_pq_only: false,
        }
    }

    #[test]
    fn load_tls_from_files() {
        use std::os::unix::fs::PermissionsExt;
        let t = crate::testutil::TempDir::new();
        let mut s = section(t.path());
        assert!(!load_tls(&s).unwrap().unwrap().client_auth);
        s.tls_client_ca_file = Some(t.path().join("ca.pem"));
        assert!(load_tls(&s).unwrap().unwrap().client_auth);
        // Klartext ohne Zertifikat.
        let mut plain = s.clone();
        plain.tls_cert_file = None;
        plain.tls_key_file = None;
        assert!(load_tls(&plain).unwrap().is_none());
        // Schlüssel mit zu weiten Rechten wird abgelehnt.
        let k = t.path().join("k.pem");
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_tls(&s).is_err());
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Symlink als Schlüssel.
        let link = t.path().join("kl.pem");
        std::os::unix::fs::symlink(&k, &link).unwrap();
        s.tls_key_file = Some(link);
        assert!(load_tls(&s).is_err());
        // Kein PEM.
        s.tls_key_file = Some(k.clone());
        std::fs::write(&k, b"nope").unwrap();
        assert!(load_tls(&s).is_err());
    }
}
