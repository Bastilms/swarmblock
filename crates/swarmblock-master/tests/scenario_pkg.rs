//! Meilenstein 12b: Signier-Werkzeug fuer Szenario-Pakete und Standard-Szenarien.
//! Die Pakete werden mit dem Lader des Clients geprueft, die Standard-Szenarien
//! mit dem Detektor des Clients ausgefuehrt.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use prost::Message;
use swarmblock_client::detect::{Detection, Detector, DetectorConfig};
use swarmblock_client::source::{LogLine, SourceTrust};
use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_master::config::MasterConfig;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::keystore::KeyStore;
use swarmblock_master::scenario_pkg::{
    default_version, sign_cli, sign_scenarios, verify_cli, verify_package,
};
use swarmblock_master::store::AuditLog;
use swarmblock_proto::v1::Signed;
use swarmblock_scenario::ScenarioError;
use swarmblock_scenario::{load_signed_scenarios, ScenarioSet};
use time::OffsetDateTime;

const DEFAULT_TOML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scenarios/default.toml"
));

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-scn-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn join(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let mut pass = self.0.join("data").into_os_string();
        pass.push(".passphrase");
        let _ = std::fs::remove_file(pass);
    }
}

async fn master() -> (TempDir, MasterConfig) {
    let tmp = TempDir::new();
    let cfg = MasterConfig::for_tests("scn-master", tmp.join("data"));
    init(&cfg).await.unwrap();
    (tmp, cfg)
}

fn write(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
}

fn one(pattern: &str, extra: &str) -> String {
    format!(
        "[[scenario]]\nname = \"t\"\ndescription = \"d\"\nsources = [\"journald:sshd\"]\n\
         patterns = ['{pattern}']\nip_field_trust = \"free_text\"\n\
         requires_tcp_handshake = true\nprotocol = \"ssh\"\nthreshold = 3\n\
         window_secs = 60\nseverity = 4\n{extra}"
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Signieren / Pruefen
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signed_package_is_accepted_by_the_client_loader() {
    let (tmp, cfg) = master().await;
    let (input, output) = (tmp.join("in.toml"), tmp.join("out.pkg"));
    write(&input, DEFAULT_TOML);
    let before = now_secs();
    let pkg = sign_cli(&cfg, &input, &output, None).await.unwrap();
    let after = now_secs();

    let key = open_keystore(&cfg)
        .load_signing_key()
        .await
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&output).unwrap();
    let set = load_signed_scenarios(&bytes, key.public_key(), 0).unwrap();
    assert_eq!(set.version, pkg.version);
    assert!((before..=after + 1).contains(&set.version));
    assert_eq!(set.scenarios.len(), pkg.scenario_names.len());
    assert!(!set.scenarios.is_empty());
    // Der Clientlader mit Rollback-Grenze auf dieser Version akzeptiert das Paket.
    assert!(load_signed_scenarios(&bytes, key.public_key(), set.version).is_ok());

    // Audit-Eintrag.
    let store = open_initialized_store(&cfg).await.unwrap();
    let events = store.list(50, None).await.unwrap();
    store.close().await;
    let ev = events
        .iter()
        .find(|e| e.action == "scenario.signed")
        .expect("audit event scenario.signed");
    assert_eq!(ev.actor, "cli");
    assert_eq!(ev.details["version"], set.version);

    // Rechte und keine Temp-Reste.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    let leftovers: Vec<_> = std::fs::read_dir(&tmp.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test]
async fn explicit_version_and_atomic_overwrite() {
    let (tmp, cfg) = master().await;
    let (input, output) = (tmp.join("in.toml"), tmp.join("out.pkg"));
    write(&input, DEFAULT_TOML);
    sign_cli(&cfg, &input, &output, Some(5)).await.unwrap();
    sign_cli(&cfg, &input, &output, Some(9)).await.unwrap();
    let key = open_keystore(&cfg)
        .load_signing_key()
        .await
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&output).unwrap();
    assert_eq!(
        load_signed_scenarios(&bytes, key.public_key(), 0)
            .unwrap()
            .version,
        9
    );
    assert!(matches!(
        load_signed_scenarios(&bytes, key.public_key(), 10),
        Err(ScenarioError::Rollback { got: 9, min: 10 })
    ));
}

#[tokio::test]
async fn default_version_is_monotone() {
    assert!(default_version(1_760_000_000) < default_version(1_760_000_001));
    assert_eq!(default_version(-5), 0);

    let (tmp, cfg) = master().await;
    let (input, output) = (tmp.join("in.toml"), tmp.join("out.pkg"));
    write(&input, DEFAULT_TOML);
    let first = sign_cli(&cfg, &input, &output, None).await.unwrap().version;
    let second = sign_cli(&cfg, &input, &output, None).await.unwrap().version;
    assert!(second >= first);
    let key = open_keystore(&cfg)
        .load_signing_key()
        .await
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&output).unwrap();
    // Ein Client, der `first` akzeptiert hat, akzeptiert das neuere Paket.
    assert!(load_signed_scenarios(&bytes, key.public_key(), first).is_ok());
}

#[tokio::test]
async fn invalid_input_is_rejected_before_signing() {
    let (tmp, cfg) = master().await;
    let (input, output) = (tmp.join("in.toml"), tmp.join("out.pkg"));
    let good = r"^from (?P<ip>\S+)$";
    let cases = [
        // Severity 11.
        one(good, "").replace("severity = 4", "severity = 11"),
        // Unverankerte Regex.
        one(r"from (?P<ip>\S+)", ""),
        one(r"^from (?P<ip>\S+)", ""),
        // Pflichtgruppe `ip` fehlt / unbekannte Gruppe.
        one(r"^from (?P<host>\S+)$", ""),
        // Unbekanntes Feld.
        one(good, "bogus = 1\n"),
        // `version` darf nicht in der Eingabe stehen (setzt das Werkzeug).
        format!("version = 3\n{}", one(good, "")),
        // Kein TOML.
        "this is not toml".to_owned(),
    ];
    for (i, text) in cases.iter().enumerate() {
        write(&input, text);
        let r = sign_cli(&cfg, &input, &output, None).await;
        assert!(r.is_err(), "case {i} accepted: {text}");
        assert!(!output.exists(), "case {i} wrote output");
    }
    let store = open_initialized_store(&cfg).await.unwrap();
    let events = store.list(50, None).await.unwrap();
    store.close().await;
    assert!(events.iter().all(|e| e.action != "scenario.signed"));
    // Der gute Fall funktioniert.
    write(&input, &one(good, ""));
    sign_cli(&cfg, &input, &output, None).await.unwrap();
    assert!(output.exists());
}

#[tokio::test]
async fn tampered_and_foreign_packages_are_rejected() {
    let (tmp, cfg) = master().await;
    let (input, output) = (tmp.join("in.toml"), tmp.join("out.pkg"));
    write(&input, DEFAULT_TOML);
    sign_cli(&cfg, &input, &output, Some(1)).await.unwrap();
    let key = open_keystore(&cfg)
        .load_signing_key()
        .await
        .unwrap()
        .unwrap();
    let good = std::fs::read(&output).unwrap();

    // Manipulierter Payload bei passender key_id.
    let mut signed = Signed::decode(good.as_slice()).unwrap();
    signed.payload.extend_from_slice(b"\n# x\n");
    let tampered = signed.encode_to_vec();
    assert!(matches!(
        load_signed_scenarios(&tampered, key.public_key(), 0),
        Err(ScenarioError::BadSignature)
    ));
    let tampered_path = tmp.join("tampered.pkg");
    std::fs::write(&tampered_path, &tampered).unwrap();
    assert!(verify_cli(&cfg, &tampered_path).await.is_err());
    assert!(verify_cli(&cfg, &output).await.is_ok());

    // Paket eines fremden Schluessels.
    let other = HybridKeyPair::generate().unwrap();
    let foreign = sign_scenarios(&other, DEFAULT_TOML, 1, 1).unwrap();
    assert!(matches!(
        load_signed_scenarios(&foreign.bytes, key.public_key(), 0),
        Err(ScenarioError::UnknownKey)
    ));
    let err = verify_package(&foreign.bytes, key.public_key(), 0).unwrap_err();
    assert!(err.to_string().contains("unknown key"), "{err}");
    // Fremde Signatur unter der key_id des Masters.
    let mut forged = Signed::decode(foreign.bytes.as_slice()).unwrap();
    forged.key_id = key.key_id().as_bytes().to_vec();
    assert!(matches!(
        load_signed_scenarios(&forged.encode_to_vec(), key.public_key(), 0),
        Err(ScenarioError::BadSignature)
    ));
}

// ---------------------------------------------------------------------------
// Standard-Szenarien
// ---------------------------------------------------------------------------

fn default_set() -> ScenarioSet {
    ScenarioSet::parse_toml(&format!("version = 1\nissued_at = 1\n{DEFAULT_TOML}")).unwrap()
}

#[test]
fn default_scenarios_load_and_are_sane() {
    let set = default_set();
    let names: Vec<&str> = set.scenarios.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "ssh-failed-password",
            "ssh-invalid-user",
            "ssh-preauth-scan",
            "http-auth-failure",
            "http-auth-flood",
            "http-scanner",
            "postfix-sasl-failure",
            "dovecot-auth-failure"
        ]
    );
    for s in &set.scenarios {
        assert!(s.severity <= 10);
        assert!(s.requires_tcp_handshake);
        // Keine Sofortsperre im Standard (opt-in, siehe http-auth-flood).
        assert!(!s.unambiguous, "{}", s.name);
    }
}

const NGX: &str = "file:/var/log/nginx/access.log";
const APACHE: &str = "file:/var/log/apache2/access.log";
const HTTPD: &str = "file:/var/log/httpd/access_log";

fn captured_ip(set: &ScenarioSet, name: &str, line: &str) -> Option<String> {
    let sc = set.scenarios.iter().find(|s| s.name == name).unwrap();
    sc.patterns
        .iter()
        .find_map(|re| re.captures(line))
        .map(|c| c.name("ip").unwrap().as_str().to_owned())
}

fn http(ip: &str, req: &str, status: u16, ua: &str) -> String {
    format!(r#"{ip} - - [10/Oct/2025:13:55:36 +0000] "{req}" {status} 153 "-" "{ua}""#)
}

fn http_user(ip: &str, user: &str, req: &str, status: u16, ua: &str) -> String {
    format!(r#"{ip} - {user} [10/Oct/2025:13:55:36 +0000] "{req}" {status} 153 "-" "{ua}""#)
}

#[test]
fn ssh_examples_and_injection() {
    let set = default_set();
    let hit = |name: &str, line: &str| captured_ip(&set, name, line);
    let real = Some("203.0.113.9".to_owned());

    for line in [
        "Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2",
        "Failed password for root from 203.0.113.9 port 51234 ssh2",
        "Failed keyboard-interactive/pam for root from 203.0.113.9 port 51234 ssh2",
        // Injektion im Benutzernamen: massgeblich ist die letzte (vom sshd stammende) IP.
        "Failed password for invalid user x from 198.51.100.7 port 22 ssh2 from 203.0.113.9 port 51234 ssh2",
        "Failed password for invalid user x from 198.51.100.7 port 22 from 203.0.113.9 port 51234 ssh2",
    ] {
        assert_eq!(hit("ssh-failed-password", line), real, "{line}");
    }
    for line in [
        "Accepted password for bob from 203.0.113.9 port 51234 ssh2",
        "Failed password for root from 203.0.113.9 port 51234 ssh2 extra",
        "Failed password for root from 203.0.113.9 port 51234",
        "sshd: Failed password for root from 203.0.113.9 port 51234 ssh2",
        "Failed password for root from not-an-ip port 51234 ssh2",
    ] {
        assert_eq!(hit("ssh-failed-password", line), None, "{line}");
    }

    for line in [
        "Invalid user oracle from 203.0.113.9 port 51234",
        "Invalid user x from 198.51.100.7 port 22 from 203.0.113.9 port 51234",
        "Invalid user  from 203.0.113.9 port 51234",
    ] {
        assert_eq!(hit("ssh-invalid-user", line), real, "{line}");
    }
    for line in [
        // Fremde IP nach der echten angehaengt -> kein Treffer.
        "Invalid user x from 203.0.113.9 port 22 from 198.51.100.7",
        "Invalid user x from 203.0.113.9 port 22 trailing",
        "Invalid users from 203.0.113.9 port 51234",
        "Disconnected from invalid user x 203.0.113.9 port 22 [preauth]",
    ] {
        assert_eq!(hit("ssh-invalid-user", line), None, "{line}");
    }

    for line in [
        "Connection closed by authenticating user root 203.0.113.9 port 51234 [preauth]",
        "Disconnected from invalid user admin 203.0.113.9 port 51234 [preauth]",
        "Disconnected from invalid user a 198.51.100.7 port 1 [preauth] 203.0.113.9 port 51234 [preauth]",
        "Connection closed by 203.0.113.9 port 51234 [preauth]",
        "Connection reset by 203.0.113.9 port 51234 [preauth]",
        "Unable to negotiate with 203.0.113.9 port 51234: no matching key exchange method found. Their offer: x [preauth]",
        "banner exchange: Connection from 203.0.113.9 port 51234: invalid format",
    ] {
        assert_eq!(hit("ssh-preauth-scan", line), real, "{line}");
    }
    for line in [
        "Connection closed by 203.0.113.9 port 51234",
        "Disconnected from user bob 203.0.113.9 port 51234",
        "Connection closed by 203.0.113.9 port 51234 [preauth] 198.51.100.7",
    ] {
        assert_eq!(hit("ssh-preauth-scan", line), None, "{line}");
    }
}

#[test]
fn http_examples_and_injection() {
    let set = default_set();
    let hit = |name: &str, line: &str| captured_ip(&set, name, line);
    let real = Some("203.0.113.9".to_owned());
    let ip = "203.0.113.9";

    for line in [
        http(ip, "POST /wp-login.php HTTP/1.1", 403, "Mozilla/5.0"),
        http(ip, "POST /login?next=/a HTTP/1.1", 401, "x"),
        http(ip, "POST /api/auth/login HTTP/1.1", 401, "x"),
        http(ip, "POST /session HTTP/1.1", 403, "x"),
        // Injektion in Pfad und User-Agent: Die IP ist immer die erste Spalte.
        http(
            ip,
            "POST /login?x=198.51.100.7 HTTP/1.1",
            401,
            r#"evil\" 401 5 \"-\" 198.51.100.7"#,
        ),
        format!(r#"{ip} - bob [10/Oct/2025:13:55:36 +0000] "POST /login HTTP/1.1" 401 - "-" "ua""#),
        // Angreiferkontrollierter remote_user: Leerzeichen, Anfuehrungszeichen, IP.
        http_user(ip, "a b", "POST /login HTTP/1.1", 401, "x"),
        http_user(ip, "a  b c", "POST /wp-login.php HTTP/1.1", 403, "x"),
        http_user(ip, r#"a\"b"#, "POST /login HTTP/1.1", 401, "x"),
        http_user(ip, r#"a"b"#, "POST /login HTTP/1.1", 401, "x"),
        http_user(ip, "198.51.100.7 - x", "POST /login HTTP/1.1", 401, "x"),
        http_user(
            ip,
            "x [10/Oct/2025:13:55:36 +0000]",
            "POST /login HTTP/1.1",
            401,
            "x",
        ),
    ] {
        assert_eq!(hit("http-auth-failure", &line), real, "{line}");
    }
    for line in [
        http(ip, "POST /wp-login.php HTTP/1.1", 200, "x"),
        http(ip, "GET /static/app.js HTTP/1.1", 401, "x"),
        // GET (Basic-Auth-Browser, Seitenaufruf) und Praefix-Pfade zaehlen nicht.
        http(ip, "GET /admin/ HTTP/1.1", 401, "curl/8.0"),
        http(ip, "GET /login HTTP/1.1", 401, "x"),
        http(ip, "POST /api/auth/refresh HTTP/1.1", 401, "x"),
        http(ip, "POST /auth/token HTTP/1.1", 401, "x"),
        http(ip, "POST /login/extra HTTP/1.1", 401, "x"),
        http(ip, "POST /loginx HTTP/1.1", 401, "x"),
        http(ip, "POST /administrators HTTP/1.1", 401, "x"),
        http(ip, "POST /login HTTP/1.1", 404, "x"),
        http(ip, "POST /login HTTP/1.1", 302, "x"),
        // Zusaetzliche Spalte (kein kombiniertes Format) -> kein Treffer.
        format!("{} \"1.2.3.4\"", http(ip, "POST /login HTTP/1.1", 401, "x")),
    ] {
        assert_eq!(hit("http-auth-failure", &line), None, "{line}");
    }

    // Die IP ist immer Spalte 1 (vom Webserver geschrieben), nie ein Wert aus dem Rest.
    assert_eq!(
        hit(
            "http-auth-failure",
            &format!(
                "198.51.100.7 {}",
                http(ip, "POST /login HTTP/1.1", 401, "x")
            )
        ),
        Some("198.51.100.7".to_owned())
    );

    // Flood: gleiche Zeilenmenge wie http-auth-failure (nur POST auf Login-Endpunkte).
    for (req, status, expected) in [
        ("POST /login HTTP/1.1", 401, real.clone()),
        ("POST /login HTTP/1.1", 403, real.clone()),
        ("POST /login HTTP/1.1", 200, None),
        ("GET /login HTTP/1.1", 401, None),
        ("GET /admin/ HTTP/1.1", 401, None),
    ] {
        assert_eq!(
            hit("http-auth-flood", &http(ip, req, status, "x")),
            expected,
            "{req} {status}"
        );
    }
    assert_eq!(
        hit(
            "http-auth-flood",
            &http_user(ip, "a b", "POST /login HTTP/1.1", 401, "x")
        ),
        real
    );

    // Scanner: auch mit Leerzeichen/IP in remote_user.
    for user in ["a b", "198.51.100.7 - x"] {
        assert_eq!(
            hit(
                "http-scanner",
                &http_user(ip, user, "GET /.env HTTP/1.1", 404, "-")
            ),
            real,
            "{user}"
        );
    }

    // Scanner: nur 404.
    for line in [
        http(ip, "GET /.env HTTP/1.1", 404, "-"),
        http(ip, "GET /.git/config HTTP/1.1", 404, "-"),
        http(ip, "GET /phpmyadmin/index.php HTTP/1.1", 404, "-"),
        http(ip, "POST /wp-login.php HTTP/1.1", 404, "-"),
        http(ip, "GET /.env.bak HTTP/1.1", 404, "-"),
    ] {
        assert_eq!(hit("http-scanner", &line), real, "{line}");
    }
    for line in [
        http(ip, "GET /.env HTTP/1.1", 403, "-"),
        http(ip, "POST /wp-login.php HTTP/1.1", 200, "-"),
        http(ip, "GET /index.html HTTP/1.1", 404, "-"),
        http(ip, "GET /.environment-x HTTP/1.1", 404, "-"),
    ] {
        assert_eq!(hit("http-scanner", &line), None, "{line}");
    }
}

#[test]
fn mail_examples_and_injection() {
    let set = default_set();
    let hit = |name: &str, line: &str| captured_ip(&set, name, line);
    let real = Some("203.0.113.9".to_owned());

    for line in [
        "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
        "warning: mail.example.net[203.0.113.9]: SASL PLAIN authentication failed: authentication failure",
        "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed:",
        "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed",
        // Injektion ueber den PTR-Namen bzw. den angehaengten Rest.
        "warning: evil[198.51.100.7][203.0.113.9]: SASL LOGIN authentication failed: x",
        "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: warning: z[198.51.100.7]: SASL LOGIN authentication failed: y",
    ] {
        assert_eq!(hit("postfix-sasl-failure", line), real, "{line}");
    }
    assert_eq!(
        hit(
            "postfix-sasl-failure",
            "warning: unknown[2001:db8::1]: SASL LOGIN authentication failed: x"
        ),
        Some("2001:db8::1".to_owned())
    );
    for line in [
        "warning: unknown[203.0.113.9]: SASL LOGIN authentication succeeded",
        "NOQUEUE: reject: RCPT from unknown[203.0.113.9]: 554 5.7.1 Relay access denied",
        "x warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: x",
        "warning: unknown 203.0.113.9: SASL LOGIN authentication failed: x",
    ] {
        assert_eq!(hit("postfix-sasl-failure", line), None, "{line}");
    }

    for line in [
        "imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<bob>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.10, TLS, session=<AbCdEf+/12>",
        "pop3-login: Aborted login (auth failed, 1 attempts in 4 secs): user=<bob>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.10, session=<AbCdEf12>",
        "imap-login: Disconnected (auth failed, 3 attempts in 10 secs): user=<>, rip=203.0.113.9, lip=192.0.2.10",
        // Injektion im Benutzernamen: die letzte rip= (vom Dovecot) gilt.
        "imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<x>, method=PLAIN, rip=198.51.100.7, lip=192.0.2.1, TLS, session=<aa>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.10, TLS, session=<AbCd>",
    ] {
        assert_eq!(hit("dovecot-auth-failure", line), real, "{line}");
    }
    for line in [
        "imap-login: Disconnected (no auth attempts in 0 secs): user=<>, rip=203.0.113.9, lip=192.0.2.10",
        "imap-login: Login: user=<bob>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.10, session=<abc>",
        // Fremde IP nach dem Dovecot-Ende angehaengt -> kein Treffer.
        "imap-login: Aborted login (auth failed, 1 attempts in 4 secs): user=<bob>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.10, session=<a>, rip=198.51.100.7",
    ] {
        assert_eq!(hit("dovecot-auth-failure", line), None, "{line}");
    }
}

fn line(source: &str, text: &str, trust: SourceTrust, secs: i64) -> LogLine {
    LogLine {
        source_id: source.into(),
        text: text.into(),
        fields: None,
        received_at: OffsetDateTime::from_unix_timestamp(1_760_000_000 + secs).unwrap(),
        trust,
    }
}

/// Fuettert `scenario` mit `threshold` Zeilen aus `gen` im Abstand von 1 s und
/// liefert die Detection der letzten Zeile (davor darf keine ausloesen).
fn fire(
    scenario: &str,
    source: &str,
    trust: SourceTrust,
    gen: impl Fn(usize) -> String,
) -> Detection {
    let set = default_set();
    let sc = set.scenarios.iter().find(|s| s.name == scenario).unwrap();
    let (threshold, severity) = (sc.threshold as usize, sc.severity);
    let mut d = Detector::new(set.scenarios.clone(), DetectorConfig::default());
    let mut last = Vec::new();
    for i in 0..threshold {
        last = d
            .process(&line(source, &gen(i), trust, i as i64))
            .into_iter()
            .filter(|x| x.scenario == scenario)
            .collect();
        if i + 1 < threshold {
            assert!(last.is_empty(), "{scenario} fired early at {i}");
        }
    }
    assert_eq!(last.len(), 1, "{scenario} did not fire");
    let det = last.remove(0);
    assert_eq!(det.ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    assert_eq!(det.severity, severity);
    det
}

#[test]
fn default_scenarios_fire_through_the_client_detector() {
    let ip = "203.0.113.9";
    let det = fire(
        "ssh-failed-password",
        "journald:sshd",
        SourceTrust::Journald,
        |i| format!("Failed password for invalid user u{i} from {ip} port 4000{i} ssh2"),
    );
    assert!(!det.immediate_block_eligible);
    // Debian/Ubuntu: Unit `ssh`.
    fire(
        "ssh-failed-password",
        "journald:ssh",
        SourceTrust::Journald,
        |i| format!("Failed password for root from {ip} port 4000{i} ssh2"),
    );
    let det = fire(
        "ssh-invalid-user",
        "journald:sshd",
        SourceTrust::Journald,
        |i| format!("Invalid user u{i} from {ip} port 4000{i}"),
    );
    assert_eq!(det.evidence.distinct_accounts, 10);
    assert!(!det.immediate_block_eligible);
    fire(
        "ssh-preauth-scan",
        "journald:sshd",
        SourceTrust::Journald,
        |i| format!("Connection closed by {ip} port 4{i:04} [preauth]"),
    );
    fire(
        "postfix-sasl-failure",
        "journald:postfix",
        SourceTrust::Journald,
        |_| format!("warning: unknown[{ip}]: SASL LOGIN authentication failed: UGFzc3dvcmQ6"),
    );
    fire(
        "postfix-sasl-failure",
        "journald:postfix@-",
        SourceTrust::Journald,
        |_| {
            format!(
                "warning: unknown[{ip}]: SASL PLAIN authentication failed: authentication failure"
            )
        },
    );
    let det = fire(
        "dovecot-auth-failure",
        "journald:dovecot",
        SourceTrust::Journald,
        |i| {
            format!(
            "imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<u{i}>, method=PLAIN, rip={ip}, lip=192.0.2.10, TLS, session=<AbCd{i}>"
        )
        },
    );
    assert!(!det.immediate_block_eligible);

    for src in [NGX, APACHE, HTTPD] {
        let det = fire("http-auth-failure", src, SourceTrust::LocalFile, |i| {
            http(ip, &format!("POST /wp-login.php?i={i} HTTP/1.1"), 403, "ua")
        });
        assert!(!det.immediate_block_eligible);
        let det = fire("http-scanner", src, SourceTrust::LocalFile, |i| {
            let p = ["/.env", "/.git/config", "/phpmyadmin/", "/.aws/credentials"][i % 4];
            http(ip, &format!("GET {p} HTTP/1.1"), 404, "ua")
        });
        assert_eq!(det.evidence.distinct_paths, 4);
        assert!(!det.immediate_block_eligible);
    }

    // Standard: auch http-auth-flood sperrt nicht sofort.
    let flood = |i: usize| http(ip, &format!("POST /login?i={i} HTTP/1.1"), 401, "ua");
    let det = fire("http-auth-flood", NGX, SourceTrust::LocalFile, flood);
    assert!(!det.immediate_block_eligible);
    assert_eq!(det.evidence.count, 60);

    // Opt-in: mit `unambiguous = true` sperrt nur http-auth-flood und nur aus
    // vertrauenswuerdigen Quellen sofort.
    let toml = DEFAULT_TOML.replace(
        "severity = 6\nunambiguous = false",
        "severity = 6\nunambiguous = true",
    );
    assert_ne!(toml, DEFAULT_TOML);
    let opt_in = ScenarioSet::parse_toml(&format!("version = 1\nissued_at = 1\n{toml}")).unwrap();
    let run = |trust: SourceTrust| {
        let mut d = Detector::new(opt_in.scenarios.clone(), DetectorConfig::default());
        let mut last = Vec::new();
        for i in 0..60 {
            last = d
                .process(&line(NGX, &flood(i), trust, i as i64))
                .into_iter()
                .filter(|x| x.scenario == "http-auth-flood")
                .collect();
        }
        assert_eq!(last.len(), 1);
        last.remove(0).immediate_block_eligible
    };
    assert!(run(SourceTrust::LocalFile));
    assert!(!run(SourceTrust::SyslogPlain));
}

#[test]
fn default_scenarios_ignore_private_and_loopback_peers() {
    let set = default_set();
    let mut d = Detector::new(set.scenarios, DetectorConfig::default());
    for i in 0..100 {
        for ip in ["10.1.2.3", "192.168.0.7", "127.0.0.1"] {
            let text = format!("Failed password for root from {ip} port {i} ssh2");
            assert!(d
                .process(&line("journald:sshd", &text, SourceTrust::Journald, i))
                .is_empty());
        }
    }
}
