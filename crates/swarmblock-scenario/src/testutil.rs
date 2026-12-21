//! Test-Helfer.

use prost::Message;
use swarmblock_core::crypto::{HybridKeyPair, CTX_SCENARIO_SET};
use swarmblock_proto::v1::Signed;

/// Szenario-Beispiele: sshd (Freitext) und nginx (strukturiert, XFF).
pub const SSHD_TOML: &str = r#"
version = 1
issued_at = 1760000000

[[scenario]]
name = "ssh-bruteforce"
description = "Fehlgeschlagene SSH-Passwort-Logins"
sources = ["journald:sshd"]
patterns = ['^Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 5
window_secs = 600
severity = 5

[[scenario]]
name = "http-probe"
description = "Viele 404-Pfade"
sources = ["file:/var/log/nginx/access.log"]
patterns = ['^(?P<ip>\S+) - \S+ \[[^\]]+\] "[A-Z]+ (?P<path>\S+) HTTP/[0-9.]+" 404 \d+ "[^"]*" "[^"]*" "(?P<xff>[^"]*)"$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
xff = true
threshold = 4
window_secs = 60
distinct_paths = 3
severity = 4
unambiguous = true
"#;

/// Signiert `toml` als Szenario-Paket (prost-kodiertes `Signed`).
pub fn sign_package(key: &HybridKeyPair, toml: &str) -> Vec<u8> {
    let payload = toml.as_bytes().to_vec();
    let sig = key.sign(CTX_SCENARIO_SET, &payload).unwrap();
    Signed {
        payload,
        key_id: key.key_id().as_bytes().to_vec(),
        signature: sig.to_bytes(),
    }
    .encode_to_vec()
}
