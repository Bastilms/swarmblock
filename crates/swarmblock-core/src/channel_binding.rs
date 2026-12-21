//! Hybride Kanalbindung (TECH_STACK Abschnitt 3): Datenstruktur,
//! kanonische Kodierung, Signatur und Prüfung. Kein TLS-Code.

use thiserror::Error;

use crate::crypto::{
    CryptoError, HybridKeyPair, HybridPublicKey, HybridSignature, KeyId, CTX_CHANNEL_BINDING,
};

/// Kontext-Label der Kanalbindung (auch Exporter-Label).
pub const CHANNEL_BINDING_LABEL: &[u8] = CTX_CHANNEL_BINDING;
/// Länge des TLS-Exporter-Werts.
pub const EXPORTER_LEN: usize = 32;
/// Länge eines Zertifikat-Fingerprints.
pub const CERT_FINGERPRINT_LEN: usize = 32;

/// Rolle/Richtung einer Seite im Handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Verbindungsaufbauende Seite.
    Initiator,
    /// Annehmende Seite.
    Responder,
}

impl Role {
    fn wire_value(self) -> u8 {
        match self {
            Role::Initiator => 1,
            Role::Responder => 2,
        }
    }

    /// Die jeweils andere Rolle.
    #[must_use]
    pub fn opposite(self) -> Self {
        match self {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        }
    }
}

/// `derive_key`-Kontext des Zertifikat-Fingerprints.
const CERT_FINGERPRINT_DERIVE_CONTEXT: &str = "swarmblock cert-fingerprint v1";

/// Fingerprint eines TLS-Zertifikats: BLAKE3-`derive_key` (Kontext
/// `swarmblock cert-fingerprint v1`) über das DER.
#[must_use]
pub fn cert_fingerprint(cert_der: &[u8]) -> [u8; CERT_FINGERPRINT_LEN] {
    blake3::derive_key(CERT_FINGERPRINT_DERIVE_CONTEXT, cert_der)
}

/// Fehler bei Signatur/Prüfung der Kanalbindung.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChannelBindingError {
    /// Der Signatur-/Prüfschlüssel passt nicht zur angegebenen Key-ID.
    #[error("key does not match the key id in the binding")]
    KeyIdMismatch,
    /// Ein Feld ist zu lang für die u32-Längenkodierung.
    #[error("field too long for u32 length prefix")]
    FieldTooLong,
    /// Ungültige Kanalsicht.
    #[error("invalid channel view: {0}")]
    InvalidView(&'static str),
    /// Signatur ungültig oder Krypto-Fehler.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Die lokale Sicht auf einen aufgebauten Kanal. Die eigene Rolle stammt aus
/// der TLS-Richtung (nie vom Netz); Konstruktion nur über [`ChannelView::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelView {
    own_role: Role,
    own_key_id: KeyId,
    peer_key_id: KeyId,
    own_cert_fingerprint: [u8; CERT_FINGERPRINT_LEN],
    peer_cert_fingerprint: [u8; CERT_FINGERPRINT_LEN],
    protocol_version: u32,
    exporter: [u8; EXPORTER_LEN],
}

impl ChannelView {
    /// Erzeugt die Sicht. `exporter` ist der TLS-Exporter-Wert (RFC 5705/8446)
    /// mit Label `swarmblock-channel-binding-v1`.
    ///
    /// Abgelehnt werden: all-zero Exporter, gleiche eigene und fremde
    /// Key-ID sowie `protocol_version < 1`.
    pub fn new(
        own_role: Role,
        own_key_id: KeyId,
        peer_key_id: KeyId,
        own_cert_fingerprint: [u8; CERT_FINGERPRINT_LEN],
        peer_cert_fingerprint: [u8; CERT_FINGERPRINT_LEN],
        protocol_version: u32,
        exporter: [u8; EXPORTER_LEN],
    ) -> Result<Self, ChannelBindingError> {
        if exporter.iter().all(|b| *b == 0) {
            return Err(ChannelBindingError::InvalidView("exporter is all zero"));
        }
        if own_key_id == peer_key_id {
            return Err(ChannelBindingError::InvalidView(
                "own and peer key id are identical",
            ));
        }
        if protocol_version < 1 {
            return Err(ChannelBindingError::InvalidView(
                "protocol version must be >= 1",
            ));
        }
        Ok(Self {
            own_role,
            own_key_id,
            peer_key_id,
            own_cert_fingerprint,
            peer_cert_fingerprint,
            protocol_version,
            exporter,
        })
    }
}

/// Kanonische, aus Sicht des Signierenden formulierte Bindung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelBinding {
    /// Rolle des Signierenden.
    pub signer_role: Role,
    /// Key-ID des Signierenden.
    pub signer_key_id: KeyId,
    /// Key-ID der Gegenseite des Signierenden.
    pub counterpart_key_id: KeyId,
    /// Zertifikat-Fingerprint des Signierenden.
    pub signer_cert_fingerprint: [u8; CERT_FINGERPRINT_LEN],
    /// Zertifikat-Fingerprint der Gegenseite des Signierenden.
    pub counterpart_cert_fingerprint: [u8; CERT_FINGERPRINT_LEN],
    /// Protokollversion.
    pub protocol_version: u32,
    /// TLS-Exporter-Wert.
    pub exporter: [u8; EXPORTER_LEN],
}

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ChannelBindingError> {
    // Längenpräfix als u32 big-endian; zu lange Felder werden nie gekürzt.
    let len = u32::try_from(bytes.len()).map_err(|_| ChannelBindingError::FieldTooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

impl ChannelBinding {
    /// Deterministische Kodierung: feste Feldreihenfolge, jedes Feld mit
    /// u32-BE-Längenpräfix.
    pub fn encode(&self) -> Result<Vec<u8>, ChannelBindingError> {
        self.encode_with_label(CHANNEL_BINDING_LABEL)
    }

    /// Wie [`ChannelBinding::encode`], mit eigenem Domänen-Label (z. B. für den
    /// Pull-Endpunkt: `CTX_PULL_CHANNEL_BINDING`).
    pub fn encode_with_label(&self, label: &[u8]) -> Result<Vec<u8>, ChannelBindingError> {
        let mut out = Vec::with_capacity(256);
        put_field(&mut out, label)?;
        put_field(&mut out, &[self.signer_role.wire_value()])?;
        put_field(&mut out, self.signer_key_id.as_bytes())?;
        put_field(&mut out, self.counterpart_key_id.as_bytes())?;
        put_field(&mut out, &self.signer_cert_fingerprint)?;
        put_field(&mut out, &self.counterpart_cert_fingerprint)?;
        put_field(&mut out, &self.protocol_version.to_be_bytes())?;
        put_field(&mut out, &self.exporter)?;
        Ok(out)
    }
}

impl ChannelView {
    /// Die Bindung, die die lokale Seite signiert.
    #[must_use]
    pub fn own_binding(&self) -> ChannelBinding {
        ChannelBinding {
            signer_role: self.own_role,
            signer_key_id: self.own_key_id,
            counterpart_key_id: self.peer_key_id,
            signer_cert_fingerprint: self.own_cert_fingerprint,
            counterpart_cert_fingerprint: self.peer_cert_fingerprint,
            protocol_version: self.protocol_version,
            exporter: self.exporter,
        }
    }

    /// Die Bindung, die die Gegenseite signiert haben muss; ihre Rolle ist
    /// immer die der eigenen Seite entgegengesetzte.
    #[must_use]
    pub fn expected_peer_binding(&self) -> ChannelBinding {
        ChannelBinding {
            signer_role: self.own_role.opposite(),
            signer_key_id: self.peer_key_id,
            counterpart_key_id: self.own_key_id,
            signer_cert_fingerprint: self.peer_cert_fingerprint,
            counterpart_cert_fingerprint: self.own_cert_fingerprint,
            protocol_version: self.protocol_version,
            exporter: self.exporter,
        }
    }
}

/// Signiert die eigene Bindung mit dem eigenen hybriden Schlüssel.
pub fn sign_binding(
    key: &HybridKeyPair,
    view: &ChannelView,
) -> Result<HybridSignature, ChannelBindingError> {
    sign_binding_with(CTX_CHANNEL_BINDING, key, view)
}

/// Wie [`sign_binding`], mit eigenem Kontext-Label (Signaturkontext und
/// Label in der Kodierung sind identisch).
pub fn sign_binding_with(
    context: &[u8],
    key: &HybridKeyPair,
    view: &ChannelView,
) -> Result<HybridSignature, ChannelBindingError> {
    if key.key_id() != view.own_key_id {
        return Err(ChannelBindingError::KeyIdMismatch);
    }
    Ok(key.sign(context, &view.own_binding().encode_with_label(context)?)?)
}

/// Prüft die Bindung der Gegenseite gegen den erwarteten (registrierten bzw.
/// gepinnten) hybriden Schlüssel, nie gegen einen mitgelieferten.
///
/// Die Rolle der Gegenseite ist stets `view.own_role.opposite()` (aus der
/// TLS-Richtung, nie vom Netz). Eine zurückgespiegelte eigene Signatur
/// scheitert, weil sie mit der eigenen Rolle und vertauschten Key-IDs bzw.
/// Fingerprints signiert wurde.
pub fn verify_binding(
    expected_peer_key: &HybridPublicKey,
    view: &ChannelView,
    sig: &HybridSignature,
) -> Result<(), ChannelBindingError> {
    verify_binding_with(CTX_CHANNEL_BINDING, expected_peer_key, view, sig)
}

/// Wie [`verify_binding`], mit eigenem Kontext-Label.
pub fn verify_binding_with(
    context: &[u8],
    expected_peer_key: &HybridPublicKey,
    view: &ChannelView,
    sig: &HybridSignature,
) -> Result<(), ChannelBindingError> {
    if expected_peer_key.key_id() != view.peer_key_id {
        return Err(ChannelBindingError::KeyIdMismatch);
    }
    expected_peer_key.verify(
        context,
        &view.expected_peer_binding().encode_with_label(context)?,
        sig,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        init_key: HybridKeyPair,
        resp_key: HybridKeyPair,
        init_view: ChannelView,
        resp_view: ChannelView,
    }

    fn fixture() -> Fixture {
        let init_key = HybridKeyPair::generate().unwrap();
        let resp_key = HybridKeyPair::generate().unwrap();
        let init_fp = cert_fingerprint(b"initiator-cert-der");
        let resp_fp = cert_fingerprint(b"responder-cert-der");
        let exporter = [7u8; EXPORTER_LEN];
        let init_view = ChannelView::new(
            Role::Initiator,
            init_key.key_id(),
            resp_key.key_id(),
            init_fp,
            resp_fp,
            1,
            exporter,
        )
        .unwrap();
        let resp_view = ChannelView::new(
            Role::Responder,
            resp_key.key_id(),
            init_key.key_id(),
            resp_fp,
            init_fp,
            1,
            exporter,
        )
        .unwrap();
        Fixture {
            init_key,
            resp_key,
            init_view,
            resp_view,
        }
    }

    #[test]
    fn both_directions_verify() {
        let f = fixture();
        let sig_i = sign_binding(&f.init_key, &f.init_view).unwrap();
        let sig_r = sign_binding(&f.resp_key, &f.resp_view).unwrap();
        verify_binding(f.init_key.public_key(), &f.resp_view, &sig_i).unwrap();
        verify_binding(f.resp_key.public_key(), &f.init_view, &sig_r).unwrap();
    }

    #[test]
    fn encoding_is_deterministic_and_field_sensitive() {
        let f = fixture();
        let a = f.init_view.own_binding();
        assert_eq!(a.encode().unwrap(), a.clone().encode().unwrap());
        let mut b = a.clone();
        b.protocol_version = 2;
        assert_ne!(a.encode().unwrap(), b.encode().unwrap());
        let mut c = a.clone();
        c.signer_role = Role::Responder;
        assert_ne!(a.encode().unwrap(), c.encode().unwrap());
        assert!(a.encode().unwrap().starts_with(&[0, 0, 0, 29]));
    }

    #[test]
    fn put_field_rejects_instead_of_truncating() {
        let mut out = Vec::new();
        put_field(&mut out, b"abc").unwrap();
        assert_eq!(out, [0, 0, 0, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn peer_role_is_always_the_opposite_of_own_role() {
        let f = fixture();
        assert_eq!(
            f.resp_view.expected_peer_binding().signer_role,
            Role::Initiator
        );
        assert_eq!(
            f.init_view.expected_peer_binding().signer_role,
            Role::Responder
        );
    }

    #[test]
    fn reflected_signature_with_own_role_is_rejected() {
        let f = fixture();
        // Der Responder bekommt eine mit Responder-Rolle signierte Bindung
        // (gleiche Rolle wie lokal) zurück; die erwartete Rolle ist
        // Initiator, die Prüfung scheitert.
        let sig_r = sign_binding(&f.resp_key, &f.resp_view).unwrap();
        assert!(verify_binding(f.resp_key.public_key(), &f.resp_view, &sig_r).is_err());
        assert!(verify_binding(f.init_key.public_key(), &f.resp_view, &sig_r).is_err());
    }

    #[test]
    fn reflected_own_signature_is_rejected() {
        let f = fixture();
        // Der Responder bekommt seine eigene Signatur zurückgespiegelt.
        let own_sig = sign_binding(&f.resp_key, &f.resp_view).unwrap();
        assert!(verify_binding(f.init_key.public_key(), &f.resp_view, &own_sig).is_err());
        assert!(verify_binding(f.resp_key.public_key(), &f.resp_view, &own_sig).is_err());
    }

    #[test]
    fn wrong_exporter_is_rejected() {
        let f = fixture();
        let sig_i = sign_binding(&f.init_key, &f.init_view).unwrap();
        let mut view = f.resp_view.clone();
        view.exporter = [8u8; EXPORTER_LEN];
        assert_eq!(
            verify_binding(f.init_key.public_key(), &view, &sig_i),
            Err(ChannelBindingError::Crypto(CryptoError::InvalidSignature))
        );
    }

    #[test]
    fn wrong_cert_fingerprint_or_version_is_rejected() {
        let f = fixture();
        let sig_i = sign_binding(&f.init_key, &f.init_view).unwrap();
        let mut view = f.resp_view.clone();
        view.peer_cert_fingerprint = cert_fingerprint(b"mitm-cert");
        assert!(verify_binding(f.init_key.public_key(), &view, &sig_i).is_err());
        let mut view = f.resp_view.clone();
        view.protocol_version = 2;
        assert!(verify_binding(f.init_key.public_key(), &view, &sig_i).is_err());
    }

    #[test]
    fn unexpected_peer_key_is_rejected() {
        let f = fixture();
        let sig_i = sign_binding(&f.init_key, &f.init_view).unwrap();
        let stranger = HybridKeyPair::generate().unwrap();
        assert_eq!(
            verify_binding(stranger.public_key(), &f.resp_view, &sig_i),
            Err(ChannelBindingError::KeyIdMismatch)
        );
    }

    #[test]
    fn signing_with_foreign_key_is_rejected() {
        let f = fixture();
        assert_eq!(
            sign_binding(&f.resp_key, &f.init_view),
            Err(ChannelBindingError::KeyIdMismatch)
        );
    }

    #[test]
    fn channel_view_constructor_validates() {
        let a = HybridKeyPair::generate().unwrap().key_id();
        let b = HybridKeyPair::generate().unwrap().key_id();
        let fp = cert_fingerprint(b"c");
        let ok = [1u8; EXPORTER_LEN];
        let new = |ak, bk, v, e| ChannelView::new(Role::Initiator, ak, bk, fp, fp, v, e);
        assert!(new(a, b, 1, ok).is_ok());
        assert!(matches!(
            new(a, b, 1, [0u8; EXPORTER_LEN]),
            Err(ChannelBindingError::InvalidView(_))
        ));
        assert!(matches!(
            new(a, a, 1, ok),
            Err(ChannelBindingError::InvalidView(_))
        ));
        assert!(matches!(
            new(a, b, 0, ok),
            Err(ChannelBindingError::InvalidView(_))
        ));
    }

    #[test]
    fn cert_fingerprint_is_domain_separated() {
        assert_ne!(&cert_fingerprint(b"x"), blake3::hash(b"x").as_bytes());
        assert_eq!(
            cert_fingerprint(b"x"),
            blake3::derive_key("swarmblock cert-fingerprint v1", b"x")
        );
    }

    #[test]
    fn pull_domain_is_separate_from_the_master_channel() {
        use crate::crypto::CTX_PULL_CHANNEL_BINDING;
        let f = fixture();
        // Mit dem Standardkontext signiert: am Pull-Kanal ungültig und umgekehrt.
        let master_sig = sign_binding(&f.init_key, &f.init_view).unwrap();
        assert!(verify_binding_with(
            CTX_PULL_CHANNEL_BINDING,
            f.init_key.public_key(),
            &f.resp_view,
            &master_sig
        )
        .is_err());
        let pull_sig =
            sign_binding_with(CTX_PULL_CHANNEL_BINDING, &f.init_key, &f.init_view).unwrap();
        assert!(verify_binding(f.init_key.public_key(), &f.resp_view, &pull_sig).is_err());
        verify_binding_with(
            CTX_PULL_CHANNEL_BINDING,
            f.init_key.public_key(),
            &f.resp_view,
            &pull_sig,
        )
        .unwrap();
        // Das Label steckt in der Kodierung.
        let b = f.init_view.own_binding();
        assert_ne!(
            b.encode().unwrap(),
            b.encode_with_label(CTX_PULL_CHANNEL_BINDING).unwrap()
        );
    }
}
