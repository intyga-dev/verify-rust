//! ADR 032 / DIV §4.4.2a: the INTYGA hybrid witness `ES256+ML-DSA-65`. Two standard primitives over
//! one tagged message, both of which MUST verify.
//!
//! Byte contract (normative, identical in every port):
//!
//! ```text
//! M         = ASCII("INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65") ‖ 0x00 ‖ UTF-8(signed payload)
//! publicKey = P-256 SPKI (91 bytes, uncompressed point) ‖ ML-DSA-65 SPKI (1974 bytes) = 2065 bytes
//! signature = ECDSA r ‖ s (IEEE P1363, 64 bytes) ‖ ML-DSA-65 signature (3309 bytes) = 3373 bytes
//! ```
//!
//! The ES256 half is ECDSA P-256 / SHA-256 over M; the ML-DSA half is pure ML-DSA-65 with an EMPTY
//! context over M. DER is never accepted inside the dual layout.
//!
//! ML-DSA-65 comes from `aws-lc-rs` behind the optional `pq` cargo feature (ADR 032 decision 9).
//! Without it [`ml_dsa_supported`] is false and every caller refuses a dual witness, a dual DEWP leaf
//! or an ML-DSA-65 anchor with [`ML_DSA_UNSUPPORTED_REASON`]: never verified, never skipped.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use p256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use p256::PublicKey;
use sha2::{Digest, Sha256};

/// The `sigAlg` label of a dual witness. Recognised: verified as dual or refused, never as ES256.
pub const DUAL_SIG_ALG: &str = "ES256+ML-DSA-65";
/// The DEWP anchor algorithm label for a pure ML-DSA-65 anchor signature.
pub const ML_DSA_65: &str = "ML-DSA-65";
/// Domain tag; the trailing 0x00 is appended by [`dual_signature_message`] and never occurs in JCS.
pub const DUAL_SIG_TAG: &str = "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65";

/// `3059301306072a8648ce3d020106082a8648ce3d030107034200`: the fixed P-256 SPKI prefix.
pub const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// `308207b2300b0609608648016503040312038207a100`: the fixed ML-DSA-65 SPKI prefix (OID
/// 2.16.840.1.101.3.4.3.18, absent parameters).
pub const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
pub const P256_SPKI_LENGTH: usize = 91;
pub const ML_DSA_65_SPKI_LENGTH: usize = 1974;
/// The raw ML-DSA-65 public key (rho ‖ packed t1), as an AKP JWK `pub` carries it.
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;
pub const DUAL_PUBLIC_KEY_LENGTH: usize = P256_SPKI_LENGTH + ML_DSA_65_SPKI_LENGTH; // 2065
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = 3309;
pub const DUAL_SIGNATURE_LENGTH: usize = 64 + ML_DSA_65_SIGNATURE_LENGTH; // 3373

/// The reason a build without ML-DSA gives for a dual witness, a dual DEWP leaf or an ML-DSA-65
/// anchor. The reference's text names its own runtime requirement (Node 24.8); this one names the
/// cargo feature, which is what a Rust caller has to change.
pub const ML_DSA_UNSUPPORTED_REASON: &str =
    "ES256+ML-DSA-65 is unsupported: this build has no ML-DSA-65 implementation (enable the intyga-verify `pq` feature)";

/// Whether this build implements ML-DSA-65 (the `pq` feature). A build without it must report a dual
/// witness as UNSUPPORTED — never verified, never silently skipped, and never "invalid".
pub fn ml_dsa_supported() -> bool {
    cfg!(feature = "pq")
}

/// M = tag ‖ 0x00 ‖ UTF-8(payload).
pub fn dual_signature_message(payload: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(DUAL_SIG_TAG.len() + 1 + payload.len());
    m.extend_from_slice(DUAL_SIG_TAG.as_bytes());
    m.push(0);
    m.extend_from_slice(payload.as_bytes());
    m
}

/// RFC 4648 §4 base64, standard alphabet, padded, canonical: the only spelling ADR 032 defines for
/// the dual key and signature. Non-zero trailing bits decode to the same bytes, so the re-encoding
/// must reproduce the input exactly.
pub fn strict_base64(value: &str) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(value).ok()?;
    (STANDARD.encode(&bytes) == value).then_some(bytes)
}

/// The two components of a decoded dual key, both still as SPKI DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualPublicKeyParts {
    pub p256_spki: Vec<u8>,
    pub ml_dsa_spki: Vec<u8>,
}

/// Split a decoded 2065-byte dual key after checking the length, both fixed prefixes byte for byte
/// and the uncompressed-point byte. `None` on any deviation. The on-curve check is
/// [`dual_key_p256_point`] / the verification itself.
pub fn parse_dual_public_key_bytes(bytes: &[u8]) -> Option<DualPublicKeyParts> {
    if bytes.len() != DUAL_PUBLIC_KEY_LENGTH {
        return None;
    }
    let (p256_spki, ml_dsa_spki) = bytes.split_at(P256_SPKI_LENGTH);
    if p256_spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
        || ml_dsa_spki[..ML_DSA_65_SPKI_PREFIX.len()] != ML_DSA_65_SPKI_PREFIX
        // 0x04 = uncompressed point (the prefix ends in the BIT STRING header).
        || p256_spki[P256_SPKI_PREFIX.len()] != 0x04
    {
        return None;
    }
    Some(DualPublicKeyParts {
        p256_spki: p256_spki.to_vec(),
        ml_dsa_spki: ml_dsa_spki.to_vec(),
    })
}

/// Parse a base64 dual key (strict standard alphabet, padded). `None` when it is not one.
pub fn parse_dual_public_key(public_key_b64: &str) -> Option<DualPublicKeyParts> {
    strict_base64(public_key_b64).and_then(|b| parse_dual_public_key_bytes(&b))
}

/// True when `public_key_b64` is a well-formed dual key by layout (prefixes and length).
pub fn is_dual_public_key(public_key_b64: &str) -> bool {
    parse_dual_public_key(public_key_b64).is_some()
}

fn p256_component(parts: &DualPublicKeyParts) -> Option<VerifyingKey> {
    // Exact SPKI DER (the `der` decoder refuses trailing bytes) and on the curve.
    PublicKey::from_public_key_der(&parts.p256_spki)
        .ok()
        .map(|pk| VerifyingKey::from(&pk))
}

/// The P-256 component of a dual key as its uncompressed SEC1 point, or `None`. Used ONLY for
/// distinct-key counting (quorum, DIV §4.4.6), where a dual key and its P-256 component are the same
/// key. Never a trust decision.
pub fn dual_key_p256_point(public_key_b64: &str) -> Option<Vec<u8>> {
    let parts = parse_dual_public_key(public_key_b64)?;
    p256_component(&parts).map(|k| k.to_encoded_point(false).as_bytes().to_vec())
}

/// Exact key identity of a dual key for the enrolled-device list (DIV §4.3.2, ADR 032): the whole
/// 2065 bytes, never aliased with the P-256 component. `None` for any other key.
pub fn dual_key_exact_identity(public_key_b64: &str) -> Option<Vec<u8>> {
    let bytes = strict_base64(public_key_b64)?;
    parse_dual_public_key_bytes(&bytes)?;
    let mut id = b"dual:".to_vec();
    id.extend_from_slice(&Sha256::digest(&bytes));
    Some(id)
}

/// Pure ML-DSA-65 (FIPS 204, EMPTY context) over `message` under `public_key` — an SPKI (exactly the
/// 1974-byte ML-DSA-65 form) or a raw 1952-byte key. False when unsupported (callers check
/// [`ml_dsa_supported`] first to say why), for another parameter set, or a signature that is not
/// exactly 3309 bytes.
pub fn verify_ml_dsa_65(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let shaped = (public_key.len() == ML_DSA_65_SPKI_LENGTH
        && public_key.starts_with(&ML_DSA_65_SPKI_PREFIX))
        || public_key.len() == ML_DSA_65_PUBLIC_KEY_LENGTH;
    if !shaped || signature.len() != ML_DSA_65_SIGNATURE_LENGTH {
        return false;
    }
    ml_dsa_65_verify_impl(public_key, message, signature)
}

#[cfg(feature = "pq")]
fn ml_dsa_65_verify_impl(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .is_ok()
}

#[cfg(not(feature = "pq"))]
fn ml_dsa_65_verify_impl(_public_key: &[u8], _message: &[u8], _signature: &[u8]) -> bool {
    false
}

/// Verify an `ES256+ML-DSA-65` dual signature over `payload` (the canonical payload, or a DEWP
/// leaf's `signedPayload`) under a TRUSTED dual key. Both halves must verify; any other outcome —
/// including a build without ML-DSA — is false. Never panics.
pub fn verify_dual_signature(public_key_b64: &str, payload: &str, signature_b64: &str) -> bool {
    let Some(parts) = parse_dual_public_key(public_key_b64) else {
        return false;
    };
    let Some(signature) = strict_base64(signature_b64) else {
        return false;
    };
    if signature.len() != DUAL_SIGNATURE_LENGTH {
        return false;
    }
    let Some(ec) = p256_component(&parts) else {
        return false;
    };
    let message = dual_signature_message(payload);
    // IEEE P1363 r ‖ s only: `from_slice` takes exactly 64 bytes, never DER.
    let ec_ok =
        Signature::from_slice(&signature[..64]).is_ok_and(|sig| ec.verify(&message, &sig).is_ok());
    let ml_ok = verify_ml_dsa_65(&parts.ml_dsa_spki, &message, &signature[64..]);
    ec_ok && ml_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_constants_match_the_adr() {
        assert_eq!(DUAL_PUBLIC_KEY_LENGTH, 2065);
        assert_eq!(DUAL_SIGNATURE_LENGTH, 3373);
        let m = dual_signature_message("{}");
        assert_eq!(&m[..34], b"INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65");
        assert_eq!(m[34], 0);
        assert_eq!(&m[35..], b"{}");
    }

    #[test]
    fn strict_base64_refuses_other_spellings() {
        assert_eq!(strict_base64("AAEC"), Some(vec![0, 1, 2]));
        assert_eq!(strict_base64("AAE="), Some(vec![0, 1]));
        // Unpadded, base64url and non-canonical trailing bits are refused.
        assert_eq!(strict_base64("AAE"), None);
        assert_eq!(strict_base64("-_-_"), None);
        assert_eq!(strict_base64("AAF="), None);
    }

    #[test]
    fn support_follows_the_feature() {
        assert_eq!(ml_dsa_supported(), cfg!(feature = "pq"));
    }
}
