use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use p256::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;

pub mod bundle;
pub mod chain;
pub mod dual;
pub mod execution;
pub mod ledger;
pub mod rekor;
pub mod rfc3161;
mod webauthn;
pub use webauthn::{verify_webauthn_witness, WebAuthnWitness, WebAuthnWitnessExpectation};

/// DIV protocol version (docs/DIV.md v1).
pub const DIV_VERSION: i64 = 1;
/// Tenant-bound DIV payload version. Version 1 remains byte-for-byte supported for legacy callers.
pub const DIV_TENANT_VERSION: i64 = 2;
/// DIV Intent Payload `type` discriminator.
pub const DIV_INTENT_TYPE: &str = "div-intent-verification";
/// Offline approval (DIV §5a.2): a normal quorum approval collected OUT OF BAND at incident time
/// because the gateway is unreachable. The relying party builds the challenge itself, humans sign it
/// on a disconnected device, and this verifier checks the result.
///
/// The distinct type lives INSIDE the signed bytes, so an offline proof can never verify as a normal
/// approval, or the reverse — even for a byte-identical action, because the reconstructed payload
/// differs and the signature comparison fails.
pub const DIV_OFFLINE_INTENT_TYPE: &str = "div-offline-intent";
/// Delegation (DIV §5a.5): a pre-signed statement transferring the AUTHORITY TO APPROVE one
/// pre-declared action to named local operators. It authorizes NOTHING on its own —
/// [`verify_approval_receipt`] refuses this type outright, with no opt-in. Use [`verify_delegation`].
pub const DIV_DELEGATION_TYPE: &str = "div-delegation";
pub const DIV_AGENT_AUTHORITY_TYPE: &str = "div-agent-authority";
pub const DIV_PLATFORM_INTENT_TYPE: &str = "div-platform-intent";
/// RECOMMENDED expiry tolerance in seconds (DIV §6.2).
pub const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 30;
/// Hard cap on an offline proof's validity window, enforced at verification and not only at mint. An
/// offline relying party has no revocation channel, so the short window is the only bound (DIV §5a.3).
pub const MAX_OFFLINE_WINDOW_MINUTES: i64 = 60;
/// Hard cap on a delegation's window (DIV §5a.6). Hours, not weeks: a delegation cannot be recalled
/// from a relying party that is offline.
pub const MAX_DELEGATION_WINDOW_HOURS: i64 = 72;
/// Ceiling on the witness list this verifier will process. A DIV quorum is single digits — this is
/// a denial-of-service bound, not a policy limit: the witness list is attacker-supplied, every entry
/// costs an ECDSA verification per candidate key, and verification runs in the relying party's own
/// process immediately before an irreversible action. The TS reference measured a 20,000-witness
/// receipt at 3.6s of blocked verification and a 1.16 MB error string. Matches @intyga/verify.
pub const MAX_WITNESSES: usize = 64;
pub const SELF_CERTIFYING_DID_PREFIX: &str = "did:intyga:key:";

fn agent_digest(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| {
        s.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    })
}

fn agent_money(value: &Value) -> bool {
    let Some(amount) = value.get("amount").and_then(Value::as_str) else {
        return false;
    };
    let Some(currency) = value.get("currency").and_then(Value::as_str) else {
        return false;
    };
    let mut parts = amount.split('.');
    let integer = parts.next().unwrap_or("");
    let fraction = parts.next();
    let valid_integer = !integer.is_empty()
        && integer.len() <= 30
        && integer.bytes().all(|b| b.is_ascii_digit())
        && (integer == "0" || !integer.starts_with('0'));
    let valid_fraction = fraction
        .is_none_or(|f| !f.is_empty() && f.len() <= 9 && f.bytes().all(|b| b.is_ascii_digit()));
    valid_integer
        && valid_fraction
        && parts.next().is_none()
        && currency.len() == 3
        && currency.bytes().all(|b| b.is_ascii_uppercase())
}

fn agent_time_millis(value: &str) -> Option<i64> {
    let b = value.as_bytes();
    if b.len() != 24 || b[19] != b'.' || b[23] != b'Z' || !b[20..23].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let seconds = parse_rfc3339_utc_secs(value)?;
    Some(seconds * 1000 + value.get(20..23)?.parse::<i64>().ok()?)
}

fn validate_agent_context(
    context: &Value,
    exp: &str,
    sig_alg: Option<&str>,
) -> Result<i64, String> {
    let action = context
        .get("action")
        .ok_or("invalid agent action reversibility")?;
    let reversibility = action
        .get("reversibility")
        .and_then(Value::as_str)
        .unwrap_or("");
    if reversibility != "reversible" && reversibility != "irreversible" {
        return Err("invalid agent action reversibility".into());
    }
    let agent = context
        .get("agent")
        .ok_or("invalid agent identity or configuration digest")?;
    let label = agent.get("label").and_then(Value::as_str).unwrap_or("");
    if label.is_empty()
        || label.encode_utf16().count() > 200
        || !agent_digest(agent.get("configDigest"))
    {
        return Err("invalid agent identity or configuration digest".into());
    }
    let session = context
        .get("session")
        .ok_or("invalid agent session identity or sequence")?;
    let id = session.get("id").and_then(Value::as_str).unwrap_or("");
    if label.nfc().ne(label.chars()) || id.nfc().ne(id.chars()) {
        return Err("agent labels and session identifiers must be NFC".into());
    }
    if !agent.get("delegatedBy").is_some_and(Value::is_null)
        && !agent_digest(agent.get("delegatedBy"))
    {
        return Err("invalid parent authority digest".into());
    }
    let seq = session.get("seq").and_then(Value::as_str).unwrap_or("");
    if !agent_digest(session.get("id"))
        || seq.is_empty()
        || seq.len() > 18
        || seq.starts_with('0')
        || !seq.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid agent session identity or sequence".into());
    }
    let prev = session.get("prev");
    if (seq == "1") != prev.is_some_and(Value::is_null) || (seq != "1" && !agent_digest(prev)) {
        return Err("invalid agent session predecessor".into());
    }
    let amount = action
        .get("amount")
        .ok_or("invalid agent monetary amount")?;
    let aggregate = session
        .get("aggregate")
        .ok_or("invalid agent monetary amount")?;
    if (!amount.is_null() && !agent_money(amount))
        || (!aggregate.is_null() && !agent_money(aggregate))
    {
        return Err("invalid agent monetary amount".into());
    }
    if amount.is_null() != aggregate.is_null()
        || (!amount.is_null() && amount.get("currency") != aggregate.get("currency"))
    {
        return Err("agent monetary amount and aggregate disagree".into());
    }
    let nbf = context.get("nbf").and_then(Value::as_str).unwrap_or("");
    let from = agent_time_millis(nbf)
        .ok_or("agent intent must use canonical UTC times within five minutes")?;
    let to = agent_time_millis(exp)
        .ok_or("agent intent must use canonical UTC times within five minutes")?;
    if to <= from || to - from > 300_000 {
        return Err("agent intent must use canonical UTC times within five minutes".into());
    }
    if reversibility == "irreversible" && sig_alg == Some("AUTO_APPROVED") {
        return Err("irreversible agent action requires a human signature".into());
    }
    Ok(from)
}
pub fn self_certifying_did(public_key_b64: &str) -> Result<String, String> {
    let bytes = STANDARD
        .decode(public_key_b64)
        .map_err(|_| "invalid public key base64")?;
    Ok(format!(
        "{SELF_CERTIFYING_DID_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
    ))
}
/// How many per-witness failure reasons are folded into the returned reason string; the rest are
/// elided as "+N more". Folding every reason is what produced the megabyte error above.
const MAX_REPORTED_FAILURES: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequesterAttestation {
    pub method: String,
    pub issuer: String,
    pub subject: String,
}

/// The approval policy in force, frozen at challenge creation and SIGNED into the intent payload.
///
/// Without it in the signed bytes, a 3-of-3 hardware-pinned receipt is byte-for-byte identical to a
/// 1-of-1 one, so a relying party still has to trust the gateway for the whole policy. Offline
/// checkability differs per field: `required_approvals` and `requester_cannot_approve` are fully
/// verifiable; `require_hardware_key` only partially (an assertion proves WebAuthn, not the
/// authenticator model); `allowed_aaguids` not at all (the AAGUID is registration data) — but a
/// non-empty allowlist is refused exactly like `require_hardware_key` for bare-key and offline witnesses.
/// `signer_class` is partially checkable: a WEBAUTHN witness's UV flag corroborates a human
/// ceremony, an ES256 witness carries no class evidence — but the verifier's own rule is absolute:
/// refuse any value it does not recognize (`"human"` is the only class defined today, DIV §4.3.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequirement {
    pub required_approvals: u32,
    pub require_hardware_key: bool,
    #[serde(default)]
    pub allowed_aaguids: Vec<String>,
    pub requester_cannot_approve: bool,
    #[serde(default)]
    pub signer_class: String,
    /// An explicit `null` deserializes to `Some([""])`, never `None`: see [`null_dids_are_malformed`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "null_dids_are_malformed"
    )]
    pub excluded_signer_dids: Option<Vec<String>>,
    /// DIV §4.3.2 "Enrolled approver devices". `None` is absent ("not required"); `Some(true)`
    /// requires an ES256 witness under one of the caller's `Expected::enrolled_device_keys`. A
    /// PRESENT value other than `true` (`false`, `null`, any non-boolean) deserializes to
    /// `Some(false)`, which every verifier refuses as malformed (see
    /// [`present_value_is_true_or_malformed`]). The builders emit the member only for `Some(true)`,
    /// as the literal `true`, so historical payloads keep their exact bytes; only the ordinary
    /// (`div-intent-verification`) builders accept it, and never with a hardware requirement.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value_is_true_or_malformed"
    )]
    pub require_enrolled_device: Option<bool>,
    /// ADR 032 / DIV §4.3.2 "Post-quantum witnesses", the same shape as `require_enrolled_device`:
    /// `None` is absent; `Some(true)` admits only an `ES256+ML-DSA-65` witness toward the quorum; a
    /// PRESENT value other than `true` reads as `Some(false)` and is refused as malformed (DIV §5 step
    /// 3f). Emitted only as the literal `true`, only by the ordinary builders, never with a hardware
    /// requirement.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value_is_true_or_malformed"
    )]
    pub require_post_quantum: Option<bool>,
}

// Present-but-null is malformed, not absent (DIV §4.3.2: "Malformed optional fields MUST be refused,
// not dropped"). serde reads an explicit `null` into `None` — the absent case — so a receipt the
// TypeScript and Python verifiers refuse would verify here. `deserialize_with` runs only when the key
// is present, so these map a present `null` to a value that is not a DID: the empty string. The
// identity-extension check and the builders then refuse it with the reference's exact reasons. No
// public field changes type, so struct literals and absent fields behave as before.
fn null_did_is_malformed<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Some(
        Option::<String>::deserialize(deserializer)?.unwrap_or_default(),
    ))
}

fn null_dids_are_malformed<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Ok(Some(
        Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_else(|| vec![String::new()]),
    ))
}

// A PRESENT `requireEnrolledDevice` is `true` or malformed (DIV §4.3.2: absent, never `false`).
// Read as a raw `Value` so `null` and a non-boolean are refused with the reference's reason instead of
// failing the whole requirement parse (or, for `null`, reading as absent).
fn present_value_is_true_or_malformed<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    Ok(Some(Value::deserialize(deserializer)? == Value::Bool(true)))
}

impl ApprovalRequirement {
    /// `require_hardware_key`, or a non-empty `allowed_aaguids` model allowlist. A bare key satisfies
    /// neither and neither can be met offline (DIV §4.3.2), so every check treats them alike.
    pub fn requires_hardware_credential(&self) -> bool {
        self.require_hardware_key || !self.allowed_aaguids.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RequesterIdentity {
    pub did: String,
    pub attestation: Option<RequesterAttestation>,
    /// An explicit `null` deserializes to `Some("")`, never `None`: see [`null_did_is_malformed`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "null_did_is_malformed"
    )]
    pub credential_issuer_did: Option<String>,
}

/// One approver's signature over the canonical payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalWitness {
    #[serde(rename = "signerDid", default)]
    pub signer_did: Option<String>,
    #[serde(rename = "signerPublicKey")]
    pub signer_public_key: String,
    pub signature: String,
    #[serde(rename = "sigAlg", default)]
    pub sig_alg: Option<String>,
    #[serde(rename = "authenticatorData", default)]
    pub authenticator_data: Option<String>,
    #[serde(rename = "clientDataJSON", default)]
    pub client_data_json: Option<String>,
}

/// A DIV Proof Envelope: the signed canonical payload plus the signature metadata needed to verify
/// it (extended with the WebAuthn assertion components).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    #[serde(rename = "canonicalPayload")]
    pub canonical_payload: String,
    /// The intended execution target (display/telemetry only; the RP asserts its own via Expected).
    #[serde(default)]
    pub target: Option<String>,
    #[serde(rename = "actionType")]
    pub action_type: Option<String>,
    /// The DIV `display` field.
    #[serde(rename = "actionDescription")]
    pub action_description: String,
    pub params: Value,
    /// EVERY witness signature over `canonical_payload` — one entry per approver. Emitting only the
    /// first approval made an M-of-N receipt indistinguishable from a 1-of-1 one, so the quorum
    /// could not be checked offline at all. Empty/absent for AUTO_APPROVED.
    #[serde(default)]
    pub signatures: Option<Vec<ApprovalWitness>>,
    #[serde(rename = "signerDid")]
    pub signer_did: Option<String>,
    #[serde(rename = "signerPublicKey")]
    pub signer_public_key: Option<String>,
    pub signature: Option<String>,
    #[serde(rename = "sigAlg")]
    pub sig_alg: Option<String>,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: Option<String>,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Option<String>,
    pub requester: Option<RequesterIdentity>,
    #[serde(rename = "verificationCode")]
    pub verification_code: String,
}

/// A DIV §5c hash-only receipt. Display copies are deliberately ignored by verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformReceipt {
    pub canonical_payload: String,
    #[serde(default)]
    pub payload_hash: Option<String>,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub subject: Option<Value>,
    #[serde(default)]
    pub signed_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub signatures: Option<Vec<ApprovalWitness>>,
    #[serde(default)]
    pub signer_did: Option<String>,
    #[serde(default)]
    pub signer_public_key: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub sig_alg: Option<String>,
    #[serde(default)]
    pub authenticator_data: Option<String>,
    #[serde(default, rename = "clientDataJSON")]
    pub client_data_json: Option<String>,
    #[serde(default)]
    pub verification_code: Option<String>,
}

pub struct PlatformReceiptExpectation {
    pub approvers: ApproverTrustAnchor,
    pub payload_hash: String,
    pub rp_id: String,
    pub nonce: String,
    pub subject_external_id: Option<String>,
    /// Independently trusted tenant binding. Required for v2 receipts; supplying it refuses v1.
    pub tenant_id: Option<String>,
}

pub struct AgentAuthorityExpectation {
    pub approvers: ApproverTrustAnchor,
    pub target: String,
    pub agent_did: String,
    /// STRONGLY RECOMMENDED: YOUR sealing policy for agent authority (DIV §5b.3, §5 step 3d). `None`
    /// enforces only the sealers' own stated quorum. See [`RequirementFloor`].
    pub requirement: Option<RequirementFloor>,
    /// Independently trusted tenant binding. Required for v2 receipts; supplying it refuses v1.
    pub tenant_id: Option<String>,
}

/// The MINIMUM approval requirement the relying party's own policy demands (DIV §5 step 3d).
///
/// The signed requirement is authored by whoever composed the bytes the approvers signed — the
/// issuer, or any one approver composing their own payload — so its signature protects it against
/// third parties but NOT against the signers the quorum constrains. Without a floor a verifier proves
/// only the signers' OWN stated quorum: an approver who is also the requester can sign
/// `{requiredApprovals: 1, requesterCannotApprove: false}` alone and it verifies.
///
/// Only strictly weaker signed values are refused; an equal or stricter one passes and the SIGNED
/// value is then enforced. `allowed_aaguids` is not floored — express that as `require_hardware_key`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequirementFloor {
    /// Integer ≥ 1. The signed `requiredApprovals` must be at least this.
    pub required_approvals: u32,
    /// When true, the signed requirement must also forbid the requester approving.
    #[serde(default)]
    pub requester_cannot_approve: bool,
    /// When true, the signed requirement must also demand a hardware key.
    #[serde(default)]
    pub require_hardware_key: bool,
    /// When true, the signed requirement must also demand an enrolled approver device (DIV §4.3.2).
    #[serde(default)]
    pub require_enrolled_device: bool,
    /// When true, the signed requirement must also demand a post-quantum witness (ADR 032).
    #[serde(default)]
    pub require_post_quantum: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_signer_dids: Option<Vec<String>>,
}

/// The reason stem every port uses for a signed requirement below the caller's floor.
pub const WEAKER_REQUIREMENT_REASON: &str =
    "signed requirement is weaker than the relying party's policy";

/// DIV §5 step 3d. `None` is "no floor supplied" (legacy behaviour). A malformed floor fails CLOSED
/// rather than silently meaning "no floor".
fn check_requirement_floor(
    signed: &ApprovalRequirement,
    floor: Option<&RequirementFloor>,
) -> Result<(), String> {
    let Some(floor) = floor else { return Ok(()) };
    // A malformed floor fails closed, as in the reference (`validSignerExclusions`); a repeated DID
    // is accepted, because the floor is a set the signed exclusions must cover.
    if floor.required_approvals < 1
        || floor
            .excluded_signer_dids
            .as_ref()
            .is_some_and(|dids| dids.iter().any(|did| !valid_optional_did(did)))
    {
        return Err(
            "expected.requirement is malformed: requiredApprovals must be an integer of at least 1 and the flags booleans"
                .to_string(),
        );
    }
    // Coverage of the floor's exclusions first, then the quorum and flags — the reference's order.
    if let Some(required) = &floor.excluded_signer_dids {
        let covered = signed
            .excluded_signer_dids
            .as_ref()
            .is_some_and(|signed_excluded| {
                signed_excluded.iter().all(|did| valid_optional_did(did))
                    && required.iter().all(|did| signed_excluded.contains(did))
            });
        if !covered {
            return Err(format!(
                "{WEAKER_REQUIREMENT_REASON}: it omits a required signer exclusion"
            ));
        }
    }
    if signed.required_approvals < floor.required_approvals {
        return Err(format!(
            "{WEAKER_REQUIREMENT_REASON}: it requires {} approval(s), the policy {} (DIV §5 step 3d)",
            signed.required_approvals, floor.required_approvals
        ));
    }
    if floor.requester_cannot_approve && !signed.requester_cannot_approve {
        return Err(format!(
            "{WEAKER_REQUIREMENT_REASON}: it does not forbid the requester approving (DIV §5 step 3d)"
        ));
    }
    if floor.require_hardware_key && !signed.require_hardware_key {
        return Err(format!(
            "{WEAKER_REQUIREMENT_REASON}: it does not require a hardware key (DIV §5 step 3d)"
        ));
    }
    if floor.require_enrolled_device && signed.require_enrolled_device != Some(true) {
        return Err(format!(
            "{WEAKER_REQUIREMENT_REASON}: it does not require an enrolled approver device (DIV §5 step 3d)"
        ));
    }
    if floor.require_post_quantum && signed.require_post_quantum != Some(true) {
        return Err(format!(
            "{WEAKER_REQUIREMENT_REASON}: it does not require a post-quantum witness (DIV §5 step 3d)"
        ));
    }
    Ok(())
}

/// ADR 032 / DIV §5 step 3f reasons. Identical text in every port (pinned by
/// verifier-parity-vectors.json).
pub const POST_QUANTUM_MALFORMED_REASON: &str =
    "requirement.requirePostQuantum must be omitted or true (DIV §4.3.2)";
pub const POST_QUANTUM_ORDINARY_ONLY_REASON: &str =
    "requirePostQuantum is defined only for ordinary approval intents (DIV §4.3.2)";
pub const POST_QUANTUM_WITH_HARDWARE_REASON: &str =
    "requirePostQuantum cannot be combined with requireHardwareKey or allowedAaguids (DIV §4.3.2)";

/// DIV §5 step 3f (ADR 032), the `requirePostQuantum` twin of [`check_enrolled_device_structure`]:
/// absent, or exactly `true` on an ordinary intent with no WebAuthn hardware requirement. Checked in
/// this order — value, payload kind, hardware combination — after step 3e and before step 3d.
fn check_post_quantum_structure(
    requirement: &ApprovalRequirement,
    ordinary: bool,
) -> Result<(), String> {
    match requirement.require_post_quantum {
        None => Ok(()),
        Some(false) => Err(POST_QUANTUM_MALFORMED_REASON.into()),
        Some(true) if !ordinary => Err(POST_QUANTUM_ORDINARY_ONLY_REASON.into()),
        Some(true) if requirement.requires_hardware_credential() => {
            Err(POST_QUANTUM_WITH_HARDWARE_REASON.into())
        }
        Some(true) => Ok(()),
    }
}

/// DIV §5 steps 3e then 3f: the enrolled-device and post-quantum structural checks, in that order.
fn check_signed_flag_structure(
    requirement: &ApprovalRequirement,
    ordinary: bool,
) -> Result<(), String> {
    check_enrolled_device_structure(requirement, ordinary)?;
    check_post_quantum_structure(requirement, ordinary)
}

/// DIV §5 step 3e reasons. Identical text in every port (pinned by verifier-parity-vectors.json).
pub const ENROLLED_DEVICE_MALFORMED_REASON: &str =
    "requirement.requireEnrolledDevice must be omitted or true (DIV §4.3.2)";
pub const ENROLLED_DEVICE_ORDINARY_ONLY_REASON: &str =
    "requireEnrolledDevice is defined only for ordinary approval intents (DIV §4.3.2)";
pub const ENROLLED_DEVICE_WITH_HARDWARE_REASON: &str =
    "requireEnrolledDevice cannot be combined with requireHardwareKey or allowedAaguids (DIV §4.3.2)";
pub const ENROLLED_DEVICE_KEYS_REQUIRED_REASON: &str =
    "the signed policy requires an enrolled approver device; supply expected.enrolled_device_keys from your own enrollment records (DIV §4.3.2)";
pub const ENROLLED_DEVICE_KEYS_MALFORMED_REASON: &str =
    "expected.enrolled_device_keys must be an array of base64 public keys";

/// DIV §5 step 3e, structural half: the field is absent, or exactly `true` on an ordinary intent
/// with no hardware requirement. `ordinary` is whether the payload type is
/// `div-intent-verification`. Read from the parsed signed requirement, so a present `false` or
/// `null` (both `Some(false)` here) is refused rather than dropped.
fn check_enrolled_device_structure(
    requirement: &ApprovalRequirement,
    ordinary: bool,
) -> Result<(), String> {
    match requirement.require_enrolled_device {
        None => Ok(()),
        Some(false) => Err(ENROLLED_DEVICE_MALFORMED_REASON.into()),
        Some(true) if !ordinary => Err(ENROLLED_DEVICE_ORDINARY_ONLY_REASON.into()),
        Some(true) if requirement.requires_hardware_credential() => {
            Err(ENROLLED_DEVICE_WITH_HARDWARE_REASON.into())
        }
        Some(true) => Ok(()),
    }
}

/// DIV §5 step 3e, list half: the caller's enrolled device keys as key fingerprints (so SPKI and COSE
/// spellings of one key match, like the one-key-one-person rule), or the refusal. Consulted only
/// under a signed `requireEnrolledDevice`; a malformed list is refused even then, never read as "no
/// list". The reference's order: absent, then malformed entries, then empty.
fn enrolled_device_fingerprints(
    expected: &Expected,
) -> Result<std::collections::HashSet<Vec<u8>>, String> {
    let Some(keys) = &expected.enrolled_device_keys else {
        return Err(ENROLLED_DEVICE_KEYS_REQUIRED_REASON.into());
    };
    if keys.iter().any(String::is_empty) {
        return Err(ENROLLED_DEVICE_KEYS_MALFORMED_REASON.into());
    }
    if keys.is_empty() {
        return Err(ENROLLED_DEVICE_KEYS_REQUIRED_REASON.into());
    }
    Ok(keys.iter().map(|key| enrolled_key_identity(key)).collect())
}

/// Exact key identity for the enrolled-device list (DIV §4.3.2, ADR 032). Unlike
/// [`signing_key_identity`] it does NOT alias a dual key with its P-256 component: an enrolled dual
/// key matches only a witness verified under that dual key, and an enrolled P-256 key only a witness
/// verified under P-256.
fn enrolled_key_identity(key: &str) -> Vec<u8> {
    dual::dual_key_exact_identity(key).unwrap_or_else(|| signing_key_identity(key))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedAgentAuthority {
    pub tenant_id: Option<String>,
    pub agent_did: String,
    pub target: String,
    pub action_patterns: Vec<String>,
    pub parent_receipt_hash: Option<String>,
    pub nonce: String,
    pub signers: Vec<String>,
    pub sealed_at: String,
    pub expires_at: String,
}

/// The caller's resolver for [`ApproverTrustAnchor::Dids`]: one key per DID, `None` for an unknown DID.
pub type DidResolver = Box<dyn Fn(&str) -> Option<String>>;

/// The caller's resolver for [`ApproverTrustAnchor::DidsMultiKey`]: every key bound to one DID.
pub type DidMultiKeyResolver = Box<dyn Fn(&str) -> Vec<String>>;

/// The approver keys the relying party trusts, resolved from its OWN key-management policy.
///
/// This is the single most important verification input. Without it, verification would use the
/// public key carried INSIDE the receipt, which proves only that the receipt is internally
/// consistent — per the DIV threat model anyone able to hand you a receipt (including the untrusted
/// agent) could have minted that keypair. DIV §3 Invariant 3 / §5 step 3 require the Approver key to
/// come from deployment policy; this type is that step.
pub enum ApproverTrustAnchor {
    /// A direct allowlist of base64 SPKI (ES256) or COSE (WebAuthn) keys.
    PublicKeys(Vec<String>),
    /// A DID allowlist plus the caller's own resolver. Return None for an unknown DID.
    Dids {
        dids: Vec<String>,
        resolve: DidResolver,
    },
    /// A DID allowlist whose resolver returns EVERY key bound to one DID.
    ///
    /// An approver commonly holds a software key plus one or more registered authenticators, and any
    /// of them is legitimately theirs. Returning them all keeps the identity intact instead of forcing
    /// callers into `PublicKeys` mode and losing the DID binding — which would make quorum count
    /// credentials instead of people, so one approver with three keys could satisfy a 3-of-N. Every key
    /// returned here counts as that ONE approver, and a delegation (DIV §5a.6) needs this mode because
    /// it names identities.
    DidsMultiKey {
        dids: Vec<String>,
        resolve: DidMultiKeyResolver,
    },
}

/// What the relying party asserts. `target`, `nonce` and `approvers` come from the RP's own state —
/// never read from the receipt (DIV Target Isolation + replay binding + Invariant 3).
pub struct Expected {
    pub target: String,
    pub nonce: String,
    pub action_type: String,
    pub params: Value,
    /// Optional independently asserted requester identity. When present it must match the signed
    /// receipt requester; delegated-agent verification requires it.
    pub requester_did: Option<String>,
    /// REQUIRED. There is deliberately no default: a receipt must not vouch for its own signer.
    pub approvers: ApproverTrustAnchor,
    /// STRONGLY RECOMMENDED: the minimum requirement YOUR approval rule demands (see
    /// [`RequirementFloor`]). `None` keeps the legacy behaviour, which enforces only the quorum the
    /// signers themselves stated. Under a delegation pass the ORDINARY rule — the delegated quorum must
    /// already be at least as strict (DIV §5a.5). [`verify_delegation`] applies it to the sealing
    /// requirement.
    pub requirement: Option<RequirementFloor>,
    /// Independently trusted tenant binding. Required for v2 receipts; supplying it refuses v1.
    pub tenant_id: Option<String>,
    /// The enrolled approver device keys YOU trust (base64 SPKI or COSE), from your own enrollment
    /// records — e.g. a console trust-anchor export's `enrolledDeviceKeys`. Consulted only when the
    /// signed requirement sets `requireEnrolledDevice`: then a witness counts only if it is ES256 and
    /// verified under one of these keys, and verification is refused without the list (DIV §4.3.2).
    /// Each key must ALSO be a trusted approver key for its signer in `approvers`; this list narrows,
    /// it never adds trust. `None` otherwise.
    pub enrolled_device_keys: Option<Vec<String>>,
}

impl ApproverTrustAnchor {
    /// Keys we will accept this witness under, each tagged with the identity it represents so a
    /// quorum counts distinct APPROVERS. In `PublicKeys` mode the identity is the key itself: the
    /// receipt's `signerDid` is unverified there, and counting it would let one approver claim to be
    /// three. We deliberately do NOT compare the presented key to the trusted one — a mismatched key
    /// simply fails to verify, and byte-equality is wrong for COSE, which has many valid encodings
    /// of one P-256 key.
    fn candidates(
        &self,
        signer_did: &str,
        presented_key: &str,
    ) -> Result<Vec<(String, String)>, String> {
        self.candidates_restricted(signer_did, presented_key, None)
    }

    /// `candidates` plus an optional narrowing to the identities a delegation names (DIV §5a.6 step
    /// 3). Applied ON TOP of the trust anchor, never instead of it: a delegation says WHO may approve,
    /// and the anchor still says which key is actually theirs.
    fn candidates_restricted(
        &self,
        signer_did: &str,
        presented_key: &str,
        restrict_to: Option<&[String]>,
    ) -> Result<Vec<(String, String)>, String> {
        // A delegation names identities, and in `PublicKeys` mode `signerDid` is an unverified string —
        // enforcing `delegatedTo` against it would be security theatre. Refuse rather than pretend.
        // The order of checks and their texts follow the reference's `candidateKeys`.
        let shown = if signer_did.is_empty() {
            "(unknown)"
        } else {
            signer_did
        };
        let keys: Vec<String> = match self {
            ApproverTrustAnchor::PublicKeys(keys) => {
                if restrict_to.is_some() {
                    return Err("a delegation names approver identities, so it requires a DID-mode trust anchor (ApproverTrustAnchor::DidsMultiKey { dids, resolve }); in ApproverTrustAnchor::PublicKeys mode signerDid is unverified and delegatedTo cannot be enforced".to_string());
                }
                if keys.is_empty() {
                    return Err("trusted approver allowlist is empty".to_string());
                }
                return Ok(keys.iter().map(|k| (k.clone(), k.clone())).collect());
            }
            ApproverTrustAnchor::Dids { dids, resolve } => {
                if signer_did.is_empty() || !dids.iter().any(|d| d == signer_did) {
                    return Err(format!("signer {shown} is not an authorized approver"));
                }
                resolve(signer_did).into_iter().collect()
            }
            ApproverTrustAnchor::DidsMultiKey { dids, resolve } => {
                if signer_did.is_empty() || !dids.iter().any(|d| d == signer_did) {
                    return Err(format!("signer {shown} is not an authorized approver"));
                }
                resolve(signer_did)
            }
        };
        if let Some(named) = restrict_to {
            if !named.iter().any(|d| d == signer_did) {
                return Err(format!(
                    "signer {signer_did} is not named in the delegation"
                ));
            }
        }
        // All keys for one DID share that DID as their identity, so quorum still counts one.
        let keys: Vec<(String, String)> = keys
            .into_iter()
            .filter(|k| !k.is_empty())
            .map(|k| (k, signer_did.to_string()))
            .collect();
        if !keys.is_empty() {
            return Ok(keys);
        }
        // Self-certifying fallback: the DID itself commits to the enrolled key.
        if signer_did.starts_with(SELF_CERTIFYING_DID_PREFIX) {
            if presented_key.is_empty() {
                return Err(format!(
                    "witness carries no public key to validate against self-certifying {signer_did}"
                ));
            }
            if self_certifying_did(presented_key).ok().as_deref() != Some(signer_did) {
                return Err("witness public key does not hash to the pinned self-certifying DID (did:intyga:key), and the trust anchor names no keys for it".to_string());
            }
            return Ok(vec![(presented_key.into(), signer_did.into())]);
        }
        Err(format!("no trusted key could be resolved for {signer_did}"))
    }
}

/// Relying-party context required to verify certain receipts. The WebAuthn expectations are
/// mandatory for a WEBAUTHN receipt: without a pinned origin and RP ID, an assertion harvested
/// at any relying party would verify.
#[derive(Clone, Default)]
pub struct VerifyOptions {
    /// Opt in to attesting policy AUTO_APPROVED receipts, which carry no human signature.
    /// Off by default: such receipts fail closed.
    pub allow_auto_approved: bool,
    /// Accept an assertion produced inside a cross-origin frame. Defaults to false (refuse).
    pub allow_cross_origin: Option<bool>,
    /// Exact origin the assertion must carry, e.g. "https://app.example.com".
    pub expected_origin: Option<String>,
    /// RP ID the authenticatorData must hash to, e.g. "app.example.com".
    pub expected_rp_id: Option<String>,
    /// Demand the User-Verified flag (biometric/PIN). Defaults to true when None.
    pub require_user_verification: Option<bool>,
    /// Opt out of the fail-closed expiry check (DIV §5.8) for post-hoc audit re-verification.
    pub allow_expired: bool,
    /// Wall-clock instant (unix seconds) to evaluate expiry against. None = system time now.
    pub as_of_unix_secs: Option<i64>,
    /// Clock-skew tolerance in seconds. None = DEFAULT_CLOCK_SKEW_SECONDS.
    pub clock_skew_seconds: Option<i64>,
    /// Opt in to accepting an OFFLINE APPROVAL (DIV §5a.3). Off by default, exactly like
    /// `allow_auto_approved`: set it at the SPECIFIC call permitted to run under one, never globally.
    /// A process-wide default would make every gated action accept an out-of-band approval.
    ///
    /// It weakens nothing else: the quorum, four-eyes and target binding signed into the payload are
    /// still enforced, the window is capped at [`MAX_OFFLINE_WINDOW_MINUTES`], and a proof whose signed
    /// policy demands a hardware key is REFUSED because that cannot be satisfied offline.
    pub allow_offline: bool,
    /// A delegation ALREADY verified by [`verify_delegation`], substituting the eligible approver set
    /// and the quorum for this one verification (DIV §5a.6). Only meaningful with `allow_offline`.
    pub delegation: Option<VerifiedDelegation>,
    /// Independently trusted root-to-leaf chain for an agent intent that names `delegatedBy`.
    pub agent_authority_chain: Option<Arc<Vec<AgentAuthorityChainLink>>>,
}

/// One authority receipt plus the caller-owned scope and approver anchor used to verify it.
pub struct AgentAuthorityChainLink {
    pub receipt: ApprovalReceipt,
    pub expected: AgentAuthorityExpectation,
}

/// The independently asserted action whose authority chain is being checked.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentDelegatedAction {
    pub tenant_id: Option<String>,
    pub target: String,
    pub action_type: String,
    pub agent_did: String,
    pub delegated_by: String,
}

/// A delegation whose own signature, quorum and window have been checked by [`verify_delegation`].
/// It is an INPUT to a later approval check, never a substitute for one.
#[derive(Debug, Clone, Default)]
pub struct VerifiedDelegation {
    /// Tenant bound by the verified seal (None only for legacy v1).
    pub tenant_id: Option<String>,
    /// Requester DID frozen by the signed seal and required on any offline approval using it.
    pub requester_did: String,
    /// Identities permitted to approve at incident time, deduplicated.
    pub delegated_to: Vec<String>,
    /// How many distinct members of `delegated_to` must sign. Same width as
    /// `ApprovalRequirement::required_approvals`, which it is compared against.
    pub delegated_quorum: u32,
    /// The single action this delegation covers. All three must equal what is being executed.
    pub target: String,
    pub action_type: String,
    pub params: Value,
    /// The delegation's OWN nonce — for the audit trail, never for authorization.
    pub nonce: String,
    pub signers: Vec<String>,
    pub expires_at: String,
}

/// The portability bound the golden vectors pin: integers are exact below 1e16, and outside it
/// every implementation switches to exponent notation at a different threshold.
const PORTABLE_LIMIT: u64 = 10_000_000_000_000_000; // 1e16

/// Recursively stringify JSON values with UTF-16 sorted keys to match JS/Python byte-for-byte.
///
/// Returns `Err` for any number that cannot be canonicalized IDENTICALLY in every language this
/// contract spans (`isPortableNumber` in @intyga/mcp-schemas, `NonCanonicalValue` in @intyga/verify):
/// negative zero (serde_json prints "-0.0" where JS prints "0"), any nonzero |x| >= 1e16, and any
/// nonzero non-integer |x| < 1e-4 (Python and V8 switch to exponent notation at different
/// thresholds). Refusing here rather than emitting keeps this port from signing bytes the other
/// verifiers can never re-derive — a failure that would read as tampering, not as drift.
///
/// NaN/Infinity need no guard: serde_json's `Number` cannot hold them (`Number::from_f64` refuses
/// non-finite values, and `json!` maps them to `null`).
pub fn stable_stringify(value: &Value) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => {
            // serde_json's Display is NOT the ES6 Number::toString RFC 8785 §3.2.2.3 mandates: it
            // prints a decimal point for whole-valued floats, where JS emits none.
            //
            // Normalising only zero was not enough, and the reasoning that it was ("producers refuse
            // to sign numbers outside the portable range") does not apply: isPortableNumber ACCEPTS
            // any integer under 1e16, and JS cannot tell 3 from 3.0, so the signed bytes always say
            // "3". A relying party building expected params from its own runtime — json!({"amount":
            // 100.0}), or any struct with an f64 field — emitted "100.0" here and got a false
            // "params do not match" on a perfectly valid receipt. Tests missed it because values
            // parsed from JSON *text* stay integer-typed in serde_json.
            //
            // The integer branches enforce PORTABLE_LIMIT too: serde_json would print an i64 1e16
            // exactly, but the TS reference REFUSES to sign it, so emitting it here would produce
            // bytes no TS relying party can ever re-derive.
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() >= PORTABLE_LIMIT {
                    return Err(format!("{i} is outside the portable range (|x| < 1e16)"));
                }
                return Ok(i.to_string());
            }
            if let Some(u) = n.as_u64() {
                if u >= PORTABLE_LIMIT {
                    return Err(format!("{u} is outside the portable range (|x| < 1e16)"));
                }
                return Ok(u.to_string());
            }
            if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    // Previously folded silently to "0". Refused now: the TS producer refuses to
                    // sign -0, so a Rust RP accepting it would diverge on the very value whose
                    // serialization ("-0.0" here, "0" in JS) motivated the portability rule.
                    if f.is_sign_negative() {
                        return Err("-0 does not serialize portably across verifiers".to_string());
                    }
                    return Ok("0".to_string());
                }
                if f.abs() >= 1e16 {
                    return Err(format!("{f} is outside the portable range (|x| < 1e16)"));
                }
                // Integers are exact below 1e16 (bound enforced just above); whole-valued floats
                // print without the decimal point JS omits.
                if f.fract() == 0.0 {
                    return Ok(format!("{}", f as i64));
                }
                if f.abs() < 1e-4 {
                    return Err(format!(
                        "{f} is outside the portable float range (1e-4 ≤ |x| < 1e16)"
                    ));
                }
            }
            Ok(n.to_string())
        }
        Value::String(s) => Ok(serde_json::to_string(s).unwrap_or_else(|_| "null".to_string())),
        Value::Array(arr) => {
            let mut elems: Vec<String> = Vec::with_capacity(arr.len());
            for v in arr {
                elems.push(stable_stringify(v)?);
            }
            Ok(format!("[{}]", elems.join(",")))
        }
        Value::Object(obj) => {
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort_by(|a, b| {
                let u1: Vec<u16> = a.encode_utf16().collect();
                let u2: Vec<u16> = b.encode_utf16().collect();
                u1.cmp(&u2)
            });
            let mut parts: Vec<String> = Vec::with_capacity(keys.len());
            for k in keys {
                let k_str = serde_json::to_string(k).unwrap();
                let v_str = stable_stringify(&obj[k])?;
                parts.push(format!("{}:{}", k_str, v_str));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// Build a byte-identical DIV Intent Payload (docs/DIV.md v1) matching TypeScript, Go and Python.
/// Builds the full object and serializes it via [`stable_stringify`] (strict RFC 8785 JCS — every
/// key sorted). Do NOT hand-template key order; the sort is the contract.
///
/// `Err` means the params contain a non-portable number (see [`stable_stringify`]) — the payload
/// could never verify in the other language ports, so it is refused rather than built.
#[allow(clippy::too_many_arguments)]
fn canonical_intent_payload_value(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    expires_at: &str,
) -> Value {
    let (req, rq) = canonical_common(requester, requirement);
    serde_json::json!({
        "v": DIV_VERSION,
        "type": DIV_INTENT_TYPE,
        "target": target,
        "actionType": action_type,
        "display": display,
        "params": params,
        // DIV §4.3.4. Reserved and REQUIRED in the bytes; `null` states that no external-evidence
        // condition applied, exactly as `requester.attestation`'s null does.
        "evidence": Value::Null,
        "requester": req,
        "requirement": rq,
        "nonce": nonce,
        "expiresAt": expires_at,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_intent_payload(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    expires_at: &str,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, true)?;
    stable_stringify(&canonical_intent_payload_value(
        target,
        action_type,
        display,
        params,
        requester,
        requirement,
        nonce,
        expires_at,
    ))
}

/// Serialize a newly built canonical payload as v1 or tenant-bound v2. The builder passes the
/// structured value here exactly once: converting canonical text back through `from_str` can
/// round a fractional number before v2 is serialized, producing different signed bytes by version.
fn canonical_payload_with_tenant(
    mut value: Value,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    let Some(tenant_id) = tenant_id else {
        return stable_stringify(&value);
    };
    if tenant_id.is_empty() {
        return Err("tenant_id must be a non-empty opaque identifier".into());
    }
    let object = value.as_object_mut().ok_or("invalid canonical payload")?;
    object.insert("v".into(), Value::from(DIV_TENANT_VERSION));
    object.insert("tenantId".into(), Value::String(tenant_id.into()));
    stable_stringify(&value)
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_intent_payload_with_tenant(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    expires_at: &str,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, true)?;
    canonical_payload_with_tenant(
        canonical_intent_payload_value(
            target,
            action_type,
            display,
            params,
            requester,
            requirement,
            nonce,
            expires_at,
        ),
        tenant_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn canonical_agent_intent_payload_value(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    exp: &str,
    context: &Value,
) -> Value {
    let (req, rq) = canonical_common(requester, requirement);
    serde_json::json!({
        "v": DIV_VERSION, "type": DIV_INTENT_TYPE, "target": target,
        "actionType": action_type, "display": display, "params": params,
        "evidence": Value::Null, "requester": req, "requirement": rq,
        "nonce": nonce, "action": context.get("action"), "agent": context.get("agent"),
        "session": context.get("session"), "nbf": context.get("nbf"), "exp": exp,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_agent_intent_payload(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    exp: &str,
    context: &Value,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, true)?;
    stable_stringify(&canonical_agent_intent_payload_value(
        target,
        action_type,
        display,
        params,
        requester,
        requirement,
        nonce,
        exp,
        context,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_agent_intent_payload_with_tenant(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    exp: &str,
    context: &Value,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, true)?;
    canonical_payload_with_tenant(
        canonical_agent_intent_payload_value(
            target,
            action_type,
            display,
            params,
            requester,
            requirement,
            nonce,
            exp,
            context,
        ),
        tenant_id,
    )
}

/// The requester + requirement projection shared by all three canonical builders.
///
/// One definition rather than three copies: these bytes are the contract, and a field added to one
/// builder but not the others is exactly the drift the golden vectors exist to catch.
///
/// Infallible on purpose: it only BUILDS `Value`s (strings, bools, a u32 — none can be
/// non-portable); the fallible serialization happens in the callers' [`stable_stringify`] pass, and
/// every public builder runs [`validate_identity_extensions`] before it.
fn canonical_common(
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
) -> (Value, Value) {
    let attestation = match &requester.attestation {
        None => Value::Null,
        Some(a) => serde_json::json!({
            "method": a.method,
            "issuer": a.issuer,
            "subject": a.subject,
        }),
    };
    // The SET is the policy: sort so two identical allowlists written in different orders sign
    // identically. Clone first — mutating the caller's vector would be a surprising side effect.
    let mut aaguids = requirement.allowed_aaguids.clone();
    // UTF-16 code units, not Rust's native UTF-8 byte order — the same comparator the object
    // keys use. The two differ only for non-BMP characters, which no AAGUID (hex UUID) or DID
    // carries today, but a set sorted one way here and another in the TS reference produces
    // different SIGNED BYTES, caught by nothing until a receipt fails elsewhere. DIV §4.3.3.
    aaguids.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let mut requester_value =
        serde_json::json!({ "did": requester.did, "attestation": attestation });
    if let Some(issuer) = &requester.credential_issuer_did {
        requester_value
            .as_object_mut()
            .unwrap()
            .insert("credentialIssuerDid".into(), Value::String(issuer.clone()));
    }
    let mut requirement_value = serde_json::json!({
        "requiredApprovals": requirement.required_approvals,
        "requireHardwareKey": requirement.require_hardware_key,
        "allowedAaguids": aaguids,
        "requesterCannotApprove": requirement.requester_cannot_approve,
        "signerClass": requirement.signer_class,
    });
    if let Some(excluded) = &requirement.excluded_signer_dids {
        let mut sorted = excluded.clone();
        sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        sorted.dedup();
        requirement_value
            .as_object_mut()
            .unwrap()
            .insert("excludedSignerDids".into(), serde_json::json!(sorted));
    }
    // DIV §4.3.2: only ever the literal `true`; absent otherwise, so one policy has one encoding.
    // The public builders refuse it on every kind but `div-intent-verification`.
    if requirement.require_enrolled_device == Some(true) {
        requirement_value
            .as_object_mut()
            .unwrap()
            .insert("requireEnrolledDevice".into(), Value::Bool(true));
    }
    // ADR 032: likewise only ever the literal `true`, refused by the public builders on every kind but
    // `div-intent-verification` and with a hardware requirement.
    if requirement.require_post_quantum == Some(true) {
        requirement_value
            .as_object_mut()
            .unwrap()
            .insert("requirePostQuantum".into(), Value::Bool(true));
    }
    (requester_value, requirement_value)
}

/// Build a byte-identical OFFLINE APPROVAL payload (DIV §5a.2), pinned by the
/// `offlineIntentPayloads` golden vectors and matching TypeScript, Go and Python.
///
/// Deliberately a separate function rather than a `type` argument on [`canonical_intent_payload`], so
/// the ordinary approval path cannot accidentally emit an offline payload.
///
/// `challenged_at` exists so a verifier can bound the validity WINDOW, not merely the expiry: a
/// payload minted with an over-long `expires_at` is otherwise indistinguishable from a correct one.
#[allow(clippy::too_many_arguments)]
fn canonical_offline_intent_payload_value(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    challenged_at: &str,
    expires_at: &str,
) -> Value {
    let (req, rq) = canonical_common(requester, requirement);
    serde_json::json!({
        "v": DIV_VERSION,
        "type": DIV_OFFLINE_INTENT_TYPE,
        "target": target,
        "actionType": action_type,
        "display": display,
        "params": params,
        // DIV §4.3.4. Reserved and REQUIRED in the bytes; `null` states that no external-evidence
        // condition applied, exactly as `requester.attestation`'s null does.
        "evidence": Value::Null,
        "requester": req,
        "requirement": rq,
        "nonce": nonce,
        "challengedAt": challenged_at,
        "expiresAt": expires_at,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_offline_intent_payload(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    challenged_at: &str,
    expires_at: &str,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    stable_stringify(&canonical_offline_intent_payload_value(
        target,
        action_type,
        display,
        params,
        requester,
        requirement,
        nonce,
        challenged_at,
        expires_at,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_offline_intent_payload_with_tenant(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    challenged_at: &str,
    expires_at: &str,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    canonical_payload_with_tenant(
        canonical_offline_intent_payload_value(
            target,
            action_type,
            display,
            params,
            requester,
            requirement,
            nonce,
            challenged_at,
            expires_at,
        ),
        tenant_id,
    )
}

/// Build a byte-identical DELEGATION payload (DIV §5a.5) — a signed statement about WHO MAY APPROVE,
/// not about what may run.
///
/// `delegated_to` is sorted because it is a SET, exactly as `allowed_aaguids` is. `requirement`
/// describes the quorum that signed this delegation; `delegated_quorum` is how many of `delegated_to`
/// must sign at incident time. Two different quorums, so both are in the signed bytes.
#[allow(clippy::too_many_arguments)]
fn canonical_delegation_payload_value(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    delegated_to: &[String],
    delegated_quorum: i64,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
) -> Value {
    let (req, rq) = canonical_common(requester, requirement);
    let mut delegates = delegated_to.to_vec();
    // UTF-16 code units, not Rust's native UTF-8 byte order — the same comparator the object
    // keys use. The two differ only for non-BMP characters, which no AAGUID (hex UUID) or DID
    // carries today, but a set sorted one way here and another in the TS reference produces
    // different SIGNED BYTES, caught by nothing until a receipt fails elsewhere. DIV §4.3.3.
    delegates.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    serde_json::json!({
        "v": DIV_VERSION,
        "type": DIV_DELEGATION_TYPE,
        "target": target,
        "actionType": action_type,
        "display": display,
        "params": params,
        "requester": req,
        "requirement": rq,
        "delegatedTo": delegates,
        "delegatedQuorum": delegated_quorum,
        "nonce": nonce,
        "sealedAt": sealed_at,
        "expiresAt": expires_at,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_delegation_payload(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    delegated_to: &[String],
    delegated_quorum: i64,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    stable_stringify(&canonical_delegation_payload_value(
        target,
        action_type,
        display,
        params,
        requester,
        requirement,
        delegated_to,
        delegated_quorum,
        nonce,
        sealed_at,
        expires_at,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_delegation_payload_with_tenant(
    target: &str,
    action_type: &str,
    display: &str,
    params: &Value,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    delegated_to: &[String],
    delegated_quorum: i64,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    canonical_payload_with_tenant(
        canonical_delegation_payload_value(
            target,
            action_type,
            display,
            params,
            requester,
            requirement,
            delegated_to,
            delegated_quorum,
            nonce,
            sealed_at,
            expires_at,
        ),
        tenant_id,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_agent_authority_payload(
    target: &str,
    action_patterns: &[String],
    display: &str,
    agent_did: &str,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    canonical_agent_authority_payload_with_parent(
        target,
        action_patterns,
        display,
        agent_did,
        requester,
        requirement,
        nonce,
        sealed_at,
        expires_at,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn canonical_agent_authority_payload_value(
    target: &str,
    action_patterns: &[String],
    display: &str,
    agent_did: &str,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
    parent_receipt_hash: Option<&str>,
) -> Value {
    let (req, rq) = canonical_common(requester, requirement);
    let mut patterns = action_patterns.to_vec();
    patterns.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    serde_json::json!({
        "v": DIV_VERSION, "type": DIV_AGENT_AUTHORITY_TYPE, "target": target,
        "actionPatterns": patterns, "display": display, "agent": { "did": agent_did },
        "parentReceiptHash": parent_receipt_hash,
        "requester": req, "requirement": rq, "nonce": nonce,
        "sealedAt": sealed_at, "expiresAt": expires_at,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_agent_authority_payload_with_parent(
    target: &str,
    action_patterns: &[String],
    display: &str,
    agent_did: &str,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
    parent_receipt_hash: Option<&str>,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    stable_stringify(&canonical_agent_authority_payload_value(
        target,
        action_patterns,
        display,
        agent_did,
        requester,
        requirement,
        nonce,
        sealed_at,
        expires_at,
        parent_receipt_hash,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_agent_authority_payload_with_parent_and_tenant(
    target: &str,
    action_patterns: &[String],
    display: &str,
    agent_did: &str,
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    nonce: &str,
    sealed_at: &str,
    expires_at: &str,
    parent_receipt_hash: Option<&str>,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    validate_identity_extensions(requester, requirement, false)?;
    canonical_payload_with_tenant(
        canonical_agent_authority_payload_value(
            target,
            action_patterns,
            display,
            agent_did,
            requester,
            requirement,
            nonce,
            sealed_at,
            expires_at,
            parent_receipt_hash,
        ),
        tenant_id,
    )
}

fn canonical_platform_intent_payload_value(
    payload_hash: &str,
    rp_id: &str,
    subject_external_id: &str,
    signed_at: &str,
    expires_at: &str,
    nonce: &str,
) -> Value {
    serde_json::json!({
        "v": DIV_VERSION, "type": DIV_PLATFORM_INTENT_TYPE, "hashAlg": "SHA-256",
        "payloadHash": payload_hash, "rpId": rp_id,
        "subject": { "externalId": subject_external_id }, "signedAt": signed_at,
        "expiresAt": expires_at, "nonce": nonce,
    })
}

pub fn canonical_platform_intent_payload(
    payload_hash: &str,
    rp_id: &str,
    subject_external_id: &str,
    signed_at: &str,
    expires_at: &str,
    nonce: &str,
) -> Result<String, String> {
    stable_stringify(&canonical_platform_intent_payload_value(
        payload_hash,
        rp_id,
        subject_external_id,
        signed_at,
        expires_at,
        nonce,
    ))
}

pub fn canonical_platform_intent_payload_with_tenant(
    payload_hash: &str,
    rp_id: &str,
    subject_external_id: &str,
    signed_at: &str,
    expires_at: &str,
    nonce: &str,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    canonical_payload_with_tenant(
        canonical_platform_intent_payload_value(
            payload_hash,
            rp_id,
            subject_external_id,
            signed_at,
            expires_at,
            nonce,
        ),
        tenant_id,
    )
}

/// Read a string field out of the canonical payload JSON, or None.
fn canonical_str_field(canonical: &str, key: &str) -> Option<String> {
    serde_json::from_str::<Value>(canonical)
        .ok()
        .and_then(|v| v.get(key).and_then(|x| x.as_str().map(String::from)))
}

/// Enforce tenant binding from caller-owned state. A receipt's tenant is only compared; it never
/// supplies the expected value. V1 remains valid only for callers that did not assert a tenant.
fn check_tenant_binding(value: &Value, expected: Option<&str>) -> Result<Option<String>, String> {
    // `typeof v === "number" ? v : 0` in the reference: an absent, non-numeric or unparseable
    // version reads as 0 and is reported as "unparseable".
    let version = value.get("v").and_then(Value::as_f64).unwrap_or(0.0);
    if version == DIV_VERSION as f64 {
        if expected.is_some() {
            return Err(
                "legacy DIV v1 payload cannot be verified with an expected tenantId".into(),
            );
        }
        return Ok(None);
    }
    if version != DIV_TENANT_VERSION as f64 {
        let shown = if version == 0.0 {
            "unparseable".to_string()
        } else {
            value
                .get("v")
                .map(js_number_text)
                .unwrap_or_else(|| "unparseable".into())
        };
        return Err(format!("unsupported DIV payload version ({shown})"));
    }
    let expected = expected
        .filter(|tenant| !tenant.is_empty())
        .ok_or("expected.tenant_id is required for tenant-bound DIV v2 payloads")?;
    let signed = value
        .get("tenantId")
        .and_then(Value::as_str)
        .filter(|tenant| !tenant.is_empty())
        .ok_or("tenant-bound DIV v2 payload is missing a non-empty tenantId")?;
    if signed != expected {
        return Err("receipt was signed for a different tenant".into());
    }
    Ok(Some(signed.to_string()))
}

/// JavaScript's `Number.prototype.toFixed(1)` for a finite, non-negative value: the exact decimal
/// value of the double, rounded half UP (Rust's `{:.1}` rounds an exact tie to even instead).
fn js_to_fixed_1(value: f64) -> String {
    if !value.is_finite() || value < 0.0 {
        return format!("{value:.1}");
    }
    let exact = format!("{value:.1100}");
    let (int_part, frac) = exact.split_once('.').unwrap_or((&exact, ""));
    let mut tenth = u128::from(frac.as_bytes().first().map_or(0, |d| d - b'0'));
    let mut int: u128 = int_part.parse().unwrap_or(0);
    if frac.as_bytes().get(1).is_some_and(|d| *d >= b'5') {
        tenth += 1;
        if tenth == 10 {
            tenth = 0;
            int += 1;
        }
    }
    format!("{int}.{tenth}")
}

/// A JSON number as JavaScript's `String(n)` prints it, for integers and ordinary fractions.
fn js_number_text(v: &Value) -> String {
    match v.as_f64() {
        Some(f) if f.fract() == 0.0 && f.abs() < 1e21 => format!("{f:.0}"),
        Some(f) => f.to_string(),
        None => v.to_string(),
    }
}

/// The parsed canonical payload, or `null` when it is not JSON — which the version gate then
/// reports as an unparseable version, as the reference does.
fn payload_probe(canonical: &str) -> Value {
    serde_json::from_str(canonical).unwrap_or(Value::Null)
}

/// Parse a signed RFC 3339 timestamp to a Unix second count (fraction floored), or None.
///
/// One grammar in every port (DIV §6.2): `YYYY-MM-DDTHH:MM:SS[.1-9 digits](Z|±HH:MM)` with an
/// uppercase `T` and `Z`, a date that exists (30 February and a non-leap 29 February are refused),
/// hours 00–23, minutes and seconds 00–59 (no leap second — Go and ECMAScript refuse `:60`), offset
/// hours 00–23 and minutes 00–59. A numeric offset is accepted and normalized to UTC.
///
/// History: this once required a trailing `Z`, refusing `+00:00` that every sibling accepted, and
/// its caller treated None as "skip the window check" — both fixed. It then accepted lowercase
/// separators, a comma fraction, any number of fraction digits, `:60` and day 31 of any month,
/// where the TS/Go/Java/Python ports disagreed with each other; all five now apply this grammar.
pub(crate) fn parse_rfc3339_utc_secs(s: &str) -> Option<i64> {
    parse_rfc3339_utc_ms(s).map(|ms| ms.div_euclid(1000))
}

/// [`parse_rfc3339_utc_secs`] to the millisecond, as the reference's `Date.parse` reads it: the
/// fraction's first three digits, truncated.
pub(crate) fn parse_rfc3339_utc_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let digits = |from: usize, to: usize| -> Option<i64> {
        let part = b.get(from..to)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year = digits(0, 4)?;
    let month = digits(5, 7)?;
    let day = digits(8, 10)?;
    let hour = digits(11, 13)?;
    let min = digits(14, 16)?;
    let sec = digits(17, 19)?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > days_in_month || hour > 23 || min > 59 || sec > 59 {
        return None;
    }

    // An optional fraction of 1–9 digits (floored), then the zone: `Z`, or `±HH:MM` subtracted to
    // reach UTC.
    let mut rest = &b[19..];
    let mut millis: i64 = 0;
    if rest.first() == Some(&b'.') {
        let n = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 || n > 9 {
            return None;
        }
        for i in 0..3 {
            millis = millis * 10
                + rest
                    .get(1 + i)
                    .filter(|_| i < n)
                    .map_or(0, |d| i64::from(d - b'0'));
        }
        rest = &rest[1 + n..];
    }
    let offset_secs: i64 = if rest == b"Z" {
        0
    } else {
        if rest.len() != 6 || (rest[0] != b'+' && rest[0] != b'-') || rest[3] != b':' {
            return None;
        }
        let at = b.len() - 6;
        let off_hour = digits(at + 1, at + 3)?;
        let off_min = digits(at + 4, at + 6)?;
        if off_hour > 23 || off_min > 59 {
            return None;
        }
        let magnitude = off_hour * 3600 + off_min * 60;
        if rest[0] == b'-' {
            -magnitude
        } else {
            magnitude
        }
    };

    // days_from_civil (Howard Hinnant), then seconds. Fractional seconds are floored (ignored).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((days * 86400 + hour * 3600 + min * 60 + sec - offset_secs) * 1000 + millis)
}

fn now_unix_secs() -> i64 {
    // FAIL CLOSED on a broken clock: a pre-epoch SystemTime used to yield 0, which made
    // `now > expiresAt + skew` false and silently PASSED the expiry check. i64::MAX makes every
    // receipt read as expired instead — a refusal the caller can see (and `allow_expired` still
    // works for audit re-verification).
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(i64::MAX)
}

/// Verify an ApprovalReceipt offline (ES256 receipts; WebAuthn receipts fail closed here).
///
/// This is the convenience entry point; use [`verify_approval_receipt_with_options`] to attest
/// WEBAUTHN receipts (which require a pinned origin and RP ID) or policy AUTO_APPROVED receipts.
///
/// On success returns the DISTINCT approver identities whose signatures verified, sorted — the
/// same value the TypeScript, Go, Java and Python verifiers return. Empty for an AUTO_APPROVED
/// receipt, because no human signed it.
pub fn verify_approval_receipt(
    receipt: &ApprovalReceipt,
    expected: &Expected,
) -> Result<Vec<String>, String> {
    verify_approval_receipt_with_options(receipt, expected, &VerifyOptions::default())
}

/// Shared by every verifier port; `expected.nonce` is the one API name in it.
const EXPECTED_NONCE_REQUIRED_REASON: &str =
    "expected.nonce is required — it must be the challenge YOU issued (DIV §5 step 10)";

/// The reference's refusal for a four-eyes or exclusion rule under a key-only anchor.
const KEY_ONLY_FOUR_EYES_REASON: &str = "requesterCannotApprove requires a DID-mode trust anchor; key-only mode cannot authenticate requester identity";

/// The default refusal of an `AUTO_APPROVED` receipt (no human signature to verify).
const AUTO_APPROVED_REFUSED: &str =
    "auto-approved by policy — no human signature to verify (pass VerifyOptions { allow_auto_approved: true, .. } to accept)";

/// Validate `requirement.signerClass` out of the signed bytes (DIV §4.3.2). `"human"` is the only
/// class defined today. FAIL CLOSED both ways: an absent class predates (or dropped) the field, and
/// an unrecognized class must never verify as if it were human-approved — that is the entire point
/// of putting the class in the signed bytes.
fn check_signer_class(requirement: &ApprovalRequirement) -> Result<(), String> {
    if requirement.signer_class.is_empty() {
        return Err("the signed requirement is missing signerClass (DIV §4.3.2)".to_string());
    }
    if requirement.signer_class != "human" {
        return Err(format!(
            "the signed requirement declares signerClass \"{}\", which this verifier does not recognize — refusing rather than treating it as human-approved (DIV §4.3.2)",
            requirement.signer_class
        ));
    }
    Ok(())
}

/// Validate the reserved `evidence` field out of the signed bytes (DIV §4.3.4). REQUIRED to be
/// present and REQUIRED to be `null` in v1; a non-null value is an evidence-conditioned
/// authorization whose semantics this verifier has not been taught, and must never verify as if it
/// were unconditioned.
///
/// Probes the parsed `Value` rather than deserializing into a struct field: serde maps a MISSING
/// field to `None` for an `Option<T>` without even needing `#[serde(default)]`, so a struct cannot
/// express the absent-vs-null distinction this check is made of. `get` returns `None` only when the
/// key is absent, and `Some(Value::Null)` when it is present and null.
fn check_evidence(canonical: &str) -> Result<(), String> {
    let probe: Value = serde_json::from_str(canonical)
        .map_err(|_| "the signed payload is not valid JSON".to_string())?;
    if !probe.is_object() {
        return Err("the signed payload is not a JSON object".to_string());
    }
    match probe.get("evidence") {
        None => Err("the signed payload is missing evidence (DIV §4.3.4)".to_string()),
        Some(Value::Null) => Ok(()),
        Some(_) => Err("the signed payload declares an evidence condition, which this verifier does not support — refusing rather than treating it as unconditioned (DIV §4.3.4)".to_string()),
    }
}

/// Enforce DIV §4.3.2: `requiredApprovals` is an integer ≥ 1.
///
/// Stated as its own refusal rather than clamped, because §5 step 7 rejects unless the counted
/// identities are AT LEAST this number — 0 is satisfied by counting nothing, so an unenforced
/// minimum would attest an envelope carrying no valid witness signature. (Non-integral and negative
/// values never reach here: the field deserializes as `u32`, so they fail the payload parse.)
fn check_quorum_minimum(requirement: &ApprovalRequirement) -> Result<(), String> {
    if requirement.required_approvals < 1 {
        return Err(
            "signed requirement.requiredApprovals must be an integer of at least 1 (DIV §4.3.2)"
                .to_string(),
        );
    }
    Ok(())
}

fn valid_optional_did(value: &str) -> bool {
    value.len() <= 4096
        && value.starts_with("did:")
        && value.len() > 4
        && !value.chars().any(|ch| ch <= '\u{20}' || ch == '\u{7f}')
}

/// The builders refuse malformed identity extensions (DIV §4.3.2) instead of signing them, as the
/// reference does (`NonCanonicalValue`): bytes carrying them would be refused by every verifier.
///
/// `ordinary` is true only for the `div-intent-verification` builders (plain and agent): the one
/// payload kind that may carry `requireEnrolledDevice`. Every other builder passes false, so a caller
/// cannot sign a kind whose verifiers would refuse the field.
fn validate_identity_extensions(
    requester: &RequesterIdentity,
    requirement: &ApprovalRequirement,
    ordinary: bool,
) -> Result<(), String> {
    if requester
        .credential_issuer_did
        .as_deref()
        .is_some_and(|did| !valid_optional_did(did))
    {
        return Err("credentialIssuerDid must be a valid DID".into());
    }
    if requirement
        .excluded_signer_dids
        .as_ref()
        .is_some_and(|excluded| excluded.iter().any(|did| !valid_optional_did(did)))
    {
        return Err("excludedSignerDids must be a DID array".into());
    }
    // `Some(false)` is omitted, as the reference omits `false`; `Some(true)` is refused wherever DIV
    // forbids it.
    if requirement.require_enrolled_device == Some(true) {
        if !ordinary {
            return Err(ENROLLED_DEVICE_ORDINARY_ONLY_REASON.into());
        }
        if requirement.requires_hardware_credential() {
            return Err(ENROLLED_DEVICE_WITH_HARDWARE_REASON.into());
        }
    }
    // ADR 032: the same gate for `requirePostQuantum`, checked after the enrolled-device one as the
    // reference's builder does.
    if requirement.require_post_quantum == Some(true) {
        if !ordinary {
            return Err(POST_QUANTUM_ORDINARY_ONLY_REASON.into());
        }
        if requirement.requires_hardware_credential() {
            return Err(POST_QUANTUM_WITH_HARDWARE_REASON.into());
        }
    }
    Ok(())
}

fn check_excluded_signers(
    requirement: &ApprovalRequirement,
    requester: &RequesterIdentity,
) -> Result<(), String> {
    if requester
        .credential_issuer_did
        .as_deref()
        .is_some_and(|did| !valid_optional_did(did))
    {
        return Err("signed requester.credentialIssuerDid must be a non-empty DID".into());
    }
    if let Some(excluded) = &requirement.excluded_signer_dids {
        // Validity of every entry first, then duplicates: the reference's order and wording.
        if excluded.iter().any(|did| !valid_optional_did(did)) {
            return Err(
                "signed requirement.excludedSignerDids must be an array of valid DIDs".into(),
            );
        }
        let mut seen = std::collections::HashSet::new();
        if excluded.iter().any(|did| !seen.insert(did)) {
            return Err("signed requirement.excludedSignerDids must not contain duplicates".into());
        }
    }
    Ok(())
}

fn signer_is_excluded(
    requirement: &ApprovalRequirement,
    requester: &RequesterIdentity,
    signer: &str,
) -> bool {
    requirement
        .excluded_signer_dids
        .as_ref()
        .is_some_and(|dids| dids.iter().any(|did| did == signer))
        || (requirement.requester_cannot_approve
            && (signer == requester.did
                || requester.credential_issuer_did.as_deref() == Some(signer)))
}

/// The instant and skew tolerance every time-based check shares: expiry (DIV §6.2) and the
/// forward-dating rule of §5a.3 rule 3.
fn evaluation_time(opts: &VerifyOptions) -> (i64, i64) {
    (
        opts.as_of_unix_secs.unwrap_or_else(now_unix_secs),
        opts.clock_skew_seconds
            .unwrap_or(DEFAULT_CLOCK_SKEW_SECONDS),
    )
}

/// [`evaluation_time`] in milliseconds. Signed instants are compared at millisecond precision, as
/// the reference does (`nowMs + skewMs`): truncating a signed `expiresAt`/`sealedAt` to the second
/// before the comparison admitted intervals the other ports refuse (an authority expiring 800 ms
/// before it was sealed, a child outliving its parent by 800 ms).
fn evaluation_time_ms(opts: &VerifyOptions) -> (i64, i64) {
    let (now, skew) = evaluation_time(opts);
    (now * 1000, skew * 1000)
}

/// Verify an ApprovalReceipt offline, with relying-party context.
///
/// Recomputes the canonical payload from the caller's own params, confirms it byte-matches what
/// was signed, and verifies the human's ES256 or WebAuthn signature. A WEBAUTHN receipt requires
/// `opts.expected_origin` and `opts.expected_rp_id`.
pub fn verify_approval_receipt_with_options(
    receipt: &ApprovalReceipt,
    expected: &Expected,
    opts: &VerifyOptions,
) -> Result<Vec<String>, String> {
    verify_approval_receipt_inner(receipt, expected, opts, None)
}

/// Agent-specific entry point requiring RP-retained context rather than trusting the receipt's
/// own agent identity, configuration digest, session head or aggregate.
pub fn verify_agent_approval_receipt(
    receipt: &ApprovalReceipt,
    expected: &Expected,
    context: &Value,
    opts: &VerifyOptions,
) -> Result<Vec<String>, String> {
    verify_approval_receipt_inner(receipt, expected, opts, Some(context))
}

fn verify_approval_receipt_inner(
    receipt: &ApprovalReceipt,
    expected: &Expected,
    opts: &VerifyOptions,
    agent_context: Option<&Value>,
) -> Result<Vec<String>, String> {
    // Version / type / nonce gate.
    let probe = payload_probe(&receipt.canonical_payload);
    let tenant_id = check_tenant_binding(&probe, expected.tenant_id.as_deref())?;
    let payload_type = probe
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // A DELEGATION authorizes nothing (DIV §5a.5). Refused here unconditionally — there is deliberately
    // NO option that would let one through, because a delegation that could authorize its own action
    // would be exactly the pre-signed bearer capability the design exists to avoid.
    if payload_type == DIV_DELEGATION_TYPE {
        return Err("this is a delegation, which authorizes no action on its own — verify it with verify_delegation and pass the result as VerifyOptions { delegation: Some(..), .. }, together with an offline approval signed by the delegated operators".to_string());
    }
    // Same structural rule for an agent authority (DIV §5b) and a platform hash-only intent (DIV
    // §5c): each is refused with its own message, pointing at the verifier that checks it.
    if payload_type == DIV_AGENT_AUTHORITY_TYPE {
        return Err("this is an agent authority, which authorizes no action on its own — verify it with verify_agent_authority; execution still requires an approval receipt".to_string());
    }
    if payload_type == DIV_PLATFORM_INTENT_TYPE {
        return Err(
            "this is a platform hash-only intent (DIV §5c) — verify it with verify_platform_receipt"
                .to_string(),
        );
    }
    // A DEWP execution-evidence statement (DEWP §4.7) is a source's observation AFTER execution, not
    // an approval. Refused with its own reason, like the other non-approval kinds.
    if payload_type == execution::DEWP_EXECUTION_EVIDENCE_TYPE {
        return Err("this is a DEWP execution-evidence statement, which approves nothing — evaluate it with execution::evaluate_execution_evidence over an evidence bundle".to_string());
    }
    let offline = payload_type == DIV_OFFLINE_INTENT_TYPE;
    if !offline && payload_type != DIV_INTENT_TYPE {
        return Err("payload is not a div-intent-verification".to_string());
    }
    if offline && !opts.allow_offline {
        return Err("this is an offline approval; pass VerifyOptions { allow_offline: true, .. } at the specific call site permitted to run under one".to_string());
    }
    // A delegation only ever substitutes the approver set for an OFFLINE proof. Accepting it against an
    // ordinary gateway-mediated receipt would silently replace the quorum the gateway enforced.
    if opts.delegation.is_some() && !offline {
        return Err(
            "a delegation can only substitute the approver set for an offline approval".to_string(),
        );
    }
    // Naming the challenge is the caller's job (DIV §5 steps 10-11): an empty nonce is refused rather
    // than compared, or a payload signed over an empty nonce would satisfy a caller that issued none.
    if expected.nonce.is_empty() {
        return Err(EXPECTED_NONCE_REQUIRED_REASON.to_string());
    }
    let payload_nonce =
        canonical_str_field(&receipt.canonical_payload, "nonce").unwrap_or_default();
    if payload_nonce != expected.nonce {
        return Err("receipt is for a different challenge".to_string());
    }

    // NOTE: the AUTO_APPROVED decision deliberately does NOT live here. Accepting it before the
    // canonical payload has been recomputed would attest a receipt on the strength of a matching
    // nonce alone — see the block after the expiry check below.

    let requester = receipt
        .requester
        .as_ref()
        .ok_or("receipt missing requester")?;
    if opts
        .delegation
        .as_ref()
        .is_some_and(|d| requester.did != d.requester_did)
    {
        return Err(
            "offline approval was requested by a different principal than the delegation".into(),
        );
    }

    let agent_intent = probe.get("agent").is_some();
    if agent_intent && agent_context.is_none() {
        return Err("agent receipt requires independently asserted PEP context".into());
    }
    if !agent_intent && agent_context.is_some() {
        return Err("agent context was expected but is absent from the signed payload".into());
    }
    let expires_at = canonical_str_field(
        &receipt.canonical_payload,
        if agent_intent { "exp" } else { "expiresAt" },
    )
    .filter(|s| !s.is_empty())
    .ok_or("receipt missing expiration")?;
    if agent_intent {
        // The irreversible/AUTO_APPROVED rule is applied below, after the nbf check, as a refusal
        // of its own — the reference's order and text.
        let from_ms =
            validate_agent_context(agent_context.expect("checked above"), &expires_at, None)
                .map_err(|problem| {
                    format!("invalid independently asserted agent context: {problem}")
                })?;
        let (now, skew) = evaluation_time(opts);
        if from_ms > (now + skew) * 1000 {
            return Err("agent approval is not valid yet".into());
        }
        let irreversible = agent_context
            .and_then(|c| c.get("action"))
            .and_then(|a| a.get("reversibility"))
            .and_then(Value::as_str)
            == Some("irreversible");
        if irreversible && receipt.sig_alg.as_deref() == Some("AUTO_APPROVED") {
            return Err("irreversible agent action requires a human signature".into());
        }
        if let Some(delegated_by) = agent_context
            .and_then(|c| c.get("agent"))
            .and_then(|a| a.get("delegatedBy"))
            .and_then(Value::as_str)
        {
            let chain = opts
                .agent_authority_chain
                .as_deref()
                .ok_or("delegated agent receipt requires a trusted root-to-leaf authority chain")?;
            if chain.is_empty() {
                return Err(
                    "delegated agent receipt requires a trusted root-to-leaf authority chain"
                        .into(),
                );
            }
            let requester_did = expected
                .requester_did
                .as_deref()
                .filter(|did| !did.is_empty())
                .ok_or(
                    "delegated agent receipt requires an independently asserted requester DID",
                )?;
            verify_agent_delegation_chain(
                chain,
                &AgentDelegatedAction {
                    tenant_id: tenant_id.clone(),
                    target: expected.target.clone(),
                    action_type: expected.action_type.clone(),
                    agent_did: requester_did.to_string(),
                    delegated_by: delegated_by.to_string(),
                },
                opts,
            )?;
        }
    }
    // FAIL CLOSED on a missing target: defaulting to the receipt's own would have it vouch for its
    // own scope (DIV Target Isolation).
    if expected.target.is_empty() {
        return Err("expected.target is required — it must be YOUR target identifier, asserted independently of the receipt (DIV Target Isolation)".into());
    }

    // The requirement is part of the SIGNED bytes, so a third party cannot alter it: a forged value
    // changes the string and fails the byte comparison below. It does NOT bind the signers themselves
    // — they authored it — which is why step 3d compares it against `expected.requirement`.
    let requirement: ApprovalRequirement =
        serde_json::from_str::<Value>(&receipt.canonical_payload)
            .ok()
            .and_then(|v| v.get("requirement").cloned())
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or("receipt payload is missing the signed approval requirement")?;
    check_quorum_minimum(&requirement)?;
    // Identity extensions before the signer class (DIV §4.3.2), in the reference's order.
    check_excluded_signers(&requirement, requester)?;
    check_signer_class(&requirement)?;
    // DIV §5 steps 3e/3f, structural half: an offline intent cannot carry requireEnrolledDevice or
    // requirePostQuantum, and an ordinary one carries each only as `true` without a hardware
    // requirement.
    check_signed_flag_structure(&requirement, !offline)?;
    check_requirement_floor(&requirement, expected.requirement.as_ref())?;
    // DIV §5-step-3c. Before Local Payload Reconstruction, so an unsupported payload shape does not
    // surface as a params mismatch.
    check_evidence(&receipt.canonical_payload)?;

    // Offline proofs carry `challengedAt` so the validity WINDOW can be bounded here, not merely at mint.
    let mut challenged_at = String::new();
    if offline {
        challenged_at = canonical_str_field(&receipt.canonical_payload, "challengedAt")
            .filter(|s| !s.is_empty())
            .ok_or("offline proof is missing challengedAt")?;
        let challenged_ms = parse_rfc3339_utc_ms(&challenged_at)
            .ok_or("challengedAt is not a valid RFC3339 timestamp")?;
        // An unparseable `expiresAt` must be refused HERE rather than skipping the window cap and
        // relying on the expiry check further down — that check is disabled by `allow_expired`, so
        // the `allow_offline + allow_expired` combination (the documented forensic re-verification
        // mode, and the only mode under which an offline proof is examined at all) left the cap
        // unenforced on a proof whose window could not be computed at all.
        //
        // `expiresAt` is inside the signed bytes, but an offline proof is minted by whoever
        // constructs it and the verifier reconstructs the payload from the receipt's OWN expiresAt,
        // so any string round-trips. DIV §5a.3 makes the window the entire revocation story for an
        // offline proof — an offline relying party has no channel to recall one — so an unbounded
        // window turns a 60-minute incident credential into a permanent bearer capability.
        //
        // This port was the worst of the three that had the bug: its parser also rejected a valid
        // `+00:00` offset that the TS and Go ports accept, so a proof they would refuse for its
        // window passed here. See `parse_rfc3339_utc_secs`, now fixed to agree with them.
        let expiry_ms = parse_rfc3339_utc_ms(&expires_at)
            .ok_or("expiresAt is not a valid RFC3339 timestamp")?;
        // To the millisecond, as the reference computes it: a window a fraction of a second over
        // the cap is over it.
        let window_ms = expiry_ms - challenged_ms;
        if window_ms > MAX_OFFLINE_WINDOW_MINUTES * 60_000 {
            return Err(format!(
                "offline window is {} minutes, over the {MAX_OFFLINE_WINDOW_MINUTES}-minute maximum",
                js_to_fixed_1(window_ms as f64 / 60_000.0)
            ));
        }
        if window_ms < 0 {
            return Err("offline proof expires before it was challenged".to_string());
        }
        // The cap above bounds the window's WIDTH; this bounds its POSITION (DIV §5a.3 rule 3).
        // Without it a proof challenged for a date years out, with a compliant 60-minute window,
        // verifies today and keeps verifying until that date — the pre-signed bearer capability
        // §5a.1 rejects. NOT gated on `allow_expired`: that override re-examines a proof that WAS
        // valid and has lapsed, and says nothing about one dated in the future.
        let (now_ms, skew_ms) = evaluation_time_ms(opts);
        if challenged_ms > now_ms + skew_ms {
            return Err("offline proof is challenged in the future (DIV §5a.3)".to_string());
        }
        // A hardware-key policy CANNOT be satisfied offline (DIV §5a.3 step 4). WebAuthn needs a secure
        // context and an RP ID an offline signing surface will not match, so an offline witness is
        // always a bare key. Accepting the proof anyway would silently downgrade the policy the approver
        // attested to, so it is refused instead — fail closed, and say why. A non-empty model allowlist
        // is the same policy class: a bare key has no authenticator model at all.
        if requirement.requires_hardware_credential() {
            return Err("the signed policy requires a hardware-backed WebAuthn credential, which cannot be produced offline — this action cannot be approved out of band (DIV §5a.3)".to_string());
        }
    }

    // A delegation substitutes WHO may approve and HOW MANY, and nothing else (DIV §5a.6). Every
    // agreement check is on the SIGNED bytes of both proofs, so neither can widen the other.
    let mut delegated_to: Option<Vec<String>> = None;
    let mut delegated_quorum: Option<u32> = None;
    if let Some(d) = &opts.delegation {
        if d.tenant_id != tenant_id {
            return Err("delegation and approval belong to different tenants".into());
        }
        let expiry_ms = parse_rfc3339_utc_ms(&d.expires_at)
            .ok_or("delegation expiresAt is not a valid RFC3339 timestamp")?;
        if !opts.allow_expired {
            let (now_ms, skew_ms) = evaluation_time_ms(opts);
            if now_ms > expiry_ms + skew_ms {
                return Err(
                    "delegation has expired (pass VerifyOptions { allow_expired: true, .. } for audit re-verification)"
                        .to_string(),
                );
            }
        }
        if d.target != expected.target {
            return Err("the delegation was issued for a different target".to_string());
        }
        if d.action_type != expected.action_type {
            return Err("the delegation was issued for a different actionType".to_string());
        }
        // A canonicalization failure here is fail-closed but deliberately NOT the tampering-shaped
        // "issued for different params": the params were never compared at all.
        let delegation_params = stable_stringify(&d.params).map_err(|why| {
            format!("params contain a non-portable number and cannot be canonicalized: {why}")
        })?;
        let expected_params = stable_stringify(&expected.params).map_err(|why| {
            format!("params contain a non-portable number and cannot be canonicalized: {why}")
        })?;
        if delegation_params != expected_params {
            return Err("the delegation was issued for different params".to_string());
        }
        // The offline payload's signed quorum must equal the delegated one, so the operators signed the
        // policy their signatures are being counted toward rather than a different one.
        if requirement.required_approvals != d.delegated_quorum {
            return Err(format!(
                "offline proof declares {} required approval(s) but the delegation delegates a quorum of {}",
                requirement.required_approvals, d.delegated_quorum
            ));
        }
        delegated_to = Some(d.delegated_to.clone());
        delegated_quorum = Some(d.delegated_quorum);
    }

    let recomputed = if offline {
        canonical_offline_intent_payload_with_tenant(
            &expected.target,
            &expected.action_type,
            &receipt.action_description,
            &expected.params,
            requester,
            &requirement,
            &payload_nonce,
            &challenged_at,
            &expires_at,
            tenant_id.as_deref(),
        )
    } else if let Some(context) = agent_context {
        canonical_agent_intent_payload_with_tenant(
            &expected.target,
            &expected.action_type,
            &receipt.action_description,
            &expected.params,
            requester,
            &requirement,
            &payload_nonce,
            &expires_at,
            context,
            tenant_id.as_deref(),
        )
    } else {
        canonical_intent_payload_with_tenant(
            &expected.target,
            &expected.action_type,
            &receipt.action_description,
            &expected.params,
            requester,
            &requirement,
            &payload_nonce,
            &expires_at,
            tenant_id.as_deref(),
        )
    }
    // Fail closed, but with a reason DISTINCT from the "do not match" one below: that one is
    // tampering-shaped, while this one means the relying party's own expected params hold a number
    // no port can canonicalize identically — nothing was compared, and there is no attacker to hunt.
    .map_err(|why| {
        format!("params contain a non-portable number and cannot be canonicalized: {why}")
    })?;

    if recomputed != receipt.canonical_payload {
        return Err("target/params/actionType do not match what was approved".to_string());
    }

    // Expiration (DIV §5.8/§6.2). Fail-closed by default; opt out only for audit re-verification.
    if !opts.allow_expired {
        let expiry_ms = parse_rfc3339_utc_ms(&expires_at)
            .ok_or("expiresAt is not a valid RFC3339 timestamp")?;
        let (now_ms, skew_ms) = evaluation_time_ms(opts);
        if now_ms > expiry_ms + skew_ms {
            return Err(
                "proof has expired (pass VerifyOptions { allow_expired: true, .. } for audit re-verification)".to_string(),
            );
        }
    }

    // Optional: assert WHICH workload the approval was granted to — after the byte comparison and
    // expiry, as in the reference.
    if expected
        .requester_did
        .as_deref()
        .is_some_and(|did| requester.did != did)
    {
        return Err("approval was requested by a different principal".into());
    }

    // A policy AUTO_APPROVED receipt carries NO human signature, so there is nothing to verify
    // cryptographically and a relying party must opt in. Opting in waives the SIGNATURE requirement —
    // it does not waive DIV §5 steps 8 and 9. This check therefore sits AFTER the canonical payload
    // comparison and the expiry check, matching the TypeScript reference.
    //
    // It used to sit immediately after the nonce comparison. An agent holding a nonce could then get
    // any trivial action auto-approved under it and present that receipt for a destructive call: the
    // target, actionType and params were never examined, and a years-expired approval passed too.
    if let Some(alg) = &receipt.sig_alg {
        if alg == "AUTO_APPROVED" {
            // An offline approval with no human signature is a contradiction: the entire premise is that
            // humans signed out of band, so `allow_auto_approved` must not rescue it.
            if offline {
                return Err("an offline approval cannot be auto-approved — there is no human signature to verify".to_string());
            }
            if !opts.allow_auto_approved {
                return Err(AUTO_APPROVED_REFUSED.to_string());
            }
            // No human signed, so there are no signers to report — not an empty quorum that passed.
            return Ok(Vec::new());
        }
    }

    if let Some(problem) = witness_problem(receipt, "receipt") {
        return Err(problem);
    }
    let witnesses = witnesses_of(receipt);
    if witnesses.is_empty() {
        return Err("receipt missing signature material".to_string());
    }
    // DoS bound, not a policy limit — see MAX_WITNESSES.
    if witnesses.len() > MAX_WITNESSES {
        return Err(format!(
            "receipt carries {} witnesses, above the {MAX_WITNESSES} this verifier will process",
            witnesses.len()
        ));
    }

    if requirement.required_approvals > 1
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(
            "multi-approver quorum requires a DID-mode trust anchor (DIV §5 step 3b)".into(),
        );
    }
    if requirement.requester_cannot_approve
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(KEY_ONLY_FOUR_EYES_REASON.to_string());
    }
    if requirement
        .excluded_signer_dids
        .as_ref()
        .is_some_and(|dids| !dids.is_empty())
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(KEY_ONLY_FOUR_EYES_REASON.into());
    }
    // DIV §5 step 3e, list half: decided before counting, like the anchor-shape checks above, so a
    // caller missing its enrollment records is told so instead of reading a quorum shortfall.
    let enrolled_devices = if requirement.require_enrolled_device == Some(true) {
        Some(enrolled_device_fingerprints(expected)?)
    } else {
        None
    };

    // Count DISTINCT approvers whose signature verifies under a key we independently trust. Distinct
    // is load-bearing: without it, N copies of one approver's signature satisfy an N-of-M quorum.
    let mut verified: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut counted_keys: std::collections::HashMap<Vec<u8>, String> =
        std::collections::HashMap::new();
    seed_excluded_signing_keys(
        &mut counted_keys,
        &expected.approvers,
        &requirement,
        requester,
    )?;
    let mut failures: Vec<String> = Vec::new();
    for witness in &witnesses {
        let candidates = match expected.approvers.candidates_restricted(
            witness.signer_did.as_deref().unwrap_or(""),
            &witness.signer_public_key,
            delegated_to.as_deref(),
        ) {
            Ok(c) => c,
            Err(reason) => {
                failures.push(reason);
                continue;
            }
        };
        let mut matched: Option<(String, String)> = None;
        let mut last = "signature does not verify against any trusted approver key".to_string();
        for (key, identity) in candidates {
            match verify_witness(witness, &key, receipt, opts) {
                Ok(()) => {
                    matched = Some((identity, key));
                    break;
                }
                Err(why) => last = why,
            }
        }
        let Some((identity, matched_key)) = matched else {
            failures.push(last);
            continue;
        };
        // A hardware-key policy is only partially checkable offline: a bare P-256 key carries no
        // attestation at all, so it can never satisfy the requirement, while a WebAuthn assertion is
        // accepted without proving the authenticator's model.
        if requirement.requires_hardware_credential()
            && witness.sig_alg.as_deref() != Some("WEBAUTHN")
        {
            failures.push(format!(
                "signer {} used a bare key, but the signed policy requires a hardware-backed WebAuthn credential",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        if requirement.require_hardware_key {
            if let Some(why) = webauthn::backup_flags_problem(witness) {
                failures.push(why);
                continue;
            }
        }
        // ADR 032 (DIV §5 step 7 analogue): under requirePostQuantum only a verified dual witness
        // counts. Checked before the enrolled-device rule, as in the reference.
        if requirement.require_post_quantum == Some(true)
            && witness.sig_alg.as_deref() != Some(dual::DUAL_SIG_ALG)
        {
            failures.push(format!(
                "signer {} did not sign with an ES256+ML-DSA-65 witness, but the signed policy requires a post-quantum witness",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        // DIV §5 step 7: under requireEnrolledDevice only an ES256 (or dual) witness under one of the
        // caller's enrolled device keys counts. The key compared is the TRUSTED one it verified under,
        // by exact identity: a dual key and its P-256 component are different enrolled keys.
        if enrolled_devices.as_ref().is_some_and(|devices| {
            witness.sig_alg.as_deref() == Some("WEBAUTHN")
                || !devices.contains(&enrolled_key_identity(&matched_key))
        }) {
            failures.push(format!(
                "signer {} did not sign with an enrolled approver device key, but the signed policy requires one",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        // Four-eyes, verified offline against the requester in the same signed payload.
        if signer_is_excluded(
            &requirement,
            requester,
            witness.signer_did.as_deref().unwrap_or(""),
        ) {
            failures.push(format!(
                "four-eyes: requester {} cannot approve their own action",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        if let Some(why) = shared_key_problem(&mut counted_keys, &matched_key, &identity) {
            failures.push(why);
            continue;
        }
        verified.insert(identity);
    }

    // Under a delegation the quorum is the DELEGATED one. Already checked to equal the offline
    // payload's signed `required_approvals`, so this is the same number by a different route — stated
    // explicitly so the substitution is visible where it takes effect. Both numbers were refused
    // above unless they are at least 1, so no floor is applied here.
    let required = delegated_quorum.unwrap_or(requirement.required_approvals) as usize;
    if verified.len() < required {
        return Err(format!(
            "quorum not met: {} of {} required approver signatures verified{}",
            verified.len(),
            required,
            fold_failures(&failures)
        ));
    }
    // The DEDUPLICATED set, in sorted order — the same contract the other four ports report. A
    // BTreeSet already iterates sorted, matching the delegation and authority paths below.
    Ok(verified.into_iter().collect())
}

fn platform_as_approval(receipt: &PlatformReceipt) -> ApprovalReceipt {
    ApprovalReceipt {
        canonical_payload: receipt.canonical_payload.clone(),
        target: None,
        action_type: None,
        action_description: String::new(),
        params: Value::Null,
        signatures: receipt.signatures.clone(),
        signer_did: receipt.signer_did.clone(),
        signer_public_key: receipt.signer_public_key.clone(),
        signature: receipt.signature.clone(),
        sig_alg: receipt.sig_alg.clone(),
        authenticator_data: receipt.authenticator_data.clone(),
        client_data_json: receipt.client_data_json.clone(),
        requester: None,
        verification_code: receipt.verification_code.clone().unwrap_or_default(),
    }
}

/// Verify a hash-only platform receipt under a caller-owned subject key trust anchor (DIV §5c.3).
pub fn verify_platform_receipt(
    receipt: &PlatformReceipt,
    expected: &PlatformReceiptExpectation,
    opts: &VerifyOptions,
) -> Result<Vec<String>, String> {
    let value = payload_probe(&receipt.canonical_payload);
    let tenant_id = check_tenant_binding(&value, expected.tenant_id.as_deref())?;
    match value.get("type").and_then(Value::as_str) {
        Some(DIV_PLATFORM_INTENT_TYPE) => {}
        Some(DIV_INTENT_TYPE | DIV_OFFLINE_INTENT_TYPE) => {
            return Err(
                "this is an ordinary approval receipt — verify it with verify_approval_receipt"
                    .into(),
            )
        }
        _ => return Err("payload is not a div-platform-intent".into()),
    }
    if expected.nonce.is_empty() {
        return Err(EXPECTED_NONCE_REQUIRED_REASON.into());
    }
    if value.get("nonce").and_then(Value::as_str) != Some(expected.nonce.as_str()) {
        return Err("receipt is for a different challenge".into());
    }
    if expected.payload_hash.len() != 64
        || !expected
            .payload_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected.payload_hash must be the 64-character lowercase hex SHA-256 you recomputed yourself".into());
    }
    if expected.rp_id.is_empty() {
        return Err("expected.rp_id is required — it must be YOUR registered RP ID, asserted independently of the receipt".into());
    }
    if let Some(rp) = &opts.expected_rp_id {
        if rp != &expected.rp_id {
            return Err(
                "opts.expected_rp_id conflicts with expected.rp_id — pass the RP ID once".into(),
            );
        }
    }
    // No early origin check: as in the reference, a missing expected_origin refuses each WebAuthn
    // witness (folded into "no valid subject signature (...)").
    let signed_at = value
        .get("signedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("receipt missing signedAt")?;
    let expires_at = value
        .get("expiresAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("receipt missing expiresAt")?;
    let subject = value
        .get("subject")
        .and_then(|v| v.get("externalId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("receipt missing subject.externalId")?;
    if expected
        .subject_external_id
        .as_deref()
        .is_some_and(|s| s != subject)
    {
        return Err("receipt was signed by a different subject".into());
    }
    let recomputed = canonical_platform_intent_payload_with_tenant(
        &expected.payload_hash,
        &expected.rp_id,
        subject,
        signed_at,
        expires_at,
        &expected.nonce,
        tenant_id.as_deref(),
    )?;
    if recomputed != receipt.canonical_payload {
        return Err("payloadHash/rpId do not match what was signed".into());
    }
    // Millisecond precision throughout, like the reference: a receipt signed 800 ms after its own
    // expiry is inverted even though both instants share a second.
    let signed_ms =
        parse_rfc3339_utc_ms(signed_at).ok_or("signedAt is not a valid RFC3339 timestamp")?;
    let expiry_ms =
        parse_rfc3339_utc_ms(expires_at).ok_or("expiresAt is not a valid RFC3339 timestamp")?;
    if expiry_ms < signed_ms {
        return Err("receipt expires before it was signed".into());
    }
    let (now_ms, skew_ms) = evaluation_time_ms(opts);
    if signed_ms > now_ms + skew_ms {
        return Err("receipt is signed in the future (DIV §5c.3)".into());
    }
    if !opts.allow_expired && now_ms > expiry_ms + skew_ms {
        return Err("proof has expired (pass VerifyOptions { allow_expired: true, .. } for audit re-verification)".into());
    }
    if receipt.sig_alg.as_deref() == Some("AUTO_APPROVED") {
        return Err(
            "a platform receipt cannot be auto-approved — there is no signature to verify".into(),
        );
    }
    let normalized = platform_as_approval(receipt);
    if let Some(problem) = witness_problem(&normalized, "receipt") {
        return Err(problem);
    }
    let witnesses = witnesses_of(&normalized);
    if witnesses.is_empty() {
        return Err("receipt missing signature material".into());
    }
    if witnesses.len() > MAX_WITNESSES {
        return Err(format!(
            "receipt carries {} witnesses, above the {MAX_WITNESSES} this verifier will process",
            witnesses.len()
        ));
    }
    let mut verified = std::collections::BTreeSet::new();
    let mut counted_keys: std::collections::HashMap<Vec<u8>, String> =
        std::collections::HashMap::new();
    let mut failures = Vec::new();
    let mut effective = opts.clone();
    effective.expected_rp_id = Some(expected.rp_id.clone());
    // User verification is UNCONDITIONAL on this plane (DIV §5c.3): the ordinary-receipt waiver
    // `require_user_verification: Some(false)` is overridden here, never honoured.
    effective.require_user_verification = Some(true);
    for witness in witnesses {
        if witness.sig_alg.as_deref() != Some("WEBAUTHN") {
            failures.push(format!(
                "signer {} used a bare key; platform receipts are WebAuthn-only",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        let candidates = match expected.approvers.candidates(
            witness.signer_did.as_deref().unwrap_or(""),
            &witness.signer_public_key,
        ) {
            Ok(c) => c,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        let mut matched = None;
        // The last candidate's own failure is what is reported, as in the reference.
        let mut last_reason =
            "signature does not verify against any trusted subject key".to_string();
        for (key, identity) in candidates {
            match verify_witness(&witness, &key, &normalized, &effective) {
                Ok(()) => {
                    matched = Some((identity, key));
                    break;
                }
                Err(why) => last_reason = why,
            }
        }
        if let Some((identity, matched_key)) = matched {
            match shared_key_problem(&mut counted_keys, &matched_key, &identity) {
                Some(why) => failures.push(why),
                None => {
                    verified.insert(identity);
                }
            }
        } else {
            failures.push(last_reason);
        }
    }
    if verified.is_empty() {
        return Err(format!(
            "no valid subject signature{}",
            folded_failures(&failures)
        ));
    }
    Ok(verified.into_iter().collect())
}

fn folded_failures(failures: &[String]) -> String {
    if failures.is_empty() {
        return String::new();
    }
    let shown = failures
        .iter()
        .take(MAX_REPORTED_FAILURES)
        .cloned()
        .collect::<Vec<_>>();
    let extra = failures.len().saturating_sub(shown.len());
    format!(
        " ({}{})",
        shown.join("; "),
        if extra > 0 {
            format!("; +{extra} more")
        } else {
            String::new()
        }
    )
}

/// Verify the human sealing quorum over an online-enforced agent authority (DIV §5b).
pub fn verify_agent_authority(
    receipt: &ApprovalReceipt,
    expected: &AgentAuthorityExpectation,
    opts: &VerifyOptions,
) -> Result<VerifiedAgentAuthority, String> {
    let value = payload_probe(&receipt.canonical_payload);
    let tenant_id = check_tenant_binding(&value, expected.tenant_id.as_deref())?;
    if value.get("type").and_then(Value::as_str) != Some(DIV_AGENT_AUTHORITY_TYPE) {
        return Err("payload is not a div-agent-authority".into());
    }
    // A present `null` (a root authority) or a sha256 digest; anything else, an absent field
    // included, is refused before the patterns — the reference's order and text.
    let parent_receipt_hash = match value.get("parentReceiptHash") {
        Some(Value::Null) => None,
        Some(Value::String(digest))
            if digest.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            }) =>
        {
            Some(digest.clone())
        }
        _ => return Err("authority is missing a valid parent receipt commitment".into()),
    };
    let raw_patterns = value
        .get("actionPatterns")
        .and_then(Value::as_array)
        .ok_or("authority is missing a valid actionPatterns set")?;
    let patterns = raw_patterns
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .filter(|p| !p.is_empty() && p.iter().all(|s| !s.is_empty()))
        .ok_or("authority is missing a valid actionPatterns set")?
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
    let sealed_at = value
        .get("sealedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("authority is missing sealedAt")?;
    let expires_at = value
        .get("expiresAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("authority is missing expiresAt")?;
    // Millisecond precision, as the reference compares them (DIV §5b.2): the interval is inverted
    // when `expiresAt` precedes `sealedAt` by any amount, including inside one second.
    let sealed_ms =
        parse_rfc3339_utc_ms(sealed_at).ok_or("sealedAt is not a valid RFC3339 timestamp")?;
    let expiry_ms =
        parse_rfc3339_utc_ms(expires_at).ok_or("expiresAt is not a valid RFC3339 timestamp")?;
    if expiry_ms < sealed_ms {
        return Err("authority expires before it was sealed".into());
    }
    let (now_ms, skew_ms) = evaluation_time_ms(opts);
    if sealed_ms > now_ms + skew_ms {
        return Err("authority is sealed in the future (DIV §5b.2)".into());
    }
    let requester = receipt
        .requester
        .as_ref()
        .ok_or("authority missing requester")?;
    let requirement: ApprovalRequirement = serde_json::from_value(
        value
            .get("requirement")
            .cloned()
            .ok_or("authority payload is missing the signed approval requirement")?,
    )
    .map_err(|_| "authority payload is missing the signed approval requirement")?;
    check_quorum_minimum(&requirement)?;
    // Identity extensions before the signer class (DIV §4.3.2), in the reference's order.
    check_excluded_signers(&requirement, requester)?;
    check_signer_class(&requirement)?;
    // DIV §5 steps 3e/3f: this payload kind can never carry requireEnrolledDevice or
    // requirePostQuantum.
    check_signed_flag_structure(&requirement, false)?;
    check_requirement_floor(&requirement, expected.requirement.as_ref())?;
    if expected.target.is_empty() {
        return Err("expected.target is required — it must be YOUR target identifier, asserted independently of the authority (DIV Target Isolation)".into());
    }
    if expected.agent_did.is_empty() {
        return Err(
            "expected.agent_did is required — name the agent whose authority you are checking"
                .into(),
        );
    }
    let nonce = value
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let recomputed = canonical_agent_authority_payload_with_parent_and_tenant(
        &expected.target,
        &patterns,
        &receipt.action_description,
        &expected.agent_did,
        requester,
        &requirement,
        nonce,
        sealed_at,
        expires_at,
        parent_receipt_hash.as_deref(),
        tenant_id.as_deref(),
    )?;
    if recomputed != receipt.canonical_payload {
        return Err("target/agent/actionPatterns do not match what was sealed".into());
    }
    if !opts.allow_expired && now_ms > expiry_ms + skew_ms {
        return Err("authority has expired (pass VerifyOptions { allow_expired: true, .. } for audit re-verification)".into());
    }
    if receipt.sig_alg.as_deref() == Some("AUTO_APPROVED") {
        return Err("an agent authority cannot be auto-approved — granting agent scope requires human signatures".into());
    }
    if let Some(problem) = witness_problem(receipt, "authority") {
        return Err(problem);
    }
    let witnesses = witnesses_of(receipt);
    if witnesses.is_empty() {
        return Err("authority missing signature material".into());
    }
    if witnesses.len() > MAX_WITNESSES {
        return Err(format!(
            "authority carries {} witnesses, above the {MAX_WITNESSES} this verifier will process",
            witnesses.len()
        ));
    }
    if requirement.required_approvals > 1
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(
            "multi-approver quorum requires a DID-mode trust anchor (DIV §5 step 3b)".into(),
        );
    }
    if requirement.requester_cannot_approve
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(KEY_ONLY_FOUR_EYES_REASON.into());
    }
    if requirement
        .excluded_signer_dids
        .as_ref()
        .is_some_and(|dids| !dids.is_empty())
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(KEY_ONLY_FOUR_EYES_REASON.into());
    }
    let mut verified = std::collections::BTreeSet::new();
    let mut counted_keys: std::collections::HashMap<Vec<u8>, String> =
        std::collections::HashMap::new();
    seed_excluded_signing_keys(
        &mut counted_keys,
        &expected.approvers,
        &requirement,
        requester,
    )?;
    let mut failures = Vec::new();
    for witness in witnesses {
        let candidates = match expected.approvers.candidates(
            witness.signer_did.as_deref().unwrap_or(""),
            &witness.signer_public_key,
        ) {
            Ok(c) => c,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        let mut matched = None;
        let mut last = "signature does not verify against any trusted approver key".to_string();
        for (key, identity) in candidates {
            match verify_witness(&witness, &key, receipt, opts) {
                Ok(()) => {
                    matched = Some((identity, key));
                    break;
                }
                Err(why) => last = why,
            }
        }
        let Some((identity, matched_key)) = matched else {
            failures.push(last);
            continue;
        };
        if requirement.requires_hardware_credential()
            && witness.sig_alg.as_deref() != Some("WEBAUTHN")
        {
            failures.push(format!("signer {} used a bare key, but the signed policy requires a hardware-backed WebAuthn credential", witness.signer_did.as_deref().unwrap_or("")));
            continue;
        }
        if requirement.require_hardware_key {
            if let Some(why) = webauthn::backup_flags_problem(&witness) {
                failures.push(why);
                continue;
            }
        }
        if signer_is_excluded(
            &requirement,
            requester,
            witness.signer_did.as_deref().unwrap_or(""),
        ) {
            failures.push(format!(
                "four-eyes: requester {} cannot seal their own request",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        if let Some(why) = shared_key_problem(&mut counted_keys, &matched_key, &identity) {
            failures.push(why);
            continue;
        }
        verified.insert(identity);
    }
    if verified.len() < requirement.required_approvals as usize {
        return Err(format!(
            "authority sealing quorum not met: {} of {} required approver signatures verified{}",
            verified.len(),
            requirement.required_approvals,
            folded_failures(&failures)
        ));
    }
    let mut unique = patterns;
    unique.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    unique.dedup();
    Ok(VerifiedAgentAuthority {
        tenant_id,
        agent_did: expected.agent_did.clone(),
        target: expected.target.clone(),
        action_patterns: unique,
        parent_receipt_hash,
        nonce: nonce.into(),
        signers: verified.into_iter().collect(),
        sealed_at: sealed_at.into(),
        expires_at: expires_at.into(),
    })
}

/// Commit to the complete authority receipt, including every signature witness in canonical order.
pub fn agent_receipt_digest(receipt: &ApprovalReceipt) -> Result<String, String> {
    let mut witnesses: Vec<Value> = witnesses_of(receipt)
        .into_iter()
        .map(|w| {
            serde_json::json!({
                "signerDid": w.signer_did,
                "signerPublicKey": w.signer_public_key,
                "signature": w.signature,
                "sigAlg": w.sig_alg,
                "authenticatorData": w.authenticator_data,
                "clientDataJSON": w.client_data_json,
            })
        })
        .collect();
    let mut serialized = Vec::with_capacity(witnesses.len());
    for witness in witnesses.drain(..) {
        serialized.push(stable_stringify(&witness)?);
    }
    serialized.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let content = stable_stringify(&serde_json::json!({
        "canonicalPayload": receipt.canonical_payload,
        "witnesses": serialized.iter().map(|s| serde_json::from_str::<Value>(s).unwrap()).collect::<Vec<_>>(),
    }))?;
    let mut hasher = Sha256::new();
    hasher.update(b"intyga-agent-receipt-v1\0");
    hasher.update(content.as_bytes());
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

/// Verify a complete root-to-leaf human-sealed agent authority chain. This proves governance scope
/// only; the action still requires its ordinary approval receipt.
pub fn verify_agent_delegation_chain(
    chain: &[AgentAuthorityChainLink],
    action: &AgentDelegatedAction,
    opts: &VerifyOptions,
) -> Result<(), String> {
    if chain.len() < 2 || !agent_digest(Some(&Value::String(action.delegated_by.clone()))) {
        return Err("delegation requires a complete root-to-leaf authority chain".into());
    }
    let mut parent: Option<VerifiedAgentAuthority> = None;
    let mut parent_hash: Option<String> = None;
    for (index, link) in chain.iter().enumerate() {
        let authority = verify_agent_authority(&link.receipt, &link.expected, opts)
            .map_err(|why| format!("authority link {}: {why}", index + 1))?;
        if authority.tenant_id != action.tenant_id {
            return Err("authority chain and action belong to different tenants".into());
        }
        if authority.target != action.target {
            return Err("delegated authority changes target".into());
        }
        if authority.parent_receipt_hash != parent_hash {
            return Err("delegated authority has a missing or different parent receipt".into());
        }
        if let Some(previous) = &parent {
            if authority.tenant_id != previous.tenant_id {
                return Err("authority chain crosses tenant boundaries".into());
            }
            // Containment to the millisecond (DIV §5b.3): a child expiring 800 ms after its parent
            // outlives it, even though the two instants share a second.
            let child_sealed = parse_rfc3339_utc_ms(&authority.sealed_at)
                .ok_or("child authority has an invalid sealedAt")?;
            let parent_sealed = parse_rfc3339_utc_ms(&previous.sealed_at)
                .ok_or("parent authority has an invalid sealedAt")?;
            let child_expires = parse_rfc3339_utc_ms(&authority.expires_at)
                .ok_or("child authority has an invalid expiresAt")?;
            let parent_expires = parse_rfc3339_utc_ms(&previous.expires_at)
                .ok_or("parent authority has an invalid expiresAt")?;
            if child_sealed < parent_sealed || child_expires > parent_expires {
                return Err("child authority outlives or predates its parent".into());
            }
            if authority.action_patterns.iter().any(|child| {
                !previous.action_patterns.iter().any(|scope| {
                    scope == "*" || child.to_lowercase().contains(&scope.to_lowercase())
                })
            }) {
                return Err("child authority escalates the parent's action scope".into());
            }
        }
        parent_hash =
            Some(agent_receipt_digest(&link.receipt).map_err(|why| {
                format!("authority link {} cannot be digested: {why}", index + 1)
            })?);
        parent = Some(authority);
    }
    let leaf = parent.ok_or("delegation requires a complete root-to-leaf authority chain")?;
    if parent_hash.as_deref() != Some(action.delegated_by.as_str())
        || leaf.agent_did != action.agent_did
    {
        return Err("action does not name its delegated agent and leaf authority receipt".into());
    }
    if !leaf.action_patterns.iter().any(|pattern| {
        pattern == "*"
            || action
                .action_type
                .to_lowercase()
                .contains(&pattern.to_lowercase())
    }) {
        return Err("action falls outside the delegated authority".into());
    }
    Ok(())
}

/// Fold per-witness failure reasons into a bounded parenthetical detail string.
///
/// Capped at [`MAX_REPORTED_FAILURES`] with a "; +N more" suffix: joining every reason is what
/// turned a 20,000-witness receipt into 1.16 MB of error text in the TS reference, and the leading
/// reasons are the diagnostic ones anyway.
fn fold_failures(failures: &[String]) -> String {
    if failures.is_empty() {
        return String::new();
    }
    let shown: Vec<&str> = failures
        .iter()
        .take(MAX_REPORTED_FAILURES)
        .map(String::as_str)
        .collect();
    let elided = failures.len().saturating_sub(MAX_REPORTED_FAILURES);
    if elided > 0 {
        format!(" ({}; +{elided} more)", shown.join("; "))
    } else {
        format!(" ({})", shown.join("; "))
    }
}

/// Verify a DELEGATION (DIV §5a.6 step 1) — a statement, signed in advance by the ordinary quorum,
/// naming local operators who may approve one pre-declared action while the gateway is unreachable.
///
/// Deliberately a SEPARATE function from [`verify_approval_receipt_with_options`], which refuses this
/// payload type outright. A delegation authorizes nothing, and the only way to keep that true
/// structurally is to make it impossible to hand one to the approval verifier and get an `Ok` back.
/// What you get here is a [`VerifiedDelegation`] — an input to a later approval check, never a
/// substitute for one.
///
/// `expected.approvers` MUST be the ORDINARY approver set, not the delegated operators: the point of
/// the check is that the people entitled to approve this action are the ones who signed away that
/// entitlement.
pub fn verify_delegation(
    receipt: &ApprovalReceipt,
    expected: &Expected,
    opts: &VerifyOptions,
) -> Result<VerifiedDelegation, String> {
    let probe = payload_probe(&receipt.canonical_payload);
    let tenant_id = check_tenant_binding(&probe, expected.tenant_id.as_deref())?;
    if probe.get("type").and_then(Value::as_str) != Some(DIV_DELEGATION_TYPE) {
        return Err("payload is not a div-delegation".to_string());
    }

    // DIV §4.4.6: a Delegation REQUIRES an identity-associating anchor and MUST be refused under a
    // key-set anchor — at seal verification too, not only when delegatedTo is enforced at use time.
    // The sealing quorum names PEOPLE; in PublicKeys mode it would count credentials instead.
    if matches!(expected.approvers, ApproverTrustAnchor::PublicKeys(_)) {
        return Err(
            "a delegation requires a DID-mode trust anchor (ApproverTrustAnchor::DidsMultiKey { dids, resolve }); a key-set anchor cannot associate identities (DIV §4.4.6)"
                .to_string(),
        );
    }

    // An array of non-empty strings, as in the reference; an empty array is well-formed and is
    // refused by the size check below.
    let delegated_to: Vec<String> = probe
        .get("delegatedTo")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .map(|v| v.as_str().filter(|s| !s.is_empty()).map(String::from))
                .collect::<Option<Vec<String>>>()
        })
        .ok_or("delegation is missing a valid delegatedTo set")?;
    // `Number.isInteger(q) && q >= 1`: an integral JSON number in either spelling (2 or 2.0).
    let quorum = probe
        .get("delegatedQuorum")
        .and_then(Value::as_f64)
        .filter(|q| q.fract() == 0.0 && *q >= 1.0)
        .ok_or("delegation is missing a valid delegatedQuorum")?;

    // Deduplicate before the size check: a delegatedTo listing one operator three times would otherwise
    // appear to support a 3-of-3 quorum that one person could satisfy alone.
    let mut distinct: Vec<String> = Vec::new();
    for d in &delegated_to {
        if !distinct.contains(d) {
            distinct.push(d.clone());
        }
    }
    if (distinct.len() as f64) < quorum {
        return Err(format!(
            "delegation names {} distinct operator(s) but delegates a quorum of {} — it can never be satisfied",
            distinct.len(),
            js_number_text(&probe["delegatedQuorum"])
        ));
    }
    let delegated_quorum = quorum as u32;

    let sealed_at = canonical_str_field(&receipt.canonical_payload, "sealedAt")
        .filter(|s| !s.is_empty())
        .ok_or("delegation is missing sealedAt")?;
    let expires_at = canonical_str_field(&receipt.canonical_payload, "expiresAt")
        .filter(|s| !s.is_empty())
        .ok_or("delegation is missing expiresAt")?;
    let sealed_ms =
        parse_rfc3339_utc_ms(&sealed_at).ok_or("sealedAt is not a valid RFC3339 timestamp")?;
    let expiry_ms =
        parse_rfc3339_utc_ms(&expires_at).ok_or("expiresAt is not a valid RFC3339 timestamp")?;
    let window_ms = expiry_ms - sealed_ms;
    if window_ms < 0 {
        return Err("delegation expires before it was sealed".to_string());
    }
    if window_ms > MAX_DELEGATION_WINDOW_HOURS * 3_600_000 {
        return Err(format!(
            "delegation window is {} hours, over the {MAX_DELEGATION_WINDOW_HOURS}-hour maximum",
            js_to_fixed_1(window_ms as f64 / 3_600_000.0)
        ));
    }
    // Position, not just width (DIV §5a.6 step 1, mirroring §5a.3 rule 3). A forward-dated
    // `sealedAt` slides the 72-hour window arbitrarily far out, and §5a.8 names that cap as
    // Delegation's ONLY mitigation. Unconditional, like the offline mirror.
    let (now_ms, skew_ms) = evaluation_time_ms(opts);
    if sealed_ms > now_ms + skew_ms {
        return Err("delegation is sealed in the future (DIV §5a.6)".to_string());
    }

    let requester = receipt
        .requester
        .as_ref()
        .ok_or("delegation missing requester")?;
    if expected
        .requester_did
        .as_deref()
        .is_some_and(|did| requester.did != did)
    {
        return Err("approval was requested by a different principal".into());
    }
    let requirement: ApprovalRequirement = probe
        .get("requirement")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or("delegation payload is missing the signed approval requirement")?;
    check_quorum_minimum(&requirement)?;
    // Identity extensions before the signer class (DIV §4.3.2), in the reference's order.
    check_excluded_signers(&requirement, requester)?;
    check_signer_class(&requirement)?;
    // DIV §5 steps 3e/3f: this payload kind can never carry requireEnrolledDevice or
    // requirePostQuantum.
    check_signed_flag_structure(&requirement, false)?;
    check_requirement_floor(&requirement, expected.requirement.as_ref())?;
    if expected.target.is_empty() {
        return Err("expected.target is required — it must be YOUR target identifier, asserted independently of the delegation (DIV Target Isolation)".to_string());
    }
    let payload_nonce =
        canonical_str_field(&receipt.canonical_payload, "nonce").unwrap_or_default();

    let recomputed = canonical_delegation_payload_with_tenant(
        &expected.target,
        &expected.action_type,
        &receipt.action_description,
        &expected.params,
        requester,
        &requirement,
        &delegated_to,
        delegated_quorum as i64,
        &payload_nonce,
        &sealed_at,
        &expires_at,
        tenant_id.as_deref(),
    )
    // Same split as the approval path: this is a canonicalization refusal on the caller's own
    // params, deliberately distinct from the tampering-shaped "do not match" reason below.
    .map_err(|why| {
        format!("params contain a non-portable number and cannot be canonicalized: {why}")
    })?;
    if recomputed != receipt.canonical_payload {
        return Err("target/params/actionType do not match what was delegated".to_string());
    }

    if !opts.allow_expired && now_ms > expiry_ms + skew_ms {
        return Err(
            "delegation has expired (pass VerifyOptions { allow_expired: true, .. } for audit re-verification)".to_string(),
        );
    }
    if receipt.sig_alg.as_deref() == Some("AUTO_APPROVED") {
        return Err("a delegation cannot be auto-approved — delegating approval authority requires human signatures".to_string());
    }

    if let Some(problem) = witness_problem(receipt, "delegation") {
        return Err(problem);
    }
    let witnesses = witnesses_of(receipt);
    if witnesses.is_empty() {
        return Err("delegation missing signature material".to_string());
    }
    // Same DoS bound as the approval path: the witness list is attacker-supplied and a delegation
    // is signed by a single-digit quorum.
    if witnesses.len() > MAX_WITNESSES {
        return Err(format!(
            "delegation carries {} witnesses, above the {MAX_WITNESSES} this verifier will process",
            witnesses.len()
        ));
    }
    if requirement
        .excluded_signer_dids
        .as_ref()
        .is_some_and(|dids| !dids.is_empty())
        && matches!(&expected.approvers, ApproverTrustAnchor::PublicKeys(_))
    {
        return Err(KEY_ONLY_FOUR_EYES_REASON.into());
    }
    let mut verified: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut counted_keys: std::collections::HashMap<Vec<u8>, String> =
        std::collections::HashMap::new();
    seed_excluded_signing_keys(
        &mut counted_keys,
        &expected.approvers,
        &requirement,
        requester,
    )?;
    let mut failures: Vec<String> = Vec::new();
    for witness in &witnesses {
        let candidates = match expected.approvers.candidates(
            witness.signer_did.as_deref().unwrap_or(""),
            &witness.signer_public_key,
        ) {
            Ok(c) => c,
            Err(reason) => {
                failures.push(reason);
                continue;
            }
        };
        let mut matched: Option<(String, String)> = None;
        let mut last = "signature does not verify against any trusted approver key".to_string();
        for (key, identity) in candidates {
            match verify_witness(witness, &key, receipt, opts) {
                Ok(()) => {
                    matched = Some((identity, key));
                    break;
                }
                Err(why) => last = why,
            }
        }
        let Some((identity, matched_key)) = matched else {
            failures.push(last);
            continue;
        };
        if requirement.requires_hardware_credential()
            && witness.sig_alg.as_deref() != Some("WEBAUTHN")
        {
            failures.push(format!(
                "signer {} used a bare key, but the signed policy requires a hardware-backed WebAuthn credential",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        if requirement.require_hardware_key {
            if let Some(why) = webauthn::backup_flags_problem(witness) {
                failures.push(why);
                continue;
            }
        }
        if signer_is_excluded(
            &requirement,
            requester,
            witness.signer_did.as_deref().unwrap_or(""),
        ) {
            failures.push(format!(
                "four-eyes: requester {} cannot delegate to themselves",
                witness.signer_did.as_deref().unwrap_or("")
            ));
            continue;
        }
        if let Some(why) = shared_key_problem(&mut counted_keys, &matched_key, &identity) {
            failures.push(why);
            continue;
        }
        verified.insert(identity);
    }

    let required = requirement.required_approvals as usize;
    if verified.len() < required {
        let detail = fold_failures(&failures);
        return Err(format!(
            "delegation quorum not met: {} of {required} required approver signatures verified{detail}",
            verified.len()
        ));
    }

    Ok(VerifiedDelegation {
        tenant_id,
        requester_did: requester.did.clone(),
        // The DEDUPLICATED set: this is what gets enforced against witness DIDs later, and a duplicate
        // entry must not create the illusion of a larger eligible pool.
        delegated_to: distinct,
        delegated_quorum,
        target: expected.target.clone(),
        action_type: expected.action_type.clone(),
        params: expected.params.clone(),
        nonce: payload_nonce,
        signers: verified.into_iter().collect(),
        expires_at,
    })
}

/// Normalize a receipt to a witness list: `signatures` if present, else the single-signature fields.
/// One key, one person (DIV §4.4.6). An identity-associating anchor that maps the SAME key to two
/// DIDs would otherwise let that key's holder count as two approvers, since quorum counts distinct
/// identities. P-256 keys compare by public point, so COSE and SPKI encodings of one credential
/// match. Other encodings compare by decoded bytes. Records the key when it is free.
fn shared_key_problem(
    counted: &mut std::collections::HashMap<Vec<u8>, String>,
    key: &str,
    identity: &str,
) -> Option<String> {
    let fingerprint = signing_key_identity(key);
    if let Some(owner) = counted.get(&fingerprint) {
        if owner != identity {
            return Some(format!(
                "signer {identity} verified under a key already counted for {owner}; two approver identities sharing one key count once (DIV §4.4.6)"
            ));
        }
        return None;
    }
    counted.insert(fingerprint, identity.to_string());
    None
}

/// The distinct-key identity of a key string (DIV §4.4.6, ADR 032): the P-256 point for an SPKI, a
/// COSE_Key or a dual key's P-256 component, so encodings of one key — and a dual key and its P-256
/// component, or two dual keys sharing one — compare equal; otherwise the decoded bytes. For
/// duplicate and aliasing checks only, never a trust decision.
pub fn signing_key_alias_identity(key: &str) -> Vec<u8> {
    signing_key_identity(key)
}

/// The fingerprint [`shared_key_problem`] compares keys by.
fn signing_key_identity(key: &str) -> Vec<u8> {
    // ADR 032: for distinct-key counting a dual key and its P-256 component are the SAME key.
    if let Some(point) = dual::dual_key_p256_point(key) {
        return point;
    }
    let decoded = webauthn::decode_base64_flexible(key);
    decoded.as_ref().map_or_else(
        |_| key.as_bytes().to_vec(),
        |bytes| {
            if bytes.first() == Some(&0x30) {
                parse_p256_public_key(bytes)
                    .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
                    .unwrap_or_else(|| bytes.clone())
            } else {
                webauthn::cose_p256_fingerprint(bytes).unwrap_or_else(|_| bytes.clone())
            }
        },
    )
}

/// Identities the signed policy bars from approving: `excludedSignerDids`, plus the requester and
/// its credential issuer under `requesterCannotApprove`.
fn excluded_identity_dids(
    requirement: &ApprovalRequirement,
    requester: &RequesterIdentity,
) -> std::collections::BTreeSet<String> {
    let mut dids: std::collections::BTreeSet<String> = requirement
        .excluded_signer_dids
        .iter()
        .flatten()
        .cloned()
        .collect();
    if requirement.requester_cannot_approve {
        dids.insert(requester.did.clone());
        if let Some(issuer) = requester.credential_issuer_did.as_deref() {
            if !issuer.is_empty() {
                dids.insert(issuer.to_string());
            }
        }
    }
    dids
}

/// Pre-register every key the anchor's resolver binds to an excluded identity, so an eligible DID
/// that signs under one of those keys is refused as a shared key (DIV §4.4.6). Eligibility remains
/// the anchor's DID list; the resolver may retain trusted keys for excluded identities.
///
/// A resolver that panics for an excluded identity refuses the receipt, as in the reference: a
/// lookup outage must not drop that identity's keys from the one-key-one-person check, or an
/// eligible alias could sign under one of them. Returning `None`/no keys is not a failure.
fn seed_excluded_signing_keys(
    counted: &mut std::collections::HashMap<Vec<u8>, String>,
    anchor: &ApproverTrustAnchor,
    requirement: &ApprovalRequirement,
    requester: &RequesterIdentity,
) -> Result<(), String> {
    for did in excluded_identity_dids(requirement, requester) {
        let resolved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match anchor {
            ApproverTrustAnchor::PublicKeys(_) => None,
            ApproverTrustAnchor::Dids { resolve, .. } => {
                Some(resolve(&did).into_iter().collect::<Vec<String>>())
            }
            ApproverTrustAnchor::DidsMultiKey { resolve, .. } => Some(resolve(&did)),
        }));
        let keys = match resolved {
            Ok(Some(keys)) => keys,
            Ok(None) => return Ok(()),
            Err(_) => {
                return Err(format!(
                    "could not resolve keys for excluded identity {did}; refusing rather than ignoring its keys (DIV §4.4.6)"
                ))
            }
        };
        for key in keys {
            counted.insert(
                signing_key_identity(&key),
                format!("excluded identity {did}"),
            );
        }
    }
    Ok(())
}

/// Structural refusal of a malformed witness element, mirroring the reference's `witnessProblem`
/// (DIV: a witness array is one artifact; one bad element refuses the whole receipt). Serde already
/// refuses a null, non-object or non-string element and a missing `signature`/`signerPublicKey`; what
/// it admits and the reference does not is an EMPTY `signature`, so that is checked here, with the
/// reference's exact reason. `artifact` is "receipt", "delegation" or "authority".
fn witness_problem(receipt: &ApprovalReceipt, artifact: &str) -> Option<String> {
    let sigs = receipt.signatures.as_ref()?;
    sigs.iter()
        .find(|w| w.signature.is_empty())
        .map(|_| format!("{artifact} carries a malformed witness: signature is not a string"))
}

fn witnesses_of(receipt: &ApprovalReceipt) -> Vec<ApprovalWitness> {
    if let Some(sigs) = &receipt.signatures {
        if !sigs.is_empty() {
            return sigs.clone();
        }
    }
    match (&receipt.signer_public_key, &receipt.signature) {
        (Some(key), Some(sig)) => vec![ApprovalWitness {
            signer_did: Some(receipt.signer_did.clone().unwrap_or_default()),
            signer_public_key: key.clone(),
            signature: sig.clone(),
            sig_alg: receipt.sig_alg.clone(),
            authenticator_data: receipt.authenticator_data.clone(),
            client_data_json: receipt.client_data_json.clone(),
        }],
        _ => Vec::new(),
    }
}

/// Verify one witness signature using an already-TRUSTED key.
fn verify_witness(
    witness: &ApprovalWitness,
    trusted_key: &str,
    receipt: &ApprovalReceipt,
    opts: &VerifyOptions,
) -> Result<(), String> {
    match witness.sig_alg.as_deref() {
        Some("WEBAUTHN") => {
            return webauthn::verify_receipt_witness(witness, trusted_key, receipt, opts)
        }
        Some("AUTO_APPROVED") => return Err("unsupported witness signature algorithm".into()),
        // ADR 032: the dual label is recognised, so it is verified as dual or refused — never retried
        // as ES256. A trusted P-256-only key fails the dual layout check, and (below) a trusted dual
        // key never verifies a plain ES256 witness. Case-sensitive: any other spelling is unknown.
        Some(dual::DUAL_SIG_ALG) => {
            if !dual::ml_dsa_supported() {
                return Err(dual::ML_DSA_UNSUPPORTED_REASON.into());
            }
            return if dual::verify_dual_signature(
                trusted_key,
                &receipt.canonical_payload,
                &witness.signature,
            ) {
                Ok(())
            } else {
                Err(
                    "ES256+ML-DSA-65 dual signature does not verify against the trusted signer key"
                        .into(),
                )
            };
        }
        // DIV §4.4.2 requires ES256 compatibility for absent and unknown labels.
        _ => {}
    }
    // ES256: the human's key signed the canonical payload bytes directly. Every failure — an
    // undecodable key or signature included — is the one reference reason.
    let verified = (|| {
        let pub_bytes = STANDARD.decode(trusted_key).ok()?;
        let sig_bytes = STANDARD.decode(&witness.signature).ok()?;
        // SPKI DER only, as the reference reads an ES256 trusted key; a raw SEC1 point is refused.
        let verifying_key = PublicKey::from_public_key_der(&pub_bytes)
            .map(|pk| VerifyingKey::from(&pk))
            .ok()?;
        Some(verify_p256_signature(
            &verifying_key,
            receipt.canonical_payload.as_bytes(),
            &sig_bytes,
        ))
    })();
    if verified == Some(true) {
        Ok(())
    } else {
        Err("signature does not verify against the trusted signer key".to_string())
    }
}

/// Parse a P-256 public key from base64-decoded bytes: SPKI (PKIX) DER first, then a raw SEC1
/// point (0x04‖x‖y). Returns None if the bytes are neither.
pub(crate) fn parse_p256_public_key(pub_bytes: &[u8]) -> Option<VerifyingKey> {
    PublicKey::from_public_key_der(pub_bytes)
        .map(|pk| VerifyingKey::from(&pk))
        .or_else(|_| VerifyingKey::from_sec1_bytes(pub_bytes))
        .ok()
}

/// Verify an ES256 (P-256 + SHA-256) signature over `message`, accepting either an ASN.1/DER or a
/// raw IEEE-P1363 (64-byte r‖s) encoding. The high-level Verifier hashes `message` with SHA-256.
pub(crate) fn verify_p256_signature(
    verifying_key: &VerifyingKey,
    message: &[u8],
    sig_bytes: &[u8],
) -> bool {
    let signature =
        match Signature::from_der(sig_bytes).or_else(|_| Signature::from_slice(sig_bytes)) {
            Ok(sig) => sig,
            Err(_) => return false,
        };
    verifying_key.verify(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use serde_json::json;

    // Deterministic signing key (fixed scalar) so the round-trip is reproducible
    // without an RNG. RFC 6979 makes the signature itself deterministic too.
    fn test_signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x11u8; 32]).expect("valid P-256 scalar")
    }

    // Local fixture for unit-behavior tests (signature handling, tampering, expiry, quorum). The
    // authoritative CANONICALIZATION parity pin is the shared vectors file
    // (packages/mcp-schemas/vectors/canonical-vectors.json) via test_shared_intent_payload_vectors.
    fn signed_receipt() -> (ApprovalReceipt, Expected) {
        let requester = RequesterIdentity {
            did: "did:intyga:service:deploy-pipeline".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let params = json!({ "environment": "staging" });
        // Far-future expiry so the fail-closed expiry check (DIV §5.8) passes without being
        // time-dependent; expiry itself is exercised by test_expiry_* below.
        let canonical = canonical_intent_payload(
            "prod-db-cluster-01",
            "deleteDatabase",
            "Delete staging database",
            &params,
            &requester,
            &default_requirement(),
            "c_8f91a2",
            "2999-01-01T00:00:00.000Z",
        )
        .expect("canonicalize fixture payload");

        let sk = test_signing_key();
        let sig: Signature = sk.sign(canonical.as_bytes());
        let spki = sk.verifying_key().to_public_key_der().expect("encode SPKI");

        let receipt = ApprovalReceipt {
            canonical_payload: canonical,
            target: Some("prod-db-cluster-01".to_string()),
            action_type: Some("deleteDatabase".to_string()),
            action_description: "Delete staging database".to_string(),
            params: params.clone(),
            signer_did: Some("did:intyga:user:alice".to_string()),
            signer_public_key: Some(STANDARD.encode(spki.as_bytes())),
            signature: Some(STANDARD.encode(sig.to_der().as_bytes())),
            sig_alg: Some("ES256".to_string()),
            authenticator_data: None,
            client_data_json: None,
            requester: Some(requester),
            signatures: None,
            verification_code: "1234".to_string(),
        };
        let expected = Expected {
            requirement: None,
            target: "prod-db-cluster-01".to_string(),
            nonce: "c_8f91a2".to_string(),
            action_type: "deleteDatabase".to_string(),
            params,
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![STANDARD.encode(spki.as_bytes())]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        (receipt, expected)
    }

    // Audit 2026-11-06 A-02: this port compared sealedAt/expiresAt truncated to the second, so an
    // authority expiring 800 ms before it was sealed, and a child outliving its parent by 800 ms,
    // verified here and nowhere else. Comparisons are now to the millisecond, like the reference.
    fn signed_authority(
        agent_did: &str,
        sealed_at: &str,
        expires_at: &str,
        parent: Option<&str>,
    ) -> (ApprovalReceipt, AgentAuthorityExpectation) {
        let requester = RequesterIdentity {
            did: "did:intyga:admin".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let canonical = canonical_agent_authority_payload_with_parent_and_tenant(
            "prod-payments",
            &["payments.".to_string()],
            "Payments scope",
            agent_did,
            &requester,
            &default_requirement(),
            "authority-nonce",
            sealed_at,
            expires_at,
            parent,
            None,
        )
        .expect("canonicalize authority");
        let sk = test_signing_key();
        let sig: Signature = sk.sign(canonical.as_bytes());
        let spki = STANDARD.encode(
            sk.verifying_key()
                .to_public_key_der()
                .expect("SPKI")
                .as_bytes(),
        );
        let receipt = ApprovalReceipt {
            canonical_payload: canonical,
            target: Some("prod-payments".to_string()),
            action_type: None,
            action_description: "Payments scope".to_string(),
            params: json!({}),
            signer_did: Some("did:intyga:alice".to_string()),
            signer_public_key: Some(spki.clone()),
            signature: Some(STANDARD.encode(sig.to_der().as_bytes())),
            sig_alg: Some("ES256".to_string()),
            authenticator_data: None,
            client_data_json: None,
            requester: Some(requester),
            signatures: None,
            verification_code: "1234".to_string(),
        };
        let expected = AgentAuthorityExpectation {
            approvers: ApproverTrustAnchor::PublicKeys(vec![spki]),
            target: "prod-payments".to_string(),
            agent_did: agent_did.to_string(),
            requirement: None,
            tenant_id: None,
        };
        (receipt, expected)
    }

    fn authority_opts() -> VerifyOptions {
        VerifyOptions {
            as_of_unix_secs: parse_rfc3339_utc_secs("2026-09-01T12:01:00Z"),
            ..VerifyOptions::default()
        }
    }

    #[test]
    fn test_authority_interval_inverted_inside_one_second_is_refused() {
        let (receipt, expected) = signed_authority(
            "did:intyga:agent:payments",
            "2026-09-01T12:00:00.900Z",
            "2026-09-01T12:00:00.100Z",
            None,
        );
        let err = verify_agent_authority(&receipt, &expected, &authority_opts()).unwrap_err();
        assert_eq!(err, "authority expires before it was sealed");
    }

    #[test]
    fn test_authority_interval_ordered_by_100ms_verifies() {
        let (receipt, expected) = signed_authority(
            "did:intyga:agent:payments",
            "2026-09-01T12:00:00.100Z",
            "2027-09-01T12:00:00.200Z",
            None,
        );
        assert!(verify_agent_authority(&receipt, &expected, &authority_opts()).is_ok());
    }

    #[test]
    fn test_child_authority_outliving_parent_by_800ms_is_refused() {
        let (root, root_expected) = signed_authority(
            "did:intyga:agent:payments",
            "2026-09-01T12:00:00.000Z",
            "2027-09-01T12:00:00.100Z",
            None,
        );
        let root_digest = agent_receipt_digest(&root).expect("root digest");
        let (child, child_expected) = signed_authority(
            "did:intyga:agent:worker",
            "2026-09-01T12:00:00.000Z",
            "2027-09-01T12:00:00.900Z",
            Some(&root_digest),
        );
        let action = AgentDelegatedAction {
            tenant_id: None,
            target: "prod-payments".to_string(),
            action_type: "payments.refund".to_string(),
            agent_did: "did:intyga:agent:worker".to_string(),
            delegated_by: agent_receipt_digest(&child).expect("child digest"),
        };
        let chain = [
            AgentAuthorityChainLink {
                receipt: root,
                expected: root_expected,
            },
            AgentAuthorityChainLink {
                receipt: child,
                expected: child_expected,
            },
        ];
        let err = verify_agent_delegation_chain(&chain, &action, &authority_opts()).unwrap_err();
        assert_eq!(err, "child authority outlives or predates its parent");
    }

    #[test]
    fn test_valid_signature_verifies() {
        let (receipt, expected) = signed_receipt();
        // Under a key-set anchor the credited identity is the KEY, never the receipt's unverified
        // signerDid — the same identity the other four ports report in PublicKeys mode.
        let ApproverTrustAnchor::PublicKeys(keys) = &expected.approvers else {
            unreachable!("fixture uses a key-set anchor")
        };
        assert_eq!(
            verify_approval_receipt(&receipt, &expected),
            Ok(vec![keys[0].clone()])
        );
    }

    /// DIV §4.3.2: present-but-null is malformed, not absent. serde alone reads both as `None`.
    #[test]
    fn test_present_null_identity_extensions_bind_as_malformed() {
        let null_issuer: RequesterIdentity = serde_json::from_str(
            r#"{"did":"did:r","attestation":null,"credentialIssuerDid":null}"#,
        )
        .unwrap();
        assert_eq!(null_issuer.credential_issuer_did.as_deref(), Some(""));
        let absent: RequesterIdentity =
            serde_json::from_str(r#"{"did":"did:r","attestation":null}"#).unwrap();
        assert_eq!(absent.credential_issuer_did, None);
        let base = r#"{"requiredApprovals":1,"requireHardwareKey":false,"allowedAaguids":[],"requesterCannotApprove":false,"signerClass":"human""#;
        let null_exclusions: ApprovalRequirement =
            serde_json::from_str(&format!(r#"{base},"excludedSignerDids":null}}"#)).unwrap();
        assert_eq!(
            null_exclusions.excluded_signer_dids,
            Some(vec![String::new()])
        );
        let absent: ApprovalRequirement = serde_json::from_str(&format!("{base}}}")).unwrap();
        assert_eq!(absent.excluded_signer_dids, None);
        let listed: ApprovalRequirement =
            serde_json::from_str(&format!(r#"{base},"excludedSignerDids":["did:a"]}}"#)).unwrap();
        assert_eq!(listed.excluded_signer_dids, Some(vec!["did:a".to_string()]));
    }

    /// The builders refuse malformed identity extensions, as the reference (`NonCanonicalValue`),
    /// Go and Python do: no signable bytes for a shape every verifier refuses.
    #[test]
    fn test_builders_refuse_malformed_identity_extensions() {
        let requirement = ApprovalRequirement {
            required_approvals: 1,
            require_hardware_key: false,
            allowed_aaguids: vec![],
            requester_cannot_approve: false,
            signer_class: "human".into(),
            excluded_signer_dids: None,
            require_enrolled_device: None,
            require_post_quantum: None,
        };
        for bad in ["", "did:", "not-a-did", "did:with space"] {
            let requester = RequesterIdentity {
                did: "did:r".into(),
                attestation: None,
                credential_issuer_did: Some(bad.into()),
            };
            let err = canonical_intent_payload(
                "t",
                "a",
                "d",
                &serde_json::json!({}),
                &requester,
                &requirement,
                "n",
                "2027-01-01T00:00:00.000Z",
            )
            .expect_err("malformed issuer");
            assert_eq!(err, "credentialIssuerDid must be a valid DID");
            let excluded = ApprovalRequirement {
                excluded_signer_dids: Some(vec!["did:a".into(), bad.into()]),
                ..requirement.clone()
            };
            let plain = RequesterIdentity {
                credential_issuer_did: None,
                ..requester.clone()
            };
            let err = canonical_offline_intent_payload_with_tenant(
                "t",
                "a",
                "d",
                &serde_json::json!({}),
                &plain,
                &excluded,
                "n",
                "2026-01-01T00:00:00.000Z",
                "2027-01-01T00:00:00.000Z",
                None,
            )
            .expect_err("malformed exclusions");
            assert_eq!(err, "excludedSignerDids must be a DID array");
        }
    }

    /// DIV §4.3.2 "Enrolled approver devices": a present `requireEnrolledDevice` is `true` or
    /// malformed. `false`, `null` and any non-boolean all bind as `Some(false)`, which the verifiers
    /// refuse with the reference's reason rather than dropping or failing the whole parse.
    #[test]
    fn test_require_enrolled_device_binds_present_values() {
        let base = r#"{"requiredApprovals":1,"requireHardwareKey":false,"allowedAaguids":[],"requesterCannotApprove":false,"signerClass":"human""#;
        let parse = |tail: &str| -> ApprovalRequirement {
            serde_json::from_str(&format!("{base}{tail}}}")).unwrap()
        };
        assert_eq!(parse("").require_enrolled_device, None);
        assert_eq!(
            parse(r#","requireEnrolledDevice":true"#).require_enrolled_device,
            Some(true)
        );
        for malformed in ["false", "null", r#""yes""#, "1", "[true]"] {
            let requirement = parse(&format!(r#","requireEnrolledDevice":{malformed}"#));
            assert_eq!(
                requirement.require_enrolled_device,
                Some(false),
                "{malformed}"
            );
            assert_eq!(
                check_enrolled_device_structure(&requirement, true),
                Err(ENROLLED_DEVICE_MALFORMED_REASON.to_string()),
                "{malformed}"
            );
        }
        let required = parse(r#","requireEnrolledDevice":true"#);
        assert_eq!(check_enrolled_device_structure(&required, true), Ok(()));
        assert_eq!(
            check_enrolled_device_structure(&required, false),
            Err(ENROLLED_DEVICE_ORDINARY_ONLY_REASON.to_string())
        );
    }

    /// The builders emit `requireEnrolledDevice` only as `true`, only on the ordinary intent kind,
    /// and never with a hardware requirement — the reference's `enrolledDeviceField`.
    #[test]
    fn test_builders_gate_require_enrolled_device() {
        let requester = RequesterIdentity {
            did: "did:r".into(),
            attestation: None,
            credential_issuer_did: None,
        };
        let base = ApprovalRequirement {
            required_approvals: 1,
            require_hardware_key: false,
            allowed_aaguids: vec![],
            requester_cannot_approve: false,
            signer_class: "human".into(),
            excluded_signer_dids: None,
            require_enrolled_device: None,
            require_post_quantum: None,
        };
        let intent = |requirement: &ApprovalRequirement| {
            canonical_intent_payload_with_tenant(
                "t",
                "a",
                "d",
                &serde_json::json!({}),
                &requester,
                requirement,
                "n",
                "2027-01-01T00:00:00.000Z",
                None,
            )
        };
        let with = |value: Option<bool>| ApprovalRequirement {
            require_enrolled_device: value,
            ..base.clone()
        };
        let absent = intent(&base).unwrap();
        // `false` is never emitted: one policy, one encoding.
        assert_eq!(intent(&with(Some(false))).unwrap(), absent);
        assert!(!absent.contains("requireEnrolledDevice"));
        assert!(intent(&with(Some(true)))
            .unwrap()
            .contains(r#""requireEnrolledDevice":true,"requireHardwareKey":false"#));
        for hardware in [
            ApprovalRequirement {
                require_hardware_key: true,
                ..with(Some(true))
            },
            ApprovalRequirement {
                allowed_aaguids: vec!["00112233-4455-6677-8899-aabbccddeeff".into()],
                ..with(Some(true))
            },
        ] {
            assert_eq!(
                intent(&hardware),
                Err(ENROLLED_DEVICE_WITH_HARDWARE_REASON.to_string())
            );
        }
        let device = with(Some(true));
        let params = serde_json::json!({});
        let ordinary_only = Err(ENROLLED_DEVICE_ORDINARY_ONLY_REASON.to_string());
        assert_eq!(
            canonical_offline_intent_payload_with_tenant(
                "t",
                "a",
                "d",
                &params,
                &requester,
                &device,
                "n",
                "2026-01-01T00:00:00.000Z",
                "2027-01-01T00:00:00.000Z",
                None,
            ),
            ordinary_only
        );
        assert_eq!(
            canonical_delegation_payload_with_tenant(
                "t",
                "a",
                "d",
                &params,
                &requester,
                &device,
                &["did:a".to_string()],
                1,
                "n",
                "2026-01-01T00:00:00.000Z",
                "2027-01-01T00:00:00.000Z",
                None,
            ),
            ordinary_only
        );
        assert_eq!(
            canonical_agent_authority_payload_with_parent_and_tenant(
                "t",
                &["deploy".to_string()],
                "d",
                "did:intyga:agent:a",
                &requester,
                &device,
                "n",
                "2026-01-01T00:00:00.000Z",
                "2027-01-01T00:00:00.000Z",
                None,
                None,
            ),
            ordinary_only
        );
        // The agent intent is a `div-intent-verification` too, so it carries the field.
        assert!(canonical_agent_intent_payload(
            "t",
            "a",
            "d",
            &params,
            &requester,
            &device,
            "n",
            "2027-01-01T00:00:00.000Z",
            &serde_json::json!({}),
        )
        .unwrap()
        .contains(r#""requireEnrolledDevice":true"#));
    }

    /// The step-3e list half follows the reference's order: absent, malformed entry, empty.
    #[test]
    fn test_enrolled_device_key_list_order() {
        let (_, mut expected) = signed_receipt();
        assert_eq!(
            enrolled_device_fingerprints(&expected),
            Err(ENROLLED_DEVICE_KEYS_REQUIRED_REASON.to_string())
        );
        expected.enrolled_device_keys = Some(Vec::new());
        assert_eq!(
            enrolled_device_fingerprints(&expected),
            Err(ENROLLED_DEVICE_KEYS_REQUIRED_REASON.to_string())
        );
        expected.enrolled_device_keys = Some(vec![String::new()]);
        assert_eq!(
            enrolled_device_fingerprints(&expected),
            Err(ENROLLED_DEVICE_KEYS_MALFORMED_REASON.to_string())
        );
    }

    /// DIV §5 step 3d (H1). The fixture's signed requirement is 1-of-1 with no four-eyes rule — the
    /// shape a single approver who is also the requester can compose alone. Without a floor it
    /// verifies (legacy behaviour, pinned); under the relying party's own stricter rule it is refused
    /// before any signature is counted, and an equal floor still passes.
    #[test]
    fn test_requirement_floor_refuses_weaker_signed_requirement() {
        let (receipt, mut expected) = signed_receipt();
        assert!(verify_approval_receipt(&receipt, &expected).is_ok());
        for floor in [
            RequirementFloor {
                required_approvals: 3,
                requester_cannot_approve: true,
                require_hardware_key: false,
                excluded_signer_dids: None,
                require_enrolled_device: false,
                require_post_quantum: false,
            },
            RequirementFloor {
                required_approvals: 1,
                requester_cannot_approve: true,
                require_hardware_key: false,
                excluded_signer_dids: None,
                require_enrolled_device: false,
                require_post_quantum: false,
            },
            RequirementFloor {
                required_approvals: 1,
                requester_cannot_approve: false,
                require_hardware_key: true,
                excluded_signer_dids: None,
                require_enrolled_device: false,
                require_post_quantum: false,
            },
        ] {
            expected.requirement = Some(floor.clone());
            let err = verify_approval_receipt(&receipt, &expected)
                .expect_err("a weaker signed requirement must be refused");
            assert!(err.contains(WEAKER_REQUIREMENT_REASON), "{floor:?}: {err}");
        }
        expected.requirement = Some(RequirementFloor {
            required_approvals: 0,
            ..Default::default()
        });
        let err = verify_approval_receipt(&receipt, &expected).expect_err("malformed floor");
        assert!(err.contains("malformed"), "{err}");
        expected.requirement = Some(RequirementFloor {
            required_approvals: 1,
            ..Default::default()
        });
        assert!(verify_approval_receipt(&receipt, &expected).is_ok());
        expected.requirement = Some(RequirementFloor {
            required_approvals: 1,
            excluded_signer_dids: Some(Vec::new()),
            ..Default::default()
        });
        let err = verify_approval_receipt(&receipt, &expected)
            .expect_err("an explicitly present exclusion floor requires a signed field");
        assert!(err.contains(WEAKER_REQUIREMENT_REASON), "{err}");
        // A malformed floor DID fails closed as malformed, before any comparison (the reference's
        // validSignerExclusions); duplicates are covered by the set check, not refused.
        for bad in ["", "did:", "not-a-did", "did:ex:with space"] {
            expected.requirement = Some(RequirementFloor {
                required_approvals: 9,
                excluded_signer_dids: Some(vec![bad.to_string()]),
                ..Default::default()
            });
            let err =
                verify_approval_receipt(&receipt, &expected).expect_err("malformed floor DID");
            assert!(err.contains("malformed"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn test_requirement_floor_accepts_duplicate_excluded_dids() {
        let signed = ApprovalRequirement {
            required_approvals: 1,
            signer_class: "human".into(),
            excluded_signer_dids: Some(vec!["did:ex:a".into()]),
            ..Default::default()
        };
        let floor = RequirementFloor {
            required_approvals: 1,
            excluded_signer_dids: Some(vec!["did:ex:a".into(), "did:ex:a".into()]),
            ..Default::default()
        };
        assert_eq!(check_requirement_floor(&signed, Some(&floor)), Ok(()));
    }

    /// The same floor binds a delegation's SEALING requirement to the ordinary rule (DIV §5a.5).
    #[test]
    fn test_requirement_floor_applies_to_delegation_seal() {
        let (receipt, mut expected) = signed_delegation_receipt();
        let opts = VerifyOptions {
            as_of_unix_secs: parse_rfc3339_utc_secs("2026-01-01T12:00:00Z"),
            ..Default::default()
        };
        assert!(verify_delegation(&receipt, &expected, &opts).is_ok());
        expected.requirement = Some(RequirementFloor {
            required_approvals: 2,
            ..Default::default()
        });
        let err = verify_delegation(&receipt, &expected, &opts).expect_err("weaker seal");
        assert!(err.contains(WEAKER_REQUIREMENT_REASON), "{err}");
    }

    #[test]
    fn test_valid_signature_verifies_with_raw_p1363() {
        // Same key/message, but present the signature as raw 64-byte r‖s.
        let (mut receipt, expected) = signed_receipt();
        let sk = test_signing_key();
        let sig: Signature = sk.sign(receipt.canonical_payload.as_bytes());
        receipt.signature = Some(STANDARD.encode(sig.to_bytes()));
        assert!(verify_approval_receipt(&receipt, &expected).is_ok());
    }

    #[test]
    fn test_forged_signature_is_rejected() {
        let (mut receipt, expected) = signed_receipt();
        receipt.signature = Some(STANDARD.encode(b"forged-signature-total-garbage"));
        assert!(verify_approval_receipt(&receipt, &expected).is_err());
    }

    /// DIV §4.3.2 / §5-step-3a: the signerClass registry fails closed. An unrecognized class must
    /// never verify as if it were human-approved, and a payload with no class predates the field
    /// and cannot be verified by this version. Both receipts are GENUINELY signed, which pins that
    /// the refusal is the registry rule rather than a broken signature.
    #[test]
    fn test_signer_class_registry_fails_closed() {
        for (class, want) in [
            ("delegated-agent", "does not recognize"),
            ("", "missing signerClass"),
        ] {
            let requester = RequesterIdentity {
                did: "did:intyga:service:deploy-pipeline".to_string(),
                attestation: None,
                credential_issuer_did: None,
            };
            let params = json!({ "environment": "staging" });
            let requirement = ApprovalRequirement {
                signer_class: class.to_string(),
                ..default_requirement()
            };
            let canonical = canonical_intent_payload(
                "prod-db-cluster-01",
                "deleteDatabase",
                "Delete staging database",
                &params,
                &requester,
                &requirement,
                "c_8f91a2",
                "2999-01-01T00:00:00.000Z",
            )
            .expect("canonicalize fixture payload");
            let sk = test_signing_key();
            let sig: Signature = sk.sign(canonical.as_bytes());
            let spki = sk.verifying_key().to_public_key_der().expect("encode SPKI");
            let (mut receipt, mut expected) = signed_receipt();
            receipt.canonical_payload = canonical;
            receipt.signature = Some(STANDARD.encode(sig.to_der().as_bytes()));
            expected.approvers =
                ApproverTrustAnchor::PublicKeys(vec![STANDARD.encode(spki.as_bytes())]);
            let err = verify_approval_receipt(&receipt, &expected)
                .expect_err(&format!("signerClass {class:?} must be refused"));
            assert!(
                err.contains(want),
                "signerClass {class:?}: refused for the wrong reason: {err}"
            );
        }
    }

    #[test]
    fn test_valid_signature_wrong_key_is_rejected() {
        // A well-formed signature that simply was not made over this payload:
        // flip the signed message but keep the (now stale) signature.
        let (mut receipt, expected) = signed_receipt();
        let sk = test_signing_key();
        let other: Signature = sk.sign(b"a completely different message");
        receipt.signature = Some(STANDARD.encode(other.to_der().as_bytes()));
        // The failure is now reported through the quorum, which names the underlying reason.
        let err = verify_approval_receipt(&receipt, &expected).expect_err("must not verify");
        assert!(
            err.contains("does not verify against the trusted signer key"),
            "unexpected reason: {err}"
        );
    }

    #[test]
    fn test_tampered_params_are_rejected() {
        // Approver signed environment=staging; relying party checks production.
        let (receipt, base) = signed_receipt();
        let expected = Expected {
            requirement: None,
            target: "prod-db-cluster-01".to_string(),
            nonce: "c_8f91a2".to_string(),
            action_type: "deleteDatabase".to_string(),
            params: json!({ "environment": "production" }),
            requester_did: None,
            approvers: base.approvers,
            tenant_id: None,
            enrolled_device_keys: None,
        };
        assert_eq!(
            verify_approval_receipt(&receipt, &expected),
            Err("target/params/actionType do not match what was approved".to_string())
        );
    }

    #[test]
    fn test_auto_approved_is_refused() {
        let (mut receipt, expected) = signed_receipt();
        receipt.sig_alg = Some("AUTO_APPROVED".to_string());
        assert_eq!(
            verify_approval_receipt(&receipt, &expected),
            Err(AUTO_APPROVED_REFUSED.to_string())
        );
    }

    // Drive the current-version receipts from the shared cross-language golden vectors
    // (packages/mcp-schemas/vectors/canonical-vectors.json), the same file the Python and TS
    // suites consume. The verifier targets the single current canonical version; legacy v2 and
    // WebAuthn vectors are skipped here (WebAuthn is exercised separately).
    #[test]
    fn test_shared_golden_receipt_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/vectors/canonical-vectors.json"
        );
        let raw = std::fs::read_to_string(path).expect("read golden vectors");
        let doc: Value = serde_json::from_str(&raw).expect("parse golden vectors");
        let receipts = doc["receipts"].as_array().expect("receipts array");

        let mut checked = 0;
        for entry in receipts {
            let name = entry["name"].as_str().unwrap_or("<unnamed>");
            let sig_alg = entry["receipt"]["sigAlg"].as_str().unwrap_or("");
            let canonical = entry["receipt"]["canonicalPayload"].as_str().unwrap_or("");
            // Skip WebAuthn (tested separately) and any non-current canonical version.
            if sig_alg == "WEBAUTHN"
                || (sig_alg != "AUTO_APPROVED" && canonical_version(canonical) != DIV_VERSION)
            {
                continue;
            }
            let receipt: ApprovalReceipt =
                serde_json::from_value(entry["receipt"].clone()).expect("deserialize receipt");
            let expect_ok = entry["expectOk"].as_bool().unwrap_or(false);

            let expected = Expected {
                requirement: None,
                target: receipt.target.clone().unwrap_or_default(),
                nonce: parse_nonce(&receipt.canonical_payload),
                action_type: receipt.action_type.clone().unwrap_or_default(),
                params: receipt.params.clone(),
                // For a golden vector the committed file is the enrollment record, so pinning its
                // key is the legitimate resolution step — it still comes from outside the verifier.
                requester_did: None,
                approvers: ApproverTrustAnchor::PublicKeys(vec![receipt
                    .signer_public_key
                    .clone()
                    .unwrap_or_default()]),
                tenant_id: None,
                enrolled_device_keys: None,
            };

            let result = verify_approval_receipt(&receipt, &expected);
            assert_eq!(
                result.is_ok(),
                expect_ok,
                "vector '{}' expected ok={} but got {:?}",
                name,
                expect_ok,
                result
            );
            // A DEWP §4.7 statement must be refused for being one, not for a later step.
            if name == "execution-evidence-refused-by-approval-verifier" {
                let err = result.clone().expect_err("must be refused");
                assert!(
                    err.contains("execution-evidence statement"),
                    "{name}: {err}"
                );
            }
            // Pinning the REASON, not just the refusal: `0 >= 0` makes DIV §5 step 7 true with
            // nothing counted, so this receipt can be refused for the right rule or for none.
            if name == "zero-required-approvals-refused" {
                let err = result.clone().expect_err("must be refused");
                assert!(
                    err.contains("requiredApprovals must be an integer of at least 1"),
                    "{name}: refused for the wrong rule ({err})"
                );
            }
            checked += 1;
        }
        assert!(
            checked >= 3,
            "expected to exercise the current-version vectors, ran {}",
            checked
        );
    }

    /// Byte-parity for the SEALED BREAK-GLASS builder against the shared golden vectors.
    ///
    /// The receipts test above exercises verification; this one pins the CANONICALIZATION, which is
    /// where a port silently diverges. A Rust build that emits different bytes would produce tokens
    /// no TypeScript relying party can verify — and the failure would look like tampering.
    /// Shared helper: read one requirement out of a golden vector case.
    fn vector_requirement(i: &Value) -> ApprovalRequirement {
        ApprovalRequirement {
            required_approvals: i["requirement"]["requiredApprovals"].as_u64().unwrap_or(1) as u32,
            require_hardware_key: i["requirement"]["requireHardwareKey"]
                .as_bool()
                .unwrap_or(false),
            allowed_aaguids: i["requirement"]["allowedAaguids"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            requester_cannot_approve: i["requirement"]["requesterCannotApprove"]
                .as_bool()
                .unwrap_or(false),
            signer_class: i["requirement"]["signerClass"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            excluded_signer_dids: i["requirement"]
                .get("excludedSignerDids")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                }),
            // Present-or-absent, as the reference spreads it (DIV §4.3.2).
            require_enrolled_device: i["requirement"]
                .get("requireEnrolledDevice")
                .map(|value| value == &Value::Bool(true)),
            // ADR 032: the same shape.
            require_post_quantum: i["requirement"]
                .get("requirePostQuantum")
                .map(|value| value == &Value::Bool(true)),
        }
    }

    fn golden_vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/vectors/canonical-vectors.json"
        );
        let raw = std::fs::read_to_string(path).expect("read golden vectors");
        serde_json::from_str(&raw).expect("parse golden vectors")
    }

    /// A case's committed evaluation time (DIV §5a.3 rule 3). Panics rather than defaulting to the
    /// wall clock: a missing `asOf` would silently restore the position-blind behaviour these
    /// vectors pin against.
    fn vector_as_of(name: &str, case: &Value) -> i64 {
        case["asOf"]
            .as_str()
            .and_then(parse_rfc3339_utc_secs)
            .unwrap_or_else(|| panic!("{name}: vector carries no usable asOf"))
    }

    /// Runs the canonicalizer against the same `stableStringify` cases the TypeScript and Python
    /// suites use. This port implements its own `stable_stringify` but never checked it against the
    /// shared file — the receipts happen to exercise none of the awkward inputs, which is how a
    /// whole-valued-float divergence survived.
    ///
    /// NOTE what this CANNOT catch: JSON has no int/float distinction, so `100.0` in the vector file
    /// round-trips to an integer-typed `Value` here. The f64 path is pinned by
    /// `test_stable_stringify_whole_floats_match_javascript`, which builds the value in Rust.
    #[test]
    fn test_shared_stable_stringify_vectors() {
        let doc = golden_vectors();
        let cases = doc["stableStringify"]
            .as_array()
            .expect("canonical-vectors.json carries no stableStringify cases");
        assert!(!cases.is_empty());
        for c in cases {
            let got = stable_stringify(&c["value"]).expect("vector value must canonicalize");
            assert_eq!(
                got,
                c["expected"].as_str().unwrap(),
                "stableStringify[{}]",
                c["name"]
            );
        }
    }

    /// Pins the OFFLINE APPROVAL canonicalization against the shared vectors. This is where a port
    /// silently diverges: a Rust build emitting different bytes could not verify an approval any
    /// TypeScript relying party produced, and the failure would look like tampering rather than drift.
    #[test]
    fn offline_intent_canonical_parity() {
        let doc = golden_vectors();
        let cases = doc["offlineIntentPayloads"]
            .as_array()
            .expect("offlineIntentPayloads array");
        assert!(!cases.is_empty(), "no offline-approval vectors present");

        for case in cases {
            let i = &case["input"];
            let requester: RequesterIdentity =
                serde_json::from_value(i["requester"].clone()).expect("requester");
            let got = canonical_offline_intent_payload(
                i["target"].as_str().unwrap_or_default(),
                i["actionType"].as_str().unwrap_or_default(),
                i["actionDescription"].as_str().unwrap_or_default(),
                &i["params"],
                &requester,
                &vector_requirement(i),
                i["nonce"].as_str().unwrap_or_default(),
                i["challengedAt"].as_str().unwrap_or_default(),
                i["expiresAt"].as_str().unwrap_or_default(),
            )
            .expect("canonicalize offline vector");
            assert_eq!(got, case["expected"].as_str().unwrap_or_default());
            assert!(got.contains("\"type\":\"div-offline-intent\""));
        }
    }

    /// Pins the DELEGATION canonicalization, including that `delegatedTo` is canonicalized as a SET.
    /// The vector input is deliberately unsorted, so this is what proves the sort.
    #[test]
    fn delegation_canonical_parity() {
        let doc = golden_vectors();
        let cases = doc["delegationPayloads"]
            .as_array()
            .expect("delegationPayloads array");
        assert!(!cases.is_empty(), "no delegation vectors present");

        for case in cases {
            let i = &case["input"];
            let requester: RequesterIdentity =
                serde_json::from_value(i["requester"].clone()).expect("requester");
            let delegated_to: Vec<String> = i["delegatedTo"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let got = canonical_delegation_payload(
                i["target"].as_str().unwrap_or_default(),
                i["actionType"].as_str().unwrap_or_default(),
                i["actionDescription"].as_str().unwrap_or_default(),
                &i["params"],
                &requester,
                &vector_requirement(i),
                &delegated_to,
                i["delegatedQuorum"].as_i64().unwrap_or(0),
                i["nonce"].as_str().unwrap_or_default(),
                i["sealedAt"].as_str().unwrap_or_default(),
                i["expiresAt"].as_str().unwrap_or_default(),
            )
            .expect("canonicalize delegation vector");
            assert_eq!(got, case["expected"].as_str().unwrap_or_default());
            assert!(got.contains("\"type\":\"div-delegation\""));
            assert!(got.contains(
                // UTF-16 code-unit order: U+1F600 before U+FFFD, where a UTF-8 byte sort puts it after.
                "\"delegatedTo\":[\"did:intyga:sre-a\",\"did:intyga:sre-c\",\"did:intyga:sre-\u{1F600}\",\"did:intyga:sre-\u{FFFD}\"]"
            ));
        }
    }

    /// The property that matters more than parity: the payload kinds must never produce the same bytes
    /// for the same action. If they could, an out-of-band approval would be indistinguishable from a
    /// gateway-mediated one, and an ordinary approval could be replayed as an offline one.
    #[test]
    fn payload_kinds_never_collide() {
        let doc = golden_vectors();
        for case in doc["offlineIntentPayloads"].as_array().unwrap() {
            let i = &case["input"];
            let requester: RequesterIdentity =
                serde_json::from_value(i["requester"].clone()).expect("requester");
            let req = vector_requirement(i);
            let offline = canonical_offline_intent_payload(
                i["target"].as_str().unwrap_or_default(),
                i["actionType"].as_str().unwrap_or_default(),
                i["actionDescription"].as_str().unwrap_or_default(),
                &i["params"],
                &requester,
                &req,
                i["nonce"].as_str().unwrap_or_default(),
                i["challengedAt"].as_str().unwrap_or_default(),
                i["expiresAt"].as_str().unwrap_or_default(),
            )
            .expect("canonicalize offline vector");
            let intent = canonical_intent_payload(
                i["target"].as_str().unwrap_or_default(),
                i["actionType"].as_str().unwrap_or_default(),
                i["actionDescription"].as_str().unwrap_or_default(),
                &i["params"],
                &requester,
                &req,
                i["nonce"].as_str().unwrap_or_default(),
                i["expiresAt"].as_str().unwrap_or_default(),
            )
            .expect("canonicalize intent vector");
            assert_ne!(offline, intent, "offline and intent payloads must differ");
        }
    }

    fn canonical_version(canonical: &str) -> i64 {
        serde_json::from_str::<Value>(canonical)
            .ok()
            .and_then(|v| v.get("v").and_then(Value::as_i64))
            .unwrap_or(0)
    }

    fn parse_nonce(canonical: &str) -> String {
        serde_json::from_str::<Value>(canonical)
            .ok()
            .and_then(|v| v.get("nonce").and_then(|n| n.as_str().map(String::from)))
            .unwrap_or_default()
    }

    // ── WebAuthn: shared cross-language golden fixture ──────────────────────────────
    // packages/mcp-schemas/vectors/webauthn-vector.json is generated by an authenticator
    // simulation and validated by the Python reference verifier; Go and Rust must agree.
    struct WaVector {
        rp_id: String,
        origin: String,
        expected: Expected,
        receipt: ApprovalReceipt,
    }

    fn load_webauthn_vector() -> WaVector {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/vectors/webauthn-vector.json"
        );
        let raw = std::fs::read_to_string(path).expect("read webauthn vector");
        let doc: Value = serde_json::from_str(&raw).expect("parse webauthn vector");
        let receipt: ApprovalReceipt =
            serde_json::from_value(doc["receipt"].clone()).expect("deserialize receipt");
        let expected = Expected {
            requirement: None,
            target: doc["expected"]["target"].as_str().unwrap().to_string(),
            nonce: doc["expected"]["nonce"].as_str().unwrap().to_string(),
            action_type: doc["expected"]["actionType"].as_str().unwrap().to_string(),
            params: doc["expected"]["params"].clone(),
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![receipt
                .signer_public_key
                .clone()
                .unwrap_or_default()]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        WaVector {
            rp_id: doc["rpId"].as_str().unwrap().to_string(),
            origin: doc["origin"].as_str().unwrap().to_string(),
            expected,
            receipt,
        }
    }

    fn wa_opts(origin: Option<&str>, rp_id: Option<&str>) -> VerifyOptions {
        VerifyOptions {
            expected_origin: origin.map(String::from),
            expected_rp_id: rp_id.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn test_webauthn_valid_vector() {
        let v = load_webauthn_vector();
        let res = verify_approval_receipt_with_options(
            &v.receipt,
            &v.expected,
            &wa_opts(Some(&v.origin), Some(&v.rp_id)),
        );
        assert!(res.is_ok(), "valid WebAuthn receipt should verify");
    }

    #[test]
    fn test_webauthn_rejects_wrong_origin() {
        let v = load_webauthn_vector();
        let res = verify_approval_receipt_with_options(
            &v.receipt,
            &v.expected,
            &wa_opts(Some("https://evil.example.com"), Some(&v.rp_id)),
        );
        assert!(res.is_err(), "wrong origin must not verify");
    }

    #[test]
    fn test_webauthn_rejects_wrong_rp_id() {
        let v = load_webauthn_vector();
        let res = verify_approval_receipt_with_options(
            &v.receipt,
            &v.expected,
            &wa_opts(Some(&v.origin), Some("evil.example.com")),
        );
        assert!(res.is_err(), "wrong RP ID must not verify");
    }

    #[test]
    fn test_webauthn_fails_closed_without_pinning() {
        let v = load_webauthn_vector();
        let res = verify_approval_receipt_with_options(
            &v.receipt,
            &v.expected,
            &VerifyOptions::default(),
        );
        assert!(
            res.is_err(),
            "WebAuthn must fail closed without origin/rp_id"
        );
    }

    #[test]
    fn test_webauthn_rejects_forged_signature() {
        let mut v = load_webauthn_vector();
        v.receipt.signature = Some(STANDARD.encode(b"forged-signature-total-garbage"));
        let res = verify_approval_receipt_with_options(
            &v.receipt,
            &v.expected,
            &wa_opts(Some(&v.origin), Some(&v.rp_id)),
        );
        assert!(res.is_err(), "forged WebAuthn signature must not verify");
    }

    #[test]
    fn test_webauthn_rejects_tampered_params() {
        let v = load_webauthn_vector();
        let tampered = Expected {
            requirement: None,
            target: v.expected.target.clone(),
            nonce: v.expected.nonce.clone(),
            action_type: v.expected.action_type.clone(),
            params: json!({ "amount": 999999 }),
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![v
                .receipt
                .signer_public_key
                .clone()
                .unwrap_or_default()]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        let res = verify_approval_receipt_with_options(
            &v.receipt,
            &tampered,
            &wa_opts(Some(&v.origin), Some(&v.rp_id)),
        );
        assert!(res.is_err(), "tampered params must not verify");
    }

    /// `receipt.params`, like `receipt.target` and `receipt.action_type`, is an unsigned echo of the
    /// payload (DIV §4.4.1). Whoever holds a receipt can edit it: rewriting it to match a swapped
    /// action must not make the swap verify, and rewriting it alone changes nothing.
    #[test]
    fn test_webauthn_edited_params_echo_cannot_carry_a_swapped_action() {
        const MISMATCH: &str = "target/params/actionType do not match what was approved";
        let v = load_webauthn_vector();
        let opts = wa_opts(Some(&v.origin), Some(&v.rp_id));
        let params = json!({ "amount": 99999 });

        let mut receipt = v.receipt.clone();
        let mut expected = load_webauthn_vector().expected;
        receipt.params = params.clone();
        expected.params = params;
        let res = verify_approval_receipt_with_options(&receipt, &expected, &opts);
        assert_eq!(res, Err(MISMATCH.to_string()));

        receipt.target = Some("prod-payments-eu".to_string());
        receipt.action_type = Some("payments.refund".to_string());
        expected.target = "prod-payments-eu".to_string();
        expected.action_type = "payments.refund".to_string();
        let res = verify_approval_receipt_with_options(&receipt, &expected, &opts);
        assert_eq!(res, Err(MISMATCH.to_string()));

        // The refusal comes from the caller's own values, not from the edit.
        let res = verify_approval_receipt_with_options(&receipt, &v.expected, &opts);
        assert!(res.is_ok(), "{res:?}");
    }

    /// The no-rule-matched policy: single-sig, no hardware requirement, no four-eyes.
    fn default_requirement() -> ApprovalRequirement {
        ApprovalRequirement {
            required_approvals: 1,
            require_hardware_key: false,
            allowed_aaguids: vec![],
            requester_cannot_approve: false,
            signer_class: "human".to_string(),
            excluded_signer_dids: None,
            require_enrolled_device: None,
            require_post_quantum: None,
        }
    }

    #[test]
    fn test_canonical_intent_parity() {
        let params = json!({
            "zeta": 1,
            "alpha": 2,
            "mid": { "z": 1, "a": 2 }
        });
        let requester = RequesterIdentity {
            did: "did:intyga:service:deploy-pipeline".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        // Deliberately UNSORTED allowedAaguids: the builder sorts, and this pins that it does.
        let requirement = ApprovalRequirement {
            required_approvals: 2,
            require_hardware_key: true,
            allowed_aaguids: vec!["b-aaguid".to_string(), "a-aaguid".to_string()],
            requester_cannot_approve: true,
            signer_class: "human".to_string(),
            excluded_signer_dids: None,
            require_enrolled_device: None,
            require_post_quantum: None,
        };
        let got = canonical_intent_payload(
            "prod-db-cluster-01",
            "deleteDatabase",
            "Delete staging database",
            &params,
            &requester,
            &requirement,
            "c_8f91a2",
            "2026-07-23T19:30:00Z",
        )
        .expect("canonicalize");
        // Strict RFC 8785 JCS: every key sorted; type/version last. Byte-for-byte the string the TS
        // reference implementation (@intyga/mcp-schemas) emits for the same input.
        let expected = r#"{"actionType":"deleteDatabase","display":"Delete staging database","evidence":null,"expiresAt":"2026-07-23T19:30:00Z","nonce":"c_8f91a2","params":{"alpha":2,"mid":{"a":2,"z":1},"zeta":1},"requester":{"attestation":null,"did":"did:intyga:service:deploy-pipeline"},"requirement":{"allowedAaguids":["a-aaguid","b-aaguid"],"requesterCannotApprove":true,"requireHardwareKey":true,"requiredApprovals":2,"signerClass":"human"},"target":"prod-db-cluster-01","type":"div-intent-verification","v":1}"#;
        assert_eq!(got, expected);
    }

    #[test]
    fn tenant_v2_builders_and_binding_preserve_legacy_v1() {
        let requester = RequesterIdentity {
            did: "did:example:human".into(),
            attestation: None,
            credential_issuer_did: None,
        };
        let requirement = ApprovalRequirement {
            required_approvals: 1,
            ..Default::default()
        };
        let legacy = canonical_intent_payload(
            "target",
            "act",
            "Act",
            &json!({}),
            &requester,
            &requirement,
            "n",
            "2026-10-10T00:00:00Z",
        )
        .unwrap();
        let bound = canonical_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &json!({}),
            &requester,
            &requirement,
            "n",
            "2026-10-10T00:00:00Z",
            Some("tenant-alpha"),
        )
        .unwrap();
        let v1: Value = serde_json::from_str(&legacy).unwrap();
        let v2: Value = serde_json::from_str(&bound).unwrap();
        assert_eq!(v1["v"], DIV_VERSION);
        assert!(v1.get("tenantId").is_none());
        assert_eq!(v2["v"], DIV_TENANT_VERSION);
        assert_eq!(v2["tenantId"], "tenant-alpha");
        assert_eq!(check_tenant_binding(&v1, None), Ok(None));
        assert!(check_tenant_binding(&v1, Some("tenant-alpha")).is_err());
        assert!(check_tenant_binding(&v2, None).is_err());
        assert!(check_tenant_binding(&v2, Some("tenant-beta")).is_err());
        assert_eq!(
            check_tenant_binding(&v2, Some("tenant-alpha")),
            Ok(Some("tenant-alpha".into()))
        );
        assert!(canonical_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &json!({}),
            &requester,
            &requirement,
            "n",
            "2026-10-10T00:00:00Z",
            Some("")
        )
        .is_err());
        let offline = canonical_offline_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &json!({}),
            &requester,
            &requirement,
            "n",
            "2026-10-09T23:59:00Z",
            "2026-10-10T00:00:00Z",
            Some("tenant-alpha"),
        )
        .unwrap();
        let delegation = canonical_delegation_payload_with_tenant(
            "target",
            "act",
            "Act",
            &json!({}),
            &requester,
            &requirement,
            &["did:example:delegate".into()],
            1,
            "n",
            "2026-10-09T23:59:00Z",
            "2026-10-10T00:00:00Z",
            Some("tenant-alpha"),
        )
        .unwrap();
        let authority = canonical_agent_authority_payload_with_parent_and_tenant(
            "target",
            &["act".into()],
            "Act",
            "did:example:agent",
            &requester,
            &requirement,
            "n",
            "2026-10-09T23:59:00Z",
            "2026-10-10T00:00:00Z",
            None,
            Some("tenant-alpha"),
        )
        .unwrap();
        let platform = canonical_platform_intent_payload_with_tenant(
            &"a".repeat(64),
            "rp.example",
            "subject-1",
            "2026-10-09T23:59:00Z",
            "2026-10-10T00:00:00Z",
            "n",
            Some("tenant-alpha"),
        )
        .unwrap();
        for payload in [offline, delegation, authority, platform] {
            let parsed: Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(parsed["v"], DIV_TENANT_VERSION);
            assert_eq!(parsed["tenantId"], "tenant-alpha");
        }
    }

    #[test]
    fn test_expiry_fail_closed_and_allow_expired() {
        // Build a receipt that expired in 2020.
        let requester = RequesterIdentity {
            did: "did:intyga:service:deploy-pipeline".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let params = json!({ "environment": "staging" });
        let canonical = canonical_intent_payload(
            "prod-db-cluster-01",
            "deleteDatabase",
            "Delete staging database",
            &params,
            &requester,
            &default_requirement(),
            "c_exp",
            "2020-01-01T00:00:00.000Z",
        )
        .expect("canonicalize");
        let sk = test_signing_key();
        let sig: Signature = sk.sign(canonical.as_bytes());
        let spki = sk.verifying_key().to_public_key_der().expect("encode SPKI");
        let receipt = ApprovalReceipt {
            canonical_payload: canonical,
            target: Some("prod-db-cluster-01".to_string()),
            action_type: Some("deleteDatabase".to_string()),
            action_description: "Delete staging database".to_string(),
            params: params.clone(),
            signer_did: None,
            signer_public_key: Some(STANDARD.encode(spki.as_bytes())),
            signature: Some(STANDARD.encode(sig.to_der().as_bytes())),
            sig_alg: Some("ES256".to_string()),
            authenticator_data: None,
            client_data_json: None,
            requester: Some(requester),
            signatures: None,
            verification_code: "1234".to_string(),
        };
        let expected = Expected {
            requirement: None,
            target: "prod-db-cluster-01".to_string(),
            nonce: "c_exp".to_string(),
            action_type: "deleteDatabase".to_string(),
            params,
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![STANDARD.encode(spki.as_bytes())]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        // Fail-closed by default.
        assert!(verify_approval_receipt(&receipt, &expected).is_err());
        // allow_expired accepts the otherwise-valid proof (audit re-verification).
        let opts = VerifyOptions {
            allow_expired: true,
            ..Default::default()
        };
        assert!(verify_approval_receipt_with_options(&receipt, &expected, &opts).is_ok());
    }

    #[test]
    fn test_rfc3339_parser() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2020-01-01T00:00:00.000Z"),
            Some(1_577_836_800)
        );
        assert_eq!(parse_rfc3339_utc_secs("not-a-date"), None);

        // A numeric offset is ACCEPTED and normalized to UTC. This assertion used to read
        // `..."+02:00"), None); // UTC only`, and that strictness was a real interoperability
        // defect rather than rigour: `Date.parse` in the TS reference and `time.RFC3339` in the Go
        // port both accept an offset, so a receipt they verify was refused here alone. An offset is
        // only a representation of an instant — normalizing loses nothing and gains parity.
        //
        // It mattered because the caller treated None as "skip the window check": a proof carrying
        // `+00:00` — which denotes UTC, so nothing is even irregular about it — jumped the
        // offline-window cap in this port while every other port enforced it.
        assert_eq!(
            parse_rfc3339_utc_secs("2020-01-01T00:00:00+02:00"),
            Some(1_577_829_600)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2020-01-01T00:00:00-02:00"),
            Some(1_577_844_000)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2020-01-01T00:00:00+00:00"),
            parse_rfc3339_utc_secs("2020-01-01T00:00:00Z"),
            "+00:00 and Z denote the same instant and must parse identically"
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2020-01-01T00:00:00.500+01:00"),
            Some(1_577_833_200)
        );

        // Malformed zones stay refused — and now that the caller fails closed on None, "refused"
        // means the verification is refused, not that the window check is skipped.
        assert_eq!(parse_rfc3339_utc_secs("2020-01-01T00:00:00+0200"), None);
        assert_eq!(parse_rfc3339_utc_secs("2020-01-01T00:00:00+99:00"), None);
        assert_eq!(parse_rfc3339_utc_secs("2020-01-01T00:00:00"), None);
        assert_eq!(parse_rfc3339_utc_secs("2020-01-01T00:00:00."), None);

        // One grammar in every port (DIV §6.2; 2026-09-27 review L15).
        assert_eq!(
            parse_rfc3339_utc_secs("2020-01-01T00:00:00.123456789Z"),
            Some(1_577_836_800)
        );
        assert!(parse_rfc3339_utc_secs("2028-02-29T00:00:00Z").is_some());
        for bad in [
            "2020-01-01t00:00:00z",
            "2020-01-01T00:00:00z",
            "2020-02-30T00:00:00Z",
            "2027-02-29T00:00:00Z",
            "2020-04-31T00:00:00Z",
            "2020-06-30T23:59:60Z",
            "2020-01-01T00:00:00,5Z",
            "2020-01-01T00:00:00.1234567891Z",
            "+020-01-01T00:00:00Z",
            "2020-+1-01T00:00:00Z",
            "2020-01-01T00:00:00+2:00",
        ] {
            assert_eq!(parse_rfc3339_utc_secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_key_shared_by_two_dids_counts_once() {
        let mut counted = std::collections::HashMap::new();
        assert_eq!(shared_key_problem(&mut counted, "AAEC", "did:a"), None);
        assert_eq!(shared_key_problem(&mut counted, "AAEC", "did:a"), None);
        assert!(shared_key_problem(&mut counted, "AAEC", "did:b").is_some());
        // Padded and unpadded spellings of the same bytes are one key.
        assert_eq!(shared_key_problem(&mut counted, "AAE=", "did:c"), None);
        assert!(shared_key_problem(&mut counted, "AAE", "did:d").is_some());
    }

    // ─── July 2026 audit regressions ────────────────────────────────────────

    /// DIV §5: opting in to AUTO_APPROVED waives the SIGNATURE requirement (steps 6-7), never the
    /// target-binding and expiry steps (8 and 9). The accept used to sit immediately after the nonce
    /// comparison, so a receipt was attested having proven only that its nonce matched — an agent
    /// holding a nonce could get a trivial action auto-approved and present it for a destructive one.
    #[test]
    fn test_auto_approved_still_binds_target_and_params() {
        let requester = RequesterIdentity {
            did: "did:intyga:service:agent".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        // What was actually approved: a harmless read on a sandbox, long expired.
        let approved_params = json!({ "path": "/tmp" });
        let canonical = canonical_intent_payload(
            "sandbox-cluster",
            "listFiles",
            "List files",
            &approved_params,
            &requester,
            &default_requirement(),
            "c_nonce_1",
            "2020-01-01T00:00:00.000Z",
        )
        .expect("canonicalize");
        let receipt = ApprovalReceipt {
            canonical_payload: canonical,
            target: Some("sandbox-cluster".to_string()),
            action_type: Some("listFiles".to_string()),
            action_description: "List files".to_string(),
            params: approved_params.clone(),
            signer_did: None,
            signer_public_key: None,
            signature: None,
            sig_alg: Some("AUTO_APPROVED".to_string()),
            authenticator_data: None,
            client_data_json: None,
            requester: Some(requester),
            signatures: None,
            verification_code: "1234".to_string(),
        };

        // What the relying party is about to execute: something else entirely.
        let destructive = Expected {
            requirement: None,
            target: "prod-db-cluster-01".to_string(),
            nonce: "c_nonce_1".to_string(),
            action_type: "deleteDatabase".to_string(),
            params: json!({ "environment": "production" }),
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        let opted_in = VerifyOptions {
            allow_auto_approved: true,
            ..Default::default()
        };
        assert!(
            verify_approval_receipt_with_options(&receipt, &destructive, &opted_in).is_err(),
            "auto-approved receipt for a DIFFERENT action must not verify"
        );

        let matching = Expected {
            requirement: None,
            target: "sandbox-cluster".to_string(),
            nonce: "c_nonce_1".to_string(),
            action_type: "listFiles".to_string(),
            params: approved_params,
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        // Refused by default even when the action lines up.
        assert!(verify_approval_receipt(&receipt, &matching).is_err());
        // Still expiry-checked once opted in.
        assert!(
            verify_approval_receipt_with_options(&receipt, &matching, &opted_in).is_err(),
            "a 2020-expired auto-approval must not verify"
        );
        // The genuine case: matching action, opted in, expiry waived for re-verification.
        let forensic = VerifyOptions {
            allow_auto_approved: true,
            allow_expired: true,
            ..Default::default()
        };
        assert!(verify_approval_receipt_with_options(&receipt, &matching, &forensic).is_ok());
    }

    /// Build a signed OFFLINE proof (DIV §5a.2) with the given window endpoints.
    fn signed_offline_receipt(
        challenged_at: &str,
        expires_at: &str,
    ) -> (ApprovalReceipt, Expected) {
        let requester = RequesterIdentity {
            did: "did:intyga:service:pipeline".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let params = json!({ "environment": "prod" });
        let canonical = canonical_offline_intent_payload(
            "prod-db",
            "deleteDatabase",
            "Drop prod",
            &params,
            &requester,
            &default_requirement(),
            "off-window-test",
            challenged_at,
            expires_at,
        )
        .expect("canonicalize offline fixture");
        let sk = test_signing_key();
        let sig: Signature = sk.sign(canonical.as_bytes());
        let spki = sk.verifying_key().to_public_key_der().expect("encode SPKI");
        let pub_b64 = STANDARD.encode(spki.as_bytes());

        let receipt = ApprovalReceipt {
            canonical_payload: canonical,
            target: Some("prod-db".to_string()),
            action_type: Some("deleteDatabase".to_string()),
            action_description: "Drop prod".to_string(),
            params: params.clone(),
            signer_did: Some("did:intyga:human:alice".to_string()),
            signer_public_key: Some(pub_b64.clone()),
            signature: Some(STANDARD.encode(sig.to_der().as_bytes())),
            sig_alg: Some("ES256".to_string()),
            authenticator_data: None,
            client_data_json: None,
            requester: Some(requester),
            signatures: None,
            verification_code: "1234".to_string(),
        };
        let expected = Expected {
            requirement: None,
            target: "prod-db".to_string(),
            nonce: "off-window-test".to_string(),
            action_type: "deleteDatabase".to_string(),
            params,
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec![pub_b64]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        (receipt, expected)
    }

    /// DIV §5a.3: the validity window is the ENTIRE revocation story for an offline proof, since an
    /// offline relying party has no channel to recall one. The cap used to sit inside
    /// `if let Some(expiry) = parse_rfc3339_utc_secs(&expires_at)`, so an unparseable value skipped
    /// it — and the only other place expiresAt is parsed is the expiry check, which `allow_expired`
    /// disables. `allow_offline + allow_expired` is the documented forensic re-verification mode and
    /// the only mode under which an offline proof is examined at all, so the window was unbounded.
    ///
    /// This port was the worst of the three affected: `+00:00` is valid RFC 3339 denoting UTC, and
    /// both the TS reference and the Go port accept it — only this parser did not, so a proof they
    /// would refuse for its window passed here.
    #[test]
    fn test_offline_window_refuses_unparseable_expiry() {
        let forensic = VerifyOptions {
            allow_offline: true,
            allow_expired: true,
            ..Default::default()
        };
        for expires_at in [
            "2036-01-01 00:00:00Z",
            "9999-99-99T99:99:99Z",
            "garbage",
            "2036-01-01T00:00:00",
        ] {
            let (receipt, expected) = signed_offline_receipt("2026-01-01T00:00:00Z", expires_at);
            let got = verify_approval_receipt_with_options(&receipt, &expected, &forensic);
            assert!(
                got.is_err(),
                "expiresAt {expires_at:?}: accepted a ~10-year window against a {MAX_OFFLINE_WINDOW_MINUTES}-minute cap"
            );
        }
    }

    #[test]
    fn test_offline_window_refuses_an_overlong_but_parseable_window() {
        let forensic = VerifyOptions {
            allow_offline: true,
            allow_expired: true,
            ..Default::default()
        };
        // The exact string that passed before: valid RFC 3339, ten years wide, non-Z offset.
        let (receipt, expected) =
            signed_offline_receipt("2026-01-01T00:00:00Z", "2036-01-01T00:00:00+00:00");
        let got = verify_approval_receipt_with_options(&receipt, &expected, &forensic);
        assert!(got.is_err(), "accepted a 10-year offline window");
        assert!(
            got.unwrap_err().contains("over the"),
            "refused for the wrong reason"
        );
    }

    #[test]
    fn test_offline_window_accepts_a_proof_inside_the_cap() {
        // The fix must not turn every offline proof into a refusal — including one written with a
        // numeric offset rather than Z, which the sibling ports accept.
        let forensic = VerifyOptions {
            allow_offline: true,
            allow_expired: true,
            ..Default::default()
        };
        let (receipt, expected) =
            signed_offline_receipt("2026-01-01T00:00:00Z", "2026-01-01T00:30:00+00:00");
        assert!(verify_approval_receipt_with_options(&receipt, &expected, &forensic).is_ok());
    }

    /// RFC 8785 §3.2.2.3 mandates ES6 Number::toString. serde_json prints whole-valued f64 with a
    /// decimal point, so a relying party building expected params from its own runtime (an f64
    /// struct field, `json!({"amount": 100.0})`) got a false "params do not match" on a valid
    /// receipt. Values parsed from JSON *text* stay integer-typed, which is why this was invisible.
    #[test]
    fn test_stable_stringify_whole_floats_match_javascript() {
        assert_eq!(stable_stringify(&json!(3.0)).unwrap(), "3");
        assert_eq!(stable_stringify(&json!(100.0)).unwrap(), "100");
        assert_eq!(stable_stringify(&json!(-7.0)).unwrap(), "-7");
        assert_eq!(stable_stringify(&json!(0.0)).unwrap(), "0");
        // -0.0 used to fold silently to "0"; it is now REFUSED, matching the TS producer
        // (isPortableNumber) — see test_stable_stringify_refuses_non_portable_numbers.
        // Genuine fractions are untouched.
        assert_eq!(stable_stringify(&json!(1.5)).unwrap(), "1.5");
        // Integer-typed values still render as before.
        assert_eq!(stable_stringify(&json!(3)).unwrap(), "3");

        // The end-to-end consequence: an f64-built param object canonicalizes to the same bytes as
        // the integer-typed one a signature was produced over.
        let requester = RequesterIdentity {
            did: "did:x".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let from_runtime = canonical_intent_payload(
            "t",
            "a",
            "d",
            &json!({ "amount": 100.0 }),
            &requester,
            &default_requirement(),
            "n",
            "2026-01-01T00:00:00.000Z",
        )
        .expect("canonicalize");
        let from_json_text = canonical_intent_payload(
            "t",
            "a",
            "d",
            &serde_json::from_str::<Value>(r#"{"amount":100}"#).unwrap(),
            &requester,
            &default_requirement(),
            "n",
            "2026-01-01T00:00:00.000Z",
        )
        .expect("canonicalize");
        assert_eq!(from_runtime, from_json_text);
    }

    /// `serde_json` without `float_roundtrip` used to parse this signed JSON number to a nearby
    /// binary float and re-emit different decimal bytes. V2 then amplified the bug by serializing
    /// v1, parsing those bytes, adding tenantId, and serializing again. Every parameter-bearing
    /// builder must construct one `Value` and serialize it once for either version.
    #[test]
    fn test_fractional_params_are_byte_stable_in_v1_and_v2_builders() {
        let parsed: Value = serde_json::from_str(r#"{"fraction":0.30000000000000004}"#).unwrap();
        assert_eq!(
            stable_stringify(&parsed).unwrap(),
            r#"{"fraction":0.30000000000000004}"#,
            "the float_roundtrip feature must preserve signed JSON number text at ingress"
        );

        let requester = RequesterIdentity {
            did: "did:intyga:service:float-boundary".into(),
            attestation: None,
            credential_issuer_did: None,
        };
        let requirement = default_requirement();
        let tenant = Some("tenant-float");
        let context = json!({
            "action": { "id": "call-1" },
            "agent": { "did": "did:intyga:agent:float-boundary" },
            "session": { "id": "session-1" },
            "nbf": "2026-01-01T00:00:00Z",
        });

        let ordinary_v1 = canonical_intent_payload(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:30:00Z",
        )
        .unwrap();
        let ordinary_v1_via_versioned = canonical_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:30:00Z",
            None,
        )
        .unwrap();
        let ordinary_v2 = canonical_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:30:00Z",
            tenant,
        )
        .unwrap();

        let agent_v1 = canonical_agent_intent_payload(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:30:00Z",
            &context,
        )
        .unwrap();
        let agent_v1_via_versioned = canonical_agent_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:30:00Z",
            &context,
            None,
        )
        .unwrap();
        let agent_v2 = canonical_agent_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:30:00Z",
            &context,
            tenant,
        )
        .unwrap();

        let offline_v1 = canonical_offline_intent_payload(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
        )
        .unwrap();
        let offline_v1_via_versioned = canonical_offline_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
            None,
        )
        .unwrap();
        let offline_v2 = canonical_offline_intent_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
            tenant,
        )
        .unwrap();

        let delegated_to = ["did:intyga:user:operator".into()];
        let delegation_v1 = canonical_delegation_payload(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            &delegated_to,
            1,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
        )
        .unwrap();
        let delegation_v1_via_versioned = canonical_delegation_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            &delegated_to,
            1,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
            None,
        )
        .unwrap();
        let delegation_v2 = canonical_delegation_payload_with_tenant(
            "target",
            "act",
            "Act",
            &parsed,
            &requester,
            &requirement,
            &delegated_to,
            1,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
            tenant,
        )
        .unwrap();

        for (direct_v1, versioned_v1) in [
            (&ordinary_v1, &ordinary_v1_via_versioned),
            (&agent_v1, &agent_v1_via_versioned),
            (&offline_v1, &offline_v1_via_versioned),
            (&delegation_v1, &delegation_v1_via_versioned),
        ] {
            assert_eq!(direct_v1, versioned_v1, "None must preserve exact v1 bytes");
        }
        for payload in [
            ordinary_v1,
            ordinary_v2,
            agent_v1,
            agent_v2,
            offline_v1,
            offline_v2,
            delegation_v1,
            delegation_v2,
        ] {
            assert!(
                payload.contains(r#""params":{"fraction":0.30000000000000004}"#),
                "fractional params drifted: {payload}"
            );
        }
    }

    /// Parity with `isPortableNumber` (@intyga/mcp-schemas) / `NonCanonicalValue` (@intyga/verify):
    /// numbers whose canonical form diverges across the TS/Go/Rust/Python ports are REFUSED rather
    /// than serialized. serde_json would print several of these exactly — which is precisely the
    /// problem: a Rust RP would sign bytes the TS reference refuses to produce, and the mismatch
    /// would surface at a customer's site looking like tampering.
    #[test]
    fn test_stable_stringify_refuses_non_portable_numbers() {
        // f64 at/above 1e16: every implementation switches to exponent notation at its own threshold.
        assert!(stable_stringify(&json!(1e16)).is_err());
        assert!(stable_stringify(&json!(-1e16)).is_err());
        // The i64/u64 branches must reject the bound TOO: json!(10000000000000000i64) serialized
        // exactly before this change, while TS refuses it.
        assert!(stable_stringify(&json!(10_000_000_000_000_000i64)).is_err());
        assert!(stable_stringify(&json!(100_000_000_000_000_000i64)).is_err()); // 1e17
        assert!(stable_stringify(&json!(-100_000_000_000_000_000i64)).is_err());
        assert!(stable_stringify(&json!(10_000_000_000_000_000u64)).is_err());
        // Tiny non-integer magnitudes: Python's repr goes exponential below 1e-4.
        assert!(stable_stringify(&json!(0.00001)).is_err());
        // Negative zero: "-0.0" here, "0" in JS. Previously folded silently; now refused.
        assert!(stable_stringify(&json!(-0.0)).is_err());
        // The refusal reaches nested values.
        assert!(stable_stringify(&json!({ "a": [1, { "b": 1e16 }] })).is_err());
        // The reason text names the value so the caller can find it.
        let err = stable_stringify(&json!(1e16)).unwrap_err();
        assert!(
            err.contains("portable"),
            "reason must name portability: {err}"
        );

        // Boundary acceptances — the exact values the shared floats-portable vector pins.
        assert_eq!(
            stable_stringify(&json!(9999999999999998.0)).unwrap(),
            "9999999999999998"
        );
        assert_eq!(
            stable_stringify(&json!(9_999_999_999_999_998i64)).unwrap(),
            "9999999999999998"
        );
        assert_eq!(stable_stringify(&json!(0.0001)).unwrap(), "0.0001");
        assert_eq!(stable_stringify(&json!(0)).unwrap(), "0");
    }

    /// The builders propagate the refusal instead of emitting an unverifiable payload.
    #[test]
    fn test_builders_propagate_non_portable_params() {
        let requester = RequesterIdentity {
            did: "did:x".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let bad = json!({ "amount": 1e16 });
        assert!(canonical_intent_payload(
            "t",
            "a",
            "d",
            &bad,
            &requester,
            &default_requirement(),
            "n",
            "2026-01-01T00:00:00.000Z",
        )
        .is_err());
        assert!(canonical_offline_intent_payload(
            "t",
            "a",
            "d",
            &bad,
            &requester,
            &default_requirement(),
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:30:00Z",
        )
        .is_err());
        assert!(canonical_delegation_payload(
            "t",
            "a",
            "d",
            &bad,
            &requester,
            &default_requirement(),
            &["did:intyga:sre-a".to_string()],
            1,
            "n",
            "2026-01-01T00:00:00Z",
            "2026-01-01T12:00:00Z",
        )
        .is_err());
    }

    /// A relying party whose OWN expected params contain a non-portable number gets a fail-closed
    /// refusal that says so — not the tampering-shaped "do not match what was approved", which
    /// would send an operator hunting for an attacker that does not exist.
    #[test]
    fn test_verify_fails_closed_on_non_portable_expected_params() {
        let (receipt, base) = signed_receipt();
        let expected = Expected {
            requirement: None,
            target: base.target,
            nonce: base.nonce,
            action_type: base.action_type,
            params: json!({ "environment": "staging", "amount": 1e16 }),
            requester_did: None,
            approvers: base.approvers,
            tenant_id: None,
            enrolled_device_keys: None,
        };
        let err = verify_approval_receipt(&receipt, &expected).expect_err("must fail closed");
        assert!(
            err.contains("non-portable number"),
            "reason must name the cause: {err}"
        );
        assert!(
            !err.contains("do not match what was approved"),
            "must not read as tampering: {err}"
        );
    }

    // ─── Witness DoS bounds (MAX_WITNESSES / MAX_REPORTED_FAILURES) ─────────

    /// The single valid witness of `signed_receipt`, as an explicit list entry.
    fn witness_of(receipt: &ApprovalReceipt) -> ApprovalWitness {
        ApprovalWitness {
            signer_did: Some(receipt.signer_did.clone().unwrap_or_default()),
            signer_public_key: receipt.signer_public_key.clone().unwrap_or_default(),
            signature: receipt.signature.clone().unwrap_or_default(),
            sig_alg: receipt.sig_alg.clone(),
            authenticator_data: None,
            client_data_json: None,
        }
    }

    /// Audit A-04 parity: the witness array is ONE artifact. An element serde admits but the reference
    /// refuses — an empty `signature` — refuses the whole receipt, even beside a witness that verifies.
    #[test]
    fn test_empty_signature_beside_valid_witness_is_refused() {
        let (mut receipt, expected) = signed_receipt();
        let witness = witness_of(&receipt);
        receipt.signatures = Some(vec![witness.clone()]);
        verify_approval_receipt(&receipt, &expected)
            .expect("control: the valid witness alone verifies");

        let empty = ApprovalWitness {
            signature: String::new(),
            ..witness.clone()
        };
        receipt.signatures = Some(vec![witness.clone(), empty.clone()]);
        let err = verify_approval_receipt(&receipt, &expected)
            .expect_err("an empty signature beside a valid witness must refuse the receipt");
        assert_eq!(
            err,
            "receipt carries a malformed witness: signature is not a string"
        );

        receipt.signatures = Some(vec![empty]);
        let err = verify_approval_receipt(&receipt, &expected).expect_err("alone, the same");
        assert!(
            err.contains("malformed witness"),
            "unexpected reason: {err}"
        );

        // A witness object with every field empty is what `{}` becomes once serde's required
        // fields are present as empty strings: refused for the same reason, never "quorum not met".
        receipt.signatures = Some(vec![
            witness,
            ApprovalWitness {
                signer_did: None,
                signer_public_key: String::new(),
                signature: String::new(),
                sig_alg: None,
                authenticator_data: None,
                client_data_json: None,
            },
        ]);
        let err = verify_approval_receipt(&receipt, &expected).expect_err("empty witness");
        assert!(
            err.contains("malformed witness"),
            "unexpected reason: {err}"
        );
    }

    /// The witness list is attacker-supplied and every entry costs an ECDSA verification per
    /// candidate key; a real quorum is single digits. A 20,000-witness receipt measured 3.6s of
    /// blocked verification in the TS reference, in the relying party's own process, immediately
    /// before the action it gates.
    #[test]
    fn test_witness_bound_refused_in_approval_path() {
        let (mut receipt, expected) = signed_receipt();
        let witness = witness_of(&receipt);
        receipt.signatures = Some(vec![witness.clone(); MAX_WITNESSES + 1]);
        let err =
            verify_approval_receipt(&receipt, &expected).expect_err("65 witnesses must be refused");
        assert!(
            err.contains(&format!("above the {MAX_WITNESSES}")),
            "unexpected reason: {err}"
        );

        // Exactly AT the bound is still processed — and 64 copies of one valid witness count as
        // ONE distinct approver, which satisfies the fixture's 1-of-1 quorum.
        receipt.signatures = Some(vec![witness; MAX_WITNESSES]);
        let signers = verify_approval_receipt(&receipt, &expected).expect("bound is inclusive");
        assert_eq!(
            signers.len(),
            1,
            "duplicate witnesses must collapse to one distinct approver"
        );
    }

    /// Build a signed, in-window DELEGATION (DIV §5a.5) fixture.
    fn signed_delegation_receipt() -> (ApprovalReceipt, Expected) {
        let requester = RequesterIdentity {
            did: "did:intyga:service:pipeline".to_string(),
            attestation: None,
            credential_issuer_did: None,
        };
        let params = json!({ "environment": "prod" });
        let delegated_to = vec![
            "did:intyga:sre-a".to_string(),
            "did:intyga:sre-b".to_string(),
        ];
        let canonical = canonical_delegation_payload(
            "prod-db",
            "deleteDatabase",
            "Drop prod",
            &params,
            &requester,
            &default_requirement(),
            &delegated_to,
            1,
            "del-witness-bound",
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
        )
        .expect("canonicalize delegation fixture");
        let sk = test_signing_key();
        let sig: Signature = sk.sign(canonical.as_bytes());
        let spki = sk.verifying_key().to_public_key_der().expect("encode SPKI");
        let pub_b64 = STANDARD.encode(spki.as_bytes());
        let receipt = ApprovalReceipt {
            canonical_payload: canonical,
            target: Some("prod-db".to_string()),
            action_type: Some("deleteDatabase".to_string()),
            action_description: "Drop prod".to_string(),
            params: params.clone(),
            signer_did: Some("did:intyga:human:alice".to_string()),
            signer_public_key: Some(pub_b64.clone()),
            signature: Some(STANDARD.encode(sig.to_der().as_bytes())),
            sig_alg: Some("ES256".to_string()),
            authenticator_data: None,
            client_data_json: None,
            requester: Some(requester),
            signatures: None,
            verification_code: "1234".to_string(),
        };
        let expected = Expected {
            requirement: None,
            target: "prod-db".to_string(),
            nonce: "del-witness-bound".to_string(),
            action_type: "deleteDatabase".to_string(),
            params,
            // DID mode: delegations refuse a key-set anchor outright (DIV §4.4.6), so the sealing
            // fixture must resolve identities the way a real deployment does.
            requester_did: None,
            approvers: ApproverTrustAnchor::Dids {
                dids: vec!["did:intyga:human:alice".to_string()],
                resolve: Box::new(move |did| {
                    if did == "did:intyga:human:alice" {
                        Some(pub_b64.clone())
                    } else {
                        None
                    }
                }),
            },
            tenant_id: None,
            enrolled_device_keys: None,
        };
        (receipt, expected)
    }

    /// The delegation path processes the same attacker-supplied witness shape, so it carries the
    /// same bound.
    #[test]
    fn test_witness_bound_refused_in_delegation_path() {
        let (mut receipt, expected) = signed_delegation_receipt();
        // Evaluate within the delegation's 2026 window rather than waiving expiry.
        let opts = VerifyOptions {
            as_of_unix_secs: parse_rfc3339_utc_secs("2026-01-01T12:00:00Z"),
            ..Default::default()
        };
        assert!(
            verify_delegation(&receipt, &expected, &opts).is_ok(),
            "fixture must be valid before inflating the witness list"
        );
        let witness = witness_of(&receipt);
        receipt.signatures = Some(vec![witness; MAX_WITNESSES + 1]);
        let err = verify_delegation(&receipt, &expected, &opts)
            .expect_err("65-witness delegation must be refused");
        assert!(
            err.contains(&format!("above the {MAX_WITNESSES}")),
            "unexpected reason: {err}"
        );
    }

    /// Folding every per-witness failure into the reason string is what turned a long witness list
    /// into 1.16 MB of error text in the TS reference. The fold is capped at MAX_REPORTED_FAILURES
    /// entries with a "+N more" suffix.
    #[test]
    fn test_failure_string_is_bounded() {
        let (mut receipt, expected) = signed_receipt();
        let garbage: Vec<ApprovalWitness> = (0..MAX_WITNESSES)
            .map(|i| ApprovalWitness {
                signer_did: Some(format!("did:intyga:unknown-{i}")),
                signer_public_key: "not-a-key".to_string(),
                signature: STANDARD.encode(b"garbage-signature"),
                sig_alg: Some("ES256".to_string()),
                authenticator_data: None,
                client_data_json: None,
            })
            .collect();
        receipt.signatures = Some(garbage);
        let err = verify_approval_receipt(&receipt, &expected)
            .expect_err("garbage witnesses cannot meet quorum");
        assert!(err.contains("quorum not met"), "unexpected reason: {err}");
        assert!(
            err.contains(&format!("+{} more", MAX_WITNESSES - MAX_REPORTED_FAILURES)),
            "elided-count suffix missing: {err}"
        );
        assert!(
            err.len() < 2048,
            "failure string not bounded: {} bytes",
            err.len()
        );
    }

    /// Byte-parity for the ORDINARY intent-payload builder against the shared golden vectors —
    /// the same `intentPayloads` cases the TS and Python suites consume. The offline and delegation
    /// builders were already pinned this way; the ordinary builder relied on local fixtures only.
    #[test]
    fn test_shared_intent_payload_vectors() {
        let doc = golden_vectors();
        let cases = doc["intentPayloads"]
            .as_array()
            .expect("intentPayloads array");
        assert!(!cases.is_empty(), "no intent-payload vectors present");

        for case in cases {
            let i = &case["input"];
            let requester: RequesterIdentity =
                serde_json::from_value(i["requester"].clone()).expect("requester");
            let got = canonical_intent_payload(
                i["target"].as_str().unwrap_or_default(),
                i["actionType"].as_str().unwrap_or_default(),
                i["actionDescription"].as_str().unwrap_or_default(),
                &i["params"],
                &requester,
                &vector_requirement(i),
                i["nonce"].as_str().unwrap_or_default(),
                i["expiresAt"].as_str().unwrap_or_default(),
            )
            .expect("canonicalize intent vector");
            assert_eq!(
                got,
                case["expected"].as_str().unwrap_or_default(),
                "intentPayloads[{}]",
                i["nonce"]
            );
            assert!(got.contains("\"type\":\"div-intent-verification\""));
        }
    }

    // ── Shared receipt-level vectors: quorum / offline / delegation ─────────
    // Mirrors packages/verify/src/vectors.test.ts. NOTE: canonical-vectors.json also carries a
    // `documentPayloads` section whose own `note` marks it TS-only (document signing is a
    // gateway-side ceremony, not part of the relying-party offline surface the Go/Rust/Python
    // ports implement) — this port deliberately has no consumer or builder for it.

    /// DID-mode multi-key trust anchor from a vector `approvers` table (`[{did, keys: [...]}]`).
    /// Multi-key matters: one vector identity deliberately holds TWO credentials, so a resolver
    /// returning all keys for a DID is required to exercise identity-counting rather than
    /// credential-counting.
    fn vector_did_anchor(approvers: &Value) -> ApproverTrustAnchor {
        let table: Vec<(String, Vec<String>)> = approvers
            .as_array()
            .expect("approvers array")
            .iter()
            .map(|a| {
                (
                    a["did"].as_str().expect("approver did").to_string(),
                    a["keys"]
                        .as_array()
                        .expect("approver keys")
                        .iter()
                        .filter_map(|k| k.as_str().map(String::from))
                        .collect(),
                )
            })
            .collect();
        let dids: Vec<String> = table.iter().map(|(d, _)| d.clone()).collect();
        ApproverTrustAnchor::DidsMultiKey {
            dids,
            resolve: Box::new(move |did: &str| {
                table
                    .iter()
                    .find(|(d, _)| d == did)
                    .map(|(_, keys)| keys.clone())
                    .unwrap_or_default()
            }),
        }
    }

    /// The expectation a relying party would assert, rebuilt from the receipt's echoes — target,
    /// actionType and params from the receipt fields, the nonce parsed out of canonicalPayload
    /// (exactly as the TS consumer's `expectationFor` does).
    fn vector_expectation(receipt: &ApprovalReceipt, approvers: ApproverTrustAnchor) -> Expected {
        Expected {
            requirement: None,
            target: receipt.target.clone().unwrap_or_default(),
            nonce: parse_nonce(&receipt.canonical_payload),
            action_type: receipt.action_type.clone().unwrap_or_default(),
            params: receipt.params.clone(),
            requester_did: None,
            approvers,
            tenant_id: None,
            enrolled_device_keys: None,
        }
    }

    /// Consumes the shared `quorumReceipts` vectors: a quorum counts distinct approver IDENTITIES,
    /// never signature entries. All cases share one signed requirement (requiredApprovals: 2 +
    /// requesterCannotApprove) and differ only in who signed.
    ///
    /// Deviation from the TS consumer, stated plainly: the vectors carry `expectSigners`, but this
    /// port's `verify_approval_receipt` returns `Ok(())` with no verified-signer list, so there is
    /// nothing to compare it against. The property those signers express is still pinned — the
    /// one-approver-two-credentials case fails its 2-of-N quorum exactly because two of alice's
    /// keys resolve to ONE identity.
    #[test]
    fn test_shared_quorum_receipt_vectors() {
        let doc = golden_vectors();
        let q = &doc["quorumReceipts"];
        let cases = q["cases"].as_array().expect("quorumReceipts cases");
        assert!(!cases.is_empty(), "no quorum-receipt vectors present");
        for case in cases {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let receipt: ApprovalReceipt =
                serde_json::from_value(case["receipt"].clone()).expect("deserialize receipt");
            let expected = vector_expectation(&receipt, vector_did_anchor(&q["approvers"]));
            let result = verify_approval_receipt(&receipt, &expected);
            let expect_ok = case["expectOk"].as_bool().unwrap_or(false);
            assert_eq!(result.is_ok(), expect_ok, "{name}: {result:?}");
            // Advisory in the vectors; asserted here because the Rust phrasing does contain it.
            if let Some(reason_part) = case["expectReasonIncludes"].as_str() {
                let err = result.expect_err("expectReasonIncludes only appears on refusals");
                assert!(
                    err.contains(reason_part),
                    "{name}: reason {err:?} should contain {reason_part:?}"
                );
            }
        }
    }

    /// Consumes the shared `offlineReceipts` vectors: an offline proof is refused without the
    /// `allow_offline` opt-in, and a validly SIGNED proof whose window exceeds the 60-minute cap
    /// fails even with it.
    #[test]
    fn test_shared_offline_receipt_vectors() {
        let doc = golden_vectors();
        let cases = doc["offlineReceipts"]
            .as_array()
            .expect("offlineReceipts array");
        assert!(!cases.is_empty(), "no offline-receipt vectors present");
        let signer_key = doc["signerKey"]["spkiB64"]
            .as_str()
            .expect("signerKey")
            .to_string();
        for case in cases {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let receipt: ApprovalReceipt =
                serde_json::from_value(case["receipt"].clone()).expect("deserialize receipt");
            let expected = vector_expectation(
                &receipt,
                ApproverTrustAnchor::PublicKeys(vec![signer_key.clone()]),
            );
            let as_of = vector_as_of(name, case);
            let opts = VerifyOptions {
                allow_offline: true,
                as_of_unix_secs: Some(as_of),
                ..Default::default()
            };
            let with_opt_in = verify_approval_receipt_with_options(&receipt, &expected, &opts);
            let expect_ok = case["expectOkWithOptIn"].as_bool().unwrap_or(false);
            assert_eq!(with_opt_in.is_ok(), expect_ok, "{name}: {with_opt_in:?}");
            if case["refusedWithoutOptIn"].as_bool().unwrap_or(false) {
                let without = VerifyOptions {
                    as_of_unix_secs: Some(as_of),
                    ..Default::default()
                };
                assert!(
                    verify_approval_receipt_with_options(&receipt, &expected, &without).is_err(),
                    "{name} must be refused without the offline opt-in"
                );
            }
            // The forward-dating rule sits outside `allow_expired`'s reach: that override
            // re-examines a proof that WAS valid and has lapsed, never one dated in the future.
            if name == "offline-forward-dated-refused" {
                let audit = VerifyOptions {
                    allow_offline: true,
                    allow_expired: true,
                    as_of_unix_secs: Some(as_of),
                    ..Default::default()
                };
                let err = verify_approval_receipt_with_options(&receipt, &expected, &audit)
                    .expect_err("the audit override must not rescue a forward-dated proof");
                assert!(err.contains("challenged in the future"), "{name}: {err}");
            }
        }
    }

    #[test]
    fn cached_delegation_expiry_is_rechecked_when_used() {
        let doc = golden_vectors();
        let case = &doc["offlineReceipts"][0];
        let receipt: ApprovalReceipt = serde_json::from_value(case["receipt"].clone()).unwrap();
        let did = receipt.signer_did.clone().unwrap();
        let key = doc["signerKey"]["spkiB64"].as_str().unwrap().to_string();
        let expected = vector_expectation(
            &receipt,
            ApproverTrustAnchor::Dids {
                dids: vec![did.clone()],
                resolve: Box::new(move |_| Some(key.clone())),
            },
        );
        let mut delegation = VerifiedDelegation {
            requester_did: receipt.requester.as_ref().unwrap().did.clone(),
            delegated_to: vec![did],
            delegated_quorum: 1,
            target: expected.target.clone(),
            action_type: expected.action_type.clone(),
            params: expected.params.clone(),
            expires_at: "2998-12-31T23:59:00Z".into(),
            ..Default::default()
        };
        let verify_at = |at, allow_expired, delegation: &VerifiedDelegation| {
            verify_approval_receipt_with_options(
                &receipt,
                &expected,
                &VerifyOptions {
                    allow_offline: true,
                    allow_expired,
                    as_of_unix_secs: parse_rfc3339_utc_secs(at),
                    clock_skew_seconds: Some(DEFAULT_CLOCK_SKEW_SECONDS),
                    delegation: Some(delegation.clone()),
                    ..Default::default()
                },
            )
        };
        assert!(verify_at("2998-12-31T23:58:59Z", false, &delegation).is_ok());
        assert!(verify_at("2998-12-31T23:59:30Z", false, &delegation).is_ok());
        let expired = verify_at("2998-12-31T23:59:31Z", false, &delegation).unwrap_err();
        assert!(expired.contains("delegation has expired"));
        assert!(verify_approval_receipt_with_options(
            &receipt,
            &expected,
            &VerifyOptions {
                allow_offline: true,
                as_of_unix_secs: parse_rfc3339_utc_secs("2998-12-31T23:59:31Z"),
                ..Default::default()
            }
        )
        .is_ok());
        assert!(verify_at("2998-12-31T23:59:31Z", true, &delegation).is_ok());
        delegation.expires_at = "invalid".into();
        assert!(verify_at("2998-12-31T23:58:59Z", true, &delegation).is_err());
    }

    /// Consumes the shared `delegationReceipts` vectors through `verify_delegation`: the sealing
    /// quorum (two ordinary approvers, one with two credentials), the reported delegated set and
    /// quorum on the positive case, and the 72-hour window cap on the negative one.
    #[test]
    fn test_shared_delegation_receipt_vectors() {
        let doc = golden_vectors();
        let d = &doc["delegationReceipts"];
        let cases = d["cases"].as_array().expect("delegationReceipts cases");
        assert!(!cases.is_empty(), "no delegation-receipt vectors present");
        for case in cases {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let receipt: ApprovalReceipt =
                serde_json::from_value(case["receipt"].clone()).expect("deserialize receipt");
            let expected = vector_expectation(&receipt, vector_did_anchor(&d["approvers"]));
            let opts = VerifyOptions {
                as_of_unix_secs: Some(vector_as_of(name, case)),
                ..Default::default()
            };
            let result = verify_delegation(&receipt, &expected, &opts);
            let expect_ok = case["expectOk"].as_bool().unwrap_or(false);
            assert_eq!(result.is_ok(), expect_ok, "{name}: {result:?}");
            if expect_ok {
                let verified = result.expect("checked ok above");
                let want_to: Vec<String> = case["delegatedTo"]
                    .as_array()
                    .expect("positive case carries delegatedTo")
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                assert_eq!(verified.delegated_to, want_to, "{name}");
                assert_eq!(
                    i64::from(verified.delegated_quorum),
                    case["delegatedQuorum"]
                        .as_i64()
                        .expect("positive case carries delegatedQuorum"),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn delegation_refuses_key_set_anchor_at_seal_verification() {
        // DIV §4.4.6: the sealing quorum names PEOPLE; a key-set anchor counts credentials and can
        // never associate identities, so seal verification must refuse it outright — previously
        // only delegatedTo enforcement at use time did.
        let receipt = ApprovalReceipt {
            canonical_payload: r#"{"v":1,"type":"div-delegation"}"#.to_string(),
            target: None,
            action_type: None,
            action_description: "irrelevant".to_string(),
            params: serde_json::json!({}),
            signer_did: None,
            signer_public_key: None,
            signature: None,
            sig_alg: None,
            authenticator_data: None,
            client_data_json: None,
            requester: None,
            signatures: None,
            verification_code: String::new(),
        };
        let expected = Expected {
            requirement: None,
            target: "t".to_string(),
            nonce: "n".to_string(),
            action_type: "x".to_string(),
            params: serde_json::json!({}),
            requester_did: None,
            approvers: ApproverTrustAnchor::PublicKeys(vec!["a-listed-key".to_string()]),
            tenant_id: None,
            enrolled_device_keys: None,
        };
        let err = verify_delegation(&receipt, &expected, &VerifyOptions::default()).unwrap_err();
        assert!(err.contains("§4.4.6"), "{err}");
    }
}

#[cfg(test)]
mod parity_receipts_test;

#[cfg(test)]
mod webauthn_witness_test;
