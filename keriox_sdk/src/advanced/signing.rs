//! High-level signing and verification helpers.
//!
//! These functions hide all CESR encoding details. Consumers never need to
//! import `cesrox`, `IndexedSignature`, or `SelfSigningPrefix` — those are
//! internal implementation details.
//!
//! # Quick start
//!
//! ```no_run
//! use keri_sdk::advanced::{signing, Identifier, Signer};
//! use std::sync::Arc;
//!
//! # fn example(id: &Identifier, signer: Arc<Signer>) -> keri_sdk::advanced::Result<()> {
//! let envelope = signing::sign(id, &signer, b"hello world")?;
//! println!("CESR: {}", envelope.cesr);
//!
//! let verified = signing::verify(id, envelope.cesr.as_bytes())?;
//! assert_eq!(verified.payload, b"hello world");
//! # Ok(())
//! # }
//! ```

use cesrox::group::Group;
use keri_core::event::sections::seal::EventSeal;
use keri_core::event_message::cesr_adapter::indexed_signatures;
use keri_core::event_message::signature::{get_signatures, Signature, SignerData};
use keri_core::prefix::cesr_adapter::receipt_couple;
use said::derivation::{HashFunction, HashFunctionCode};
use said::SelfAddressingIdentifier;

use crate::advanced::{
    error::{Error, Result},
    identifier::Identifier,
    operations::SigningBackend,
    types::{SignedEnvelope, VerifiedPayload},
};

// CESR `sign_to_cesr` requires a valid JSON payload because the CESR stream
// parser uses serde_json internally. We wrap arbitrary bytes in a minimal
// JSON object `{"p":"...","e":"text"|"b64"}` so the envelope is always
// parseable. The `e` (encoding) field disambiguates text vs. base64 data.

pub(crate) fn wrap_payload(data: &[u8]) -> Result<String> {
    // A struct, not `json!`: its fields are written in declaration order,
    // while a `serde_json::Value` map is written in whatever order serde_json
    // features chosen elsewhere in the build give it.
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        p: std::borrow::Cow<'a, str>,
        e: &'static str,
    }
    let envelope = match std::str::from_utf8(data) {
        Ok(s) => Envelope {
            p: s.into(),
            e: "text",
        },
        Err(_) => Envelope {
            p: base64::encode_config(data, base64::URL_SAFE_NO_PAD).into(),
            e: "b64",
        },
    };
    serde_json::to_string(&envelope).map_err(|e| Error::EncodingError(e.to_string()))
}

fn unwrap_payload(json_bytes: &[u8]) -> Result<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(json_bytes)
        .map_err(|e| Error::CesrParseError(format!("payload JSON: {e}")))?;
    let p = v
        .get("p")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::CesrParseError("missing 'p' field in payload".into()))?;
    let enc = v.get("e").and_then(|v| v.as_str()).unwrap_or("text");
    match enc {
        "b64" => base64::decode_config(p, base64::URL_SAFE_NO_PAD)
            .map_err(|e| Error::CesrParseError(format!("base64 decode: {e}"))),
        _ => Ok(p.as_bytes().to_vec()),
    }
}

/// Sign arbitrary bytes and return a self-describing CESR envelope.
///
/// The bytes are wrapped in a JSON object (`{"p": "..."}`) so that the CESR
/// stream is always parseable. The signer's current key is used to produce a
/// transferable Ed25519 signature.
///
/// # Errors
/// - [`Error::Signing`] if the signer fails.
/// - [`Error::EncodingError`] if JSON serialisation of the wrapper fails.
/// - [`Error::Controller`] if the CESR envelope cannot be built.
pub fn sign<S: SigningBackend>(
    identifier: &Identifier,
    signer: &S,
    data: &[u8],
) -> Result<SignedEnvelope> {
    let json_payload = wrap_payload(data)?;

    let raw_sig = signer.sign_data(json_payload.as_bytes())?;

    let sig = keri_controller::SelfSigningPrefix::new(signer.signing_code(), raw_sig)?;

    let cesr = identifier.sign_to_cesr(&json_payload, &[sig])?;

    Ok(SignedEnvelope {
        payload: data.to_vec(),
        cesr,
    })
}

/// Sign a UTF-8 string and return a self-describing CESR envelope.
///
/// This is a convenience wrapper around [`sign`] for string payloads such as
/// JSON documents. The string is wrapped in a CESR-compatible JSON envelope
/// before signing, and unwrapped automatically by [`verify`].
///
/// # Errors
/// Same as [`sign`].
pub fn sign_json<S: SigningBackend>(
    identifier: &Identifier,
    signer: &S,
    json: &str,
) -> Result<SignedEnvelope> {
    sign(identifier, signer, json.as_bytes())
}

/// Verify a CESR-signed envelope as a record of the past.
///
/// Parses the CESR stream, verifies every attached signature against the
/// key state its seal names, and returns the payload and signer identifier
/// on success. A signature made before its signer rotated keeps verifying,
/// so this tells whether the signer's keys *of that time* signed it — not
/// whether the signer stands behind it now. Whoever holds a rotated-away
/// key can still sign new payloads that name the old seal, so:
///
/// - for a login, an authorisation or anything else acted on now, use
///   [`verify_current`];
/// - for a claim that must hold later, anchor its digest in the signer's
///   KEL, which only its latest keys can extend.
///
/// The signer's KEL must already be known locally — call
/// [`Identifier::resolve_oobi`] first if you have not seen this signer before.
///
/// A signature made with the keys an abandonment revealed is refused: an
/// abandoned identifier can never rotate those keys away, so whoever holds
/// them can sign anything in its name. Signatures under earlier keys stay
/// verifiable, as after any rotation.
///
/// # Errors
/// - [`Error::CesrParseError`] if `cesr` is not a valid CESR stream.
/// - [`Error::VerificationFailed`] if one or more signatures do not verify.
/// - [`Error::IdentifierAbandoned`] if it was signed with the final keys of
///   an abandoned identifier.
pub fn verify(identifier: &Identifier, cesr: &[u8]) -> Result<VerifiedPayload> {
    identifier
        .verify_from_cesr(cesr)
        .map_err(|e| Error::VerificationFailed(e.to_string()))?;
    open_envelope(identifier, cesr)
}

/// Verify a CESR-signed envelope against its signer's latest keys.
///
/// As [`verify`], and every signature must also be made under its signer's
/// latest establishment event known here: its current keys, meeting its
/// current threshold. A signature under keys the signer has rotated away
/// from, or by a member a group has since removed, is refused whatever
/// seal it names. Use this for authentication and for anything else the
/// signer is held to now.
///
/// "Latest" means as of the KEL held here. Refresh the signer's KEL first
/// (from its witnesses or a watcher) when it may have rotated since you
/// last looked, or a stale copy lets the old keys through.
///
/// # Errors
/// As [`verify`], and:
/// - [`Error::KeysNotCurrent`] if a signature is under keys the signer has
///   since replaced.
/// - [`Error::MissingKelEvent`] if a seal names an event newer than the KEL
///   held here: refresh it and try again.
pub fn verify_current(identifier: &Identifier, cesr: &[u8]) -> Result<VerifiedPayload> {
    identifier
        .verify_from_cesr_current_detailed(cesr)
        .map_err(|issues| current_error(&issues))?;
    open_envelope(identifier, cesr)
}

/// The most telling error among a current-key verification's issues.
fn current_error(issues: &[crate::advanced::VerificationIssue]) -> Error {
    use crate::advanced::VerificationIssue;
    for issue in issues {
        match issue {
            VerificationIssue::NotCurrent {
                signed_with,
                current,
            } => {
                return Error::KeysNotCurrent {
                    signer: signed_with.prefix.clone(),
                    signed_at: signed_with.sn,
                    current: current.sn,
                }
            }
            VerificationIssue::MissingEvent { seal } => {
                return Error::MissingKelEvent {
                    id: seal.prefix.clone(),
                    event_sai: Some(seal.event_digest()),
                }
            }
            _ => {}
        }
    }
    Error::VerificationFailed(
        issues
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; "),
    )
}

/// The payload and signer of an envelope whose signatures have verified.
fn open_envelope(identifier: &Identifier, cesr: &[u8]) -> Result<VerifiedPayload> {
    let (json_bytes, sigs) = parse_signed_envelope(cesr)?;
    refuse_final_keys(identifier, &sigs)?;

    // Unwrap the JSON envelope produced by `sign`.
    let payload = unwrap_payload(&json_bytes)?;

    // Try to extract signer from signature metadata; fall back to the local identifier.
    let signer_id = sigs
        .iter()
        .find_map(|s| s.get_signer())
        .unwrap_or_else(|| identifier.id().clone());

    Ok(VerifiedPayload { payload, signer_id })
}

/// Refuses signatures made with the keys that abandoned their identifier.
fn refuse_final_keys(identifier: &Identifier, sigs: &[Signature]) -> Result<()> {
    for sig in sigs {
        let Signature::Transferable(signer_data, _) = sig else {
            continue;
        };
        let Some(signer) = signer_data.get_signer() else {
            continue;
        };
        let Some((abandoned_at, _)) = identifier
            .find_state(&signer)
            .ok()
            .and_then(|state| state.abandonment())
        else {
            continue;
        };
        let signed_at = match signer_data {
            SignerData::EventSeal(seal) => seal.sn,
            // Signed with whatever the keys are now: the final ones.
            _ => abandoned_at,
        };
        if signed_at >= abandoned_at {
            return Err(Error::IdentifierAbandoned(signer));
        }
    }
    Ok(())
}

/// Sign a JSON string and return a CESR stream with the raw JSON as payload.
///
/// Unlike [`sign`] and [`sign_json`], this does **not** wrap the data in a
/// `{"p":"…"}` envelope. The resulting CESR stream contains the exact `json`
/// string as the JSON payload followed by transferable Ed25519 signature
/// attachments.
///
/// This is the format protocols like mesagkesto expect:
/// `<JSON_payload><CESR_signatures>`.
///
/// # Errors
/// - [`Error::Signing`] if the signer fails.
/// - [`Error::Controller`] if the CESR envelope cannot be built.
pub fn sign_to_cesr<S: SigningBackend>(
    identifier: &Identifier,
    signer: &S,
    json: &str,
) -> Result<String> {
    let raw_sig = signer.sign_data(json.as_bytes())?;

    let sig = keri_controller::SelfSigningPrefix::new(signer.signing_code(), raw_sig)?;

    Ok(identifier.sign_to_cesr(json, &[sig])?)
}

/// Sign `json` on behalf of `group`, a multi-sig identifier whose
/// current key set contains this backend's key.
///
/// [`sign_to_cesr`] attributes the signature to `identifier` itself,
/// which a verifier resolving `group`'s key state refuses. This
/// attributes it to `group`'s establishment event at the index this
/// backend's key occupies there, so a member can act for the group it
/// belongs to without holding the group's own alias.
///
/// # Errors
/// - [`Error::Controller`] if `group`'s key state is unknown locally.
/// - [`Error::Signing`] if this backend's key is not one of `group`'s
///   current keys — signing would produce a signature nobody accepts.
pub fn sign_as_group_to_cesr<S: SigningBackend>(
    identifier: &Identifier,
    signer: &S,
    group: &keri_controller::IdentifierPrefix,
    json: &str,
) -> Result<String> {
    let state = identifier
        .find_state(group)
        .map_err(|e| Error::Signing(format!("unknown group {group}: {e}")))?;
    let ours = signer.basic_prefix(false);
    let ours_transferable = signer.basic_prefix(true);
    let index = state
        .current
        .public_keys
        .iter()
        .position(|pk| pk == &ours || pk == &ours_transferable)
        .ok_or_else(|| {
            Error::Signing(format!(
                "this signer's key is not among {group}'s current keys"
            ))
        })?;

    let raw_sig = signer.sign_data(json.as_bytes())?;
    let sig = keri_controller::SelfSigningPrefix::new(signer.signing_code(), raw_sig)?;
    Ok(identifier.sign_as_group_to_cesr(json, sig, group, index as u16)?)
}

/// Parse a CESR stream into raw payload bytes and attached signatures.
///
/// This is a low-level helper for when you need to inspect signature details
/// before deciding whether to verify (e.g. to extract the signer's identifier
/// before calling [`verify`]).
///
/// # Errors
/// - [`Error::CesrParseError`] if `cesr` is not a valid CESR stream.
pub fn parse_signed_envelope(cesr: &[u8]) -> Result<(Vec<u8>, Vec<Signature>)> {
    let parsed = keri_core::event_message::cesr_adapter::parse_cesr_stream(cesr)
        .map_err(|e| Error::CesrParseError(format!("{e:?}")))?;

    let payload = parsed.payload.to_vec();

    let sigs = collect_signatures(&parsed.attachments);

    Ok((payload, sigs))
}

/// Compute a Blake3-256 content hash (SAID) of arbitrary data and return it
/// as a hex string.
///
/// This is the standard hash function used throughout KERI for content
/// addressing. Use it whenever you need a deterministic, collision-resistant
/// digest of a message or payload.
pub fn content_hash(data: &[u8]) -> String {
    let digest: HashFunction = HashFunctionCode::Blake3_256.into();
    digest.derive(data).to_string()
}

/// Compute a Blake3-256 content hash (SAID) and return the typed
/// [`SelfAddressingIdentifier`].
///
/// Use this when you need the SAID as a typed value rather than a string
/// (e.g. for storage keys or response identifiers).
pub fn content_sai(data: &[u8]) -> SelfAddressingIdentifier {
    let digest: HashFunction = HashFunctionCode::Blake3_256.into();
    digest.derive(data)
}

/// Compute a content digest (SAID) of arbitrary data with a chosen hash
/// function and return the typed [`SelfAddressingIdentifier`].
///
/// Like [`content_sai`] but lets the caller pick the algorithm
/// (Blake3, SHA2, SHA3, Blake2 variants — see [`HashFunctionCode`]).
pub fn compute_said(data: &[u8], code: HashFunctionCode) -> SelfAddressingIdentifier {
    HashFunction::from(code).derive(data)
}

/// Compute and embed a SAID into a JSON document's `d` field.
///
/// Follows the standard SAID workflow: the `d` field is replaced with a
/// placeholder of `#` characters matching the digest's CESR length, the
/// digest is derived over the resulting document, and the placeholder is
/// replaced with the digest. Field order is preserved.
///
/// # Errors
/// - [`Error::EncodingError`] if `json` is not a valid JSON object or has no
///   `d` field, or if re-serialisation fails.
pub fn saidify_json(json: &str, code: HashFunctionCode) -> Result<String> {
    use cesrox::derivation_code::DerivationCode;

    // said's `Value` keeps every nested map in the order it was given; the
    // digest covers these bytes, so nothing in them may be re-ordered.
    let mut map: indexmap::IndexMap<String, said::value::Value> = serde_json::from_str(json)
        .map_err(|e| Error::EncodingError(format!("invalid JSON object: {e}")))?;

    if !map.contains_key("d") {
        return Err(Error::EncodingError(
            "missing `d` field in provided JSON".into(),
        ));
    }

    map["d"] = said::value::Value::String("#".repeat(code.full_size()));
    let derivation_data =
        serde_json::to_vec(&map).map_err(|e| Error::EncodingError(e.to_string()))?;
    let said = HashFunction::from(code).derive(&derivation_data);
    map["d"] = said::value::Value::String(said.to_string());

    serde_json::to_string(&map).map_err(|e| Error::EncodingError(e.to_string()))
}

fn collect_signatures(attachments: &[Group]) -> Vec<Signature> {
    let mut signatures = Vec::new();
    let mut i = 0;
    while i < attachments.len() {
        match &attachments[i] {
            Group::AnchoringSeals(seals) => {
                // like the groups below, a seal that cannot be read is skipped
                if let Some(Ok(seal)) = seals.first().cloned().map(EventSeal::try_from) {
                    i += 1;
                    let indexed_sigs = if i < attachments.len() {
                        if let Group::IndexedControllerSignatures(sigs) = &attachments[i] {
                            indexed_signatures(sigs.iter().cloned()).unwrap_or_default()
                        } else {
                            vec![]
                        }
                    } else {
                        vec![]
                    };
                    if !indexed_sigs.is_empty() {
                        i += 1;
                    }
                    signatures.push(Signature::Transferable(
                        SignerData::EventSeal(seal),
                        indexed_sigs,
                    ));
                } else {
                    i += 1;
                }
            }
            _ => {
                if let Ok(sigs) = get_signatures(attachments[i].clone()) {
                    signatures.extend(sigs);
                }
                i += 1;
            }
        }
    }
    signatures
}

/// Sign data with a non-transferable (basic) key and produce a CESR stream.
///
/// The resulting bytes are `payload || CESR-attachment` where the attachment
/// is a `NontransReceiptCouples` group containing the signer's public key
/// and Ed25519 signature.
///
/// This is the format expected by services like mesagkesto for
/// authenticating requests. The attachment is written in CESR 2.0.
pub fn sign_nontransferable(
    public_key: &keri_controller::BasicPrefix,
    signer: &keri_core::signer::Signer,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let raw_sig = signer
        .sign(payload)
        .map_err(|e| Error::Signing(e.to_string()))?;

    let sig = keri_controller::SelfSigningPrefix::new(signer.signing_code(), raw_sig)?;

    let group =
        cesrox::group::Group::NontransReceiptCouples(vec![receipt_couple(public_key.clone(), sig)]);

    let mut stream = payload.to_vec();
    stream.extend_from_slice(group.to_cesr_str().as_bytes());
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The envelope is what gets signed, so its bytes are part of the format:
    // `p` before `e`, whatever order serde_json would pick for a map.
    #[test]
    fn the_payload_envelope_is_unchanged() {
        assert_eq!(wrap_payload(b"hi").unwrap(), r#"{"p":"hi","e":"text"}"#);
        assert_eq!(
            wrap_payload(&[0xff, 0x00]).unwrap(),
            r#"{"p":"_wA","e":"b64"}"#
        );
    }
}
