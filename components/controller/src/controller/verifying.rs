use itertools::Itertools;
use keri_core::{
    database::{EscrowCreator, EventDatabase},
    event::sections::seal::EventSeal,
    event_message::{
        cesr_adapter::{indexed_signatures, parse_cesr_stream_many, receipt_couples, CesrMessage},
        signature::{Signature, SignerData},
    },
    oobi::Oobi,
    oobi_manager::storage::OobiStorageBackend,
    processor::validator::{EventValidator, MoreInfoError, VerificationError},
};
use teliox::registry::RegistryStore;

use crate::{error::ControllerError, known_events::KnownEvents};

impl<D, T, S> KnownEvents<D, T, S>
where
    D: EventDatabase + EscrowCreator + Send + Sync + 'static,
    T: RegistryStore + Send + Sync + 'static,
    S: OobiStorageBackend,
{
    pub fn verify(&self, data: &[u8], signature: &Signature) -> Result<(), VerificationError> {
        let verifier = EventValidator::new(self.storage.events_db.clone());
        verifier.verify(data, signature)
    }

    fn _parse_cesr_stream(
        &self,
        stream: &str,
    ) -> Result<(Vec<Oobi>, Vec<CesrMessage>), ControllerError> {
        let data = parse_cesr_stream_many(stream.as_bytes())
            .map_err(|_e| ControllerError::CesrFormatError)?;
        let (oobis, to_verify): (Vec<Oobi>, Vec<_>) = data.into_iter().partition_map(|d| {
            let oobi: Result<Oobi, _> = match &d.payload {
                cesrox::payload::Payload::JSON(json) => serde_json::from_slice(json)
                    .map_err(|_e| ControllerError::OtherError("Wrong JSON".to_string())),
                cesrox::payload::Payload::CBOR(_) => Err(ControllerError::OtherError(
                    "CBOR format not implemented yet".to_string(),
                )),
                cesrox::payload::Payload::MGPK(_) => Err(ControllerError::OtherError(
                    "MGPK format not implemented yet".to_string(),
                )),
                _ => Err(ControllerError::OtherError(
                    "Unsupported payload format".to_string(),
                )),
            };
            match oobi {
                Ok(oobi) => itertools::Either::Left(oobi),
                Err(_) => itertools::Either::Right(d),
            }
        });

        Ok((oobis, to_verify))
    }

    /// Verifies every message in `stream` against the key state its
    /// signatures' seals name. A signature made before its signer rotated
    /// keeps verifying: this answers "did the signer's keys of that time
    /// sign this?", which is what a record of the past needs. For a
    /// signature the signer is to be held to now, such as a login or a
    /// standing authorisation, use [`Self::verify_from_cesr_current`].
    pub fn verify_from_cesr(&self, stream: &[u8]) -> Result<(), ControllerError> {
        let data = parse_cesr_stream_many(stream).map_err(|_e| ControllerError::CesrFormatError)?;
        self.verify_parsed(&data, false)
    }

    /// Verifies every message in `stream`, as [`Self::verify_from_cesr`]
    /// does, and also requires every transferable signature to be made
    /// under its signer's latest establishment event known here: its
    /// current keys and threshold. A signature by keys the signer has
    /// rotated away from, or by a member a group has since removed, fails
    /// with [`VerificationError::NotCurrent`], whatever seal it names.
    ///
    /// "Latest" is as of the key event logs held here: refresh the
    /// signer's log first when it may have rotated since. A seal naming an
    /// event newer than the one held here fails with
    /// [`MoreInfoError::EventNotFound`], the cue to refresh.
    pub fn verify_from_cesr_current(&self, stream: &[u8]) -> Result<(), ControllerError> {
        let data = parse_cesr_stream_many(stream).map_err(|_e| ControllerError::CesrFormatError)?;
        self.verify_parsed(&data, true)
    }

    /// Fails unless `sig`, when transferable and sealed to an event,
    /// names its signer's latest establishment event known here.
    fn require_current(&self, sig: &Signature) -> Result<(), VerificationError> {
        let Signature::Transferable(SignerData::EventSeal(seal), _) = sig else {
            // `LastEstablishment` already means the latest keys; the other
            // forms either fail verification or cannot rotate.
            return Ok(());
        };
        let latest = self
            .storage
            .get_last_establishment_event_seal(&seal.prefix)
            .ok_or_else(|| MoreInfoError::UnknownIdentifier(seal.prefix.clone()))?;
        if seal.sn > latest.sn {
            return Err(MoreInfoError::EventNotFound(seal.clone()).into());
        }
        if seal.sn == latest.sn && seal.event_digest() == latest.event_digest() {
            Ok(())
        } else {
            Err(VerificationError::NotCurrent {
                signed_with: seal.clone(),
                current: latest,
            })
        }
    }

    fn verify_parsed(&self, data: &[CesrMessage], current: bool) -> Result<(), ControllerError> {
        // A stream with nothing in it vouches for nothing.
        if data.is_empty() {
            return Err(ControllerError::CesrFormatError);
        }
        let mut err_reasons: Vec<VerificationError> = vec![];
        let (_oks, errs): (Vec<_>, Vec<_>) = data.iter().partition(|d| {
            let attachments = &d.attachments;
            let payload = d.payload.to_vec();
            match collect_signatures(attachments).and_then(|signatures| {
                // Every message needs at least one signature that verifies.
                if signatures.is_empty() {
                    return Err(VerificationError::MissingSignatures);
                }
                signatures.into_iter().try_for_each(|s| {
                    if current {
                        self.require_current(&s)?;
                    }
                    self.verify(&payload, &s)
                })
            }) {
                Ok(_) => true,
                Err(err) => {
                    err_reasons.push(err);
                    false
                }
            }
        });
        if errs.is_empty() {
            Ok(())
        } else {
            let err = err_reasons.into_iter().zip(
                errs.iter()
                    .map(|d| String::from_utf8(d.to_cesr().unwrap()).unwrap()),
            );
            Err(ControllerError::VerificationError(err.collect()))
        }
    }
}

/// Signatures in `attachments`. Signatures that cannot be read, such as ones
/// with an out-of-range index, fail verification.
fn collect_signatures(
    attachments: &[cesrox::group::Group],
) -> Result<Vec<Signature>, VerificationError> {
    use cesrox::group::Group;
    use keri_core::event_message::signature::{get_signatures, Nontransferable};

    let mut signatures = Vec::new();
    let mut i = 0;
    while i < attachments.len() {
        match &attachments[i] {
            Group::AnchoringSeals(seals) => {
                if let Some(seal) = seals.first() {
                    let seal = EventSeal::try_from(seal.clone())
                        .map_err(|_| VerificationError::VerificationFailure)?;
                    i += 1;
                    let indexed_sigs = if i < attachments.len() {
                        if let Group::IndexedControllerSignatures(sigs) = &attachments[i] {
                            indexed_signatures(sigs.iter().cloned())
                                .map_err(|_| VerificationError::VerificationFailure)?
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
            Group::TransIdxSigGroups(_) => {
                signatures.extend(
                    get_signatures(attachments[i].clone())
                        .map_err(|_| VerificationError::VerificationFailure)?,
                );
                i += 1;
            }
            Group::IndexedControllerSignatures(sigs) => {
                let indexed_sigs = indexed_signatures(sigs.iter().cloned())
                    .map_err(|_| VerificationError::VerificationFailure)?;
                signatures.push(Signature::Transferable(
                    SignerData::JustSignatures,
                    indexed_sigs,
                ));
                i += 1;
            }
            Group::NontransReceiptCouples(couplets) => {
                let couples = receipt_couples(couplets.iter().cloned())
                    .map_err(|_| VerificationError::VerificationFailure)?;
                signatures.push(Signature::NonTransferable(Nontransferable::Couplet(
                    couples,
                )));
                i += 1;
            }
            Group::IndexedWitnessSignatures(sigs) => {
                let indexed_sigs = indexed_signatures(sigs.iter().cloned())
                    .map_err(|_| VerificationError::VerificationFailure)?;
                signatures.push(Signature::NonTransferable(Nontransferable::Indexed(
                    indexed_sigs,
                )));
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(signatures)
}

#[cfg(test)]
mod test {
    use keri_core::{
        prefix::{BasicPrefix, SelfSigningPrefix},
        signer::{CryptoBox, KeyManager},
    };
    use tempfile::{Builder, TempDir};

    use keri_core::processor::validator::{MoreInfoError, VerificationError};

    use crate::{
        config::ControllerConfig,
        controller::{Controller, RedbIdentifier},
        error::ControllerError,
    };

    struct Signer {
        identifier: RedbIdentifier,
        keys: CryptoBox,
        _db: TempDir,
    }

    impl Signer {
        fn sign_to_cesr(&self, data: &str) -> String {
            let sig = SelfSigningPrefix::Ed25519Sha512(self.keys.sign(data.as_bytes()).unwrap());
            self.identifier.sign_to_cesr(data, &[sig]).unwrap()
        }
    }

    async fn signer() -> Signer {
        let db = Builder::new().prefix("verify-cesr").tempdir().unwrap();
        let controller = Controller::new(ControllerConfig {
            db_path: db.path().to_owned(),
            ..Default::default()
        })
        .unwrap();
        let keys = CryptoBox::new().unwrap();
        let icp = controller
            .incept(
                vec![BasicPrefix::Ed25519(keys.public_key())],
                vec![BasicPrefix::Ed25519(keys.next_public_key())],
                vec![],
                0,
            )
            .await
            .unwrap();
        let sig = SelfSigningPrefix::Ed25519Sha512(keys.sign(icp.as_bytes()).unwrap());
        let identifier = controller.finalize_incept(icp.as_bytes(), &sig).unwrap();
        Signer {
            identifier,
            keys,
            _db: db,
        }
    }

    #[async_std::test]
    async fn a_signed_json_payload_verifies() {
        let signer = signer().await;
        let stream = signer.sign_to_cesr(r#"{"msg":"hello"}"#);

        let result = signer.identifier.verify_from_cesr(stream.as_bytes());

        assert!(result.is_ok(), "expected success, got {result:?}");
    }

    #[async_std::test]
    async fn a_json_payload_without_signatures_does_not_verify() {
        let signer = signer().await;

        let result = signer.identifier.verify_from_cesr(br#"{"msg":"hello"}"#);

        assert!(result.is_err(), "expected an error, got {result:?}");
    }

    #[async_std::test]
    async fn a_signed_payload_that_is_not_json_does_not_verify() {
        let signer = signer().await;
        let stream = signer.sign_to_cesr("hello");

        let result = signer.identifier.verify_from_cesr(stream.as_bytes());

        assert!(result.is_err(), "expected an error, got {result:?}");
    }

    #[async_std::test]
    async fn an_empty_stream_does_not_verify() {
        let signer = signer().await;

        let result = signer.identifier.verify_from_cesr(b"");

        assert!(result.is_err(), "expected an error, got {result:?}");
    }

    #[async_std::test]
    async fn a_json_payload_with_an_empty_signature_group_does_not_verify() {
        let signer = signer().await;

        let result = signer
            .identifier
            .verify_from_cesr(br#"{"msg":"hello"}-CAA"#);

        assert!(result.is_err(), "expected an error, got {result:?}");
    }

    async fn rotate(signer: &mut Signer) {
        signer.keys.rotate().unwrap();
        let rot = signer
            .identifier
            .rotate(
                vec![BasicPrefix::Ed25519(signer.keys.public_key())],
                vec![BasicPrefix::Ed25519(signer.keys.next_public_key())],
                1,
                vec![],
                vec![],
                0,
            )
            .await
            .unwrap();
        let sig = SelfSigningPrefix::Ed25519Sha512(signer.keys.sign(rot.as_bytes()).unwrap());
        signer
            .identifier
            .finalize_rotate(rot.as_bytes(), sig)
            .await
            .unwrap();
    }

    #[async_std::test]
    async fn a_signature_under_the_latest_keys_is_current() {
        let signer = signer().await;
        let stream = signer.sign_to_cesr(r#"{"msg":"hello"}"#);

        let result = signer.identifier.verify_from_cesr_current(stream.as_bytes());

        assert!(result.is_ok(), "expected success, got {result:?}");
    }

    #[async_std::test]
    async fn a_signature_made_before_a_rotation_stays_a_record_but_is_not_current() {
        let mut signer = signer().await;
        let before = signer.sign_to_cesr(r#"{"msg":"before"}"#);
        rotate(&mut signer).await;
        let after = signer.sign_to_cesr(r#"{"msg":"after"}"#);

        assert!(
            signer.identifier.verify_from_cesr(before.as_bytes()).is_ok(),
            "what the old keys signed stays verifiable as a record"
        );
        let result = signer.identifier.verify_from_cesr_current(before.as_bytes());
        assert!(
            matches!(
                result,
                Err(ControllerError::VerificationError(ref errors))
                    if matches!(errors.as_slice(), [(VerificationError::NotCurrent { .. }, _)])
            ),
            "the old keys no longer speak for the signer, got {result:?}"
        );
        assert!(
            signer.identifier.verify_from_cesr_current(after.as_bytes()).is_ok(),
            "the new keys do"
        );
    }

    #[async_std::test]
    async fn a_seal_newer_than_the_log_held_here_asks_for_a_refresh() {
        let stale_view = signer().await;
        let mut signer = signer().await;
        // The verifier learns the signer's inception only.
        let icp = signer.identifier.get_own_kel().unwrap();
        for notice in &icp {
            stale_view
                .identifier
                .known_events
                .save(&keri_core::actor::prelude::Message::Notice(notice.clone()))
                .unwrap();
        }
        rotate(&mut signer).await;
        let after = signer.sign_to_cesr(r#"{"msg":"after"}"#);

        let result = stale_view.identifier.verify_from_cesr_current(after.as_bytes());

        assert!(
            matches!(
                result,
                Err(ControllerError::VerificationError(ref errors))
                    if matches!(errors.as_slice(), [(VerificationError::MoreInfo(MoreInfoError::EventNotFound(_)), _)])
            ),
            "expected a request for the newer event, got {result:?}"
        );
    }

    #[async_std::test]
    async fn a_signature_moved_onto_another_payload_does_not_verify() {
        let signer = signer().await;
        let signed = signer.sign_to_cesr("hello");
        let swapped = signed.replacen("hello", "bye!!", 1);

        let result = signer.identifier.verify_from_cesr(swapped.as_bytes());

        assert!(result.is_err(), "expected an error, got {result:?}");
    }
}
