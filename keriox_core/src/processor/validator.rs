use std::sync::Arc;

#[cfg(feature = "query")]
use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::event_storage::EventStorage;
#[cfg(feature = "query")]
use crate::query::{key_state_notice::KeyStateNotice, reply_event::SignedReply, QueryError};
use crate::{
    database::{EventDatabase, QueryParameters},
    error::Error,
    event::{
        event_data::EventData,
        sections::{
            key_config::SignatureError,
            seal::{EventSeal, Seal},
        },
        KeyEvent,
    },
    event_message::{
        msg::KeriEvent,
        signature::{verified_witness_signatures, Nontransferable, Signature, SignerData},
        signed_event_message::{
            SignedEventMessage, SignedNontransferableReceipt, SignedTransferableReceipt,
        },
    },
    prefix::{IdentifierPrefix, IndexedSignature},
    state::{EventSemantics, IdentifierState},
};

#[derive(Error, Debug, Serialize, Deserialize)]
pub enum VerificationError {
    #[error("Faulty signatures")]
    VerificationFailure,

    #[error(transparent)]
    SignatureError(#[from] SignatureError),

    #[error("Not establishment event: {0:?}")]
    NotEstablishment(EventSeal),

    #[error("Missing signer identifier")]
    MissingSignerId,

    #[error("No signatures attached")]
    MissingSignatures,

    #[error("Needs more info: {0}")]
    MoreInfo(#[from] MoreInfoError),

    /// The signature is under keys its signer has since rotated away from.
    /// It stands as a record of what was signed then, but not for anything
    /// the signer is to be held to now.
    #[error("signed under {signed_with:?}, but the signer's keys are now those of {current:?}")]
    NotCurrent {
        signed_with: EventSeal,
        current: EventSeal,
    },
}

#[derive(Error, Debug, Serialize, Deserialize)]
pub enum MoreInfoError {
    #[error("Corresponding event not found: {0}")]
    EventNotFound(EventSeal),
    #[error("Unknown signer identifier: {0}")]
    UnknownIdentifier(IdentifierPrefix),
}

pub struct EventValidator<D: EventDatabase> {
    event_storage: EventStorage<D>,
}

impl<D: EventDatabase> EventValidator<D> {
    pub fn new(event_database: Arc<D>) -> Self {
        Self {
            event_storage: EventStorage::new(event_database),
        }
    }
}
impl<D: EventDatabase> EventValidator<D> {
    /// Validate Event
    ///
    /// Validates a Key Event against the latest state
    /// of the Identifier and applies it to update the state
    /// returns the updated state
    pub fn validate_event(
        &self,
        signed_event: &SignedEventMessage,
    ) -> Result<Option<IdentifierState>, Error> {
        // The KERI specification: a key event without at least one
        // verifiable controller signature is dropped, not escrowed or
        // otherwise accepted, so spurious unsigned events cannot fill escrows.
        if signed_event.signatures.is_empty() {
            return Err(Error::MissingSignatures);
        }
        let id = signed_event.event_message.data.get_prefix();
        // First seen, always seen: an event a superseding recovery took off
        // the KEL is part of its history already, not a new event.
        if self
            .event_storage
            .is_disputed(&id, &signed_event.event_message.digest()?)?
        {
            return Err(Error::EventAlreadyAccepted);
        }
        let new_state = match self
            .event_storage
            .get_state(&id)
            .map(|state| self.apply_signed(state, signed_event))
        {
            Some(Err(Error::EventDuplicateError)) => match self.superseding(signed_event)? {
                Some(state) => state,
                None => return Err(self.duplicate(signed_event)),
            },
            Some(new_state) => new_state?,
            None => self.apply_signed(IdentifierState::default(), signed_event)?,
        };
        self.check_config_traits(signed_event)?;
        // If delegated event, check its delegator seal.
        if let Some(delegator) = self.delegator_of(signed_event)? {
            self.check_delegation(&delegator, signed_event)?;
        };

        // check if there are enough receipts and escrow
        let sn = signed_event.event_message.data.get_sn();
        let (mut couples, mut indexed) = (vec![], vec![]);
        if let Some(rcts) = self.event_storage.get_nt_receipts_for(
            &id,
            sn,
            &signed_event.event_message.digest()?,
        )? {
            rcts.signatures.iter().for_each(|s| match s {
                Nontransferable::Couplet(c) => {
                    couples.append(&mut c.clone());
                }
                Nontransferable::Indexed(signatures) => indexed.append(&mut signatures.clone()),
            });
        };
        if new_state.witness_config.enough_receipts(couples, indexed)? {
            Ok(Some(new_state))
        } else {
            Err(Error::NotEnoughReceiptsError)
        }
    }

    /// The event's controller signatures that verify against the keys it is
    /// signed with: the keys it establishes, or the current ones for an
    /// interaction event.
    pub fn verified_signatures(
        &self,
        signed_event: &SignedEventMessage,
    ) -> Result<Vec<IndexedSignature>, Error> {
        let state = self
            .event_storage
            .get_state(&signed_event.event_message.data.get_prefix())
            .unwrap_or_default();
        Ok(signed_event
            .event_message
            .apply_to(state)?
            .current
            .verified_signatures(
                &signed_event.event_message.encode()?,
                &signed_event.signatures,
            ))
    }

    /// Applies the event to `state` and checks its controller signatures.
    /// Only the signatures that verify count: they must satisfy the new
    /// signing threshold and, for a rotation, the prior next threshold.
    fn apply_signed(
        &self,
        state: IdentifierState,
        signed_event: &SignedEventMessage,
    ) -> Result<IdentifierState, Error> {
        let new_state = signed_event.event_message.apply_to(state.clone())?;
        let verified = new_state.current.verified_signatures(
            &signed_event.event_message.encode()?,
            &signed_event.signatures,
        );
        if verified.is_empty() {
            return Err(Error::SignatureVerificationError);
        }
        if let EventData::Rot(rot) | EventData::Drt(rot) =
            signed_event.event_message.data.get_event_data()
        {
            state.current.next_keys_data.check_threshold(
                &rot.key_config.public_keys,
                verified.iter().map(|sig| &sig.index),
            )?;
        }
        new_state.current.threshold.enough_signatures(
            &verified
                .iter()
                .map(|sig| sig.index.current() as usize)
                .collect::<Vec<_>>(),
        )?;
        Ok(new_state)
    }

    /// The key state after `signed_event` when it supersedes the event its
    /// KEL holds at its location, following the superseding rules for
    /// recovery of the KERI specification:
    ///
    /// - A0: a rotation supersedes an interaction that follows the latest
    ///   rotation;
    /// - A1, A2: nothing else supersedes for a non-delegated KEL, and an
    ///   interaction supersedes nothing;
    /// - B: a delegated rotation supersedes the latest delegated rotation
    ///   when its delegator anchored it later: in a later event (B1), later
    ///   in the same event's seals (B2), or in a rotation that superseded
    ///   the interaction anchoring the other (B3);
    /// - C: or in a delegated rotation that superseded the delegated
    ///   rotation anchoring the other, by these same rules applied to the
    ///   delegator's own delegator, up to the root of the delegation.
    ///
    /// The superseding event must verify against the key state before its
    /// location; the rest of its validation follows as for any event.
    pub(crate) fn superseding(
        &self,
        signed_event: &SignedEventMessage,
    ) -> Result<Option<IdentifierState>, Error> {
        let event = &signed_event.event_message;
        let id = event.data.get_prefix();
        let sn = event.data.get_sn();
        let is_rotation = |event: &KeriEvent<KeyEvent>| {
            matches!(
                event.data.get_event_data(),
                EventData::Rot(_) | EventData::Drt(_)
            )
        };
        if !is_rotation(event) || sn == 0 {
            return Ok(None);
        }
        let (Some(current), Some(accepted)) = (
            self.event_storage.get_state(&id),
            self.event_storage.get_event_at_sn(&id, sn),
        ) else {
            return Ok(None);
        };
        let superseded = accepted.signed_event_message;
        if superseded.event_message == *event {
            return Ok(None);
        }
        let Some(prior) = self.event_storage.compute_state_at_sn(&id, sn - 1)? else {
            return Ok(None);
        };
        let Ok(state) = self.apply_signed(prior, signed_event) else {
            return Ok(None);
        };
        let delegated = |event: &KeriEvent<KeyEvent>| {
            event.event_type == crate::event_message::EventTypeTag::Drt
        };
        let supersedes = match superseded.event_message.data.get_event_data() {
            // A0
            EventData::Ixn(_) => current.last_est.sn < sn,
            // B, for the latest delegated rotation only
            EventData::Rot(_) | EventData::Drt(_)
                if delegated(event)
                    && delegated(&superseded.event_message)
                    && current.last_est.sn == sn =>
            {
                match &current.delegator {
                    Some(delegator) => self.later_delegation(delegator, signed_event, &superseded),
                    None => false,
                }
            }
            // A1, and nothing supersedes an inception
            _ => false,
        };
        Ok(supersedes.then_some(state))
    }

    /// Whether the delegator anchored `superseding` later than
    /// `superseded`, by rules B1 to B3 and, through further delegators, C.
    fn later_delegation(
        &self,
        delegator: &IdentifierPrefix,
        superseding: &SignedEventMessage,
        superseded: &SignedEventMessage,
    ) -> bool {
        let (Some((new_anchor, new_index)), Some((old_anchor, old_index))) = (
            self.delegating_event(delegator, superseding),
            self.delegating_event(delegator, superseded),
        ) else {
            return false;
        };
        let (new_sn, old_sn) = (
            new_anchor.event_message.data.get_sn(),
            old_anchor.event_message.data.get_sn(),
        );
        let same_event =
            new_anchor.event_message.digest().ok() == old_anchor.event_message.digest().ok();
        // B1
        new_sn > old_sn
            // B2
            || (same_event && new_index > old_index)
            // B3 and C
            || (new_sn == old_sn
                && !same_event
                && self.superseded_anchor(delegator, &new_anchor, &old_anchor))
    }

    /// Whether, in the delegator's KEL, `new_anchor` superseded
    /// `old_anchor`: a rotation over an interaction (B3), or a delegated
    /// rotation that superseded another by the delegator's own delegator's
    /// approval (C, recursively up to the root).
    fn superseded_anchor(
        &self,
        delegator: &IdentifierPrefix,
        new_anchor: &SignedEventMessage,
        old_anchor: &SignedEventMessage,
    ) -> bool {
        let disputed = old_anchor
            .event_message
            .digest()
            .ok()
            .and_then(|digest| self.event_storage.is_disputed(delegator, &digest).ok())
            .unwrap_or(false);
        if !disputed {
            return false;
        }
        let tag = |anchor: &SignedEventMessage| anchor.event_message.event_type.clone();
        use crate::event_message::EventTypeTag::{Drt, Ixn, Rot};
        match (tag(new_anchor), tag(old_anchor)) {
            (Rot | Drt, Ixn) => true,
            (Drt, Drt) => self
                .event_storage
                .get_state(delegator)
                .and_then(|state| state.delegator)
                .is_some_and(|above| self.later_delegation(&above, new_anchor, old_anchor)),
            _ => false,
        }
    }

    /// The event of `delegator`'s KEL anchoring `delegated`, and the
    /// position of the anchoring seal among its seals. The source seal
    /// attached to the delegated event names it, also when the delegator
    /// has since superseded it; without one the delegator's KEL is
    /// searched.
    fn delegating_event(
        &self,
        delegator: &IdentifierPrefix,
        delegated: &SignedEventMessage,
    ) -> Option<(SignedEventMessage, usize)> {
        let event = &delegated.event_message;
        let anchor_index = |anchor: &KeriEvent<KeyEvent>| {
            anchored_seals(anchor).iter().position(|seal| {
                seal.prefix == event.data.get_prefix()
                    && seal.sn == event.data.get_sn()
                    && event.compare_digest(&seal.event_digest()).unwrap_or(false)
            })
        };
        let from_source = delegated.delegator_seal.as_ref().and_then(|source| {
            let anchor = self
                .event_storage
                .get_event_by_digest(&source.digest.said)?
                .signed_event_message;
            let data = &anchor.event_message.data;
            (data.get_prefix() == *delegator && data.get_sn() == source.sn).then_some(anchor)
        });
        if let Some(anchor) = from_source {
            return anchor_index(&anchor.event_message).map(|index| (anchor, index));
        }
        self.event_storage
            .events_db
            .get_kel_finalized_events(QueryParameters::All { id: delegator })?
            .map(|event| event.signed_event_message)
            .find_map(|anchor| anchor_index(&anchor.event_message).map(|index| (anchor, index)))
    }

    /// Classifies an event at a location that already holds an accepted
    /// event. The KERI specification: a duplicitous event is a verified but
    /// different version of an event at the same location. The accepted
    /// event itself is not duplicitous, and an event that does not verify
    /// against the key state before its location is dropped. A delegated
    /// event is verified only with its delegator's anchor, so one without
    /// it is dropped too, whether it arrived before or after the accepted
    /// event.
    fn duplicate(&self, signed_event: &SignedEventMessage) -> Error {
        let id = signed_event.event_message.data.get_prefix();
        let sn = signed_event.event_message.data.get_sn();
        if let Some(accepted) = self.event_storage.get_event_at_sn(&id, sn) {
            if accepted.signed_event_message.event_message == signed_event.event_message {
                return Error::EventAlreadyAccepted;
            }
        }
        let prior = match sn.checked_sub(1) {
            None => Ok(Some(IdentifierState::default())),
            Some(prior_sn) => self.event_storage.compute_state_at_sn(&id, prior_sn),
        };
        match prior.map(|state| state.map(|state| self.apply_signed(state, signed_event))) {
            Ok(Some(Ok(_))) => match self.delegator_of(signed_event) {
                Ok(Some(delegator)) => match self.check_delegation(&delegator, signed_event) {
                    Ok(()) => Error::EventDuplicateError,
                    Err(_) => Error::UnanchoredDelegatedEvent,
                },
                Ok(None) => Error::EventDuplicateError,
                Err(e) => e,
            },
            Ok(Some(Err(Error::NotEnoughSigsError))) | Ok(None) => {
                Error::SignatureVerificationError
            }
            Ok(Some(Err(e))) | Err(e) => e,
        }
    }

    /// Process Validator Receipt
    ///
    /// Checks the receipt against the receipted event
    /// and the state of the validator, returns the state
    /// of the identifier being receipted
    pub fn validate_validator_receipt(
        &self,
        vrc: &SignedTransferableReceipt,
    ) -> Result<Option<IdentifierState>, Error> {
        self.event_storage
            .refuse_abandoned_signer(Some(&vrc.validator_seal.prefix))?;
        if let Some(event) = self
            .event_storage
            .get_event_at_sn(&vrc.body.prefix, vrc.body.sn)
        {
            let kp = self
                .event_storage
                .get_keys_at_event(
                    &vrc.validator_seal.prefix,
                    vrc.validator_seal.sn,
                    &vrc.validator_seal.event_digest(),
                )?
                .ok_or(Error::EventOutOfOrderError)?;
            if kp.verify(
                &event.signed_event_message.event_message.encode()?,
                &vrc.signatures,
            )? {
                Ok(())
            } else {
                Err(Error::SignatureVerificationError)
            }
        } else {
            Err(Error::MissingEvent)
        }?;
        Ok(self.event_storage.get_state(&vrc.body.prefix))
    }

    /// Process Witness Receipt
    ///
    /// Checks the receipt against the receipted event and returns it with
    /// only the witness signatures that verify, or an error when none does.
    pub fn validate_witness_receipt(
        &self,
        rct: &SignedNontransferableReceipt,
    ) -> Result<SignedNontransferableReceipt, Error> {
        let (id, sn) = (&rct.body.prefix, rct.body.sn);
        // There's no receipted event id database so we can't verify signatures
        // A receipt of another event than the one the KEL holds at its
        // location, such as an escrowed recovery, waits for its event.
        let event = self
            .event_storage
            .get_event_at_sn(id, sn)
            .filter(|event| {
                event.signed_event_message.event_message.digest().ok()
                    == Some(rct.body.receipted_event_digest.clone())
            })
            .ok_or(Error::MissingEvent)?;
        let witnesses = self
            .event_storage
            .compute_state_at_event(sn, id, &rct.body.receipted_event_digest)?
            .ok_or(Error::MissingEvent)?
            .witness_config
            .witnesses;
        let signatures = verified_witness_signatures(
            rct.signatures.clone(),
            &witnesses,
            &event.signed_event_message.event_message.encode()?,
        );
        if signatures.is_empty() {
            return Err(Error::SignatureVerificationError);
        }
        Ok(SignedNontransferableReceipt {
            body: rct.body.clone(),
            signatures,
        })
    }

    pub fn verify(&self, data: &[u8], sig: &Signature) -> Result<(), VerificationError> {
        match sig {
            Signature::Transferable(signer_data, sigs) => {
                let seal = match signer_data {
                    SignerData::EventSeal(seal) => Ok(seal.clone()),
                    SignerData::LastEstablishment(id) => self
                        .event_storage
                        .get_last_establishment_event_seal(id)
                        .ok_or::<VerificationError>(
                            MoreInfoError::UnknownIdentifier(id.clone()).into(),
                        ),
                    SignerData::JustSignatures => Err(VerificationError::MissingSignerId),
                }?;
                let kp = self
                    .event_storage
                    .get_keys_at_event(&seal.prefix, seal.sn, &seal.event_digest())
                    .map_err(|_| VerificationError::NotEstablishment(seal.clone()))?; // error means that event wasn't found
                match kp {
                    Some(kp) => kp
                        .verify(data, sigs)?
                        .then_some(())
                        .ok_or(VerificationError::VerificationFailure),
                    None => Err(MoreInfoError::EventNotFound(seal).into()),
                }
            }
            Signature::NonTransferable(Nontransferable::Couplet(couplets)) => {
                crate::event_message::signature::couplets_verify(couplets, data)
                    .then_some(())
                    .ok_or(VerificationError::VerificationFailure)
            }
            Signature::NonTransferable(Nontransferable::Indexed(_sigs)) => {
                Err(VerificationError::MissingSignerId)
            }
        }
    }

    /// Checks that the delegator approved the delegated event: an event of
    /// the delegator's KEL anchors an event seal whose `i`, `s` and `d` name
    /// the delegated event. The source seal attached to the delegated event
    /// points at that event; without one, or when it points elsewhere, the
    /// delegator's KEL is searched, as the KERI specification lets a
    /// validator find the delegating seal itself.
    fn check_delegation(
        &self,
        delegator: &IdentifierPrefix,
        signed_event: &SignedEventMessage,
    ) -> Result<(), Error> {
        let delegated = &signed_event.event_message;
        let anchors = |event: &KeriEvent<KeyEvent>| {
            anchored_seals(event).iter().any(|seal| {
                seal.prefix == delegated.data.get_prefix()
                    && seal.sn == delegated.data.get_sn()
                    && delegated
                        .compare_digest(&seal.event_digest())
                        .unwrap_or(false)
            })
        };
        let source = signed_event.delegator_seal.as_ref().map(|source| {
            self.event_storage
                .get_event_at_sn(delegator, source.sn)
                .map(|event| event.signed_event_message.event_message)
                .filter(|event| event.compare_digest(&source.digest.said).unwrap_or(false))
        });
        if let Some(Some(event)) = &source {
            if anchors(event) {
                return Ok(());
            }
        }
        let found = self
            .event_storage
            .events_db
            .get_kel_finalized_events(QueryParameters::All { id: delegator })
            .is_some_and(|mut kel| {
                kel.any(|event| anchors(&event.signed_event_message.event_message))
            });
        tracing::debug!(
            %delegator,
            source_seal = ?signed_event.delegator_seal,
            found,
            "looking up the delegating event"
        );
        match source {
            _ if found => Ok(()),
            // The delegating event is not in the delegator's KEL yet.
            Some(None) => Err(Error::MissingDelegatingEventError),
            None => Err(Error::MissingDelegatorSealError(delegator.clone())),
            Some(Some(_)) => Err(Error::SemanticError(
                "the delegating event does not anchor the delegated event".to_string(),
            )),
        }
    }

    /// Drops an event that breaks a configuration trait of the inception of
    /// its own KEL (`EO`: establishment events only) or of its delegator's
    /// (`DND`: do not delegate), as the KERI specification requires. A trait
    /// of a KEL not known yet is checked once that KEL arrives, when the
    /// event is released from its escrow.
    fn check_config_traits(&self, signed_event: &SignedEventMessage) -> Result<(), Error> {
        let event = &signed_event.event_message;
        let id = event.data.get_prefix();
        if matches!(event.data.get_event_data(), EventData::Ixn(_))
            && self.inception_traits(&id).iter().any(|t| t == "EO")
        {
            return Err(Error::ConfigTraitViolation(format!(
                "{id} is establishment only (EO): no interaction events"
            )));
        }
        let delegator = match (event.data.get_event_data(), &event.event_type) {
            (EventData::Dip(dip), _) => Some(dip.delegator),
            (_, crate::event_message::EventTypeTag::Drt) => self
                .event_storage
                .get_state(&id)
                .and_then(|state| state.delegator),
            _ => None,
        };
        if let Some(delegator) = delegator {
            if self.inception_traits(&delegator).iter().any(|t| t == "DND") {
                return Err(Error::ConfigTraitViolation(format!(
                    "delegator {delegator} does not delegate (DND)"
                )));
            }
        }
        Ok(())
    }

    /// Configuration traits of the inception of `id`'s KEL, if known.
    fn inception_traits(&self, id: &IdentifierPrefix) -> Vec<String> {
        self.event_storage
            .get_event_at_sn(id, 0)
            .map(
                |icp| match icp.signed_event_message.event_message.data.event_data {
                    EventData::Icp(icp) => icp.inception_configuration,
                    EventData::Dip(dip) => dip.inception_data.inception_configuration,
                    _ => vec![],
                },
            )
            .unwrap_or_default()
    }

    /// The delegator of a delegated event; `None` for an event of an
    /// identifier that is not delegated. A parsed `drt` carries the same
    /// data as a `rot`, so only the type tag tells a delegated rotation
    /// apart.
    fn delegator_of(
        &self,
        signed_event: &SignedEventMessage,
    ) -> Result<Option<IdentifierPrefix>, Error> {
        let event = &signed_event.event_message;
        Ok(match (event.data.get_event_data(), &event.event_type) {
            (EventData::Dip(dip), _) => Some(dip.delegator),
            (EventData::Rot(_) | EventData::Drt(_), crate::event_message::EventTypeTag::Drt) => {
                Some(
                    self.event_storage
                        .get_state(&event.data.get_prefix())
                        .ok_or_else(|| {
                            Error::SemanticError("Missing state of delegated identifier".into())
                        })?
                        .delegator
                        .ok_or_else(|| Error::SemanticError("Missing delegator".into()))?,
                )
            }
            _ => None,
        })
    }
}

/// The event seals an event anchors in its `a` field.
fn anchored_seals(event: &KeriEvent<KeyEvent>) -> Vec<EventSeal> {
    let data = match event.data.get_event_data() {
        EventData::Icp(icp) => icp.data,
        EventData::Dip(dip) => dip.inception_data.data,
        EventData::Rot(rot) | EventData::Drt(rot) => rot.data,
        EventData::Ixn(ixn) => ixn.data,
    };
    data.into_iter()
        .filter_map(|seal| match seal {
            Seal::Event(seal) => Some(seal),
            _ => None,
        })
        .collect()
}

impl<D: EventDatabase> EventValidator<D> {
    #[cfg(feature = "query")]
    pub fn process_signed_ksn_reply(
        &self,
        rpy: &SignedReply,
    ) -> Result<Option<IdentifierState>, Error> {
        use crate::query::reply_event::{bada_logic, ReplyRoute};

        let route = rpy.reply.get_route();
        // check if signature was made by ksn creator
        if let ReplyRoute::Ksn(signer_id, ksn) = route {
            if rpy.signature.get_signer().ok_or(Error::MissingSigner)? != signer_id {
                return Err(QueryError::Error("Wrong reply message signer".into()).into());
            };
            self.event_storage
                .refuse_abandoned_signer(Some(&signer_id))?;
            self.verify(&rpy.reply.encode()?, &rpy.signature)?;

            rpy.reply.check_digest()?;
            let reply_prefix = ksn.state.prefix.clone();

            // check if there's previous reply to compare
            if let Some(old_rpy) = self.event_storage.get_last_ksn_reply(
                &reply_prefix,
                &rpy.signature.get_signer().ok_or(Error::MissingSigner)?,
            ) {
                bada_logic(rpy, &old_rpy)?;
            };

            // now unpack ksn and check its details
            self.check_ksn(&ksn, &signer_id)?;
            Ok(Some(ksn.state))
        } else {
            Err(Error::SemanticError("wrong route type".into()))
        }
    }

    #[cfg(feature = "query")]
    pub fn check_timestamp_with_last_ksn(
        &self,
        new_dt: DateTime<FixedOffset>,
        pref: &IdentifierPrefix,
        aid: &IdentifierPrefix,
    ) -> Result<(), Error> {
        match self.event_storage.get_last_ksn_reply(pref, aid) {
            Some(old_ksn) => {
                let old_dt = old_ksn.reply.get_timestamp();
                if old_dt > new_dt {
                    Err(QueryError::StaleKsn.into())
                } else {
                    Ok(())
                }
            }
            None => Err(Error::EventOutOfOrderError),
        }
    }

    #[cfg(feature = "query")]
    fn check_ksn(
        &self,
        ksn: &KeyStateNotice,
        aid: &IdentifierPrefix,
    ) -> Result<Option<IdentifierState>, Error> {
        use std::cmp::Ordering;

        // check ksn digest
        let ksn_sn = ksn.state.sn;
        let ksn_pre = ksn.state.prefix.clone();
        let event_from_db = self
            .event_storage
            .get_event_at_sn(&ksn_pre, ksn_sn)
            .ok_or(Error::EventOutOfOrderError)?
            .signed_event_message
            .event_message;
        event_from_db
            .compare_digest(&ksn.state.last_event_digest.clone().into())?
            .then_some(())
            .ok_or::<Error>(Error::IncorrectDigest)?;

        match self.check_timestamp_with_last_ksn(ksn.timestamp, &ksn_pre, aid) {
            Err(Error::EventOutOfOrderError) => {
                // no previous accepted ksn from that aid in db
                Ok(())
            }
            e => e,
        }?;

        // check new ksn with actual database state for that prefix
        let state = self
            .event_storage
            .get_state(&ksn_pre)
            .ok_or::<Error>(Error::EventOutOfOrderError)?;

        match state.sn.cmp(&ksn_sn) {
            Ordering::Less => Err(Error::EventOutOfOrderError),
            Ordering::Equal => Ok(Some(state)),
            Ordering::Greater => Err(QueryError::StaleKsn.into()),
        }
    }
}

#[test]
fn test_check_delegation() -> Result<(), Error> {
    use crate::event_message::cesr_adapter::parse_cesr_stream;
    use std::{convert::TryFrom, fs, sync::Arc};

    use tempfile::Builder;

    use crate::{
        database::redb::RedbDatabase,
        event_message::signed_event_message::{Message, Notice},
        processor::{basic_processor::BasicProcessor, Processor},
    };
    use tempfile::NamedTempFile;

    // Create test db and event processor.
    let root = Builder::new().prefix("test-db").tempdir().unwrap();
    fs::create_dir_all(root.path()).unwrap();
    let events_db_path = NamedTempFile::new().unwrap();
    let events_database = Arc::new(RedbDatabase::new(events_db_path.path()).unwrap());
    let event_processor = BasicProcessor::new(events_database.clone(), None);

    // Events and sigs are from keripy `test_delegation` test.
    // (keripy/tests/core/test_delegating.py:#test_delegation)

    // Process icp.
    let delegator_icp_raw = br#"-_AAACAA{"v":"KERI10JSON00012b_","t":"icp","d":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH","s":"0","kt":"1","k":["DKiNnDmdOkcBjcAqL2FFhMZnSlPfNyGrJlCjJmX5b1nU"],"nt":"1","n":["EMP7Lg6BtehOYZt2RwOqXLNfMUiUllejAp8G_5EiANXR"],"bt":"0","b":[],"c":[],"a":[]}-KAWAAArkDBeflIAo4kBsKnc754XHJvdLnf04iq-noTFEJkbv2MeIGZtx6lIfJPmRSEmFMUkFW4otRrMeBGQ0-nlhHEE"#;
    let parsed = parse_cesr_stream(delegator_icp_raw).unwrap();
    let deserialized_icp = Message::try_from(parsed).unwrap();
    event_processor.process(&deserialized_icp)?;
    let delegator_id = "EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH".parse()?;

    // Delegated inception event.
    let dip_raw = br#"-_AAACAA{"v":"KERI10JSON00015f_","t":"dip","d":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s":"0","kt":"1","k":["DLitcfMnabnLt-PNCaXdVwX45wsG93Wd8eW9QiZrlKYQ"],"nt":"1","n":["EDjXvWdaNJx7pAIr72Va6JhHxc7Pf4ScYJG496ky8lK8"],"bt":"0","b":[],"c":[],"a":[],"di":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH"}-KAWAABv6Q3s-1Tif-ksrx7ul9OKyOL_ZPHHp6lB9He4n6kswjm9VvHXzWB3O7RS2OQNWhx8bd3ycg9bWRPRrcKADoYC-SAMMAABEJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNwsS"#;
    let parsed = parse_cesr_stream(dip_raw).unwrap();
    let msg = Message::try_from(parsed).unwrap();
    if let Message::Notice(Notice::Event(dip)) = msg {
        let validator = EventValidator::new(events_database.clone());
        // The source seal points at the delegator's event at sn 1, which
        // is not there yet.
        assert!(matches!(
            validator.check_delegation(&delegator_id, &dip),
            Err(Error::MissingDelegatingEventError)
        ));

        // Process delegating event.
        let delegating_event_raw = br#"-_AAACAA{"v":"KERI10JSON00013a_","t":"ixn","d":"EJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNwsS","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH","s":"1","p":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH","a":[{"i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s":"0","d":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj"}]}-KAWAADFmoctrQkBbm47vuk7ejMbQ1y5vKD0Nfo8cqzbETZAlEPdbgVRSFta1-Bpv0y1RiDrCxa_0IOp906gYqDPXIwG"#;
        let parsed = parse_cesr_stream(delegating_event_raw).unwrap();
        let deserialized_ixn = Message::try_from(parsed).unwrap();
        event_processor.process(&deserialized_ixn)?;

        // Check the delegation again.
        assert!(validator.check_delegation(&delegator_id, &dip).is_ok());
    };

    Ok(())
}
