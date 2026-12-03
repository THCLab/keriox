use keri_controller::{
    identifier::query::QueryResponse, BasicPrefix, IdentifierPrefix, LocationScheme, Oobi,
    SelfSigningPrefix,
};
use keri_core::event_message::msg::KeriEvent;
use keri_core::{
    actor::prelude::SelfAddressingIdentifier,
    event::sections::seal::{EventSeal, Seal},
    event::KeyEvent,
    event_message::{signature::Signature, signed_event_message::Notice},
    query::query_event::QueryEvent,
    state::{IdentifierState, IdentifierStatus},
};
use teliox::{
    ipex::{Admit, Grant},
    registry::{AcdcBinding, Blinding, Disclosure, Pending, Policy, Presentation, Verdict},
};

use crate::advanced::error::Result;
use crate::advanced::types::VerificationIssue;

pub use keri_controller::identifier::mechanics::forwards::Forward;
pub use keri_controller::identifier::query::WatcherResponseError;
pub use keri_controller::ActionRequired;

use keri_core::prefix::IndexedSignature;

/// The storage-specific identifier this wrapper dispatches to.
pub(crate) enum IdentifierInner {
    Redb(keri_controller::RedbIdentifier),
    #[cfg(feature = "storage-postgres")]
    Postgres(keri_controller::PostgresIdentifier),
}

/// Run the same expression against whichever backend identifier is inside.
/// The generic `keri_controller::identifier::Identifier<D, T, S>` has one
/// set of methods for every backend, so both arms are textually identical.
macro_rules! dispatch {
    ($self:expr, $i:ident => $body:expr) => {
        match &$self.inner {
            IdentifierInner::Redb($i) => $body,
            #[cfg(feature = "storage-postgres")]
            IdentifierInner::Postgres($i) => $body,
        }
    };
}

macro_rules! dispatch_mut {
    ($self:expr, $i:ident => $body:expr) => {
        match &mut $self.inner {
            IdentifierInner::Redb($i) => $body,
            #[cfg(feature = "storage-postgres")]
            IdentifierInner::Postgres($i) => $body,
        }
    };
}

/// Concrete identifier wrapping the storage-specific
/// `keri_controller::identifier::Identifier` (redb or Postgres backed).
pub struct Identifier {
    pub(crate) inner: IdentifierInner,
}

impl Identifier {
    /// Construct an `Identifier` from an existing `RedbIdentifier`.
    ///
    /// Escape hatch for consumers that need to build an `Identifier` outside
    /// of [`crate::advanced::store::KeriStore`] — for example, loading a multisig group
    /// identifier using an already-resolved prefix and a controller shared
    /// with the initiating member alias. Most users should prefer
    /// [`KeriStore::load`](crate::advanced::store::KeriStore::load).
    pub fn from_inner(inner: keri_controller::RedbIdentifier) -> Self {
        Self {
            inner: IdentifierInner::Redb(inner),
        }
    }

    /// Construct an `Identifier` from an existing `PostgresIdentifier`.
    #[cfg(feature = "storage-postgres")]
    pub fn from_inner_postgres(inner: keri_controller::PostgresIdentifier) -> Self {
        Self {
            inner: IdentifierInner::Postgres(inner),
        }
    }

    /// Borrow the underlying `RedbIdentifier`, if this identifier is
    /// redb-backed (`None` for other storage backends).
    ///
    /// Low-level escape hatch paired with [`Self::from_inner`]. Most SDK users
    /// should not need this — prefer the public methods on `Identifier`.
    pub fn inner(&self) -> Option<&keri_controller::RedbIdentifier> {
        match &self.inner {
            IdentifierInner::Redb(inner) => Some(inner),
            #[cfg(feature = "storage-postgres")]
            _ => None,
        }
    }

    /// Mutably borrow the underlying `RedbIdentifier`, if redb-backed.
    pub fn inner_mut(&mut self) -> Option<&mut keri_controller::RedbIdentifier> {
        match &mut self.inner {
            IdentifierInner::Redb(inner) => Some(inner),
            #[cfg(feature = "storage-postgres")]
            _ => None,
        }
    }

    // ── Identity ────────────────────────────────────────────────────────────

    pub fn id(&self) -> &IdentifierPrefix {
        dispatch!(self, i => {
            i.id()
        })
    }

    /// The KERI version this identifier's controller writes its messages in.
    pub fn keri_version(&self) -> keri_core::event_message::keri_version::KeriVersion {
        dispatch!(self, i => {
            i.known_events.version
        })
    }

    // ── State / KEL accessors ────────────────────────────────────────────────

    /// Returns accepted `IdentifierState` for any known identifier.
    pub fn find_state(&self, id: &IdentifierPrefix) -> Result<IdentifierState> {
        dispatch!(self, i => {
            Ok(i.find_state(id)?)
        })
    }

    /// Status of an identifier whose log is known locally, including
    /// whether and where it was abandoned.
    pub fn find_status(&self, id: &IdentifierPrefix) -> Result<IdentifierStatus> {
        dispatch!(self, i => {
            Ok(i.find_status(id)?)
        })
    }

    /// Whether this identifier is abandoned, i.e. its key event log is final.
    pub fn is_abandoned(&self) -> bool {
        dispatch!(self, i => {
            i.is_abandoned()
        })
    }

    pub fn current_public_keys(&self) -> Result<Vec<BasicPrefix>> {
        dispatch!(self, i => {
            Ok(i.current_public_keys()?)
        })
    }

    /// Tell this identifier which of its current keys this controller signs
    /// with, when it has several (a group view on a device holding one
    /// slot). [`Self::notify_witnesses`] then sends an event only when this
    /// key signs it at the lowest index, for groups whose every member
    /// holds the fully signed event. Leave it unset when this device alone
    /// collects the signatures: it then sends every event it finalizes.
    pub fn set_own_key(&mut self, key: BasicPrefix) {
        dispatch_mut!(self, i => i.set_own_key(key))
    }

    pub fn witnesses(&self) -> Vec<BasicPrefix> {
        dispatch!(self, i => i.witnesses().collect())
    }

    /// The stored, signed CESR form of an event identified by its digest.
    pub fn get_signed_event_cesr(
        &self,
        digest: &said::SelfAddressingIdentifier,
    ) -> Option<Vec<u8>> {
        dispatch!(self, i => i.get_signed_event_cesr(digest))
    }

    /// The last establishment event seal of any locally known identifier.
    pub fn last_establishment_event_seal_of(&self, id: &IdentifierPrefix) -> Option<EventSeal> {
        dispatch!(self, i => i.known_events.storage.get_last_establishment_event_seal(id))
    }

    pub fn watchers(&self) -> Result<Vec<IdentifierPrefix>> {
        dispatch!(self, i => {
            Ok(i.watchers()?)
        })
    }

    /// Returns own identifier's accepted KEL with receipts.
    pub fn get_own_kel(&self) -> Option<Vec<Notice>> {
        dispatch!(self, i => {
            i.get_own_kel()
        })
    }

    /// Returns any identifier's accepted KEL with receipts.
    pub fn get_kel(&self, id: &IdentifierPrefix) -> Option<Vec<Notice>> {
        dispatch!(self, i => {
            i.get_kel(id)
        })
    }

    /// Returns own identifier's accepted KEL (with receipts) as a CESR stream.
    pub fn get_own_kel_cesr(&self) -> Option<Result<String>> {
        self.get_own_kel().map(notices_to_cesr)
    }

    /// Returns any identifier's accepted KEL (with receipts) as a CESR stream.
    pub fn get_kel_cesr(&self, id: &IdentifierPrefix) -> Option<Result<String>> {
        self.get_kel(id).map(notices_to_cesr)
    }

    // ── KEL management ──────────────────────────────────────────────────────

    /// Generate an interaction event anchoring the given SAIs.
    pub fn anchor(&self, payload: &[SelfAddressingIdentifier]) -> Result<String> {
        dispatch!(self, i => {
            Ok(i.anchor(payload)?)
        })
    }

    /// Generate a rotation event.
    pub async fn rotate(
        &self,
        current_keys: Vec<BasicPrefix>,
        new_next_keys: Vec<BasicPrefix>,
        new_next_threshold: u64,
        witness_to_add: Vec<LocationScheme>,
        witness_to_remove: Vec<BasicPrefix>,
        witness_threshold: u64,
    ) -> Result<String> {
        dispatch!(self, i => {
            Ok(i
                .rotate(
                    current_keys,
                    new_next_keys,
                    new_next_threshold,
                    witness_to_add,
                    witness_to_remove,
                    witness_threshold,
                )
                .await?)
        })
    }

    /// Like [`Identifier::rotate`] but also sets the new current
    /// signature threshold (`kt`). Plain `rotate` leaves `kt` at
    /// the builder default of 1 — use this variant when raising
    /// or lowering the multi-sig threshold.
    pub async fn rotate_with_thresholds(
        &self,
        current_keys: Vec<BasicPrefix>,
        new_signature_threshold: u64,
        new_next_keys: Vec<BasicPrefix>,
        new_next_threshold: u64,
        witness_to_add: Vec<LocationScheme>,
        witness_to_remove: Vec<BasicPrefix>,
        witness_threshold: u64,
    ) -> Result<String> {
        dispatch!(self, i => {
            Ok(i
                .rotate_with_thresholds(
                    current_keys,
                    new_signature_threshold,
                    new_next_keys,
                    new_next_threshold,
                    witness_to_add,
                    witness_to_remove,
                    witness_threshold,
                )
                .await?)
        })
    }

    /// Finalise a rotation event (sign + save + queue for witness notification).
    /// Build the event that abandons this identifier: it reveals
    /// `current_keys`, the keys the last establishment event committed to,
    /// and commits to no next keys, so nothing can follow it. A delegated
    /// identifier gets a `drt` its delegator must anchor. Finish it with
    /// [`Self::finalize_rotate`].
    pub async fn abandon(
        &self,
        current_keys: Vec<BasicPrefix>,
        witness_to_add: Vec<LocationScheme>,
        witness_to_remove: Vec<BasicPrefix>,
        witness_threshold: u64,
        anchors: Vec<Seal>,
    ) -> Result<String> {
        dispatch!(self, i => {
            Ok(i
                .abandon(
                    current_keys,
                    witness_to_add,
                    witness_to_remove,
                    witness_threshold,
                    anchors,
                )
                .await?)
        })
    }

    /// Send this identifier's delegated event to its witnesses again once
    /// its delegator has anchored it; `false` while no approval is known.
    pub async fn publish_approved_delegated_event(
        &mut self,
        digest: &SelfAddressingIdentifier,
    ) -> Result<bool> {
        dispatch_mut!(self, i => {
            Ok(i.publish_approved_delegated_event(digest).await?)
        })
    }

    pub async fn finalize_rotate(&mut self, event: &[u8], sig: SelfSigningPrefix) -> Result<()> {
        dispatch_mut!(self, i => {
            Ok(i.finalize_rotate(event, sig).await?)
        })
    }

    /// Finalise a rotation event signed by multiple keys at once.
    ///
    /// Use this when a single rotation reveals more than one
    /// previously-committed next-key — typically the second leg of a
    /// single-key → multi-sig transition, where the new current-key
    /// set spans keys held on different devices and each device
    /// signs at its own position in the revealed list. Caller is
    /// responsible for building one [`IndexedSignature`] per signing
    /// key with both `signing_index` and `prev_next_index` set
    /// correctly; see [`Identifier::sign_with_index`] or
    /// [`IndexedSignature::new_both_diffrent`].
    pub async fn finalize_rotate_multi(
        &mut self,
        event: &[u8],
        sigs: Vec<IndexedSignature>,
    ) -> Result<()> {
        dispatch_mut!(self, i => {
            Ok(i.finalize_rotate_multi(event, sigs).await?)
        })
    }

    /// Finalise an interaction event (sign + save + queue for witness notification).
    pub async fn finalize_anchor(&mut self, event: &[u8], sig: SelfSigningPrefix) -> Result<()> {
        dispatch_mut!(self, i => {
            Ok(i.finalize_anchor(event, sig).await?)
        })
    }

    /// Multi-signer variant of [`Self::finalize_anchor`] for `ixn` events.
    ///
    /// Caller supplies one [`IndexedSignature`] per participating
    /// signer at the correct group-key index. Used by the cosign
    /// coordinator to publish a multi-sig delegating `ixn` once the
    /// threshold of votes has been collected.
    pub async fn finalize_anchor_multi(
        &mut self,
        event: &[u8],
        sigs: Vec<IndexedSignature>,
    ) -> Result<()> {
        dispatch_mut!(self, i => {
            Ok(i.finalize_anchor_multi(event, sigs).await?)
        })
    }

    /// Send pending events to witnesses, returns the number of events sent.
    pub async fn notify_witnesses(&mut self) -> Result<usize> {
        dispatch_mut!(self, i => {
            Ok(i.notify_witnesses().await?)
        })
    }

    // ── OOBI / watcher ──────────────────────────────────────────────────────

    pub async fn resolve_oobi(&self, oobi: &Oobi) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.resolve_oobi(oobi).await?)
        })
    }

    pub async fn send_oobi_to_watcher(&self, id: &IdentifierPrefix, oobi: &Oobi) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.send_oobi_to_watcher(id, oobi).await?)
        })
    }

    /// Generate an `end_role_add` reply event for the given watcher.
    pub fn add_watcher(&self, watcher_id: IdentifierPrefix) -> Result<String> {
        dispatch!(self, i => {
            Ok(i.add_watcher(watcher_id)?)
        })
    }

    /// Generate an `end_role_cut` reply event for the given watcher.
    pub fn remove_watcher(&self, watcher_id: IdentifierPrefix) -> Result<String> {
        dispatch!(self, i => {
            Ok(i.remove_watcher(watcher_id)?)
        })
    }

    /// Sign and send an `end_role_add` or `end_role_cut` reply to the watcher.
    pub async fn finalize_add_watcher(&self, event: &[u8], sig: SelfSigningPrefix) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.finalize_add_watcher(event, sig).await?)
        })
    }

    /// Generate an `end_role_add` reply naming `messagebox_id` as this
    /// identifier's Messagebox endpoint (cross-server mailbox discovery).
    pub fn add_messagebox(&self, messagebox_id: IdentifierPrefix) -> Result<String> {
        dispatch!(self, i => {
            Ok(i.add_messagebox(messagebox_id)?)
        })
    }

    /// Sign and deliver a signed `end_role_add` reply for any role. The
    /// role-generic twin of [`finalize_add_watcher`](Self::finalize_add_watcher);
    /// use for Messagebox end-roles.
    pub async fn finalize_add_end_role(&self, event: &[u8], sig: SelfSigningPrefix) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.finalize_add_end_role(event, sig).await?)
        })
    }

    // ── Signing / verification ──────────────────────────────────────────────

    /// Return CESR stream containing the payload + transferable signature.
    pub fn sign_to_cesr(&self, data: &str, signatures: &[SelfSigningPrefix]) -> Result<String> {
        dispatch!(self, i => {
            Ok(i.sign_to_cesr(data, signatures)?)
        })
    }

    /// Return CESR stream containing the payload + an indexed transferable
    /// signature. Use for group (multisig) payload signing, where the index
    /// is the signer's position in the group's current key list.
    pub fn sign_with_index_to_cesr(
        &self,
        data: &str,
        signature: SelfSigningPrefix,
        key_index: u16,
    ) -> Result<String> {
        dispatch!(self, i => {
            Ok(i
                .sign_with_index_to_cesr(data, signature, key_index)?)
        })
    }

    /// Build a `Signature` from raw bytes + `SelfSigningPrefix`es.
    pub fn sign_data(&self, data: &[u8], signatures: &[SelfSigningPrefix]) -> Result<Signature> {
        dispatch!(self, i => {
            Ok(i.sign_data(data, signatures)?)
        })
    }

    /// Verify a CESR stream (payload + attached signatures) against the key
    /// state each signature's seal names.
    ///
    /// A signature made before its signer rotated keeps verifying: this
    /// tells whether the signer's keys *of that time* signed the payload,
    /// which is what a record of the past needs. It does not tell whether
    /// the signer stands behind it now: whoever holds a rotated-away key
    /// can still sign new payloads naming the old seal. For anything acted
    /// on now (a login, an authorisation), use
    /// [`verify_from_cesr_current`](Self::verify_from_cesr_current); for a
    /// claim that must hold later, anchor it in the signer's KEL.
    pub fn verify_from_cesr(&self, stream: &[u8]) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.verify_from_cesr(stream)?)
        })
    }

    /// Verify a CESR stream against each signer's *latest* keys known here.
    ///
    /// Every transferable signature must be made under its signer's latest
    /// establishment event, so it meets that event's keys and threshold. A
    /// signature by keys the signer has rotated away from, or by a member a
    /// group has since removed, is refused
    /// ([`VerificationIssue::NotCurrent`] in the detailed form), whatever
    /// seal it names.
    ///
    /// "Latest" means as of the KEL held here: refresh the signer's KEL
    /// before relying on this for authentication. A seal naming an event
    /// newer than the one held here fails as a missing event.
    pub fn verify_from_cesr_current(&self, stream: &[u8]) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.verify_from_cesr_current(stream)?)
        })
    }

    /// Like [`verify_from_cesr`](Self::verify_from_cesr), but reports each
    /// problem as a typed [`VerificationIssue`] instead of a flattened error
    /// string. Use this when the caller needs to react to specific causes
    /// (e.g. resolve an OOBI on [`VerificationIssue::MissingEvent`] and retry).
    pub fn verify_from_cesr_detailed(
        &self,
        stream: &[u8],
    ) -> std::result::Result<(), Vec<VerificationIssue>> {
        dispatch!(self, i => issues(i.verify_from_cesr(stream)))
    }

    /// [`verify_from_cesr_current`](Self::verify_from_cesr_current) with
    /// typed issues, as [`verify_from_cesr_detailed`](Self::verify_from_cesr_detailed).
    pub fn verify_from_cesr_current_detailed(
        &self,
        stream: &[u8],
    ) -> std::result::Result<(), Vec<VerificationIssue>> {
        dispatch!(self, i => issues(i.verify_from_cesr_current(stream)))
    }

    /// Verify a single signature against known KEL state.
    ///
    /// Returns `Ok(Some(identifier))` for transferable signatures where the
    /// signer can be identified, `Ok(None)` for non-transferable signatures,
    /// or an error if verification fails or the KEL is missing.
    pub fn verify_signature(
        &self,
        data: &[u8],
        signature: &Signature,
    ) -> Result<Option<IdentifierPrefix>> {
        dispatch!(self, i => {
            use keri_core::event_message::signature::SignerData;

            match signature {
                Signature::Transferable(sigd, sigs) => {
                    let (kc, id, event_sai): (
                        Option<keri_core::event::sections::key_config::KeyConfig>,
                        _,
                        Option<crate::advanced::SelfAddressingIdentifier>,
                    ) = match sigd {
                        SignerData::EventSeal(es) => (
                            i
                                .known_events
                                .storage
                                .get_keys_at_event(&es.prefix, es.sn, &es.event_digest())
                                .ok()
                                .flatten(),
                            es.prefix.clone(),
                            Some(es.event_digest()),
                        ),
                        SignerData::LastEstablishment(id) => (
                            i
                                .known_events
                                .storage
                                .get_state(id)
                                .map(|e| e.current),
                            id.clone(),
                            None,
                        ),
                        SignerData::JustSignatures => {
                            return Err(crate::advanced::error::Error::VerificationFailed(
                                "JustSignatures without anchoring seal".into(),
                            ));
                        }
                    };
                    match kc {
                        Some(k) => {
                            let valid = k.verify(data, sigs).map_err(|e| {
                                crate::advanced::error::Error::VerificationFailed(e.to_string())
                            })?;
                            if valid {
                                Ok(Some(id))
                            } else {
                                Err(crate::advanced::error::Error::VerificationFailed(
                                    "signature did not verify".into(),
                                ))
                            }
                        }
                        None => Err(crate::advanced::error::Error::MissingKelEvent {
                            id,
                            event_sai,
                        }),
                    }
                }
                Signature::NonTransferable(_nt) => {
                    i.known_events.verify(data, signature)?;
                    Ok(None)
                }
            }
        })
    }

    /// Verify multiple signatures against known KEL state.
    ///
    /// Returns `Ok(Some(identifier))` if any transferable signature reveals
    /// the signer's AID, `Ok(None)` for non-transferable-only signatures.
    /// Fails if any signature is invalid or KEL is missing.
    pub fn verify_signatures(
        &self,
        data: &[u8],
        signatures: &[Signature],
    ) -> Result<Option<IdentifierPrefix>> {
        let mut sender_id = None;
        for sig in signatures {
            let id = self.verify_signature(data, sig)?;
            if sender_id.is_none() && id.is_some() {
                sender_id = id;
            }
        }
        Ok(sender_id)
    }

    // ── Credential registries ───────────────────────────────────────────────

    /// A new registry for a credential still to be built naming it.
    pub fn incept_registry(&self) -> Result<Pending> {
        dispatch!(self, i => {
            Ok(i.incept_registry()?)
        })
    }

    /// Issue `acdc` as the first update of the registry `inception` starts.
    /// Returns the registry events and the `ixn` anchoring both.
    pub fn issue_in(
        &self,
        inception: Pending,
        blinding: &Blinding,
        acdc: &SelfAddressingIdentifier,
    ) -> Result<(Vec<Pending>, KeriEvent<KeyEvent>)> {
        dispatch!(self, i => {
            Ok(i.issue_in(inception, blinding, acdc)?)
        })
    }

    /// The next update of `registry`, giving `acdc` the `state`, and the
    /// `ixn` anchoring it.
    pub fn update_registry(
        &self,
        registry: &SelfAddressingIdentifier,
        blinding: &Blinding,
        acdc: &SelfAddressingIdentifier,
        state: &str,
    ) -> Result<(Vec<Pending>, KeriEvent<KeyEvent>)> {
        dispatch!(self, i => {
            Ok(i.update_registry(registry, blinding, acdc, state)?)
        })
    }

    /// Publish the signed `ixn` anchoring `pending`, then keep `pending`.
    pub async fn finalize_registry_events(
        &mut self,
        pending: &[Pending],
        ixn: &[u8],
        sig: SelfSigningPrefix,
    ) -> Result<()> {
        dispatch_mut!(self, i => {
            Ok(i.finalize_registry_events(pending, ixn, sig).await?)
        })
    }

    /// Keep registry events whose anchoring `ixn` a group finalized.
    pub fn commit_registry_events(&self, pending: &[Pending]) -> Result<()> {
        dispatch!(self, i => {
            Ok(i.commit_registry_events(pending)?)
        })
    }

    /// What a holder presents of a registry this identifier runs.
    pub fn registry_disclosure(&self, registry: &SelfAddressingIdentifier) -> Result<Disclosure> {
        dispatch!(self, i => {
            Ok(i.registry_disclosure(registry)?)
        })
    }

    /// Judge a disclosed registry, and keep it if it is valid.
    pub fn accept_disclosure(
        &self,
        disclosure: &Disclosure,
        acdc: Option<&AcdcBinding>,
        policy: &Policy,
    ) -> Result<Verdict> {
        dispatch!(self, i => {
            Ok(i.accept_disclosure(disclosure, acdc, policy)?)
        })
    }

    /// Judge a registry accepted before, against the issuer's KEL as known
    /// now.
    pub fn registry_verdict(
        &self,
        registry: &SelfAddressingIdentifier,
        acdc: Option<&AcdcBinding>,
        policy: &Policy,
    ) -> Result<Verdict> {
        dispatch!(self, i => {
            Ok(i.registry_verdict(registry, acdc, policy)?)
        })
    }

    // ── IPEX ─────────────────────────────────────────────────────────────────

    /// An unsigned IPEX grant of the presented credential to `recipient`.
    pub fn grant(
        &self,
        recipient: &IdentifierPrefix,
        message: &str,
        presentation: &Presentation,
    ) -> Grant {
        dispatch!(self, i => {
            i.grant(recipient, message, presentation)
        })
    }

    /// The stream to deliver for `grant` signed with `sig`: the
    /// credential's registry events, then the signed grant.
    pub fn finalize_grant(
        &self,
        grant: Grant,
        presentation: &Presentation,
        sig: SelfSigningPrefix,
    ) -> Result<Vec<u8>> {
        dispatch!(self, i => {
            Ok(i.finalize_grant(grant, presentation, sig)?)
        })
    }

    /// Read a grant stream sent to this identifier, verify its sender, and
    /// judge the credential it presents.
    pub fn receive_grant(
        &self,
        stream: &[u8],
        policy: &Policy,
    ) -> Result<(Grant, Presentation, Verdict)> {
        dispatch!(self, i => {
            Ok(i.receive_grant(stream, policy)?)
        })
    }

    /// An unsigned admit of a grant sent to this identifier.
    pub fn admit(&self, grant: &Grant, message: &str) -> Result<Admit> {
        dispatch!(self, i => {
            Ok(i.admit(grant, message)?)
        })
    }

    /// The admit signed with `sig`.
    pub fn finalize_admit(&self, admit: Admit, sig: SelfSigningPrefix) -> Result<Vec<u8>> {
        dispatch!(self, i => {
            Ok(i.finalize_admit(admit, sig)?)
        })
    }

    /// Read an admit sent to this identifier and verify its sender.
    pub fn receive_admit(&self, bytes: &[u8]) -> Result<Admit> {
        dispatch!(self, i => {
            Ok(i.receive_admit(bytes)?)
        })
    }

    // ── Watcher queries and group signing ────────────────────────────────────

    /// Sign `data` as `group` at `key_index` — see
    /// [`crate::advanced::signing::sign_as_group_to_cesr`], which
    /// resolves the index for you.
    pub fn sign_as_group_to_cesr(
        &self,
        data: &str,
        signature: SelfSigningPrefix,
        group: &IdentifierPrefix,
        key_index: u16,
    ) -> Result<String> {
        dispatch!(self, i => {
            Ok(i.sign_as_group_to_cesr(data, signature, group, key_index)?)
        })
    }

    /// Key event log queries about `identifier` to its `witnesses`, whose
    /// answers carry the witnesses' receipts.
    pub fn query_receipts(
        &self,
        identifier: &IdentifierPrefix,
        witnesses: &[BasicPrefix],
    ) -> Result<Vec<QueryEvent>> {
        dispatch!(self, i => {
            Ok(i.query_receipts(identifier, witnesses)?)
        })
    }

    /// Send signed receipt queries, take in the answers, and pass this
    /// identifier's receipts on to the witnesses asked. Returns the
    /// witnesses' errors, which do not fail the call.
    pub async fn finalize_query_receipts(
        &mut self,
        queries: Vec<(QueryEvent, SelfSigningPrefix)>,
    ) -> Result<Vec<WatcherResponseError>> {
        dispatch_mut!(self, i => {
            Ok(i.finalize_query_receipts(queries).await?)
        })
    }

    /// Take forwards delivered to this identifier or to a group it is a
    /// member of; returns what needs this identifier's signature.
    pub async fn receive_forwards(&mut self, stream: &[u8]) -> Result<Vec<ActionRequired>> {
        dispatch_mut!(self, i => {
            Ok(i.receive_forwards(stream).await?)
        })
    }

    /// Generate watcher query events for an identifier.
    pub fn query_watchers(&self, about_who: &EventSeal) -> Result<Vec<QueryEvent>> {
        dispatch!(self, i => {
            Ok(i.query_watchers(about_who)?)
        })
    }

    /// Sign + send watcher queries, process responses.
    pub async fn finalize_query(
        &self,
        queries: Vec<(QueryEvent, SelfSigningPrefix)>,
    ) -> (QueryResponse, Vec<WatcherResponseError>) {
        dispatch!(self, i => {
            i.finalize_query(queries).await
        })
    }

    /// Generate a full-log watcher query for an identifier.
    pub fn query_full_log(
        &self,
        id: &IdentifierPrefix,
        watcher: IdentifierPrefix,
    ) -> Result<QueryEvent> {
        dispatch!(self, i => {
            Ok(i.query_full_log(id, watcher)?)
        })
    }

    // ── Delegation / group ────────────────────────────────────────────────────

    /// Generate a delegated (or group) inception event and exchange messages.
    ///
    /// If `delegator` is provided, a DIP (delegated inception) is created and
    /// a delegation-request exchange is appended to the returned list.
    /// Returns `(serialized_event, vec_of_serialized_exchanges)`.
    pub fn incept_group(
        &self,
        participants: Vec<IdentifierPrefix>,
        signature_threshold: u64,
        next_keys_threshold: Option<u64>,
        initial_witnesses: Option<Vec<BasicPrefix>>,
        witness_threshold: Option<u64>,
        delegator: Option<IdentifierPrefix>,
    ) -> Result<(String, Vec<String>)> {
        dispatch!(self, i => {
            Ok(i.incept_group(
                participants,
                signature_threshold,
                next_keys_threshold,
                initial_witnesses,
                witness_threshold,
                delegator,
            )?)
        })
    }

    /// Build a rotation event for an established group identifier and the
    /// exchange messages addressed to each remaining co-signer.
    ///
    /// `new_participants` is the full post-rotation member set. Removing
    /// or rolling over members is supported in a single rotation;
    /// **adding** a member whose next-key digest was not pre-committed in
    /// the prior establishment event is rejected by KERI verifiers
    /// (pre-rotation binding) and out of scope here.
    ///
    /// Returns `(serialized_event, vec_of_serialized_exchanges)`.
    pub async fn rotate_group(
        &self,
        group_id: &IdentifierPrefix,
        new_participants: Vec<IdentifierPrefix>,
        new_signature_threshold: u64,
        new_next_threshold: Option<u64>,
        witness_to_add: Vec<LocationScheme>,
        witness_to_remove: Vec<BasicPrefix>,
        witness_threshold: Option<u64>,
    ) -> Result<(String, Vec<String>)> {
        dispatch!(self, i => {
            Ok(i
                .rotate_group(
                    group_id,
                    new_participants,
                    new_signature_threshold,
                    new_next_threshold,
                    witness_to_add,
                    witness_to_remove,
                    witness_threshold,
                )
                .await?)
        })
    }

    /// Build the event that abandons a group identifier, plus the exchanges
    /// for each co-signer (and, for a delegated identifier, the request
    /// asking its delegator to anchor the `drt`). The participants reveal
    /// the keys the group committed to; the event commits to no next keys.
    ///
    /// Returns `(serialized_event, vec_of_serialized_exchanges)`.
    pub async fn abandon_group(
        &self,
        group_id: &IdentifierPrefix,
        participants: Vec<IdentifierPrefix>,
        signature_threshold: u64,
        anchors: Vec<Seal>,
    ) -> Result<(String, Vec<String>)> {
        dispatch!(self, i => {
            Ok(i
                .abandon_group(group_id, participants, signature_threshold, anchors)
                .await?)
        })
    }

    /// Build an `ixn` event on an established group identifier
    /// anchoring the supplied SAID seals, plus the forward exchanges
    /// addressed to each remaining co-signer.
    ///
    /// The caller must currently be a signer of the group (their
    /// individual current public key must appear in the group's
    /// current key set).
    pub fn anchor_group(
        &self,
        group_id: &IdentifierPrefix,
        anchors: &[SelfAddressingIdentifier],
        participants: &[IdentifierPrefix],
    ) -> Result<(String, Vec<String>)> {
        dispatch!(self, i => {
            Ok(i
                .anchor_group(group_id, anchors, participants)?)
        })
    }

    /// Variant of [`Self::anchor_group`] that accepts arbitrary `Seal`
    /// variants. Used internally by the delegation flow to anchor a
    /// delegated inception's `EventSeal` on the delegator-group's
    /// KEL.
    pub fn anchor_group_with_seals(
        &self,
        group_id: &IdentifierPrefix,
        seals: &[keri_core::event::sections::seal::Seal],
        participants: &[IdentifierPrefix],
    ) -> Result<(String, Vec<String>)> {
        dispatch!(self, i => {
            Ok(i
                .anchor_group_with_seals(group_id, seals, participants)?)
        })
    }

    /// Finalise a group/delegated inception event. Returns the new prefix
    /// and the forwards to deliver.
    pub async fn finalize_group_incept(
        &mut self,
        group_event: &[u8],
        sig: SelfSigningPrefix,
        exchanges: Vec<(Vec<u8>, Signature)>,
    ) -> Result<(IdentifierPrefix, Vec<Forward>)> {
        dispatch_mut!(self, i => {
            Ok(i
                .finalize_group_incept(group_event, sig, exchanges)
                .await?)
        })
    }

    /// Finalise a group event (e.g. a delegating IXN). Returns the
    /// forwards to deliver.
    pub async fn finalize_group_event(
        &mut self,
        group_event: &[u8],
        sig: SelfSigningPrefix,
        exchanges: Vec<(Vec<u8>, Signature)>,
    ) -> Result<Vec<Forward>> {
        dispatch_mut!(self, i => {
            Ok(i
                .finalize_group_event(group_event, sig, exchanges)
                .await?)
        })
    }

    /// Finalise an exchange message (e.g. delegation approval forwarding):
    /// the forward to deliver, with `forwarded`, the event it forwards,
    /// signed with `data_signature`.
    pub fn finalize_exchange(
        &self,
        exchange: &[u8],
        exn_signature: Signature,
        forwarded: &keri_core::event_message::msg::KeriEvent<keri_core::event::KeyEvent>,
        data_signature: IndexedSignature,
    ) -> Result<Forward> {
        dispatch!(self, i => {
            Ok(i.finalize_exchange(exchange, exn_signature, forwarded, data_signature)?)
        })
    }

    /// Create a transferable signature at a specific key index.
    pub fn sign_with_index(
        &self,
        signature: SelfSigningPrefix,
        key_index: u16,
    ) -> Result<Signature> {
        dispatch!(self, i => {
            Ok(i.sign_with_index(signature, key_index)?)
        })
    }

    /// Save an external notice (e.g. a delegator's KEL event) into the local DB.
    pub fn save_notice(&self, notice: &Notice) -> Result<()> {
        dispatch!(self, i => {
            use keri_core::event_message::signed_event_message::Message;
            i
                .known_events
                .save(&Message::Notice(notice.clone()))?;
            Ok(())
        })
    }

    // ── OOBI location helpers ──────────────────────────────────────────────

    /// Get known location schemes for an identifier.
    pub fn get_location(&self, id: &IdentifierPrefix) -> Result<Vec<LocationScheme>> {
        dispatch!(self, i => {
            i
                .get_location(id)
                .map_err(|e| crate::advanced::error::Error::Other(e.to_string()))
        })
    }

    /// Get location schemes for identifiers serving a specific role for `id`.
    pub fn get_role_location(
        &self,
        id: &IdentifierPrefix,
        role: keri_core::oobi::Role,
    ) -> Result<Vec<LocationScheme>> {
        dispatch!(self, i => {
            Ok(i.get_role_location(id, role)?)
        })
    }

    /// Get end-role entries for an identifier and role.
    pub fn get_end_role(
        &self,
        id: &IdentifierPrefix,
        role: keri_core::oobi::Role,
    ) -> Result<Vec<keri_controller::EndRole>> {
        dispatch!(self, i => {
            Ok(i.get_end_role(id, role)?)
        })
    }

    // ── Low-level seal helpers ───────────────────────────────────────────────

    pub fn get_last_establishment_event_seal(&self) -> Result<EventSeal> {
        dispatch!(self, i => {
            Ok(i.get_last_establishment_event_seal()?)
        })
    }

    pub fn get_last_event_seal(&self) -> Result<EventSeal> {
        dispatch!(self, i => {
            Ok(i.get_last_event_seal()?)
        })
    }
}

fn notices_to_cesr(notices: Vec<Notice>) -> Result<String> {
    use keri_core::event_message::signed_event_message::Message;
    let mut out = Vec::new();
    for notice in notices {
        let bytes = Message::Notice(notice)
            .to_cesr()
            .map_err(|e| crate::advanced::error::Error::EncodingError(e.to_string()))?;
        out.extend(bytes);
    }
    String::from_utf8(out).map_err(|e| crate::advanced::error::Error::EncodingError(e.to_string()))
}

/// A controller verification's outcome as typed [`VerificationIssue`]s.
fn issues(
    outcome: std::result::Result<(), keri_controller::error::ControllerError>,
) -> std::result::Result<(), Vec<VerificationIssue>> {
    use keri_controller::error::ControllerError;
    use keri_core::processor::validator::{MoreInfoError, VerificationError};

    match outcome {
        Ok(()) => Ok(()),
        Err(ControllerError::VerificationError(errors)) => Err(errors
            .into_iter()
            .map(|(error, _description)| match error {
                VerificationError::VerificationFailure => VerificationIssue::SignatureInvalid,
                VerificationError::NotEstablishment(seal) => {
                    VerificationIssue::NotEstablishment { seal }
                }
                VerificationError::MissingSignerId => VerificationIssue::MissingSignerId,
                VerificationError::MissingSignatures => VerificationIssue::MissingSignatures,
                VerificationError::MoreInfo(MoreInfoError::EventNotFound(seal)) => {
                    VerificationIssue::MissingEvent { seal }
                }
                VerificationError::MoreInfo(MoreInfoError::UnknownIdentifier(id)) => {
                    VerificationIssue::UnknownSigner { id }
                }
                VerificationError::NotCurrent {
                    signed_with,
                    current,
                } => VerificationIssue::NotCurrent {
                    signed_with,
                    current,
                },
                other => VerificationIssue::Other(other.to_string()),
            })
            .collect()),
        Err(ControllerError::CesrFormatError) => Err(vec![VerificationIssue::StreamFormat(
            "not a valid CESR stream".into(),
        )]),
        Err(other) => Err(vec![VerificationIssue::Other(other.to_string())]),
    }
}
