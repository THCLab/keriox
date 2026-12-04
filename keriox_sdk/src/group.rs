//! Group identities (KERI multisig): one identity controlled by several
//! members, with a signing threshold.
//!
//! A group is created by one member ([`crate::Identity::new_group`]) and
//! joined by the others ([`GroupRequest::accept_as`] via
//! [`crate::Identity::receive`]). Members coordinate by messages
//! ([`crate::Outgoing`]) the application delivers between them, through any
//! channel; the group's events are witnessed by its witnesses, from which
//! every member collects receipts and the group's key history.

use std::sync::Arc;
use std::time::{Duration, Instant};

use keri_controller::IdentifierPrefix;
use keri_core::prefix::CesrPrimitive;

use crate::delivery::{members_by_keys, outgoing, Outgoing};
use crate::error::{Error, Result};
use crate::ids::IdentityId;
use crate::keri::KeriInner;
use crate::message::SignedMessage;

/// Builder for a new group. Created by [`crate::Identity::new_group`].
pub struct GroupBuilder {
    pub(crate) keri: Arc<KeriInner>,
    pub(crate) member_alias: String,
    pub(crate) group_alias: String,
    pub(crate) members: Vec<IdentityId>,
    pub(crate) threshold: Option<u64>,
}

impl GroupBuilder {
    /// Add another member (import them first with
    /// [`crate::Keri::import_contact`] so their key history is known).
    pub fn member(mut self, id: &IdentityId) -> Self {
        self.members.push(id.clone());
        self
    }

    /// How many members must sign group events (default: all members).
    pub fn threshold(mut self, threshold: u64) -> Self {
        self.threshold = Some(threshold);
        self
    }

    /// Create the group. Returns a handle holding the invitations to
    /// deliver to the other members (each takes its invitation with
    /// [`crate::Identity::receive`], as a [`GroupRequest`]) and to await the
    /// group becoming ready once everyone accepted.
    pub async fn initiate(self) -> Result<GroupInvite> {
        if self.members.is_empty() {
            return Err(Error::InvalidInput {
                expected: "at least one other member",
                cause: "a group needs more than its creator; add .member(&id)".into(),
            });
        }
        if self.keri.root.join(&self.group_alias).exists() {
            return Err(Error::IdentityExists(self.group_alias));
        }

        // The initiator's database must know every member's key history.
        for member in &self.members {
            self.keri
                .copy_kel_into(&self.member_alias, member.as_prefix())?;
        }

        // The group inherits the initiator's witnesses.
        let member_identifier = self.keri.store.load(&self.member_alias)?;
        let mut witnesses = vec![];
        for witness in member_identifier.witnesses() {
            witnesses.extend(
                member_identifier
                    .get_location(&IdentifierPrefix::Basic(witness))
                    .unwrap_or_default(),
            );
        }
        if witnesses.is_empty() {
            return Err(Error::InvalidInput {
                expected: "initiator identity with at least one witness",
                cause: "a group's events are witnessed by its initiator's witnesses".into(),
            });
        }
        let witness_threshold = witnesses.len() as u64;

        let total_members = self.members.len() as u64 + 1;
        let threshold = self.threshold.unwrap_or(total_members);

        let config = crate::advanced::types::MultisigConfig {
            members: self.members.iter().map(|m| m.as_prefix().clone()).collect(),
            threshold,
            witnesses,
            witness_threshold,
            delegator: None,
        };
        let (group_id, forwards) = self
            .keri
            .store
            .create_multisig_group(&self.group_alias, &self.member_alias, config)
            .await?;

        // Persist the full member set in the group's key-list order
        // (initiator first, then the invited members) — rotations must
        // reproduce this exact order to keep key indices stable.
        let mut all_members: Vec<IdentifierPrefix> = vec![member_identifier.id().clone()];
        all_members.extend(self.members.iter().map(|m| m.as_prefix().clone()));
        self.keri.store.save_multisig(
            &self.group_alias,
            &group_id,
            &all_members,
            &self.member_alias,
        )?;

        let invitations = outgoing(
            forwards,
            Some(&group_id),
            &all_members,
            member_identifier.id(),
        );
        Ok(GroupInvite {
            keri: self.keri,
            group_alias: self.group_alias,
            member_alias: self.member_alias,
            group_id,
            invitations,
        })
    }
}

/// An initiated group waiting for the other members to accept.
pub struct GroupInvite {
    pub(crate) keri: Arc<KeriInner>,
    pub(crate) group_alias: String,
    pub(crate) member_alias: String,
    pub(crate) group_id: IdentifierPrefix,
    pub(crate) invitations: Vec<Outgoing>,
}

impl GroupInvite {
    /// The id the group identity will have.
    pub fn group_id(&self) -> IdentityId {
        IdentityId::from(self.group_id.clone())
    }

    /// The invitations to deliver, one per other member.
    pub fn invitations(&self) -> &[Outgoing] {
        &self.invitations
    }

    /// Wait until every member has accepted and the group is usable: once
    /// their acceptances are delivered to this member
    /// ([`crate::Identity::receive`]), polls the witnesses for the group's
    /// receipts until `timeout` elapses.
    pub async fn wait_ready(self, timeout: Duration) -> Result<Group> {
        let deadline = Instant::now() + timeout;
        let signer = self.keri.store.load_signer(&self.member_alias)?;
        loop {
            let mut member = self.keri.store.load(&self.member_alias)?;
            // Collect the group's receipts from its witnesses.
            let _ =
                crate::advanced::operations::sync_multisig(&mut member, &signer, &self.group_id)
                    .await;
            if member.find_state(&self.group_id).is_ok() {
                return Ok(Group {
                    keri: self.keri,
                    group_alias: self.group_alias,
                    member_alias: self.member_alias,
                    group_id: self.group_id,
                });
            }
            if Instant::now() >= deadline {
                return Err(Error::PendingApproval {
                    what: format!(
                        "group {} membership; not all members accepted within {timeout:?}",
                        self.group_id
                    ),
                });
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

/// A group identity this store participates in.
///
/// Obtain it from [`GroupInvite::wait_ready`] (initiator),
/// [`GroupRequest::accept_as`] (joiner), or [`crate::Keri::group`]
/// (reload in a later session).
pub struct Group {
    pub(crate) keri: Arc<KeriInner>,
    pub(crate) group_alias: String,
    pub(crate) member_alias: String,
    pub(crate) group_id: IdentifierPrefix,
}

impl Group {
    /// The group's globally unique id.
    pub fn id(&self) -> IdentityId {
        IdentityId::from(self.group_id.clone())
    }

    /// The local alias of this group.
    pub fn alias(&self) -> &str {
        &self.group_alias
    }

    /// The members known locally (always complete on the initiator side).
    pub fn members(&self) -> Result<Vec<IdentityId>> {
        Ok(self
            .keri
            .store
            .load_multisig_members(&self.group_alias)?
            .into_iter()
            .map(IdentityId::from)
            .collect())
    }

    /// Sign a payload on the group's behalf with this member's key.
    ///
    /// The message verifies once the group's signing threshold is met — with
    /// a threshold of 1, immediately. (Thresholds above 1 need every
    /// signer's signature collected on the same payload; that flow lives in
    /// `advanced::multisig` for now.)
    pub async fn sign(&self, payload: &[u8]) -> Result<SignedMessage> {
        let signer = self.keri.store.load_signer(&self.member_alias)?;
        let member = self.keri.store.load(&self.member_alias)?;
        let group = self.group_identifier()?;

        // This member's position in the group's current key list.
        let member_key = member
            .find_state(member.id())?
            .current
            .public_keys
            .into_iter()
            .next()
            .ok_or(Error::InvalidInput {
                expected: "member identity with a current key",
                cause: "no current public key on record".into(),
            })?;
        let index = group
            .find_state(&self.group_id)?
            .current
            .public_keys
            .iter()
            .position(|k| k == &member_key)
            .ok_or(Error::InvalidInput {
                expected: "membership in the group's current key set",
                cause: "this member's key is not part of the group (rotated out?)".into(),
            })? as u16;

        let json_payload = crate::advanced::signing::wrap_payload(payload)?;
        let raw = signer
            .sign(json_payload.as_bytes())
            .map_err(|e| crate::advanced::Error::Signing(e.to_string()))?;
        let signature = keri_controller::SelfSigningPrefix::new(signer.signing_code(), raw)
            .map_err(crate::advanced::Error::from)?;
        let cesr = group.sign_with_index_to_cesr(&json_payload, signature, index)?;

        Ok(SignedMessage {
            cesr,
            signer: self.id(),
        })
    }

    /// Issue a credential from the group: an ACDC of the schema with SAID
    /// `schema` and the given attributes, in a private registry of its own
    /// that this member keeps. With a signing threshold above 1, the other
    /// members must co-sign the anchoring event: deliver them the returned
    /// messages, which they take with [`crate::Identity::receive`] and
    /// accept.
    pub async fn issue(
        &self,
        schema: &str,
        attributes: acdc::Block,
    ) -> Result<(crate::credential::Credential, Vec<Outgoing>)> {
        let signer = self.keri.store.load_signer(&self.member_alias)?;
        let member_id = self.keri.store.load(&self.member_alias)?.id().clone();
        let blinding = teliox::registry::Blinding::private();
        let issuer = self.group_id.to_string();

        let mut group = self.group_identifier()?;
        let (presentation, _digest, forwards) = crate::advanced::registry::issue_group(
            &mut group,
            &member_id,
            &signer,
            &blinding,
            |registry| crate::identity::build_acdc(&issuer, schema, registry, attributes),
        )
        .await?;
        group
            .notify_witnesses()
            .await
            .map_err(crate::advanced::Error::from)?;
        self.sync().await?;
        let credential = crate::identity::credential(
            &self.keri,
            &self.group_alias,
            self.id(),
            presentation,
            &blinding,
        )?;
        Ok((credential, self.outgoing(forwards, &member_id)?))
    }

    /// The messages to deliver for `forwards` this member made.
    fn outgoing(
        &self,
        forwards: Vec<crate::advanced::Forward>,
        member_id: &IdentifierPrefix,
    ) -> Result<Vec<Outgoing>> {
        let members = self.keri.store.load_multisig_members(&self.group_alias)?;
        Ok(outgoing(
            forwards,
            Some(&self.group_id),
            &members,
            member_id,
        ))
    }

    /// Rotate the group's keys (initiator side).
    ///
    /// The group's next keys are the members' pre-committed next keys, so
    /// **every other member listed by [`members_to_rotate`](Self::members_to_rotate)
    /// must rotate their own identity first** (their
    /// [`crate::Identity::rotate`]); then the initiator calls this, which
    /// rotates the initiator's own keys if they still need it and publishes
    /// the group rotation. Deliver the returned messages to the other
    /// members, who co-sign through [`crate::Identity::receive`].
    ///
    /// Retrying after an interrupted group rotation is safe: a member whose
    /// current key is already one the group committed to is not rolled a
    /// second time, which would leave it with a key the group never
    /// committed to.
    pub async fn rotate(&self) -> Result<Vec<Outgoing>> {
        // The rotation event names every member's *new* public key, so the
        // other members' rotated histories must be known locally first.
        self.refresh_member_kels().await;

        // Member key roll first: the group's next-key commitment points at
        // this member's (previously) next key — unless an earlier, interrupted
        // attempt already rolled it.
        let member_id = self.keri.store.load(&self.member_alias)?.id().clone();
        if self.needs_rotation(&member_id)? {
            self.keri.store.rotate(&self.member_alias).await?;
        }

        let members = self.keri.store.load_multisig_members(&self.group_alias)?;
        let threshold = self
            .group_identifier()?
            .find_state(&self.group_id)?
            .current
            .threshold
            .clone();
        let threshold = match threshold {
            keri_core::event::sections::threshold::SignatureThreshold::Simple(t) => t,
            other => {
                return Err(Error::InvalidInput {
                    expected: "simple numeric group threshold",
                    cause: format!(
                        "weighted thresholds ({other:?}) are supported via advanced:: only"
                    ),
                })
            }
        };

        let config = crate::advanced::types::GroupRotationConfig {
            new_participants: members,
            new_signature_threshold: threshold,
            new_next_threshold: None,
            witness_to_add: vec![],
            witness_to_remove: vec![],
            witness_threshold: None,
        };
        let forwards = self
            .keri
            .store
            .rotate_multisig_group(&self.group_alias, config)
            .await?;
        self.outgoing(forwards, &member_id)
    }

    /// The members known locally (see [`members`](Self::members)) that must
    /// rotate their own identity before the next group rotation: those whose
    /// current key is not yet one of the group's pre-committed next keys.
    ///
    /// A member who already rotated — for this rotation or for an earlier,
    /// interrupted one — is not listed, and must not rotate again: a second
    /// roll moves them past the key the group committed to.
    pub async fn members_to_rotate(&self) -> Result<Vec<IdentityId>> {
        self.refresh_member_kels().await;
        let mut pending = vec![];
        for member in self.keri.store.load_multisig_members(&self.group_alias)? {
            if self.needs_rotation(&member)? {
                pending.push(IdentityId::from(member));
            }
        }
        Ok(pending)
    }

    /// Whether `member`'s current key is not yet among the group's next-key
    /// commitments, so `member` has to roll their own keys before the group
    /// can rotate.
    fn needs_rotation(&self, member: &IdentifierPrefix) -> Result<bool> {
        let group = self.group_identifier()?;
        let next_keys = group
            .find_state(&self.group_id)?
            .current
            .next_keys_data
            .next_keys_hashes();
        let current_keys = group.find_state(member)?.current.public_keys;
        Ok(!current_keys.iter().any(|pk| {
            next_keys
                .iter()
                .any(|nk| nk.verify_binding(pk.to_str().as_bytes()))
        }))
    }

    /// Pull the contacts' latest key histories into this member's database.
    async fn refresh_member_kels(&self) {
        let keri = crate::Keri::from_inner(self.keri.clone());
        keri.refresh_contacts().await;
        for alias in self.keri.contact_alias_names() {
            if let Ok(contact) = self.keri.store.load(&alias) {
                let _ = self.keri.copy_kel_into(&self.member_alias, contact.id());
            }
        }
    }

    /// Bring local group state up to date: collect the group's witness
    /// receipts, and pull any group events (e.g. rotations published by
    /// another member) from the witnesses' copy of the group's key log.
    pub async fn sync(&self) -> Result<()> {
        let signer = self.keri.store.load_signer(&self.member_alias)?;
        let mut member = self.keri.store.load(&self.member_alias)?;
        crate::advanced::operations::sync_multisig(&mut member, &signer, &self.group_id).await?;

        // Events another member published (with their authority) live in
        // the witnesses' group KEL — fetch those too.
        let witnesses: Vec<_> = member.witnesses();
        for witness in witnesses {
            let locations = member
                .get_location(&IdentifierPrefix::Basic(witness))
                .unwrap_or_default();
            for location in locations {
                let Ok(ephemeral) = crate::advanced::EphemeralIdentifier::new() else {
                    continue;
                };
                if let Ok(Some(kel)) = ephemeral.pull_kel(&self.group_id, 0, 100, &location).await {
                    let controller = self.keri.store.controller_for(&self.member_alias)?;
                    let _ = controller.process_kel_stream(kel.concat().as_bytes());
                }
            }
        }
        Ok(())
    }

    /// The group-bound identifier handle (escape hatch + internal use).
    fn group_identifier(&self) -> Result<crate::advanced::Identifier> {
        let controller = self.keri.store.controller_for(&self.member_alias)?;
        Ok(controller.load_identifier(self.group_id.clone()))
    }
}

/// A group request taken with [`crate::Identity::receive`]: either
/// an invitation to a new group, or a group event (key rotation, credential
/// issuance, …) started by another member that needs this member's
/// co-signature.
pub struct GroupRequest {
    pub(crate) keri: Arc<KeriInner>,
    /// The receiving member's alias.
    pub(crate) member_alias: String,
    pub(crate) inner: crate::advanced::types::MultisigRequest,
}

impl GroupRequest {
    /// The id of the group this request concerns.
    pub fn group_id(&self) -> IdentityId {
        IdentityId::from(self.inner.group_prefix())
    }

    /// `true` for an invitation to a new group (accept with
    /// [`accept_as`](Self::accept_as)); `false` for an event of a group you
    /// already belong to (accept with [`accept`](Self::accept)).
    pub fn is_invitation(&self) -> bool {
        self.inner.is_inception()
    }

    /// Whether this is a group key rotation. Rotate your own identity
    /// ([`crate::Identity::rotate`]) before accepting one — the group's new
    /// keys are the members' pre-committed next keys — unless you already
    /// did ([`Group::members_to_rotate`] no longer lists you).
    pub fn is_rotation(&self) -> bool {
        !self.inner.is_inception()
    }

    /// Accept an invitation and store the group under `group_alias`.
    /// Returns the joined [`Group`] and the messages carrying this member's
    /// signature to the other members.
    pub async fn accept_as(self, group_alias: &str) -> Result<(Group, Vec<Outgoing>)> {
        let group_id = self.inner.group_prefix();
        let member_alias = self.member_alias.clone();
        let (members, outgoing) = self.co_sign().await?;
        self.keri
            .store
            .save_multisig(group_alias, &group_id, &members, &member_alias)?;
        Ok((
            Group {
                keri: self.keri,
                group_alias: group_alias.to_string(),
                member_alias,
                group_id,
            },
            outgoing,
        ))
    }

    /// Co-sign an event of a group this store already belongs to. Returns
    /// the messages carrying this member's signature to the other members.
    pub async fn accept(self) -> Result<Vec<Outgoing>> {
        Ok(self.co_sign().await?.1)
    }

    /// The keys the requested event gives the group: its members' current
    /// keys.
    fn keys(&self) -> Result<Vec<keri_controller::BasicPrefix>> {
        use keri_core::event::event_data::EventData;
        Ok(match &self.inner.event.data.event_data {
            EventData::Icp(icp) => icp.key_config.public_keys.clone(),
            EventData::Dip(dip) => dip.inception_data.key_config.public_keys.clone(),
            EventData::Rot(rot) | EventData::Drt(rot) => rot.key_config.public_keys.clone(),
            EventData::Ixn(_) => {
                self.keri
                    .store
                    .load(&self.member_alias)?
                    .find_state(&self.inner.group_prefix())?
                    .current
                    .public_keys
            }
        })
    }

    /// Co-signs; returns the group's members as known here and the
    /// messages to deliver to them.
    async fn co_sign(&self) -> Result<(Vec<IdentifierPrefix>, Vec<Outgoing>)> {
        let group_id = self.inner.group_prefix();
        let signer = self.keri.store.load_signer(&self.member_alias)?;

        // Validating group events needs the other members' key histories;
        // copy everything this store knows into our database.
        for alias in self.keri.contact_alias_names() {
            if let Ok(contact) = self.keri.store.load(&alias) {
                let _ = self.keri.copy_kel_into(&self.member_alias, contact.id());
            }
        }

        let members = members_by_keys(&self.keri, &self.member_alias, &self.keys()?)?;
        let mut member = self.keri.store.load(&self.member_alias)?;
        let own = member.id().clone();
        let forwards =
            crate::advanced::operations::accept_multisig(&mut member, &signer, self.inner.clone())
                .await?;
        crate::advanced::operations::sync_multisig(&mut member, &signer, &group_id).await?;
        Ok((
            members.clone(),
            outgoing(forwards, Some(&group_id), &members, &own),
        ))
    }
}
