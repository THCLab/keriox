//! Changing the members of a 1-of-N group whose keys a key provider holds.
//!
//! The group here is an identifier whose current keys are its members' own
//! keys, at signature and next threshold 1: any one member acts for the
//! group. A member never hands out a private key; a new member's *public*
//! key is folded in by two rotations, because KERI only lets a key become
//! current once its digest was committed in the previous establishment
//! event:
//!
//! * **leg 1** re-reveals what may be revealed and commits the new member;
//! * **leg 2** reveals the new member alongside the existing ones.
//!
//! A single-key identifier becomes such a group with
//! [`ProviderKeys::migrate_single_to_group`], a group takes one more member
//! with [`ProviderKeys::add_group_member`] and drops one by revealing only
//! the keys that stay ([`ProviderKeys::rotate_reveal_group_members`]). Each
//! member speaks for the group with [`ProviderKeys::sign_as_group`].
//!
//! Every operation resumes from the KEL rather than from local records: a
//! crash between legs leaves the next commitment in the KEL, and running the
//! same call again finishes the job.

use keri_core::event::sections::threshold::SignatureThreshold;
use keri_core::prefix::{BasicPrefix, CesrPrimitive, IdentifierPrefix, IndexedSignature};
use keri_core::state::IdentifierState;
use said::derivation::{HashFunction, HashFunctionCode};
use said::SelfAddressingIdentifier;

use super::alias_record::KeyLabels;
use super::error::{Error, Result};
use super::identifier::Identifier;
use super::keyprovider_adapter::KeriSigner;
use super::provider_keys::{other, publish_and_collect, sign, witness_threshold, ProviderKeys};

impl ProviderKeys<'_> {
    /// Turn the single-key identifier `alias` into a 1-of-2 group of
    /// `member_alias`'s key and `joiner`.
    ///
    /// `member_alias` is another identifier in this store (for example one
    /// `alias` delegated), whose key becomes this store's member key;
    /// `joiner` is the other member's public key.
    ///
    /// * leg 1 reveals `alias`'s committed next key and commits
    ///   `[member key, joiner]`, signed by that next key;
    /// * leg 2 reveals both at `kt = nt = 1`, signed by the member key at
    ///   index 0.
    ///
    /// Afterwards `alias` signs with `member_alias`'s key, and its own two
    /// keys are deleted. Returns the member key.
    pub async fn migrate_single_to_group(
        &self,
        alias: &str,
        member_alias: &str,
        joiner: &BasicPrefix,
    ) -> Result<BasicPrefix> {
        let (member_pk, member_signer) = self.member_key(member_alias).await?;
        if same_key(&member_pk, joiner) {
            return Err(Error::MultisigError(
                "the joiner's key is this member's own key".into(),
            ));
        }
        let members = vec![member_pk.clone(), joiner.clone()];
        let member_labels = self.require_key_labels(member_alias)?;
        let own_labels = self.require_key_labels(alias)?;

        let mut id = self.store.load(alias)?;
        let me = id.id().clone();
        let state = id.find_state(&me)?;
        let current = state.current.public_keys.clone();

        // Already done: repair the key labels only.
        if key_position(&current, &member_pk).is_some() && key_position(&current, joiner).is_some()
        {
            self.adopt_member_key(alias, &own_labels, &member_labels)
                .await?;
            return Ok(member_pk);
        }
        let next = state.current.next_keys_data.next_keys_hashes();
        let resuming = committed_position(&next, &member_pk).is_some()
            && committed_position(&next, joiner).is_some();
        if !resuming && current.len() != 1 {
            return Err(Error::MultisigError(format!(
                "{alias} already has {} keys; add the joiner with add_group_member",
                current.len()
            )));
        }

        let mut sn_expected = state.sn;
        if !resuming {
            // Leg 1: the ordinary pre-rotation step, committing the members
            // instead of a fresh next key.
            let revealed_signer = KeriSigner::from(self.open_key(&own_labels.next_label).await?);
            let revealed_pk = as_committed(&next, &revealed_signer.basic_prefix(false))
                .ok_or_else(|| {
                    Error::MultisigError(format!(
                        "{alias}'s next key '{}' is not the one its KEL commits",
                        own_labels.next_label
                    ))
                })?;
            let leg1 = keri_core::actor::event_generator::rotate(
                state.clone(),
                vec![revealed_pk],
                members.clone(),
                1,
                vec![],
                vec![],
                witness_threshold(&state),
                id.keri_version(),
            )
            .map_err(other("build leg 1"))?;
            let sig = sign(&revealed_signer, leg1.as_bytes())?;
            id.finalize_rotate(leg1.as_bytes(), sig).await?;
            sn_expected += 1;
            // With witnesses, leg 1 is only in escrow until they receipt it,
            // and leg 2 is built on the state it makes.
            publish_and_collect(&mut id, &revealed_signer, &me, sn_expected).await?;
        }

        // Leg 2: reveal both members, signed by ours at index 0.
        let state = id.find_state(&me)?;
        let next = state.current.next_keys_data.next_keys_hashes();
        let revealed: Vec<BasicPrefix> = members
            .iter()
            .map(|k| {
                as_committed(&next, k)
                    .ok_or_else(|| Error::MultisigError("leg 1 did not commit the members".into()))
            })
            .collect::<Result<_>>()?;
        let leg2 = keri_core::actor::event_generator::rotate(
            state.clone(),
            revealed.clone(),
            revealed,
            1,
            vec![],
            vec![],
            witness_threshold(&state),
            id.keri_version(),
        )
        .map_err(other("build leg 2"))?;
        let prev_next = committed_position(&next, &member_pk).unwrap_or(0) as u16;
        let sig = IndexedSignature::new_both_diffrent(
            sign(&member_signer, leg2.as_bytes())?,
            0,
            prev_next,
        );
        id.finalize_rotate_multi(leg2.as_bytes(), vec![sig]).await?;
        sn_expected += 1;
        publish_and_collect(&mut id, &member_signer, &me, sn_expected).await?;
        drop(id);

        self.adopt_member_key(alias, &own_labels, &member_labels)
            .await?;
        Ok(member_pk)
    }

    /// Add `joiner` to the 1-of-N group `group`, signed by this store's
    /// member key.
    ///
    /// `alias` is either the group's own alias or a member alias whose store
    /// knows the group's KEL. Commitments this member cannot reveal — for
    /// example a reserve another member keeps — are carried forward
    /// unchanged in both legs, so they stay valid. Returns the group's
    /// sequence number after leg 2.
    pub async fn add_group_member(
        &self,
        alias: &str,
        group: &IdentifierPrefix,
        joiner: &BasicPrefix,
    ) -> Result<u64> {
        let mut id = self.store.load(alias)?;
        let signer = self.signer(alias).await?;
        let my_key = signer.basic_prefix(true);
        let acting_as_group = id.id() == group;

        let state = id.find_state(group)?;
        require_threshold_one(&state)?;
        let current = state.current.public_keys.clone();
        let next = state.current.next_keys_data.next_keys_hashes();
        if key_position(&current, joiner).is_some() {
            return Ok(state.sn);
        }
        let my_index = key_position(&current, &my_key).ok_or_else(|| {
            Error::MultisigError(format!(
                "{alias} signs with a key that is not one of {group}'s current keys"
            ))
        })?;

        let mut sn_expected = state.sn;
        // Resuming after leg 1: the joiner is committed already.
        let resuming = committed_position(&next, joiner).is_some();
        let (state, next) = if resuming {
            (state, next)
        } else {
            // Leg 1: re-reveal the current keys (each committed by the
            // previous establishment event), commit current + joiner +
            // whatever else the previous event committed.
            let revealed: Vec<BasicPrefix> = current
                .iter()
                .map(|k| {
                    as_committed(&next, k).ok_or_else(|| {
                        Error::MultisigError(format!(
                            "current key {} is not committed as a next key; \
                             a removal must re-commit the members first",
                            k.to_str()
                        ))
                    })
                })
                .collect::<Result<_>>()?;
            let mut commits: Vec<SelfAddressingIdentifier> =
                revealed.iter().map(commitment_of).collect();
            commits.push(commitment_of(joiner));
            commits.extend(carried_forward(&next, &revealed));
            let prev_next = committed_position(&next, &my_key).unwrap_or(my_index) as u16;
            sign_group_rotation(
                &mut id,
                &signer,
                acting_as_group,
                &state,
                revealed,
                commits,
                my_index as u16,
                prev_next,
            )
            .await?;
            sn_expected += 1;
            // Leg 2 is built on the state leg 1 makes, which with witnesses
            // holds only once they have receipted it.
            publish_and_collect(&mut id, &signer, group, sn_expected).await?;
            let state = id.find_state(group)?;
            let next = state.current.next_keys_data.next_keys_hashes();
            (state, next)
        };

        // Leg 2: reveal current + joiner, commit the same members again plus
        // the carried-forward commitments.
        let mut revealed: Vec<BasicPrefix> = Vec::with_capacity(current.len() + 1);
        for k in current.iter().chain(std::iter::once(joiner)) {
            revealed.push(as_committed(&next, k).ok_or_else(|| {
                Error::MultisigError(format!(
                    "{} is not committed as a next key; leg 1 did not land",
                    k.to_str()
                ))
            })?);
        }
        let mut commits: Vec<SelfAddressingIdentifier> =
            revealed.iter().map(commitment_of).collect();
        commits.extend(carried_forward(&next, &revealed));
        let my_index = key_position(&revealed, &my_key).unwrap_or(my_index) as u16;
        let prev_next = committed_position(&next, &my_key).unwrap_or(my_index as usize) as u16;
        sign_group_rotation(
            &mut id,
            &signer,
            acting_as_group,
            &state,
            revealed,
            commits,
            my_index,
            prev_next,
        )
        .await?;
        sn_expected += 1;
        publish_and_collect(&mut id, &signer, group, sn_expected).await
    }

    /// Partial-reveal rotation of a group `alias` is a current member of:
    /// `revealed` become the group's current keys — each pre-committed in
    /// the prior next-key set — and `next` its next-key set, at next
    /// threshold 1, signed by `alias`'s key alone.
    ///
    /// This is how a member is dropped: the members are bare keys with no
    /// KEL of their own, so a rotation that resolves participants by their
    /// KELs cannot remove one. Publishes to the group's witnesses and
    /// collects their receipts; returns the group's new sequence number, or
    /// an error when the event did not land.
    pub async fn rotate_reveal_group_members(
        &self,
        alias: &str,
        group: &IdentifierPrefix,
        revealed: Vec<BasicPrefix>,
        next: Vec<BasicPrefix>,
    ) -> Result<u64> {
        if revealed.is_empty() {
            return Err(Error::MultisigError(
                "a rotation must reveal at least one key".into(),
            ));
        }
        let mut id = self.store.load(alias)?;
        let signer = self.signer(alias).await?;
        let state = id.find_state(group)?;
        let sn_expected = state.sn + 1;
        let threshold = witness_threshold(&state);
        let rot = keri_core::actor::event_generator::rotate(
            state,
            revealed,
            next,
            1,
            vec![],
            vec![],
            threshold,
            id.keri_version(),
        )
        .map_err(other("build group rotation"))?
        .into_bytes();
        let sig = sign(&signer, &rot)?;
        // Signed by this alias alone, with no exchanges for co-signers:
        // nothing to forward.
        id.finalize_group_event(&rot, sig, vec![]).await?;
        publish_and_collect(&mut id, &signer, group, sn_expected).await
    }

    /// Sign `json` attributed to `group`, a group whose current keys include
    /// `alias`'s key, as `<json><CESR signatures>`. A member speaks for the
    /// group this way: a verifier resolves the group's key state and rejects
    /// a signature attributed to anyone else, even by a key the group
    /// authorises.
    pub async fn sign_as_group(
        &self,
        alias: &str,
        group: &IdentifierPrefix,
        json: &str,
    ) -> Result<String> {
        let id = self.store.load(alias)?;
        let signer = self.signer(alias).await?;
        super::signing::sign_as_group_to_cesr(&id, &signer, group, json)
    }

    /// Refuse a single-key rotation of `alias` when it would break a group:
    /// a group signing with a member key has no next key of its own, and
    /// rotating a member's key alone deletes the key the group signs with.
    /// Membership changes go through a removal and an add instead.
    pub fn refuse_member_key_rotation(&self, alias: &str) -> Result<()> {
        let labels = self.require_key_labels(alias)?;
        if labels.current_label == labels.next_label {
            return Err(Error::MultisigError(format!(
                "{alias} is a group signing with a member key; it has no next key to rotate to"
            )));
        }
        for other in self.store.list_aliases()? {
            if other == alias {
                continue;
            }
            if let Ok(Some(other_labels)) = self.store.key_labels(&other) {
                if other_labels.current_label == labels.current_label {
                    return Err(Error::MultisigError(format!(
                        "{alias}'s key is the member key the group {other} signs with; \
                         remove and re-add the member instead of rotating it"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The key `member_alias` signs with, as its own inception lists it.
    async fn member_key(&self, member_alias: &str) -> Result<(BasicPrefix, KeriSigner)> {
        let id = self.store.load(member_alias)?;
        let own = id.find_state(id.id())?.current.public_keys;
        let signer = self.signer(member_alias).await?;
        let signer_pk = signer.basic_prefix(true);
        let pk = own
            .into_iter()
            .find(|k| same_key(k, &signer_pk))
            .ok_or_else(|| {
                Error::MultisigError(format!(
                    "{member_alias} signs with a key its own KEL does not list"
                ))
            })?;
        Ok((pk, signer))
    }

    /// After the migration `alias` signs with the member key; its own keys
    /// are no longer current or committed, so they are deleted.
    async fn adopt_member_key(
        &self,
        alias: &str,
        own: &KeyLabels,
        member: &KeyLabels,
    ) -> Result<()> {
        if own.current_label == member.current_label {
            return Ok(());
        }
        self.store.set_key_labels(
            alias,
            &KeyLabels {
                current_label: member.current_label.clone(),
                next_label: member.current_label.clone(),
                version: own.version + 1,
                backend: own.backend.clone(),
            },
        )?;
        for label in [&own.current_label, &own.next_label] {
            let _ = self.keys.delete(label).await;
        }
        Ok(())
    }
}

/// Same public key, whatever its CESR code says about transferability.
///
/// A member's own key arrives transferable (it is read from its inception
/// event), while keys committed as next keys are often written
/// non-transferable. Comparing the encodings would miss a key that is there.
pub fn same_key(a: &BasicPrefix, b: &BasicPrefix) -> bool {
    a.derivative() == b.derivative()
}

/// Position of `key` in `keys`, by [`same_key`].
pub fn key_position(keys: &[BasicPrefix], key: &BasicPrefix) -> Option<usize> {
    keys.iter().position(|k| same_key(k, key))
}

/// The digest a next-key commitment holds for `key` in exactly this
/// encoding (`nxt_commitment` hashes the key's CESR text).
pub fn commitment_of(key: &BasicPrefix) -> SelfAddressingIdentifier {
    let hash: HashFunction = HashFunctionCode::Blake3_256.into();
    hash.derive(key.to_str().as_bytes())
}

/// Position of the commitment `key` matches in `next`, trying the key's own
/// encoding and its transferability twin.
pub fn committed_position(next: &[SelfAddressingIdentifier], key: &BasicPrefix) -> Option<usize> {
    let twins = encodings_of(key);
    next.iter().position(|d| {
        twins
            .iter()
            .any(|t| d.verify_binding(t.to_str().as_bytes()))
    })
}

/// `key` in every basic-prefix encoding of its algorithm: transferable and
/// not.
fn encodings_of(key: &BasicPrefix) -> Vec<BasicPrefix> {
    match key {
        BasicPrefix::Ed25519(pk) | BasicPrefix::Ed25519NT(pk) => {
            vec![
                BasicPrefix::Ed25519(pk.clone()),
                BasicPrefix::Ed25519NT(pk.clone()),
            ]
        }
        BasicPrefix::ECDSAsecp256k1(pk) | BasicPrefix::ECDSAsecp256k1NT(pk) => vec![
            BasicPrefix::ECDSAsecp256k1(pk.clone()),
            BasicPrefix::ECDSAsecp256k1NT(pk.clone()),
        ],
        BasicPrefix::ECDSA256r1(pk) | BasicPrefix::ECDSA256r1NT(pk) => vec![
            BasicPrefix::ECDSA256r1(pk.clone()),
            BasicPrefix::ECDSA256r1NT(pk.clone()),
        ],
        other => vec![other.clone()],
    }
}

/// The encoding of `key` that `next` committed to, if it committed to it.
fn as_committed(next: &[SelfAddressingIdentifier], key: &BasicPrefix) -> Option<BasicPrefix> {
    let pos = committed_position(next, key)?;
    encodings_of(key)
        .into_iter()
        .find(|c| next[pos].verify_binding(c.to_str().as_bytes()))
}

/// The commitments in `next` that none of `revealed` matches.
fn carried_forward(
    next: &[SelfAddressingIdentifier],
    revealed: &[BasicPrefix],
) -> Vec<SelfAddressingIdentifier> {
    next.iter()
        .filter(|d| {
            !revealed
                .iter()
                .any(|k| d.verify_binding(k.to_str().as_bytes()))
        })
        .cloned()
        .collect()
}

fn require_threshold_one(state: &IdentifierState) -> Result<()> {
    let simple_one = |t: &SignatureThreshold| matches!(t, SignatureThreshold::Simple(1));
    if !simple_one(&state.current.threshold) || !simple_one(&state.current.next_keys_data.threshold)
    {
        return Err(Error::MultisigError(
            "this identifier is not a 1-of-N group (kt and nt must both be 1); \
             a member cannot be added by one member"
                .into(),
        ));
    }
    Ok(())
}

/// Sign and save one group rotation revealing `revealed` and committing
/// `commits`, at kt = nt = 1.
#[allow(clippy::too_many_arguments)]
async fn sign_group_rotation(
    id: &mut Identifier,
    signer: &KeriSigner,
    acting_as_group: bool,
    state: &IdentifierState,
    revealed: Vec<BasicPrefix>,
    commits: Vec<SelfAddressingIdentifier>,
    index: u16,
    prev_next_index: u16,
) -> Result<()> {
    let event = keri_core::actor::event_generator::rotate_with_next_hashes(
        state.clone(),
        revealed,
        commits,
        1,
        1,
        vec![],
        vec![],
        witness_threshold(state),
        id.keri_version(),
    )
    .map_err(other("build group rotation"))?;
    let bytes = event.encode().map_err(other("encode group rotation"))?;
    let sig = sign(signer, &bytes)?;
    if acting_as_group {
        // The group's own alias: its own KEL, with the index stated
        // explicitly — the controller would assume key 0.
        id.finalize_rotate_multi(
            &bytes,
            vec![IndexedSignature::new_both_diffrent(
                sig,
                index,
                prev_next_index,
            )],
        )
        .await
    } else {
        // A member alias: the controller finds our index from our own key,
        // which is our member key.
        if index != prev_next_index {
            return Err(Error::MultisigError(format!(
                "this member's key moves from position {prev_next_index} to {index}; \
                 a member alias can only sign it at one position"
            )));
        }
        id.finalize_group_event(&bytes, sig, vec![])
            .await
            .map(|_| ())
    }
}

/// One rotation of the group's own alias revealing `revealed` and committing
/// `commits`, signed by `signer` at its own position — lets tests stage a
/// KEL mid-add or with a reserve commitment.
#[doc(hidden)]
pub async fn sign_group_rotation_for_tests(
    id: &mut Identifier,
    signer: &KeriSigner,
    state: &IdentifierState,
    revealed: Vec<BasicPrefix>,
    commits: Vec<SelfAddressingIdentifier>,
) -> Result<()> {
    let me = signer.basic_prefix(true);
    let index = key_position(&revealed, &me)
        .ok_or_else(|| Error::Other("signer is not revealed".into()))? as u16;
    let prev = committed_position(&state.current.next_keys_data.next_keys_hashes(), &me)
        .ok_or_else(|| Error::Other("signer is not committed".into()))? as u16;
    sign_group_rotation(id, signer, true, state, revealed, commits, index, prev).await
}
