//! The [`Identity`] handle — your own identity in a [`crate::Keri`] store —
//! and the [`IdentityBuilder`] that creates one.

use std::sync::Arc;

use crate::advanced::types::IdentifierConfig;
use crate::advanced::SignerAlgorithm;
use crate::contact::discover;
use crate::error::{Error, Result};
use crate::ids::{CredentialId, IdentityId};
use crate::keri::KeriInner;
use crate::message::SignedMessage;

/// The signature algorithm an identity's keys use.
///
/// `Ed25519` is the default and right for most applications. Pick `P256`
/// when keys must live in platform hardware (iOS Secure Enclave, Android
/// Keystore), `Secp256k1` for Bitcoin/Ethereum-adjacent ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyAlgorithm {
    /// Ed25519 — fast, compact, the KERI default.
    #[default]
    Ed25519,
    /// NIST P-256 — supported by mobile secure hardware.
    P256,
    /// secp256k1 — the curve used by Bitcoin and Ethereum.
    Secp256k1,
}

impl From<KeyAlgorithm> for SignerAlgorithm {
    fn from(a: KeyAlgorithm) -> Self {
        match a {
            KeyAlgorithm::Ed25519 => SignerAlgorithm::Ed25519,
            KeyAlgorithm::P256 => SignerAlgorithm::EcdsaSecp256r1,
            KeyAlgorithm::Secp256k1 => SignerAlgorithm::EcdsaSecp256k1,
        }
    }
}

/// How an identity's signing keys are managed.
#[derive(Clone)]
pub(crate) enum Keys {
    /// Seeds stored (encrypted by the OS user account only) in the store
    /// directory; loaded on demand.
    Software,
    /// Keys held by an external provider (mobile keystore, HSM). The current
    /// signer and the provider holding the committed next key.
    #[cfg(feature = "keyprovider")]
    Provider {
        current: crate::advanced::keyprovider_adapter::KeriSigner,
        next: Arc<dyn keri_keyprovider::KeyProvider>,
    },
}

/// One identity you control, stored under an alias in a [`crate::Keri`] store.
///
/// Cheap to clone; safe to share across tasks. Obtain it from
/// [`crate::Keri::new_identity`] (create) or [`crate::Keri::identity`] (load).
#[derive(Clone)]
pub struct Identity {
    pub(crate) keri: Arc<KeriInner>,
    pub(crate) alias: String,
    pub(crate) id: IdentityId,
    pub(crate) keys: Keys,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("alias", &self.alias)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// This identity's globally unique id — share it freely; it is public.
    pub fn id(&self) -> &IdentityId {
        &self.id
    }

    /// The local alias this identity is stored under.
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Sign a payload. The result is a self-contained CESR string anyone can
    /// verify with [`crate::Keri::verify`] once they know this identity.
    ///
    /// An abandoned identity cannot sign: verifiers would refuse it anyway.
    pub async fn sign(&self, payload: &[u8]) -> Result<SignedMessage> {
        let identifier = self.keri.store.load(&self.alias)?;
        if identifier.is_abandoned() {
            return Err(Error::Abandoned {
                id: self.id.clone(),
            });
        }
        let envelope = match &self.keys {
            Keys::Software => {
                let signer = self.keri.store.load_signer(&self.alias)?;
                crate::advanced::signing::sign(&identifier, &signer, payload)?
            }
            #[cfg(feature = "keyprovider")]
            Keys::Provider { current, .. } => {
                crate::advanced::signing::sign(&identifier, current, payload)?
            }
        };
        Ok(SignedMessage {
            cesr: envelope.cesr,
            signer: self.id.clone(),
        })
    }

    /// Rotate to fresh keys.
    ///
    /// The next key was committed in advance (KERI pre-rotation), so a stolen
    /// current key cannot hijack the identity. A new next key is generated
    /// and committed automatically; witnesses are notified and receipts
    /// collected before this returns. Messages signed before the rotation
    /// remain verifiable.
    pub async fn rotate(&self) -> Result<()> {
        match &self.keys {
            Keys::Software => {
                let alias = self.alias.clone();
                let keri = self.keri.clone();
                crate::retry::with_retry(&self.keri.retry, || {
                    let keri = keri.clone();
                    let alias = alias.clone();
                    async move { Ok(keri.store.rotate(&alias).await?) }
                })
                .await
            }
            #[cfg(feature = "keyprovider")]
            Keys::Provider { .. } => Err(Error::InvalidInput {
                expected: "software-keyed identity for rotate()",
                cause: "this identity's keys live in an external key provider; \
                        rotate with Identity::rotate_with_provider(new_next_provider)"
                    .into(),
            }),
        }
    }

    /// Rotate a provider-backed identity (mobile keystore, HSM).
    ///
    /// The provider holding the previously committed next key signs the
    /// rotation, and `new_next` becomes the next committed key. After this
    /// call the identity signs with the former `next` provider; keep handles
    /// to your providers — the SDK cannot create keys inside your keystore.
    #[cfg(feature = "keyprovider")]
    pub async fn rotate_with_provider(
        &mut self,
        new_next: Arc<dyn keri_keyprovider::KeyProvider>,
    ) -> Result<()> {
        use crate::advanced::keyprovider_adapter::{basic_prefix_for, KeriSigner};

        let Keys::Provider { next, .. } = &self.keys else {
            return Err(Error::InvalidInput {
                expected: "provider-backed identity",
                cause: "this identity uses software keys; call rotate() instead".into(),
            });
        };

        let revealing_signer = KeriSigner::Provider(next.clone());
        let new_next_pk = basic_prefix_for(
            new_next.algorithm(),
            keri_core::keys::PublicKey::new(new_next.public_key().bytes.clone()),
            true,
        );

        let mut identifier = self.keri.store.load(&self.alias)?;
        let config = crate::advanced::types::RotationConfig {
            new_next_pk,
            new_next_threshold: 1,
            witness_to_add: vec![],
            witness_to_remove: vec![],
            witness_threshold: None,
        };
        crate::advanced::operations::rotate(&mut identifier, revealing_signer.clone(), config)
            .await?;

        self.keys = Keys::Provider {
            current: revealing_signer,
            next: new_next,
        };
        Ok(())
    }

    /// End this identity for good (KERI abandonment).
    ///
    /// The pre-committed next key is revealed in a final rotation that
    /// commits to no next keys, so the identity's key history can never
    /// change again: its witnesses refuse anything after it, and everyone
    /// who looks it up sees it as abandoned. It can no longer sign, rotate
    /// or issue, and verifiers refuse anything signed with its final keys.
    /// Messages it signed before stay verifiable. Witnesses are notified and
    /// receipts collected before this returns.
    ///
    /// This cannot be undone. Afterwards, remove the local keys and data
    /// with [`crate::Keri::remove_identity`].
    ///
    /// A delegated identity's abandonment needs its delegator's approval:
    /// the first call returns the request to deliver to the delegator, and
    /// once its approval has been taken in with [`Identity::receive`], a
    /// second call completes it. Until then a call fails with a
    /// pending-approval error. For any other identity nothing is returned.
    pub async fn abandon(&self) -> Result<Vec<crate::Outgoing>> {
        match &self.keys {
            // Not retried: once the event is accepted, a retry could only
            // fail because the identity is already abandoned.
            Keys::Software => Ok(crate::delivery::direct(
                self.keri.store.abandon(&self.alias).await?,
            )),
            #[cfg(feature = "keyprovider")]
            Keys::Provider { .. } => Err(Error::InvalidInput {
                expected: "software-keyed identity for abandon()",
                cause: "this identity's keys live in an external key provider; \
                        abandon with Identity::abandon_with_provider()"
                    .into(),
            }),
        }
    }

    /// End a provider-backed identity for good; see [`Identity::abandon`].
    ///
    /// The provider holding the committed next key signs the final
    /// rotation. Delete both providers' keys afterwards: nothing they sign
    /// is trusted any more.
    #[cfg(feature = "keyprovider")]
    pub async fn abandon_with_provider(&mut self) -> Result<()> {
        use crate::advanced::keyprovider_adapter::KeriSigner;

        let Keys::Provider { next, .. } = &self.keys else {
            return Err(Error::InvalidInput {
                expected: "provider-backed identity",
                cause: "this identity uses software keys; call abandon() instead".into(),
            });
        };
        let revealing_signer = KeriSigner::Provider(next.clone());
        self.keri
            .store
            .abandon_with_signer(
                &self.alias,
                revealing_signer.clone(),
                crate::advanced::types::AbandonConfig::default(),
            )
            .await?;
        self.keys = Keys::Provider {
            current: revealing_signer,
            next: next.clone(),
        };
        Ok(())
    }

    /// Whether this identity is abandoned, i.e. its key history is final.
    pub fn is_abandoned(&self) -> Result<bool> {
        Ok(self.keri.store.load(&self.alias)?.is_abandoned())
    }

    /// Issue a credential: an ACDC of the schema with SAID `schema` and the
    /// given attributes, in a private registry of its own. Hand the
    /// returned [`crate::Credential::presentation`] to the holder.
    ///
    /// The ACDC names its registry, so a verifier can bind the two; its
    /// attributes are private (salted), and its registry's state is blinded
    /// with a salt this identity keeps with its secrets.
    pub async fn issue(
        &self,
        schema: &str,
        attributes: acdc::Block,
    ) -> Result<crate::credential::Credential> {
        match &self.keys {
            Keys::Software => {
                let signer = self.keri.store.load_signer(&self.alias)?;
                self.issue_with(signer, schema, attributes).await
            }
            #[cfg(feature = "keyprovider")]
            Keys::Provider { current, .. } => {
                self.issue_with(current.clone(), schema, attributes).await
            }
        }
    }

    /// Revoke a credential this identity issued. Returns its presentation in
    /// the revoked state: verifiers learn of the revocation only when it is
    /// presented to them, so deliver it to the holder.
    pub async fn revoke(&self, credential: &CredentialId) -> Result<Vec<u8>> {
        match &self.keys {
            Keys::Software => {
                let signer = self.keri.store.load_signer(&self.alias)?;
                self.revoke_with(signer, credential).await
            }
            #[cfg(feature = "keyprovider")]
            Keys::Provider { current, .. } => self.revoke_with(current.clone(), credential).await,
        }
    }

    /// The current presentation of a credential this identity issued.
    pub fn presentation(&self, credential: &CredentialId) -> Result<Vec<u8>> {
        let (acdc, _) = self
            .keri
            .store
            .load_credential(&self.alias, &credential.said().to_string())?;
        let identifier = self.keri.store.load(&self.alias)?;
        let presentation = crate::advanced::registry::presentation(&identifier, acdc)?;
        Ok(presentation
            .to_cesr()
            .map_err(crate::advanced::Error::from)?)
    }

    /// Grant a presented credential (a [`crate::Credential::presentation`]
    /// or a [`crate::ReceivedCredential::presentation`]) to `recipient`:
    /// the issuer grants it to its holder, the holder to a verifier. Returns
    /// the IPEX grant stream to deliver, through any channel.
    pub fn grant(
        &self,
        presentation: &[u8],
        recipient: &IdentityId,
        message: &str,
    ) -> Result<Vec<u8>> {
        let presentation = teliox::registry::Presentation::parse(presentation)
            .map_err(crate::advanced::Error::from)?;
        let identifier = self.keri.store.load(&self.alias)?;
        let recipient = recipient.as_prefix();
        Ok(match &self.keys {
            Keys::Software => {
                let signer = self.keri.store.load_signer(&self.alias)?;
                crate::advanced::ipex::grant(
                    &identifier,
                    &signer,
                    recipient,
                    &presentation,
                    message,
                )?
            }
            #[cfg(feature = "keyprovider")]
            Keys::Provider { current, .. } => crate::advanced::ipex::grant(
                &identifier,
                current,
                recipient,
                &presentation,
                message,
            )?,
        })
    }

    /// Read a grant sent to this identity: verify that its sender signed it
    /// and judge the credential it presents, under the default policy. The
    /// sender's and the issuer's key histories must be known to this store
    /// ([`crate::Keri::import_contact`]).
    pub fn receive_grant(&self, grant: &[u8]) -> Result<crate::credential::ReceivedCredential> {
        let (presentation, parsed) =
            teliox::ipex::parse_grant_stream(grant).map_err(|e| Error::InvalidInput {
                expected: "an IPEX grant",
                cause: e.to_string(),
            })?;
        let sender = parsed.exchange.data.sender.clone();
        let issuer: keri_controller::IdentifierPrefix = presentation
            .acdc
            .issuer()
            .parse()
            .map_err(|_| Error::InvalidInput {
                expected: "an ACDC issuer",
                cause: presentation.acdc.issuer().to_string(),
            })?;
        let identifier = self.known(&[&sender, &issuer])?;
        let (grant, presentation, verdict) =
            identifier.receive_grant(grant, &teliox::registry::Policy::default())?;
        Ok(crate::credential::ReceivedCredential {
            from: IdentityId::from(sender),
            acdc: presentation.acdc.clone(),
            status: verdict.into(),
            message: grant.message().map(str::to_string),
            presentation: presentation
                .to_cesr()
                .map_err(crate::advanced::Error::from)?,
        })
    }

    /// Admit a grant sent to this identity; returns the admit to deliver to
    /// its sender.
    pub fn admit(&self, grant: &[u8], message: &str) -> Result<Vec<u8>> {
        let (_, grant) =
            teliox::ipex::parse_grant_stream(grant).map_err(|e| Error::InvalidInput {
                expected: "an IPEX grant",
                cause: e.to_string(),
            })?;
        let identifier = self.keri.store.load(&self.alias)?;
        Ok(match &self.keys {
            Keys::Software => {
                let signer = self.keri.store.load_signer(&self.alias)?;
                crate::advanced::ipex::admit(&identifier, &signer, &grant, message)?
            }
            #[cfg(feature = "keyprovider")]
            Keys::Provider { current, .. } => {
                crate::advanced::ipex::admit(&identifier, current, &grant, message)?
            }
        })
    }

    /// Read an admit sent to this identity and verify its sender. Returns
    /// who admitted it.
    pub fn receive_admit(&self, admit: &[u8]) -> Result<IdentityId> {
        let parsed = teliox::ipex::Admit::parse(admit).map_err(|e| Error::InvalidInput {
            expected: "an IPEX admit",
            cause: e.to_string(),
        })?;
        let sender = parsed.exchange.data.sender.clone();
        let identifier = self.known(&[&sender])?;
        identifier.receive_admit(admit)?;
        Ok(IdentityId::from(sender))
    }

    /// This identity's handle, once the key histories of `ids` are in its
    /// database, copied from the store's other identities and contacts.
    fn known(
        &self,
        ids: &[&keri_controller::IdentifierPrefix],
    ) -> Result<crate::advanced::Identifier> {
        for id in ids {
            let _ = self.keri.copy_kel_into(&self.alias, id);
        }
        let identifier = self.keri.store.load(&self.alias)?;
        for id in ids {
            if identifier.find_state(id).is_err() {
                return Err(Error::UnknownSigner {
                    id: IdentityId::from((*id).clone()),
                });
            }
        }
        Ok(identifier)
    }

    /// The credentials this identity has issued (most recent last).
    pub fn credentials(&self) -> Result<Vec<CredentialId>> {
        let Some(content) = self.keri.store.read_meta(&self.alias, "credentials")? else {
            return Ok(vec![]);
        };
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.trim().parse())
            .collect()
    }

    async fn issue_with<S>(
        &self,
        signer: S,
        schema: &str,
        attributes: acdc::Block,
    ) -> Result<crate::credential::Credential>
    where
        S: crate::advanced::operations::SigningBackend + Clone + 'static,
    {
        let blinding = teliox::registry::Blinding::private();
        let issuer = self.id.to_string();
        let presentation = crate::retry::with_retry(&self.keri.retry, || {
            let signer = signer.clone();
            let (blinding, attributes, issuer) =
                (blinding.clone(), attributes.clone(), issuer.clone());
            async move {
                let mut identifier = self.keri.store.load(&self.alias)?;
                Ok(crate::advanced::registry::issue(
                    &mut identifier,
                    signer,
                    &blinding,
                    |registry| build_acdc(&issuer, schema, registry, attributes),
                )
                .await?)
            }
        })
        .await?;
        credential(
            &self.keri,
            &self.alias,
            self.id.clone(),
            presentation,
            &blinding,
        )
    }

    async fn revoke_with<S>(&self, signer: S, credential: &CredentialId) -> Result<Vec<u8>>
    where
        S: crate::advanced::operations::SigningBackend + Clone + 'static,
    {
        let (acdc, blinding) = self
            .keri
            .store
            .load_credential(&self.alias, &credential.said().to_string())?;
        let presentation = crate::retry::with_retry(&self.keri.retry, || {
            let (signer, acdc, blinding) = (signer.clone(), acdc.clone(), blinding.clone());
            async move {
                let mut identifier = self.keri.store.load(&self.alias)?;
                Ok(
                    crate::advanced::registry::revoke(&mut identifier, signer, &blinding, acdc)
                        .await?,
                )
            }
        })
        .await?;
        Ok(presentation
            .to_cesr()
            .map_err(crate::advanced::Error::from)?)
    }

    /// This identity's full key history (KEL) as a CESR stream — for
    /// out-of-band sharing with parties that cannot reach your witnesses.
    pub fn kel(&self) -> Result<String> {
        let identifier = self.keri.store.load(&self.alias)?;
        let kel = identifier
            .get_own_kel_cesr()
            .ok_or_else(|| Error::IdentityNotFound(self.alias.clone()))??;
        Ok(kel)
    }

    /// Take a message another identity sent this one (an [`crate::Outgoing`]
    /// they delivered): a group invitation or a group event to co-sign, a
    /// delegation request, or a delegation approval. Returns the requests
    /// that need this identity's decision; an empty list when the message
    /// needs none (an approval or a co-signature is taken in as it is).
    ///
    /// The sender's key history must be known to this store
    /// ([`crate::Keri::import_contact`]).
    pub async fn receive(&self, message: &[u8]) -> Result<Vec<crate::requests::PendingRequest>> {
        // Multi-party events reference the other parties' *current* keys,
        // so bring imported contacts up to date (best effort) and make
        // their histories available to this identity's database first.
        let keri = crate::Keri::from_inner(self.keri.clone());
        keri.refresh_contacts().await;
        for alias in self.keri.all_kel_aliases() {
            if alias == self.alias {
                continue;
            }
            if let Ok(known) = self.keri.store.load(&alias) {
                let _ = self.keri.copy_kel_into(&self.alias, known.id());
            }
        }

        let mut identifier = self.keri.store.load(&self.alias)?;
        let requests =
            crate::advanced::operations::receive_forwards(&mut identifier, message).await?;
        Ok(requests
            .into_iter()
            .map(|request| match request {
                crate::advanced::types::PendingRequest::Delegation(inner) => {
                    crate::requests::PendingRequest::Delegation(
                        crate::requests::DelegationApproval {
                            keri: self.keri.clone(),
                            alias: self.alias.clone(),
                            inner,
                        },
                    )
                }
                crate::advanced::types::PendingRequest::Multisig(inner) => {
                    crate::requests::PendingRequest::Group(crate::group::GroupRequest {
                        keri: self.keri.clone(),
                        member_alias: self.alias.clone(),
                        inner,
                    })
                }
            })
            .collect())
    }

    /// A shareable OOBI URL: hand this string to anyone who should be able
    /// to verify your signatures — they pass it to
    /// [`crate::Keri::import_contact`].
    ///
    /// Requires at least one witness (the URL points at it). Without
    /// witnesses, share [`Identity::kel`] out-of-band instead.
    pub fn oobi_url(&self) -> Result<String> {
        use keri_core::prefix::CesrPrimitive;
        let identifier = self.keri.store.load(&self.alias)?;
        let witness = identifier
            .witnesses()
            .into_iter()
            .next()
            .ok_or(Error::InvalidInput {
                expected: "identity with at least one witness",
                cause: "this identity has no witnesses; share Identity::kel() out-of-band instead"
                    .into(),
            })?;
        let locations =
            identifier.get_location(&keri_controller::IdentifierPrefix::Basic(witness.clone()))?;
        let location = locations.first().ok_or(Error::InvalidInput {
            expected: "known witness address",
            cause: "no location on record for this identity's witness".into(),
        })?;
        let url = location
            .url
            .as_ref()
            .ok_or(Error::InvalidInput {
                expected: "known witness address",
                cause: "the location of this identity's witness is nullified".into(),
            })?
            .join(&format!("oobi/{}/witness/{}", self.id, witness.to_str()))
            .map_err(|e| Error::InvalidInput {
                expected: "witness URL",
                cause: e.to_string(),
            })?;
        Ok(url.to_string())
    }

    /// The witness URLs currently serving this identity.
    pub fn witnesses(&self) -> Result<Vec<String>> {
        let identifier = self.keri.store.load(&self.alias)?;
        let witness_ids: Vec<_> = identifier.witnesses();
        let mut urls = vec![];
        for w in witness_ids {
            for url in identifier
                .get_location(&keri_controller::IdentifierPrefix::Basic(w))
                .unwrap_or_default()
                .into_iter()
                .filter_map(|loc| loc.url)
            {
                urls.push(url.to_string());
            }
        }
        Ok(urls)
    }

    /// Export everything needed to restore this identity elsewhere:
    /// signing seeds, key history, and configuration.
    ///
    /// **The backup contains private key material** — store it like a
    /// password (encrypted at rest). Restore with
    /// [`IdentityBuilder::restore_from`]. A backup is invalidated by any
    /// later key rotation; export again after rotating.
    pub fn export(&self) -> Result<IdentityBackup> {
        #[cfg(feature = "keyprovider")]
        if matches!(self.keys, Keys::Provider { .. }) {
            return Err(Error::InvalidInput {
                expected: "software-keyed identity",
                cause: "provider-held keys (keystore/HSM) cannot be exported; back up via your \
                        key provider"
                    .into(),
            });
        }

        use keri_core::prefix::CesrPrimitive;
        let current_seed = self.keri.store.current_seed(&self.alias)?;
        let next_seed = self.keri.store.next_seed(&self.alias)?;
        let kel = self.kel()?;
        Ok(IdentityBackup {
            id: self.id.to_string(),
            current_seed: current_seed.to_str(),
            next_seed: next_seed.to_str(),
            kel,
            witnesses: self.witnesses().unwrap_or_default(),
        })
    }

    /// Start creating a group identity (multisig) with this identity as
    /// the first member and initiator.
    pub fn new_group(&self, group_alias: &str) -> crate::group::GroupBuilder {
        crate::group::GroupBuilder {
            keri: self.keri.clone(),
            member_alias: self.alias.clone(),
            group_alias: group_alias.to_string(),
            members: vec![],
            threshold: None,
        }
    }

    /// Low-level escape hatch: the mid-level identifier handle and (for
    /// software keys) its current signer.
    pub fn advanced(
        &self,
    ) -> Result<(
        crate::advanced::Identifier,
        Option<Arc<keri_core::signer::Signer>>,
    )> {
        let identifier = self.keri.store.load(&self.alias)?;
        let signer = match &self.keys {
            Keys::Software => Some(self.keri.store.load_signer(&self.alias)?),
            #[cfg(feature = "keyprovider")]
            Keys::Provider { .. } => None,
        };
        Ok((identifier, signer))
    }
}

/// Restore an identity into `alias` from a backup: persist seeds and ids,
/// ingest the backed-up key history, then refresh it from the witnesses
/// recorded in the backup (best effort, picks up nothing if unreachable).
async fn restore_identity(
    keri: Arc<KeriInner>,
    alias: &str,
    backup: IdentityBackup,
    extra_witness_urls: &[String],
) -> Result<Identity> {
    use std::str::FromStr;

    let id_prefix = keri_controller::IdentifierPrefix::from_str(&backup.id).map_err(|e| {
        Error::InvalidInput {
            expected: "identity id in backup",
            cause: e.to_string(),
        }
    })?;
    let current = keri_core::prefix::SeedPrefix::from_str(&backup.current_seed).map_err(|e| {
        Error::InvalidInput {
            expected: "current seed in backup",
            cause: e.to_string(),
        }
    })?;
    let next = keri_core::prefix::SeedPrefix::from_str(&backup.next_seed).map_err(|e| {
        Error::InvalidInput {
            expected: "next seed in backup",
            cause: e.to_string(),
        }
    })?;

    keri.store.save_seeds(alias, &current, &next)?;
    keri.store.save_id(alias, &id_prefix)?;

    // Ingest the backed-up key history.
    let controller = keri.store.controller_for(alias)?;
    controller.process_kel_stream(backup.kel.as_bytes())?;

    // Re-establish how to reach the witnesses (their addresses are not part
    // of the key history) and refresh the history in case events happened
    // after the backup was taken (e.g. from another device). Best effort —
    // an unreachable witness leaves the local copy as-is.
    let identifier = keri.store.load(alias)?;
    for url in backup.witnesses.iter().chain(extra_witness_urls) {
        let Ok(location) = discover(url, &keri.retry).await else {
            continue;
        };
        let _ = identifier
            .resolve_oobi(&keri_controller::Oobi::Location(location.clone()))
            .await;
        let Ok(ephemeral) = crate::advanced::EphemeralIdentifier::new() else {
            continue;
        };
        if let Ok(Some(kel)) = ephemeral.pull_kel(&id_prefix, 0, 100, &location).await {
            let _ = controller.process_kel_stream(kel.concat().as_bytes());
        }
    }

    Ok(Identity {
        id: IdentityId::from(id_prefix),
        keri,
        alias: alias.to_string(),
        keys: Keys::Software,
    })
}

/// The ACDC of a new credential: private attributes, naming its registry.
pub(crate) fn build_acdc(
    issuer: &str,
    schema: &str,
    registry: &said::SelfAddressingIdentifier,
    attributes: acdc::Block,
) -> std::result::Result<acdc::Acdc, acdc::error::Error> {
    acdc::Acdc::builder(issuer, schema)
        .private()
        .registry(registry.to_string())
        .attributes(attributes)
        .build(acdc::Kind::Json, acdc::HashFunctionCode::Blake3_256)
}

/// Keeps a newly issued credential and its blinding under `alias`, indexes
/// it, and returns it.
pub(crate) fn credential(
    keri: &crate::keri::KeriInner,
    alias: &str,
    issuer: IdentityId,
    presentation: teliox::registry::Presentation,
    blinding: &teliox::registry::Blinding,
) -> Result<crate::credential::Credential> {
    let binding = presentation
        .binding()
        .map_err(crate::advanced::Error::from)?;
    let registry = binding
        .registry
        .clone()
        .ok_or_else(|| Error::InvalidInput {
            expected: "a credential naming its registry",
            cause: "no `rd`".into(),
        })?;
    keri.store
        .save_credential(alias, &presentation.acdc, blinding)?;
    let id = CredentialId::new(
        keri_controller::IdentifierPrefix::self_addressing(registry),
        binding.said,
    );
    let mut index = keri
        .store
        .read_meta(alias, "credentials")?
        .unwrap_or_default();
    index.push_str(&format!("{id}\n"));
    keri.store.write_meta(alias, "credentials", &index)?;
    Ok(crate::credential::Credential {
        id,
        acdc: presentation.acdc.clone(),
        issuer,
        presentation: presentation
            .to_cesr()
            .map_err(crate::advanced::Error::from)?,
    })
}

/// A portable backup of an identity: seeds, key history, configuration.
///
/// Produced by [`Identity::export`], consumed by
/// [`IdentityBuilder::restore_from`]. Serializable with serde (e.g. to
/// JSON). **Contains private key material — store encrypted.**
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct IdentityBackup {
    pub(crate) id: String,
    pub(crate) current_seed: String,
    pub(crate) next_seed: String,
    pub(crate) kel: String,
    pub(crate) witnesses: Vec<String>,
}

impl IdentityBackup {
    /// The backed-up identity's id.
    pub fn id(&self) -> Result<IdentityId> {
        self.id.parse()
    }
}

impl std::fmt::Debug for IdentityBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never leak seeds through Debug output.
        f.debug_struct("IdentityBackup")
            .field("id", &self.id)
            .field("witnesses", &self.witnesses)
            .finish_non_exhaustive()
    }
}

/// Builder for a new identity. Created by [`crate::Keri::new_identity`];
/// finished with [`IdentityBuilder::build`].
pub struct IdentityBuilder {
    pub(crate) keri: Arc<KeriInner>,
    pub(crate) alias: String,
    pub(crate) witness_urls: Vec<String>,
    pub(crate) watcher_urls: Vec<String>,
    pub(crate) witness_threshold: Option<u64>,
    pub(crate) algorithm: KeyAlgorithm,
    pub(crate) delegator: Option<IdentityId>,
    pub(crate) restore: Option<IdentityBackup>,
    #[cfg(feature = "keyprovider")]
    pub(crate) providers: Option<(
        Arc<dyn keri_keyprovider::KeyProvider>,
        Arc<dyn keri_keyprovider::KeyProvider>,
    )>,
}

impl IdentityBuilder {
    pub(crate) fn new(keri: Arc<KeriInner>, alias: &str) -> Self {
        IdentityBuilder {
            keri,
            alias: alias.to_string(),
            witness_urls: vec![],
            watcher_urls: vec![],
            witness_threshold: None,
            algorithm: KeyAlgorithm::default(),
            delegator: None,
            restore: None,
            #[cfg(feature = "keyprovider")]
            providers: None,
        }
    }

    /// Restore an identity from a backup ([`Identity::export`]) instead of
    /// creating a new one. The backup's key history is ingested locally and
    /// refreshed from its recorded witnesses (best effort).
    pub fn restore_from(mut self, backup: IdentityBackup) -> Self {
        self.restore = Some(backup);
        self
    }

    /// Add a witness by its base URL (e.g. `"http://witness.example:3232"`).
    ///
    /// Witnesses countersign and publish your key history so others can
    /// verify your signatures while you are offline. At least one is needed
    /// for anything beyond local experiments.
    pub fn witness(mut self, url: impl Into<String>) -> Self {
        self.witness_urls.push(url.into());
        self
    }

    /// How many witness receipts are required (default: all witnesses).
    pub fn witness_threshold(mut self, threshold: u64) -> Self {
        self.witness_threshold = Some(threshold);
        self
    }

    /// Add a watcher by its base URL. Watchers fetch *other people's* key
    /// histories on your behalf — needed to verify identities you import.
    pub fn watcher(mut self, url: impl Into<String>) -> Self {
        self.watcher_urls.push(url.into());
        self
    }

    /// Choose the key algorithm (default: Ed25519).
    pub fn key_algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Use external key providers (mobile keystore, HSM) instead of
    /// software keys: `current` signs from day one, `next` is committed as
    /// the rotation key. No key material is written to disk.
    #[cfg(feature = "keyprovider")]
    pub fn key_providers(
        mut self,
        current: Arc<dyn keri_keyprovider::KeyProvider>,
        next: Arc<dyn keri_keyprovider::KeyProvider>,
    ) -> Self {
        self.providers = Some((current, next));
        self
    }

    /// Make the new identity act under another identity's authority
    /// (KERI delegation) — e.g. a phone identity delegated by a person's
    /// main identity. Finish with
    /// [`build_delegation_request`](Self::build_delegation_request) instead
    /// of `build`.
    pub fn delegated_by(mut self, delegator: &IdentityId) -> Self {
        self.delegator = Some(delegator.clone());
        self
    }

    /// Create a delegated identity and send the delegation request to the
    /// delegator (step 1 of 3).
    ///
    /// Deliver the handle's [`requests`](crate::DelegationHandle::requests)
    /// to the delegator, who takes them with [`crate::Identity::receive`]
    /// and approves; then call [`crate::DelegationHandle::finalize`] with
    /// the approval it delivers back. Requires
    /// [`delegated_by`](Self::delegated_by) and at least one witness.
    pub async fn build_delegation_request(self) -> Result<crate::requests::DelegationHandle> {
        let Some(delegator) = self.delegator.clone() else {
            return Err(Error::InvalidInput {
                expected: "builder with delegated_by(..) set",
                cause: "build_delegation_request() needs a delegator; for a regular identity \
                        use build()"
                    .into(),
            });
        };
        if self.keri.alias_exists(&self.alias) {
            return Err(Error::IdentityExists(self.alias));
        }

        let mut witnesses = vec![];
        for url in &self.witness_urls {
            witnesses.push(discover(url, &self.keri.retry).await?);
        }
        if witnesses.is_empty() {
            return Err(Error::InvalidInput {
                expected: "at least one witness",
                cause: "a delegated identity's events are witnessed; add .witness(url)".into(),
            });
        }
        let mut watchers = vec![];
        for url in &self.watcher_urls {
            watchers.push(discover(url, &self.keri.retry).await?);
        }
        let witness_threshold = self.witness_threshold.unwrap_or(witnesses.len() as u64);

        let config = crate::advanced::types::DelegationConfig {
            delegator: delegator.clone().into_prefix(),
            witnesses,
            witness_threshold,
            watchers,
            algorithm: self.algorithm.into(),
        };
        let (_temp_id, delegated_prefix, _signer, forwards) = self
            .keri
            .store
            .create_delegated(&self.alias, config)
            .await?;

        Ok(crate::requests::DelegationHandle {
            keri: self.keri,
            alias: self.alias,
            delegated: delegated_prefix,
            delegator: delegator.into_prefix(),
            requests: crate::delivery::direct(forwards),
        })
    }

    /// Create the identity: discover the witnesses, publish the inception
    /// event, collect witness receipts, and persist everything under the
    /// alias.
    pub async fn build(self) -> Result<Identity> {
        if self.delegator.is_some() {
            return Err(Error::InvalidInput {
                expected: "build_delegation_request() for delegated identities",
                cause: "delegated_by(..) was set; a delegated identity needs the delegator's \
                        approval, so finish with build_delegation_request()"
                    .into(),
            });
        }
        if self.keri.alias_exists(&self.alias) {
            return Err(Error::IdentityExists(self.alias));
        }

        if let Some(backup) = self.restore {
            return restore_identity(self.keri, &self.alias, backup, &self.witness_urls).await;
        }

        let mut witnesses = vec![];
        for url in &self.witness_urls {
            witnesses.push(discover(url, &self.keri.retry).await?);
        }
        let mut watchers = vec![];
        for url in &self.watcher_urls {
            watchers.push(discover(url, &self.keri.retry).await?);
        }

        let witness_threshold = match self.witness_threshold {
            Some(t) => t,
            None => witnesses.len() as u64,
        };

        let config = IdentifierConfig {
            witnesses,
            witness_threshold,
            watchers,
            algorithm: self.algorithm.into(),
        };

        #[cfg(feature = "keyprovider")]
        if let Some((current, next)) = self.providers {
            use crate::advanced::keyprovider_adapter::basic_prefix_for;
            let next_pk = basic_prefix_for(
                next.algorithm(),
                keri_core::keys::PublicKey::new(next.public_key().bytes.clone()),
                true,
            );
            let (identifier, signer) = self
                .keri
                .store
                .create_with_provider(&self.alias, current, next_pk, config)
                .await?;
            return Ok(Identity {
                id: IdentityId::from(identifier.id().clone()),
                keri: self.keri,
                alias: self.alias,
                keys: Keys::Provider {
                    current: signer,
                    next,
                },
            });
        }

        let (identifier, _signer) = self.keri.store.create(&self.alias, config).await?;
        Ok(Identity {
            id: IdentityId::from(identifier.id().clone()),
            keri: self.keri,
            alias: self.alias,
            keys: Keys::Software,
        })
    }
}
