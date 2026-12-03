//! The [`Keri`] root object — the single entry point of the high-level API.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::advanced::store::KeriStore;
use crate::advanced::types::VerificationIssue;
use crate::credential::CredentialStatus;
use crate::error::{Error, Result};
use crate::identity::{Identity, IdentityBuilder, Keys};
use crate::ids::IdentityId;
use crate::message::{signer_of, Verified};
use crate::retry::RetryPolicy;

/// Shared state behind [`Keri`] and every [`Identity`] handle.
pub(crate) struct KeriInner {
    pub(crate) store: Arc<KeriStore>,
    pub(crate) root: PathBuf,
    pub(crate) retry: RetryPolicy,
}

impl KeriInner {
    pub(crate) fn alias_exists(&self, alias: &str) -> bool {
        self.store.has_alias(alias)
    }

    /// All aliases that may hold key histories: own identities + contacts.
    pub(crate) fn all_kel_aliases(&self) -> Vec<String> {
        let mut aliases: Vec<String> = self
            .store
            .list_aliases()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| !a.starts_with('.'))
            .filter(|a| self.store.has_alias(a))
            .collect();
        aliases.sort();
        aliases.extend(self.contact_alias_names());
        aliases
    }

    pub(crate) fn contact_alias_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .store
            .list_aliases()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.starts_with(".contacts/"))
            .filter(|a| self.store.has_alias(a))
            .collect();
        // Legacy stores keep contacts as directories under .contacts/.
        if let Ok(entries) = std::fs::read_dir(self.root.join(".contacts")) {
            for entry in entries.filter_map(|e| e.ok()) {
                if entry.path().join("id").is_file() {
                    if let Some(name) = entry.file_name().to_str() {
                        let alias = format!(".contacts/{name}");
                        if !names.contains(&alias) {
                            names.push(alias);
                        }
                    }
                }
            }
        }
        names
    }

    /// Copy `subject`'s key history into `target_alias`'s database from any
    /// alias in the store that already has it. Returns an `UnknownSigner`
    /// error when nobody knows the subject.
    pub(crate) fn copy_kel_into(
        &self,
        target_alias: &str,
        subject: &keri_controller::IdentifierPrefix,
    ) -> Result<()> {
        for source_alias in self.all_kel_aliases() {
            if source_alias == target_alias {
                continue;
            }
            let Ok(identifier) = self.store.load(&source_alias) else {
                continue;
            };
            if let Some(Ok(kel)) = identifier.get_kel_cesr(subject) {
                let controller = self.store.controller_for(target_alias)?;
                controller.process_kel_stream(kel.as_bytes())?;
                return Ok(());
            }
        }
        Err(Error::UnknownSigner {
            id: IdentityId::from(subject.clone()),
        })
    }
}

/// Your KERI store: identities you control and contacts you can verify.
///
/// One `Keri` instance manages one directory on disk. Open it once at
/// startup and share it (it is cheap to clone) across your application.
///
/// ```no_run
/// # async fn example() -> keri_sdk::Result<()> {
/// use keri_sdk::Keri;
///
/// let keri = Keri::open("~/.myapp/keri")?;
/// let alice = keri.new_identity("alice")
///     .witness("http://witness.example:3232")
///     .build().await?;
///
/// let signed = alice.sign(b"hello world").await?;
/// let verified = keri.verify(signed.as_cesr())?;
/// assert_eq!(verified.payload, b"hello world");
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Keri {
    inner: Arc<KeriInner>,
}

impl Keri {
    /// Open (or create) a store at `path`. A leading `~/` expands to the
    /// user's home directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, RetryPolicy::default())
    }

    /// Like [`Keri::open`], with a custom [`RetryPolicy`] for network
    /// operations.
    pub fn open_with(path: impl AsRef<Path>, retry: RetryPolicy) -> Result<Self> {
        let root = expand_home(path.as_ref());
        let store = Arc::new(KeriStore::open(root)?);
        Ok(Self::from_store_with(store, retry))
    }

    /// Like [`Keri::open`], with the chosen storage backend for the event
    /// databases.
    ///
    /// With [`StorageConfig::InMemory`](crate::StorageConfig::InMemory) the
    /// event and metadata databases never touch disk and vanish when this
    /// `Keri` is dropped — for tests and ephemeral agents. Software-key
    /// seeds still use the default file-backed secrets store; build the
    /// store with [`KeriStore::open_with_options`] +
    /// [`MemorySecretsStore`](crate::advanced::secrets::MemorySecretsStore)
    /// and [`Keri::from_store`] for a store that touches no files at all.
    pub fn open_with_storage(
        path: impl AsRef<Path>,
        storage: crate::StorageConfig,
    ) -> Result<Self> {
        let root = expand_home(path.as_ref());
        let store = Arc::new(KeriStore::open_with_storage(root, storage)?);
        Ok(Self::from_store(store))
    }

    /// Build the facade around an existing [`KeriStore`].
    ///
    /// For embedders (e.g. language bindings) that already hold a store
    /// from the [`crate::advanced`] layer: the facade shares the store's
    /// controller cache instead of opening the databases a second time —
    /// opening two stores over the same directory would collide on redb's
    /// exclusive file lock. The store keeps working through
    /// [`Keri::store`] / [`Keri::advanced`].
    pub fn from_store(store: Arc<KeriStore>) -> Self {
        Self::from_store_with(store, RetryPolicy::default())
    }

    /// Like [`Keri::from_store`], with a custom [`RetryPolicy`].
    pub fn from_store_with(store: Arc<KeriStore>, retry: RetryPolicy) -> Self {
        let root = store.root().to_path_buf();
        Keri {
            inner: Arc::new(KeriInner { store, root, retry }),
        }
    }

    /// The shared store underneath this `Keri` — the same instance handed
    /// to [`Keri::from_store`], or the one `open` created.
    pub fn store(&self) -> Arc<KeriStore> {
        self.inner.store.clone()
    }

    /// Start creating a new identity stored under `alias`.
    ///
    /// Returns a builder; call `.build().await` to finish:
    ///
    /// ```no_run
    /// # async fn example(keri: keri_sdk::Keri) -> keri_sdk::Result<()> {
    /// let alice = keri.new_identity("alice")
    ///     .witness("http://witness.example:3232")
    ///     .build().await?;
    /// # Ok(()) }
    /// ```
    pub fn new_identity(&self, alias: &str) -> IdentityBuilder {
        IdentityBuilder::new(self.inner.clone(), alias)
    }

    /// Load an identity previously created in this store.
    pub fn identity(&self, alias: &str) -> Result<Identity> {
        if !self.inner.alias_exists(alias) {
            return Err(Error::IdentityNotFound(alias.to_string()));
        }
        let identifier = self.inner.store.load(alias)?;
        Ok(Identity {
            id: IdentityId::from(identifier.id().clone()),
            keri: self.inner.clone(),
            alias: alias.to_string(),
            keys: Keys::Software,
        })
    }

    /// Load an identity whose keys live in external key providers (created
    /// with [`IdentityBuilder::key_providers`]). The SDK stores no key
    /// material for such identities, so the application supplies the same
    /// providers again.
    #[cfg(feature = "keyprovider")]
    pub fn identity_with_providers(
        &self,
        alias: &str,
        current: Arc<dyn keri_keyprovider::KeyProvider>,
        next: Arc<dyn keri_keyprovider::KeyProvider>,
    ) -> Result<Identity> {
        if !self.inner.alias_exists(alias) {
            return Err(Error::IdentityNotFound(alias.to_string()));
        }
        let identifier = self.inner.store.load(alias)?;
        Ok(Identity {
            id: IdentityId::from(identifier.id().clone()),
            keri: self.inner.clone(),
            alias: alias.to_string(),
            keys: Keys::Provider {
                current: crate::advanced::keyprovider_adapter::KeriSigner::Provider(current),
                next,
            },
        })
    }

    /// List the aliases of all identities in this store.
    pub fn identities(&self) -> Result<Vec<String>> {
        Ok(self
            .inner
            .store
            .list_aliases()?
            .into_iter()
            .filter(|a| !a.starts_with('.') && self.inner.alias_exists(a))
            .collect())
    }

    /// Remove an identity from this store: destroy its keys and forget its
    /// local data. Do this after [`Identity::abandon`], or when this store
    /// should no longer act for the identity. Keys held by an external
    /// provider must be deleted through the provider.
    pub fn remove_identity(&self, alias: &str) -> Result<()> {
        if !self.inner.alias_exists(alias) {
            return Err(Error::IdentityNotFound(alias.to_string()));
        }
        Ok(self.inner.store.remove_alias(alias)?)
    }

    /// Verify a signed message as a record and return its payload and
    /// proven signer.
    ///
    /// The signature is checked against the keys the signer held when it
    /// signed, so a message signed before a key rotation keeps verifying.
    /// That proves what the signer's keys of that time signed — not that
    /// the signer stands behind it now, since whoever holds a rotated-away
    /// key can still sign new messages in its old name. To authenticate
    /// someone, use [`Keri::authenticate`]; for a claim that must stay
    /// provable, anchor it in the signer's key history (as credentials are).
    ///
    /// Verification is local: it checks the signature against key histories
    /// already known to this store (your own identities and imported
    /// contacts) and performs **no network calls**. If the signer is not
    /// known yet, this fails with [`Error::UnknownSigner`] — import them
    /// first with [`Keri::import_contact`].
    pub fn verify(&self, cesr: &str) -> Result<Verified> {
        self.verify_as(cesr, false)
    }

    /// Verify a signed message against its signer's latest keys known to
    /// this store, without fetching anything: [`Keri::authenticate`]
    /// without the refresh. A message signed under keys the signer has
    /// replaced fails with [`Error::KeysNotCurrent`].
    ///
    /// Use it when the signer's key history was refreshed just before, or
    /// is kept current some other way; otherwise a copy that missed a
    /// rotation lets the old keys through.
    pub fn verify_current(&self, cesr: &str) -> Result<Verified> {
        self.verify_as(cesr, true)
    }

    /// Authenticate a signed message: verify it against the signer's
    /// latest keys, after fetching the signer's key history again.
    ///
    /// This is the check for a login, an approval or anything else the
    /// signer is held to now. A message signed under keys the signer has
    /// rotated away from — or, for a group, by a member it has removed —
    /// fails with [`Error::KeysNotCurrent`], whatever older key state it
    /// names. The signer's key history is re-fetched from the witness it
    /// was imported from, and a failed fetch fails the check: a copy that
    /// cannot be brought up to date might be missing the very rotation
    /// that retired a stolen key. Your own identities are not fetched.
    ///
    /// # Errors
    /// - [`Error::KeysNotCurrent`] if signed under replaced keys.
    /// - [`Error::ContactImportFailed`] if the signer's key history cannot
    ///   be fetched, including for a contact imported offline (re-import it
    ///   from its OOBI to make it refreshable).
    /// - As [`Keri::verify`] otherwise.
    pub async fn authenticate(&self, cesr: &str) -> Result<Verified> {
        let signer = signer_of(cesr.as_bytes())?;
        let own = self
            .identities()?
            .into_iter()
            .filter_map(|alias| self.inner.store.load(&alias).ok())
            .any(|identifier| identifier.id() == signer.as_prefix());
        if !own {
            let source = self
                .inner
                .store
                .read_meta(&format!(".contacts/{signer}"), "source")?
                .ok_or_else(|| Error::ContactImportFailed {
                    id: signer.to_string(),
                    cause: "its key history was imported offline, so there is no witness to \
                            fetch it again from; import it from its OOBI"
                        .into(),
                })?;
            self.import_contact_from(&signer, source.trim()).await?;
        }
        self.verify_current(cesr)
    }

    /// [`Keri::verify`] (`current` false) or [`Keri::verify_current`].
    ///
    /// For `current`, every store that knows the signer has a say: one
    /// whose copy of the signer's key history has seen a rotation refuses
    /// the old keys even when another store's older copy accepts them.
    fn verify_as(&self, cesr: &str, current: bool) -> Result<Verified> {
        let bytes = cesr.as_bytes();
        let claimed = signer_of(bytes)?;

        let mut candidates = self.identities()?;
        // The contacts database (imported foreign identities) is checked too,
        // once it exists (created by import_contact).
        candidates.extend(self.contact_aliases());

        let mut saw_invalid_signature = false;
        let mut accepted = None;
        for alias in candidates {
            let Ok(identifier) = self.inner.store.load(&alias) else {
                continue;
            };
            let outcome = if current {
                identifier.verify_from_cesr_current_detailed(bytes)
            } else {
                identifier.verify_from_cesr_detailed(bytes)
            };
            match outcome {
                Ok(()) => {
                    if accepted.is_none() {
                        let verified = crate::advanced::signing::verify(&identifier, bytes)?;
                        accepted = Some(Verified {
                            payload: verified.payload,
                            signer: IdentityId::from(verified.signer_id),
                        });
                    }
                    if !current {
                        break;
                    }
                }
                Err(issues) => {
                    if let Some((signed_at, now)) = issues.iter().find_map(|i| match i {
                        VerificationIssue::NotCurrent {
                            signed_with,
                            current,
                        } => Some((signed_with.sn, current.sn)),
                        _ => None,
                    }) {
                        return Err(Error::KeysNotCurrent {
                            signer: claimed,
                            signed_at,
                            current: now,
                        });
                    }
                    if issues
                        .iter()
                        .any(|i| matches!(i, VerificationIssue::SignatureInvalid))
                    {
                        saw_invalid_signature = true;
                    }
                    // Unknown signer / missing events here just mean this
                    // particular database has not seen the signer — try the
                    // next one.
                }
            }
        }

        if let Some(verified) = accepted {
            Ok(verified)
        } else if saw_invalid_signature {
            Err(Error::InvalidSignature { claimed })
        } else {
            Err(Error::UnknownSigner { id: claimed })
        }
    }

    /// Import another party's identity so their signatures can be verified.
    ///
    /// Accepts what the other party shared with you:
    /// - their **OOBI URL** (from [`crate::Identity::oobi_url`]) — their key
    ///   history is fetched from the witness in the URL, or
    /// - their **key history** itself (the CESR string from
    ///   [`crate::Identity::kel`]) — fully offline.
    ///
    /// Returns the imported identity's id. Importing again later picks up
    /// any key rotations they made in the meantime.
    pub async fn import_contact(&self, source: &str) -> Result<IdentityId> {
        let trimmed = source.trim();

        // A key-history (KEL) CESR stream starts with a KERI event JSON,
        // or with the CESR 2.0 genus counter before a KERI 1.0 one.
        let kel = keri_core::event_message::cesr_adapter::strip_genus_2_0(trimmed.as_bytes());
        if kel.starts_with(b"{") {
            let aid = first_event_identifier(kel)?;
            return self.ingest_contact_kel(&aid, trimmed.as_bytes());
        }

        // An OOBI URL: …/oobi/<their id>[/witness/<witness id>]
        if let Ok(url) = url::Url::parse(trimmed) {
            let segments: Vec<&str> = url.path_segments().map(|s| s.collect()).unwrap_or_default();
            if let Some(pos) = segments.iter().position(|s| *s == "oobi") {
                if let Some(cid) = segments.get(pos + 1) {
                    let id: IdentityId = cid.parse()?;
                    let mut base = url.clone();
                    base.set_path("");
                    base.set_query(None);
                    return self.import_contact_from(&id, base.as_str()).await;
                }
            }
            return Err(Error::InvalidInput {
                expected: "OOBI URL containing /oobi/<identifier>",
                cause: format!(
                    "cannot tell whose history to fetch from {trimmed}; if you only have a \
                     witness base URL, use import_contact_from(id, witness_url)"
                ),
            });
        }

        Err(Error::InvalidInput {
            expected: "an OOBI URL or a key history (CESR)",
            cause: "unrecognized contact source".into(),
        })
    }

    /// Import a contact when you know their id and a witness that serves
    /// their key history. [`Keri::import_contact`] with an OOBI URL is the
    /// more common path.
    ///
    /// A contact that moved to a new identifier (abandoned with a final
    /// rotation anchoring the new inception, see
    /// [`KeriStore::reincept`](crate::advanced::KeriStore::reincept)) is
    /// followed: the new identifier is imported from the same witness and
    /// returned, and [`Keri::successor_of`] remembers the move.
    pub async fn import_contact_from(
        &self,
        id: &IdentityId,
        witness_url: &str,
    ) -> Result<IdentityId> {
        let mut current = id.clone();
        // A chain of moves is followed; a bounded one, since two
        // identifiers could each name the other.
        for _ in 0..8 {
            let imported = self.import_one_contact(&current, witness_url).await?;
            match self.successor_in_kel(imported.as_prefix()) {
                Some(successor) => {
                    let successor = IdentityId::from(successor);
                    let _ = self.inner.store.write_meta(
                        &format!(".contacts/{imported}"),
                        "successor",
                        &successor.to_string(),
                    );
                    current = successor;
                }
                None => return Ok(imported),
            }
        }
        Err(Error::ContactImportFailed {
            id: id.to_string(),
            cause: "the contact moved too many times".into(),
        })
    }

    /// The identifier a contact moved to, if its key history ends in an
    /// abandonment that names one.
    pub fn successor_of(&self, id: &IdentityId) -> Result<Option<IdentityId>> {
        let successor = self
            .inner
            .store
            .read_meta(&format!(".contacts/{id}"), "successor")?;
        successor
            .map(|text| {
                text.trim().parse().map_err(|_| Error::ContactImportFailed {
                    id: id.to_string(),
                    cause: format!("invalid successor recorded: {text}"),
                })
            })
            .transpose()
    }

    /// The identifier a contact's abandonment names as its successor: an
    /// event seal, in the final rotation, of another identifier's inception
    /// (sn 0) whose SAID is that identifier itself.
    fn successor_in_kel(
        &self,
        aid: &keri_controller::IdentifierPrefix,
    ) -> Option<keri_controller::IdentifierPrefix> {
        use keri_core::event::{event_data::EventData, sections::seal::Seal};
        use keri_core::event_message::signed_event_message::Notice;

        let controller = self
            .inner
            .store
            .controller_for(&format!(".contacts/{aid}"))
            .ok()?;
        let (sn, said) = controller.find_state(aid).ok()?.abandonment()?;
        let last = controller
            .get_kel_with_receipts(aid)?
            .into_iter()
            .find_map(|notice| match notice {
                Notice::Event(event)
                    if event.event_message.data.get_sn() == sn
                        && event.event_message.digest().ok() == Some(said.clone()) =>
                {
                    Some(event.event_message)
                }
                _ => None,
            })?;
        let seals = match last.data.event_data {
            EventData::Rot(rot) | EventData::Drt(rot) => rot.data,
            _ => return None,
        };
        seals.into_iter().find_map(|seal| match seal {
            Seal::Event(seal) => match &seal.prefix {
                keri_controller::IdentifierPrefix::SelfAddressing(own)
                    if seal.sn == 0 && &seal.prefix != aid && own.said == seal.event_digest() =>
                {
                    Some(seal.prefix)
                }
                _ => None,
            },
            _ => None,
        })
    }

    /// Import one contact's key history from a witness.
    async fn import_one_contact(&self, id: &IdentityId, witness_url: &str) -> Result<IdentityId> {
        let location = crate::contact::discover(witness_url, &self.inner.retry).await?;

        let kel = crate::retry::with_retry(&self.inner.retry, || {
            let location = location.clone();
            async move {
                let ephemeral = crate::advanced::EphemeralIdentifier::new()?;
                Ok(ephemeral
                    .pull_kel(id.as_prefix(), 0, 100, &location)
                    .await?)
            }
        })
        .await?
        .ok_or_else(|| Error::ContactImportFailed {
            id: id.to_string(),
            cause: format!("the witness at {witness_url} does not know this identity"),
        })?;

        let imported = self.ingest_contact_kel(id.as_prefix(), kel.concat().as_bytes())?;
        // Remember where this contact's history lives so future refreshes
        // (e.g. after they rotate keys) can re-fetch it automatically.
        let _ = self
            .inner
            .store
            .write_meta(&format!(".contacts/{id}"), "source", witness_url);
        Ok(imported)
    }

    /// Re-fetch all imported contacts' key histories from their recorded
    /// witnesses, picking up any key rotations they made. Contacts imported
    /// offline (raw key history, no witness) are skipped. Failures for
    /// individual contacts are ignored — the local copy simply stays as-is.
    pub async fn refresh_contacts(&self) {
        for alias in self.contact_aliases() {
            let Ok(Some(source)) = self.inner.store.read_meta(&alias, "source") else {
                continue;
            };
            let Ok(Some(id_text)) = self.inner.store.read_meta(&alias, "id") else {
                continue;
            };
            let Ok(id) = id_text.trim().parse::<IdentityId>() else {
                continue;
            };
            let _ = self.import_contact_from(&id, source.trim()).await;
        }
    }

    /// Store a contact's key history under `.contacts/<id>`.
    fn ingest_contact_kel(
        &self,
        aid: &keri_controller::IdentifierPrefix,
        kel: &[u8],
    ) -> Result<IdentityId> {
        let alias = format!(".contacts/{aid}");
        let controller = self.inner.store.controller_for(&alias)?;
        controller
            .process_kel_stream(kel)
            .map_err(|e| Error::ContactImportFailed {
                id: aid.to_string(),
                cause: format!("invalid key history: {e}"),
            })?;
        self.inner.store.save_id(&alias, aid)?;
        Ok(IdentityId::from(aid.clone()))
    }

    /// Judge a presented credential (a [`crate::Credential::presentation`])
    /// under the default policy: credentials of an issuer that later
    /// abandoned its identity stay valid.
    ///
    /// The issuer's key history must be known to one of this store's
    /// identities or contacts ([`Keri::import_contact`]); until it holds
    /// the events anchoring the registry, the status is
    /// [`CredentialStatus::Indeterminate`]. The state is the latest one
    /// this store has been shown: a revocation is seen once it is presented,
    /// and a presentation cut short of a revocation seen before is judged
    /// revoked.
    pub fn verify_credential(&self, presentation: &[u8]) -> Result<CredentialStatus> {
        self.verify_credential_with(presentation, &teliox::registry::Policy::default())
    }

    /// Like [`Keri::verify_credential`], under `policy`.
    pub fn verify_credential_with(
        &self,
        presentation: &[u8],
        policy: &teliox::registry::Policy,
    ) -> Result<CredentialStatus> {
        let presentation = teliox::registry::Presentation::parse(presentation)
            .map_err(crate::advanced::Error::from)?;
        let mut candidates = self.identities()?;
        candidates.extend(self.contact_aliases());
        let mut status =
            CredentialStatus::Indeterminate("the issuer's key history is not known here".into());
        for alias in &candidates {
            let Ok(identifier) = self.inner.store.load(alias) else {
                continue;
            };
            status = crate::advanced::registry::verify(&identifier, &presentation, policy)?.into();
            if !matches!(status, CredentialStatus::Indeterminate(_)) {
                break;
            }
        }
        Ok(status)
    }

    /// Load a group identity this store participates in (created earlier
    /// with [`crate::Identity::new_group`] or joined via an invitation).
    pub fn group(&self, group_alias: &str) -> Result<crate::group::Group> {
        let group_id = self
            .inner
            .store
            .load_multisig_prefix(group_alias)
            .map_err(|_| Error::IdentityNotFound(group_alias.to_string()))?;
        let member_alias = self.inner.store.load_multisig_member_alias(group_alias)?;
        Ok(crate::group::Group {
            keri: self.inner.clone(),
            group_alias: group_alias.to_string(),
            member_alias,
            group_id,
        })
    }

    /// Recover the handle of a delegation that was requested earlier (e.g.
    /// before an application restart) and is still awaiting finalization.
    pub fn delegation_in_progress(
        &self,
        alias: &str,
    ) -> Result<Option<crate::requests::DelegationHandle>> {
        let Ok(delegated) = self.inner.store.load_delegated_prefix(alias) else {
            return Ok(None);
        };
        let Ok(delegator) = self.inner.store.load_delegator(alias) else {
            return Ok(None);
        };
        // Once finalized, the alias's id is the delegated prefix.
        if let Ok(identity) = self.identity(alias) {
            if identity.id().as_prefix() == &delegated {
                return Ok(None);
            }
        }
        Ok(Some(crate::requests::DelegationHandle {
            keri: self.inner.clone(),
            alias: alias.to_string(),
            delegated,
            delegator,
            requests: vec![],
        }))
    }

    pub(crate) fn from_inner(inner: Arc<KeriInner>) -> Self {
        Keri { inner }
    }

    /// The retry policy used for network operations.
    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.inner.retry
    }

    /// Low-level escape hatch: the alias-based store underneath this `Keri`.
    pub fn advanced(&self) -> &KeriStore {
        &self.inner.store
    }

    /// Aliases of imported contacts (none until `import_contact` is used).
    fn contact_aliases(&self) -> Vec<String> {
        self.inner.contact_alias_names()
    }
}

/// Read the identifier (`"i"` field) of the first event in a KEL stream.
fn first_event_identifier(kel: &[u8]) -> Result<keri_controller::IdentifierPrefix> {
    let mut events = serde_json::Deserializer::from_slice(kel).into_iter::<serde_json::Value>();
    let first = events
        .next()
        .transpose()
        .ok()
        .flatten()
        .ok_or(Error::InvalidInput {
            expected: "key history (CESR) starting with a KERI event",
            cause: "no parseable event found".into(),
        })?;
    first
        .get("i")
        .and_then(|v| v.as_str())
        .ok_or(Error::InvalidInput {
            expected: "KERI event with an identifier field",
            cause: "first event has no `i` field".into(),
        })?
        .parse()
        .map_err(|e| Error::InvalidInput {
            expected: "identifier in key history",
            cause: format!("{e:?}"),
        })
}

fn expand_home(path: &Path) -> PathBuf {
    if let Ok(stripped) = path.strip_prefix("~") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(stripped);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_keri() -> (tempfile::TempDir, Keri) {
        let dir = tempfile::Builder::new()
            .prefix("keri-facade")
            .tempdir()
            .unwrap();
        let keri = Keri::open(dir.path()).unwrap();
        (dir, keri)
    }

    #[tokio::test]
    async fn create_sign_verify_roundtrip_without_witnesses() {
        let (_dir, keri) = temp_keri();
        let alice = keri.new_identity("alice").build().await.unwrap();

        let signed = alice.sign(b"hello world").await.unwrap();
        assert_eq!(signed.signer(), alice.id());

        let verified = keri.verify(signed.as_cesr()).unwrap();
        assert_eq!(verified.payload, b"hello world");
        assert_eq!(&verified.signer, alice.id());
    }

    #[tokio::test]
    async fn identity_loads_across_reopen() {
        let dir = tempfile::Builder::new()
            .prefix("keri-reopen")
            .tempdir()
            .unwrap();
        let id = {
            let keri = Keri::open(dir.path()).unwrap();
            let alice = keri.new_identity("alice").build().await.unwrap();
            alice.id().clone()
        };

        let keri = Keri::open(dir.path()).unwrap();
        let alice = keri.identity("alice").unwrap();
        assert_eq!(alice.id(), &id);

        let signed = alice.sign(b"still me").await.unwrap();
        let verified = keri.verify(signed.as_cesr()).unwrap();
        assert_eq!(verified.payload, b"still me");
    }

    #[tokio::test]
    async fn unknown_alias_is_a_clear_error() {
        let (_dir, keri) = temp_keri();
        let err = keri.identity("nobody").unwrap_err();
        assert!(matches!(err, Error::IdentityNotFound(a) if a == "nobody"));
    }

    #[tokio::test]
    async fn duplicate_alias_is_rejected() {
        let (_dir, keri) = temp_keri();
        keri.new_identity("alice").build().await.unwrap();
        let err = keri.new_identity("alice").build().await.unwrap_err();
        assert!(matches!(err, Error::IdentityExists(a) if a == "alice"));
    }

    #[tokio::test]
    async fn verify_rejects_unknown_signer() {
        let dir_a = tempfile::Builder::new().prefix("keri-a").tempdir().unwrap();
        let dir_b = tempfile::Builder::new().prefix("keri-b").tempdir().unwrap();
        let keri_a = Keri::open(dir_a.path()).unwrap();
        let keri_b = Keri::open(dir_b.path()).unwrap();

        let alice = keri_a.new_identity("alice").build().await.unwrap();
        let signed = alice.sign(b"who am I to you?").await.unwrap();

        // Bob's store has never heard of Alice.
        let err = keri_b.verify(signed.as_cesr()).unwrap_err();
        assert!(matches!(err, Error::UnknownSigner { id } if &id == alice.id()));
    }

    #[tokio::test]
    async fn identities_lists_created_aliases() {
        let (_dir, keri) = temp_keri();
        keri.new_identity("alice").build().await.unwrap();
        keri.new_identity("bob").build().await.unwrap();
        assert_eq!(keri.identities().unwrap(), vec!["alice", "bob"]);
    }

    #[tokio::test]
    async fn rotation_keeps_old_and_new_signatures_valid() {
        let (_dir, keri) = temp_keri();
        let alice = keri.new_identity("alice").build().await.unwrap();

        let before = alice.sign(b"before rotation").await.unwrap();
        alice.rotate().await.unwrap();
        let after = alice.sign(b"after rotation").await.unwrap();

        assert_eq!(
            keri.verify(before.as_cesr()).unwrap().payload,
            b"before rotation"
        );
        assert_eq!(
            keri.verify(after.as_cesr()).unwrap().payload,
            b"after rotation"
        );
    }
}
