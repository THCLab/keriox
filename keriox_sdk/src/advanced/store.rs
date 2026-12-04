//! Persistent storage for named KERI identifiers.
//!
//! [`KeriStore`] manages a store directory keyed by *alias* (a
//! human-readable name for an identifier). State is split by kind:
//!
//! - **Event databases** (KEL, TEL, OOBIs, escrows, query caches): placed by
//!   [`StorageConfig`](crate::advanced::types::StorageConfig) — redb files
//!   or fully in memory. New stores share one database
//!   (`<root>/db`); stores created by older SDK versions keep their
//!   one-database-per-alias layout, detected automatically.
//! - **Alias metadata** (identifier prefixes, registry ids, group
//!   membership, credential indexes): a store-level metadata database
//!   (`<root>/meta`). Values written by older versions as one file per
//!   field are found via fallback and migrated on first read.
//! - **Signing seeds** (software keys only): a pluggable
//!   [`SecretsStore`]; the default
//!   keeps the historical `<root>/<alias>/priv_key` / `next_priv_key`
//!   files. Identities backed by an external key provider store no seeds.
//!
//! See [`crate::advanced::operations`] for the functions that use the
//! identifiers returned by this module.
//!
//! [`SecretsStore`]: crate::advanced::secrets::SecretsStore

use keri_core::event_message::keri_version::KeriVersion;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Arc, Mutex},
};

use keri_controller::IdentifierPrefix;
use keri_core::{
    actor::prelude::SelfAddressingIdentifier,
    event::sections::seal::{EventSeal, Seal},
    prefix::SeedPrefix,
    signer::Signer,
};

use crate::advanced::{
    controller::Controller,
    error::{Error, Result},
    identifier::{Forward, Identifier},
    meta::MetaDb,
    operations::{
        abandon_group, create_identifier_with_controller, create_multisig, rotate_group,
        SigningBackend,
    },
    secrets::{FileSecretsStore, SecretsStore},
    types::{
        AbandonConfig, DelegationConfig, GroupAbandonConfig, GroupRotationConfig, IdentifierConfig,
        MultisigConfig,
    },
};

/// Seed fields are routed to the [`SecretsStore`]; everything else goes to
/// the metadata database.
const SEED_FIELDS: [&str; 2] = ["priv_key", "next_priv_key"];

/// Metadata field set while a delegated identifier's abandonment waits for
/// its delegator.
const ABANDONMENT_PENDING: &str = "abandonment_pending";

/// How a store places its event databases on the chosen backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// One event database for the whole store (new stores).
    Shared,
    /// One event database per alias (legacy stores created by older SDK
    /// versions or dkms-bin; preserved for compatibility).
    PerAlias,
}

/// Manages a directory of named KERI identifiers.
///
/// Each identifier is stored under `<root>/<alias>/` using the standard
/// disk layout. Use [`KeriStore::open`] to create or open a store, then
/// [`KeriStore::create`] to provision new identifiers and [`KeriStore::load`]
/// to restore them across sessions.
pub struct KeriStore {
    root: PathBuf,
    storage: crate::advanced::types::StorageConfig,
    layout: Layout,
    meta: MetaDb,
    secrets: Arc<dyn SecretsStore>,
    controllers: Mutex<HashMap<PathBuf, Arc<Controller>>>,
    keri_version: KeriVersion,
}

impl KeriStore {
    /// Open (or create) a store rooted at `root`.
    ///
    /// Creates the root directory if it does not exist.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the directory cannot be created.
    pub fn open(root: PathBuf) -> Result<Self> {
        Self::open_with_storage(root, crate::advanced::types::StorageConfig::default())
    }

    /// Open (or create) a store with the chosen storage backend for its
    /// event databases.
    ///
    /// With [`StorageConfig::InMemory`](crate::advanced::types::StorageConfig::InMemory)
    /// the event and metadata databases never touch disk; only signing
    /// seeds still go through the default file-backed [`SecretsStore`] —
    /// pass [`MemorySecretsStore`](crate::advanced::secrets::MemorySecretsStore)
    /// to [`KeriStore::open_with_options`] for a fully ephemeral store.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the root directory cannot be created.
    pub fn open_with_storage(
        root: PathBuf,
        storage: crate::advanced::types::StorageConfig,
    ) -> Result<Self> {
        let secrets = Arc::new(FileSecretsStore::new(root.clone()));
        Self::open_with_options(root, storage, secrets)
    }

    /// Open (or create) a store with a custom [`SecretsStore`] for signing
    /// seeds (e.g. an OS-keychain implementation, or
    /// [`MemorySecretsStore`](crate::advanced::secrets::MemorySecretsStore)
    /// for fully ephemeral stores). Irrelevant for identities whose keys
    /// live in an external key provider — those store no seeds at all.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the root directory cannot be created.
    pub fn open_with_options(
        root: PathBuf,
        storage: crate::advanced::types::StorageConfig,
        secrets: Arc<dyn SecretsStore>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&root)
            .map_err(|e| Error::PersistenceError(format!("cannot create store root: {e}")))?;
        let meta = MetaDb::open(&root, &storage)?;
        let layout = Self::detect_layout(&root, &meta)?;
        Ok(Self {
            root,
            storage,
            layout,
            meta,
            secrets,
            controllers: Mutex::new(HashMap::new()),
            keri_version: KeriVersion::default(),
        })
    }

    /// The store with its identifiers writing their messages in
    /// `keri_version`, KERI 1.0 by default. Switch to KERI 2.0 only once
    /// every witness, watcher and peer reads it.
    pub fn with_keri_version(self, keri_version: KeriVersion) -> Self {
        Self {
            keri_version,
            ..self
        }
    }

    /// The KERI version this store's identifiers write their messages in.
    pub fn keri_version(&self) -> KeriVersion {
        self.keri_version
    }

    /// The directory this store is rooted at.
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// The storage backend this store creates its event databases with.
    pub fn storage(&self) -> &crate::advanced::types::StorageConfig {
        &self.storage
    }

    /// Create a brand-new identifier, persist all state, and return the live
    /// handle together with the current signer.
    ///
    /// Generates random key pairs for the current and next keys internally,
    /// using `config.algorithm` (default: Ed25519). `config` also controls
    /// witnesses and watchers.
    ///
    /// To make a P-256 AID controlled by a mobile platform key, pass
    /// [`IdentifierConfig::p256()`]; to make a secp256k1 AID, pass
    /// [`IdentifierConfig::secp256k1()`].
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - [`Error::Signing`] if seed generation fails.
    /// - Propagates errors from [`crate::advanced::operations::create_identifier`].
    pub async fn create(
        &self,
        alias: &str,
        config: IdentifierConfig,
    ) -> Result<(Identifier, Arc<Signer>)> {
        let current_seed = crate::advanced::keys::generate_seed(config.algorithm)?;
        let next_seed = crate::advanced::keys::generate_seed(config.algorithm)?;

        self.create_with_seeds(alias, current_seed, next_seed, config)
            .await
    }

    /// Create a brand-new identifier with caller-provided seeds.
    ///
    /// Useful for deterministic key derivation (e.g. from a mnemonic). The
    /// seeds are persisted to disk and the identifier is fully incepted before
    /// returning.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - [`Error::Signing`] if the seed cannot produce a key pair.
    /// - Propagates errors from [`crate::advanced::operations::create_identifier`].
    pub async fn create_with_seeds(
        &self,
        alias: &str,
        current_seed: SeedPrefix,
        next_seed: SeedPrefix,
        config: IdentifierConfig,
    ) -> Result<(Identifier, Arc<Signer>)> {
        let db_path = self.db_path_for(alias);

        let signer = Arc::new(
            Signer::new_with_seed(&current_seed).map_err(|e| Error::Signing(e.to_string()))?,
        );

        // Commit to the transferable form: once revealed, the next key
        // controls a transferable identifier.
        let next_pk = crate::advanced::keys::derive_public_key(&next_seed, true)?;

        let controller = self.get_or_create_controller(db_path)?;
        let id =
            create_identifier_with_controller(&controller, signer.clone(), next_pk, config).await?;

        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "priv_key", &current_seed.to_str())?;
        self.write_file(alias, "next_priv_key", &next_seed.to_str())?;
        self.write_file(alias, "id", &id.id().to_str())?;

        Ok((id, signer))
    }

    /// Load an existing identifier from disk.
    ///
    /// Reconstructs the `Identifier` by opening the Redb database and reading
    /// the persisted identifier prefix. The signing key is **not** loaded here
    /// — use [`KeriStore::load_signer`] for that.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the alias directory or files are missing.
    /// - [`Error::IdentifierNotFound`] if the `id` file cannot be parsed.
    /// - [`Error::Controller`] if the database cannot be opened.
    pub fn load(&self, alias: &str) -> Result<Identifier> {
        let db_path = self.db_path_for(alias);

        let id_str = self.read_file(alias, "id")?;
        let id_prefix = IdentifierPrefix::from_str(id_str.trim()).map_err(|_| {
            Error::IdentifierNotFound(IdentifierPrefix::SelfAddressing(Default::default()))
        })?;

        let controller = self.get_or_create_controller(db_path)?;
        Ok(controller.load_identifier(id_prefix))
    }

    /// Load the current signing key for an alias.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `priv_key` file is missing or invalid.
    /// - [`Error::Signing`] if the seed cannot produce a signer.
    pub fn load_signer(&self, alias: &str) -> Result<Arc<Signer>> {
        let seed = self.load_seed(alias, "priv_key")?;
        let signer = Signer::new_with_seed(&seed).map_err(|e| Error::Signing(e.to_string()))?;
        Ok(Arc::new(signer))
    }

    /// Load the next signing key (used as the current key after rotation).
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `next_priv_key` file is missing or invalid.
    /// - [`Error::Signing`] if the seed cannot produce a signer.
    pub fn load_next_signer(&self, alias: &str) -> Result<Arc<Signer>> {
        let seed = self.load_seed(alias, "next_priv_key")?;
        let signer = Signer::new_with_seed(&seed).map_err(|e| Error::Signing(e.to_string()))?;
        Ok(Arc::new(signer))
    }

    /// Commit a rotation: promote `next_priv_key` → `priv_key`, persist a new
    /// next seed, and save the updated identifier prefix.
    ///
    /// Call this after [`crate::advanced::operations::rotate`] has succeeded.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn save_rotation(&self, alias: &str, new_next_seed: SeedPrefix) -> Result<()> {
        // Promote: next becomes current.
        let next_content = self.read_file(alias, "next_priv_key")?;
        self.write_file(alias, "priv_key", &next_content)?;

        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "next_priv_key", &new_next_seed.to_str())?;

        Ok(())
    }

    /// Rotate keys for an identifier: generate a new next key pair, perform
    /// the rotation via [`crate::advanced::operations::rotate`], and persist the updated
    /// seeds.
    ///
    /// This is a high-level convenience that wraps the full rotation lifecycle.
    /// For external key providers (Android Keystore, HSMs), use
    /// [`crate::advanced::operations::rotate`] directly with your `SigningBackend`.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - [`Error::Signing`] if key generation or signing fails.
    /// - Propagates errors from [`crate::advanced::operations::rotate`].
    pub async fn rotate(&self, alias: &str) -> Result<()> {
        self.refuse_abandoned(alias)?;
        // KERI rotation reveals the previously pre-committed next-key.
        // The event's controlling keys are the next-signer's keys (now
        // becoming current), and the signature must come from that same
        // signer (since they own the key being revealed).
        let next_seed = self.load_seed(alias, "next_priv_key")?;
        let algorithm = crate::advanced::keys::seed_algorithm(&next_seed)?;
        // The new next-key matches the curve of the key becoming current,
        // so the AID stays on a single curve across rotations (otherwise
        // a P-256 AID would silently transition to Ed25519 after the
        // rotation after next).
        let (new_next_seed, new_next_pk) =
            crate::advanced::keys::generate_keypair(algorithm, true)?;

        let mut id = self.load(alias)?;
        let signer = self.load_next_signer(alias)?;

        let config = crate::advanced::types::RotationConfig {
            new_next_pk,
            new_next_threshold: 1,
            witness_to_add: vec![],
            witness_to_remove: vec![],
            witness_threshold: None,
        };
        crate::advanced::operations::rotate(&mut id, signer, config).await?;

        self.save_rotation(alias, new_next_seed)?;
        Ok(())
    }

    /// Rotate keys with explicit witness changes and seed control.
    ///
    /// Like [`KeriStore::rotate`], but driven by a
    /// [`StoreRotationConfig`](crate::advanced::types::StoreRotationConfig): witnesses
    /// can be added/removed, thresholds adjusted, and the new next seed
    /// supplied instead of generated.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - [`Error::Signing`] if key generation or signing fails.
    /// - Propagates errors from [`crate::advanced::operations::rotate`].
    pub async fn rotate_with(
        &self,
        alias: &str,
        config: crate::advanced::types::StoreRotationConfig,
    ) -> Result<()> {
        self.refuse_abandoned(alias)?;
        let next_seed = self.load_seed(alias, "next_priv_key")?;
        let new_next_seed = match config.new_next_seed {
            Some(seed) => seed,
            None => {
                let algorithm = crate::advanced::keys::seed_algorithm(&next_seed)?;
                crate::advanced::keys::generate_seed(algorithm)?
            }
        };
        let new_next_pk = crate::advanced::keys::derive_public_key(&new_next_seed, true)?;

        let mut id = self.load(alias)?;
        let signer = self.load_next_signer(alias)?;

        let rotation = crate::advanced::types::RotationConfig {
            new_next_pk,
            new_next_threshold: config.new_next_threshold,
            witness_to_add: config.witness_to_add,
            witness_to_remove: config.witness_to_remove,
            witness_threshold: config.witness_threshold,
        };
        crate::advanced::operations::rotate(&mut id, signer, rotation).await?;

        self.save_rotation(alias, new_next_seed)?;
        Ok(())
    }

    /// Abandon a software-keyed identifier: reveal its committed next key in
    /// an event that commits to no next keys, so its key event log is final.
    /// Witnesses are notified and receipts collected before this returns.
    ///
    /// Afterwards the revealed key is the alias's only seed: it can still
    /// sign receipt queries, but nothing it signs speaks for the identifier.
    /// Destroy it with [`KeriStore::remove_alias`] once nothing more is
    /// needed from the witnesses.
    ///
    /// # Errors
    /// - [`Error::IdentifierAbandoned`] if it already is.
    /// - Propagates errors from [`crate::advanced::operations::abandon`].
    pub async fn abandon(&self, alias: &str) -> Result<Vec<Forward>> {
        self.abandon_with(alias, AbandonConfig::default()).await
    }

    /// Like [`KeriStore::abandon`], with witness changes or anchored seals.
    ///
    /// A delegated identifier's abandonment needs its delegator's approval:
    /// the first call returns the request to deliver to the delegator; once
    /// its approval has been taken in (`receive_forwards`), call it again to
    /// complete the abandonment (`config` is then ignored). Until then a
    /// call fails with [`Error::AbandonmentAwaitingApproval`].
    ///
    /// # Errors
    /// Same as [`KeriStore::abandon`].
    pub async fn abandon_with(&self, alias: &str, config: AbandonConfig) -> Result<Vec<Forward>> {
        if self.read_meta(alias, ABANDONMENT_PENDING)?.is_some() {
            self.complete_abandonment(alias).await?;
            return Ok(vec![]);
        }
        self.refuse_abandoned(alias)?;
        let signer = self.load_next_signer(alias)?;
        let (said, awaiting) = self.abandon_with_signer(alias, signer, config).await?;
        if self.load(alias)?.is_abandoned() {
            self.retire_next_seed(alias)?;
            return Ok(vec![]);
        }
        self.write_file(alias, ABANDONMENT_PENDING, &said.to_string())?;
        match awaiting {
            Some(awaiting) => {
                let id = self.load(alias)?;
                let request = crate::advanced::operations::delegation_request(
                    &id,
                    &self.load_signer(alias)?,
                    &self.load_delegator(alias)?,
                    &awaiting,
                )?;
                Ok(vec![request])
            }
            None => Err(self.awaiting_approval(alias)?),
        }
    }

    /// Moves `old_alias` to a new identifier under `new_alias`, incepted
    /// with `config` in this store's KERI version: the old identifier is
    /// then abandoned with a final rotation that anchors the new inception
    /// (an event seal of the new identifier at sn 0). Contacts that look up
    /// the old identifier follow that seal to the new one.
    ///
    /// [`KeriStore::same_witnesses`] gives a `config` with the old
    /// identifier's witnesses. Delegations, groups and credentials of the
    /// old identifier are not carried over.
    ///
    /// # Errors
    /// - Those of [`KeriStore::create`] and [`KeriStore::abandon_with`]. A
    ///   delegated old identifier's abandonment needs its delegator's
    ///   approval ([`Error::AbandonmentAwaitingApproval`]); the new
    ///   identifier exists by then.
    pub async fn reincept(
        &self,
        old_alias: &str,
        new_alias: &str,
        config: IdentifierConfig,
    ) -> Result<(Identifier, Arc<Signer>, Vec<Forward>)> {
        self.refuse_abandoned(old_alias)?;
        let (successor, signer) = self.create(new_alias, config).await?;
        let inception = match successor.id() {
            IdentifierPrefix::SelfAddressing(said) => said.said.clone(),
            other => {
                return Err(Error::Other(format!(
                    "{other} is not self-addressing, so no seal can name its inception"
                )))
            }
        };
        let seal = Seal::Event(EventSeal::new(successor.id().clone(), 0, inception));
        let forwards = self
            .abandon_with(
                old_alias,
                AbandonConfig {
                    anchors: vec![seal],
                    ..AbandonConfig::default()
                },
            )
            .await?;
        Ok((successor, signer, forwards))
    }

    /// An [`IdentifierConfig`] with the witnesses and witness threshold of
    /// `alias`, e.g. for [`KeriStore::reincept`].
    ///
    /// # Errors
    /// - [`Error::Other`] if a witness has no known location or the
    ///   threshold is not an integer.
    pub fn same_witnesses(&self, alias: &str) -> Result<IdentifierConfig> {
        let id = self.load(alias)?;
        let witness_config = id.find_state(id.id())?.witness_config;
        let witnesses = witness_config
            .witnesses
            .iter()
            .map(|witness| {
                id.get_location(&IdentifierPrefix::Basic(witness.clone()))?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        Error::Other(format!("no location known for witness {witness:?}"))
                    })
            })
            .collect::<Result<Vec<_>>>()?;
        let witness_threshold = match witness_config.tally {
            keri_core::event::sections::threshold::SignatureThreshold::Simple(t) => t,
            _ => {
                return Err(Error::Other(
                    "the witness threshold is not an integer".into(),
                ))
            }
        };
        Ok(IdentifierConfig {
            witnesses,
            witness_threshold,
            ..IdentifierConfig::default()
        })
    }

    /// Picks up a delegated identifier's abandonment once its delegator has
    /// anchored it: the delegator's approval has been delivered and taken in
    /// (`receive_forwards`), and the witness receipts are collected here.
    async fn complete_abandonment(&self, alias: &str) -> Result<()> {
        use crate::advanced::operations::collect_receipts;

        let said: SelfAddressingIdentifier = self
            .read_file(alias, ABANDONMENT_PENDING)?
            .parse()
            .map_err(|_| Error::PersistenceError("invalid pending abandonment".into()))?;
        let mut id = self.load(alias)?;
        let own = id.id().clone();
        let witnesses = id.find_state(id.id())?.witness_config.witnesses;
        // The witnesses only held the `drt` for the delegator: send it again
        // with the anchoring seal, then collect the receipts it now gets,
        // under the revealed key.
        if !id.publish_approved_delegated_event(&said).await? {
            return Err(self.awaiting_approval(alias)?);
        }
        let revealed = self.load_next_signer(alias)?;
        for witness in &witnesses {
            collect_receipts(&mut id, &revealed, &own, witness).await?;
        }
        if !self.load(alias)?.is_abandoned() {
            return Err(self.awaiting_approval(alias)?);
        }
        self.meta.remove(alias, ABANDONMENT_PENDING)?;
        self.retire_next_seed(alias)
    }

    fn awaiting_approval(&self, alias: &str) -> Result<Error> {
        Ok(Error::AbandonmentAwaitingApproval {
            id: self.load(alias)?.id().clone(),
            delegator: self.load_delegator(alias)?,
        })
    }

    /// After an abandonment the revealed next key is the current one, and
    /// there is no next key any more.
    fn retire_next_seed(&self, alias: &str) -> Result<()> {
        let next_content = self.read_file(alias, "next_priv_key")?;
        self.write_file(alias, "priv_key", &next_content)?;
        self.secrets.delete(alias, "next_priv_key")
    }

    /// An abandoned identifier has no next key left to sign anything with;
    /// say so rather than report the missing seed.
    fn refuse_abandoned(&self, alias: &str) -> Result<()> {
        let id = self.load(alias)?;
        if id.is_abandoned() {
            Err(Error::IdentifierAbandoned(id.id().clone()))
        } else {
            Ok(())
        }
    }

    /// Abandon an identifier whose committed next key is held by `signer`,
    /// e.g. an external key provider. No seeds are touched.
    ///
    /// # Errors
    /// Same as [`KeriStore::abandon`].
    pub async fn abandon_with_signer<S: SigningBackend + Clone + 'static>(
        &self,
        alias: &str,
        signer: S,
        config: AbandonConfig,
    ) -> Result<(
        SelfAddressingIdentifier,
        Option<crate::advanced::operations::AwaitingDelegator>,
    )> {
        let mut id = self.load(alias)?;
        crate::advanced::operations::abandon(&mut id, signer, config).await
    }

    /// Read the current signing seed for an alias (e.g. for identifier export).
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `priv_key` file is missing or invalid.
    pub fn current_seed(&self, alias: &str) -> Result<SeedPrefix> {
        self.load_seed(alias, "priv_key")
    }

    /// Read the next (pre-rotated) signing seed for an alias.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `next_priv_key` file is missing or invalid.
    pub fn next_seed(&self, alias: &str) -> Result<SeedPrefix> {
        self.load_seed(alias, "next_priv_key")
    }

    /// Persist both signing seeds for an alias (e.g. for identifier import).
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn save_seeds(&self, alias: &str, current: &SeedPrefix, next: &SeedPrefix) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "priv_key", &current.to_str())?;
        self.write_file(alias, "next_priv_key", &next.to_str())
    }

    /// Persist a credential this alias issued, and the blinding of its
    /// registry. The ACDC is kept with the alias's metadata, the blinding
    /// with its secrets: whoever holds it can unblind the registry's state.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn save_credential(
        &self,
        alias: &str,
        acdc: &acdc::Acdc,
        blinding: &teliox::registry::Blinding,
    ) -> Result<()> {
        let acdc_text = std::str::from_utf8(acdc.raw())
            .map_err(|_| Error::PersistenceError("a credential is kept as text".into()))?;
        self.meta
            .set(alias, &format!("credential_{}", acdc.said()), acdc_text)?;
        let salt = match blinding {
            teliox::registry::Blinding::Private(salt) => salt.to_qb64(),
            teliox::registry::Blinding::Public => String::new(),
        };
        self.secrets
            .store(alias, &format!("blinding_{}", acdc.said()), &salt)
    }

    /// A credential this alias issued and the blinding of its registry.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] when it is not kept or cannot be read.
    pub fn load_credential(
        &self,
        alias: &str,
        said: &str,
    ) -> Result<(acdc::Acdc, teliox::registry::Blinding)> {
        let missing = || Error::PersistenceError(format!("no credential {said} for {alias}"));
        let text = self
            .meta
            .get(alias, &format!("credential_{said}"))?
            .ok_or_else(missing)?;
        let acdc = acdc::Acdc::parse(text.as_bytes())
            .map_err(|e| Error::PersistenceError(format!("stored credential {said}: {e}")))?;
        let salt = self
            .secrets
            .load(alias, &format!("blinding_{said}"))?
            .ok_or_else(missing)?;
        let blinding = if salt.is_empty() {
            teliox::registry::Blinding::Public
        } else {
            teliox::registry::Blinding::Private(
                teliox::registry::Salt::from_qb64(&salt)
                    .map_err(|e| Error::PersistenceError(e.to_string()))?,
            )
        };
        Ok((acdc, blinding))
    }

    /// Persist the identifier prefix for an alias.
    ///
    /// Used when creating identifiers through the operations layer directly
    /// (bypassing [`KeriStore::create`]).
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn save_id(&self, alias: &str, id: &IdentifierPrefix) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "id", &id.to_str())
    }

    /// Create a delegated identifier (delegatee side).
    ///
    /// Generates random Ed25519 key pairs, creates a temporary identifier,
    /// sends a delegation request to the delegator via witnesses, and
    /// persists all state. The delegated identifier is **not** yet accepted
    /// — the delegator must approve it first.
    ///
    /// After approval, call [`crate::advanced::operations::complete_delegation`] with
    /// the returned `Identifier` to complete the process.
    ///
    /// Returns `(temporary_identifier, delegated_prefix, current_signer)`.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - Propagates errors from [`crate::advanced::operations::request_delegation`].
    pub async fn create_delegated(
        &self,
        alias: &str,
        config: DelegationConfig,
    ) -> Result<(Identifier, IdentifierPrefix, Arc<Signer>, Vec<Forward>)> {
        let current_seed = crate::advanced::keys::generate_seed(config.algorithm)?;
        let next_seed = crate::advanced::keys::generate_seed(config.algorithm)?;

        let db_path = self.db_path_for(alias);

        let signer = Arc::new(
            Signer::new_with_seed(&current_seed).map_err(|e| Error::Signing(e.to_string()))?,
        );

        let next_pk = crate::advanced::keys::derive_public_key(&next_seed, true)?;

        let delegator_id = config.delegator.clone();
        let controller = self.get_or_create_controller(db_path)?;
        let (temp_id, delegated_prefix, forwards) =
            crate::advanced::operations::request_delegation_with_controller(
                &controller,
                signer.clone(),
                next_pk,
                config,
            )
            .await?;

        // Persist seeds, temporary identifier, delegated prefix, and delegator.
        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "priv_key", &current_seed.to_str())?;
        self.write_file(alias, "next_priv_key", &next_seed.to_str())?;
        self.write_file(alias, "id", &temp_id.id().to_str())?;
        self.write_file(alias, "delegated_id", &delegated_prefix.to_str())?;
        self.write_file(alias, "delegator_id", &delegator_id.to_str())?;

        Ok((temp_id, delegated_prefix, signer, forwards))
    }

    /// Persist the delegator identifier for an alias.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn save_delegator(&self, alias: &str, delegator_id: &IdentifierPrefix) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "delegator_id", &delegator_id.to_str())
    }

    /// Persist the delegated identifier prefix for an alias.
    ///
    /// The counterpart of [`load_delegated_prefix`](Self::load_delegated_prefix).
    /// Callers that mint a delegated AID outside [`create_delegated`](Self::create_delegated)
    /// (e.g. the cached-controller delegation path) must record this so the
    /// alias can later be resolved to its *delegated* AID rather than the
    /// throwaway precursor `id` — without it the delegatee operates on the
    /// precursor and can't publish or serve its own delegated KEL.
    pub fn save_delegated_prefix(
        &self,
        alias: &str,
        delegated_id: &IdentifierPrefix,
    ) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "delegated_id", &delegated_id.to_str())
    }

    /// Load the delegated identifier prefix for an alias.
    ///
    /// Returns an error if this alias is not a delegated identifier.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `delegated_id` file is missing or invalid.
    pub fn load_delegated_prefix(&self, alias: &str) -> Result<IdentifierPrefix> {
        let s = self.read_file(alias, "delegated_id")?;
        IdentifierPrefix::from_str(s.trim())
            .map_err(|_| Error::PersistenceError("invalid delegated_id".into()))
    }

    /// Load the delegator identifier prefix for an alias.
    ///
    /// Returns an error if this alias is not a delegated identifier.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `delegator_id` file is missing or invalid.
    pub fn load_delegator(&self, alias: &str) -> Result<IdentifierPrefix> {
        let s = self.read_file(alias, "delegator_id")?;
        IdentifierPrefix::from_str(s.trim())
            .map_err(|_| Error::PersistenceError("invalid delegator_id".into()))
    }

    // ── Multisig group methods (preferred names) ──────────────────────────────

    /// Create a multisig group identifier and persist metadata (initiator side).
    ///
    /// The caller's individual identifier must already exist under
    /// `member_alias`. This method creates a new alias directory for the
    /// group that stores the group prefix, member list, and a back-reference
    /// to the member alias.
    ///
    /// Other participants must still co-sign via
    /// [`crate::advanced::operations::accept_multisig`], and all participants must call
    /// [`crate::advanced::operations::sync_multisig`] to finalise.
    ///
    /// Returns the group `IdentifierPrefix` and the invitations to deliver
    /// to the other members.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - Propagates errors from [`create_multisig`].
    pub async fn create_multisig_group(
        &self,
        group_alias: &str,
        member_alias: &str,
        config: MultisigConfig,
    ) -> Result<(IdentifierPrefix, Vec<Forward>)> {
        let mut id = self.load(member_alias)?;
        let signer = self.load_signer(member_alias)?;

        let members = config.members.clone();
        let (group_prefix, forwards) = create_multisig(&mut id, &signer, config).await?;

        self.persist_group_metadata(group_alias, &group_prefix, &members, member_alias)?;

        Ok((group_prefix, forwards))
    }

    /// Rotate an established multisig group identifier.
    ///
    /// Looks up the caller's signer and the group prefix from local
    /// storage by `group_alias`, calls [`crate::advanced::operations::rotate_group`],
    /// and rewrites the `participants` file with the post-rotation set on
    /// success. The caller does not have to handle signing, exchange
    /// messages, receipt queries, or KERI event types directly.
    ///
    /// **Precondition:** the caller's individual KEL for `member_alias`
    /// must already be rotated locally so that the member's *current*
    /// individual public key matches the group's prior next-key
    /// commitment for that member. The convenience flow is:
    ///
    /// ```text
    /// store.rotate(member_alias).await?;            // local rotation
    /// store.rotate_multisig_group(group_alias, config).await?;  // group rotation
    /// ```
    ///
    /// Failing to pre-rotate yields
    /// `Mechanics(EventProcessingError(SignatureVerificationError))`
    /// because the contribution is signed with a key the group has not
    /// yet committed to.
    ///
    /// When the prior signature threshold is greater than 1, this call
    /// submits the caller's signature; remaining co-signers complete the
    /// rotation by calling [`crate::advanced::operations::accept_multisig`] on the
    /// pending request, after which every member calls
    /// [`crate::advanced::operations::sync_multisig`].
    ///
    /// On partial failure the persisted member set is **not** updated, so
    /// retrying will rebuild a fresh rotation event against the
    /// already-applied local state. Callers that retry should reload the
    /// identifier from the store first.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - Propagates errors from [`crate::advanced::operations::rotate_group`].
    pub async fn rotate_multisig_group(
        &self,
        group_alias: &str,
        config: GroupRotationConfig,
    ) -> Result<Vec<Forward>> {
        let member_alias = self.load_multisig_member_alias(group_alias)?;
        let group_id = self.load_multisig_prefix(group_alias)?;

        let mut id = self.load(&member_alias)?;
        // Multisig rotation requires the caller to have already locally
        // rotated their individual KEL (so their CURRENT individual key
        // matches the group's prior next-key commitment for this member).
        // Sign with the current signer.
        let signer = self.load_signer(&member_alias)?;

        let new_members = config.new_participants.clone();
        let forwards = rotate_group(&mut id, &signer, &group_id, config).await?;

        self.persist_group_metadata(group_alias, &group_id, &new_members, &member_alias)?;
        Ok(forwards)
    }

    /// Abandon a multisig group identifier (initiator side), following
    /// [`KeriStore::rotate_multisig_group`]: the caller's member identifier
    /// must already have rotated so its current key is the one the group
    /// committed to. Other members co-sign with
    /// [`crate::advanced::operations::accept_multisig`].
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - Propagates errors from [`crate::advanced::operations::abandon_group`].
    pub async fn abandon_multisig_group(
        &self,
        group_alias: &str,
        config: GroupAbandonConfig,
    ) -> Result<Vec<Forward>> {
        let member_alias = self.load_multisig_member_alias(group_alias)?;
        let group_id = self.load_multisig_prefix(group_alias)?;
        let mut id = self.load(&member_alias)?;
        let signer = self.load_signer(&member_alias)?;
        abandon_group(&mut id, &signer, &group_id, config).await
    }

    /// Forget an alias: destroy its seeds and remove its metadata and, for
    /// a store with one database per alias, its event database.
    ///
    /// Call it after the identifier is abandoned, or when this store should
    /// no longer act for it. A store sharing one event database keeps the
    /// identifier's key event log there: it is public data, which other
    /// aliases may also rely on as a contact. Keys held by an external
    /// provider are not touched; delete them through the provider.
    ///
    /// # Errors
    /// - [`Error::Other`] if `alias` does not name an alias directory.
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn remove_alias(&self, alias: &str) -> Result<()> {
        let reserved = ["", ".", "..", "db", "meta"];
        if reserved.contains(&alias) || alias.contains(['/', '\\']) {
            return Err(Error::Other(format!("not an alias: {alias:?}")));
        }
        for field in SEED_FIELDS {
            self.secrets.delete(alias, field)?;
        }
        self.meta.remove_alias(alias)?;
        if self.layout == Layout::PerAlias {
            self.controllers
                .lock()
                .map_err(|_| Error::PersistenceError("controller cache poisoned".into()))?
                .remove(&self.db_path_for(alias));
        }
        // Legacy per-field files and, per alias, the event database.
        match std::fs::remove_dir_all(self.alias_dir(alias)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::PersistenceError(format!(
                "cannot remove alias directory: {e}"
            ))),
        }
    }

    /// Register a local alias that "views" an externally-incepted
    /// AID — the alias's `id` file is set to `identity_prefix` (so
    /// [`KeriStore::load`] returns an [`Identifier`] bound to that
    /// AID), and its `priv_key` file holds a signing seed (so
    /// [`KeriStore::load_signer`] yields a [`Signer`] for the
    /// member-slot pubkey participating in `identity_prefix`'s
    /// multi-sig key set).
    ///
    /// No icp event is generated for the alias — the AID it views
    /// already exists elsewhere (typically incepted by another
    /// device). After this call the alias's redb is initialised
    /// empty; callers usually follow up with
    /// `import_kel_tofu` (cyfron-core) to ingest the AID's KEL
    /// before reading state.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn register_group_view(
        &self,
        alias: &str,
        identity_prefix: &IdentifierPrefix,
        slot_seed: SeedPrefix,
    ) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        // Touch the db path so subsequent `KeriStore::load` opens cleanly.
        let _controller = self.get_or_create_controller(self.db_path_for(alias))?;
        self.write_file(alias, "id", &identity_prefix.to_str())?;
        self.write_file(alias, "priv_key", &slot_seed.to_str())?;
        Ok(())
    }

    /// Persist a single signing seed under `alias` without
    /// performing an inception event.
    ///
    /// `create` and `create_with_seeds` both end with a `KeyEvent::Icp`
    /// pushed onto the alias's KEL, which is the right thing when the
    /// alias represents a brand-new identifier. Multi-sig group
    /// members are different: the group AID was incepted (or
    /// rotated-into) elsewhere, and this alias just needs to hold
    /// the slot signing key that participates in the group's
    /// current key set. No KEL of its own — calls to
    /// [`KeriStore::load_signer`] will succeed because the
    /// `priv_key` file is present, but [`KeriStore::load`] will
    /// fail because there is no `id` file (which is correct: the
    /// alias does not own an AID, it backs a member slot of a
    /// group AID tracked under a different alias).
    ///
    /// Pair with [`KeriStore::save_multisig`] on the group alias to
    /// stitch the group → member-alias back-reference.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn import_member_seed(&self, alias: &str, seed: SeedPrefix) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "priv_key", &seed.to_str())
    }

    /// Persist multisig group metadata after joining (joiner side).
    ///
    /// Call this after [`crate::advanced::operations::accept_multisig`] to record the
    /// group prefix, member list, and member alias for later retrieval.
    /// Also use it on the joiner side after a co-signed rotation to
    /// refresh the persisted `participants` list.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    pub fn save_multisig(
        &self,
        group_alias: &str,
        group_id: &IdentifierPrefix,
        members: &[IdentifierPrefix],
        member_alias: &str,
    ) -> Result<()> {
        self.persist_group_metadata(group_alias, group_id, members, member_alias)
    }

    /// Load the multisig group identifier prefix for an alias.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `group_id` file is missing or invalid.
    pub fn load_multisig_prefix(&self, alias: &str) -> Result<IdentifierPrefix> {
        let s = self.read_file(alias, "group_id")?;
        IdentifierPrefix::from_str(s.trim())
            .map_err(|_| Error::PersistenceError("invalid group_id".into()))
    }

    /// Load the member list for a multisig group alias.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `participants` file is missing or invalid.
    pub fn load_multisig_members(&self, alias: &str) -> Result<Vec<IdentifierPrefix>> {
        let json = self.read_file(alias, "participants")?;
        let strs: Vec<String> = serde_json::from_str(&json)
            .map_err(|e| Error::PersistenceError(format!("invalid participants JSON: {e}")))?;
        strs.iter()
            .map(|s| {
                IdentifierPrefix::from_str(s.trim())
                    .map_err(|_| Error::PersistenceError(format!("invalid participant: {s}")))
            })
            .collect()
    }

    /// Load the member alias for a multisig group (back-reference to the
    /// individual identifier used by this participant).
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the `member_alias` file is missing.
    pub fn load_multisig_member_alias(&self, alias: &str) -> Result<String> {
        self.read_file(alias, "member_alias")
            .map(|s| s.trim().to_owned())
    }

    /// List all stored aliases in this store.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the root directory cannot be read.
    pub fn list_aliases(&self) -> Result<Vec<String>> {
        let mut aliases: Vec<String> = self
            .meta
            .aliases()?
            .into_iter()
            .filter(|a| !a.is_empty())
            .collect();
        // Legacy stores: aliases that only exist as directories.
        if let Ok(entries) = std::fs::read_dir(&self.root) {
            for entry in entries.filter_map(|e| e.ok()) {
                if entry.path().is_dir() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name != "db" && !aliases.iter().any(|a| a == name) {
                            aliases.push(name.to_owned());
                        }
                    }
                }
            }
        }
        aliases.sort();
        Ok(aliases)
    }

    // ── Key provider integration (behind `keyprovider` feature) ────────────────

    /// Create an identifier using an external key provider.
    ///
    /// Unlike [`create`](KeriStore::create), this method does **not** generate
    /// or persist any seed material on disk — the key provider handles all
    /// signing. Only the identifier prefix is persisted.
    ///
    /// This is the preferred method for mobile platforms (Android Keystore,
    /// iOS Secure Enclave) where private keys must never leave the OS-level
    /// secure enclave.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] on I/O failures.
    /// - Propagates errors from [`create_identifier`](crate::advanced::operations::create_identifier).
    #[cfg(feature = "keyprovider")]
    pub async fn create_with_provider(
        &self,
        alias: &str,
        provider: std::sync::Arc<dyn keri_keyprovider::KeyProvider>,
        next_public_key: keri_controller::BasicPrefix,
        config: IdentifierConfig,
    ) -> Result<(Identifier, crate::advanced::keyprovider_adapter::KeriSigner)> {
        let alias_dir = self.alias_dir(alias);
        std::fs::create_dir_all(&alias_dir)
            .map_err(|e| Error::PersistenceError(format!("cannot create alias dir: {e}")))?;

        // Use layout-aware path so create and load() agree on the db location.
        let db_path = self.db_path_for(alias);

        let controller = self.get_or_create_controller(db_path)?;
        let keri_signer = crate::advanced::keyprovider_adapter::KeriSigner::from(provider);
        let id = crate::advanced::operations::create_identifier_with_controller(
            &controller,
            keri_signer.clone(),
            next_public_key,
            config,
        )
        .await?;

        use keri_core::prefix::CesrPrimitive;
        self.write_file(alias, "id", &id.id().to_str())?;

        Ok((id, keri_signer))
    }

    /// Load an existing identifier and pair it with an external key provider.
    ///
    /// Use this when keys are managed by a platform keystore (Android, iOS)
    /// and the identifier was previously created with
    /// [`create_with_provider`](KeriStore::create_with_provider).
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if the alias directory or `id` file is missing.
    /// - [`Error::Controller`] if the database cannot be opened.
    #[cfg(feature = "keyprovider")]
    pub fn load_with_provider(
        &self,
        alias: &str,
        provider: std::sync::Arc<dyn keri_keyprovider::KeyProvider>,
    ) -> Result<(Identifier, crate::advanced::keyprovider_adapter::KeriSigner)> {
        let id = self.load(alias)?;
        let keri_signer = crate::advanced::keyprovider_adapter::KeriSigner::from(provider);
        Ok((id, keri_signer))
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    fn get_or_create_controller(&self, db_path: PathBuf) -> Result<Arc<Controller>> {
        let mut cache = self.controllers.lock().unwrap();
        if let Some(ctrl) = cache.get(&db_path) {
            return Ok(ctrl.clone());
        }
        let ctrl = Arc::new(Controller::new_with_storage(
            db_path.clone(),
            &self.storage,
            self.keri_version,
        )?);
        cache.insert(db_path, ctrl.clone());
        Ok(ctrl)
    }

    /// The cached [`Controller`] for `alias`'s redb (creating + caching
    /// it on first use). Callers minting a delegated AID must build the
    /// request through this controller — see
    /// [`crate::advanced::operations::build_delegation_request_with_controller`] —
    /// so the mint shares the one handle `load`/`finalize` use instead
    /// of opening a second `Database` on the same file.
    pub fn controller_for(&self, alias: &str) -> Result<Arc<Controller>> {
        self.get_or_create_controller(self.db_path_for(alias))
    }

    fn persist_group_metadata(
        &self,
        group_alias: &str,
        group_id: &IdentifierPrefix,
        members: &[IdentifierPrefix],
        member_alias: &str,
    ) -> Result<()> {
        use keri_core::prefix::CesrPrimitive;
        self.write_file(group_alias, "group_id", &group_id.to_str())?;
        self.write_file(group_alias, "member_alias", member_alias)?;

        let member_strs: Vec<String> = members.iter().map(|p| p.to_str()).collect();
        let json = serde_json::to_string(&member_strs)
            .map_err(|e| Error::PersistenceError(format!("cannot serialise members: {e}")))?;
        self.write_file(group_alias, "participants", &json)?;

        Ok(())
    }

    pub(crate) fn alias_dir(&self, alias: &str) -> PathBuf {
        self.root.join(alias)
    }

    fn write_file(&self, alias: &str, field: &str, content: &str) -> Result<()> {
        if SEED_FIELDS.contains(&field) {
            self.secrets.store(alias, field, content)
        } else {
            self.meta.set(alias, field, content)
        }
    }

    fn read_file(&self, alias: &str, field: &str) -> Result<String> {
        self.read_meta(alias, field)?
            .ok_or_else(|| Error::PersistenceError(format!("cannot read {field}: not found")))
    }

    /// Read a metadata field for an alias; `Ok(None)` when absent.
    ///
    /// Seed fields go to the [`SecretsStore`]; everything else reads the
    /// metadata database, falling back to (and migrating from) the legacy
    /// one-file-per-field layout of older stores.
    pub fn read_meta(&self, alias: &str, field: &str) -> Result<Option<String>> {
        if SEED_FIELDS.contains(&field) {
            return self.secrets.load(alias, field);
        }
        if let Some(value) = self.meta.get(alias, field)? {
            return Ok(Some(value));
        }
        // Legacy layout: one file per field under the alias directory.
        match std::fs::read_to_string(self.alias_dir(alias).join(field)) {
            Ok(content) => {
                // Migrate on read so the next lookup hits the database.
                let _ = self.meta.set(alias, field, &content);
                Ok(Some(content))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::PersistenceError(format!("cannot read {field}: {e}"))),
        }
    }

    /// Write a metadata field for an alias. Seed fields are routed to the
    /// [`SecretsStore`].
    pub fn write_meta(&self, alias: &str, field: &str, content: &str) -> Result<()> {
        self.write_file(alias, field, content)
    }

    /// Write a consistent copy of every redb database this store keeps on
    /// disk into `dest`, at the same paths relative to the store root, and
    /// return those relative paths.
    ///
    /// The databases stay open: each is read through the store's own handle
    /// inside one read transaction, so this works while identifiers are in
    /// use — including on Windows, where redb locks its files against any
    /// other reader. Every other file under the root (seeds, legacy
    /// per-field files) is a plain file the caller copies as is; a store
    /// opened on `dest` with those files added is a restore of this one.
    ///
    /// `dest` must not exist yet. Only a store on
    /// [`StorageConfig::Redb`](crate::advanced::types::StorageConfig::Redb)
    /// can be snapshotted.
    ///
    /// # Errors
    /// - [`Error::PersistenceError`] if `dest` exists, the store is not on
    ///   redb, or a database cannot be copied.
    pub fn snapshot_to(&self, dest: &Path) -> Result<Vec<PathBuf>> {
        if !matches!(self.storage, crate::advanced::types::StorageConfig::Redb) {
            return Err(Error::PersistenceError(
                "only a store on redb storage keeps its databases on disk".into(),
            ));
        }
        if dest.exists() {
            return Err(Error::PersistenceError(format!(
                "snapshot destination {} already exists",
                dest.display()
            )));
        }
        let mut written = vec![PathBuf::from("meta")];
        self.meta.snapshot_to(&dest.join("meta"))?;
        let db_dirs = match self.layout {
            Layout::Shared => vec![PathBuf::from("db")],
            Layout::PerAlias => std::fs::read_dir(&self.root)
                .map_err(|e| Error::PersistenceError(format!("cannot list store root: {e}")))?
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().join("db").is_dir())
                .map(|entry| PathBuf::from(entry.file_name()).join("db"))
                .collect(),
        };
        for db_dir in db_dirs {
            if !self.root.join(&db_dir).is_dir() {
                continue;
            }
            let controller = self.get_or_create_controller(self.root.join(&db_dir))?;
            controller.snapshot_to(&dest.join(&db_dir))?;
            written.push(db_dir.join("events_database"));
            written.push(db_dir.join("query_cache"));
        }
        Ok(written)
    }

    /// Whether the store knows an identity under this alias.
    pub fn has_alias(&self, alias: &str) -> bool {
        matches!(self.read_meta(alias, "id"), Ok(Some(_)))
    }

    /// Where an alias's event database lives under the current layout.
    fn db_path_for(&self, alias: &str) -> PathBuf {
        match self.layout {
            Layout::Shared => self.root.join("db"),
            Layout::PerAlias => self.root.join(alias).join("db"),
        }
    }

    /// New stores share one event database; stores that already have
    /// per-alias databases (created by older SDK versions or dkms-bin) keep
    /// that layout. The decision is persisted so it never flips later.
    fn detect_layout(root: &std::path::Path, meta: &MetaDb) -> Result<Layout> {
        if let Some(layout) = meta.get("", "layout")? {
            return Ok(match layout.as_str() {
                "per-alias" => Layout::PerAlias,
                _ => Layout::Shared,
            });
        }
        let has_legacy_alias_db = std::fs::read_dir(root)
            .map(|entries| {
                entries.filter_map(|e| e.ok()).any(|e| {
                    let p = e.path();
                    p.join("db").is_dir()
                        || (p.file_name().map(|n| n == ".contacts").unwrap_or(false)
                            && std::fs::read_dir(&p)
                                .map(|cs| {
                                    cs.filter_map(|c| c.ok())
                                        .any(|c| c.path().join("db").is_dir())
                                })
                                .unwrap_or(false))
                })
            })
            .unwrap_or(false);
        let layout = if has_legacy_alias_db {
            Layout::PerAlias
        } else {
            Layout::Shared
        };
        meta.set(
            "",
            "layout",
            match layout {
                Layout::PerAlias => "per-alias",
                Layout::Shared => "shared",
            },
        )?;
        Ok(layout)
    }

    fn load_seed(&self, alias: &str, field: &str) -> Result<SeedPrefix> {
        let s = self.read_file(alias, field)?;
        SeedPrefix::from_str(s.trim())
            .map_err(|e| Error::PersistenceError(format!("invalid seed in {field}: {e}")))
    }
}
