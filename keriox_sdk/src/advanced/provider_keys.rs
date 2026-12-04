//! Identifiers whose keys a key provider holds.
//!
//! [`ProviderKeys`] pairs a [`KeriStore`] with a [`KeyProviderFactory`]: the
//! private keys stay in the provider (a phone's keystore, a Secure Enclave,
//! a TPM, …) and the store records, per alias, which provider labels are its
//! current and next keys ([`KeyLabels`](super::alias_record::KeyLabels)).
//!
//! Besides inception here, the operations on such identifiers are split by
//! what they do:
//!
//! - [`delegation`](super::delegation): delegated inception, approval and
//!   publication;
//! - [`membership`](super::membership): changing the members of a 1-of-N
//!   group and signing as the group.
//!
//! The operations sign and save their events locally, then publish them to
//! the witnesses and collect receipts; with no witnesses the publishing step
//! is a no-op.

use std::sync::Arc;

use keri_core::event::sections::threshold::SignatureThreshold;
use keri_core::event_message::signed_event_message::{Message, Notice, Op};
use keri_core::prefix::{CesrPrimitive, IdentifierPrefix, IndexedSignature, SelfSigningPrefix};
use keri_core::state::IdentifierState;
use keri_keyprovider::{KeyProvider, KeyProviderFactory, SignatureAlgorithm};

use super::alias_record::KeyLabels;
use super::error::{Error, Result};
use super::identifier::Identifier;
use super::keyprovider_adapter::{basic_prefix_for, KeriSigner};
use super::operations;
use super::store::KeriStore;
use super::types::IdentifierConfig;

/// A store whose identifiers sign with keys a [`KeyProviderFactory`] holds.
pub struct ProviderKeys<'a> {
    pub(super) store: &'a KeriStore,
    pub(super) keys: &'a dyn KeyProviderFactory,
}

impl<'a> ProviderKeys<'a> {
    pub fn new(store: &'a KeriStore, keys: &'a dyn KeyProviderFactory) -> Self {
        Self { store, keys }
    }

    /// The signer `alias` signs with now: its current label, or the bare
    /// alias for an alias with no key labels recorded.
    pub async fn signer(&self, alias: &str) -> Result<KeriSigner> {
        let label = self
            .store
            .key_labels(alias)?
            .map(|l| l.current_label)
            .unwrap_or_else(|| alias.to_string());
        Ok(KeriSigner::from(self.open_key(&label).await?))
    }

    /// Incept `alias` with its current and next keys created in the key
    /// provider as `{alias}_v1` and `{alias}_v2`, and record those labels
    /// and its witness and watcher locations. Returns its identifier.
    pub async fn create_identifier(
        &self,
        alias: &str,
        config: IdentifierConfig,
    ) -> Result<IdentifierPrefix> {
        let algorithm = signature_algorithm(config.algorithm);
        let labels = first_labels(alias);
        let current = self.create_key(&labels.current_label, algorithm).await?;
        let next = self.create_key(&labels.next_label, algorithm).await?;
        let next_pk = next_key_prefix(algorithm, &next);
        self.store.set_witness_locations(alias, &config.witnesses)?;
        self.store.set_watcher_locations(alias, &config.watchers)?;
        let (id, _signer) = self
            .store
            .create_with_provider(alias, current, next_pk, config)
            .await?;
        self.store.save_id(alias, id.id())?;
        self.store.set_key_labels(alias, &labels)?;
        Ok(id.id().clone())
    }

    /// `alias`'s signed watcher end-role replies as a CESR stream, or `None`
    /// when it has authorised no watcher. Another controller of the same
    /// identifier — a member of its group — cannot sign one itself, and
    /// without it cannot use the identifier's watcher: hand it this one.
    pub fn export_watcher_end_role(&self, alias: &str) -> Result<Option<String>> {
        use keri_core::oobi::Role;
        let id = self.store.load(alias)?;
        let replies = id
            .inner()
            .ok_or_else(|| {
                Error::PersistenceError(
                    "exporting an end role needs the redb storage backend".into(),
                )
            })?
            .known_events
            .oobi_manager
            .get_end_role(id.id(), Role::Watcher)
            .map_err(other("read end role"))?
            .unwrap_or_default();
        let mut out = Vec::new();
        for reply in replies {
            let bytes = Message::Op(Op::Reply(reply))
                .to_cesr()
                .map_err(other("encode end role"))?;
            out.extend_from_slice(&bytes);
        }
        if out.is_empty() {
            return Ok(None);
        }
        String::from_utf8(out)
            .map(Some)
            .map_err(other("encode end role"))
    }

    pub(super) async fn create_key(
        &self,
        label: &str,
        algorithm: SignatureAlgorithm,
    ) -> Result<Arc<dyn KeyProvider>> {
        self.keys
            .create(label, algorithm)
            .await
            .map_err(|e| Error::Signing(format!("create key '{label}': {e}")))
    }

    pub(super) async fn open_key(&self, label: &str) -> Result<Arc<dyn KeyProvider>> {
        self.keys
            .open(label)
            .await
            .map_err(|e| Error::Signing(format!("open key '{label}': {e}")))
    }

    pub(super) fn require_key_labels(&self, alias: &str) -> Result<KeyLabels> {
        self.store
            .key_labels(alias)?
            .ok_or_else(|| Error::PersistenceError(format!("no key labels recorded for {alias}")))
    }
}

// ── Helpers shared by the operations on provider keys ──────────────────────

/// The labels an alias starts with: `{alias}_v1` current, `{alias}_v2` next.
pub(super) fn first_labels(alias: &str) -> KeyLabels {
    KeyLabels {
        current_label: format!("{alias}_v1"),
        next_label: format!("{alias}_v2"),
        version: 1,
        backend: None,
    }
}

/// The non-transferable prefix a next-key commitment is made to.
pub(super) fn next_key_prefix(
    algorithm: SignatureAlgorithm,
    next: &Arc<dyn KeyProvider>,
) -> keri_core::prefix::BasicPrefix {
    basic_prefix_for(
        algorithm,
        keri_core::keys::PublicKey::new(next.public_key().bytes.clone()),
        false,
    )
}

pub(super) fn other<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |e| Error::Other(format!("{what}: {e}"))
}

pub(super) fn signature_algorithm(a: keri_core::signer::SignerAlgorithm) -> SignatureAlgorithm {
    use keri_core::signer::SignerAlgorithm as S;
    match a {
        S::Ed25519 => SignatureAlgorithm::Ed25519,
        S::EcdsaSecp256k1 => SignatureAlgorithm::EcdsaSecp256k1,
        S::EcdsaSecp256r1 => SignatureAlgorithm::EcdsaSecp256r1,
    }
}

pub(super) fn witness_threshold(state: &IdentifierState) -> u64 {
    match &state.witness_config.tally {
        SignatureThreshold::Simple(n) => *n,
        _ => state.witness_config.witnesses.len() as u64,
    }
}

pub(super) fn sign(signer: &KeriSigner, bytes: &[u8]) -> Result<SelfSigningPrefix> {
    let raw = signer.sign(bytes)?;
    SelfSigningPrefix::new(signer.signing_code(), raw).map_err(other("sign"))
}

pub(super) fn signed_notice_cesr(
    event: keri_core::event_message::msg::KeriEvent<keri_core::event::KeyEvent>,
    sigs: Vec<IndexedSignature>,
) -> Result<String> {
    let signed = event.sign(sigs, None, None);
    let bytes = Message::Notice(Notice::Event(signed))
        .to_cesr()
        .map_err(other("encode event"))?;
    String::from_utf8(bytes).map_err(other("encode event"))
}

/// Notify `id`'s witnesses of what it queued and collect their receipts for
/// `about`, failing unless its state reaches `sn_expected`. A no-op without
/// witnesses.
pub(super) async fn publish_and_collect(
    id: &mut Identifier,
    signer: &KeriSigner,
    about: &IdentifierPrefix,
    sn_expected: u64,
) -> Result<u64> {
    let witnesses = id
        .find_state(about)
        .map(|s| s.witness_config.witnesses)
        .unwrap_or_default();
    if witnesses.is_empty() {
        return Ok(id.find_state(about)?.sn);
    }
    id.notify_witnesses().await?;
    for witness in &witnesses {
        operations::collect_receipts(id, signer, about, witness)
            .await
            .map_err(|e| {
                Error::Other(format!("collect receipts from {}: {e}", witness.to_str()))
            })?;
    }
    let sn = id.find_state(about)?.sn;
    if sn < sn_expected {
        return Err(Error::Other(format!(
            "the event was published but its witnesses have not receipted it \
             (sn {sn}, expected {sn_expected}); retry once they are reachable"
        )));
    }
    Ok(sn)
}
