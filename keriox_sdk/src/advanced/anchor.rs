//! Anchoring seals in an identifier's own KEL with keys a key provider
//! holds.
//!
//! An application records something in its identifier's KEL by anchoring a
//! seal of it (an event seal, a digest, or a typed digest naming what the
//! digest is of) with an `ixn` ([`ProviderKeys::anchor_seals`]). Only a
//! single-key identifier anchors this way: a group's `ixn` needs its
//! members to agree on it first, or two members anchoring at once would
//! write two events at the same `sn`.

use keri_core::event::sections::seal::Seal;
use keri_core::prefix::IndexedSignature;

use super::error::{Error, Result};
use super::membership::key_position;
use super::provider_keys::{other, publish_and_collect, sign, ProviderKeys};

impl ProviderKeys<'_> {
    /// Anchor `seals` in `alias`'s own KEL with an `ixn` signed by its key,
    /// publish it to its witnesses and collect their receipts. Returns the
    /// `ixn`'s `sn`.
    ///
    /// Refuses an identifier with more than one current key or next-key
    /// commitment: a group anchors through its members' agreement, never
    /// by one member alone.
    pub async fn anchor_seals(&self, alias: &str, seals: &[Seal]) -> Result<u64> {
        if seals.is_empty() {
            return Err(Error::Other("no seals to anchor".into()));
        }
        let mut id = self.store.load(alias)?;
        let own = id.id().clone();
        let state = id.find_state(&own)?;
        if state.current.public_keys.len() > 1
            || state.current.next_keys_data.next_keys_hashes().len() > 1
        {
            return Err(Error::Other(format!(
                "{alias} speaks for a group: its members anchor together"
            )));
        }
        let signer = self.signer(alias).await?;
        let index = key_position(&state.current.public_keys, &signer.basic_prefix(true))
            .ok_or_else(|| {
                Error::Other(format!(
                    "{alias} signs with a key that is not its current key"
                ))
            })?;
        let ixn = keri_core::actor::event_generator::anchor_with_seal(
            state.clone(),
            seals,
            id.keri_version(),
        )
        .map_err(other("build ixn"))?;
        let bytes = ixn.encode().map_err(other("encode ixn"))?;
        let sig = IndexedSignature::new_both_same(sign(&signer, &bytes)?, index as u16);
        id.finalize_anchor_multi(&bytes, vec![sig]).await?;
        let sn = state.sn + 1;
        publish_and_collect(&mut id, &signer, &own, sn).await?;
        Ok(sn)
    }
}
