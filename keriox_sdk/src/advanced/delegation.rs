//! Delegation between identifiers whose keys a key provider holds.
//!
//! A delegate mints a delegated identifier ([`ProviderKeys::request_delegation`])
//! and hands its delegated inception to the delegator, which anchors it
//! ([`ProviderKeys::approve_delegation`]). The delegate applies that
//! approval ([`ProviderKeys::finalize_delegation`]) and, when it has
//! witnesses, publishes its inception to them
//! ([`ProviderKeys::publish_delegation_to_witnesses`]).
//!
//! The delegator may be a single-key identifier or a group: a member of the
//! group approves by anchoring in the group's KEL at its own position.

use keri_core::actor::parse_notice_stream;
use keri_core::event::event_data::EventData;
use keri_core::event::sections::seal::{EventSeal, Seal};
use keri_core::event_message::cesr_adapter::{parse_event_type, EventType};
use keri_core::prefix::{CesrPrimitive, IdentifierPrefix, IndexedSignature};

use super::error::{Error, Result};
use super::identifier::Identifier;
use super::membership::key_position;
use super::operations;
use super::provider_keys::{
    first_labels, next_key_prefix, other, publish_and_collect, sign, signature_algorithm,
    signed_notice_cesr, ProviderKeys,
};
use super::types::DelegationConfig;
use crate::RetryPolicy;

/// A delegated inception minted by [`ProviderKeys::request_delegation`].
#[derive(Debug, Clone)]
pub struct DelegatedInception {
    /// The delegated identifier, once the delegator approves its inception.
    pub delegated_aid: IdentifierPrefix,
    /// The delegated inception (`dip`) as CESR, for the delegator.
    pub dip_cesr: String,
}

impl ProviderKeys<'_> {
    /// Mint `alias` as an identifier delegated by `config.delegator`, with
    /// its current and next keys created in the key provider as `{alias}_v1`
    /// and `{alias}_v2`. `delegator_kel` (CESR), when given, is stored
    /// through the same controller so the delegator's approval can be
    /// checked locally later, without a witness round trip.
    ///
    /// The alias runs as a throwaway precursor until the delegated inception
    /// is accepted; [`Self::finalize_delegation`] then switches it to the
    /// delegated identifier. The returned `dip_cesr` goes to the delegator,
    /// whose signed approval comes back to `finalize_delegation`.
    pub async fn request_delegation(
        &self,
        alias: &str,
        config: DelegationConfig,
        delegator_kel: Option<&str>,
    ) -> Result<DelegatedInception> {
        let algorithm = signature_algorithm(config.algorithm);
        let labels = first_labels(alias);
        let current = self.create_key(&labels.current_label, algorithm).await?;
        let next = self.create_key(&labels.next_label, algorithm).await?;
        let next_pk = next_key_prefix(algorithm, &next);

        self.store.set_witness_locations(alias, &config.witnesses)?;
        let delegator = config.delegator.clone();

        // One controller for the mint, the KEL ingest and everything later:
        // redb allows one open database per file per process.
        std::fs::create_dir_all(self.store.alias_dir(alias))
            .map_err(|e| Error::PersistenceError(format!("create {alias}'s directory: {e}")))?;
        let controller = self.store.controller_for(alias)?;
        let (precursor, delegated_aid, dip_cesr) =
            operations::build_delegation_request_with_controller(
                &controller,
                current,
                next_pk,
                config,
            )
            .await?;

        if let Some(kel) = delegator_kel.filter(|k| !k.is_empty()) {
            let notices = parse_notice_stream(kel.as_bytes())
                .map_err(|e| Error::CesrParseError(format!("delegator KEL: {e}")))?;
            for notice in &notices {
                precursor.save_notice(notice)?;
            }
        }

        self.store.save_id(alias, precursor.id())?;
        self.store.save_delegator(alias, &delegator)?;
        // Record the delegated prefix too: without it the alias resolves only
        // to the precursor and can neither publish nor serve its own
        // delegated KEL.
        self.store.save_delegated_prefix(alias, &delegated_aid)?;
        self.store.set_key_labels(alias, &labels)?;
        Ok(DelegatedInception {
            delegated_aid,
            dip_cesr,
        })
    }

    /// Apply the delegator's signed approval (`ixn`, CESR) to `alias`'s
    /// escrowed delegated inception and, once that is accepted, switch the
    /// alias to the delegated identifier. The delegator's KEL must be known
    /// locally.
    pub async fn finalize_delegation(&self, alias: &str, delegator_seal_cesr: &str) -> Result<()> {
        let id = self.store.load(alias)?;
        operations::finalize_delegation_with_seal(&id, delegator_seal_cesr).await?;
        self.promote_delegated(&id, alias)?;
        Ok(())
    }

    /// Publish `alias`'s delegated inception to its witnesses and collect
    /// their receipts, so a third party resolving the delegated identifier
    /// through a watcher finds it. Call after [`Self::finalize_delegation`].
    ///
    /// Witnesses receipt with latency, and a delegated inception is accepted
    /// only with the delegator's anchoring event receipted too: each attempt
    /// of `retry` asks for the delegator's KEL and then the delegate's, until
    /// the inception is accepted. Fails, saying so, when attempts run out.
    pub async fn publish_delegation_to_witnesses(
        &self,
        alias: &str,
        delegator: &IdentifierPrefix,
        retry: &RetryPolicy,
    ) -> Result<()> {
        let mut id = self.store.load(alias)?;
        let signer = self.signer(alias).await?;
        // Ask about the *delegated* identifier: until the switch, `id.id()`
        // is the precursor, whose receipts are not the ones the delegated
        // inception waits for.
        let delegated = self
            .store
            .load_delegated_prefix(alias)
            .unwrap_or_else(|_| id.id().clone());
        if id.get_kel(delegator).is_none() {
            return Err(Error::DelegatorKelNotAvailable(delegator.clone()));
        }
        let witnesses = id.witnesses();
        if witnesses.is_empty() {
            return Err(Error::NoWitnesses(id.id().clone()));
        }
        id.notify_witnesses().await?;

        // The delegated inception is not in the queue `notify_witnesses`
        // sends, so it is sent on its own (its digest is the delegated
        // identifier). That is possible only once the delegator's anchoring
        // event is accepted here: in a store other than the delegator's, that
        // event waits for its witness receipts first. So each attempt asks
        // about the delegator, sends the inception if it has not gone out
        // yet, and then asks about the delegated identifier.
        let mut sent = !matches!(delegated, IdentifierPrefix::SelfAddressing(_));
        let mut accepted = false;
        let mut delay = retry.initial_delay;
        for attempt in 0..retry.max_attempts.max(1) {
            if attempt > 0 {
                tokio::time::sleep(delay).await;
                delay = delay.mul_f64(retry.multiplier).min(retry.max_delay);
            }
            self.collect_from(&mut id, &signer, delegator, &witnesses)
                .await;
            if !sent {
                if let IdentifierPrefix::SelfAddressing(said) = &delegated {
                    sent = id.publish_approved_delegated_event(&said.said).await?;
                }
            }
            self.collect_from(&mut id, &signer, &delegated, &witnesses)
                .await;
            if id.find_state(&delegated).is_ok() {
                accepted = true;
                break;
            }
        }

        self.promote_delegated(&id, alias)?;
        if !accepted {
            let why = if sent {
                "the witnesses have not receipted"
            } else {
                "the delegator's approval is not accepted here yet, so nothing was sent for"
            };
            return Err(Error::DelegationError(format!(
                "{why} {alias}'s delegated inception {delegated}; retry once they answer"
            )));
        }
        Ok(())
    }

    /// Ask each witness for its receipts about `about`; a witness that does
    /// not answer is logged and skipped, as the caller retries.
    async fn collect_from(
        &self,
        id: &mut Identifier,
        signer: &super::keyprovider_adapter::KeriSigner,
        about: &IdentifierPrefix,
        witnesses: &[keri_core::prefix::BasicPrefix],
    ) {
        for witness in witnesses {
            if let Err(e) = operations::collect_receipts(id, signer, about, witness).await {
                log::debug!(
                    "publish_delegation_to_witnesses: {} about {about}: {e}",
                    witness.to_str()
                );
            }
        }
    }

    /// Approve a delegated inception: anchor `dip_cesr`'s seal in its
    /// delegator's KEL with an `ixn`, signed by `alias` at its own position
    /// in the delegator's current keys, and publish it.
    ///
    /// `alias` is the delegator itself, or a member of the delegating group
    /// whose store knows the group's KEL (the `ixn` then goes into the
    /// group's KEL, which the dip names as its delegator). Returns the
    /// signed `ixn` as CESR, for the delegate's
    /// [`Self::finalize_delegation`].
    pub async fn approve_delegation(&self, alias: &str, dip_cesr: &str) -> Result<String> {
        let dip = match parse_event_type(dip_cesr.as_bytes())
            .map_err(|e| Error::CesrParseError(format!("dip: {e}")))?
        {
            EventType::KeyEvent(ke) => ke,
            _ => return Err(Error::DelegationError("dip is not a key event".into())),
        };
        let seal = Seal::Event(EventSeal::new(
            dip.data.get_prefix(),
            dip.data.get_sn(),
            dip.digest().map_err(other("dip digest"))?,
        ));
        let delegator = match &dip.data.event_data {
            EventData::Dip(d) => d.delegator.clone(),
            _ => return Err(Error::DelegationError("not a delegated inception".into())),
        };

        let mut id = self.store.load(alias)?;
        // The delegator anchors in its own KEL; a member of a delegating
        // group anchors in the group's, as one of its members.
        let acting_as_delegator = id.id() == &delegator;
        let signer = self.signer(alias).await?;
        let state = id.find_state(&delegator)?;
        let index = key_position(&state.current.public_keys, &signer.basic_prefix(true))
            .ok_or_else(|| {
                Error::DelegationError(format!(
                    "{alias} signs with a key that is not one of {delegator}'s current keys"
                ))
            })?;

        let ixn = keri_core::actor::event_generator::anchor_with_seal(
            state.clone(),
            &[seal],
            id.keri_version(),
        )
        .map_err(other("build ixn"))?;
        let bytes = ixn.encode().map_err(other("encode ixn"))?;
        let raw_sig = sign(&signer, &bytes)?;
        let sig = IndexedSignature::new_both_same(raw_sig.clone(), index as u16);
        if acting_as_delegator {
            id.finalize_anchor_multi(&bytes, vec![sig.clone()]).await?;
        } else {
            id.finalize_group_event(&bytes, raw_sig, vec![]).await?;
        }
        publish_and_collect(&mut id, &signer, &delegator, state.sn + 1).await?;
        signed_notice_cesr(ixn, vec![sig])
    }

    /// Switch `alias` from its precursor to its delegated identifier once
    /// the delegated inception is accepted. Returns whether it now runs as
    /// the delegated identifier; every reason it does not is logged, because
    /// an alias left on its precursor signs as an identifier its delegator
    /// never approved.
    fn promote_delegated(&self, id: &Identifier, alias: &str) -> Result<bool> {
        let Ok(delegated) = self.store.load_delegated_prefix(alias) else {
            log::warn!("promote_delegated: '{alias}' is not a delegated alias, leaving it as is");
            return Ok(false);
        };
        if *id.id() == delegated {
            return Ok(true);
        }
        if let Err(e) = id.find_state(&delegated) {
            // The dip stays escrowed until the delegator's anchoring event is
            // present *and* accepted here: say which half is missing.
            let delegator_state = match self.store.load_delegator(alias) {
                Ok(delegator) => match id.find_state(&delegator) {
                    Ok(st) => format!("delegator {delegator} accepted locally at sn {}", st.sn),
                    Err(de) => format!("delegator {delegator} NOT accepted locally ({de})"),
                },
                Err(de) => format!("no delegator recorded for this alias ({de})"),
            };
            log::warn!(
                "promote_delegated: '{alias}' stays on precursor {} - its delegated inception \
                 {delegated} is not accepted locally yet ({e}); {delegator_state}",
                id.id()
            );
            return Ok(false);
        }
        self.store.save_id(alias, &delegated)?;
        log::info!("promote_delegated: '{alias}' promoted to {delegated}");
        Ok(true)
    }
}
