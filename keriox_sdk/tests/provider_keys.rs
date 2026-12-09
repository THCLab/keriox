//! Delegation and 1-of-N group membership over `advanced::ProviderKeys`,
//! with keys in an in-memory key provider. The witnessed test runs a real
//! witness in process.

#![cfg(feature = "keyprovider")]

mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use keri_controller::{BasicPrefix, IdentifierPrefix, LocationScheme};
use keri_core::signer::Signer;
use keri_keyprovider::{
    software::SoftwareKeyProvider, KeyProvider, KeyProviderError, KeyProviderFactory,
    SignatureAlgorithm,
};
use keri_sdk::advanced::membership::{commitment_of, same_key, sign_group_rotation_for_tests};
use keri_sdk::advanced::store::KeriStore;
use keri_sdk::advanced::types::{DelegationConfig, IdentifierConfig, VerificationIssue};
use keri_sdk::advanced::ProviderKeys;
use keri_sdk::RetryPolicy;
use tempfile::TempDir;

/// Keys kept in memory, as a platform key store would keep them.
#[derive(Default)]
struct MemoryKeys(Mutex<HashMap<String, Arc<SoftwareKeyProvider>>>);

#[async_trait::async_trait]
impl KeyProviderFactory for MemoryKeys {
    async fn create(
        &self,
        label: &str,
        algorithm: SignatureAlgorithm,
    ) -> keri_keyprovider::Result<Arc<dyn KeyProvider>> {
        let key = Arc::new(SoftwareKeyProvider::generate(label, algorithm)?);
        self.0
            .lock()
            .unwrap()
            .insert(label.to_string(), key.clone());
        Ok(key)
    }

    async fn open(&self, label: &str) -> keri_keyprovider::Result<Arc<dyn KeyProvider>> {
        let key = self.0.lock().unwrap().get(label).cloned();
        key.map(|k| k as Arc<dyn KeyProvider>)
            .ok_or_else(|| KeyProviderError::NotFound(label.to_string()))
    }

    async fn list(&self) -> keri_keyprovider::Result<Vec<String>> {
        Ok(self.0.lock().unwrap().keys().cloned().collect())
    }

    async fn delete(&self, label: &str) -> keri_keyprovider::Result<()> {
        self.0.lock().unwrap().remove(label);
        Ok(())
    }
}

/// A party: its own store and keys.
struct Party {
    store: KeriStore,
    keys: MemoryKeys,
    _dir: TempDir,
}

impl Party {
    fn new(name: &str) -> Self {
        let dir = tempfile::Builder::new().prefix(name).tempdir().unwrap();
        let store = KeriStore::open(PathBuf::from(dir.path())).unwrap();
        Party {
            store,
            keys: MemoryKeys::default(),
            _dir: dir,
        }
    }

    fn provider(&self) -> ProviderKeys<'_> {
        ProviderKeys::new(&self.store, &self.keys)
    }

    fn kel(&self, via: &str, aid: &IdentifierPrefix) -> String {
        self.store
            .load(via)
            .unwrap()
            .get_kel_cesr(aid)
            .unwrap()
            .unwrap()
    }

    fn import_kel(&self, via: &str, kel: &str) {
        let id = self.store.load(via).unwrap();
        id.inner()
            .unwrap()
            .known_events
            .process_stream(kel.as_bytes())
            .unwrap();
    }

    fn keys_of(&self, via: &str, aid: &IdentifierPrefix) -> Vec<BasicPrefix> {
        self.store
            .load(via)
            .unwrap()
            .find_state(aid)
            .unwrap()
            .current
            .public_keys
    }

    fn sn_of(&self, via: &str, aid: &IdentifierPrefix) -> u64 {
        self.store.load(via).unwrap().find_state(aid).unwrap().sn
    }

    /// The key `alias`'s own KEL lists for it.
    fn own_key(&self, alias: &str) -> BasicPrefix {
        let id = self.store.load(alias).unwrap();
        id.find_state(id.id())
            .unwrap()
            .current
            .public_keys
            .remove(0)
    }
}

fn no_witnesses() -> IdentifierConfig {
    IdentifierConfig::default()
}

fn delegated_by(delegator: &IdentifierPrefix) -> DelegationConfig {
    DelegationConfig {
        delegator: delegator.clone(),
        witnesses: vec![],
        witness_threshold: 0,
        watchers: vec![],
        algorithm: keri_core::signer::SignerAlgorithm::Ed25519,
    }
}

fn fresh_key() -> BasicPrefix {
    BasicPrefix::Ed25519(Signer::new().public_key())
}

/// A party with an identifier "id" and an identifier "delegate" delegated by it.
async fn identity_with_delegate() -> (Party, IdentifierPrefix, IdentifierPrefix) {
    let creator = Party::new("creator");
    let identity = creator
        .provider()
        .create_identifier("id", no_witnesses())
        .await
        .unwrap();
    let request = creator
        .provider()
        .request_delegation(
            "delegate",
            delegated_by(&identity),
            Some(&creator.kel("id", &identity)),
        )
        .await
        .unwrap();
    let seal = creator
        .provider()
        .approve_delegation("id", &request.dip_cesr)
        .await
        .unwrap();
    creator
        .provider()
        .finalize_delegation("delegate", &seal)
        .await
        .unwrap();
    assert_eq!(
        creator.store.load("delegate").unwrap().id(),
        &request.delegated_aid,
        "the delegate alias is switched to its delegated identifier"
    );
    (creator, identity, request.delegated_aid)
}

#[tokio::test(flavor = "multi_thread")]
async fn approving_a_dip_anchors_it_and_completes_the_delegation() {
    let (creator, identity, _) = identity_with_delegate().await;
    assert_eq!(
        creator.sn_of("id", &identity),
        1,
        "the identity's KEL holds the anchoring ixn"
    );
    let labels = creator.store.key_labels("delegate").unwrap().unwrap();
    assert_eq!(
        (labels.current_label.as_str(), labels.next_label.as_str()),
        ("delegate_v1", "delegate_v2")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn migration_makes_a_one_of_two_group_signed_by_the_member_key() {
    let (creator, identity, _) = identity_with_delegate().await;
    let member = creator.own_key("delegate");
    let joiner = fresh_key();

    let returned = creator
        .provider()
        .migrate_single_to_group("id", "delegate", &joiner)
        .await
        .unwrap();
    assert!(same_key(&returned, &member));
    let current = creator.keys_of("id", &identity);
    assert_eq!(current.len(), 2);
    assert!(same_key(&current[0], &member) && same_key(&current[1], &joiner));

    // The identifier signs with the member key now, and its own keys are gone.
    let signer = creator.provider().signer("id").await.unwrap();
    assert!(same_key(&signer.basic_prefix(true), &member));
    let labels = creator.keys.list().await.unwrap();
    assert!(!labels.iter().any(|l| l == "id_v1" || l == "id_v2"));

    // Running it again changes nothing.
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &joiner)
        .await
        .unwrap();
    assert_eq!(creator.keys_of("id", &identity).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_a_member_carries_forward_commitments_this_member_cannot_reveal() {
    let (creator, identity, _) = identity_with_delegate().await;
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &fresh_key())
        .await
        .unwrap();

    // Another member's reserve: committed, never revealed here.
    let reserve = BasicPrefix::Ed25519NT(Signer::new().public_key());
    {
        let mut id = creator.store.load("id").unwrap();
        let state = id.find_state(&identity).unwrap();
        let signer = creator.provider().signer("id").await.unwrap();
        let mut commits: Vec<_> = state
            .current
            .public_keys
            .iter()
            .map(commitment_of)
            .collect();
        commits.push(commitment_of(&reserve));
        let revealed = state.current.public_keys.clone();
        sign_group_rotation_for_tests(&mut id, &signer, &state, revealed, commits)
            .await
            .unwrap();
    }

    let third = fresh_key();
    let sn = creator
        .provider()
        .add_group_member("id", &identity, &third)
        .await
        .unwrap();
    assert_eq!(
        sn, 6,
        "icp, ixn, two migration legs, the reserve, two add legs"
    );
    let current = creator.keys_of("id", &identity);
    assert_eq!(current.len(), 3);
    assert!(same_key(&current[2], &third));
    let next = creator
        .store
        .load("id")
        .unwrap()
        .find_state(&identity)
        .unwrap()
        .current
        .next_keys_data
        .next_keys_hashes();
    assert!(
        next.contains(&commitment_of(&reserve)),
        "the reserve survives the add"
    );
    assert_eq!(next.len(), 4, "three members and the reserve");

    // Adding it again is a no-op.
    assert_eq!(
        creator
            .provider()
            .add_group_member("id", &identity, &third)
            .await
            .unwrap(),
        sn
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_add_interrupted_after_leg_one_finishes_on_retry() {
    let (creator, identity, _) = identity_with_delegate().await;
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &fresh_key())
        .await
        .unwrap();

    // Leg 1 only: the third key is committed, not revealed.
    let third = fresh_key();
    {
        let mut id = creator.store.load("id").unwrap();
        let state = id.find_state(&identity).unwrap();
        let signer = creator.provider().signer("id").await.unwrap();
        let mut commits: Vec<_> = state
            .current
            .public_keys
            .iter()
            .map(commitment_of)
            .collect();
        commits.push(commitment_of(&third));
        let revealed = state.current.public_keys.clone();
        sign_group_rotation_for_tests(&mut id, &signer, &state, revealed, commits)
            .await
            .unwrap();
    }
    assert_eq!(creator.keys_of("id", &identity).len(), 2);

    creator
        .provider()
        .add_group_member("id", &identity, &third)
        .await
        .unwrap();
    let current = creator.keys_of("id", &identity);
    assert_eq!(current.len(), 3);
    assert!(same_key(&current[2], &third));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_key_is_not_rotated_on_its_own() {
    let (creator, _, _) = identity_with_delegate().await;
    creator
        .provider()
        .refuse_member_key_rotation("delegate")
        .unwrap();
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &fresh_key())
        .await
        .unwrap();

    let err = creator
        .provider()
        .refuse_member_key_rotation("delegate")
        .unwrap_err();
    assert!(err.to_string().contains("member key"), "{err}");
    let err = creator
        .provider()
        .refuse_member_key_rotation("id")
        .unwrap_err();
    assert!(err.to_string().contains("no next key"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joined_member_adds_members_and_approves_delegations_for_the_group() {
    let (creator, identity, _) = identity_with_delegate().await;
    let second = Party::new("second");
    second
        .provider()
        .create_identifier("member", no_witnesses())
        .await
        .unwrap();
    let second_key = second.own_key("member");
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &second_key)
        .await
        .unwrap();
    second.import_kel("member", &creator.kel("id", &identity));

    // The joined member adds a third key, signing as a member.
    let third_key = fresh_key();
    second
        .provider()
        .add_group_member("member", &identity, &third_key)
        .await
        .unwrap();
    assert_eq!(second.keys_of("member", &identity).len(), 3);

    // ...and approves a delegation for the group.
    let third = Party::new("third");
    let request = third
        .provider()
        .request_delegation(
            "delegate",
            delegated_by(&identity),
            Some(&second.kel("member", &identity)),
        )
        .await
        .unwrap();
    let seal = second
        .provider()
        .approve_delegation("member", &request.dip_cesr)
        .await
        .unwrap();
    third
        .provider()
        .finalize_delegation("delegate", &seal)
        .await
        .unwrap();
    assert_eq!(
        third.store.load("delegate").unwrap().id(),
        &request.delegated_aid
    );

    // The creator accepts the member's events: they verify against the KEL.
    creator.import_kel("id", &second.kel("member", &identity));
    assert_eq!(creator.keys_of("id", &identity).len(), 3);
    assert_eq!(creator.sn_of("id", &identity), 6);
}

/// A witness serving on an actix system of its own, so the test can run on
/// the multi-threaded runtime key-provider signing needs. It lives until
/// the test process ends.
fn witness_on_its_own_thread() -> String {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        actix_rt::System::new().block_on(async move {
            let witness = common::spawn_witness();
            tx.send(witness.url.clone()).unwrap();
            std::future::pending::<()>().await;
            drop(witness);
        })
    });
    rx.recv().unwrap()
}

async fn location_of(url: &str) -> LocationScheme {
    let introduce = url::Url::parse(url).unwrap().join("introduce").unwrap();
    reqwest::get(introduce).await.unwrap().json().await.unwrap()
}

/// With a witness, the delegated inception is accepted only once the
/// witness has receipted both the delegator's anchoring event and the
/// inception: finalising leaves the delegate on its precursor, and
/// publishing to the witness switches it to the delegated identifier.
#[tokio::test(flavor = "multi_thread")]
async fn a_witnessed_delegation_is_accepted_once_published() {
    let location = location_of(&witness_on_its_own_thread()).await;
    let witnessed = || IdentifierConfig {
        witnesses: vec![location.clone()],
        witness_threshold: 1,
        ..IdentifierConfig::default()
    };

    let creator = Party::new("witnessed");
    let identity = creator
        .provider()
        .create_identifier("id", witnessed())
        .await
        .unwrap();
    assert_eq!(
        creator.store.witness_locations("id").unwrap(),
        vec![location.clone()]
    );

    let config = DelegationConfig {
        witnesses: vec![location.clone()],
        witness_threshold: 1,
        ..delegated_by(&identity)
    };
    let request = creator
        .provider()
        .request_delegation("delegate", config, Some(&creator.kel("id", &identity)))
        .await
        .unwrap();
    let seal = creator
        .provider()
        .approve_delegation("id", &request.dip_cesr)
        .await
        .unwrap();
    creator
        .provider()
        .finalize_delegation("delegate", &seal)
        .await
        .unwrap();
    assert_ne!(
        creator.store.load("delegate").unwrap().id(),
        &request.delegated_aid,
        "unreceipted, the inception is not accepted yet"
    );

    let retry = RetryPolicy {
        max_attempts: 10,
        initial_delay: std::time::Duration::from_millis(200),
        max_delay: std::time::Duration::from_millis(200),
        multiplier: 1.0,
    };
    creator
        .provider()
        .publish_delegation_to_witnesses("delegate", &identity, &retry)
        .await
        .unwrap();
    assert_eq!(
        creator.store.load("delegate").unwrap().id(),
        &request.delegated_aid
    );

    // Both migration legs go through the witness: leg 2 is built on the
    // state leg 1 makes, which holds only once the witness receipted it.
    let joiner = fresh_key();
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &joiner)
        .await
        .unwrap();
    let current = creator.keys_of("id", &identity);
    assert_eq!(current.len(), 2);
    assert!(same_key(&current[1], &joiner));
    assert_eq!(
        creator.sn_of("id", &identity),
        3,
        "icp, ixn and both legs accepted"
    );
}

/// A member drops another by revealing only the keys that stay; the
/// member that stays then speaks for the group, and the group's KEL
/// verifies that.
#[tokio::test(flavor = "multi_thread")]
async fn a_partial_reveal_removes_a_member_and_the_rest_sign_as_the_group() {
    let (creator, identity, _) = identity_with_delegate().await;
    let member = creator.own_key("delegate");
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &fresh_key())
        .await
        .unwrap();
    assert_eq!(creator.keys_of("id", &identity).len(), 2);
    let before = creator
        .provider()
        .sign_as_group("delegate", &identity, r#"{"hello":"two members"}"#)
        .await
        .unwrap();

    let sn = creator
        .provider()
        .rotate_reveal_group_members("id", &identity, vec![member.clone()], vec![member.clone()])
        .await
        .unwrap();
    assert_eq!(sn, 4);
    let current = creator.keys_of("id", &identity);
    assert_eq!(current.len(), 1);
    assert!(same_key(&current[0], &member));

    let signed = creator
        .provider()
        .sign_as_group("delegate", &identity, r#"{"hello":"group"}"#)
        .await
        .unwrap();
    assert!(signed.starts_with(r#"{"hello":"group"}"#));
    let id = creator.store.load("id").unwrap();
    id.verify_from_cesr(signed.as_bytes()).unwrap();
    id.verify_from_cesr_current(signed.as_bytes()).unwrap();

    // What the group signed under its two-member keys stays a record, but
    // no longer speaks for the group: its keys are now the remaining one's.
    id.verify_from_cesr(before.as_bytes()).unwrap();
    let issues = id
        .verify_from_cesr_current_detailed(before.as_bytes())
        .unwrap_err();
    assert!(
        matches!(issues.as_slice(), [VerificationIssue::NotCurrent { signed_with, current }]
            if signed_with.sn == 3 && current.sn == 4),
        "{issues:?}"
    );

    let err = creator
        .provider()
        .rotate_reveal_group_members("id", &identity, vec![], vec![member])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at least one key"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_without_a_watcher_has_no_end_role_to_hand_on() {
    let (creator, _, _) = identity_with_delegate().await;
    assert_eq!(
        creator.provider().export_watcher_end_role("id").unwrap(),
        None
    );
}

/// A delegate in a store of its own learns the delegator's approval from
/// the witness only after it receipted it; the delegated inception goes out
/// once that approval is accepted here, and is then accepted itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_witnessed_delegation_across_stores_is_accepted_once_published() {
    let location = location_of(&witness_on_its_own_thread()).await;
    let delegator = Party::new("delegator");
    let identity = delegator
        .provider()
        .create_identifier(
            "id",
            IdentifierConfig {
                witnesses: vec![location.clone()],
                witness_threshold: 1,
                ..IdentifierConfig::default()
            },
        )
        .await
        .unwrap();

    let delegate = Party::new("delegate");
    let config = DelegationConfig {
        witnesses: vec![location.clone()],
        witness_threshold: 1,
        ..delegated_by(&identity)
    };
    let request = delegate
        .provider()
        .request_delegation("delegate", config, Some(&delegator.kel("id", &identity)))
        .await
        .unwrap();
    let seal = delegator
        .provider()
        .approve_delegation("id", &request.dip_cesr)
        .await
        .unwrap();
    delegate
        .provider()
        .finalize_delegation("delegate", &seal)
        .await
        .unwrap();
    let retry = RetryPolicy {
        max_attempts: 10,
        initial_delay: std::time::Duration::from_millis(200),
        max_delay: std::time::Duration::from_millis(200),
        multiplier: 1.0,
    };
    delegate
        .provider()
        .publish_delegation_to_witnesses("delegate", &identity, &retry)
        .await
        .unwrap();
    assert_eq!(
        delegate.store.load("delegate").unwrap().id(),
        &request.delegated_aid
    );
}

fn typed_seal(said: &str) -> keri_core::event::sections::seal::Seal {
    serde_json::from_str(&format!(r#"{{"t":"example/record/v1","d":"{said}"}}"#)).unwrap()
}

const RECORD_SAID: &str = "EGYIKV2eG6hOeF5GTK4r3SVjjcTI1xvH5pXYbAgEv7RD";

#[tokio::test(flavor = "multi_thread")]
async fn anchoring_seals_lands_them_at_the_sn_returned() {
    let party = Party::new("anchor");
    let id = party
        .provider()
        .create_identifier("id", no_witnesses())
        .await
        .unwrap();
    let sn = party
        .provider()
        .anchor_seals("id", &[typed_seal(RECORD_SAID)])
        .await
        .unwrap();
    assert_eq!(sn, 1);
    assert_eq!(party.sn_of("id", &id), 1);
    let kel = party.kel("id", &id);
    assert!(
        kel.contains(&format!(r#""t":"example/record/v1","d":"{RECORD_SAID}""#)),
        "the ixn carries the seal: {kel}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_kel_is_never_anchored_by_one_member_alone() {
    let (creator, identity, _) = identity_with_delegate().await;
    creator
        .provider()
        .migrate_single_to_group("id", "delegate", &fresh_key())
        .await
        .unwrap();
    let before = creator.sn_of("id", &identity);
    assert!(creator
        .provider()
        .anchor_seals("id", &[typed_seal(RECORD_SAID)])
        .await
        .is_err());
    assert_eq!(creator.sn_of("id", &identity), before, "nothing anchored");
}
