//! End-to-end: a record versus authentication.
//!
//! A signature stays verifiable as a record after its signer rotates, but
//! it no longer authenticates the signer: whoever holds a rotated-away key
//! could otherwise keep speaking for the identity. `Keri::authenticate`
//! fetches the signer's key history again and accepts only its latest keys.

mod common;

use common::TestInfra;
use keri_sdk::Error;
use test_context::test_context;

#[test_context(TestInfra)]
#[actix_rt::test]
async fn a_rotated_away_key_no_longer_authenticates(infra: &mut TestInfra) {
    let (_alice_dir, alice_keri) = common::temp_keri();
    let (_bob_dir, bob_keri) = common::temp_keri();

    let alice = alice_keri
        .new_identity("alice")
        .witness(&infra.witness.url)
        .build()
        .await
        .unwrap();
    bob_keri
        .import_contact(&alice.oobi_url().unwrap())
        .await
        .unwrap();

    let before = alice.sign(b"signed with the first keys").await.unwrap();
    assert!(bob_keri.authenticate(before.as_cesr()).await.is_ok());

    // Alice rotates, say because her first key leaked.
    alice.rotate().await.unwrap();
    let after = alice.sign(b"signed with the new keys").await.unwrap();

    // As a record, the old signature still holds.
    assert_eq!(
        bob_keri.verify(before.as_cesr()).unwrap().payload,
        b"signed with the first keys"
    );
    // Bob's copy of her history has not seen the rotation yet, so a check
    // without a refresh still lets the old keys through.
    assert!(bob_keri.verify_current(before.as_cesr()).is_ok());

    // Authentication fetches her history first and refuses the old keys.
    let err = bob_keri.authenticate(before.as_cesr()).await.unwrap_err();
    assert!(
        matches!(&err, Error::KeysNotCurrent { signer, signed_at: 0, current: 1 } if signer == alice.id()),
        "expected KeysNotCurrent, got: {err}"
    );
    // From now on the old keys fail even without a refresh.
    assert!(matches!(
        bob_keri.verify_current(before.as_cesr()),
        Err(Error::KeysNotCurrent { .. })
    ));
    let verified = bob_keri.authenticate(after.as_cesr()).await.unwrap();
    assert_eq!(&verified.signer, alice.id());
}

#[test_context(TestInfra)]
#[actix_rt::test]
async fn a_contact_imported_offline_cannot_be_authenticated(infra: &mut TestInfra) {
    let (_alice_dir, alice_keri) = common::temp_keri();
    let (_bob_dir, bob_keri) = common::temp_keri();

    let alice = alice_keri
        .new_identity("alice")
        .witness(&infra.witness.url)
        .build()
        .await
        .unwrap();
    bob_keri
        .import_contact(&alice.kel().unwrap())
        .await
        .unwrap();
    let signed = alice.sign(b"hello").await.unwrap();

    // Without a witness to fetch from, Bob cannot know whether Alice has
    // rotated since, so authentication fails closed.
    let err = bob_keri.authenticate(signed.as_cesr()).await.unwrap_err();
    assert!(
        matches!(err, Error::ContactImportFailed { .. }),
        "expected ContactImportFailed, got: {err}"
    );
    assert!(bob_keri.verify(signed.as_cesr()).is_ok());
}

#[actix_rt::test]
async fn an_own_identity_authenticates_against_its_latest_keys() {
    let (_dir, keri) = common::temp_keri();
    let alice = keri.new_identity("alice").build().await.unwrap();

    let before = alice.sign(b"first keys").await.unwrap();
    alice.rotate().await.unwrap();
    let after = alice.sign(b"new keys").await.unwrap();

    assert!(keri.authenticate(after.as_cesr()).await.is_ok());
    assert!(matches!(
        keri.authenticate(before.as_cesr()).await,
        Err(Error::KeysNotCurrent { .. })
    ));
    assert!(keri.verify(before.as_cesr()).is_ok());
}
