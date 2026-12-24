//! Keys and signing: a signature made by an SDK key verifies under its public key and under no
//! other, a witness entry is the one Heartwood Core's signer makes, and a key shows nothing of
//! its seed.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use heartwood_crypto::transactions::codec::TransactionId;
use heartwood_crypto::transactions::signer::{public_key_of, signing_payload};
use heartwood_primitives::address::Hrp;
use heartwood_primitives::mldsa::{self, CrossCheckPolicy, InputKind, Sampling};
use heartwood_primitives::signing::{
    AnySecretKey, ChainIdentity, SigningContext, SigningScope, offchain_message,
};
use heartwood_primitives::{AnyPublicKey, AnySignature, MlDsaSeed, SchemeId};
use iceroot_sdk_core::profile::Hrp as SdkHrp;
use iceroot_sdk_id::{Error, MlDsaKey};
use zeroize::Zeroizing;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

fn ready() {
    // Verification refuses everything until the process has passed its self-test.
    mldsa::selftest::run().unwrap();
}

fn key(byte: u8) -> MlDsaKey {
    MlDsaKey::from_seed(Zeroizing::new([byte; 32]))
}

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 4242,
            genesis_hash: [9; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn verifies(public: &AnyPublicKey, message: &[u8], signature: &AnySignature) -> bool {
    ready();
    mldsa::verify(&POLICY, InputKind::Transaction, public, message, signature)
}

#[test]
fn a_seed_makes_one_key_and_one_address() {
    let first = key(1);
    let again = key(1);
    assert_eq!(first.public_key(), again.public_key());
    assert_eq!(first.address(), again.address());
    assert_eq!(first.key_id(), again.key_id());
    assert_ne!(first.public_key(), key(2).public_key());
    assert_eq!(first.public_key().scheme(), SchemeId::MlDsa65);
    assert_ne!(
        first.key_id().0,
        first.node_id(),
        "a node id is not the key id"
    );
    // The address is the key's Bech32m text with the network's prefix.
    assert!(first.address().to_text(SdkHrp::Tice).starts_with("tice1"));
    assert!(first.address().to_text(SdkHrp::Ice).starts_with("ice1"));
}

#[test]
fn a_seed_has_exactly_32_bytes() {
    for length in [0, 31, 33, 64] {
        assert!(matches!(
            MlDsaKey::from_seed_bytes(&vec![5; length]),
            Err(Error::SeedLength { actual }) if actual == length
        ));
    }
    assert_eq!(
        MlDsaKey::from_seed_bytes(&[1; 32]).unwrap().public_key(),
        key(1).public_key()
    );
}

/// What a seed array holds after a call has wiped it. Everybody knows the key of 32 zero bytes.
#[test]
fn a_wiped_seed_makes_no_key() {
    assert!(matches!(
        MlDsaKey::from_seed_bytes(&[0; 32]),
        Err(Error::WipedSeed)
    ));
    let mut last = [0; 32];
    last[31] = 1;
    assert!(MlDsaKey::from_seed_bytes(&last).is_ok());
}

#[test]
fn a_generated_key_is_new_each_time() {
    let a = MlDsaKey::generate().unwrap();
    let b = MlDsaKey::generate().unwrap();
    assert_ne!(a.public_key(), b.public_key());
}

#[test]
fn a_message_signature_verifies_under_its_key_only() {
    let signer = key(3);
    let other = key(4);
    let message = offchain_message(&scope().chain, SigningContext::Chain, "sign in to the app");
    let signature = signer.sign(&message).unwrap();
    assert!(verifies(
        signer.public_key(),
        message.as_bytes(),
        &signature
    ));
    // A valid key that did not sign it.
    assert!(!verifies(
        other.public_key(),
        message.as_bytes(),
        &signature
    ));
    // The same text on another chain is another message.
    let elsewhere = ChainIdentity {
        chain_id: 4243,
        ..scope().chain
    };
    let moved = offchain_message(&elsewhere, SigningContext::Chain, "sign in to the app");
    assert!(!verifies(signer.public_key(), moved.as_bytes(), &signature));
}

#[test]
fn a_witness_entry_is_the_one_heartwood_makes() {
    let signer = key(5);
    let id = TransactionId([7; 32]);
    let scope = scope();
    let first = signer.sign_witness(&id, 0, true, &scope).unwrap();
    assert_eq!(first.scheme, SchemeId::MlDsa65);
    assert_eq!(first.member, 0);
    assert_eq!(first.public_key.as_ref(), Some(signer.public_key()));
    let payload = signing_payload(&id, &scope);
    assert!(verifies(
        signer.public_key(),
        payload.as_bytes(),
        &first.signature
    ));

    // A later transaction does not carry the key; member 1 is the second key.
    let second = key(6).sign_witness(&id, 1, false, &scope).unwrap();
    assert_eq!((second.member, second.public_key.is_none()), (1, true));
    assert!(verifies(
        key(6).public_key(),
        payload.as_bytes(),
        &second.signature
    ));

    // The public key Heartwood's signer reports for the secret is the key's own.
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new([5; 32])));
    assert_eq!(&public_key_of(&secret), signer.public_key());
}

#[test]
fn hedged_signatures_of_one_message_differ_and_both_verify() {
    let signer = key(8);
    let message = offchain_message(&scope().chain, SigningContext::Chain, "twice");
    let one = signer.sign(&message).unwrap();
    let two = signer.sign(&message).unwrap();
    assert_ne!(one.as_bytes(), two.as_bytes());
    assert!(verifies(signer.public_key(), message.as_bytes(), &one));
    assert!(verifies(signer.public_key(), message.as_bytes(), &two));
}

#[test]
fn nothing_prints_a_seed() {
    let seed = [0xab_u8; 32];
    let seed_hex = hex::encode(seed);
    let signer = MlDsaKey::from_seed(Zeroizing::new(seed));
    let shown = format!("{signer:?}");
    assert!(shown.starts_with("MlDsaKey"));
    assert!(
        !shown.contains(&seed_hex) && !shown.contains("abababab"),
        "{shown}"
    );

    // An account made from a seed of that value, its path, and every error text.
    let phrase = iceroot_sdk_core::Mnemonic::from_entropy(&seed).unwrap();
    let profile = iceroot_sdk_core::Profile::id_devnet(Default::default()).unwrap();
    let options = iceroot_sdk_core::AccountOptions {
        account: 0,
        index: 0,
        passphrase: "",
    };
    let account = iceroot_sdk_id::IdAccount::from_phrase(&profile, &phrase, &options).unwrap();
    let shown = format!("{account:?}");
    assert!(shown.starts_with("IdAccount") && shown.contains("m/44'/1'/0'/0'/0'"));
    let secret_like = [seed_hex.as_str(), phrase.phrase()];
    for text in secret_like {
        assert!(!shown.contains(text));
    }
    for error in [
        Error::SeedLength { actual: 31 },
        Error::WipedSeed,
        Error::Derivation,
        Error::Randomness,
        Error::Signing,
    ] {
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(&seed_hex), "{shown}");
    }
}
