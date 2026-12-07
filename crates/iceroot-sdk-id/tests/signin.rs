//! Sign-in version 2 on the chain's own format: the checked path signs a well-formed message for
//! the asking page and the selected key, refuses a message that breaks a rule, and the plain
//! message path refuses sign-in text of both versions.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use heartwood_primitives::signing::offchain_message;
use iceroot_sdk_core::Error as CoreError;
use iceroot_sdk_core::error::SignInProblem;
use iceroot_sdk_core::profile::Profile;
use iceroot_sdk_core::signin::SignInExpected;
use iceroot_sdk_core::signin::v2::{self, Fields};
use iceroot_sdk_id::signin::{self, SignInRequest};
use iceroot_sdk_id::{Error, IdChain, MlDsaKey, message};

use common::{id_chain, key_of, network_json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const ORIGIN: &str = "https://validators.example";
const NONCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ISSUED: i64 = 1_790_426_096;
const NOW: i64 = ISSUED * 1000 + 1000;

fn chain() -> IdChain {
    id_chain(27668, GENESIS)
}

/// The same description with another network name and chain id.
fn other_chain() -> IdChain {
    let json = network_json(17668, GENESIS).replace("iceroot-devnet", "iceroot-testnet");
    let profile = Profile::id_devnet(Default::default()).unwrap();
    IdChain::load(&profile, &json).unwrap()
}

fn message_of(chain: &IdChain, key: &MlDsaKey, origin: &str) -> String {
    signin::build(
        chain,
        &SignInRequest {
            origin,
            public_key: key.public_key(),
            nonce: NONCE,
            issued_at: ISSUED,
            expires_at: ISSUED + 300,
        },
    )
    .unwrap()
}

fn problem_of<T: std::fmt::Debug>(result: Result<T, Error>) -> SignInProblem {
    match result {
        Err(Error::Core(CoreError::InvalidSignIn { problem })) => problem,
        other => panic!("{other:?}"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn expecting<'a>(public: &'a str, address: &'a str) -> SignInExpected<'a> {
    SignInExpected {
        origin: Some(ORIGIN),
        public_key: Some(public),
        address: Some(address),
    }
}

/// A sign-in message of version 1, the format the SDK no longer makes, as a website that still
/// asks for it would send it.
fn version_one_text() -> String {
    [
        "IceRoot Validator Portal sign-in",
        "Version: 1",
        &format!("Origin: {ORIGIN}"),
        &format!("URI: {ORIGIN}/login"),
        "Network: heartwood-devnet-v90",
        "Public key: 034151a3ec46b5670a682b0a63394f863587d1bc97483b1b6c70eb58e7f0aed192",
        "Address: dEHxjxZybRiykTqqZUgfQoMqZZ3RxVj1dt",
        &format!("Nonce: {NONCE}"),
        "Issued at: 2026-09-26T12:34:56Z",
        "Expires at: 2026-09-26T12:39:56Z",
        "Intent: Sign in to manage your validator proposal and contributions.",
        "No transaction or transfer is authorized.",
    ]
    .join("\n")
}

#[test]
fn the_message_is_the_thirteen_lines_of_version_two() {
    let (chain, key) = (chain(), key_of("vec/signin"));
    let text = message_of(&chain, &key, ORIGIN);
    let address = chain.address_text(&key.address());
    let public = hex(key.public_key().as_bytes());
    assert_eq!(public.len(), 3904);
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 13);
    assert_eq!(
        text,
        format!(
            "IceRoot Validator Portal sign-in\nVersion: 2\nOrigin: {ORIGIN}\nURI: {ORIGIN}/login\n\
             Network: iceroot-devnet\nAlgorithm: ml-dsa-65\nPublic key: {public}\n\
             Address: {address}\nNonce: {NONCE}\nIssued at: 2026-09-26T12:34:56Z\n\
             Expires at: 2026-09-26T12:39:56Z\n\
             Intent: Sign in to manage your validator proposal and contributions.\n\
             No transaction or transfer is authorized."
        )
    );
    assert!(address.starts_with("tice1"));
    // The values the other hosts' tests compare: the key is the seed `vec/signin` (the SHA-256 of
    // `heartwood vector seed/signin`), the chain `iceroot-devnet`.
    assert_eq!(
        address,
        "tice1x4wtj2svtzrx027rvg5xse8t3036xwl5y04aghkx87n3fhsa2daskdh2t5"
    );
    assert_eq!(
        sha256_hex(text.as_bytes()),
        "8a17f2c25e0c509110e5b9aa45b2fd34a84662753fc2377d666d19180969c6c4"
    );
    let expected = expecting(&public, &address);
    let challenge = signin::parse(&chain, &text, &expected, NOW).unwrap();
    assert_eq!(challenge.network, "iceroot-devnet");
    assert_eq!(challenge.nonce, NONCE);
    assert_eq!(challenge.uri, format!("{ORIGIN}/login"));
    assert_eq!(challenge.issued_at_ms, ISSUED * 1000);
    assert_eq!(challenge.expires_at_ms, (ISSUED + 300) * 1000);
}

#[test]
fn the_checked_path_signs_and_the_server_verifies() {
    let (chain, key) = (chain(), key_of("vec/signin"));
    let text = message_of(&chain, &key, ORIGIN);
    let public = hex(key.public_key().as_bytes());
    let address = chain.address_text(&key.address());
    let signed = signin::sign(&chain, &key, &text, ORIGIN, NOW).unwrap();
    assert_eq!(signed.public_key, *key.public_key());
    assert_eq!(signed.network, "iceroot-devnet");
    // The server checks the message again, with its own origin and clock, and the signature.
    let expected = expecting(&public, &address);
    let checked = signin::verify(&chain, &text, &expected, NOW + 5_000, &signed.signature).unwrap();
    assert_eq!(checked.nonce, NONCE);
    assert!(message::verify(
        &chain,
        &text,
        &signed.public_key,
        &signed.signature
    ));
    // The signature is bound to the chain: the other network does not accept it for this text.
    assert!(!message::verify(
        &other_chain(),
        &text,
        &signed.public_key,
        &signed.signature
    ));
}

#[test]
fn verifying_remembers_the_verifier_self_test_and_keeps_deciding() {
    let (chain, key) = (chain(), key_of("vec/signin"));
    let text = message_of(&chain, &key, ORIGIN);
    let signed = signin::sign(&chain, &key, &text, ORIGIN, NOW).unwrap();
    assert!(message::verify(
        &chain,
        &text,
        &signed.public_key,
        &signed.signature
    ));
    // The pass is kept for the process, so the next call does not run the vectors again, and it
    // still accepts the signature and still refuses a text that was not signed.
    assert!(heartwood_primitives::mldsa::self_test_has_passed());
    assert!(message::verify(
        &chain,
        &text,
        &signed.public_key,
        &signed.signature
    ));
    assert!(!message::verify(
        &chain,
        "another text",
        &signed.public_key,
        &signed.signature
    ));
}

#[test]
fn the_server_refuses_a_signature_of_another_valid_key() {
    let (chain, key, other) = (chain(), key_of("vec/signin"), key_of("vec/other"));
    let text = message_of(&chain, &key, ORIGIN);
    let public = hex(key.public_key().as_bytes());
    let address = chain.address_text(&key.address());
    // A valid signature of the same text by a key the message does not name.
    let scope = chain.signing_scope().unwrap();
    let foreign = other
        .sign(&offchain_message(&scope.chain, scope.context, &text))
        .unwrap();
    let expected = expecting(&public, &address);
    assert_eq!(
        problem_of(signin::verify(&chain, &text, &expected, NOW, &foreign)),
        SignInProblem::Identity
    );
}

#[test]
fn the_checked_path_refuses_a_well_formed_message_that_breaks_a_rule() {
    let (chain, key, other) = (chain(), key_of("vec/signin"), key_of("vec/other"));
    let text = message_of(&chain, &key, ORIGIN);

    // The page that asks is not the origin the message names.
    assert_eq!(
        problem_of(signin::sign(
            &chain,
            &key,
            &text,
            "https://other.example",
            NOW
        )),
        SignInProblem::Mismatch
    );
    // The time has passed (after the five minutes), or has not come (issued far ahead).
    assert_eq!(
        problem_of(signin::sign(&chain, &key, &text, ORIGIN, NOW + 400_000)),
        SignInProblem::Expired
    );
    assert_eq!(
        problem_of(signin::sign(&chain, &key, &text, ORIGIN, NOW - 60_000)),
        SignInProblem::Expired
    );
    // The message is for another network.
    let elsewhere = message_of(&other_chain(), &key, ORIGIN);
    assert_eq!(
        problem_of(signin::sign(&chain, &key, &elsewhere, ORIGIN, NOW)),
        SignInProblem::Network
    );
    // The message is for another account than the one that signs.
    assert_eq!(
        problem_of(signin::sign(&chain, &other, &text, ORIGIN, NOW)),
        SignInProblem::Mismatch
    );
    // An address that is not the named key's (well formed, another key's address).
    let wrong_address = v2::compose(&Fields {
        origin: ORIGIN,
        network: chain.name(),
        public_key: &hex(key.public_key().as_bytes()),
        address: &chain.address_text(&other.address()),
        nonce: NONCE,
        issued_at: ISSUED,
        expires_at: ISSUED + 300,
    })
    .unwrap();
    assert_eq!(
        problem_of(signin::sign(&chain, &key, &wrong_address, ORIGIN, NOW)),
        SignInProblem::Identity
    );
    // Not a sign-in message, and a version 1 message: the version 2 path signs only version 2.
    assert_eq!(
        problem_of(signin::sign(&chain, &key, "hello", ORIGIN, NOW)),
        SignInProblem::Format
    );
    let version_one = version_one_text();
    assert_eq!(
        problem_of(signin::sign(&chain, &key, &version_one, ORIGIN, NOW)),
        SignInProblem::Format
    );
}

#[test]
fn the_checked_path_reads_only_the_canonical_form_of_the_times() {
    let (chain, key) = (chain(), key_of("vec/signin"));
    let text = message_of(&chain, &key, ORIGIN);
    let (public, address) = (
        hex(key.public_key().as_bytes()),
        chain.address_text(&key.address()),
    );
    let expected = expecting(&public, &address);
    assert!(signin::parse(&chain, &text, &expected, NOW).is_ok());
    // Well-formed messages with a time that is the same instant in another form: a fraction of a
    // second, and an offset of zero.
    for (canonical, other) in [
        (
            "Issued at: 2026-09-26T12:34:56Z",
            "Issued at: 2026-09-26T12:34:56.000Z",
        ),
        (
            "Issued at: 2026-09-26T12:34:56Z",
            "Issued at: 2026-09-26T12:34:56+00:00",
        ),
        (
            "Expires at: 2026-09-26T12:39:56Z",
            "Expires at: 2026-09-26T12:39:56.000Z",
        ),
        (
            "Expires at: 2026-09-26T12:39:56Z",
            "Expires at: 2026-09-26T12:39:56+00:00",
        ),
    ] {
        assert!(text.contains(canonical));
        let variant = text.replacen(canonical, other, 1);
        assert_ne!(variant, text);
        // The reader's parser takes the text, so the plain path refuses it as sign-in text ...
        assert!(
            iceroot_sdk_core::signin::is_sign_in_text(&variant),
            "{other}"
        );
        assert!(matches!(
            message::sign(&chain, &key, variant.as_bytes()),
            Err(Error::Core(CoreError::InvalidArgument { .. }))
        ));
        // ... and the checked path does not sign or read it.
        assert_eq!(
            problem_of(signin::sign(&chain, &key, &variant, ORIGIN, NOW)),
            SignInProblem::Expired,
            "{other}"
        );
        assert_eq!(
            problem_of(signin::parse(&chain, &variant, &expected, NOW)),
            SignInProblem::Expired,
            "{other}"
        );
    }
}

#[test]
fn a_server_cannot_build_a_message_a_wallet_would_refuse() {
    let (chain, key) = (chain(), key_of("vec/signin"));
    let request = SignInRequest {
        origin: ORIGIN,
        public_key: key.public_key(),
        nonce: NONCE,
        issued_at: ISSUED,
        expires_at: ISSUED + 300,
    };
    for (bad, problem) in [
        (
            SignInRequest {
                origin: "http://validators.example",
                ..request.clone()
            },
            SignInProblem::Origin,
        ),
        (
            SignInRequest {
                nonce: "00",
                ..request.clone()
            },
            SignInProblem::Identity,
        ),
        (
            SignInRequest {
                expires_at: ISSUED + 301,
                ..request.clone()
            },
            SignInProblem::Expired,
        ),
    ] {
        assert_eq!(problem_of(signin::build(&chain, &bad)), problem);
    }
}

#[test]
fn the_plain_path_refuses_sign_in_text_of_both_versions() {
    let (chain, key) = (chain(), key_of("vec/signin"));
    let version_one = version_one_text();
    let version_two = message_of(&chain, &key, ORIGIN);
    let refused = |text: &str| {
        matches!(
            message::sign(&chain, &key, text.as_bytes()),
            Err(Error::Core(CoreError::InvalidArgument { .. }))
        )
    };
    // A message whose time lapsed long ago: plain signing has no clock, so it is sign-in text.
    let lapsed = signin::build(
        &chain,
        &SignInRequest {
            origin: ORIGIN,
            public_key: key.public_key(),
            nonce: NONCE,
            issued_at: 1_577_836_800,
            expires_at: 1_577_837_100,
        },
    )
    .unwrap();
    for text in [
        // The checked path's own message, another page's, another network's and another
        // account's, and the lapsed one.
        version_two.clone(),
        message_of(&chain, &key, "https://other.example"),
        message_of(&other_chain(), &key, ORIGIN),
        message_of(&chain, &key_of("vec/other"), ORIGIN),
        lapsed,
        version_one,
    ] {
        assert!(refused(&text), "{text}");
    }
    // Bytes that are not text, and an ownership proof's text, are refused as well.
    assert!(matches!(
        message::sign(&chain, &key, &[0xff, 0x03, 0x5a, 0x01]),
        Err(Error::Core(CoreError::InvalidArgument { .. }))
    ));
    assert!(refused("IceRoot migration ownership proof"));
    // Ordinary text is signed, and verifies under its key on this chain only.
    let signed = message::sign(&chain, &key, b"hello").unwrap();
    assert!(message::verify(
        &chain,
        "hello",
        &signed.public_key,
        &signed.signature
    ));
    assert!(!message::verify(
        &chain,
        "hello!",
        &signed.public_key,
        &signed.signature
    ));
    assert!(!message::verify(
        &other_chain(),
        "hello",
        &signed.public_key,
        &signed.signature
    ));
}
