//! Sign-in version 2 through the bindings the way a wallet and a website's server use them: the
//! message is built, checked and signed on the checked path, the plain path refuses it, and the
//! refusals carry the codes of the errors.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use iceroot_sdk::Profile;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_bindings::id::chain::IdChainHandle;
use iceroot_sdk_bindings::id::hex_encode;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::id::signin::{
    build_sign_in, parse_sign_in, verify_message, verify_sign_in,
};
use iceroot_sdk_bindings::profile;
use serde_json::{Value, json};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
const ORIGIN: &str = "https://validators.example";
const NONCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ISSUED: u64 = 1_790_426_096;
const NOW: f64 = 1_790_426_097_000.0;

fn the_profile() -> Profile {
    profile::from_json(
        &json!({
            "id": "id-devnet",
            "backend": "iceroot",
            "api": { "relays": ["http://127.0.0.1:4003/api"] },
            "chain": {},
            "keyScheme": "slip10-mldsa65",
            "coinType": 1,
        })
        .to_string(),
    )
    .unwrap()
}

fn chain_named(name: &str) -> IdChainHandle {
    let network = format!(
        r#"{{"name":"{name}","chainId":27668,"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    );
    IdChainHandle::load(&the_profile(), &network).unwrap()
}

fn chain() -> IdChainHandle {
    chain_named("iceroot-devnet")
}

fn key(label: &str) -> IdKey {
    use sha2::{Digest, Sha256};
    let mut seed = Sha256::digest(format!("sdk test key/{label}").as_bytes()).to_vec();
    IdKey::from_seed(&mut seed).unwrap()
}

fn public(key: &IdKey) -> String {
    hex_encode(&key.public_key().unwrap())
}

fn message(chain: &IdChainHandle, key: &IdKey, origin: &str) -> String {
    build_sign_in(
        chain,
        &json!({
            "origin": origin, "publicKey": public(key), "nonce": NONCE,
            "issuedAt": ISSUED, "expiresAt": ISSUED + 300,
        })
        .to_string(),
    )
    .unwrap()
}

fn expected(key: &IdKey) -> String {
    json!({
        "origin": ORIGIN, "publicKey": public(key), "address": key.address(Hrp::Tice).unwrap(),
    })
    .to_string()
}

fn reason(error: iceroot_sdk_bindings::BindingError) -> (String, Value) {
    (error.code().to_owned(), error.details().clone())
}

#[test]
fn a_wallet_signs_the_checked_message_and_the_server_verifies_it() {
    let (chain, key) = (chain(), key("signer"));
    let text = message(&chain, &key, ORIGIN);
    assert_eq!(text.lines().count(), 13);

    let fields: Value =
        serde_json::from_str(&parse_sign_in(&chain, &text, &expected(&key), NOW).unwrap()).unwrap();
    assert_eq!(fields["network"], "iceroot-devnet");
    assert_eq!(fields["nonce"], NONCE);
    assert_eq!(fields["address"], key.address(Hrp::Tice).unwrap());

    let signed: Value =
        serde_json::from_str(&key.sign_sign_in(&chain, &text, ORIGIN, NOW).unwrap()).unwrap();
    assert_eq!(signed["algorithm"], "ml-dsa-65");
    assert_eq!(signed["network"], "iceroot-devnet");
    assert_eq!(signed["publicKey"], public(&key));
    let signature = signed["signature"].as_str().unwrap();
    assert_eq!(signature.len(), 2 * 3309);

    let checked = verify_sign_in(&chain, &text, &expected(&key), NOW + 2_000.0, signature);
    assert!(checked.is_ok(), "{checked:?}");
    assert!(verify_message(
        &chain,
        text.as_bytes(),
        &public(&key),
        signature
    ));
    // On a network of another name the server refuses the message itself.
    let elsewhere = chain_named("iceroot-testnet");
    assert!(
        verify_sign_in(&elsewhere, &text, &expected(&key), NOW, signature).is_err(),
        "the message names another network there"
    );
}

#[test]
fn the_plain_path_refuses_the_message_and_signs_other_text() {
    let (chain, key) = (chain(), key("signer"));
    let text = message(&chain, &key, ORIGIN);
    for text in [
        text.clone(),
        message(&chain, &key, "https://other.example"),
        message(&chain_named("iceroot-testnet"), &key, ORIGIN),
    ] {
        let refused = key.sign_message(&chain, text.as_bytes()).unwrap_err();
        assert_eq!(refused.code(), "InvalidArgument");
    }
    let plain: Value = serde_json::from_str(&key.sign_message(&chain, b"hello").unwrap()).unwrap();
    assert!(verify_message(
        &chain,
        b"hello",
        plain["publicKey"].as_str().unwrap(),
        plain["signature"].as_str().unwrap()
    ));
    assert!(!verify_message(
        &chain,
        b"hello!",
        plain["publicKey"].as_str().unwrap(),
        plain["signature"].as_str().unwrap()
    ));
    // Bytes that are not UTF-8 text are not a message (they could be a transaction's).
    assert_eq!(
        key.sign_message(&chain, &[0xff, 0x03, 0x5a, 0x01])
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
}

#[test]
fn the_checked_path_refuses_a_well_formed_message_that_breaks_a_rule() {
    let (chain, key, other) = (chain(), key("signer"), key("another"));
    let text = message(&chain, &key, ORIGIN);
    let sign = |signer: &IdKey, text: &str, origin: &str, now: f64| {
        reason(signer.sign_sign_in(&chain, text, origin, now).unwrap_err())
    };
    let code = |(code, details): (String, Value), problem: &str| {
        assert_eq!(code, "InvalidSignIn");
        assert_eq!(details["reason"], problem, "{details}");
    };
    code(sign(&key, &text, "https://other.example", NOW), "mismatch");
    code(sign(&key, &text, ORIGIN, NOW + 400_000.0), "expired");
    code(sign(&other, &text, ORIGIN, NOW), "mismatch");
    let elsewhere = message(&chain_named("iceroot-testnet"), &key, ORIGIN);
    code(sign(&key, &elsewhere, ORIGIN, NOW), "network");
    code(sign(&key, "hello", ORIGIN, NOW), "format");
    // The same refusals on the server's side.
    let parse = |expected: String, now: f64| {
        reason(parse_sign_in(&chain, &text, &expected, now).unwrap_err())
    };
    code(parse(expected(&other), NOW), "mismatch");
    code(parse(expected(&key), NOW + 400_000.0), "expired");
}

#[test]
fn arguments_are_read_strictly() {
    let (chain, key) = (chain(), key("signer"));
    let request = |extra: Value| {
        let mut object = json!({
            "origin": ORIGIN, "publicKey": public(&key), "nonce": NONCE,
            "issuedAt": ISSUED, "expiresAt": ISSUED + 300,
        });
        object
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        object.to_string()
    };
    assert!(build_sign_in(&chain, &request(json!({}))).is_ok());
    // A member the function does not read, a short key and a time that is not whole seconds.
    assert_eq!(
        build_sign_in(&chain, &request(json!({ "network": "x" })))
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    assert_eq!(
        build_sign_in(&chain, &request(json!({ "publicKey": "abab" })))
            .unwrap_err()
            .code(),
        "InvalidPublicKey"
    );
    assert_eq!(
        build_sign_in(&chain, &request(json!({ "issuedAt": 1.5 })))
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    assert_eq!(
        parse_sign_in(&chain, "x", r#"{"network":"n"}"#, NOW)
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    // A released key signs nothing, on either path.
    let mut other = self::key("releasing");
    other.release();
    assert_eq!(
        other
            .sign_sign_in(&chain, "x", ORIGIN, NOW)
            .unwrap_err()
            .code(),
        "KeyReleased"
    );
    assert_eq!(
        other.sign_message(&chain, b"x").unwrap_err().code(),
        "KeyReleased"
    );
}
