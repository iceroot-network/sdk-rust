//! The chain's own formats through the session: sign-in version 2 on the checked path, the plain
//! path's refusal of sign-in text, and the refusals of well-formed messages that break a rule.

use crate::Session;
use serde_json::{Value, json};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
const ORIGIN: &str = "https://validators.example";
const NONCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ISSUED: u64 = 1_790_426_096;
const NOW: u64 = 1_790_426_097_000;

fn call(session: &mut Session, request: Value) -> Value {
    serde_json::from_str(&session.call(request.to_string().as_bytes())).unwrap()
}

/// The profile as the Go host writes it: its chain identity has the network byte 0.
fn profile() -> Value {
    json!({"id":"id-devnet","backend":"iceroot","api":{"relays":[]},"chain":{"networkByte":0},"keyScheme":"slip10-mldsa65","coinType":1})
}

fn network(name: &str) -> Value {
    json!({"name":name,"chainId":27668,"hrp":"tice","genesisHash":GENESIS,"epoch":"2026-01-01T00:00:00Z","token":{"symbol":"ROOT","decimals":18},"slip44":1})
}

fn chain(session: &mut Session, name: &str) -> u64 {
    let answer = call(
        session,
        json!({"op":"idChainLoad","profile":profile(),"network":network(name)}),
    );
    assert_eq!(answer["result"]["summary"]["name"], name, "{answer}");
    answer["result"]["handle"].as_u64().unwrap()
}

/// The key of a seed of 32 equal bytes, one byte per label.
fn key(session: &mut Session, label: &str) -> Value {
    let byte = label.bytes().fold(0u8, |sum, byte| sum.wrapping_add(byte));
    let seed = hex::encode([byte; 32]);
    let answer = call(session, json!({"op":"idKeySeed","seed":seed,"hrp":"tice"}));
    answer["result"].clone()
}

fn message(session: &mut Session, chain: u64, key: &Value, origin: &str) -> String {
    let answer = call(
        session,
        json!({"op":"idSignInBuild","chain":chain,"request":{
            "origin":origin,"publicKey":key["publicKey"],"nonce":NONCE,
            "issuedAt":ISSUED,"expiresAt":ISSUED + 300}}),
    );
    answer["result"].as_str().unwrap().to_owned()
}

fn expected(key: &Value) -> Value {
    json!({"origin":ORIGIN,"publicKey":key["publicKey"],"address":key["address"]})
}

#[test]
fn the_checked_path_signs_and_the_server_verifies() {
    let mut session = Session::default();
    let chain = chain(&mut session, "iceroot-devnet");
    let signer = key(&mut session, "signer");
    let text = message(&mut session, chain, &signer, ORIGIN);
    assert_eq!(text.lines().count(), 13);

    let parsed = call(
        &mut session,
        json!({"op":"idSignInParse","chain":chain,"message":text,"expected":expected(&signer),"now":NOW}),
    );
    assert_eq!(parsed["result"]["network"], "iceroot-devnet", "{parsed}");
    assert_eq!(parsed["result"]["nonce"], NONCE);

    let signed = call(
        &mut session,
        json!({"op":"idSignInSign","key":signer["handle"],"chain":chain,"message":text,"origin":ORIGIN,"now":NOW}),
    );
    assert_eq!(signed["result"]["algorithm"], "ml-dsa-65", "{signed}");
    assert_eq!(signed["result"]["publicKey"], signer["publicKey"]);
    let signature = signed["result"]["signature"].clone();
    let verified = call(
        &mut session,
        json!({"op":"idSignInVerify","chain":chain,"message":text,"expected":expected(&signer),"now":NOW + 2000,"signature":signature}),
    );
    assert_eq!(
        verified["result"]["address"], signer["address"],
        "{verified}"
    );
    let plain = call(
        &mut session,
        json!({"op":"idVerifyMessage","chain":chain,"message":hex::encode(&text),"publicKey":signer["publicKey"],"signature":signature}),
    );
    assert_eq!(plain["result"], true);

    // A valid signature by another key is not this message's.
    let other = key(&mut session, "another");
    let theirs = message(&mut session, chain, &other, ORIGIN);
    let by_other = call(
        &mut session,
        json!({"op":"idSignInSign","key":other["handle"],"chain":chain,"message":theirs,"origin":ORIGIN,"now":NOW}),
    );
    let refused = call(
        &mut session,
        json!({"op":"idSignInVerify","chain":chain,"message":text,"expected":expected(&signer),"now":NOW,"signature":by_other["result"]["signature"]}),
    );
    assert_eq!(refused["error"]["code"], "InvalidSignIn", "{refused}");
    assert_eq!(refused["error"]["details"]["reason"], "identity");
}

#[test]
fn the_checked_path_refuses_a_well_formed_message_that_breaks_a_rule() {
    let mut session = Session::default();
    let chain = chain(&mut session, "iceroot-devnet");
    let elsewhere = self::chain(&mut session, "iceroot-testnet");
    let (signer, other) = (key(&mut session, "signer"), key(&mut session, "another"));
    let text = message(&mut session, chain, &signer, ORIGIN);
    let foreign = message(&mut session, elsewhere, &signer, ORIGIN);
    for (who, text, origin, now, reason) in [
        (&signer, &text, "https://other.example", NOW, "mismatch"),
        (&signer, &text, ORIGIN, NOW + 400_000, "expired"),
        (&signer, &text, ORIGIN, NOW - 4_000_000, "expired"),
        (&other, &text, ORIGIN, NOW, "mismatch"),
        (&signer, &foreign, ORIGIN, NOW, "network"),
        (&signer, &"Sign in".to_owned(), ORIGIN, NOW, "format"),
    ] {
        let answer = call(
            &mut session,
            json!({"op":"idSignInSign","key":who["handle"],"chain":chain,"message":text,"origin":origin,"now":now}),
        );
        assert_eq!(answer["error"]["code"], "InvalidSignIn", "{answer}");
        assert_eq!(answer["error"]["details"]["reason"], reason, "{answer}");
    }
}

#[test]
fn the_plain_path_refuses_sign_in_text_and_signs_other_text() {
    let mut session = Session::default();
    let chain = chain(&mut session, "iceroot-devnet");
    let elsewhere = self::chain(&mut session, "iceroot-testnet");
    let (signer, other) = (key(&mut session, "signer"), key(&mut session, "another"));
    for text in [
        message(&mut session, chain, &signer, ORIGIN),
        message(&mut session, chain, &signer, "https://other.example"),
        message(&mut session, elsewhere, &signer, ORIGIN),
        message(&mut session, chain, &other, ORIGIN),
    ] {
        let answer = call(
            &mut session,
            json!({"op":"idSignMessage","key":signer["handle"],"chain":chain,"message":hex::encode(&text)}),
        );
        assert_eq!(answer["error"]["code"], "InvalidArgument", "{answer}");
    }
    let hello = call(
        &mut session,
        json!({"op":"idSignMessage","key":signer["handle"],"chain":chain,"message":hex::encode("hello")}),
    );
    assert_eq!(hello["result"]["algorithm"], "ml-dsa-65", "{hello}");
}

#[test]
fn a_released_key_and_an_unknown_chain_sign_nothing() {
    let mut session = Session::default();
    let chain = chain(&mut session, "iceroot-devnet");
    let signer = key(&mut session, "signer");
    call(
        &mut session,
        json!({"op":"idKeyRelease","key":signer["handle"]}),
    );
    let answer = call(
        &mut session,
        json!({"op":"idSignMessage","key":signer["handle"],"chain":chain,"message":hex::encode("hello")}),
    );
    assert_eq!(answer["error"]["code"], "KeyReleased");
    let live = key(&mut session, "live");
    call(&mut session, json!({"op":"idChainRelease","chain":chain}));
    let answer = call(
        &mut session,
        json!({"op":"idSignMessage","key":live["handle"],"chain":chain,"message":hex::encode("hello")}),
    );
    assert_eq!(answer["error"]["code"], "InvalidArgument");
}

#[test]
fn a_phrase_given_as_bytes_makes_the_same_chain_key() {
    let mut session = Session::default();
    let phrase = format!("{}art", "abandon ".repeat(23));
    let text = call(
        &mut session,
        json!({"op":"idKeyPhrase","profile":profile(),"phrase":phrase,"account":0,"index":1,"passphrase":"","hrp":"tice"}),
    );
    let bytes = call(
        &mut session,
        json!({"op":"idKeyPhrase","profile":profile(),"phraseHex":hex::encode(&phrase),"account":0,"index":1,"passphrase":"","hrp":"tice"}),
    );
    assert!(text["result"]["publicKey"].is_string(), "{text}");
    assert_eq!(text["result"]["publicKey"], bytes["result"]["publicKey"]);
    assert_eq!(text["result"]["address"], bytes["result"]["address"]);
    assert_eq!(text["result"]["path"], bytes["result"]["path"]);
    assert_ne!(text["result"]["handle"], bytes["result"]["handle"]);
    // Text that is not hex is refused with the typed error of the classical operation.
    let bad = call(
        &mut session,
        json!({"op":"idKeyPhrase","profile":profile(),"phraseHex":"zz","account":0,"index":1,"passphrase":"","hrp":"tice"}),
    );
    assert_eq!(bad["error"]["code"], "InvalidArgument", "{bad}");
}

#[test]
fn a_passphrase_given_as_bytes_makes_the_same_chain_key() {
    let mut session = Session::default();
    let phrase = format!("{}art", "abandon ".repeat(23));
    let passphrase = "caf\u{e9} & \"x\" <y>\n\u{fdfa}";
    let request = |fields: Value| {
        let mut request =
            json!({"op":"idKeyPhrase","profile":profile(),"account":0,"index":1,"hrp":"tice"});
        request
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        request
    };
    let text = call(
        &mut session,
        request(json!({"phrase":phrase,"passphrase":passphrase})),
    );
    let both_bytes = call(
        &mut session,
        request(json!({"phraseHex":hex::encode(&phrase),"passphraseHex":hex::encode(passphrase)})),
    );
    let mixed = call(
        &mut session,
        request(json!({"phrase":phrase,"passphraseHex":hex::encode(passphrase)})),
    );
    let none = call(
        &mut session,
        request(json!({"phrase":phrase,"passphrase":""})),
    );
    assert!(text["result"]["publicKey"].is_string(), "{text}");
    for other in [&both_bytes, &mixed] {
        assert_eq!(
            text["result"]["publicKey"], other["result"]["publicKey"],
            "{other}"
        );
        assert_eq!(text["result"]["address"], other["result"]["address"]);
    }
    assert_ne!(text["result"]["publicKey"], none["result"]["publicKey"]);
    // The passphrase is required in one form or the other.
    let missing = call(&mut session, request(json!({"phrase":phrase})));
    assert_eq!(missing["error"]["code"], "InvalidArgument", "{missing}");
}
