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

const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will";
const PASSWORD: &str = "throwaway password";
/// Above the format's floor, so that a lowered ceiling can refuse it.
const KEYSTORE_PARAMS: &str = r#"{"memoryKib":24576,"iterations":2,"parallelism":1}"#;

/// A keystore of `PHRASE` made by the writer under `PASSWORD`, as hex.
fn stored(session: &mut Session) -> String {
    let params: Value = serde_json::from_str(KEYSTORE_PARAMS).unwrap();
    let answer = call(
        session,
        json!({"op":"keystoreEncrypt","phrase":hex::encode(PHRASE),"password":hex::encode(PASSWORD),"params":params}),
    );
    answer["result"].as_str().unwrap().to_owned()
}

fn from_keystore(session: &mut Session, stored: &str, fields: Value) -> Value {
    let mut request = json!({"op":"idKeyKeystore","profile":profile(),"hrp":"tice","keystore":stored,"password":hex::encode(PASSWORD),"account":0,"index":0,"passphraseHex":""});
    request
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    call(session, request)
}

#[test]
fn a_keystore_opens_to_the_chain_key_of_its_phrase_and_the_answer_holds_no_secret() {
    let mut session = Session::default();
    let stored = stored(&mut session);
    for (account, index, passphrase) in [(0, 0, ""), (1, 4, "a passphrase")] {
        let request =
            json!({"account":account,"index":index,"passphraseHex":hex::encode(passphrase)});
        let opened = from_keystore(&mut session, &stored, request);
        let direct = call(
            &mut session,
            json!({"op":"idKeyPhrase","profile":profile(),"phraseHex":hex::encode(PHRASE),"account":account,"index":index,"passphraseHex":hex::encode(passphrase),"hrp":"tice"}),
        );
        assert!(opened["result"]["handle"].is_u64(), "{opened}");
        for member in ["publicKey", "address", "path"] {
            assert_eq!(
                opened["result"][member], direct["result"][member],
                "{member}"
            );
        }
        // The answer is the handle and public data: not the phrase, its entropy or the password.
        let text = opened.to_string();
        let entropy = hex::encode(
            iceroot_sdk::phrase::Mnemonic::parse(PHRASE)
                .unwrap()
                .entropy(),
        );
        for secret in [
            PHRASE,
            PASSWORD,
            &hex::encode(PHRASE),
            &hex::encode(PASSWORD),
            &entropy,
        ] {
            assert!(!text.contains(secret), "{text}");
        }
        // The key signs through its handle, like any other.
        let chain = chain(&mut session, "iceroot-devnet");
        let signed = call(
            &mut session,
            json!({"op":"idSignMessage","key":opened["result"]["handle"],"chain":chain,"message":hex::encode("hello")}),
        );
        assert_eq!(signed["result"]["publicKey"], opened["result"]["publicKey"]);
    }
}

#[test]
fn a_keystore_that_is_not_opened_leaves_no_handle() {
    let mut session = Session::default();
    let stored = stored(&mut session);
    let first = key(&mut session, "first")["handle"].as_u64().unwrap();
    let wrong = from_keystore(
        &mut session,
        &stored,
        json!({"password":hex::encode("wrong password")}),
    );
    assert_eq!(wrong["error"]["code"], "WrongPasswordOrCorrupt", "{wrong}");
    // A ceiling under the memory the keystore asks for refuses it before any derivation.
    let low = from_keystore(&mut session, &stored, json!({"maxMemoryKib":20480}));
    assert_eq!(low["error"]["code"], "ParamsOutOfRange", "{low}");
    // An account that cannot be derived is refused before the keystore is opened.
    let path = from_keystore(
        &mut session,
        &stored,
        json!({"account":4_294_967_295u32,"password":hex::encode("wrong password")}),
    );
    assert_eq!(path["error"]["code"], "InvalidPath", "{path}");
    // The address prefix and the other arguments are checked first.
    let prefix = from_keystore(&mut session, &stored, json!({"hrp":"nope"}));
    assert_eq!(prefix["error"]["code"], "InvalidArgument", "{prefix}");
    let missing = call(
        &mut session,
        json!({"op":"idKeyKeystore","profile":profile(),"hrp":"tice","keystore":stored,"password":hex::encode(PASSWORD),"account":0,"index":0}),
    );
    assert_eq!(missing["error"]["code"], "InvalidArgument", "{missing}");
    // No refusal took a handle: the next key is the one after the first.
    let next = key(&mut session, "next")["handle"].as_u64().unwrap();
    assert_eq!(next, first + 1);
    // And the right password still opens it, as the next handle.
    let opened = from_keystore(&mut session, &stored, json!({}));
    assert_eq!(
        opened["result"]["handle"].as_u64().unwrap(),
        next + 1,
        "{opened}"
    );
}

/// The stored keystore of the vectors whose payload is of the reserved ML-DSA-65 seed kind, which
/// this release reads the header of but does not open.
fn stored_seed_kind() -> String {
    const FILE: &str = include_str!("../../../vectors/sdk/S07-keystore.jsonl");
    FILE.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|record| record["name"] == "the reserved kind is read")
        .map(|record| record["input"]["keystore"].as_str().unwrap().to_owned())
        .unwrap()
}

#[test]
fn a_keystore_of_another_kind_than_a_phrase_is_refused() {
    let mut session = Session::default();
    let seed_kind = stored_seed_kind();
    let header = call(
        &mut session,
        json!({"op":"keystoreInspect","keystore":seed_kind}),
    );
    assert_eq!(
        header["result"]["payloadKind"], "ml-dsa-65-seed",
        "{header}"
    );
    let refused = from_keystore(&mut session, &seed_kind, json!({}));
    assert_eq!(refused["error"]["code"], "UnsupportedPayload", "{refused}");
    let after = key(&mut session, "after")["handle"].as_u64().unwrap();
    assert_eq!(after, 1, "no handle was taken");
}

#[test]
fn a_key_opened_from_a_keystore_is_gone_once_released() {
    let mut session = Session::default();
    let stored = stored(&mut session);
    let chain = chain(&mut session, "iceroot-devnet");
    let opened = from_keystore(&mut session, &stored, json!({}));
    let handle = opened["result"]["handle"].clone();
    let released = call(&mut session, json!({"op":"idKeyRelease","key":handle}));
    assert!(released["result"].is_null(), "{released}");
    let signed = call(
        &mut session,
        json!({"op":"idSignMessage","key":handle,"chain":chain,"message":hex::encode("hello")}),
    );
    assert_eq!(signed["error"]["code"], "KeyReleased", "{signed}");
    // A second release of the same handle answers null as well, and takes nothing.
    let again = call(&mut session, json!({"op":"idKeyRelease","key":handle}));
    assert!(
        again["error"].is_null() && again["result"].is_null(),
        "{again}"
    );
}

// ---- the wait for a transaction to be final ----

const FIN_GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const TIP: &str = "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe";
const TX: &str = "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378";
const GENESIS_TX: &str = "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c";

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(
            "../../iceroot-sdk-api/tests/fixtures/v2/",
            $name,
            ".json"
        ))
    };
}

/// The profile as the Go host writes it, pinning the chain of the recorded answers.
fn pinned_profile() -> Value {
    json!({"id":"id-devnet","backend":"iceroot","api":{"relays":["http://127.0.0.1:4003/api"]},
        "chain":{"chainId":"27668","genesisHash":FIN_GENESIS},"keyScheme":"slip10-mldsa65","coinType":1})
}

fn tip() -> Value {
    json!({"index":2,"hash":TIP})
}

/// A wait for `transaction`, started (in the block `block`, when given) and held to the relay whose
/// configuration answer was read.
fn started(session: &mut Session, transaction: &str, block: Option<Value>) -> u64 {
    let mut request = json!({"op":"idFinalityWaitStart","profile":pinned_profile(),
        "network":"iceroot-devnet","transaction":transaction});
    if let Some(block) = block {
        request["block"] = block;
    }
    let start = call(session, request);
    assert_eq!(
        start["result"]["request"]["target"], "/network/configuration",
        "{start}"
    );
    assert_eq!(start["result"]["request"]["method"], "POST");
    let wait = start["result"]["handle"].as_u64().unwrap();
    let configured = call(
        session,
        json!({"op":"idFinalityWaitConfigure","wait":wait,"status":200,"headers":[],
            "body":fixture!("network-configuration.answer")}),
    );
    assert!(configured.get("error").is_none(), "{configured}");
    wait
}

/// The request the wait names, then the answer handed back.
fn step(session: &mut Session, wait: u64, status: u16, body: &str) -> Value {
    let request = call(session, json!({"op":"idFinalityWaitRequest","wait":wait}));
    assert!(request["result"]["target"].is_string(), "{request}");
    let next = call(
        session,
        json!({"op":"idFinalityWaitFeed","wait":wait,"status":status,"headers":[],"body":body}),
    );
    next["result"].clone()
}

#[test]
fn a_wait_started_in_its_block_runs_to_final_with_the_hosts_own_requests() {
    let mut session = Session::default();
    let wait = started(&mut session, TX, Some(tip()));
    let request = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(
        request["result"]["target"], "/block/transaction",
        "{request}"
    );
    let body: Value = serde_json::from_str(request["result"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["transaction_identifier"]["hash"], TX);
    assert_eq!(body["block_identifier"], tip());
    let next = call(
        &mut session,
        json!({"op":"idFinalityWaitFeed","wait":wait,"status":200,
            "body":fixture!("block-transaction.pending.answer")}),
    );
    assert_eq!(
        next["result"],
        json!({"next":"ask","want":"status"}),
        "{next}"
    );
    // The finalized height is below the block: the same is asked again, and the host sleeps.
    let next = step(
        &mut session,
        wait,
        200,
        fixture!("network-status.enforced.answer"),
    );
    assert_eq!(next, json!({"next":"ask","want":"status"}));
    // It reaches the block: the transaction is read again, and its own view says final.
    let next = step(
        &mut session,
        wait,
        200,
        fixture!("network-status.enforced-two.answer"),
    );
    assert_eq!(next, json!({"next":"ask","want":"inBlock","block":tip()}));
    let next = step(
        &mut session,
        wait,
        200,
        fixture!("block-transaction.pending-final.answer"),
    );
    assert_eq!(next, json!({"next":"final","block":tip()}));
    let over = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(over["error"]["code"], "InvalidArgument", "{over}");
    call(
        &mut session,
        json!({"op":"idFinalityWaitRelease","wait":wait}),
    );
    let gone = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(gone["error"]["code"], "InvalidArgument", "{gone}");
}

#[test]
fn a_wait_that_is_still_asking_is_gone_once_it_is_released() {
    let mut session = Session::default();
    let wait = started(&mut session, TX, Some(tip()));
    // It is asking for the transaction in its block: the request is served while the handle is held.
    let held = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(held["result"]["target"], "/block/transaction", "{held}");
    call(
        &mut session,
        json!({"op":"idFinalityWaitRelease","wait":wait}),
    );
    let gone = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(gone["error"]["code"], "InvalidArgument", "{gone}");
    assert!(
        gone["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("released or unknown")),
        "{gone}"
    );
}

#[test]
fn a_wait_from_the_pool_says_when_it_needs_the_block_and_a_network_without_finality_ends_it() {
    let mut session = Session::default();
    let wait = started(&mut session, TX, None);
    let next = step(
        &mut session,
        wait,
        200,
        fixture!("mempool-transaction.answer"),
    );
    assert_eq!(next, json!({"next":"ask","want":"pool"}));
    // The pool let it go: the block is the indexer's to say, which this module has no client of.
    let next = step(
        &mut session,
        wait,
        404,
        fixture!("error-transaction-not-found.answer"),
    );
    assert_eq!(next, json!({"next":"ask","want":"locate"}));
    let refused = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(refused["error"]["code"], "InvalidArgument", "{refused}");

    // A network that does not enforce finality: the answers have no finality member.
    let wait = started(
        &mut session,
        GENESIS_TX,
        Some(json!({"index":1,"hash":FIN_GENESIS})),
    );
    let next = step(
        &mut session,
        wait,
        200,
        fixture!("block-transaction.answer"),
    );
    assert_eq!(next, json!({"next":"stop","reason":"notEnforced"}));
}

#[test]
fn a_relay_of_another_chain_is_refused_and_so_is_a_handle_that_does_not_exist() {
    let mut session = Session::default();
    let start = call(
        &mut session,
        json!({"op":"idFinalityWaitStart","profile":pinned_profile(),
            "network":"iceroot-devnet","transaction":TX}),
    );
    let wait = start["result"]["handle"].as_u64().unwrap();
    let refused = call(
        &mut session,
        json!({"op":"idFinalityWaitConfigure","wait":wait,"status":200,"headers":[],
            "body":fixture!("network-configuration.other-genesis.answer")}),
    );
    assert_eq!(refused["error"]["code"], "WrongChain", "{refused}");
    // Until a relay was accepted nothing is asked.
    let unchecked = call(
        &mut session,
        json!({"op":"idFinalityWaitRequest","wait":wait}),
    );
    assert_eq!(unchecked["error"]["code"], "RelayNotChecked", "{unchecked}");
    for op in [
        "idFinalityWaitRequest",
        "idFinalityWaitFeed",
        "idFinalityWaitConfigure",
    ] {
        let missing = call(
            &mut session,
            json!({"op":op,"wait":9999,"status":200,"headers":[],"body":"{}"}),
        );
        assert_eq!(
            missing["error"]["code"], "InvalidArgument",
            "{op}: {missing}"
        );
    }
    // A transaction is 64 hexadecimal digits; a status is an HTTP status.
    let bad = call(
        &mut session,
        json!({"op":"idFinalityWaitStart","profile":pinned_profile(),
            "network":"iceroot-devnet","transaction":"abc"}),
    );
    assert_eq!(bad["error"]["code"], "InvalidArgument", "{bad}");
    let wait = started(&mut session, TX, Some(tip()));
    let bad = call(
        &mut session,
        json!({"op":"idFinalityWaitFeed","wait":wait,"status":70000,"body":"{}"}),
    );
    assert_eq!(bad["error"]["code"], "InvalidArgument", "{bad}");
}

#[test]
fn the_capability_follows_the_answer_of_the_relay() {
    let mut session = Session::default();
    let with = |session: &mut Session, configuration: &str| {
        call(
            session,
            json!({"op":"idProfileFinality","profile":pinned_profile(),"configuration":configuration}),
        )
    };
    let on = with(&mut session, fixture!("finality-configuration.answer"));
    assert!(
        on["result"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("finality")),
        "{on}"
    );
    let off = with(
        &mut session,
        fixture!("finality-configuration.not-enforced.answer"),
    );
    assert!(
        !off["result"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("finality")),
        "{off}"
    );
    let bad = with(&mut session, "{}");
    assert_eq!(bad["error"]["code"], "InvalidArgument", "{bad}");
}

#[test]
fn the_asset_capabilities_follow_the_milestone_of_the_relay() {
    let mut session = Session::default();
    let plain = call(
        &mut session,
        json!({"op":"idProfileMilestone","profile":pinned_profile(),
            "configuration":fixture!("network-configuration.answer")}),
    );
    let capabilities = plain["result"]["capabilities"].as_array().unwrap();
    assert!(!capabilities.contains(&json!("assets")), "{plain}");
    assert!(
        capabilities.contains(&json!("validator-resignation")),
        "{plain}"
    );
    let bad = call(
        &mut session,
        json!({"op":"idProfileMilestone","profile":pinned_profile(),"configuration":"{}"}),
    );
    assert_eq!(bad["error"]["code"], "InvalidArgument", "{bad}");
}

#[test]
fn offline_load_requires_every_pin_and_has_no_endpoint() {
    let mut session = Session::default();
    let mut file = network("offline-payout");
    file["chainId"] = json!(70101);
    file["hrp"] = json!("ice");
    file["genesisHash"] = json!("ab".repeat(32));
    let request = json!({"op":"idChainLoadOffline", "chainId":"70101",
        "genesisHash": file["genesisHash"], "hrp":"ice", "network":file});
    let answer = call(&mut session, request.clone());
    assert_eq!(answer["result"]["summary"]["hrp"], "ice", "{answer}");
    for key in ["chainId", "genesisHash", "hrp", "network"] {
        let mut bad = request.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(call(&mut session, bad)["error"].is_object());
    }
    for (key, value) in [
        ("chainId", json!("70102")),
        ("genesisHash", json!(GENESIS)),
        ("hrp", json!("tice")),
        ("relays", json!(["https://relay.example"])),
        ("indexer", json!("https://indexer.example")),
        ("profile", profile()),
    ] {
        let mut bad = request.clone();
        bad[key] = value;
        assert!(call(&mut session, bad)["error"].is_object());
    }
    for (key, value) in [
        ("hrp", json!("tice")),
        ("genesisHash", Value::Null),
        ("indexer", json!("https://indexer.example")),
    ] {
        let mut bad = request.clone();
        bad["network"][key] = value;
        assert!(call(&mut session, bad)["error"].is_object());
    }
    let ordinary = json!({"op":"idChainLoad", "profile":profile(), "network":file});
    assert!(call(&mut session, ordinary)["error"].is_object());
    chain(&mut session, "devnet");
}

#[test]
fn id_vote_snapshot_from_indexer_round_trips_penalties_through_vote() {
    let mut session = Session::default();
    let one: Value = serde_json::from_str(fixture!("indexer-validator-snapshot.answer")).unwrap();
    let jailed: Value =
        serde_json::from_str(fixture!("indexer-validator-penalties.answer")).unwrap();
    let empty: Value =
        serde_json::from_str(fixture!("indexer-validator-penalties.empty.answer")).unwrap();

    // Without penalties (omitted or null): penalties stays null and evaluate emits no-penalty-record.
    let plain = call(
        &mut session,
        json!({"op":"idVoteSnapshotFromIndexer","pages":[one]}),
    );
    assert!(plain["error"].is_null(), "{plain}");
    assert_eq!(plain["result"]["records"][0]["penalties"], Value::Null);
    let plain_null = call(
        &mut session,
        json!({"op":"idVoteSnapshotFromIndexer","pages":[one],"penalties":null}),
    );
    assert_eq!(plain_null["result"], plain["result"]);
    let eval_plain = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"evaluate",
            "first": plain["result"].to_string(),
            "second":"diversity",
            "third":""
        }),
    );
    assert_eq!(eval_plain["result"][0]["eligible"], true, "{eval_plain}");
    assert!(
        eval_plain["result"][0]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "no-penalty-record")
    );

    // Known-empty penalty page sets all flags false and emits no-penalties-in-window / no-penalties-ever.
    let clean = call(
        &mut session,
        json!({
            "op":"idVoteSnapshotFromIndexer",
            "pages":[one],
            "penalties":[{"validator":{"name":"exampleval"},"pages":[empty]}]
        }),
    );
    assert_eq!(
        clean["result"]["records"][0]["penalties"],
        json!({"jailedInWindow":false,"equivocationInWindow":false,"ever":false}),
        "{clean}"
    );
    let eval_clean = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"evaluate",
            "first": clean["result"].to_string(),
            "second":"support-newcomers",
            "third":""
        }),
    );
    assert!(
        eval_clean["result"][0]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "no-penalties-ever"),
        "{eval_clean}"
    );

    // Jailed validator is excluded in all four modes.
    let with_jail = call(
        &mut session,
        json!({
            "op":"idVoteSnapshotFromIndexer",
            "pages":[one],
            "penalties":[{"validator":{"name":"exampleval"},"pages":[jailed]}]
        }),
    );
    assert!(with_jail["error"].is_null(), "{with_jail}");
    let validate = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"validateSnapshot",
            "first": with_jail["result"].to_string(),
            "second":"",
            "third":""
        }),
    );
    assert!(validate["error"].is_null(), "{validate}");
    for mode in [
        "diversity",
        "reliability",
        "maximum-rewards",
        "support-newcomers",
    ] {
        let evaluated = call(
            &mut session,
            json!({
                "op":"vote",
                "operation":"evaluate",
                "first": with_jail["result"].to_string(),
                "second": mode,
                "third":""
            }),
        );
        assert_eq!(
            evaluated["result"][0]["eligible"], false,
            "{mode}: {evaluated}"
        );
        assert!(
            evaluated["result"][0]["shortfalls"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["kind"] == "penalized-in-window"),
            "{mode}: {evaluated}"
        );
    }

    // Before-window penalty counts only as "ever": eligible in diversity, excluded in support-newcomers.
    let day_ms = 86_400_000_u64;
    let old_ts = jailed["penalties"][0]["timestamp"].as_u64().unwrap() + 40 * day_ms;
    let mut old_one = one.clone();
    old_one["timestamp"] = json!(old_ts);
    let mut old_jail = jailed.clone();
    old_jail["timestamp"] = json!(old_ts);
    let old_snap = call(
        &mut session,
        json!({
            "op":"idVoteSnapshotFromIndexer",
            "pages":[old_one],
            "penalties":[{"validator":{"name":"exampleval"},"pages":[old_jail]}]
        }),
    );
    assert_eq!(
        old_snap["result"]["records"][0]["penalties"],
        json!({"jailedInWindow":false,"equivocationInWindow":false,"ever":true}),
        "{old_snap}"
    );
    let eval_old_div = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"evaluate",
            "first": old_snap["result"].to_string(),
            "second":"diversity",
            "third":""
        }),
    );
    assert_eq!(
        eval_old_div["result"][0]["eligible"], true,
        "{eval_old_div}"
    );
    let eval_old_new = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"evaluate",
            "first": old_snap["result"].to_string(),
            "second":"support-newcomers",
            "third":""
        }),
    );
    assert_eq!(
        eval_old_new["result"][0]["eligible"], false,
        "{eval_old_new}"
    );
    assert!(
        eval_old_new["result"][0]["shortfalls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["kind"] == "penalized-ever"),
        "{eval_old_new}"
    );

    // Full select + check round trip across a 25-validator snapshot.
    let mut big = one;
    big["seats"] = json!(25);
    let template = big["validators"][0].clone();
    let validators: Vec<Value> = (0..25u8)
        .map(|i| {
            let mut v = template.clone();
            v["name"] = json!(format!("val{}", char::from(b'a' + i)));
            v["address"] = json!(format!("tice1addr{:02}", i + 1));
            v["rank"] = json!(u32::from(i) + 1);
            v["seated"] = json!(true);
            v
        })
        .collect();
    big["validators"] = Value::Array(validators);
    big["total_count"] = json!(25);
    let before = call(
        &mut session,
        json!({"op":"idVoteSnapshotFromIndexer","pages":[big]}),
    );
    let selected = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"select",
            "first": before["result"].to_string(),
            "second": json!({
                "mode":"diversity",
                "account":"tice1holder",
                "count":20,
                "draw":0,
                "rules":{
                    "minEntries":20,
                    "maxEntries":53,
                    "maxEntryBasisPoints":500,
                    "maxBytes":1280,
                    "names":"lowercase-letters",
                    "validatorsMayVote":false
                }
            }).to_string(),
            "third":""
        }),
    );
    let victim = selected["result"]["entries"][0]["validator"]
        .as_str()
        .unwrap()
        .to_owned();
    let after = call(
        &mut session,
        json!({
            "op":"idVoteSnapshotFromIndexer",
            "pages":[big],
            "penalties":[{"validator":{"name":victim},"pages":[jailed]}]
        }),
    );
    let checked = call(
        &mut session,
        json!({
            "op":"vote",
            "operation":"check",
            "first": selected["result"].to_string(),
            "second": after["result"].to_string(),
            "third":""
        }),
    );
    let flagged: Vec<&Value> = checked["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| !f["shortfalls"].as_array().unwrap().is_empty())
        .collect();
    assert_eq!(flagged.len(), 1, "{checked}");
    assert_eq!(flagged[0]["validator"], victim);
    assert!(
        flagged[0]["shortfalls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["kind"] == "penalized-in-window")
    );

    // Errors: unknown validator in penalties and unknown field on request.
    let bad_penalty = call(
        &mut session,
        json!({
            "op":"idVoteSnapshotFromIndexer",
            "pages":[big],
            "penalties":[{"validator":{"name":"ghost"},"pages":[empty]}]
        }),
    );
    assert_eq!(
        bad_penalty["error"]["code"], "SnapshotPages",
        "{bad_penalty}"
    );
    assert_eq!(bad_penalty["error"]["details"]["problem"], "penalties");

    let bad_arg = call(
        &mut session,
        json!({"op":"idVoteSnapshotFromIndexer","pages":[big],"extra":1}),
    );
    assert_eq!(bad_arg["error"]["code"], "InvalidArgument", "{bad_arg}");
}
