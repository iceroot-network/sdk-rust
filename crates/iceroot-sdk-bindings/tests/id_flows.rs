//! The bindings of the IceRoot chain's formats used the way an application uses them: keys that
//! stay in the module, transactions built, signed on separate devices and read back by
//! Heartwood's decoder, the genesis ceremony, and the errors with their codes.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use iceroot_sdk::Profile;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_bindings::id::build::{Authorization, Builder, Draft, Signed};
#[cfg(feature = "validator-builders")]
use iceroot_sdk_bindings::id::chain::Ceremony;
use iceroot_sdk_bindings::id::chain::{FeeScheduleHandle, IdChainHandle};
use iceroot_sdk_bindings::id::hex_encode;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::{BindingError, profile};
use iceroot_sdk_id::wire::{
    Authentication, CrossCheckPolicy, Operation, Sampling, SigningScope, Transaction, TxRules,
    mldsa,
};
use serde_json::{Value, json};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
const PHRASE: &str =
    include_str!("../../../vectors/heartwood/id/devnet-fixtures/devnet-phrase.txt");

fn fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/heartwood/id/devnet-fixtures/devnet-seeds.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn profile_json() -> String {
    json!({
        "id": "id-devnet",
        "backend": "iceroot",
        "api": { "relays": ["http://127.0.0.1:4003/api"] },
        "chain": {},
        "keyScheme": "slip10-mldsa65",
        "coinType": 1,
    })
    .to_string()
}

fn the_profile() -> Profile {
    profile::from_json(&profile_json()).unwrap()
}

fn chain() -> IdChainHandle {
    let network = format!(
        r#"{{"name":"iceroot-devnet","chainId":27668,"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    );
    IdChainHandle::load(&the_profile(), &network).unwrap()
}

/// The key of a 32-byte seed made from a label, for tests: the seed is the SHA-256 of the label.
fn key(label: &str) -> IdKey {
    use sha2::{Digest, Sha256};
    let mut seed = Sha256::digest(format!("sdk test key/{label}").as_bytes()).to_vec();
    IdKey::from_seed(&mut seed).unwrap()
}

fn address(key: &IdKey) -> String {
    key.address(Hrp::Tice).unwrap()
}

fn builder(sender: &IdKey, nonce: &str, options: &str) -> Builder {
    Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone(),
        &address(sender),
        nonce,
        options,
    )
    .unwrap()
}

fn summary(draft: &Draft) -> Value {
    serde_json::from_str(&draft.summary()).unwrap()
}

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

/// Reads `signed` with Heartwood's decoder and verifies every witness entry against `record`
/// (the keys on record, or the carried key) in `scope`: the signatures made through the bindings
/// are valid ML-DSA signatures of the signing payload.
fn assert_verifies(signed: &Signed, record: Option<&Authentication>, scope: &SigningScope) {
    let read = Transaction::<Operation>::decode(&signed.bytes(), &TxRules::default()).unwrap();
    let carried = Authentication::from_carried_key(&read);
    let record = record.or(carried.as_ref()).expect("a key on record");
    read.verify_witness(record, scope, &POLICY).unwrap();
}

fn on_record(key: &IdKey) -> Authentication {
    Authentication::Key(key.key().unwrap().public_key().clone())
}

fn read(signed: &Signed) -> Value {
    serde_json::from_str(&signed.summary("tice").unwrap()).unwrap()
}

#[test]
fn a_phrase_gives_the_fixtures_accounts_and_the_key_never_leaves() {
    let fixture = fixture();
    let profile = the_profile();
    for account in fixture["accounts"].as_array().unwrap().iter().take(4) {
        let index = u32::try_from(account["index"].as_u64().unwrap()).unwrap();
        let mut seed = hex::decode(account["seed"].as_str().unwrap()).unwrap();
        let by_seed = IdKey::from_seed(&mut seed).unwrap();
        assert!(seed.iter().all(|byte| *byte == 0), "the seed is wiped");
        let by_phrase =
            IdKey::from_phrase(&profile, PHRASE.trim().to_owned(), 0, index, String::new())
                .unwrap();
        assert_eq!(
            by_phrase.public_key().unwrap(),
            by_seed.public_key().unwrap()
        );
        assert_eq!(by_phrase.path().as_deref(), account["path"].as_str());
        assert_eq!(by_seed.path(), None);
        assert_eq!(by_phrase.public_key().unwrap().len(), 1952);
        let identity: Value = serde_json::from_str(&by_phrase.identity().unwrap()).unwrap();
        assert_eq!(identity["address"].as_str().unwrap().len(), 64);
        // The same bytes from the phrase's UTF-8 bytes, which are wiped.
        let mut bytes = PHRASE.trim().as_bytes().to_vec();
        let again =
            IdKey::from_phrase_bytes(&profile, &mut bytes, 0, index, String::new()).unwrap();
        assert!(bytes.iter().all(|byte| *byte == 0));
        assert_eq!(again.public_key().unwrap(), by_phrase.public_key().unwrap());
    }
    // A different BIP39 passphrase is a different key.
    let other =
        IdKey::from_phrase(&profile, PHRASE.trim().to_owned(), 0, 0, "x".to_owned()).unwrap();
    let plain =
        IdKey::from_phrase(&profile, PHRASE.trim().to_owned(), 0, 0, String::new()).unwrap();
    assert_ne!(other.public_key().unwrap(), plain.public_key().unwrap());
    // A debug output shows no secret.
    assert!(!format!("{plain:?}").contains(&hex_encode(&plain.public_key().unwrap())));
}

#[test]
fn a_released_key_signs_nothing_and_a_seed_of_the_wrong_length_is_refused() {
    let mut released = key("released");
    let draft = builder(&released, "1", "").burn("1000").unwrap();
    released.release();
    assert!(released.released());
    assert_eq!(released.public_key().unwrap_err().code(), "KeyReleased");
    assert_eq!(
        draft.sign(&[(0, &released)]).unwrap_err().code(),
        "KeyReleased"
    );
    assert_eq!(
        draft.witness(0, &released).unwrap_err().code(),
        "KeyReleased"
    );

    // A seed of the wrong length is refused, and wiped all the same.
    let mut short = vec![7u8; 31];
    assert_eq!(
        IdKey::from_seed(&mut short).err().unwrap().code(),
        "InvalidSeed"
    );
    assert!(short.iter().all(|byte| *byte == 0));

    // The array of a first call, given again: it holds zeros, and the key of zeros is nobody's own.
    let mut seed = vec![7u8; 32];
    IdKey::from_seed(&mut seed).unwrap();
    let again = IdKey::from_seed(&mut seed).err().unwrap();
    assert_eq!(again.code(), "InvalidSeed");
    assert_eq!(again.details()["reason"], "wiped");
}

#[test]
fn the_profile_has_the_capabilities_of_the_builders() {
    let profile = the_profile();
    for on in [
        "connect",
        "phrase-accounts",
        "transfer",
        "burn",
        "vote",
        "validator-registration",
        "second-key",
        "key-rotation",
        "multisig",
        "names",
        "share-declare",
        "transaction-id-before-signing",
    ] {
        assert!(profile::has(&profile, on), "{on}");
    }
    for off in [
        "finality",
        "message-signing",
        "history-search",
        "live-events",
        "assets",
    ] {
        assert!(!profile::has(&profile, off), "{off}");
    }
}

#[test]
fn the_chain_pins_the_profile_and_refuses_another_chain() {
    let chain = chain();
    let pinned = profile::from_json(&chain.profile_json()).unwrap();
    assert_eq!(pinned.chain().chain_id.as_deref(), Some("27668"));
    assert_eq!(pinned.chain().genesis_hash.as_deref(), Some(GENESIS));
    let summary: Value = serde_json::from_str(&chain.summary()).unwrap();
    assert_eq!(summary["chainId"], "27668");
    assert_eq!(summary["hrp"], "tice");
    chain.check_identity("27668", GENESIS).unwrap();

    // The pinned profile loads only that chain.
    let other = r#"{"name":"iceroot-devnet","chainId":27669,"hrp":"tice","genesisHash":"5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5","epoch":"2026-01-01T00:00:00Z","token":{"symbol":"ROOT","decimals":18},"slip44":1}"#;
    let error = IdChainHandle::load(&pinned, other).err().unwrap();
    assert_eq!(error.code(), "ChainMismatch");
    assert_eq!(error.details()["problem"], "chain-id");
    assert_eq!(error.details()["expected"], "27668");
    assert_eq!(
        chain.check_identity("27669", GENESIS).unwrap_err().code(),
        "ChainMismatch"
    );
    let wrong_hash = "ab".repeat(32);
    let error = chain.check_identity("27668", &wrong_hash).unwrap_err();
    assert_eq!(error.details()["problem"], "genesis-hash");

    // An address of the other network is refused with the reason.
    let mainnet = "ice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdauwdc";
    let error = chain.parse_address(mainnet).unwrap_err();
    assert_eq!(error.code(), "InvalidAddress");
    assert_eq!(error.details()["reason"], "wrong_network");
}

#[test]
fn a_transfer_is_built_signed_and_read_back_by_the_decoder() {
    let (alice, bob) = (key("alice"), key("bob"));
    let outputs = json!([
        { "address": address(&bob), "amount": "1500000000000000000" },
        { "address": address(&alice), "amount": "1" },
    ])
    .to_string();
    // The first transaction of an account carries its key.
    let draft = builder(&alice, "1", r#"{"memo":"rent"}"#)
        .transfer(&outputs)
        .unwrap();
    let facts = summary(&draft);
    assert_eq!(facts["kind"], "transfer");
    assert_eq!(facts["fee"], facts["feeFloor"]);
    assert_eq!(facts["members"], json!([0]));
    assert_eq!(
        facts["signingPayload"],
        hex_encode(&draft.signing_payload())
    );
    let signed = draft.sign(&[(0, &alice)]).unwrap();
    let transaction = read(&signed);
    assert_eq!(transaction["id"], draft.id());
    assert_eq!(transaction["carriedKey"], true);
    assert_eq!(transaction["memo"], "rent");
    assert_eq!(transaction["sender"], address(&alice));
    assert_eq!(
        transaction["operation"]["outputs"][0]["address"],
        address(&bob)
    );
    assert_eq!(
        transaction["operation"]["outputs"][0]["amount"],
        "1500000000000000000"
    );
    assert_eq!(transaction["length"], facts["length"]);
    // The bytes decode again in Heartwood's decoder.
    let decoded = Signed::decode(&signed.bytes()).unwrap();
    assert_eq!(decoded.to_hex(), signed.to_hex());

    // From the second transaction on the key is no longer carried.
    let second = builder(&alice, "2", "")
        .transfer(&json!([{ "address": address(&bob), "amount": "5" }]).to_string())
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    assert_eq!(read(&second)["carriedKey"], false);
    assert_eq!(read(&second)["nonce"], "2");
}

#[test]
fn a_two_of_three_payment_is_signed_on_separate_devices() {
    let (account, first, second, third, payee) = (
        key("account"),
        key("member one"),
        key("member two"),
        key("member three"),
        key("payee"),
    );
    let members = json!([
        hex_encode(&first.public_key().unwrap()),
        hex_encode(&second.public_key().unwrap()),
        hex_encode(&third.public_key().unwrap()),
    ])
    .to_string();
    let registration = builder(&account, "1", "")
        .multisig_register(2, &members)
        .unwrap()
        .sign(&[(0, &account)])
        .unwrap();
    assert_eq!(read(&registration)["kind"], "multisig-register");

    // The payment is signed by members 0 and 2 on two devices, in any order.
    let payment = builder(&account, "2", r#"{"signers":[0,2]}"#)
        .transfer(&json!([{ "address": address(&payee), "amount": "7" }]).to_string())
        .unwrap();
    assert_eq!(summary(&payment)["members"], json!([0, 2]));
    let device_two: Value = serde_json::from_str(&payment.witness(2, &third).unwrap()).unwrap();
    let device_one: Value = serde_json::from_str(&payment.witness(0, &first).unwrap()).unwrap();
    assert_eq!(device_one["member"], 0);
    assert!(
        device_one.get("publicKey").is_none(),
        "the key is carried at nonce 1 only"
    );
    let together = payment
        .attach(&Value::Array(vec![device_two, device_one]).to_string())
        .unwrap();
    assert_eq!(read(&together)["members"], json!([0, 2]));
    assert_eq!(read(&together)["id"], payment.id());
    Signed::decode(&together.bytes()).unwrap();

    // Entries for members other than the planned ones are refused.
    let one = payment.witness(0, &first).unwrap();
    let error = payment.attach(&format!("[{one}]")).err().unwrap();
    assert_eq!(error.code(), "BuildRefused");
    assert_eq!(error.details()["problem"], "witness-members");
}

#[test]
fn every_signature_made_through_the_bindings_verifies_in_heartwood() {
    mldsa::selftest::run().unwrap();
    let scope = chain().chain().signing_scope().unwrap();
    let outputs = |to: &IdKey| json!([{ "address": address(to), "amount": "3" }]).to_string();
    let (alice, bob) = (key("verify alice"), key("verify bob"));

    // A transfer carrying its key (checked against the carried key), then one without.
    let first = builder(&alice, "1", "")
        .transfer(&outputs(&bob))
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    assert_verifies(&first, None, &scope);
    let second = builder(&alice, "2", "")
        .transfer(&outputs(&bob))
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    assert_verifies(&second, Some(&on_record(&alice)), &scope);

    // A burn and a vote of twenty validators.
    let burn = builder(&alice, "3", "").burn("5").unwrap();
    assert_verifies(
        &burn.sign(&[(0, &alice)]).unwrap(),
        Some(&on_record(&alice)),
        &scope,
    );
    let entries: Vec<Value> = (0..20u8)
        .map(|i| json!({ "validator": format!("v{}", char::from(b'a' + i)), "basisPoints": 500 }))
        .collect();
    let vote = builder(&alice, "4", "")
        .vote(&Value::Array(entries).to_string())
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    assert_verifies(&vote, Some(&on_record(&alice)), &scope);

    // The witness entry of one member, made on its own and attached: the way a second device signs.
    let draft = builder(&alice, "5", "");
    let draft = draft.burn("1").unwrap();
    let entry = draft.witness(0, &alice).unwrap();
    let attached = draft.attach(&format!("[{entry}]")).unwrap();
    assert_verifies(&attached, Some(&on_record(&alice)), &scope);

    // A key from the platform's random generator signs a valid transaction too.
    let generated = IdKey::generate().unwrap();
    let signed = builder(&generated, "1", "")
        .transfer(&outputs(&bob))
        .unwrap()
        .sign(&[(0, &generated)])
        .unwrap();
    assert_verifies(&signed, None, &scope);
    assert_verifies(&signed, Some(&on_record(&generated)), &scope);

    // The second key and the account key sign together.
    let (account, extra, fresh) = (
        key("verify account"),
        key("verify extra"),
        key("verify fresh"),
    );
    let keys = builder(&account, "1", "");
    let registration = keys
        .second_key_register(&keys.prove("second", &extra).unwrap())
        .unwrap()
        .sign(&[(0, &account)])
        .unwrap();
    assert_verifies(&registration, None, &scope);
    let rotating = builder(&account, "2", r#"{"signers":[0,1]}"#);
    let rotation = rotating
        .key_rotate("account", &rotating.prove("account", &fresh).unwrap())
        .unwrap()
        .sign(&[(0, &account), (1, &extra)])
        .unwrap();
    let both = Authentication::KeyAndSecond {
        account: account.key().unwrap().public_key().clone(),
        second: extra.key().unwrap().public_key().clone(),
    };
    assert_verifies(&rotation, Some(&both), &scope);

    // Two of three members of a multisignature account sign on separate devices.
    let (multisig_account, one, two, three) = (
        key("verify multisig account"),
        key("verify one"),
        key("verify two"),
        key("verify three"),
    );
    let members = json!([
        hex_encode(&one.public_key().unwrap()),
        hex_encode(&two.public_key().unwrap()),
        hex_encode(&three.public_key().unwrap()),
    ])
    .to_string();
    let registration = builder(&multisig_account, "1", "")
        .multisig_register(2, &members)
        .unwrap()
        .sign(&[(0, &multisig_account)])
        .unwrap();
    assert_verifies(&registration, None, &scope);
    let payment = builder(&multisig_account, "2", r#"{"signers":[0,2]}"#)
        .transfer(&outputs(&bob))
        .unwrap();
    let entries = Value::Array(vec![
        serde_json::from_str(&payment.witness(2, &three).unwrap()).unwrap(),
        serde_json::from_str(&payment.witness(0, &one).unwrap()).unwrap(),
    ])
    .to_string();
    let multisig = Authentication::Multisig {
        threshold: 2,
        members: [&one, &two, &three]
            .iter()
            .map(|key| key.key().unwrap().public_key().clone())
            .collect(),
    };
    assert_verifies(&payment.attach(&entries).unwrap(), Some(&multisig), &scope);

    // Inside the genesis block the signatures are made in the ceremony's scope.
    #[cfg(feature = "validator-builders")]
    {
        let (operator, consensus, node) =
            (key("verify op"), key("verify cons"), key("verify node"));
        let ceremony = Ceremony::new(&chain(), &hex_encode(&[9u8; 32])).unwrap();
        let genesis = Builder::for_ceremony(&ceremony, &address(&operator), "1", "").unwrap();
        let registration = genesis
            .validator_register(
                Some("alpha"),
                &genesis.prove("consensus", &consensus).unwrap(),
                &genesis.prove("node", &node).unwrap(),
            )
            .unwrap()
            .sign(&[(0, &operator)])
            .unwrap();
        assert_verifies(&registration, None, &ceremony.ceremony().signing_scope());
    }
}

#[test]
fn signed_verify_checks_signatures_and_proofs_of_possession() {
    let chain = chain();
    let (alice, bob) = (key("sv alice"), key("sv bob"));
    let outputs = json!([{ "address": address(&bob), "amount": "3" }]).to_string();
    // The key the transaction carries is the one on record at nonce 1.
    let first = builder(&alice, "1", "")
        .transfer(&outputs)
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    first.verify(&chain, None, None).unwrap();
    first.verify(&chain, None, Some(&alice)).unwrap();
    // Later transactions carry none: the key on record is given.
    let later = builder(&alice, "2", "")
        .transfer(&outputs)
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    later.verify(&chain, None, Some(&alice)).unwrap();
    assert_eq!(
        later.verify(&chain, None, None).err().unwrap().code(),
        "InvalidSignature"
    );
    // A valid key that is not the signer's does not verify it.
    assert_eq!(
        later.verify(&chain, None, Some(&bob)).err().unwrap().code(),
        "InvalidSignature"
    );

    // The proofs of possession of the keys an operation introduces, for each role.
    let (proved, extra) = (key("sv proved"), key("sv extra"));
    let one = builder(&proved, "1", "");
    #[allow(unused_mut)]
    let mut drafts = vec![
        one.second_key_register(&one.prove("second", &extra).unwrap())
            .unwrap(),
        one.key_rotate("account", &one.prove("account", &extra).unwrap())
            .unwrap(),
        one.key_rotate("second", &one.prove("second", &extra).unwrap())
            .unwrap(),
    ];
    #[cfg(feature = "validator-builders")]
    drafts.extend([
        one.validator_update("consensus", &one.prove("consensus", &extra).unwrap())
            .unwrap(),
        one.validator_update("node", &one.prove("node", &extra).unwrap())
            .unwrap(),
    ]);
    for draft in drafts {
        draft
            .sign(&[(0, &proved)])
            .unwrap()
            .verify(&chain, None, None)
            .unwrap();
    }

    // In the genesis block the signatures and proofs are made in the ceremony's scope, which is
    // a different message from the chain's.
    #[cfg(feature = "validator-builders")]
    {
        let ceremony = Ceremony::new(&chain, &hex_encode(&[4u8; 32])).unwrap();
        let node = key("sv node");
        let genesis = Builder::for_ceremony(&ceremony, &address(&proved), "1", "").unwrap();
        let registration = genesis
            .validator_register(
                Some("alpha"),
                &genesis.prove("consensus", &extra).unwrap(),
                &genesis.prove("node", &node).unwrap(),
            )
            .unwrap()
            .sign(&[(0, &proved)])
            .unwrap();
        registration.verify(&chain, Some(&ceremony), None).unwrap();
        assert_eq!(
            registration
                .verify(&chain, None, None)
                .err()
                .unwrap()
                .code(),
            "InvalidSignature"
        );
    }
}

#[test]
fn a_name_is_registered_and_claimed_on_the_holders_authorization() {
    let (holder, claimant) = (key("holder"), key("claimant"));
    let register = builder(&holder, "1", "").name_register("alice").unwrap();
    let signed = register.sign(&[(0, &holder)]).unwrap();
    assert_eq!(read(&signed)["operation"]["name"], "alice");

    // The holder signs a permission for the claimant on its own device.
    let chain = chain();
    let permission = Authorization::new(
        &chain,
        "alice",
        &address(&holder),
        &address(&claimant),
        "2",
        1_000,
    )
    .unwrap();
    let entry = permission.entry(0, &holder).unwrap();
    let authorization = permission.with_entries(&format!("[{entry}]")).unwrap();
    assert_eq!(authorization.entries(), format!("[{entry}]"));
    authorization.check_current("2", "10").unwrap();

    let claim = builder(&claimant, "1", "")
        .name_claim(&authorization, "2", "10")
        .unwrap();
    let claimed = claim.sign(&[(0, &claimant)]).unwrap();
    assert_eq!(read(&claimed)["kind"], "name-claim");
    Signed::decode(&claimed.bytes()).unwrap();

    // The holder's nonce moved on: the permission is stale, and an expired one is refused.
    let stale = builder(&claimant, "1", "")
        .name_claim(&authorization, "3", "10")
        .err()
        .unwrap();
    assert_eq!(stale.code(), "BuildRefused");
    assert_eq!(stale.details()["problem"], "stale-authorization");
    assert_eq!(stale.details()["signedFor"], "2");
    let expired = authorization.check_current("2", "1000").unwrap_err();
    assert_eq!(expired.details()["problem"], "authorization-expired");

    // A signed permission by the key itself is the same as the member's entry.
    let by_keys = Authorization::new(
        &chain,
        "alice",
        &address(&holder),
        &address(&claimant),
        "2",
        1_000,
    )
    .unwrap()
    .sign(&[(0, &holder)])
    .unwrap();
    assert_eq!(by_keys.message(), authorization.message());
}

#[test]
fn an_authorization_crosses_wallets_as_json_and_the_claim_preview_names_it() {
    let (holder, claimant) = (key("json holder"), key("json claimant"));
    let chain = chain();
    let unsigned = Authorization::new(
        &chain,
        "alice",
        &address(&holder),
        &address(&claimant),
        "7",
        500,
    )
    .unwrap();
    // What the holder reads before signing names the name, both accounts, the nonce and the
    // expiry, and nothing of a signature.
    let preview: Value = serde_json::from_str(&unsigned.preview(&chain)).unwrap();
    assert_eq!(
        preview,
        json!({
            "kind": "name-authorization",
            "name": "alice",
            "holder": address(&holder),
            "claimant": address(&claimant),
            "holderNonce": "7",
            "expiry": 500,
        })
    );
    let signed = unsigned.sign(&[(0, &holder)]).unwrap();
    let text = signed.to_json(&chain);
    let carried: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(carried["holder"], json!(address(&holder)));
    assert_eq!(carried["entries"].as_array().unwrap().len(), 1);
    // The claimant's wallet reads it back to the same authorization.
    let again = Authorization::from_json(&chain, &text).unwrap();
    assert_eq!(again.message(), signed.message());
    assert_eq!(again.entries(), signed.entries());
    assert_eq!(again.holder(&chain), address(&holder));
    // A member it does not read, or no entry at all, is refused.
    let mut extra = carried.clone();
    extra["note"] = json!("x");
    assert_eq!(
        Authorization::from_json(&chain, &extra.to_string())
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    let mut empty = carried.clone();
    empty["entries"] = json!([]);
    assert!(Authorization::from_json(&chain, &empty.to_string()).is_err());

    // The claim's preview and its signed summary name what is claimed and from whom.
    let claim = builder(&claimant, "1", "")
        .name_claim(&again, "7", "10")
        .unwrap();
    assert_preview_is_the_signed_transaction(&claim, &claimant);
    let preview: Value = serde_json::from_str(&claim.preview("tice").unwrap()).unwrap();
    assert_eq!(
        preview["operation"],
        json!({
            "name": "alice",
            "holder": address(&holder),
            "holderNonce": "7",
            "expiry": 500,
        })
    );
}

#[test]
fn an_asset_transfer_is_built_under_the_asset_release_and_names_its_asset() {
    use iceroot_sdk_id::relay::MilestoneFacts;
    let (alice, bob) = (key("asset alice"), key("asset bob"));
    let asset = "ab".repeat(32);
    let outputs = json!([{ "address": address(&bob), "amount": "700" }]).to_string();
    // Before the asset release Heartwood's decoder refuses another asset, and nothing is built.
    let refused = builder(&alice, "1", "")
        .transfer_asset(&asset, &outputs)
        .unwrap_err();
    assert_eq!(refused.code(), "BuildRefused");
    assert_eq!(refused.details()["reason"], "asset_not_accepted");
    // The milestone in force turns it on.
    let released = builder(&alice, "1", "")
        .with_milestone(MilestoneFacts {
            assets: true,
            name_list_version: None,
            ..MilestoneFacts::default()
        })
        .unwrap();
    let draft = released.transfer_asset(&asset, &outputs).unwrap();
    let preview: Value = serde_json::from_str(&draft.preview("tice").unwrap()).unwrap();
    assert_eq!(preview["kind"], "transfer");
    assert_eq!(preview["operation"]["asset"], asset);
    assert_eq!(preview["operation"]["outputs"][0]["amount"], "700");
    // The fee floor is a ROOT transfer's of the same length.
    let root = builder(&alice, "1", "").transfer(&outputs).unwrap();
    assert_eq!(summary(&draft)["feeFloor"], summary(&root)["feeFloor"]);
    // A ROOT transfer's preview names no asset, as before.
    let root_preview: Value = serde_json::from_str(&root.preview("tice").unwrap()).unwrap();
    assert!(root_preview["operation"].get("asset").is_none());
    // The signed bytes read back the same, the asset named.
    let signed = draft.sign(&[(0, &alice)]).unwrap();
    let read = read(&signed);
    for member in SHARED {
        assert_eq!(read[member], preview[member], "{member}");
    }
    // The option gives the same transaction; the asset id of ROOT is the ROOT transfer.
    let by_option = builder(&alice, "1", r#"{"assets":true}"#)
        .transfer_asset(&asset, &outputs)
        .unwrap();
    assert_eq!(by_option.id(), draft.id());
    let as_root = builder(&alice, "1", "")
        .transfer_asset(&"0".repeat(64), &outputs)
        .unwrap();
    assert_eq!(as_root.id(), root.id());
    // An asset id that is not 64 lower-case hexadecimal digits is refused.
    for bad in ["AB".repeat(32), "ab".repeat(31), String::new()] {
        assert!(released.transfer_asset(&bad, &outputs).is_err(), "{bad}");
    }
    let option = Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone(),
        &address(&alice),
        "1",
        r#"{"assets":"yes"}"#,
    );
    assert_eq!(option.unwrap_err().code(), "InvalidArgument");
}

#[test]
fn the_milestone_sets_the_name_lists_a_registration_is_judged_by() {
    use iceroot_sdk_id::relay::MilestoneFacts;
    let alice = key("milestone names");
    let listed = builder(&alice, "1", "")
        .with_milestone(MilestoneFacts {
            assets: false,
            name_list_version: Some(1),
            ..MilestoneFacts::default()
        })
        .unwrap();
    listed.name_register("alice").unwrap();
    assert_eq!(
        listed.name_register("iceroot").unwrap_err().code(),
        "InvalidName"
    );
    // A version this release does not know builds nothing.
    let unknown = builder(&alice, "1", "").with_milestone(MilestoneFacts {
        assets: false,
        name_list_version: Some(99),
        ..MilestoneFacts::default()
    });
    assert!(unknown.is_err());
    // A milestone that sets no version keeps the builder's.
    builder(&alice, "1", "")
        .with_milestone(MilestoneFacts {
            assets: false,
            name_list_version: None,
            ..MilestoneFacts::default()
        })
        .unwrap()
        .name_register("alice")
        .unwrap();
}

#[test]
fn names_are_judged_by_the_lists_before_a_transaction_is_built() {
    let alice = key("names");
    let sender = builder(&alice, "1", "");
    for (name, reason) in [
        ("Alice", "bad_name"),
        ("", "bad_name"),
        ("iceroothq", "name_forbidden_substring"),
    ] {
        let error = sender.name_register(name).err().unwrap();
        assert_eq!(error.code(), "InvalidName", "{name}");
        assert_eq!(error.details()["reason"], reason, "{name}");
    }
}

#[cfg(feature = "validator-builders")]
#[test]
fn a_validator_is_registered_in_the_genesis_block_and_updated_later() {
    let chain = chain();
    let (operator, consensus, node) = (key("operator"), key("consensus"), key("node"));
    let nonce = hex_encode(&[7u8; 32]);
    let ceremony = Ceremony::new(&chain, &nonce).unwrap();
    assert_eq!(ceremony.id().len(), 64);
    assert_eq!(
        Ceremony::from_id(&chain, &ceremony.id()).unwrap().id(),
        ceremony.id()
    );

    let genesis = Builder::for_ceremony(&ceremony, &address(&operator), "1", "").unwrap();
    let registration = genesis
        .validator_register(
            Some("alpha"),
            &genesis.prove("consensus", &consensus).unwrap(),
            &genesis.prove("node", &node).unwrap(),
        )
        .unwrap();
    // No fee in the genesis block.
    assert_eq!(summary(&registration)["fee"], "0");
    let signed = registration.sign(&[(0, &operator)]).unwrap();
    assert_eq!(read(&signed)["kind"], "validator-register");
    // Nothing else is admitted there.
    let error = genesis.burn("1").err().unwrap();
    assert_eq!(error.code(), "BuildRefused");
    assert_eq!(error.details()["problem"], "not-in-genesis");

    // Later the consensus key is replaced, and the validator declares its reward sharing.
    let renewal = key("consensus two");
    let later = builder(&operator, "2", "");
    let update = later
        .validator_update("consensus", &later.prove("consensus", &renewal).unwrap())
        .unwrap();
    assert_eq!(summary(&update)["kind"], "validator-update");
    Signed::decode(&update.sign(&[(0, &operator)]).unwrap().bytes()).unwrap();
    let declare = builder(&operator, "3", "")
        .share_declare(500, 7, &address(&operator))
        .unwrap()
        .sign(&[(0, &operator)])
        .unwrap();
    assert_eq!(read(&declare)["operation"]["intervalDays"], 7);
}

#[test]
fn keys_are_proved_registered_and_rotated() {
    let (alice, second, fresh) = (key("keys alice"), key("keys second"), key("keys fresh"));
    let first = builder(&alice, "1", "");
    let registration = first
        .second_key_register(&first.prove("second", &second).unwrap())
        .unwrap();
    assert_eq!(summary(&registration)["kind"], "second-key-register");
    registration.sign(&[(0, &alice)]).unwrap();

    // Once the account has a second key, both sign.
    let rotating = builder(&alice, "2", r#"{"signers":[0,1]}"#);
    let rotation = rotating
        .key_rotate("account", &rotating.prove("account", &fresh).unwrap())
        .unwrap();
    let signed = rotation.sign(&[(0, &alice), (1, &second)]).unwrap();
    assert_eq!(read(&signed)["members"], json!([0, 1]));
    // Signing with one member short is refused.
    assert_eq!(
        rotation.sign(&[(0, &alice)]).err().unwrap().details()["problem"],
        "witness-members"
    );
    // A rotation names its target.
    assert_eq!(
        rotating.key_rotate("third", "{}").err().unwrap().code(),
        "InvalidArgument"
    );
}

#[test]
fn a_vote_of_twenty_validators_and_a_burn() {
    let voter = key("voter");
    let entries: Vec<Value> = (0..20u8)
        .map(|i| json!({ "validator": format!("v{}", char::from(b'a' + i)), "basisPoints": 500 }))
        .collect();
    let draft = builder(&voter, "1", "")
        .vote(&Value::Array(entries).to_string())
        .unwrap();
    let signed = draft.sign(&[(0, &voter)]).unwrap();
    let vote = read(&signed);
    assert_eq!(vote["operation"]["entries"].as_array().unwrap().len(), 20);
    assert_eq!(vote["operation"]["entries"][0]["basisPoints"], 500);

    let few = json!([{ "validator": "va", "basisPoints": 10_000 }]).to_string();
    let error = builder(&voter, "1", "").vote(&few).err().unwrap();
    assert_eq!(error.code(), "BuildRefused");
    let burned = builder(&voter, "2", "")
        .burn("100")
        .unwrap()
        .sign(&[(0, &voter)])
        .unwrap();
    assert_eq!(read(&burned)["operation"]["amount"], "100");
}

/// Heartwood Core's builder has no code for a memo or a name it refuses: the host gets a reason all
/// the same, never `null`.
#[test]
fn a_refused_memo_and_a_refused_name_have_a_reason() {
    let voter = key("reasons");
    let entries: Vec<Value> = (0..20u8)
        .map(|i| json!({ "validator": format!("V{}", char::from(b'a' + i)), "basisPoints": 500 }))
        .collect();
    let name = builder(&voter, "1", "")
        .vote(&Value::Array(entries).to_string())
        .err()
        .unwrap();
    let outputs = json!([{ "address": address(&voter), "amount": "1" }]).to_string();
    let memo = Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone(),
        &address(&voter),
        "1",
        &json!({ "memo": "m".repeat(256) }).to_string(),
    )
    .and_then(|builder| builder.transfer(&outputs))
    .err()
    .unwrap();
    for (error, reason) in [(name, "bad_name"), (memo, "memo_too_long")] {
        assert_eq!(error.code(), "BuildRefused");
        assert_eq!(error.details()["problem"], "builder");
        assert_eq!(error.details()["reason"], reason);
    }
}

#[test]
fn the_fee_is_the_floor_unless_chosen_and_never_below_it() {
    let alice = key("fees");
    let outputs = json!([{ "address": address(&alice), "amount": "1" }]).to_string();
    let floor = summary(&builder(&alice, "1", "").transfer(&outputs).unwrap())["feeFloor"]
        .as_str()
        .unwrap()
        .to_owned();
    let exact = format!(
        r#"{{"fee":{{"kind":"exact","amount":"{}"}}}}"#,
        floor.parse::<u128>().unwrap() + 1
    );
    assert_eq!(
        summary(&builder(&alice, "1", &exact).transfer(&outputs).unwrap())["fee"],
        (floor.parse::<u128>().unwrap() + 1).to_string()
    );
    let below = r#"{"fee":{"kind":"exact","amount":"1"}}"#;
    let error = builder(&alice, "1", below)
        .transfer(&outputs)
        .err()
        .unwrap();
    assert_eq!(error.code(), "FeeBelowFloor");
    assert_eq!(error.details()["floor"], floor);
    assert_eq!(error.details()["fee"], "1");
    // An unchecked fee is for making that refusal observable.
    let unchecked = r#"{"fee":{"kind":"unchecked","amount":"1"}}"#;
    assert_eq!(
        summary(&builder(&alice, "1", unchecked).transfer(&outputs).unwrap())["fee"],
        "1"
    );
    // An option that is misspelt is refused, not ignored.
    let error = Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone(),
        &address(&alice),
        "1",
        r#"{"signer":[0]}"#,
    )
    .err()
    .unwrap();
    assert_eq!(error.code(), "InvalidArgument");
    // Nonce 0 belongs to the genesis issuance.
    let error = Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone(),
        &address(&alice),
        "0",
        "",
    )
    .err()
    .unwrap();
    assert_eq!(error.details()["problem"], "nonce-zero");
}

#[test]
fn the_fee_schedule_is_read_from_the_nodes_answers() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../iceroot-sdk-api/tests/fixtures/v2");
    let text = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    // The example transfer of the fee route: 5,426 bytes, one signature.
    let expected = "40562500000000000";
    let from_fees =
        FeeScheduleHandle::from_next_block_fees(&text("network-fees.answer.json")).unwrap();
    assert_eq!(from_fees.floor("transfer", 5426, 1).unwrap(), expected);
    assert_eq!(from_fees.floor("TRANSFER", 5426, 1).unwrap(), expected);
    let from_configuration = FeeScheduleHandle::from_configuration(&text(
        "network-configuration.full-milestone.answer.json",
    ))
    .unwrap();
    assert_eq!(
        from_configuration.floor("transfer", 5426, 1).unwrap(),
        expected
    );
    // The schedule writes itself out and reads itself back.
    let again = FeeScheduleHandle::from_json(&from_fees.to_json()).unwrap();
    assert_eq!(again.to_json(), from_fees.to_json());
    // A ROOT burn pays nothing.
    assert_eq!(from_fees.floor("burn", 1000, 1).unwrap(), "0");
    // A configuration that lacks the fee values gives no schedule.
    let error = FeeScheduleHandle::from_configuration(&text("network-configuration.answer.json"))
        .err()
        .unwrap();
    assert_eq!(error.code(), "FeeUnavailable");
    assert_eq!(
        from_fees
            .floor("no-such-operation", 1, 1)
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
}

fn code(error: &BindingError) -> &'static str {
    error.code()
}

#[test]
fn an_argument_of_the_wrong_shape_is_an_invalid_argument() {
    let alice = key("shapes");
    let build = builder(&alice, "1", "");
    for outputs in [
        "[]",
        "{}",
        "not json",
        r#"[{"address":1}]"#,
        r#"[{"amount":"1"}]"#,
    ] {
        let error = build.transfer(outputs).err().unwrap();
        assert!(
            ["InvalidArgument", "BuildRefused"].contains(&code(&error)),
            "{outputs}: {error:?}"
        );
    }
    assert_eq!(build.burn("-1").err().unwrap().code(), "InvalidArgument");
    assert_eq!(build.burn("0").err().unwrap().code(), "BuildRefused");
    assert_eq!(
        Builder::new(
            &chain(),
            &FeeScheduleHandle::first_milestone(),
            "tice1",
            "1",
            ""
        )
        .err()
        .unwrap()
        .code(),
        "InvalidAddress"
    );
}

#[test]
fn text_that_is_not_canonical_is_refused_not_read_loosely() {
    let alice = key("canonical");
    let build = builder(&alice, "1", "");
    // Hexadecimal digits only: a sign inside a pair is no digit.
    assert_eq!(
        iceroot_sdk_bindings::id::hex_decode("+1+2", "x")
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    assert_eq!(
        iceroot_sdk_bindings::id::hex_decode("0aFf", "x").unwrap(),
        [10, 255]
    );
    // The base-unit text has no leading zero, for amounts, nonces and heights alike.
    for amount in ["0100", "00", "+5", "1.0", " 1"] {
        assert_eq!(
            build.burn(amount).err().unwrap().code(),
            "InvalidArgument",
            "{amount}"
        );
    }
    for nonce in ["001", "01", "+1"] {
        let error = Builder::new(
            &chain(),
            &FeeScheduleHandle::first_milestone(),
            &address(&alice),
            nonce,
            "",
        )
        .err()
        .unwrap();
        assert_eq!(error.code(), "InvalidArgument", "{nonce}");
    }
    assert_eq!(
        chain()
            .check_identity("027668", GENESIS)
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    // An asset id is lower-case hexadecimal.
    let upper = "AB".repeat(32);
    assert_eq!(
        iceroot_sdk_bindings::id::chain::check_asset_id(&upper)
            .unwrap_err()
            .code(),
        "InvalidAsset"
    );
}

#[test]
fn a_member_that_is_not_read_is_an_error() {
    let alice = key("strict");
    let outputs = json!([{ "address": address(&alice), "amount": "1", "memo": "x" }]).to_string();
    assert_eq!(
        builder(&alice, "1", "")
            .transfer(&outputs)
            .err()
            .unwrap()
            .code(),
        "InvalidArgument"
    );
    let floor_with_amount = r#"{"fee":{"kind":"floor","amount":"5"}}"#;
    assert_eq!(
        Builder::new(
            &chain(),
            &FeeScheduleHandle::first_milestone(),
            &address(&alice),
            "1",
            floor_with_amount,
        )
        .err()
        .unwrap()
        .code(),
        "InvalidArgument"
    );
    let schedule = r#"{"minFee":"1","witnessAllowance":3000,"addons":{}}"#;
    assert_eq!(
        FeeScheduleHandle::from_json(schedule).err().unwrap().code(),
        "InvalidArgument"
    );
}

const KEYSTORE_PARAMS: &str = r#"{"memoryKib":24576,"iterations":2,"parallelism":1}"#;

/// A keystore of the fixture phrase made by the writer, under a throwaway password.
fn stored_phrase(password: &str) -> Vec<u8> {
    iceroot_sdk_bindings::keystore::keystore_encrypt(
        &mut PHRASE.trim().as_bytes().to_vec(),
        &mut password.as_bytes().to_vec(),
        KEYSTORE_PARAMS,
    )
    .unwrap()
}

#[test]
fn a_keystore_opens_to_the_key_of_its_phrase_and_wipes_what_it_is_given() {
    let profile = the_profile();
    let stored = stored_phrase("throwaway password");
    for (account, index, passphrase) in [(0, 0, ""), (2, 5, "a passphrase")] {
        let mut password = b"throwaway password".to_vec();
        let mut secret = passphrase.as_bytes().to_vec();
        let opened = IdKey::from_keystore(
            &profile,
            &stored,
            &mut password,
            account,
            index,
            &mut secret,
            None,
        )
        .unwrap();
        assert!(password.iter().all(|byte| *byte == 0));
        assert!(secret.iter().all(|byte| *byte == 0));
        let direct = IdKey::from_phrase(
            &profile,
            PHRASE.trim().to_owned(),
            account,
            index,
            passphrase.to_owned(),
        )
        .unwrap();
        assert_eq!(opened.public_key().unwrap(), direct.public_key().unwrap());
        assert_eq!(
            opened.address(Hrp::Tice).unwrap(),
            direct.address(Hrp::Tice).unwrap()
        );
        assert_eq!(opened.path(), direct.path());
    }
}

#[test]
fn a_keystore_that_is_not_opened_gives_no_key_and_wipes_what_it_is_given() {
    let profile = the_profile();
    let stored = stored_phrase("throwaway password");
    let attempt = |password: &[u8], account: u32, ceiling: Option<u32>| {
        let mut password = password.to_vec();
        let mut passphrase = b"a passphrase".to_vec();
        let result = IdKey::from_keystore(
            &profile,
            &stored,
            &mut password,
            account,
            0,
            &mut passphrase,
            ceiling,
        );
        assert!(password.iter().all(|byte| *byte == 0));
        assert!(passphrase.iter().all(|byte| *byte == 0));
        result.map(|_| ()).unwrap_err().code().to_owned()
    };
    assert_eq!(
        attempt(b"wrong password", 0, None),
        "WrongPasswordOrCorrupt"
    );
    // An account that cannot be derived is refused before the keystore is opened: the wrong
    // password is not what the refusal names.
    assert_eq!(attempt(b"wrong password", u32::MAX, None), "InvalidPath");
    // A ceiling under the memory the keystore asks for refuses it before the derivation.
    assert_eq!(
        attempt(b"throwaway password", 0, Some(20_480)),
        "ParamsOutOfRange"
    );
}

#[test]
fn a_passphrase_that_a_call_has_wiped_gives_no_other_account() {
    let profile = the_profile();
    let phrase = || PHRASE.trim().as_bytes().to_vec();
    let mut passphrase = b"correct horse battery".to_vec();
    IdKey::from_phrase_secrets(&profile, &mut phrase(), 0, 0, &mut passphrase).unwrap();
    assert_eq!(passphrase, [0; 21], "the array of the first call is wiped");

    // Given again, the array would be the passphrase of 21 NUL characters: another account.
    let mut words = phrase();
    let again = IdKey::from_phrase_secrets(&profile, &mut words, 0, 0, &mut passphrase);
    assert!(words.iter().all(|byte| *byte == 0));
    let text = String::from_utf8(passphrase.clone()).unwrap();
    // The wrong password shows that the keystore is not opened for it.
    let stored = stored_phrase("throwaway password");
    let mut wrong = b"wrong password".to_vec();
    let from_keystore =
        IdKey::from_keystore(&profile, &stored, &mut wrong, 0, 0, &mut passphrase, None);
    assert!(wrong.iter().all(|byte| *byte == 0));
    let words = PHRASE.trim().to_owned();
    for refused in [
        again,
        from_keystore,
        IdKey::from_phrase(&profile, words, 0, 0, text.clone()),
        IdKey::from_phrase_bytes(&profile, &mut phrase(), 0, 0, text),
        IdKey::from_phrase_secrets(&profile, &mut phrase(), 0, 0, &mut [0]),
    ] {
        let refused = refused.err().unwrap();
        assert_eq!(refused.code(), "InvalidArgument");
        assert!(refused.message().contains("zero bytes only"), "{refused:?}");
    }
    // No passphrase stays no passphrase, and a NUL among other characters is a character.
    for mut good in [vec![], b"a\0b".to_vec(), b"\0a".to_vec()] {
        assert!(IdKey::from_phrase_secrets(&profile, &mut phrase(), 0, 0, &mut good).is_ok());
    }
}

/// The members a preview and the transaction signed from the same draft share.
const SHARED: [&str; 7] = ["id", "kind", "sender", "nonce", "fee", "memo", "operation"];

fn assert_preview_is_the_signed_transaction(draft: &Draft, signer: &IdKey) {
    let preview: Value = serde_json::from_str(&draft.preview("tice").unwrap()).unwrap();
    let signed = draft.sign(&[(0, signer)]).unwrap();
    // The decoded signed bytes, read by Heartwood's decoder from the wire form.
    let decoded = Signed::decode(&signed.bytes()).unwrap();
    let read = read(&decoded);
    for member in SHARED {
        assert_eq!(preview[member], read[member], "{member}");
    }
    assert_eq!(preview["id"], json!(draft.id()));
    assert_eq!(preview["feeFloor"], summary(draft)["feeFloor"]);
    // Nothing of a signature or the signing payload is in the preview.
    let text = preview.to_string();
    assert!(!text.contains(&hex_encode(&draft.signing_payload())));
    assert!(preview.get("signature").is_none() && preview.get("signingPayload").is_none());
}

#[test]
fn the_preview_of_a_draft_is_what_the_signed_bytes_decode_to() {
    let alice = key("preview alice");
    let bob = key("preview bob");
    let carol = key("preview carol");
    // A transfer to two recipients with a memo.
    let outputs = json!([
        { "address": address(&bob), "amount": "1000000000000000000" },
        { "address": address(&carol), "amount": "1" },
    ])
    .to_string();
    let transfer = builder(&alice, "1", r#"{"memo":"rent"}"#)
        .transfer(&outputs)
        .unwrap();
    assert_preview_is_the_signed_transaction(&transfer, &alice);
    let preview: Value = serde_json::from_str(&transfer.preview("tice").unwrap()).unwrap();
    assert_eq!(preview["kind"], "transfer");
    assert_eq!(preview["memo"], "rent");
    assert_eq!(preview["sender"], json!(address(&alice)));
    assert_eq!(preview["operation"]["outputs"][1]["amount"], "1");
    assert_eq!(
        preview["operation"]["outputs"][0]["address"],
        json!(address(&bob))
    );

    // A very large amount in base units (a trillion ROOT), where the smallest was above.
    let largest =
        json!([{ "address": address(&bob), "amount": "1000000000000000000000000000000" }]);
    let big = builder(&alice, "2", "")
        .transfer(&largest.to_string())
        .unwrap();
    assert_preview_is_the_signed_transaction(&big, &alice);

    // A burn, a vote, a name and a declaration, where the builders exist.
    assert_preview_is_the_signed_transaction(&builder(&alice, "3", "").burn("5").unwrap(), &alice);
    let entries: Vec<Value> = (0..20u8)
        .map(|i| json!({ "validator": format!("v{}", char::from(b'a' + i)), "basisPoints": 500 }))
        .collect();
    let vote = builder(&alice, "4", "")
        .vote(&Value::Array(entries).to_string())
        .unwrap();
    assert_preview_is_the_signed_transaction(&vote, &alice);
    let name = builder(&alice, "5", "").name_register("alice").unwrap();
    assert_preview_is_the_signed_transaction(&name, &alice);
    #[cfg(feature = "validator-builders")]
    {
        let share = builder(&alice, "6", "")
            .share_declare(500, 7, &address(&bob))
            .unwrap();
        assert_preview_is_the_signed_transaction(&share, &alice);
    }

    // The address text follows the prefix asked for; a bad prefix is refused.
    let ice: Value = serde_json::from_str(&transfer.preview("ice").unwrap()).unwrap();
    assert!(ice["sender"].as_str().unwrap().starts_with("ice1"));
    assert_eq!(
        transfer.preview("btc").unwrap_err().code(),
        "InvalidArgument"
    );
}

#[test]
fn offline_transfer_round_trips_without_a_network_session() {
    use iceroot_sdk_bindings::id::{api::Session, indexer::IndexerSession};
    use iceroot_sdk_id::relay;
    let hash = "ab".repeat(32);
    let file = json!({"name":"offline-payout","chainId":70101,"hrp":"ice",
        "genesisHash":hash,"epoch":"2026-01-01T00:00:00Z","slip44":1,
        "token":{"symbol":"ROOT","decimals":18}})
    .to_string();
    let p = Profile::id_offline("70101", &hash, Hrp::Ice).unwrap();
    assert!(p.endpoints().relays.is_empty() && p.endpoints().indexer.is_none());
    let chain = IdChainHandle::load(&p, &file).unwrap();
    assert!(Session::new(&p, "offline-payout").is_err());
    assert!(IndexerSession::new(&p, "offline-payout").is_err());
    assert!(relay::pin_of_chain(chain.chain()).is_err());
    assert!(profile::from_json(&chain.profile_json()).is_err());
    assert!(profile::from_json(&profile::to_json(&p.clone().with_id("custom"))).is_err());
    assert!(IdChainHandle::load(&the_profile(), &file).is_err());
    assert!(Profile::id_offline("70101", &hash, Hrp::Tice).is_err());
    let pool = key("offline pool");
    let sender = pool.address(Hrp::Ice).unwrap();
    let other = Profile::id_offline("70101", GENESIS, Hrp::Ice).unwrap();
    let wrong = IdChainHandle::load(&other, &file.replace(&hash, GENESIS)).unwrap();
    let recipient = key("recipient").address(Hrp::Ice).unwrap();
    let mut transfers = Vec::new();
    for amount in ["118", "120"] {
        let outputs = json!([{"address":recipient, "amount":amount}]);
        let nonce = (transfers.len() + 1).to_string();
        let draft = Builder::new(
            &chain,
            &FeeScheduleHandle::first_milestone(),
            &sender,
            &nonce,
            r#"{"memo":"payout rehearsal"}"#,
        )
        .unwrap()
        .transfer(&outputs.to_string())
        .unwrap();
        let signed = draft.sign(&[(0, &pool)]).unwrap();
        let decoded = Signed::decode(&signed.bytes()).unwrap();
        decoded.verify_signers(&chain, &[(0, &pool)]).unwrap();
        assert!(decoded.verify_signers(&wrong, &[(0, &pool)]).is_err());
        let view: Value = serde_json::from_str(&decoded.summary("ice").unwrap()).unwrap();
        assert_eq!(view["id"], draft.id());
        assert_eq!(view["sender"], sender);
        assert_eq!(view["memo"], "payout rehearsal");
        assert_eq!(view["nonce"], nonce);
        assert_eq!(view["carriedKey"], transfers.is_empty());
        assert_eq!(view["operation"]["outputs"], outputs);
        assert!(!transfers.contains(&draft.id()));
        transfers.push(draft.id());
    }
}
