//! The builders of the asset group and of the validator resignation through the bindings: each
//! is built, previewed, signed and read back by Heartwood's decoder under the milestone's rules,
//! the preview and the summary of the signed bytes agree, and the guards refuse what they must.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use iceroot_sdk::Profile;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_bindings::id::build::{Builder, Draft, Signed};
use iceroot_sdk_bindings::id::chain::{FeeScheduleHandle, IdChainHandle};
use iceroot_sdk_bindings::id::hex_encode;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::id::offer::{Offer, SignedOffer, hash_lock, new_secret};
use iceroot_sdk_bindings::profile;
use iceroot_sdk_id::relay::MilestoneFacts;
use iceroot_sdk_id::wire::{SeedbedFeatures, TimeLockBounds};
use serde_json::{Value, json};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
const SHARED: [&str; 7] = ["id", "kind", "sender", "nonce", "fee", "memo", "operation"];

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

fn chain() -> IdChainHandle {
    let network = format!(
        r#"{{"name":"iceroot-devnet","chainId":27668,"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    );
    IdChainHandle::load(&the_profile(), &network).unwrap()
}

fn key(label: &str) -> IdKey {
    use sha2::{Digest, Sha256};
    let mut seed = Sha256::digest(format!("sdk asset test key/{label}").as_bytes()).to_vec();
    IdKey::from_seed(&mut seed).unwrap()
}

fn address(key: &IdKey) -> String {
    key.address(Hrp::Tice).unwrap()
}

fn all_on() -> MilestoneFacts {
    MilestoneFacts {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        assets: true,
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: u32::MAX / 8,
        }),
        ..MilestoneFacts::default()
    }
}

fn builder_with(sender: &IdKey, nonce: &str, options: &str, facts: MilestoneFacts) -> Builder {
    Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone_with_asset_release().unwrap(),
        &address(sender),
        nonce,
        options,
    )
    .unwrap()
    .with_milestone(facts)
    .unwrap()
}

fn builder(sender: &IdKey, nonce: &str) -> Builder {
    builder_with(sender, nonce, "", all_on())
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// Signs `draft`, and holds the preview, the signed bytes' summary (read under the milestone's
/// rules) and the draft to the same words; returns the signed transaction's summary.
fn round_trip(draft: &Draft, signer: &IdKey) -> Value {
    let preview = json_of(&draft.preview_for("tice", Some(signer)).unwrap());
    let signed = draft.sign(&[(0, signer)]).unwrap();
    let decoded = Signed::decode_under(&signed.bytes(), &all_on()).unwrap();
    let summary = json_of(&decoded.summary("tice").unwrap());
    for member in SHARED {
        assert_eq!(preview[member], summary[member], "{member}");
    }
    assert_eq!(summary["id"], draft.id());
    // The signature verifies under the chain's scope.
    decoded.verify(&chain(), None, Some(signer)).unwrap();
    summary
}

#[cfg(feature = "validator-builders")]
#[test]
fn a_validator_resignation_has_no_fee_and_reads_back() {
    let validator = key("validator");
    for (kind, text) in [
        ("temporary", "temporary"),
        ("permanent", "permanent"),
        ("revoke", "revoke"),
    ] {
        let draft = builder(&validator, "5").validator_resign(kind).unwrap();
        assert_eq!(json_of(&draft.summary())["feeFloor"], "0");
        let read = round_trip(&draft, &validator);
        assert_eq!(read["kind"], "validator-resign");
        assert_eq!(read["operation"]["kind"], text);
    }
    assert_eq!(
        builder(&validator, "5")
            .validator_resign("forever")
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
}

#[test]
fn an_asset_is_created_distributed_and_changed() {
    let (alice, bob) = (key("creator"), key("holder"));
    let spec = json!({
        "name": "Gold Coin",
        "symbol": "GOLD",
        "decimals": 6,
        "supply": "1000000000",
        "metadata": { "uri": "https://example.org/gold.json", "contentHash": "ab".repeat(32) },
        "distribution": [{ "address": address(&bob), "amount": "250" }],
    })
    .to_string();
    let create = builder(&alice, "3").asset_create(&spec).unwrap();
    let id = create.created_asset().unwrap();
    assert_eq!(id.len(), 64);
    let read = round_trip(&create, &alice);
    assert_eq!(read["kind"], "asset-create");
    assert_eq!(read["operation"]["symbol"], "GOLD");
    assert_eq!(read["operation"]["supply"], "1000000000");
    assert_eq!(read["operation"]["creatorRemainder"], "999999750");
    assert_eq!(read["operation"]["distribution"][0]["amount"], "250");
    // The creation fee is the 75 ROOT surcharge on top of the size term.
    let floor: u128 = json_of(&create.summary())["feeFloor"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(floor >= 75 * 10u128.pow(18));
    // Another sender or nonce gives another id; every other operation has none.
    let again = builder(&alice, "4").asset_create(&spec).unwrap();
    assert_ne!(again.created_asset().unwrap(), id);
    assert!(
        builder(&alice, "3")
            .burn_asset(&id, "5")
            .unwrap()
            .created_asset()
            .is_none()
    );

    // A bad spec is refused, whichever field.
    for bad in [
        json!({ "name": "", "symbol": "GOLD", "decimals": 6, "supply": "1" }),
        json!({ "name": "x", "symbol": "gold", "decimals": 6, "supply": "1" }),
        json!({ "name": "x", "symbol": "GOLD", "decimals": 40, "supply": "1" }),
        json!({ "name": "x", "symbol": "GOLD", "decimals": 6, "supply": "0" }),
        json!({ "name": "x", "symbol": "GOLD", "decimals": 6, "supply": "1", "extra": 1 }),
    ] {
        assert!(
            builder(&alice, "3").asset_create(&bad.to_string()).is_err(),
            "{bad}"
        );
    }

    // Metadata: set, then remove.
    let update = builder(&alice, "4")
        .asset_metadata_update(
            &id,
            &json!({ "uri": "https://example.org/v2.json", "contentHash": "cd".repeat(32) })
                .to_string(),
        )
        .unwrap();
    let read = round_trip(&update, &alice);
    assert_eq!(read["operation"]["asset"], id);
    assert_eq!(
        read["operation"]["metadata"]["uri"],
        "https://example.org/v2.json"
    );
    let removed = builder(&alice, "4")
        .asset_metadata_update(&id, "null")
        .unwrap();
    assert!(round_trip(&removed, &alice)["operation"]["metadata"].is_null());
}

#[test]
fn the_authority_of_an_asset_moves_by_proposal_and_acceptance() {
    let (alice, bob) = (key("authority a"), key("authority b"));
    let asset = "cd".repeat(32);
    let propose = builder(&alice, "6")
        .authority_propose(&asset, &address(&bob))
        .unwrap();
    let read = round_trip(&propose, &alice);
    assert_eq!(read["kind"], "authority-propose");
    assert_eq!(read["operation"]["holder"], address(&bob));
    for (kind, draft) in [
        (
            "authority-accept",
            builder(&bob, "2").authority_accept(&asset),
        ),
        (
            "authority-cancel",
            builder(&alice, "7").authority_cancel(&asset),
        ),
        (
            "authority-renounce",
            builder(&alice, "7").authority_renounce(&asset),
        ),
    ] {
        let signer = if kind == "authority-accept" {
            &bob
        } else {
            &alice
        };
        let read = round_trip(&draft.unwrap(), signer);
        assert_eq!(read["kind"], kind);
        assert_eq!(read["operation"]["asset"], asset);
        assert_eq!(read["operation"]["role"], 0);
    }
}

#[test]
fn a_burn_of_a_native_asset_and_an_exit_are_different_things() {
    let alice = key("burner");
    let asset = "ef".repeat(32);
    let burn = builder(&alice, "9").burn_asset(&asset, "12").unwrap();
    assert_eq!(round_trip(&burn, &alice)["operation"]["amount"], "12");
    // ROOT's burn costs nothing; a native asset's burn pays the size term only.
    let root = builder(&alice, "9")
        .burn_asset(&"0".repeat(64), "12")
        .unwrap();
    assert_eq!(json_of(&root.summary())["feeFloor"], "0");

    // An exit needs the destination in the memo, and ROOT never exits.
    let no_memo = builder(&alice, "9").asset_exit(&asset, "5").unwrap_err();
    assert_eq!(no_memo.code(), "BuildRefused");
    let with_memo = builder_with(&alice, "9", r#"{"memo":"bridge:0xabc"}"#, all_on());
    let exit = with_memo.asset_exit(&asset, "5").unwrap();
    let read = round_trip(&exit, &alice);
    assert_eq!(read["kind"], "asset-exit");
    assert_eq!(read["memo"], "bridge:0xabc");
    assert_eq!(read["operation"]["amount"], "5");
    assert!(with_memo.asset_exit(&"0".repeat(64), "5").is_err());
}

#[test]
fn time_locks_are_opened_and_claimed_by_their_ids() {
    let (alice, bob) = (key("time alice"), key("time bob"));
    let asset = "12".repeat(32);
    let entries = json!([
        { "address": address(&bob), "amount": "400", "unlockSlot": 1000 },
        { "address": address(&alice), "amount": "300", "unlockSlot": 2000 },
    ])
    .to_string();
    let lock = builder(&alice, "11")
        .time_lock_transfer(&asset, &entries)
        .unwrap();
    let ids = json_of(&lock.escrow_ids());
    assert_eq!(ids.as_array().unwrap().len(), 2);
    let read = round_trip(&lock, &alice);
    assert_eq!(read["kind"], "time-lock-transfer");
    assert_eq!(read["operation"]["entries"][1]["unlockSlot"], 2000);
    // The fee grows with the entries: 1 ROOT each.
    let one = builder(&alice, "11")
        .time_lock_transfer(
            &asset,
            &json!([{ "address": address(&bob), "amount": "400", "unlockSlot": 1000 }]).to_string(),
        )
        .unwrap();
    let floor = |draft: &Draft| -> u128 {
        json_of(&draft.summary())["feeFloor"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    };
    assert!(floor(&lock) > floor(&one));
    assert!(floor(&one) >= 10u128.pow(18));

    let claim = builder(&bob, "2")
        .time_lock_claim(&asset, &ids.to_string())
        .unwrap();
    let read = round_trip(&claim, &bob);
    assert_eq!(read["operation"]["ids"], ids);
    // No ids, a repeated id and a malformed id are refused.
    for bad in [
        "[]".to_owned(),
        json!([ids[0], ids[0]]).to_string(),
        json!(["zz"]).to_string(),
        "{}".to_owned(),
    ] {
        assert!(
            builder(&bob, "2").time_lock_claim(&asset, &bad).is_err(),
            "{bad}"
        );
    }
    // Empty and over-long entry lists are refused.
    assert!(
        builder(&alice, "11")
            .time_lock_transfer(&asset, "[]")
            .is_err()
    );
    // The unlock slot cannot pass the last slot.
    let late = json!([{ "address": address(&bob), "amount": "1", "unlockSlot": u32::MAX }]);
    assert!(
        builder(&alice, "11")
            .time_lock_transfer(&asset, &late.to_string())
            .is_err()
    );
}

#[test]
fn a_hash_lock_is_opened_claimed_and_refunded() {
    let (alice, bob) = (key("htlc alice"), key("htlc bob"));
    let asset = "34".repeat(32);
    let secret = new_secret().unwrap();
    assert_eq!(secret.len(), 64);
    let lock_hash = hash_lock(&secret).unwrap();
    let open = builder(&alice, "13")
        .htlc_lock(&asset, &address(&bob), "99", &lock_hash, 5000)
        .unwrap();
    let read = round_trip(&open, &alice);
    assert_eq!(read["kind"], "htlc-lock");
    assert_eq!(read["operation"]["hashLock"], lock_hash);
    // The lock's id is the transaction's own.
    assert_eq!(json_of(&open.escrow_ids()), json!([open.id()]));
    let claim = builder(&bob, "2")
        .htlc_claim(&asset, &open.id(), &secret)
        .unwrap();
    let read = round_trip(&claim, &bob);
    assert_eq!(read["operation"]["secret"], secret);
    assert_eq!(read["operation"]["lockId"], open.id());
    let refund = builder(&alice, "14")
        .htlc_refund(&asset, &open.id())
        .unwrap();
    assert_eq!(
        round_trip(&refund, &alice)["operation"]["lockId"],
        open.id()
    );
    // A secret that is not 32 bytes and a zero amount are refused.
    assert!(
        builder(&bob, "2")
            .htlc_claim(&asset, &open.id(), "00")
            .is_err()
    );
    assert!(
        builder(&alice, "13")
            .htlc_lock(&asset, &address(&bob), "0", &lock_hash, 5000)
            .is_err()
    );
    assert!(hash_lock("00").is_err());
}

fn the_offer(maker: &IdKey) -> String {
    json!({
        "maker": address(maker),
        "give": { "asset": "56".repeat(32), "amount": "1000" },
        "want": { "asset": "00".repeat(32), "amount": "7" },
        "expiryHeight": 9000,
        "makerNonce": "4",
    })
    .to_string()
}

#[test]
fn a_swap_is_an_offer_signed_by_the_maker_and_taken() {
    let (maker, taker) = (key("swap maker"), key("swap taker"));
    let offer = Offer::new(&chain(), &the_offer(&maker)).unwrap();
    assert_eq!(offer.id().len(), 64);
    let signed = offer.sign(&[(0, &maker)], false).unwrap();
    signed.verify(Some(&maker), None).unwrap();
    // The wrong key does not verify, and there is no carried key to fall back on.
    assert_eq!(
        signed.verify(Some(&taker), None).unwrap_err().code(),
        "InvalidSignature"
    );
    assert_eq!(
        signed.verify(None, None).unwrap_err().code(),
        "InvalidSignature"
    );
    // The offer file and the bytes both read back to the same offer.
    let file = signed.to_file();
    let from_file = SignedOffer::from_file(&chain(), &file).unwrap();
    assert_eq!(from_file.to_bytes(), signed.to_bytes());
    assert_eq!(from_file.to_file(), file);
    let from_bytes = SignedOffer::from_bytes(&chain(), &signed.to_bytes()).unwrap();
    assert_eq!(from_bytes.summary(), signed.summary());
    let summary = json_of(&signed.summary());
    assert_eq!(summary["maker"], address(&maker));
    assert_eq!(summary["give"]["amount"], "1000");
    assert_eq!(summary["makerNonce"], "4");
    // A damaged file is refused with the specification's code.
    let damaged = file.replace("\"version\":1", "\"version\":2");
    let error = SignedOffer::from_file(&chain(), &damaged).unwrap_err();
    assert_eq!(error.code(), "BuildRefused");

    // The taker builds the swap; the maker cannot take its own offer.
    let swap = builder(&taker, "2").swap(&from_file).unwrap();
    let read = round_trip(&swap, &taker);
    assert_eq!(read["kind"], "swap");
    assert_eq!(read["operation"]["offer"]["maker"], address(&maker));
    assert_eq!(read["operation"]["offer"]["want"]["amount"], "7");
    assert_eq!(read["operation"]["offer"]["id"], offer.id());
    assert!(builder(&maker, "5").swap(&from_file).is_err());

    // A witness made elsewhere is put together with the offer.
    let entry = offer.witness(0, &maker, false).unwrap();
    let assembled = offer
        .with_witness(&json!([json_of(&entry)]).to_string())
        .unwrap();
    assembled.verify(Some(&maker), None).unwrap();
}

/// A number that is refused is refused for what is wrong with it, and every number of an offer's
/// terms is read by the one rule: decimal text with no sign and no leading zero.
#[test]
fn a_refused_number_is_told_what_is_wrong_with_it() {
    let alice = key("numbers");
    // 2^128 is a decimal integer without a sign or a leading zero: it is only too large.
    let too_large = "340282366920938463463374607431768211456";
    let form = "is not a decimal integer without a sign or a leading zero";
    for (amount, reason) in [
        (json!(too_large), "is out of range"),
        (json!("9".repeat(60)), "is out of range"),
        (json!(5), "is not a string"),
        (json!("05"), form),
        (json!("-5"), form),
        (json!("5.0"), form),
        (json!(""), form),
    ] {
        let outputs = json!([{ "address": address(&alice), "amount": amount }]).to_string();
        let error = builder(&alice, "1").transfer(&outputs).unwrap_err();
        assert_eq!(error.code(), "InvalidArgument");
        assert_eq!(error.message(), format!("amount {reason}"), "{amount}");
    }
    let with = |path: &[&str], value: &str| {
        let mut terms = json_of(&the_offer(&alice));
        let place = path.iter().fold(&mut terms, |at, name| &mut at[*name]);
        *place = json!(value);
        Offer::new(&chain(), &terms.to_string())
    };
    for (path, value, message) in [
        (
            &["give", "amount"][..],
            too_large,
            "the amount of give is out of range".to_owned(),
        ),
        (
            &["want", "amount"][..],
            "07",
            format!("the amount of want {form}"),
        ),
        (&["makerNonce"][..], "05", format!("makerNonce {form}")),
        (
            &["makerNonce"][..],
            "18446744073709551616",
            "makerNonce is out of range".to_owned(),
        ),
    ] {
        let error = with(path, value)
            .err()
            .unwrap_or_else(|| panic!("{path:?} took {value}"));
        assert_eq!(error.code(), "InvalidArgument");
        assert_eq!(error.message(), message);
    }
    // Where a JSON number may be given too, one that is refused is not told that it is no string.
    for (allowance, reason) in [
        (json!(-1), "is not a whole number of at most 2^64 - 1"),
        (json!(1.5), "is not a whole number of at most 2^64 - 1"),
        (json!("05"), form),
    ] {
        let schedule = json!({ "minFee": "1", "witnessAllowance": allowance }).to_string();
        let error = FeeScheduleHandle::from_json(&schedule).err().unwrap();
        assert_eq!(error.message(), format!("witnessAllowance {reason}"));
    }
    with(&["makerNonce"], "0").unwrap();
    with(&["makerNonce"], "18446744073709551615").unwrap();
}

#[test]
fn what_the_milestone_has_not_switched_on_is_not_built() {
    let alice = key("switches");
    let asset = "78".repeat(32);
    // Before the asset release nothing of the group is built, as the node would refuse it.
    let off = builder_with(&alice, "1", "", MilestoneFacts::default());
    for result in [
        off.burn_asset(&asset, "1"),
        off.authority_renounce(&asset),
        off.htlc_refund(&asset, &"00".repeat(32)),
    ] {
        let error = result.unwrap_err();
        assert_eq!(error.code(), "BuildRefused");
    }
    // The assets switch alone does not turn on locks or swaps.
    let mut facts = all_on();
    facts.seedbed.time_locks = false;
    facts.seedbed.htlc = false;
    facts.seedbed.swaps = false;
    let assets_only = builder_with(&alice, "1", "", facts);
    assets_only.burn_asset(&asset, "1").unwrap();
    assert!(assets_only.htlc_refund(&asset, &"00".repeat(32)).is_err());
    assert!(
        assets_only
            .time_lock_claim(&asset, &json!(["00".repeat(32)]).to_string())
            .is_err()
    );
}

#[test]
fn a_transaction_of_the_group_is_read_only_under_the_milestones_rules() {
    let alice = key("rules");
    let asset = "9a".repeat(32);
    let draft = builder(&alice, "2").burn_asset(&asset, "3").unwrap();
    let signed = draft.sign(&[(0, &alice)]).unwrap();
    // The fresh genesis's rules do not know the type; the milestone's do.
    assert!(Signed::decode(&signed.bytes()).is_err());
    assert!(Signed::decode_under(&signed.bytes(), &all_on()).is_ok());
    assert!(Signed::decode_under(&signed.bytes(), &MilestoneFacts::default()).is_err());
}

#[test]
fn the_surcharges_of_the_asset_release_come_from_the_nodes_answers() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../iceroot-sdk-api/tests/fixtures/v2");
    let mut fees: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("network-fees.answer.json")).unwrap(),
    )
    .unwrap();
    // The release's schedule at the first milestone's base rate: the node's answer names the
    // thirteen operations, and the schedule built from it floors them as the specification does.
    let reference = FeeScheduleHandle::first_milestone_with_asset_release().unwrap();
    let addon = json_of(&reference.to_json())["addonBytes"].clone();
    for name in [
        "ASSET_CREATE",
        "ASSET_METADATA_UPDATE",
        "AUTHORITY_PROPOSE",
        "AUTHORITY_ACCEPT",
        "AUTHORITY_CANCEL",
        "AUTHORITY_RENOUNCE",
        "TIME_LOCK_TRANSFER",
        "TIME_LOCK_CLAIM",
        "HTLC_LOCK",
        "HTLC_CLAIM",
        "HTLC_REFUND",
        "SWAP",
        "ASSET_EXIT",
    ] {
        assert!(
            addon.get(name).is_some(),
            "{name} is in the written schedule"
        );
        fees["fees"]["add_on_bytes"][name] = addon[name].clone();
    }
    let from_fees = FeeScheduleHandle::from_next_block_fees(&fees.to_string()).unwrap();
    for kind in [
        "asset-create",
        "authority-accept",
        "htlc-lock",
        "asset-exit",
    ] {
        assert_eq!(
            from_fees.floor(kind, 400, 1).unwrap(),
            reference.floor(kind, 400, 1).unwrap(),
            "{kind}"
        );
    }
    // Creating an asset costs 75 ROOT more than a transaction of its size alone.
    let size_only = FeeScheduleHandle::first_milestone()
        .floor("asset-exit", 400, 1)
        .unwrap();
    let create = from_fees.floor("asset-create", 400, 1).unwrap();
    assert_eq!(
        create.parse::<u128>().unwrap() - size_only.parse::<u128>().unwrap(),
        75 * 10u128.pow(18)
    );
    // The schedule written out and read back keeps the surcharges.
    let again = FeeScheduleHandle::from_json(&from_fees.to_json()).unwrap();
    assert_eq!(again.to_json(), from_fees.to_json());
    // A network that does not list them (before the release) leaves them at nothing.
    let before = FeeScheduleHandle::from_next_block_fees(
        &std::fs::read_to_string(dir.join("network-fees.answer.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(before.floor("asset-create", 400, 1).unwrap(), size_only);
}

/// The id of `key`, as the previews of the key operations write it.
fn key_id(key: &IdKey) -> String {
    json_of(&key.identity().unwrap())["keyId"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn the_preview_and_the_summary_of_a_burn_name_the_asset() {
    let alice = key("burn preview");
    let asset = "cd".repeat(32);
    let native = builder(&alice, "3").burn_asset(&asset, "5").unwrap();
    let read = round_trip(&native, &alice);
    assert_eq!(read["operation"]["asset"], asset.as_str());
    assert_eq!(read["operation"]["amount"], "5");
    // A holder confirming the preview reads the same words before signing.
    let preview = json_of(&native.preview_for("tice", Some(&alice)).unwrap());
    assert_eq!(preview["operation"]["asset"], asset.as_str());
    // The burn of ROOT reads as it always has: no asset member.
    let root = round_trip(&builder(&alice, "3").burn("5").unwrap(), &alice);
    assert_eq!(root["operation"], json!({ "amount": "5" }));
    let zero = builder(&alice, "3")
        .burn_asset(&"0".repeat(64), "5")
        .unwrap();
    assert_eq!(round_trip(&zero, &alice)["operation"], root["operation"]);
}

#[test]
fn the_key_operations_read_back_with_their_keys() {
    let account = key("keyops account");
    let (extra, fresh) = (key("keyops extra"), key("keyops fresh"));

    // A second key: the id of the key that will be registered.
    let plain = builder(&account, "1");
    let second = plain
        .second_key_register(&plain.prove("second", &extra).unwrap())
        .unwrap();
    let read = round_trip(&second, &account);
    assert_eq!(read["kind"], "second-key-register");
    assert_eq!(read["operation"], json!({ "keyId": key_id(&extra) }));

    // A rotation: the target and the id of the new key; the proof is not part of the words.
    let both = builder_with(&account, "2", r#"{"signers":[0,1]}"#, all_on());
    for (target, new_key) in [("account", &fresh), ("second", &extra)] {
        let rotation = both
            .key_rotate(target, &both.prove(target, new_key).unwrap())
            .unwrap();
        let preview = json_of(&rotation.preview_for("tice", Some(&account)).unwrap());
        let signed = rotation.sign(&[(0, &account), (1, &extra)]).unwrap();
        let decoded = Signed::decode_under(&signed.bytes(), &all_on()).unwrap();
        let summary = json_of(&decoded.summary("tice").unwrap());
        let words = json!({ "target": target, "newKeyId": key_id(new_key) });
        assert_eq!(summary["kind"], "key-rotate");
        assert_eq!(summary["operation"], words);
        assert_eq!(preview["operation"], words);
    }

    // A multisig registration: the threshold and the member key ids in the member numbering.
    let (one, two, three) = (key("keyops one"), key("keyops two"), key("keyops three"));
    let members = json!([
        hex_encode(&one.public_key().unwrap()),
        hex_encode(&two.public_key().unwrap()),
        hex_encode(&three.public_key().unwrap()),
    ])
    .to_string();
    let registration = builder(&account, "3")
        .multisig_register(2, &members)
        .unwrap();
    let read = round_trip(&registration, &account);
    assert_eq!(read["kind"], "multisig-register");
    assert_eq!(
        read["operation"],
        json!({
            "threshold": 2,
            "memberCount": 3,
            "members": [key_id(&one), key_id(&two), key_id(&three)],
        })
    );
}

#[cfg(feature = "validator-builders")]
#[test]
fn a_validators_registration_and_key_update_read_back_with_their_keys() {
    let validator = key("keyops validator");
    let (consensus, node) = (key("keyops consensus"), key("keyops node"));
    let plain = builder(&validator, "4");
    let registration = plain
        .validator_register(
            Some("alpha"),
            &plain.prove("consensus", &consensus).unwrap(),
            &plain.prove("node", &node).unwrap(),
        )
        .unwrap();
    let read = round_trip(&registration, &validator);
    assert_eq!(read["kind"], "validator-register");
    assert_eq!(
        read["operation"],
        json!({
            "name": "alpha",
            "consensusKeyId": key_id(&consensus),
            "nodeKeyId": key_id(&node),
        })
    );
    let update = plain
        .validator_update("node", &plain.prove("node", &consensus).unwrap())
        .unwrap();
    let read = round_trip(&update, &validator);
    assert_eq!(
        read["operation"],
        json!({ "slot": "node", "keyId": key_id(&consensus) })
    );
}

#[test]
fn the_expiry_and_minimum_checks_are_made_before_anything_is_built() {
    let alice = key("checks");
    let facts = MilestoneFacts {
        htlc_min_lock_blocks: Some(10),
        ..all_on()
    };
    let with_facts = builder_with(&alice, "2", "", facts);
    with_facts.check_htlc_expiry("100", 110).unwrap();
    let refused = with_facts.check_htlc_expiry("100", 109).unwrap_err();
    assert_eq!(refused.code(), "BuildRefused");
    assert_eq!(
        with_facts
            .check_htlc_expiry("later", 109)
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
    // Without the milestone's facts nothing is checked, as for the time-lock minimum.
    let bare = Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone_with_asset_release().unwrap(),
        &address(&alice),
        "2",
        "",
    )
    .unwrap();
    bare.check_htlc_expiry("100", 100).unwrap();
    // An offer is open while the next block is below its expiry.
    Builder::check_offer_expiry("100", 101).unwrap();
    assert_eq!(
        Builder::check_offer_expiry("100", 100).unwrap_err().code(),
        "BuildRefused"
    );
}

#[test]
fn a_burn_of_root_below_the_networks_minimum_is_refused_before_it_is_signed() {
    let alice = key("burn floor");
    let facts = MilestoneFacts {
        burn_minimum: Some(20_000_000_000_000_000),
        ..all_on()
    };
    let with_floor = builder_with(&alice, "2", "", facts);
    let asset = "ef".repeat(32);
    let root = "00".repeat(32);
    // At the floor it is built; one unit below it, the check, the ROOT burn and the burn of ROOT
    // by its asset id all refuse it, with the amounts in the refusal.
    with_floor
        .check_burn_minimum(&root, "20000000000000000")
        .unwrap();
    with_floor.burn("20000000000000000").unwrap();
    for refused in [
        with_floor
            .check_burn_minimum(&root, "19999999999999999")
            .unwrap_err(),
        with_floor.burn("19999999999999999").unwrap_err(),
        with_floor.burn_asset(&root, "1").unwrap_err(),
    ] {
        assert_eq!(refused.code(), "BuildRefused");
        assert_eq!(refused.details()["problem"], "burn-below-minimum");
        assert_eq!(refused.details()["minimum"], "20000000000000000");
    }
    // Another asset has no minimum, as the node's handler has none.
    with_floor.check_burn_minimum(&asset, "1").unwrap();
    with_floor.burn_asset(&asset, "1").unwrap();
    // Without the milestone's facts nothing is checked (the node still judges).
    let bare = builder_with(&alice, "2", "", all_on());
    bare.check_burn_minimum(&root, "1").unwrap();
    bare.burn("1").unwrap();
    assert_eq!(
        with_floor
            .check_burn_minimum(&root, "many")
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
}

/// The preview of `draft` as a wallet holds it for the holder's confirmation.
fn shown(draft: &Draft, key: &IdKey) -> Value {
    json_of(&draft.preview_for("tice", Some(key)).unwrap())
}

#[test]
fn an_account_with_a_second_key_is_signed_and_checked_by_both_keys() {
    use iceroot_sdk_bindings::id::signing::sign_checked;
    let (account, second, fresh) = (key("both account"), key("both second"), key("both fresh"));
    let both = builder_with(&account, "3", r#"{"signers":[0,1]}"#, all_on());
    let draft = both
        .transfer(&json!([{ "address": address(&fresh), "amount": "5" }]).to_string())
        .unwrap();
    let preview = shown(&draft, &account);
    // One key is not what the fee was worked out for, and nothing is signed.
    let refused = sign_checked(&draft, &[(0, &account)], &chain(), &preview).unwrap_err();
    assert_eq!(refused.code(), "BuildRefused");
    assert_eq!(refused.details()["problem"], "witness-members");
    let (signed, read) =
        sign_checked(&draft, &[(0, &account), (1, &second)], &chain(), &preview).unwrap();
    assert_eq!(read["members"], json!([0, 1]));
    assert_eq!(read["sender"], address(&account).as_str());
    // The signatures are the keys' own: another key at a member does not verify.
    signed
        .verify_signers(&chain(), &[(0, &account), (1, &second)])
        .unwrap();
    let wrong = signed
        .verify_signers(&chain(), &[(0, &account), (1, &fresh)])
        .unwrap_err();
    assert_eq!(wrong.code(), "InvalidSignature");

    // A rotation of the second key needs both, and a new key's proof, and is read back.
    let rotation = both
        .key_rotate("second", &both.prove("second", &fresh).unwrap())
        .unwrap();
    let preview = shown(&rotation, &account);
    let (_, read) = sign_checked(
        &rotation,
        &[(0, &account), (1, &second)],
        &chain(),
        &preview,
    )
    .unwrap();
    assert_eq!(read["kind"], "key-rotate");
}

#[test]
fn a_rotated_account_is_built_for_its_address_and_signed_by_its_new_key() {
    use iceroot_sdk_bindings::id::signing::sign_checked;
    let (old, new, payee) = (key("rot old"), key("rot new"), key("rot payee"));
    // The sender is the account's address (the old key's); the key that signs is the new one.
    let plain = builder(&old, "5");
    let draft = plain
        .transfer(&json!([{ "address": address(&payee), "amount": "7" }]).to_string())
        .unwrap();
    let preview = json_of(&draft.preview_for("tice", None).unwrap());
    let (signed, read) = sign_checked(&draft, &[(0, &new)], &chain(), &preview).unwrap();
    assert_eq!(read["sender"], address(&old).as_str());
    signed.verify_signers(&chain(), &[(0, &new)]).unwrap();
    assert_eq!(
        signed
            .verify_signers(&chain(), &[(0, &old)])
            .unwrap_err()
            .code(),
        "InvalidSignature"
    );
}

#[test]
fn a_multisig_account_is_signed_by_the_members_that_were_planned() {
    use iceroot_sdk_bindings::id::signing::sign_checked;
    let (account, one, two, three) = (
        key("ms account"),
        key("ms one"),
        key("ms two"),
        key("ms three"),
    );
    // Members 0 and 2 of a 2-of-3 account sign.
    let plan = builder_with(&account, "4", r#"{"signers":[0,2]}"#, all_on());
    let draft = plan.burn_asset(&"ab".repeat(32), "3").unwrap();
    let preview = json_of(&draft.preview_for("tice", None).unwrap());
    let (signed, _) = sign_checked(&draft, &[(0, &one), (2, &three)], &chain(), &preview).unwrap();
    signed
        .verify_signers(&chain(), &[(0, &one), (2, &three)])
        .unwrap();
    assert!(sign_checked(&draft, &[(0, &one), (1, &two)], &chain(), &preview).is_err());
}

#[test]
fn verification_requires_the_same_members_and_keys_in_any_order() {
    let (account, a, b, c) = (key("account"), key("first"), key("second"), key("third"));
    let sign = |keys: &[(u8, &IdKey)]| {
        let members: Vec<_> = keys.iter().map(|(member, _)| *member).collect();
        let options = json!({ "signers": members }).to_string();
        builder_with(&account, "4", &options, all_on())
            .burn_asset(&"ab".repeat(32), "3")
            .unwrap()
            .sign(keys)
            .unwrap()
    };
    let expected = [(0, &a), (2, &c)];
    let signed = sign(&expected);
    signed.verify_signers(&chain(), &expected).unwrap();
    signed
        .verify_signers(&chain(), &[(2, &c), (0, &a)])
        .unwrap();

    let pair = sign(&[(0, &a), (1, &a)]);
    let results = [
        pair.verify_signers(&chain(), &expected),
        sign(&[(0, &c)]).verify_signers(&chain(), &[(2, &c)]),
        sign(&[(0, &a), (1, &a), (2, &c)]).verify_signers(&chain(), &expected),
        pair.verify_signers(&chain(), &[(0, &a), (1, &b)]),
    ];
    assert_eq!(
        results.map(|result| result.err().map(|error| error.code())),
        [Some("InvalidSignature"); 4]
    );
}
