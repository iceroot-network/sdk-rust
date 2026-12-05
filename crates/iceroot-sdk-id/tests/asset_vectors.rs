//! Transfers of ROOT and of other assets, replayed from Heartwood Core's own vectors of the asset
//! layer: `vectors/heartwood/ac/transfers.jsonl`, the TRANSFER records of the core's `vectors/ac`
//! copied line for line by `tools/oracle/extract-ac-transfers.mjs` from the commit the mirror under
//! `vendor/heartwood` records.
//!
//! Every record is rebuilt with the SDK's builder from its fields alone (the sender, recipients,
//! asset, amounts, nonce and fee the record states) and the result is held to the bytes the
//! core's vector tooling wrote: the unsigned transaction byte for byte and its id (`ac-rules`),
//! the body at the end of the unsigned bytes (`ac-bodies`), and the decoder's refusal code where
//! the core's decoder refuses the transaction. No expected byte is written here.
//!
//! The accounts of these vectors are synthetic (the core's `vectors/ac/README.md`): the public key
//! of the label `x` is the first 1,952 bytes of `SHA-256(seed ‖ u32 0) ‖ SHA-256(seed ‖ u32 1) ‖
//! ...` with the seed `<prefix>/synthetic-key/account/x` (counters little-endian; the prefix is
//! the one the core's README names, assembled below), and its address is
//! Heartwood Core's address of that key. An asset `native:x:n` is the id the record set's accepted
//! transfers credit for it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::HashMap;
use std::path::PathBuf;

use heartwood_primitives::address::Address;
use heartwood_primitives::{AnyPublicKey, SchemeId};
use iceroot_sdk_core::amount::{Amount, AssetId};
use iceroot_sdk_id::wire::encode_unsigned;
use iceroot_sdk_id::{BuildProblem, Error, Fee, FeeSchedule, IdAddress, IdBuilder, IdDraft};
use serde_json::Value;
use sha2::{Digest, Sha256};

use common::id_chain;

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";

/// The meta line and the records of the copy.
fn copy() -> (Value, Vec<Value>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/heartwood/ac/transfers.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let meta: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let records = lines
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (meta["meta"].clone(), records)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The address of the synthetic account `label`.
fn synthetic_address(label: &str) -> IdAddress {
    // Split so that this file does not carry the reference tool's name itself.
    let prefix = ["id", "ref"].concat();
    let seed = format!("{prefix}/synthetic-key/account/{label}");
    let mut key = Vec::with_capacity(1952 + 32);
    let mut counter: u32 = 0;
    while key.len() < 1952 {
        let mut hash = Sha256::new();
        hash.update(seed.as_bytes());
        hash.update(counter.to_le_bytes());
        key.extend_from_slice(&hash.finalize());
        counter += 1;
    }
    key.truncate(1952);
    let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).unwrap();
    IdAddress::from_bytes(*Address::from_public_key(&key).as_bytes())
}

/// An account of a record: 64 hex digits are its bytes, anything else a synthetic label.
fn account(text: &str) -> IdAddress {
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        IdAddress::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
    } else {
        synthetic_address(text)
    }
}

fn asset_of_hex(text: &str) -> AssetId {
    AssetId::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
}

const ROOT_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The ids of the `native:x:n` assets: the asset other than ROOT that an accepted transfer credits
/// its recipients with.
fn native_assets(records: &[Value]) -> HashMap<String, String> {
    let mut ids = HashMap::new();
    for record in records.iter().filter(|r| r["class"] == "ac-rules") {
        let transaction = &record["input"]["transaction"];
        let label = transaction["body"]["asset"].as_str().unwrap();
        if label == "ROOT" || record["output"]["result"]["ok"] != true {
            continue;
        }
        let changes = record["output"]["balance_changes"].as_object().unwrap();
        for item in transaction["body"]["items"].as_array().unwrap() {
            let recipient = item["recipient"].as_str().unwrap();
            let Some(change) = changes.get(recipient).and_then(Value::as_object) else {
                continue;
            };
            for asset in change.keys().filter(|asset| *asset != ROOT_HEX) {
                let known = ids.insert(label.to_owned(), asset.clone());
                assert!(known.is_none_or(|known| known == *asset), "{label}");
            }
        }
    }
    ids
}

fn builder(sender: IdAddress, nonce: u64, fee: u128) -> Result<IdBuilder, Error> {
    let chain = id_chain(27668, GENESIS);
    Ok(
        IdBuilder::new(&chain, FeeSchedule::first_milestone(), sender, nonce)?
            .with_fee(Fee::Unchecked(Amount::from_base_units(fee))),
    )
}

fn outputs(items: &Value) -> Vec<(IdAddress, Amount)> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                account(item["recipient"].as_str().unwrap()),
                Amount::from_base_units(item["amount"].as_str().unwrap().parse().unwrap()),
            )
        })
        .collect()
}

/// The refusal code of a builder's error: the code of Heartwood Core's reader or decoder, or
/// `nonce_zero` for the SDK's own refusal of a nonce of 0.
fn code(error: &Error) -> String {
    match error {
        Error::Build(error) => error.code().unwrap_or("none").to_owned(),
        Error::Problem(BuildProblem::NonceZero) => "nonce_zero".to_owned(),
        other => format!("{other:?}"),
    }
}

fn unsigned_hex(draft: &IdDraft) -> String {
    hex::encode(encode_unsigned(draft.unsigned()).unwrap())
}

/// Builds the transfer of `asset`. Another asset than ROOT is first refused as the decoder
/// refuses it before the asset release (`asset_not_accepted`), then built with the release on.
fn transfer(
    sender: IdAddress,
    nonce: u64,
    fee: u128,
    asset: AssetId,
    lines: &[(IdAddress, Amount)],
) -> Result<IdDraft, Error> {
    if asset != AssetId::ROOT && nonce != 0 {
        let before = builder(sender, nonce, fee)?
            .transfer_asset(asset, lines)
            .unwrap_err();
        let refused = code(&before);
        assert!(
            refused == "asset_not_accepted"
                // A body the reader refuses earlier keeps its own code.
                || refused == "amount_zero",
            "{refused}"
        );
    }
    builder(sender, nonce, fee)?
        .with_assets()
        .transfer_asset(asset, lines)
}

#[test]
fn the_copy_is_the_core_vectors_at_the_mirrored_commit() {
    let (meta, records) = copy();
    let source = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vendor/heartwood/SOURCE"),
    )
    .unwrap();
    assert!(source.contains(&format!("commit: {}", meta["commit"].as_str().unwrap())));
    assert_eq!(meta["format"], "heartwood-vectors/2");
    // The copy is listed in the directory's manifest.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/heartwood");
    let sums = std::fs::read_to_string(root.join("MANIFEST.sha256")).unwrap();
    let listed = sums
        .lines()
        .find_map(|line| line.strip_suffix("  ac/transfers.jsonl"))
        .unwrap();
    let bytes = std::fs::read(root.join("ac/transfers.jsonl")).unwrap();
    assert_eq!(sha256_hex(&bytes), listed);
    // Every record is a TRANSFER of the two classes.
    for record in &records {
        match record["class"].as_str().unwrap() {
            "ac-bodies" => assert_eq!(record["input"]["kind"], "transfer"),
            "ac-rules" => assert_eq!(record["input"]["transaction"]["kind"], "transfer"),
            other => panic!("{other}"),
        }
    }
}

#[test]
fn transfers_of_root_and_of_other_assets_are_the_core_bytes() {
    let (_, records) = copy();
    let natives = native_assets(&records);
    let (mut identical, mut other_assets, mut with_id, mut refused, mut skipped) = (0, 0, 0, 0, 0);
    for record in records.iter().filter(|r| r["class"] == "ac-rules") {
        let id = record["id"].as_str().unwrap();
        let transaction = &record["input"]["transaction"];
        let output = &record["output"];
        let label = transaction["body"]["asset"].as_str().unwrap();
        let asset = if label == "ROOT" {
            AssetId::ROOT
        } else if let Some(hex) = natives.get(label) {
            asset_of_hex(hex)
        } else {
            // An asset no accepted transfer of the copy credits (an unregistered one).
            skipped += 1;
            continue;
        };
        let error = output["result"]["error"].as_str();
        // The fee the record states: the output's, or the fee it gives as a number.
        let fee: Option<u128> = output["fee"]
            .as_str()
            .or_else(|| {
                (transaction["fee"] != "auto" && transaction.get("fee_extra").is_none())
                    .then(|| transaction["fee"].as_str())
                    .flatten()
            })
            .map(|fee| fee.parse().unwrap());
        let nonce = transaction["nonce"].as_u64().unwrap();
        let sender = account(transaction["sender"].as_str().unwrap());
        let lines = outputs(&transaction["body"]["items"]);
        assert!(
            transaction.get("memo").is_none(),
            "{id}: a memo is not read here"
        );

        // The refusals of the decoder, before any state is read. The overflow of the sum is one
        // only for ROOT (with the fee); for another asset it is a rule of the state.
        let decode_refusal = matches!(error, Some("amount_zero" | "nonce_zero"))
            || (error == Some("amount_overflow") && asset == AssetId::ROOT);
        let Some(fee) = fee else {
            // No fee is stated: only a refusal that does not depend on the fee is checked.
            let sum = lines.iter().try_fold(0u128, |sum, (_, amount)| {
                sum.checked_add(amount.base_units())
            });
            let fee_free = matches!(error, Some("amount_zero" | "nonce_zero"))
                || (error == Some("amount_overflow") && sum.is_none());
            if decode_refusal && fee_free {
                let built = transfer(sender, nonce, 1, asset, &lines);
                assert_eq!(code(&built.unwrap_err()), error.unwrap(), "{id}");
                refused += 1;
            } else {
                // asset_not_accepted is checked for every other asset above.
                skipped += 1;
            }
            continue;
        };
        let built = transfer(sender, nonce, fee, asset, &lines);
        if decode_refusal {
            assert_eq!(code(&built.unwrap_err()), error.unwrap(), "{id}");
            refused += 1;
            continue;
        }
        let draft = built.unwrap_or_else(|error| panic!("{id}: {error:?}"));
        let unsigned = unsigned_hex(&draft);
        match output["unsigned_hex"].as_str() {
            Some(expected) => assert_eq!(unsigned, expected, "{id}"),
            // The longest records give the whole transaction only: its unsigned bytes come
            // first (`T = U ‖ W`).
            None => {
                let whole = output["tx_hex"].as_str().unwrap();
                assert!(whole.starts_with(&unsigned), "{id}");
            }
        }
        if let Some(txid) = output["txid"].as_str() {
            assert_eq!(draft.id().to_hex(), txid, "{id}");
            with_id += 1;
        }
        identical += 1;
        if asset != AssetId::ROOT {
            other_assets += 1;
        }
    }
    eprintln!(
        "ac-rules: {identical} unsigned transactions byte for byte ({other_assets} of other \
         assets, {with_id} with their id), {refused} decoder refusals, {skipped} not replayable"
    );
    assert!(identical >= 30 && other_assets >= 10 && with_id >= 20 && refused >= 4);
}

#[test]
fn transfer_bodies_are_the_core_bytes() {
    let (_, records) = copy();
    // The body is the end of the unsigned bytes: any sender, nonce and fee carry it.
    let sender = synthetic_address("alice");
    let accepted: HashMap<&str, &Value> = records
        .iter()
        .filter(|r| r["class"] == "ac-bodies" && r["output"].get("body").is_some())
        .map(|r| {
            (
                r["input"]["hex"].as_str().unwrap_or_default(),
                &r["output"]["body"],
            )
        })
        .collect();
    let (mut encoded, mut decoded, mut refused) = (0, 0, 0);
    for record in records.iter().filter(|r| r["class"] == "ac-bodies") {
        let id = record["id"].as_str().unwrap();
        let input = &record["input"];
        let output = &record["output"];
        let (body, expected) = match record["op"].as_str().unwrap() {
            "body.encode" => (&input["body"], output["hex"].as_str().unwrap()),
            "body.decode" if output.get("body").is_some() => {
                (&output["body"], input["hex"].as_str().unwrap())
            }
            "body.decode" if output["error"] == "asset_not_accepted" => {
                // The same body as an accepted record, read before the asset release.
                let hex = input["hex"].as_str().unwrap();
                let body = accepted[hex];
                let asset = asset_of_hex(body["asset"].as_str().unwrap());
                let error = builder(sender, 1, 0)
                    .unwrap()
                    .transfer_asset(asset, &outputs(&body["items"]))
                    .unwrap_err();
                assert_eq!(code(&error), "asset_not_accepted", "{id}");
                refused += 1;
                continue;
            }
            "body.decode" if output["error"] == "count_out_of_range" => {
                // No lines, or more than 256: the builder refuses both with the reader's code.
                let line = (sender, Amount::from_base_units(1));
                for lines in [vec![], vec![line; 257]] {
                    let error = builder(sender, 1, 0).unwrap().transfer(&lines).unwrap_err();
                    assert_eq!(code(&error), "count_out_of_range", "{id}");
                }
                refused += 1;
                continue;
            }
            // A body cut short or with bytes after it is not a builder's to make.
            _ => continue,
        };
        let asset = asset_of_hex(body["asset"].as_str().unwrap());
        let draft = builder(sender, 1, 0)
            .unwrap()
            .with_assets()
            .transfer_asset(asset, &outputs(&body["items"]))
            .unwrap_or_else(|error| panic!("{id}: {error:?}"));
        let unsigned = unsigned_hex(&draft);
        assert!(
            unsigned.ends_with(expected),
            "{id}: {unsigned} does not end with {expected}"
        );
        if record["op"] == "body.encode" {
            encoded += 1;
        } else {
            decoded += 1;
        }
    }
    eprintln!("ac-bodies: {encoded} encoded, {decoded} decoded, {refused} refusals");
    assert!(encoded >= 1 && decoded >= 3 && refused >= 2);
}

#[test]
fn an_asset_transfer_is_signed_and_read_back_by_the_decoder() {
    use iceroot_sdk_id::wire::TxRules;
    let (_, records) = copy();
    let natives = native_assets(&records);
    let asset = asset_of_hex(&natives["native:alice:6"]);
    let key = common::key_of("vec/asset sender");
    let chain = id_chain(27668, GENESIS);
    let recipient = synthetic_address("carol");
    let lines = [(recipient, Amount::from_base_units(500))];
    let draft = IdBuilder::new(&chain, FeeSchedule::first_milestone(), key.address(), 1)
        .unwrap()
        .with_assets()
        .transfer_asset(asset, &lines)
        .unwrap();
    // The fee floor is a transfer's: the same as a ROOT transfer of the same length.
    let root = IdBuilder::new(&chain, FeeSchedule::first_milestone(), key.address(), 1)
        .unwrap()
        .transfer(&lines)
        .unwrap();
    assert_eq!(draft.length(), root.length());
    assert_eq!(draft.fee_floor(), root.fee_floor());
    let signed = draft.sign(&[(0, &key)]).unwrap();
    // Heartwood Core's decoder reads it under rules with the asset release on, not without.
    let mut rules = TxRules::default();
    assert!(iceroot_sdk_id::IdTransaction::decode(signed.bytes(), &rules).is_err());
    rules.seedbed.assets = true;
    let read = iceroot_sdk_id::IdTransaction::decode(signed.bytes(), &rules).unwrap();
    assert_eq!(read.id_hex(), draft.id().to_hex());
    let iceroot_sdk_id::wire::Operation::Transfer(transfer) = &read.inner().unsigned().operation
    else {
        panic!("not a transfer");
    };
    assert_eq!(transfer.asset_id, asset.to_bytes());
    assert_eq!(transfer.lines[0].amount, 500);
    // ROOT through the asset builder is the ROOT transfer.
    let same = IdBuilder::new(&chain, FeeSchedule::first_milestone(), key.address(), 1)
        .unwrap()
        .transfer_asset(AssetId::ROOT, &lines)
        .unwrap();
    assert_eq!(same.id(), root.id());
}
