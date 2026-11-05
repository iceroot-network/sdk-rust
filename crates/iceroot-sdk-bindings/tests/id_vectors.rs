//! The bindings of the IceRoot chain's formats against the stored vectors: the transactions the
//! builders make from a record's fields and its stored witness entries (class I02), their signing
//! payloads and the name-transfer message (I03), addresses (I01), names (I07), fee floors (I09),
//! ceremony ids (I10) and amounts (I14). Every call goes through the JSON surface the WebAssembly
//! module exposes.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use iceroot_sdk::Profile;
use iceroot_sdk::profile::IdDevnetOptions;
use iceroot_sdk_bindings::id::build::{Authorization, Builder, Draft, Signed};
use iceroot_sdk_bindings::id::chain::{
    self, Ceremony, FeeScheduleHandle, IdChainHandle, address_bytes, address_of_public_key,
    address_text, check_asset_id, check_base_units, check_name,
};
use iceroot_sdk_id::wire::{OperationKind, addon_key};
use serde_json::{Value, json};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";

fn records(file: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/heartwood/id");
    let text = std::fs::read_to_string(path.join(file)).unwrap();
    text.lines()
        .skip(1)
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap()
}

fn chain(chain_id: u64, genesis_hash: &str) -> IdChainHandle {
    let profile = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
    let network = format!(
        r#"{{"name":"iceroot-devnet","chainId":{chain_id},"hrp":"tice","genesisHash":"{genesis_hash}","epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    );
    IdChainHandle::load(&profile, &network).unwrap()
}

/// What a stored transaction was signed under.
enum Under<'a> {
    Chain(&'a IdChainHandle),
    Ceremony(&'a Ceremony),
}

const BUILT: [&str; 11] = [
    "TRANSFER",
    "BURN",
    "VOTE",
    "SECOND_KEY_REGISTER",
    "KEY_ROTATE",
    "MULTISIG_REGISTER",
    "NAME_REGISTER",
    "NAME_CLAIM",
    "SHARE_DECLARE",
    "VALIDATOR_REGISTER",
    "VALIDATOR_UPDATE",
];

fn proven(body: &Value) -> String {
    json!({ "publicKey": body["public_key"], "proof": body["proof"] }).to_string()
}

fn proven_key(entry: &Value) -> String {
    json!({ "publicKey": entry["public_key"], "proof": entry["proof"] }).to_string()
}

/// The draft the bindings make from the fields of a record, or `None` for a type without a builder.
fn draft_of(chain: &IdChainHandle, fields: &Value, under: &Under) -> Option<Draft> {
    let type_name = text(fields, "type_name");
    if !BUILT.contains(&type_name) {
        return None;
    }
    let members: Vec<u64> = fields["witness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["member"].as_u64().unwrap())
        .collect();
    let memo = String::from_utf8(hex::decode(text(fields, "memo_hex")).unwrap()).unwrap();
    let sender = chain.address_text(text(fields, "sender")).unwrap();
    let options = json!({
        "memo": memo,
        "fee": { "kind": "unchecked", "amount": text(fields, "fee") },
        "signers": members,
    })
    .to_string();
    let nonce = text(fields, "nonce");
    let builder = match under {
        Under::Chain(chain) => Builder::new(
            chain,
            &FeeScheduleHandle::first_milestone(),
            &sender,
            nonce,
            &options,
        ),
        Under::Ceremony(ceremony) => Builder::for_ceremony(ceremony, &sender, nonce, &options),
    }
    .unwrap();
    let body = &fields["body"];
    let draft = match type_name {
        "TRANSFER" => {
            let outputs: Vec<Value> = body["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|line| {
                    json!({
                        "address": chain.address_text(text(line, "recipient")).unwrap(),
                        "amount": text(line, "amount"),
                    })
                })
                .collect();
            builder.transfer(&Value::Array(outputs).to_string())
        }
        "BURN" => builder.burn(text(body, "amount")),
        "VOTE" => {
            let entries: Vec<Value> = body["votes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    json!({ "validator": entry["validator"], "basisPoints": entry["basis_points"] })
                })
                .collect();
            builder.vote(&Value::Array(entries).to_string())
        }
        "SECOND_KEY_REGISTER" => builder.second_key_register(&proven(body)),
        "KEY_ROTATE" => {
            let target = if body["target"].as_u64().unwrap() == 0 {
                "account"
            } else {
                "second"
            };
            builder.key_rotate(target, &proven(body))
        }
        "MULTISIG_REGISTER" => {
            let keys: Vec<Value> = body["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|member| member["public_key"].clone())
                .collect();
            builder.multisig_register(
                u8::try_from(body["threshold"].as_u64().unwrap()).unwrap(),
                &Value::Array(keys).to_string(),
            )
        }
        "NAME_REGISTER" => builder.name_register(text(body, "name")),
        "NAME_CLAIM" => {
            let entries: Vec<Value> = body["authorization"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| json!({ "member": entry["member"], "signature": entry["signature"] }))
                .collect();
            let authorization = Authorization::new(
                chain,
                text(body, "name"),
                &chain.address_text(text(body, "holder")).unwrap(),
                &sender,
                text(body, "holder_nonce"),
                u32::try_from(body["expiry"].as_u64().unwrap()).unwrap(),
            )
            .unwrap()
            .with_entries(&Value::Array(entries).to_string())
            .unwrap();
            builder.name_claim(&authorization, text(body, "holder_nonce"), "1")
        }
        "SHARE_DECLARE" => builder.share_declare(
            u16::try_from(body["share_basis_points"].as_u64().unwrap()).unwrap(),
            u8::try_from(body["interval_days"].as_u64().unwrap()).unwrap(),
            &chain.address_text(text(body, "payout")).unwrap(),
        ),
        "VALIDATOR_REGISTER" => {
            let keys = body["keys"].as_array().unwrap();
            builder.validator_register(
                body["name"].as_str().filter(|name| !name.is_empty()),
                &proven_key(&keys[0]),
                &proven_key(&keys[1]),
            )
        }
        "VALIDATOR_UPDATE" => {
            let slot = if body["role"].as_u64().unwrap() == 2 {
                "consensus"
            } else {
                "node"
            };
            builder.validator_update(slot, &proven(body))
        }
        _ => return None,
    };
    Some(draft.unwrap())
}

/// The genesis transactions of class I03 by the stored transaction: the ceremony id of each.
fn ceremony_contexts() -> BTreeMap<String, (u64, String)> {
    records("I03.jsonl")
        .into_iter()
        .filter(|record| {
            record["op"] == "tx_signing_message"
                && text(record, "note").contains("ceremony id as context")
        })
        .map(|record| {
            let input = &record["input"];
            (
                text(input, "t").to_owned(),
                (
                    text(input, "chain_id").parse().unwrap(),
                    text(input, "context").to_owned(),
                ),
            )
        })
        .collect()
}

fn stored_witness(fields: &Value) -> String {
    let entries: Vec<Value> = fields["witness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let mut object = json!({ "member": entry["member"], "signature": entry["signature"] });
            if let Some(key) = entry["public_key"].as_str() {
                object["publicKey"] = json!(key);
            }
            object
        })
        .collect();
    Value::Array(entries).to_string()
}

#[test]
fn i02_the_transactions_the_bindings_build_are_the_stored_bytes() {
    let chain = chain(27668, GENESIS);
    let ceremonies = ceremony_contexts();
    let mut built = BTreeMap::new();
    let mut in_genesis = 0;
    for record in records("I02.jsonl") {
        if record["op"] != "tx_encode" {
            continue;
        }
        let fields = &record["input"]["fields"];
        let output = &record["output"];
        let ceremony = ceremonies.get(text(output, "t")).map(|(chain_id, id)| {
            assert_eq!(*chain_id, 27668);
            Ceremony::from_id(&chain, id).unwrap()
        });
        let under = match &ceremony {
            Some(ceremony) => Under::Ceremony(ceremony),
            None => Under::Chain(&chain),
        };
        let Some(draft) = draft_of(&chain, fields, &under) else {
            continue;
        };
        in_genesis += usize::from(ceremony.is_some());
        let note = text(&record, "note");
        // The id is fixed before anyone signs.
        assert_eq!(text(output, "txid"), draft.id(), "{note}");
        assert_eq!(
            hex::encode(draft.unsigned_bytes().unwrap()),
            text(output, "u"),
            "{note}"
        );
        let summary: Value = serde_json::from_str(&draft.summary()).unwrap();
        assert_eq!(summary["length"], output["length"], "{note}");
        assert_eq!(summary["signatureCount"], output["signatures"], "{note}");
        // The stored witness entries, attached, give the stored transaction, and Heartwood's
        // decoder reads those bytes back.
        let signed = draft.attach(&stored_witness(fields)).unwrap();
        assert_eq!(signed.to_hex(), text(output, "t"), "{note}");
        let decoded = Signed::decode(&hex::decode(text(output, "t")).unwrap()).unwrap();
        assert_eq!(decoded.bytes(), signed.bytes(), "{note}");
        let read: Value = serde_json::from_str(&decoded.summary("tice").unwrap()).unwrap();
        assert_eq!(read["id"], text(output, "txid"), "{note}");
        assert_eq!(
            read["kind"],
            text(fields, "type_name")
                .to_ascii_lowercase()
                .replace('_', "-"),
            "{note}"
        );
        assert_eq!(read["fee"], text(fields, "fee"), "{note}");
        assert_eq!(read["nonce"], text(fields, "nonce"), "{note}");
        *built
            .entry(text(fields, "type_name").to_owned())
            .or_insert(0) += 1;
    }
    assert_eq!(
        built,
        [
            ("BURN", 1),
            ("KEY_ROTATE", 1),
            ("MULTISIG_REGISTER", 1),
            ("NAME_CLAIM", 1),
            ("NAME_REGISTER", 2),
            ("SECOND_KEY_REGISTER", 1),
            ("SHARE_DECLARE", 1),
            ("TRANSFER", 8),
            ("VALIDATOR_REGISTER", 6),
            ("VALIDATOR_UPDATE", 2),
            ("VOTE", 2),
        ]
        .map(|(name, count)| (name.to_owned(), count))
        .into_iter()
        .collect()
    );
    assert_eq!(in_genesis, 5);
}

#[test]
fn i03_the_signing_payloads_and_the_name_transfer_message() {
    let mut stored = BTreeMap::new();
    for record in records("I02.jsonl") {
        if record["op"] == "tx_encode" {
            stored.insert(text(&record["output"], "t").to_owned(), record);
        }
    }
    let ceremonies = ceremony_contexts();
    let (mut compared, mut in_genesis) = (0, 0);
    for record in records("I03.jsonl") {
        if record["op"] != "tx_signing_message" {
            continue;
        }
        let input = &record["input"];
        let Some(source) = stored.get(text(input, "t")) else {
            continue;
        };
        let fields = &source["input"]["fields"];
        // Above height 1 the context is the genesis hash; inside the genesis block it is the
        // ceremony id.
        let chain_id = text(input, "chain_id").parse().unwrap();
        let first = chain(chain_id, GENESIS);
        let ceremony = ceremonies
            .get(text(input, "t"))
            .map(|(_, id)| Ceremony::from_id(&first, id).unwrap());
        let chain = self::chain(chain_id, text(input, "context"));
        let under = match &ceremony {
            Some(ceremony) => Under::Ceremony(ceremony),
            None => Under::Chain(&chain),
        };
        let Some(draft) = draft_of(&chain, fields, &under) else {
            continue;
        };
        assert_eq!(text(&record["output"], "txid"), draft.id());
        assert_eq!(
            text(&record["output"], "message"),
            hex::encode(draft.signing_payload()),
            "{}",
            text(&record, "note")
        );
        compared += 1;
        in_genesis += usize::from(ceremony.is_some());
    }
    assert_eq!((compared, in_genesis), (10 + 7 + 5, 5));

    let mut messages = 0;
    for record in records("I03.jsonl") {
        if record["op"] != "name_transfer_signing_message" {
            continue;
        }
        let input = &record["input"];
        let chain = chain(
            text(input, "chain_id").parse().unwrap(),
            text(input, "context"),
        );
        let authorization = Authorization::new(
            &chain,
            text(input, "name"),
            &chain.address_text(text(input, "holder")).unwrap(),
            &chain.address_text(text(input, "recipient")).unwrap(),
            text(input, "holder_nonce"),
            u32::try_from(input["expiry"].as_u64().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            text(&record["output"], "message"),
            hex::encode(authorization.message()),
            "{}",
            text(&record, "note")
        );
        messages += 1;
    }
    assert_eq!(messages, 4);
}

#[test]
fn i01_addresses_in_both_directions_and_the_refusals_in_order() {
    let (mut encoded, mut parsed, mut refused, mut keys) = (0, 0, 0, 0);
    for record in records("I01.jsonl") {
        let input = &record["input"];
        match text(&record, "op") {
            "address_text_encode" => {
                let made = address_text(text(input, "prefix"), text(input, "address")).unwrap();
                assert_eq!(made, text(&record["output"], "text"));
                encoded += 1;
            }
            "address_text_parse" => {
                let read = address_bytes(text(input, "network_prefix"), text(input, "text"));
                match record["output"].get("refusal") {
                    Some(code) => {
                        let error = read.unwrap_err();
                        assert_eq!(error.code(), "InvalidAddress");
                        assert_eq!(
                            error.details()["reason"],
                            *code,
                            "{}",
                            text(&record, "note")
                        );
                        refused += 1;
                    }
                    None => {
                        assert_eq!(read.unwrap(), text(&record["output"], "address"));
                        parsed += 1;
                    }
                }
            }
            "address_from_key" => {
                let key = text(input, "public_key");
                assert_eq!(
                    address_of_public_key("ice", key).unwrap(),
                    text(&record["output"], "text_mainnet")
                );
                assert_eq!(
                    address_of_public_key("tice", key).unwrap(),
                    text(&record["output"], "text_other")
                );
                keys += 1;
            }
            _ => {}
        }
    }
    assert_eq!((encoded, keys), (22, 36));
    assert_eq!(parsed + refused, 53);
    assert!(refused >= 6);
}

#[test]
fn i07_the_name_lists_judge_every_record() {
    let (mut accepted, mut refused) = (0, 0);
    for record in records("I07.jsonl") {
        if record["op"] != "name_syntax" {
            continue;
        }
        // A name of bytes that are not text is not a name; the others are asked about.
        let verdict = match record["input"]["text"].as_str() {
            None => Err("bad_name".to_owned()),
            Some(name) => check_name(1, name, false)
                .map_err(|error| error.details()["reason"].as_str().unwrap().to_owned()),
        };
        match record["output"].get("refusal") {
            Some(code) => {
                assert_eq!(verdict, Err(code.as_str().unwrap().to_owned()));
                refused += 1;
            }
            None => {
                assert_ne!(verdict, Err("bad_name".to_owned()));
                accepted += 1;
            }
        }
    }
    assert_eq!((accepted, refused), (36, 42));
}

#[test]
fn i09_the_fee_floor_of_every_record() {
    let (mut judged, mut unmakable) = (0, 0);
    for record in records("I09.jsonl") {
        if record["op"] != "fee_floor" {
            continue;
        }
        let input = &record["input"];
        let operation = input["operation"].as_str().unwrap_or("TRANSFER");
        // A burn and a resignation have no surcharge to set.
        let kind = OperationKind::from_name(operation).unwrap();
        let addon = if addon_key(kind).is_some() {
            json!({ operation: input["addon_bytes"] })
        } else {
            assert_eq!(input["addon_bytes"], 0);
            json!({})
        };
        let schedule = json!({
            "minFee": text(input, "min_fee"),
            "witnessAllowance": input["allowance"],
            "addonBytes": addon,
        })
        .to_string();
        let Ok(schedule) = FeeScheduleHandle::from_json(&schedule) else {
            // A surcharge above 2^40 is no milestone value, and the record's verdict is the
            // floor's overflow.
            assert_eq!(text(&record["output"], "refusal"), "amount_overflow");
            unmakable += 1;
            judged += 1;
            continue;
        };
        let floor = schedule.floor(
            operation,
            u32::try_from(input["length"].as_u64().unwrap()).unwrap(),
            u32::try_from(input["signatures"].as_u64().unwrap()).unwrap(),
        );
        match record["output"].get("refusal") {
            Some(_) => assert_eq!(floor.unwrap_err().code(), "InvalidFee"),
            None => assert_eq!(floor.unwrap(), text(&record["output"], "fee")),
        }
        judged += 1;
    }
    assert_eq!((judged, unmakable), (80, 1));
}

#[test]
fn i10_the_ceremony_id_of_every_record() {
    let (mut made, mut refused) = (0, 0);
    for record in records("I10.jsonl") {
        if record["op"] != "ceremony_id" {
            continue;
        }
        let input = &record["input"];
        let ceremony = Ceremony::derive(
            text(input, "chain_id"),
            "tice",
            text(input, "network_name"),
            u32::try_from(input["epoch"].as_u64().unwrap()).unwrap(),
            text(input, "nonce"),
        );
        match (ceremony, record["output"].get("refusal")) {
            (Ok(ceremony), None) => {
                assert_eq!(ceremony.id(), text(&record["output"], "ceremony_id"));
                made += 1;
            }
            (Err(_), Some(_)) => refused += 1,
            (made, stored) => panic!("{made:?} against {stored:?}"),
        }
    }
    assert_eq!((made, refused), (13, 2));
}

#[test]
fn i14_amounts_and_asset_ids() {
    let (mut parsed, mut refused, mut formatted, mut assets) = (0, 0, 0, 0);
    for record in records("I14.jsonl") {
        let input = &record["input"];
        match text(&record, "op") {
            "amount_text_parse" => match record["output"].get("refusal") {
                Some(_) => {
                    assert_eq!(
                        check_base_units(text(input, "text")).unwrap_err().code(),
                        "InvalidAmount"
                    );
                    refused += 1;
                }
                None => {
                    assert_eq!(
                        check_base_units(text(input, "text")).unwrap(),
                        text(&record["output"], "amount")
                    );
                    parsed += 1;
                }
            },
            "amount_text_format" => {
                // The base-unit text is the decimal text of the number.
                let units = text(input, "amount");
                assert_eq!(
                    check_base_units(units).unwrap(),
                    text(&record["output"], "text")
                );
                formatted += 1;
            }
            "asset_id_parse" => match record["output"].get("refusal") {
                Some(_) => {
                    assert_eq!(
                        check_asset_id(text(input, "text")).unwrap_err().code(),
                        "InvalidAsset"
                    );
                    assets += 1;
                }
                None => {
                    let root = record["output"]["is_root"].as_bool().unwrap();
                    assert_eq!(check_asset_id(text(input, "text")).unwrap() == "ROOT", root);
                    assets += 1;
                }
            },
            _ => {}
        }
    }
    assert_eq!((parsed + refused, formatted, assets), (39, 17, 12));
}

#[test]
fn root_amounts_in_display_form() {
    assert_eq!(chain::parse_root("1.5").unwrap(), "1500000000000000000");
    assert_eq!(chain::parse_root("0.000000000000000001").unwrap(), "1");
    assert_eq!(
        chain::parse_root("0.0000000000000000001")
            .unwrap_err()
            .code(),
        "InvalidAmount"
    );
    assert_eq!(
        chain::format_root("1500000000000000000", None, false).unwrap(),
        "1.5"
    );
    assert_eq!(
        chain::format_root("1234567890123456789", Some(2), true).unwrap(),
        "1.23"
    );
}
