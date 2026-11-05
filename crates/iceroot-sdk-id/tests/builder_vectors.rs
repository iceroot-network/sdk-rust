//! The builders against the stored vectors: the transactions of class I02 that the SDK builds
//! (a transfer, a burn, a vote, a second key, a key rotation, a multisig registration), put
//! together from the record's fields and its stored witness entries; the signing payload of the
//! same transactions against class I03; and the fee floor of class I09.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use heartwood_crypto_id::transactions::codec::Witness;
use heartwood_crypto_id::transactions::registry::OperationKind;
use heartwood_crypto_id::transactions::types::{ProvenKey, RotateTarget};
use heartwood_primitives_id::{AnyPublicKey, AnySignature, SchemeId};
use iceroot_sdk_core::amount::Amount;
use iceroot_sdk_id::{Fee, FeeProblem, FeeSchedule, IdAddress, IdBuilder, IdChain, IdDraft};
use serde_json::Value;

use common::{id_chain, records, text};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(value, key)).unwrap()
}

fn number<T: std::str::FromStr>(value: &Value, key: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    text(value, key).parse().unwrap()
}

fn public_key(value: &Value) -> AnyPublicKey {
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes(value, "public_key")).unwrap()
}

fn proven(body: &Value) -> ProvenKey {
    ProvenKey {
        key: public_key(body),
        proof: AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(body, "proof")).unwrap(),
    }
}

fn address(value: &Value, key: &str) -> IdAddress {
    IdAddress::from_bytes(bytes(value, key).try_into().unwrap())
}

/// The draft the builders make from the fields of a record on `chain`, or `None` when the SDK has
/// no builder for its type.
fn draft_of(fields: &Value, chain: &IdChain) -> Option<IdDraft> {
    const BUILT: [&str; 6] = [
        "TRANSFER",
        "BURN",
        "VOTE",
        "SECOND_KEY_REGISTER",
        "KEY_ROTATE",
        "MULTISIG_REGISTER",
    ];
    if !BUILT.contains(&text(fields, "type_name")) {
        return None;
    }
    let members: Vec<u8> = fields["witness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| u8::try_from(entry["member"].as_u64().unwrap()).unwrap())
        .collect();
    let memo = String::from_utf8(bytes(fields, "memo_hex")).unwrap();
    let builder = IdBuilder::new(
        chain,
        FeeSchedule::first_milestone(),
        address(fields, "sender"),
        number(fields, "nonce"),
    )
    .unwrap()
    .with_signers(&members)
    .unwrap()
    .with_memo(&memo)
    .unwrap()
    .with_fee(Fee::Unchecked(Amount::from_base_units(number(
        fields, "fee",
    ))));
    let body = &fields["body"];
    let draft = match text(fields, "type_name") {
        "TRANSFER" => {
            let outputs: Vec<_> = body["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|line| {
                    (
                        address(line, "recipient"),
                        Amount::from_base_units(number(line, "amount")),
                    )
                })
                .collect();
            builder.transfer(&outputs)
        }
        "BURN" => builder.burn(Amount::from_base_units(number(body, "amount"))),
        "VOTE" => {
            let votes: Vec<(&str, u16)> = body["votes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    (
                        text(entry, "validator"),
                        u16::try_from(entry["basis_points"].as_u64().unwrap()).unwrap(),
                    )
                })
                .collect();
            builder.vote(&votes)
        }
        "SECOND_KEY_REGISTER" => builder.second_key_register(proven(body)),
        "KEY_ROTATE" => {
            let target = match body["target"].as_u64().unwrap() {
                0 => RotateTarget::Account,
                _ => RotateTarget::Second,
            };
            builder.key_rotate(target, proven(body))
        }
        "MULTISIG_REGISTER" => {
            let members: Vec<AnyPublicKey> = body["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(public_key)
                .collect();
            builder.multisig_register(
                u8::try_from(body["threshold"].as_u64().unwrap()).unwrap(),
                &members,
            )
        }
        _ => return None,
    };
    Some(draft.unwrap())
}

fn stored_witness(fields: &Value) -> Vec<Witness> {
    fields["witness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| Witness {
            scheme: SchemeId::MlDsa65,
            member: u8::try_from(entry["member"].as_u64().unwrap()).unwrap(),
            public_key: entry["public_key"].as_str().map(|key| {
                AnyPublicKey::from_bytes(SchemeId::MlDsa65, &hex::decode(key).unwrap()).unwrap()
            }),
            signature: AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(entry, "signature"))
                .unwrap(),
        })
        .collect()
}

#[test]
fn i02_the_transactions_the_sdk_builds_are_the_stored_bytes() {
    let chain = id_chain(27668, GENESIS);
    let mut built = std::collections::BTreeMap::new();
    let (mut at_the_floor, mut off_floor) = (0, Vec::new());
    for record in records("I02.jsonl") {
        if record["op"] != "tx_encode" {
            continue;
        }
        let fields = &record["input"]["fields"];
        let Some(draft) = draft_of(fields, &chain) else {
            continue;
        };
        let output = &record["output"];
        let note = text(&record, "note");
        // The unsigned bytes and the id come from the builder, before anyone signs.
        assert_eq!(text(output, "txid"), draft.id().to_hex(), "{note}");
        let unsigned = hex::decode(text(output, "u")).unwrap();
        assert_eq!(
            heartwood_crypto_id::transactions::serialiser::encode_unsigned(draft.unsigned())
                .unwrap(),
            unsigned,
            "{note}"
        );
        // The stored witness entries, attached, give the stored transaction.
        let signed = draft.attach(&stored_witness(fields)).unwrap();
        assert_eq!(signed.to_hex(), text(output, "t"), "{note}");
        // The size and the signature count the fee was worked out for are the real ones.
        assert_eq!(
            draft.length(),
            usize::try_from(output["length"].as_u64().unwrap()).unwrap(),
            "{note}"
        );
        assert_eq!(draft.length(), signed.len(), "{note}");
        let counted = usize::try_from(output["signatures"].as_u64().unwrap()).unwrap();
        assert_eq!(
            (draft.signature_count(), signed.signature_count()),
            (counted, counted),
            "{note}"
        );
        // The stored fee is the floor of the first milestone's values except where a record
        // chose a plain number.
        if draft.fee() == draft.fee_floor() {
            at_the_floor += 1;
        } else {
            off_floor.push(note.to_owned());
        }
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
            ("SECOND_KEY_REGISTER", 1),
            ("TRANSFER", 8),
            ("VOTE", 2),
        ]
        .map(|(name, count)| (name.to_owned(), count))
        .into_iter()
        .collect()
    );
    assert_eq!(at_the_floor + off_floor.len(), 14);
    // The four transfers of one stored sender, whose fee is the plain number 10125000000000000
    // (the codec does not judge a fee against the floor).
    assert_eq!(at_the_floor, 10, "{off_floor:?}");
    assert!(
        off_floor
            .iter()
            .all(|note| note.starts_with("TRANSFER with")),
        "{off_floor:?}"
    );
}

#[test]
fn i03_the_signing_payload_of_those_transactions() {
    let mut stored = std::collections::BTreeMap::new();
    for record in records("I02.jsonl") {
        if record["op"] == "tx_encode" {
            stored.insert(text(&record["output"], "t").to_owned(), record);
        }
    }
    let mut compared = 0;
    for record in records("I03.jsonl") {
        if record["op"] != "tx_signing_message" {
            continue;
        }
        let input = &record["input"];
        let Some(source) = stored.get(text(input, "t")) else {
            continue;
        };
        let fields = &source["input"]["fields"];
        // Only transactions signed above height 1 (the context is the genesis hash) and built by
        // the SDK builders here.
        let chain = id_chain(number(input, "chain_id"), text(input, "context"));
        let Some(draft) = draft_of(fields, &chain) else {
            continue;
        };
        assert_eq!(text(&record["output"], "txid"), draft.id().to_hex());
        assert_eq!(
            text(&record["output"], "message"),
            hex::encode(draft.signing_payload()),
            "{}",
            text(&record, "note")
        );
        compared += 1;
    }
    // Three transfers, the transfer of an account with a second key, the burn of two members,
    // the key operations and the two votes; the rest of the stored messages are genesis ones.
    assert_eq!(compared, 10);
}

#[test]
fn i09_the_fee_floor_of_every_record() {
    let (mut judged, mut out_of_range, mut named) = (0, 0, 0);
    for record in records("I09.jsonl") {
        if record["op"] != "fee_floor" {
            continue;
        }
        let input = &record["input"];
        let (min_fee, allowance): (u128, u64) = (
            number(input, "min_fee"),
            input["allowance"].as_u64().unwrap(),
        );
        // A number above 2^64 reads as a float here, and is out of range all the same.
        let addon = input["addon_bytes"].as_u64();
        let length = usize::try_from(input["length"].as_u64().unwrap()).unwrap();
        let signatures = usize::try_from(input["signatures"].as_u64().unwrap()).unwrap();
        let schedule = FeeSchedule::new(min_fee, allowance).unwrap();
        // A record names its operation, or is a plain size and is read as a transfer's.
        let operation = input["operation"].as_str();
        if operation.is_some() {
            named += 1;
        }
        let kind = OperationKind::from_name(operation.unwrap_or("TRANSFER")).unwrap();
        // A surcharge above 2^40 is not a milestone value: the schedule refuses it, and the
        // record's own verdict is the floor's overflow. A burn and a resignation have none.
        let none = heartwood_crypto_id::utils::fee_floor::addon_key(kind).is_none();
        let schedule = match addon {
            Some(0) if none => Some(schedule),
            Some(bytes) => schedule.with_addon_bytes(kind, bytes).ok(),
            None => None,
        };
        let Some(schedule) = schedule else {
            // The schedule cannot be made: the surcharge is out of range, whatever its size.
            assert_eq!(
                FeeSchedule::new(min_fee, allowance)
                    .unwrap()
                    .with_addon_bytes(kind, addon.unwrap_or(u64::MAX)),
                Err(FeeProblem::AddonRange)
            );
            assert_eq!(text(&record["output"], "refusal"), "amount_overflow");
            out_of_range += 1;
            judged += 1;
            continue;
        };
        let floor = schedule.floor(kind, length, signatures);
        match record["output"].get("refusal") {
            Some(code) => {
                assert_eq!(code, "amount_overflow");
                assert_eq!(
                    floor,
                    Err(FeeProblem::Overflow),
                    "{}",
                    text(&record, "note")
                );
            }
            None => {
                assert_eq!(floor.unwrap().to_string(), text(&record["output"], "fee"));
                let units = text(&record["output"], "units");
                assert_eq!((floor.unwrap() / min_fee).to_string(), units);
            }
        }
        judged += 1;
    }
    assert_eq!(judged, 80);
    // Eighteen records name their operation (a burn and a resignation among them); the other
    // sixty-two are plain sizes and are read as a transfer's.
    assert_eq!(named, 18);
    assert_eq!(out_of_range, 1);
}
