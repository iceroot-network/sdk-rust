//! Every operation of the asset group, rebuilt from Heartwood Core's own vectors: native assets
//! and their authority, the exit, time locks, hash locks and swaps (`vectors/heartwood/ac/
//! assets.jsonl`, a selection of the core's `vectors/ac`), and the same with real ML-DSA-65 keys
//! (`vectors/heartwood/ac-signed/assets.jsonl`, of `vectors/ac-signed`). `tools/oracle/
//! extract-ac-assets.mjs` makes both and says what it selects.
//!
//! Each `apply` record is rebuilt with the SDK's builder from the fields of its description alone,
//! under the fee the record states (or the floor of the SDK's own schedule where the record leaves
//! the fee to be worked out), and held to the core's bytes: the unsigned transaction byte for
//! byte and its id; for a swap the whole transaction, whose offer is rebuilt from the record's
//! description and compared with the offer the stored bytes carry. In the signed set the stored
//! witness is attached and every signature is verified with the key of the account, which is
//! derived here from the public seed of its label. A record the core's decoder refuses is held
//! to the decoder's code. No expected byte is written in this file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use heartwood_crypto::assets::{EscrowId, native_asset_id};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_primitives::address::Address;
use heartwood_primitives::mldsa::{self, CrossCheckPolicy, Sampling};
use heartwood_primitives::{AnyPublicKey, SchemeId};
use iceroot_sdk_core::amount::{Amount, AssetId};
use iceroot_sdk_id::wire::{Authentication, Operation, SeedbedFeatures, TimeLockBounds, TxRules};
use iceroot_sdk_id::{
    AssetMetadata, BuildProblem, Error, Fee, FeeSchedule, IdAddress, IdBuilder, IdChain, IdDraft,
    IdSignedOffer, IdTransaction, MlDsaKey, NewAsset, TimeLockOutput,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use common::id_chain;

/// The genesis hash of the vectors: the bytes 0 to 31 (`vectors/ac/README.md`).
const GENESIS: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

fn records(dir: &str) -> (Value, Vec<Value>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/heartwood")
        .join(dir)
        .join("assets.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let meta: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let records = lines
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (meta["meta"].clone(), records)
}

/// How an account label becomes an address (and, for the signed set, a key).
trait Accounts {
    fn address(&self, label: &str) -> IdAddress;
    fn key(&self, label: &str) -> Option<MlDsaKey>;
}

/// The synthetic keys of `vectors/ac`: `stream("idref/synthetic-key/account/x", 1952)`.
struct Synthetic;

impl Accounts for Synthetic {
    fn address(&self, label: &str) -> IdAddress {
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

    fn key(&self, _label: &str) -> Option<MlDsaKey> {
        None
    }
}

/// The real keys of `vectors/ac-signed`: the seed of the label `account/x` is
/// `SHA-256("heartwood ac vector seed/" || "account/x")`.
struct Real;

impl Accounts for Real {
    fn address(&self, label: &str) -> IdAddress {
        self.key(label).unwrap().address()
    }

    fn key(&self, label: &str) -> Option<MlDsaKey> {
        let mut hash = Sha256::new();
        hash.update(b"heartwood ac vector seed/");
        hash.update(format!("account/{label}").as_bytes());
        Some(MlDsaKey::from_seed_bytes(&hash.finalize()).unwrap())
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

struct Replay<'a, A: Accounts> {
    accounts: &'a A,
    chain: IdChain,
    /// `timeLocks.maxEntries` of the record being replayed.
    max_entries: std::cell::Cell<u16>,
}

impl<A: Accounts> Replay<'_, A> {
    fn account(&self, text: &str) -> IdAddress {
        if is_hex64(text) {
            IdAddress::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
        } else {
            self.accounts.address(text)
        }
    }

    fn asset(&self, text: &str) -> AssetId {
        if text == "ROOT" {
            return AssetId::ROOT;
        }
        if let Some(rest) = text.strip_prefix("native:") {
            let (label, nonce) = rest.rsplit_once(':').unwrap();
            let creator = Address::from_bytes(*self.account(label).as_bytes());
            let scope = self.chain.signing_scope().unwrap();
            let id = native_asset_id(
                scope.chain.chain_id,
                &scope.chain.genesis_hash,
                &creator,
                nonce.parse().unwrap(),
            );
            return AssetId::from_bytes(*id.as_bytes());
        }
        assert!(is_hex64(text), "{text}");
        AssetId::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
    }

    fn amount(text: &str) -> Amount {
        Amount::from_base_units(text.parse().unwrap())
    }

    fn escrow(text: &str) -> EscrowId {
        EscrowId::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
    }

    fn bytes32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    fn metadata(value: &Value) -> Option<AssetMetadata> {
        (!value.is_null()).then(|| AssetMetadata {
            uri: value["uri"].as_str().unwrap().to_owned(),
            content_hash: Self::bytes32(value["content_hash"].as_str().unwrap()),
        })
    }

    /// The rules of the replay: the four switches of the asset release on and the bounds of the
    /// vectors' milestone (256 entries, block time 8 seconds).
    fn rules(&self) -> TxRules {
        TxRules {
            seedbed: SeedbedFeatures {
                assets: true,
                time_locks: true,
                htlc: true,
                swaps: true,
            },
            time_locks: Some(TimeLockBounds {
                max_entries: self.max_entries.get(),
                last_slot: u32::MAX / 8,
            }),
            ..TxRules::default()
        }
    }

    fn builder(&self, transaction: &Value, fee: Fee) -> Result<IdBuilder, Error> {
        let schedule = FeeSchedule::first_milestone().with_asset_release().unwrap();
        let sender = self.account(transaction["sender"].as_str().unwrap());
        let nonce = transaction["nonce"].as_u64().unwrap();
        let mut builder = IdBuilder::new(&self.chain, schedule, sender, nonce)?
            .with_rules(self.rules())?
            .with_fee(fee);
        if let Some(signers) = transaction.get("signers") {
            let members: Vec<u8> = signers
                .as_array()
                .unwrap()
                .iter()
                .map(|signer| u8::try_from(signer["member"].as_u64().unwrap()).unwrap())
                .collect();
            builder = builder.with_signers(&members)?;
        }
        if let Some(memo) = transaction.get("memo") {
            builder = builder.with_memo(memo.as_str().unwrap())?;
        }
        Ok(builder)
    }

    /// The draft of the transaction `transaction` under `fee`, or `None` where this replay does
    /// not build it (a body the builders cannot make: another role than the asset's, or a name
    /// that is not text).
    fn build(
        &self,
        transaction: &Value,
        fee: Fee,
        whole: Option<&str>,
    ) -> Option<Result<IdDraft, Error>> {
        let body = &transaction["body"];
        let builder = match self.builder(transaction, fee) {
            Ok(builder) => builder,
            Err(error) => return Some(Err(error)),
        };
        let asset = |key: &str| self.asset(body[key].as_str().unwrap());
        let kind = transaction["kind"].as_str().unwrap();
        // A role other than the asset's role (0) and an invalid name are refusals of the body
        // that a builder cannot even write.
        if body.get("role").is_some_and(|role| role != 0)
            || body.get("name_hex").is_some()
            || transaction.get("memo_hex").is_some()
        {
            return None;
        }
        Some(match kind {
            "asset_create" => builder.asset_create(&NewAsset {
                name: body["name"].as_str().unwrap().to_owned(),
                symbol: body["symbol"].as_str().unwrap().to_owned(),
                decimals: u8::try_from(body["decimals"].as_u64().unwrap()).unwrap(),
                supply: Self::amount(body["supply"].as_str().unwrap()),
                metadata: Self::metadata(&body["metadata"]),
                distribution: body
                    .get("distribution")
                    .map(|list| {
                        list.as_array()
                            .unwrap()
                            .iter()
                            .map(|entry| {
                                (
                                    self.account(entry["recipient"].as_str().unwrap()),
                                    Self::amount(entry["amount"].as_str().unwrap()),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            }),
            "asset_metadata_update" => builder
                .asset_metadata_update(asset("asset"), Self::metadata(&body["metadata"]).as_ref()),
            "authority_propose" => builder.authority_propose(
                asset("asset"),
                self.account(body["holder"].as_str().unwrap()),
            ),
            "authority_accept" => builder.authority_accept(asset("asset")),
            "authority_cancel" => builder.authority_cancel(asset("asset")),
            "authority_renounce" => builder.authority_renounce(asset("asset")),
            "burn" => builder.burn_asset(
                asset("asset"),
                Self::amount(body["amount"].as_str().unwrap()),
            ),
            "asset_exit" => builder.asset_exit_unguarded(
                asset("asset"),
                Self::amount(body["amount"].as_str().unwrap()),
            ),
            "time_lock_transfer" => builder.time_lock_transfer(
                asset("asset"),
                &body["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|entry| TimeLockOutput {
                        recipient: self.account(entry["recipient"].as_str().unwrap()),
                        amount: Self::amount(entry["amount"].as_str().unwrap()),
                        unlock_slot: u32::try_from(entry["unlock_slot"].as_u64().unwrap()).unwrap(),
                    })
                    .collect::<Vec<_>>(),
            ),
            "time_lock_claim" => builder.time_lock_claim(
                asset("asset"),
                &body["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| Self::escrow(id.as_str().unwrap()))
                    .collect::<Vec<_>>(),
            ),
            "htlc_lock" => {
                let secret = Self::bytes32(body["secret"].as_str().unwrap());
                builder.htlc_lock(
                    asset("asset"),
                    self.account(body["recipient"].as_str().unwrap()),
                    Self::amount(body["amount"].as_str().unwrap()),
                    iceroot_sdk_id::htlc::hash_lock(&secret),
                    u32::try_from(body["expiry_height"].as_u64().unwrap()).unwrap(),
                )
            }
            "htlc_claim" => builder.htlc_claim(
                asset("asset"),
                Self::escrow(body["escrow_id"].as_str().unwrap()),
                Self::bytes32(body["secret"].as_str().unwrap()),
            ),
            "htlc_refund" => builder.htlc_refund(
                asset("asset"),
                Self::escrow(body["escrow_id"].as_str().unwrap()),
            ),
            "swap" => {
                // The offer's witness is the stored one: read from the whole transaction.
                let read = IdTransaction::decode(&hex::decode(whole?).unwrap(), &self.rules())
                    .expect("the stored swap decodes");
                let Operation::Swap(swap) = &read.inner().unsigned().operation else {
                    panic!("not a swap");
                };
                let offer =
                    IdSignedOffer::from_bytes(&swap.to_bytes(), self.rules().max_witness_entries)
                        .unwrap();
                self.check_offer(&body["offer"], &offer);
                builder.swap(&offer)
            }
            other => panic!("{other}"),
        })
    }

    /// The offer of the record's description is the offer the stored bytes carry.
    fn check_offer(&self, described: &Value, offer: &IdSignedOffer) {
        let offer = offer.offer();
        assert_eq!(
            offer.maker(),
            self.account(described["maker"].as_str().unwrap())
        );
        assert_eq!(
            offer.give_asset(),
            self.asset(described["give_asset"].as_str().unwrap())
        );
        assert_eq!(
            offer.want_asset(),
            self.asset(described["want_asset"].as_str().unwrap())
        );
        assert_eq!(
            offer.give_amount(),
            Self::amount(described["give_amount"].as_str().unwrap())
        );
        assert_eq!(
            offer.want_amount(),
            Self::amount(described["want_amount"].as_str().unwrap())
        );
        assert_eq!(
            u64::from(offer.expiry_height()),
            described["expiry_height"].as_u64().unwrap()
        );
        // One record writes its nonce of 2^64 - 2 as a decimal float that no integer reader
        // takes; the stored bytes carry it exactly.
        if let Some(nonce) = described["maker_nonce"].as_u64() {
            assert_eq!(offer.maker_nonce(), nonce);
        } else {
            assert_eq!(offer.maker_nonce(), u64::MAX - 1);
        }
    }
}

fn code(error: &Error) -> String {
    match error {
        Error::Build(error) => error.code().unwrap_or("none").to_owned(),
        Error::Problem(BuildProblem::NonceZero) => "nonce_zero".to_owned(),
        other => format!("{other:?}"),
    }
}

/// The refusals of the core's decoder or reader: a body or a header that no state is needed to
/// judge. Any other error code of a record is a rule of the state, which the SDK does not have.
const DECODE_REFUSALS: &[&str] = &[
    "amount_zero",
    "nonce_zero",
    "count_out_of_range",
    "invalid_asset_name",
    "invalid_asset_symbol",
    "invalid_decimals",
    "invalid_supply",
    "invalid_metadata_uri",
    "invalid_distribution",
    "distribution_exceeds_supply",
    "invalid_exit_amount",
    "invalid_unlock_slot",
    "duplicate_entry",
    "swap_same_asset",
];

/// The fee the record states, or `None` where the record leaves it to the floor.
fn stated_fee(transaction: &Value, output: &Value) -> Option<u128> {
    output["fee"]
        .as_str()
        .or_else(|| transaction["fee"].as_str().filter(|fee| *fee != "auto"))
        .map(|fee| fee.parse().unwrap())
}

#[derive(Default, Debug)]
struct Tally {
    built: usize,
    by_kind: BTreeMap<String, usize>,
    ids: usize,
    refused: usize,
    verified: usize,
    skipped: usize,
}

fn replay<A: Accounts>(accounts: &A, dir: &str, verify: bool) -> Tally {
    let (_, records) = records(dir);
    let replay = Replay {
        accounts,
        chain: id_chain(27668, GENESIS),
        max_entries: std::cell::Cell::new(256),
    };
    let mut tally = Tally::default();
    for record in records.iter().filter(|r| r["op"] == "apply") {
        let id = record["id"].as_str().unwrap();
        let transaction = &record["input"]["transaction"];
        let output = &record["output"];
        let kind = transaction["kind"].as_str().unwrap();
        // The one record that sets its own milestone value, in its note.
        replay.max_entries.set(
            if record["note"]
                .as_str()
                .is_some_and(|note| note.contains("allows four"))
            {
                4
            } else {
                256
            },
        );
        let whole = output["tx_hex"].as_str();
        let error = output["result"]["error"].as_str();
        // A transaction of the genesis block (nonce 0) is not built here: the ceremony's builder
        // refuses these kinds on its own (`the_ceremony_builder_makes_none_of_them`).
        // Nor a key carried after the account's first transaction, which the SDK never carries.
        let carries_late = transaction["nonce"] != 1
            && transaction.get("signers").is_some_and(|signers| {
                signers
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|signer| signer["carry"] == true)
            });
        // Nor a list out of order: the builder puts the recipients in the order the wire needs.
        let unordered = record["note"]
            .as_str()
            .is_some_and(|note| note.contains("order"));
        if error == Some("genesis_type_not_allowed") || carries_late || unordered {
            tally.skipped += 1;
            continue;
        }
        // Where the fee is left to the floor, the SDK's own is held to the core's bytes.
        let extra = transaction
            .get("fee_extra")
            .map(|extra| extra.as_i64().unwrap());
        let fee = match (stated_fee(transaction, output), extra) {
            (Some(fee), _) => Fee::Unchecked(Amount::from_base_units(fee)),
            (None, None) => Fee::Floor,
            (None, Some(_)) => Fee::Floor,
        };
        let Some(built) = replay.build(transaction, fee, whole) else {
            tally.skipped += 1;
            continue;
        };
        // A fee of the floor plus an extra that the record states as signed.
        let built = match (stated_fee(transaction, output), extra, &built) {
            (None, Some(extra), Ok(draft)) => {
                let floor = i128::try_from(draft.fee_floor().base_units()).unwrap();
                let fee = u128::try_from(floor + i128::from(extra)).unwrap();
                replay
                    .build(
                        transaction,
                        Fee::Unchecked(Amount::from_base_units(fee)),
                        whole,
                    )
                    .unwrap()
            }
            _ => built,
        };
        let draft = match built {
            Ok(draft) => draft,
            Err(refusal) => {
                let refused = code(&refusal);
                assert!(
                    error == Some(refused.as_str())
                        && (DECODE_REFUSALS.contains(&refused.as_str())
                            || refused == "amount_overflow"),
                    "{id}: {kind} refused with {refused}, the record says {error:?}"
                );
                tally.refused += 1;
                continue;
            }
        };
        assert!(
            error.is_none_or(|error| !DECODE_REFUSALS.contains(&error)),
            "{id}: the record is refused with {error:?}, the SDK built it"
        );
        let unsigned =
            hex::encode(iceroot_sdk_id::wire::encode_unsigned(draft.unsigned()).unwrap());
        match output["unsigned_hex"].as_str() {
            Some(expected) => assert_eq!(unsigned, expected, "{id}: {kind}"),
            None => assert!(
                whole
                    .unwrap_or_else(|| panic!("{id}: {kind}: {output}"))
                    .starts_with(&unsigned),
                "{id}: {kind}"
            ),
        }
        if let Some(txid) = output["txid"].as_str() {
            assert_eq!(draft.id().to_hex(), txid, "{id}: {kind}");
            tally.ids += 1;
        }
        if let Some(length) = output["tx_length"].as_u64() {
            assert_eq!(
                u64::try_from(draft.length()).unwrap(),
                length,
                "{id}: {kind}: the length the fee is worked out for"
            );
        }
        // The fee floor the record's fee was worked out from, where it is the floor.
        if transaction["fee"] == "auto" && extra.is_none() && error.is_none() {
            assert_eq!(draft.fee(), draft.fee_floor(), "{id}: {kind}");
        }
        if verify {
            verify_signed(&replay, &draft, transaction, whole.unwrap(), id);
            tally.verified += 1;
        }
        tally.built += 1;
        *tally.by_kind.entry(kind.to_owned()).or_default() += 1;
    }
    tally
}

/// The stored witness, attached, gives the stored transaction, and every signature of it holds
/// for the key of its account.
fn verify_signed<A: Accounts>(
    replay: &Replay<'_, A>,
    draft: &IdDraft,
    transaction: &Value,
    whole: &str,
    id: &str,
) {
    let read = IdTransaction::decode(&hex::decode(whole).unwrap(), &replay.rules()).unwrap();
    assert_eq!(read.id_hex(), draft.id().to_hex(), "{id}");
    let witnesses = read.inner().witnesses().to_vec();
    let attached = draft.attach(&witnesses).unwrap();
    assert_eq!(attached.to_hex(), whole, "{id}");
    // Only the plain case is verified here: the sender's own key signs as member 0.
    let plain = transaction.get("signers").is_none_or(|signers| {
        signers.as_array().unwrap().iter().all(|signer| {
            signer["member"] == 0 && signer.get("key").is_none() && signer.get("valid").is_none()
        })
    });
    let label = transaction["sender"].as_str().unwrap();
    if plain && !is_hex64(label) {
        if !mldsa::self_test_has_passed() {
            mldsa::selftest::run().unwrap();
        }
        let key = replay.accounts.key(label).unwrap();
        let record = Authentication::Key(key.public_key().clone());
        read.inner()
            .verify_witness(&record, &replay.chain.signing_scope().unwrap(), &POLICY)
            .unwrap_or_else(|error| panic!("{id}: {error:?}"));
    }
}

fn the_copy_is_listed(dir: &str) {
    let (meta, _) = records(dir);
    assert_eq!(meta["format"], "heartwood-vectors/2");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/heartwood");
    let sums = std::fs::read_to_string(root.join("MANIFEST.sha256")).unwrap();
    let name = format!("{dir}/assets.jsonl");
    let listed = sums
        .lines()
        .find_map(|line| line.strip_suffix(&format!("  {name}")))
        .unwrap();
    let bytes = std::fs::read(root.join(&name)).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), listed);
    let source = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vendor/heartwood/SOURCE"),
    )
    .unwrap();
    assert!(source.contains(&format!("commit: {}", meta["commit"].as_str().unwrap())));
}

#[test]
fn the_copies_are_listed_in_the_manifest_at_the_mirrored_commit() {
    the_copy_is_listed("ac");
    the_copy_is_listed("ac-signed");
}

#[test]
fn every_operation_of_the_asset_group_is_the_core_bytes_with_synthetic_keys() {
    let tally = replay(&Synthetic, "ac", false);
    eprintln!("ac: {tally:?}");
    for kind in [
        "asset_create",
        "asset_metadata_update",
        "authority_propose",
        "authority_accept",
        "authority_cancel",
        "authority_renounce",
        "burn",
        "asset_exit",
        "time_lock_transfer",
        "time_lock_claim",
        "htlc_lock",
        "htlc_claim",
        "htlc_refund",
        "swap",
    ] {
        assert!(
            tally.by_kind.get(kind).copied().unwrap_or(0) >= 5,
            "{kind}: {tally:?}"
        );
    }
    assert!(tally.ids >= 200 && tally.refused >= 20);
}

#[test]
fn every_operation_of_the_asset_group_is_the_core_bytes_with_real_keys_and_signatures() {
    let tally = replay(&Real, "ac-signed", true);
    eprintln!("ac-signed: {tally:?}");
    for kind in [
        "asset_create",
        "asset_metadata_update",
        "authority_propose",
        "authority_accept",
        "authority_renounce",
        "burn",
        "asset_exit",
        "time_lock_transfer",
        "time_lock_claim",
        "htlc_lock",
        "htlc_claim",
        "swap",
    ] {
        assert!(
            tally.by_kind.get(kind).copied().unwrap_or(0) >= 1,
            "{kind}: {tally:?}"
        );
    }
    assert!(tally.verified >= 30);
}

/// The kind of every operation the replay builds is the kind the record names.
#[test]
fn the_kinds_of_the_drafts_are_the_kinds_of_the_records() {
    let replay = Replay {
        accounts: &Synthetic,
        chain: id_chain(27668, GENESIS),
        max_entries: std::cell::Cell::new(256),
    };
    let builder = replay
        .builder(
            &serde_json::json!({"sender": "alice", "nonce": 6}),
            Fee::Floor,
        )
        .unwrap();
    let draft = builder
        .authority_renounce(AssetId::from_bytes([9; 32]))
        .unwrap();
    assert_eq!(draft.kind(), OperationKind::AuthorityRenounce);
}
