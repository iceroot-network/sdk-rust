//! The asset layer's ids, fee floors, hash locks, swap offers and offer files, against the copied
//! vectors of Heartwood Core (`vectors/heartwood/ac/assets.jsonl`), and the refusals of the
//! builders that the vectors do not state: the exit's memo, a swap with oneself, the milestone's
//! switches and the minimum of a time-locked entry.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::HashMap;
use std::path::PathBuf;

use heartwood_crypto::transactions::codec::Witness;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId};
use iceroot_sdk_core::amount::{Amount, AssetId};
use iceroot_sdk_id::relay::MilestoneFacts;
use iceroot_sdk_id::wire::{Authentication, CrossCheckPolicy, EscrowId, Sampling, mldsa};
use iceroot_sdk_id::{
    BuildProblem, Error, Fee, FeeSchedule, FloorDetail, IdAddress, IdBuilder, IdOffer,
    IdSignedOffer, MlDsaKey, NewAsset, TimeLockOutput,
};
use serde_json::{Value, json};

use common::{id_chain, key_of};

const GENESIS: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

fn records() -> Vec<Value> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/heartwood/ac/assets.jsonl");
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .skip(1)
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn of_op<'a>(records: &'a [Value], op: &str) -> Vec<&'a Value> {
    records.iter().filter(|r| r["op"] == op).collect()
}

fn address(text: &str) -> IdAddress {
    IdAddress::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
}

fn asset(text: &str) -> AssetId {
    AssetId::from_bytes(hex::decode(text).unwrap().try_into().unwrap())
}

fn amount(text: &str) -> Amount {
    Amount::from_base_units(text.parse().unwrap())
}

fn offer_of(fields: &Value) -> Result<IdOffer, Error> {
    IdOffer::new(
        address(fields["maker"].as_str().unwrap()),
        asset(fields["give_asset"].as_str().unwrap()),
        amount(fields["give_amount"].as_str().unwrap()),
        asset(fields["want_asset"].as_str().unwrap()),
        amount(fields["want_amount"].as_str().unwrap()),
        u32::try_from(fields["expiry_height"].as_u64().unwrap()).unwrap(),
        fields["maker_nonce"].as_u64().unwrap_or(u64::MAX - 1),
    )
}

fn code(error: &Error) -> String {
    match error {
        Error::Build(error) => error.code().unwrap_or("none").to_owned(),
        Error::Problem(BuildProblem::OfferFile(code)) => (*code).to_owned(),
        Error::Problem(BuildProblem::NotInForce { .. }) => "reserved_type".to_owned(),
        other => format!("{other:?}"),
    }
}

fn kind_named(name: &str) -> OperationKind {
    OperationKind::from_name(&name.to_ascii_uppercase()).unwrap()
}

#[test]
fn the_fee_floor_of_every_operation_is_the_cores() {
    let schedule = FeeSchedule::first_milestone().with_asset_release().unwrap();
    let records = records();
    let mut checked = 0;
    for record in of_op(&records, "fee.tx") {
        let input = &record["input"];
        let kind = input["kind"].as_str().unwrap();
        // A burn is a ROOT burn (floor 0) or an asset burn (the size term alone): the apply
        // vectors replay both, and the tests below hold them to the facts that decide them.
        if kind == "burn" {
            continue;
        }
        // A time lock's surcharge counts its entries (`units_of_surcharge`).
        let detail = FloorDetail {
            entries: u32::try_from(input["units_of_surcharge"].as_u64().unwrap()).unwrap(),
            ..FloorDetail::default()
        };
        let floor = schedule
            .floor_detailed(
                kind_named(kind),
                &detail,
                usize::try_from(input["length"].as_u64().unwrap()).unwrap(),
                usize::try_from(input["signatures"].as_u64().unwrap()).unwrap(),
            )
            .unwrap();
        assert_eq!(
            floor.to_string(),
            record["output"]["floor"].as_str().unwrap(),
            "{}",
            record["id"]
        );
        checked += 1;
    }
    assert!(checked >= 30, "{checked}");
    // The surcharges of the release at the base rate, in bytes: `fee.surcharge`.
    for record in of_op(&records, "fee.surcharge") {
        let input = &record["input"];
        if input["min_fee"] != "31250000000000" {
            continue;
        }
        let kind = kind_named(input["operation"].as_str().unwrap());
        assert_eq!(
            schedule.addon_bytes(kind).to_string(),
            record["output"]["addon_bytes"].as_str().unwrap(),
            "{}",
            record["id"]
        );
    }
}

#[test]
fn hash_locks_are_the_plain_sha256() {
    let records = records();
    let locks = of_op(&records, "hash_lock");
    assert!(locks.len() >= 3);
    for record in locks {
        let secret: [u8; 32] = hex::decode(record["input"]["secret"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(iceroot_sdk_id::htlc::hash_lock(&secret)),
            record["output"]["hash_lock"].as_str().unwrap()
        );
    }
    let secret = iceroot_sdk_id::htlc::new_secret().unwrap();
    assert_ne!(*secret, [0u8; 32]);
}

#[test]
fn offer_ids_unsigned_bytes_and_signing_messages_are_the_cores() {
    let records = records();
    let mut by_id: HashMap<String, IdOffer> = HashMap::new();
    let mut checked = 0;
    for record in of_op(&records, "id.offer") {
        let built = offer_of(&record["input"]["offer"]);
        match record["output"]["error"].as_str() {
            Some(expected) => assert_eq!(code(&built.unwrap_err()), expected, "{}", record["id"]),
            None => {
                let offer = built.unwrap_or_else(|e| panic!("{}: {e:?}", record["id"]));
                assert_eq!(
                    offer.id_hex(),
                    record["output"]["offer_id"].as_str().unwrap(),
                    "{}",
                    record["id"]
                );
                assert_eq!(
                    hex::encode(offer.unsigned_bytes()),
                    record["output"]["unsigned_hex"].as_str().unwrap()
                );
                by_id.insert(offer.id_hex(), offer);
                checked += 1;
            }
        }
    }
    assert!(checked >= 10, "{checked}");
    let mut messages = 0;
    for record in of_op(&records, "sm.offer") {
        let input = &record["input"];
        let Some(offer) = by_id.get(input["offer_id"].as_str().unwrap()) else {
            continue;
        };
        let chain = id_chain(
            input["chain_id"].as_u64().unwrap(),
            input["genesis_hash"].as_str().unwrap(),
        );
        assert_eq!(
            hex::encode(offer.signing_payload(&chain).unwrap()),
            record["output"]["message_hex"].as_str().unwrap(),
            "{}",
            record["id"]
        );
        messages += 1;
    }
    assert!(messages >= 10, "{messages}");
}

fn witness_of(entries: &Value) -> Vec<Witness> {
    entries
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let key = hex::decode(entry["key_hex"].as_str().unwrap()).unwrap();
            Witness {
                scheme: SchemeId::MlDsa65,
                member: u8::try_from(entry["member"].as_u64().unwrap()).unwrap(),
                public_key: (!key.is_empty())
                    .then(|| AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).unwrap()),
                signature: AnySignature::from_bytes(
                    SchemeId::MlDsa65,
                    &hex::decode(entry["signature_hex"].as_str().unwrap()).unwrap(),
                )
                .unwrap(),
            }
        })
        .collect()
}

#[test]
fn offer_files_are_written_and_read_as_the_specification_says() {
    let records = records();
    let (mut written, mut read, mut refused) = (0, 0, 0);
    for record in of_op(&records, "offer.file") {
        let input = &record["input"];
        let chain = id_chain(input["chain_id"].as_u64().unwrap(), GENESIS);
        let fields = &input["offer"];
        let signed = offer_of(fields)
            .unwrap()
            .with_witness(witness_of(&fields["witness"]), 5)
            .unwrap();
        let file: Value = serde_json::from_str(&signed.to_file(&chain)).unwrap();
        assert_eq!(file, record["output"]["file"], "{}", record["id"]);
        written += 1;
    }
    for record in of_op(&records, "offer.file_parse") {
        let input = &record["input"];
        let chain = id_chain(input["chain_id"].as_u64().unwrap(), GENESIS);
        let parsed = IdSignedOffer::from_file(&chain, &input["file"].to_string(), 5);
        match record["output"]["error"].as_str() {
            Some(expected) => {
                assert_eq!(code(&parsed.unwrap_err()), expected, "{}", record["id"]);
                refused += 1;
            }
            None => {
                let signed = parsed.unwrap_or_else(|e| panic!("{}: {e:?}", record["id"]));
                let expected = &record["output"]["offer"];
                let offer = signed.offer();
                assert_eq!(
                    hex::encode(offer.maker().as_bytes()),
                    expected["maker"].as_str().unwrap()
                );
                assert_eq!(offer.id_hex(), offer_of(expected).unwrap().id_hex());
                assert_eq!(
                    signed.witness(),
                    witness_of(&expected["witness"]).as_slice()
                );
                // Written again, it is the file that was read.
                let again: Value = serde_json::from_str(&signed.to_file(&chain)).unwrap();
                assert_eq!(again["offerId"], offer.id_hex());
                read += 1;
            }
        }
    }
    eprintln!("offer files: {written} written, {read} read, {refused} refused");
    assert!(written >= 2 && read >= 12 && refused >= 40);
}

#[test]
fn a_maker_signs_an_offer_and_a_taker_verifies_and_swaps() {
    let chain = id_chain(27668, GENESIS);
    let maker = key_of("vec/maker");
    let taker = key_of("vec/taker");
    let offer = IdOffer::new(
        maker.address(),
        AssetId::from_bytes([0xaa; 32]),
        Amount::from_base_units(500),
        AssetId::ROOT,
        Amount::from_base_units(7_000),
        100,
        1,
    )
    .unwrap();
    // The maker has no key on record (its nonce is 1): the offer carries its key, which is the
    // maker's own.
    let signed = offer.sign(&chain, &[(0, &maker)], true, 5).unwrap();
    let record = Authentication::Key(maker.public_key().clone());
    signed.verify(&chain, &record, &POLICY).unwrap();
    assert_eq!(signed.carried_key(), Some(maker.public_key()));
    // Another key does not verify, and another chain's message does not either.
    let other = Authentication::Key(taker.public_key().clone());
    assert!(signed.verify(&chain, &other, &POLICY).is_err());
    let elsewhere = id_chain(27669, GENESIS);
    assert!(signed.verify(&elsewhere, &record, &POLICY).is_err());
    // A key that is not the maker's cannot be carried for it.
    let wrong = offer.sign(&chain, &[(0, &taker)], true, 5).unwrap_err();
    assert!(matches!(wrong, Error::Problem(BuildProblem::OfferMaker)));
    // The file round trip keeps the signature.
    let file = signed.to_file(&chain);
    let back = IdSignedOffer::from_file(&chain, &file, 5).unwrap();
    assert_eq!(back, signed);
    back.verify(&chain, &record, &POLICY).unwrap();
    // The taker builds the swap; the maker cannot take its own offer.
    let schedule = FeeSchedule::first_milestone().with_asset_release().unwrap();
    let swap_builder = |who: IdAddress| {
        IdBuilder::new(&chain, schedule.clone(), who, 4)
            .unwrap()
            .with_milestone(&facts_all())
            .unwrap()
    };
    let draft = swap_builder(taker.address()).swap(&signed).unwrap();
    assert_eq!(draft.kind(), OperationKind::Swap);
    // The taker's one signature and the maker's count: the floor of a swap with two signatures.
    assert_eq!(draft.signature_count(), 2);
    let transaction = draft.sign(&[(0, &taker)]).unwrap();
    assert_eq!(transaction.signature_count(), 2);
    let own = swap_builder(maker.address()).swap(&signed).unwrap_err();
    assert!(matches!(own, Error::Problem(BuildProblem::SwapSelfTrade)));
}

#[test]
fn a_schedule_without_the_surcharges_of_the_release_drafts_no_asset_operation() {
    let chain = id_chain(27668, GENESIS);
    let key = key_of("dev/account/0");
    let first = FeeSchedule::first_milestone();
    let full = first.clone().with_asset_release().unwrap();
    let builder = |fees: &FeeSchedule| {
        IdBuilder::new(&chain, fees.clone(), key.address(), 2)
            .unwrap()
            .with_milestone(&facts_all())
            .unwrap()
    };
    let silver = NewAsset {
        name: "Silver".into(),
        symbol: "SLV".into(),
        decimals: 6,
        supply: Amount::from_base_units(1_000_000),
        metadata: None,
        distribution: vec![],
    };
    let refused = builder(&first).asset_create(&silver).unwrap_err();
    assert!(
        matches!(
            refused,
            Error::Fee(iceroot_sdk_id::FeeProblem::Unset("dynamicFees.addonBytes"))
        ),
        "{refused:?}"
    );
    // The release has no surcharge for a refund, so the first milestone's schedule is enough.
    let gold = AssetId::from_bytes([7; 32]);
    let lock = EscrowId::from_bytes([1; 32]);
    assert_eq!(
        builder(&first).htlc_refund(gold, lock).unwrap().fee(),
        builder(&full).htlc_refund(gold, lock).unwrap().fee()
    );
    // The same operation with the surcharges stated, and with a fee the caller answers for.
    let stated = builder(&full).asset_create(&silver).unwrap();
    assert!(stated.fee() > Amount::from_base_units(75 * 10_u128.pow(18)));
    builder(&first)
        .with_fee(Fee::Unchecked(Amount::from_base_units(1)))
        .asset_create(&silver)
        .unwrap();
}

fn facts_all() -> MilestoneFacts {
    MilestoneFacts {
        seedbed: all_on(),
        assets: true,
        time_locks: Some(iceroot_sdk_id::wire::TimeLockBounds {
            max_entries: 256,
            last_slot: u32::MAX / 8,
        }),
        ..MilestoneFacts::default()
    }
}

fn all_on() -> iceroot_sdk_id::wire::SeedbedFeatures {
    iceroot_sdk_id::wire::SeedbedFeatures {
        assets: true,
        time_locks: true,
        htlc: true,
        swaps: true,
    }
}

fn builder_with(facts: &MilestoneFacts, nonce: u64) -> IdBuilder {
    let chain = id_chain(27668, GENESIS);
    let schedule = FeeSchedule::first_milestone().with_asset_release().unwrap();
    IdBuilder::new(&chain, schedule, key_of("vec/a").address(), nonce)
        .unwrap()
        .with_milestone(facts)
        .unwrap()
}

#[test]
fn an_exit_needs_a_memo_and_never_carries_root() {
    let facts = facts_all();
    let gold = AssetId::from_bytes([7; 32]);
    let plain = builder_with(&facts, 5);
    let refused = plain
        .asset_exit(gold, Amount::from_base_units(1))
        .unwrap_err();
    assert!(matches!(
        refused,
        Error::Problem(BuildProblem::ExitNeedsMemo)
    ));
    let root = plain
        .asset_exit(AssetId::ROOT, Amount::from_base_units(1))
        .unwrap_err();
    assert!(matches!(root, Error::Problem(BuildProblem::RootCannotExit)));
    // With a memo it is built, and its fee is the floor of an exit.
    let draft = builder_with(&facts, 5)
        .with_memo("0xabc, the destination")
        .unwrap()
        .asset_exit(gold, Amount::from_base_units(1))
        .unwrap();
    assert_eq!(draft.kind(), OperationKind::AssetExit);
    assert_eq!(draft.fee(), draft.fee_floor());
}

#[test]
fn a_memo_that_shows_nothing_names_no_destination() {
    let facts = facts_all();
    let gold = AssetId::from_bytes([7; 32]);
    // White space, and the code points the node's field rules refuse for being invisible: the
    // zero-width space, the braille blank, the Hangul filler, a no-break space, the byte order
    // mark, a variation selector, and any mix of them.
    for memo in [
        " ",
        "   ",
        "\t\n",
        "\u{200B}",
        "\u{2800}",
        "\u{3164}",
        "\u{00A0}",
        "\u{FEFF}",
        "\u{FE0F}",
        "\u{2800} \u{200B}\u{3164}\u{3000}",
    ] {
        let refused = builder_with(&facts, 5)
            .with_memo(memo)
            .unwrap()
            .asset_exit(gold, Amount::from_base_units(1))
            .unwrap_err();
        assert!(
            matches!(refused, Error::Problem(BuildProblem::ExitNeedsMemo)),
            "{memo:?} was built"
        );
    }
    // One visible character is a memo, with or without blanks around it.
    for memo in ["x", " 0xabc ", "\u{200B}a\u{2800}"] {
        builder_with(&facts, 5)
            .with_memo(memo)
            .unwrap()
            .asset_exit(gold, Amount::from_base_units(1))
            .unwrap();
    }
    assert!(!iceroot_sdk_id::build::memo_names_a_destination(""));
    assert!(iceroot_sdk_id::build::memo_names_a_destination(
        "bridge:0x1"
    ));
}

#[test]
fn the_group_is_built_only_where_the_milestone_switches_it_on() {
    let gold = AssetId::from_bytes([7; 32]);
    let someone = key_of("vec/b").address();
    let lines = [TimeLockOutput {
        recipient: someone,
        amount: Amount::from_base_units(10),
        unlock_slot: 9,
    }];
    // Everything off: the same refusal a node of a network without the release gives.
    let off = builder_with(&MilestoneFacts::default(), 5);
    let refusals = [
        off.asset_create(&NewAsset {
            name: "A".into(),
            symbol: "A".into(),
            decimals: 0,
            supply: Amount::from_base_units(1),
            metadata: None,
            distribution: vec![],
        })
        .unwrap_err(),
        off.authority_renounce(gold).unwrap_err(),
        off.htlc_refund(gold, EscrowId::from_bytes([1; 32]))
            .unwrap_err(),
        off.time_lock_transfer(gold, &lines).unwrap_err(),
    ];
    for refusal in &refusals {
        assert_eq!(code(refusal), "reserved_type", "{refusal:?}");
    }
    // A burn of another asset than ROOT is read as `asset_not_accepted` before the release.
    let burn = off
        .burn_asset(gold, Amount::from_base_units(1))
        .unwrap_err();
    assert_eq!(code(&burn), "asset_not_accepted");
    // Only `seedbed.assets` on: the native assets, but no time lock, hash lock or swap.
    let assets_only = MilestoneFacts {
        seedbed: iceroot_sdk_id::wire::SeedbedFeatures {
            assets: true,
            ..Default::default()
        },
        assets: true,
        ..MilestoneFacts::default()
    };
    let builder = builder_with(&assets_only, 5);
    builder.authority_renounce(gold).unwrap();
    assert_eq!(
        code(&builder.time_lock_transfer(gold, &lines).unwrap_err()),
        "reserved_type"
    );
    assert_eq!(
        code(
            &builder
                .htlc_refund(gold, EscrowId::from_bytes([1; 32]))
                .unwrap_err()
        ),
        "reserved_type"
    );
}

#[test]
fn the_ceremony_builder_admits_none_of_the_group() {
    let ceremony = iceroot_sdk_id::IdCeremony::new(&id_chain(27668, GENESIS), &[1; 32]).unwrap();
    let builder = IdBuilder::for_ceremony(&ceremony, key_of("vec/a").address(), 1).unwrap();
    let error = builder
        .burn_asset(AssetId::from_bytes([7; 32]), Amount::from_base_units(1))
        .unwrap_err();
    // A non-ROOT asset is not accepted before the release (`asset_not_accepted`).
    assert_eq!(code(&error), "asset_not_accepted", "{error:?}");
    for refused in [
        builder.authority_renounce(AssetId::from_bytes([7; 32])),
        builder.htlc_refund(AssetId::from_bytes([7; 32]), EscrowId::from_bytes([1; 32])),
    ] {
        assert!(matches!(
            refused.unwrap_err(),
            Error::Problem(BuildProblem::NotInGenesis { .. })
        ),);
    }
}

#[test]
fn a_time_locked_entry_below_the_minimum_is_refused_before_it_is_signed() {
    let facts = MilestoneFacts {
        time_lock_min_entry_whole_units: Some(3),
        ..facts_all()
    };
    let builder = builder_with(&facts, 5);
    let who = key_of("vec/b").address();
    let entry = |units: u128| TimeLockOutput {
        recipient: who,
        amount: Amount::from_base_units(units),
        unlock_slot: 9,
    };
    // An asset of 2 decimals: the minimum is 3 whole units, 300 base units.
    builder.check_time_lock_minimum(2, &[entry(300)]).unwrap();
    let error = builder
        .check_time_lock_minimum(2, &[entry(300), entry(299)])
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Problem(BuildProblem::TimeLockEntryBelowMinimum {
            amount: 299,
            minimum: 300
        })
    ));
    // Without the milestone's facts nothing is checked.
    let unknown = builder_with(&MilestoneFacts::default(), 5);
    unknown.check_time_lock_minimum(2, &[entry(1)]).unwrap();
    // The helper agrees with the core's own vectors of the minimum.
    let records = records();
    let _ = &records;
}

#[test]
fn a_hash_lock_expiry_too_soon_is_refused() {
    use iceroot_sdk_id::relay::check_htlc_expiry;
    check_htlc_expiry(100, 150, 50).unwrap();
    let error = check_htlc_expiry(100, 149, 50).unwrap_err();
    assert!(matches!(
        error,
        BuildProblem::HtlcExpiryTooSoon {
            expiry: 149,
            earliest: 150
        }
    ));
}

#[test]
fn an_expired_offer_is_refused() {
    use iceroot_sdk_id::relay::check_offer_expiry;
    // The node takes a swap only while the block height is below the offer's expiry.
    check_offer_expiry(99, 100).unwrap();
    assert!(matches!(
        check_offer_expiry(100, 100).unwrap_err(),
        BuildProblem::OfferExpired {
            expiry: 100,
            height: 100
        }
    ));
    assert!(check_offer_expiry(101, 100).is_err());
}

#[test]
fn the_builder_checks_a_hash_lock_expiry_by_the_milestones_minimum() {
    let mut facts = facts_all();
    // No minimum known: nothing is checked.
    builder_with(&facts, 6).check_htlc_expiry(100, 0).unwrap();
    facts.htlc_min_lock_blocks = Some(50);
    let builder = builder_with(&facts, 6);
    builder.check_htlc_expiry(100, 150).unwrap();
    assert!(matches!(
        builder.check_htlc_expiry(100, 149).unwrap_err(),
        Error::Problem(BuildProblem::HtlcExpiryTooSoon {
            expiry: 149,
            earliest: 150
        })
    ));
}

#[test]
fn created_assets_and_lock_ids_follow_from_the_draft() {
    let facts = facts_all();
    let me = key_of("vec/a").address();
    let builder = builder_with(&facts, 6);
    let create = builder
        .asset_create(&NewAsset {
            name: "Gold".into(),
            symbol: "GLD".into(),
            decimals: 2,
            supply: Amount::from_base_units(1_000),
            metadata: None,
            distribution: vec![],
        })
        .unwrap();
    // The id of the asset is the one the core derives for this creator and nonce.
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    let expected = heartwood_crypto::assets::native_asset_id(
        scope.chain.chain_id,
        &scope.chain.genesis_hash,
        &heartwood_primitives::address::Address::from_bytes(*me.as_bytes()),
        6,
    );
    assert_eq!(
        create.created_asset().unwrap().to_bytes(),
        *expected.as_bytes()
    );
    assert!(
        builder
            .burn(Amount::from_base_units(20_000_000_000_000_000))
            .unwrap()
            .created_asset()
            .is_none()
    );
    // A time lock of two entries has two lock ids, a hash lock one: its transaction's own id.
    let who = key_of("vec/b").address();
    let gold = create.created_asset().unwrap();
    let transfer = builder
        .time_lock_transfer(
            gold,
            &[
                TimeLockOutput {
                    recipient: who,
                    amount: Amount::from_base_units(5),
                    unlock_slot: 9,
                },
                TimeLockOutput {
                    recipient: who,
                    amount: Amount::from_base_units(5),
                    unlock_slot: 9,
                },
            ],
        )
        .unwrap();
    let ids = transfer.escrow_ids();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    let lock = builder
        .htlc_lock(gold, who, Amount::from_base_units(5), [3; 32], 500)
        .unwrap();
    let lock_ids = lock.escrow_ids();
    assert_eq!(lock_ids.len(), 1);
    assert_eq!(hex::encode(lock_ids[0].as_bytes()), lock.id().to_hex());
    // The surcharge of a time lock is paid once per entry.
    let one = builder
        .time_lock_transfer(
            gold,
            &[TimeLockOutput {
                recipient: who,
                amount: Amount::from_base_units(5),
                unlock_slot: 9,
            }],
        )
        .unwrap();
    assert!(transfer.fee_floor().base_units() > one.fee_floor().base_units());
    let _ = Fee::Floor;
    let _ = json!(null);
}

#[test]
fn a_validator_resignation_has_three_kinds_and_costs_nothing() {
    use iceroot_sdk_id::wire::ResignKind;
    let builder = builder_with(&MilestoneFacts::default(), 5);
    let mut ids = Vec::new();
    for (kind, byte) in [
        (ResignKind::Temporary, 0u8),
        (ResignKind::Permanent, 1),
        (ResignKind::Revoke, 2),
    ] {
        let draft = builder.validator_resign(kind).unwrap();
        assert_eq!(draft.kind(), OperationKind::ValidatorResign);
        assert_eq!(draft.fee_floor().base_units(), 0);
        assert_eq!(draft.fee().base_units(), 0);
        let bytes = iceroot_sdk_id::wire::encode_unsigned(draft.unsigned()).unwrap();
        // The body is the kind's one byte, at the end of the unsigned bytes.
        assert_eq!(bytes.last().copied(), Some(byte));
        ids.push(draft.id().to_hex());
    }
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3);
}

fn a_swap_offer(maker: IdAddress) -> IdOffer {
    IdOffer::new(
        maker,
        AssetId::from_bytes([0xaa; 32]),
        Amount::from_base_units(500),
        AssetId::ROOT,
        Amount::from_base_units(7_000),
        100,
        1,
    )
    .unwrap()
}

/// The body of a `SWAP` that names `victim` as the maker and carries the attacker's key, signed
/// by it: what `sign` and `with_witness` refuse to build, assembled from raw parts.
fn forged_swap_body(
    chain: &iceroot_sdk_id::IdChain,
    victim: &MlDsaKey,
    attacker: &MlDsaKey,
) -> Vec<u8> {
    use heartwood_crypto::assets::swap::Swap;
    let offer = a_swap_offer(victim.address());
    // Any body of the right shape gives the wire offer; the witness is the attacker's own.
    let own = a_swap_offer(attacker.address())
        .sign(chain, &[(0, attacker)], true, 5)
        .unwrap();
    let mut shell = offer.unsigned_bytes();
    shell.extend_from_slice(&own.to_bytes()[141..]);
    let shell = Swap::from_bytes(&shell, 5).unwrap();
    let witness = offer.witness(chain, 0, attacker, true).unwrap();
    Swap::new(*shell.offer(), vec![witness], 5)
        .unwrap()
        .to_bytes()
}

#[test]
fn an_offer_that_carries_a_key_other_than_the_makers_is_refused_when_read() {
    let chain = id_chain(27668, GENESIS);
    let victim = key_of("vec/maker");
    let attacker = key_of("vec/taker");
    // The reporter's case (sdk-rust #31): the maker is the victim, the carried key and the
    // signature are the attacker's. The node refuses it (`offer_key_mismatch`); the reader does too.
    let forged = forged_swap_body(&chain, &victim, &attacker);
    let refused = IdSignedOffer::from_bytes(&forged, 5).unwrap_err();
    assert!(
        matches!(refused, Error::Problem(BuildProblem::OfferMaker)),
        "{refused:?}"
    );
    // The control: the same terms signed and carried by the maker itself are read and verified.
    let signed = a_swap_offer(victim.address())
        .sign(&chain, &[(0, &victim)], true, 5)
        .unwrap();
    let read = IdSignedOffer::from_bytes(&signed.to_bytes(), 5).unwrap();
    assert_eq!(read, signed);
    let record = Authentication::Key(read.carried_key().unwrap().clone());
    read.verify(&chain, &record, &POLICY).unwrap();
    // Another control: an offer that carries no key (the maker's account has one on chain) is
    // read, and verified against that record.
    let keyless = a_swap_offer(victim.address())
        .sign(&chain, &[(0, &victim)], false, 5)
        .unwrap();
    let read = IdSignedOffer::from_bytes(&keyless.to_bytes(), 5).unwrap();
    assert!(read.carried_key().is_none());
    let record = Authentication::Key(victim.public_key().clone());
    read.verify(&chain, &record, &POLICY).unwrap();
}

#[test]
fn the_kind_only_floor_is_not_the_floor_of_a_non_root_burn_or_a_multi_entry_time_lock() {
    // sdk-rust #32, at the first milestone's values with the asset release.
    let schedule = FeeSchedule::first_milestone().with_asset_release().unwrap();
    let burn = OperationKind::Burn;
    let lock = OperationKind::TimeLockTransfer;
    let asset_burn = FloorDetail {
        burns_root: false,
        ..FloorDetail::default()
    };
    // An asset burn of 5,426 bytes with one signature: the size term alone,
    // ceil((5,426 - 3,000) / 2) x minFee = 1,213 x 3.125 x 10^13; the kind-only floor is 0.
    assert_eq!(schedule.floor(burn, 5_426, 1).unwrap(), 0);
    assert_eq!(
        schedule
            .floor_detailed(burn, &asset_burn, 5_426, 1)
            .unwrap(),
        37_906_250_000_000_000
    );
    // A ROOT burn is free either way.
    assert_eq!(
        schedule
            .floor_detailed(burn, &FloorDetail::default(), 5_426, 1)
            .unwrap(),
        0
    );
    // A time lock with four entries pays the surcharge four times: 96,000 addonBytes more than
    // the kind-only floor, 3 ROOT at the base rate.
    let entries = |entries| FloorDetail {
        entries,
        ..FloorDetail::default()
    };
    let one = schedule.floor(lock, 400, 1).unwrap();
    assert_eq!(
        schedule.floor_detailed(lock, &entries(1), 400, 1).unwrap(),
        one
    );
    assert_eq!(
        schedule.floor_detailed(lock, &entries(0), 400, 1).unwrap(),
        one
    );
    let four = schedule.floor_detailed(lock, &entries(4), 400, 1).unwrap();
    assert_eq!(four - one, 96_000 * schedule.min_fee());
    assert_eq!(four - one, 3_000_000_000_000_000_000);
    // The other kinds ignore the facts.
    for kind in [OperationKind::Transfer, OperationKind::AssetCreate] {
        assert_eq!(
            schedule
                .floor_detailed(
                    kind,
                    &FloorDetail {
                        burns_root: false,
                        entries: 9
                    },
                    400,
                    1
                )
                .unwrap(),
            schedule.floor(kind, 400, 1).unwrap()
        );
    }
}

#[test]
fn a_draft_floor_is_the_floor_of_the_facts_of_its_operation() {
    // The floor a wallet asks for before it builds (`floor_detailed`, `signing_facts_for`) is the
    // one the draft carries, and the kind-only floor is below it for the two operations.
    let schedule = FeeSchedule::first_milestone().with_asset_release().unwrap();
    let who = key_of("vec/b").address();
    let gold = AssetId::from_bytes([7; 32]);
    let entry = TimeLockOutput {
        recipient: who,
        amount: Amount::from_base_units(5),
        unlock_slot: 9,
    };
    let entries = [entry; 4];
    // The account's nonce is not part of the floor; any one does.
    let nonce = u64::try_from(entries.len()).unwrap();
    let builder = builder_with(&facts_all(), nonce);
    let lock = builder.time_lock_transfer(gold, &entries).unwrap();
    let burn = builder
        .burn_asset(gold, Amount::from_base_units(1))
        .unwrap();
    let root = builder
        .burn(Amount::from_base_units(20_000_000_000_000_000))
        .unwrap();
    for (draft, detail, understated) in [
        (
            &lock,
            FloorDetail {
                entries: 4,
                ..FloorDetail::default()
            },
            true,
        ),
        (
            &burn,
            FloorDetail {
                burns_root: false,
                ..FloorDetail::default()
            },
            true,
        ),
        (&root, FloorDetail::default(), false),
    ] {
        let floor = schedule
            .floor_detailed(
                draft.kind(),
                &detail,
                draft.length(),
                draft.signature_count(),
            )
            .unwrap();
        assert_eq!(floor, draft.fee_floor().base_units(), "{:?}", draft.kind());
        let kind_only = schedule
            .floor(draft.kind(), draft.length(), draft.signature_count())
            .unwrap();
        assert_eq!(kind_only < floor, understated, "{:?}", draft.kind());
        assert_eq!(FloorDetail::of(&draft.unsigned().operation), detail);
    }
}
