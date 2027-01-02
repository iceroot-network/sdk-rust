//! The node API client bound to the ID chain: the pin from a profile or a loaded chain, the check
//! of a relay's configuration against the chain, and the fee floor the configuration states.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::PathBuf;

use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::registry::OperationKind;
use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{AccountDetails, Configuration, Fees, TransactionAnswer, Unchecked};
use iceroot_sdk_core::profile::{IdDevnetOptions, Profile};
use iceroot_sdk_id::relay::{
    MilestoneFacts, check_configuration, fee_schedule, fee_schedule_for_next_block,
    milestone_facts, pin_of_chain, pin_of_profile, signing_facts,
};
use iceroot_sdk_id::{BuildProblem, ChainProblem, Error, FeeProblem, FeeSchedule};

use common::id_chain;

/// The genesis hash of the specification's example network.
const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";

fn fixture(name: &str) -> Vec<u8> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../iceroot-sdk-api/tests/fixtures/v2");
    std::fs::read(dir.join(name)).unwrap()
}

fn configuration(name: &str) -> Configuration {
    serde_json::from_slice(&fixture(name)).unwrap()
}

#[test]
fn the_pin_comes_from_the_profile_or_the_loaded_chain() {
    let unpinned = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
    let pin = pin_of_profile(&unpinned).unwrap();
    assert_eq!((pin.chain_id(), pin.genesis_hash()), (None, None));

    let pinned = Profile::id_devnet(IdDevnetOptions {
        chain_id: Some("27668".into()),
        genesis_hash: Some(GENESIS.to_ascii_uppercase()),
        ..IdDevnetOptions::default()
    })
    .unwrap();
    let pin = pin_of_profile(&pinned).unwrap();
    assert_eq!(pin.chain_id(), Some(27668));
    assert_eq!(
        pin.genesis_hash().map(|h| h.to_vec()),
        Some(hex::decode(GENESIS).unwrap())
    );

    let chain = id_chain(27668, GENESIS);
    assert_eq!(pin_of_chain(&chain).unwrap(), pin);
}

#[test]
fn a_profile_pins_a_relay_and_a_first_contact_pins_the_profile() {
    let answer = |name: &str| Response::new(200, fixture(name));
    let profile = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
    // First contact: nothing pinned, the first relay is believed and the profile learns its chain.
    let relay = Unchecked::new(pin_of_profile(&profile).unwrap(), "iceroot-devnet").unwrap();
    let read = relay
        .configuration()
        .decode(&answer("network-configuration.answer.json"));
    let api = relay.accept(&read.unwrap()).unwrap();
    let learned = profile
        .with_chain_id(&api.pin().chain_id().unwrap().to_string())
        .unwrap()
        .with_genesis_hash(
            &api.pin()
                .genesis_hash()
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        )
        .unwrap();
    // The next run holds every relay to it.
    let second = Unchecked::new(pin_of_profile(&learned).unwrap(), "iceroot-devnet").unwrap();
    assert!(
        second
            .configuration()
            .decode(&answer("network-configuration.answer.json"))
            .is_ok()
    );
    for other in [
        "network-configuration.other-chain-id.answer.json",
        "network-configuration.other-genesis.answer.json",
    ] {
        assert!(
            second.configuration().decode(&answer(other)).is_err(),
            "{other}"
        );
    }
}

#[test]
fn a_configuration_is_held_to_the_loaded_chain() {
    let chain = id_chain(27668, GENESIS);
    let spec = configuration("network-configuration.answer.json");
    assert!(check_configuration(&chain, &spec).is_ok());

    let other_chain = configuration("network-configuration.other-chain-id.answer.json");
    assert!(matches!(
        check_configuration(&chain, &other_chain),
        Err(Error::Chain(ChainProblem::ChainId {
            expected: 27668,
            actual: 27669
        }))
    ));
    let other_genesis = configuration("network-configuration.other-genesis.answer.json");
    assert!(matches!(
        check_configuration(&chain, &other_genesis),
        Err(Error::Chain(ChainProblem::GenesisHash { .. }))
    ));
    let other_network = configuration("network-configuration.other-network.answer.json");
    assert!(matches!(
        check_configuration(&chain, &other_network),
        Err(Error::Chain(ChainProblem::NetworkName))
    ));
    let mut other_epoch = spec.clone();
    other_epoch.epoch_unix += 1;
    assert!(matches!(
        check_configuration(&chain, &other_epoch),
        Err(Error::Chain(ChainProblem::Epoch))
    ));
    let mut mainnet_prefix = spec;
    "ice".clone_into(&mut mainnet_prefix.hrp);
    assert!(matches!(
        check_configuration(&chain, &mainnet_prefix),
        Err(Error::Chain(ChainProblem::Prefix {
            expected: "tice",
            actual: "ice"
        }))
    ));
}

#[test]
fn the_fee_floor_is_read_from_the_milestone_the_configuration_states() {
    // The specification's example lists eleven keys and none of the fee allowance: a schedule
    // cannot be made from it.
    let short = configuration("network-configuration.answer.json");
    assert!(matches!(
        fee_schedule(&short),
        Err(Error::Fee(FeeProblem::Unset(
            "dynamicFees.witnessAllowance"
        )))
    ));

    let full = configuration("network-configuration.full-milestone.answer.json");
    let schedule = fee_schedule(&full).unwrap();
    assert_eq!(
        (schedule.min_fee(), schedule.witness_allowance()),
        (31_250_000_000_000, 3000)
    );
    assert_eq!(schedule.addon_bytes(OperationKind::Transfer), 85);
    // The floor of the specification's transfer: 1,298 fee units, 0.0405625 ROOT.
    let floor = schedule.floor(OperationKind::Transfer, 5426, 1).unwrap();
    assert_eq!(floor, 40_562_500_000_000_000);
    // It is the floor the node's own fee answer states for the same transfer.
    let fees: Fees = serde_json::from_slice(&fixture("network-fees.answer.json")).unwrap();
    let estimate = &fees.estimates.as_ref().unwrap()[0];
    assert_eq!(estimate.fee, floor);
    assert_eq!(fees.fees.min_fee, schedule.min_fee());
    assert_eq!(
        fees.fees.witness_allowance.ml_dsa_65,
        schedule.witness_allowance()
    );
    assert_eq!(fees.fees.add_on_bytes["TRANSFER"], 85);
}

#[test]
fn the_surcharges_of_the_asset_release_are_read_from_the_milestone() {
    let mut full = configuration("network-configuration.full-milestone.answer.json");
    // Before the release none is set: the asset operations add nothing.
    let before = fee_schedule(&full).unwrap();
    assert_eq!(before.addon_bytes(OperationKind::AssetCreate), 0);
    // 75 ROOT at the base rate of 3.125 x 10^13 is 2.4 x 10^6 fee units; 1 ROOT is 32,000.
    full.milestone["dynamicFees.addonBytes"]["assetCreate"] = serde_json::json!(2_400_000);
    full.milestone["dynamicFees.addonBytes"]["timeLockTransfer"] = serde_json::json!(32_000);
    let schedule = fee_schedule(&full).unwrap();
    assert_eq!(schedule.addon_bytes(OperationKind::AssetCreate), 2_400_000);
    assert_eq!(
        schedule.addon_bytes(OperationKind::TimeLockTransfer),
        32_000
    );
    assert_eq!(schedule.addon_bytes(OperationKind::Swap), 0);
    // It is the schedule the specification's surcharges give.
    let reference = FeeSchedule::first_milestone().with_asset_release().unwrap();
    assert_eq!(
        schedule.addon_bytes(OperationKind::AssetCreate),
        reference.addon_bytes(OperationKind::AssetCreate)
    );
    assert_eq!(
        schedule.addon_bytes(OperationKind::TimeLockTransfer),
        reference.addon_bytes(OperationKind::TimeLockTransfer)
    );
}

#[test]
fn the_asset_switch_and_the_name_lists_are_read_from_the_milestone_the_configuration_states() {
    let mut full = configuration("network-configuration.full-milestone.answer.json");
    // A milestone that names neither: the asset release is off and no list version is set.
    let neither = MilestoneFacts {
        max_transaction_bytes: Some(32_768),
        ..MilestoneFacts::default()
    };
    assert_eq!(milestone_facts(&full).unwrap(), neither);
    full.milestone
        .insert("names.listVersion".to_owned(), serde_json::json!(1));
    full.milestone
        .insert("seedbed.assets".to_owned(), serde_json::json!(true));
    assert_eq!(
        milestone_facts(&full).unwrap(),
        MilestoneFacts {
            assets: true,
            seedbed: SeedbedFeatures {
                assets: true,
                ..SeedbedFeatures::default()
            },
            name_list_version: Some(1),
            ..neither
        }
    );
    // Off is off, and a value of the wrong type is refused by Heartwood Core's loader.
    full.milestone
        .insert("seedbed.assets".to_owned(), serde_json::json!(false));
    assert!(!milestone_facts(&full).unwrap().assets);
    full.milestone
        .insert("seedbed.assets".to_owned(), serde_json::json!("yes"));
    assert!(milestone_facts(&full).is_err());
}

#[test]
fn the_next_blocks_fee_floor_is_read_from_the_fee_answer() {
    let fees: Fees = serde_json::from_slice(&fixture("network-fees.answer.json")).unwrap();
    let next = fee_schedule_for_next_block(&fees).unwrap();
    // It agrees with the configuration that states the same milestone (which lists three
    // surcharges; the fee answer lists all).
    let tip = fee_schedule(&configuration(
        "network-configuration.full-milestone.answer.json",
    ))
    .unwrap();
    assert_eq!(
        (next.min_fee(), next.witness_allowance()),
        (tip.min_fee(), tip.witness_allowance())
    );
    for kind in [
        OperationKind::Transfer,
        OperationKind::Vote,
        OperationKind::MultisigRegister,
    ] {
        assert_eq!(next.addon_bytes(kind), tip.addon_bytes(kind));
    }
    assert_eq!(
        next.floor(OperationKind::Transfer, 5426, 1).unwrap(),
        40_562_500_000_000_000
    );
    assert_eq!(
        next.addon_bytes(OperationKind::ValidatorRegister),
        8_000_000
    );
    // A ROOT burn has no fee floor and no surcharge to set.
    assert_eq!(next.floor(OperationKind::Burn, 5426, 1).unwrap(), 0);
    // A surcharge beyond the range the configuration allows is not believed.
    let mut beyond = fees.clone();
    beyond
        .fees
        .add_on_bytes
        .insert("TRANSFER".to_owned(), serde_json::json!(1u64 << 41));
    assert!(matches!(
        fee_schedule_for_next_block(&beyond),
        Err(Error::Fee(FeeProblem::AddonRange))
    ));
    // An operation the answer leaves out is no schedule either (it names every operation).
    let mut missing = fees.clone();
    missing.fees.add_on_bytes.remove("VALIDATOR_REGISTER");
    assert!(matches!(
        fee_schedule_for_next_block(&missing),
        Err(Error::Fee(FeeProblem::Unset(_)))
    ));
    // A base rate of zero is no schedule.
    let mut free = fees;
    free.fees.min_fee = 0;
    assert!(matches!(
        fee_schedule_for_next_block(&free),
        Err(Error::Fee(FeeProblem::MinFeeZero))
    ));
}

#[test]
fn an_evidence_entry_of_an_enforcing_network_is_skipped_by_the_fee_schedule() {
    // On a network that enforces finality the answer also lists `EVIDENCE`, with 0: it has no
    // fee and no surcharge key, so the schedule is the one of a network without it.
    let plain: Fees = serde_json::from_slice(&fixture("network-fees.answer.json")).unwrap();
    let enforcing: Fees =
        serde_json::from_slice(&fixture("network-fees.enforced.answer.json")).unwrap();
    assert_eq!(enforcing.fees.add_on_bytes["EVIDENCE"], 0);
    assert!(!plain.fees.add_on_bytes.contains_key("EVIDENCE"));
    assert_eq!(
        fee_schedule_for_next_block(&enforcing).unwrap(),
        fee_schedule_for_next_block(&plain).unwrap()
    );
    // The entry is not needed either: a network without finality leaves it out.
    let mut without = enforcing.clone();
    without.fees.add_on_bytes.remove("EVIDENCE");
    assert_eq!(
        fee_schedule_for_next_block(&without).unwrap(),
        fee_schedule_for_next_block(&enforcing).unwrap()
    );
    // And a surcharge written on it changes nothing: it has no surcharge key to set.
    let mut odd = enforcing;
    odd.fees
        .add_on_bytes
        .insert("EVIDENCE".to_owned(), serde_json::json!(99));
    assert_eq!(
        fee_schedule_for_next_block(&odd).unwrap(),
        fee_schedule_for_next_block(&plain).unwrap()
    );
}

#[test]
fn the_nonce_and_the_fee_floor_come_from_the_account_and_the_pool() {
    let details: AccountDetails =
        serde_json::from_slice(&fixture("account-details.answer.json")).unwrap();
    let pooled: TransactionAnswer =
        serde_json::from_slice(&fixture("mempool-transaction.answer.json")).unwrap();
    let schedule = fee_schedule(&configuration(
        "network-configuration.full-milestone.answer.json",
    ))
    .unwrap();
    // The account has confirmed nonce 0 and its nonce-1 transaction in the pool: next is 2, and
    // only a nonce-1 transaction carries the key.
    let facts = signing_facts(
        &details,
        std::slice::from_ref(&pooled.transaction),
        &schedule,
        OperationKind::Transfer,
        5426,
        1,
    )
    .unwrap();
    assert_eq!(facts.nonce, 2);
    // An offer names the confirmed nonce, which is neither of those: here 0, with nonce 1 pooled.
    assert_eq!(facts.confirmed_nonce, details.nonce);
    assert!(facts.confirmed_nonce < facts.nonce - 1);
    // Nonce 1 is in the pool and carried the key; nonce 2 carries none.
    assert!(!facts.carries_key);
    assert_eq!(facts.fee_floor, 40_562_500_000_000_000);
    // Without the pool read, the node's own pool nonce gives the same answer.
    let alone = signing_facts(&details, &[], &schedule, OperationKind::Transfer, 5426, 1).unwrap();
    assert_eq!(alone, facts);
    // A new account's first transaction has nonce 1 and carries the key.
    let fresh: AccountDetails =
        serde_json::from_slice(&fixture("account-details.new.answer.json")).unwrap();
    let first = signing_facts(&fresh, &[], &schedule, OperationKind::Transfer, 5426, 1).unwrap();
    assert_eq!((first.nonce, first.carries_key), (1, true));
    // An account at the end of the nonce space has no next nonce.
    let mut used_up = details;
    used_up.mempool_nonce = u64::MAX;
    assert!(matches!(
        signing_facts(&used_up, &[], &schedule, OperationKind::Transfer, 5426, 1),
        Err(Error::Problem(BuildProblem::NonceExhausted))
    ));
}
