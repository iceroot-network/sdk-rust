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

use heartwood_crypto_id::transactions::registry::OperationKind;
use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{Configuration, Fees, Unchecked};
use iceroot_sdk_core::profile::{IdDevnetOptions, Profile};
use iceroot_sdk_id::relay::{check_configuration, fee_schedule, pin_of_chain, pin_of_profile};
use iceroot_sdk_id::{ChainProblem, Error, FeeProblem};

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
