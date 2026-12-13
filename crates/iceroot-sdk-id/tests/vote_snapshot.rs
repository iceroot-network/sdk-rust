//! The vote library's snapshot from the pages of the indexer's snapshot route, read from the
//! recorded answers of the indexer client's fixtures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{
    ChainPin, Configuration, Hash32, Indexer, IndexerUnchecked, Paging, SnapshotAnswer,
};
use iceroot_sdk_id::vote::{SnapshotProblem, vote_snapshot};
use iceroot_vote::{
    RelaySnapshot, RelayValidator, Resignation, SnapshotSource, ValidatorStatus, VoteSnapshot,
    Voter,
};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const EXAMPLEVAL: &str = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../iceroot-sdk-api/tests/fixtures/v2")
        .join(name);
    fs::read(path).unwrap()
}

fn indexer() -> Indexer {
    let pin = ChainPin::new(
        Some(27668),
        Some(*Hash32::from_hex(GENESIS).unwrap().as_bytes()),
    )
    .unwrap();
    let unchecked = IndexerUnchecked::new(pin, "iceroot-devnet").unwrap();
    let configuration: Configuration = unchecked
        .configuration()
        .decode(&Response::new(
            200,
            fixture("network-configuration.answer.json"),
        ))
        .unwrap();
    let status = unchecked
        .status()
        .decode(&Response::new(200, fixture("indexer-status.answer.json")))
        .unwrap();
    unchecked.accept(&status, &configuration).unwrap()
}

fn page(name: &str) -> SnapshotAnswer {
    // The recorded first page of two was read with a limit of one.
    let paging = if name.contains(".page.") {
        Paging::new(0, 1).unwrap()
    } else {
        Paging::first()
    };
    indexer()
        .validator_snapshot(None, paging)
        .decode(&Response::new(200, fixture(name)))
        .unwrap()
}

#[test]
fn the_specifications_snapshot_becomes_a_vote_snapshot() {
    let answer = page("indexer-validator-snapshot.answer.json");
    let snapshot = vote_snapshot(&[answer]).unwrap();
    assert_eq!(snapshot.source, SnapshotSource::Indexer);
    assert_eq!(snapshot.height, 238_126);
    assert_eq!((snapshot.seats, snapshot.block_time_seconds), (1, 8));
    assert_eq!(snapshot.records.len(), 1);
    let record = snapshot.record("exampleval").unwrap();
    assert_eq!(record.address, EXAMPLEVAL);
    assert_eq!(record.status, ValidatorStatus::Active);
    assert_eq!(record.seated_days_in_window, Some(22));
    assert_eq!(record.voters, 3);
    assert_eq!(record.production.unwrap().assigned, 6003);
    let declared = record.declarations.as_ref().unwrap();
    assert_eq!(declared.operator.as_deref(), Some("Example Operator"));
    assert_eq!(declared.hosting.as_deref(), Some("Example Hosting"));
    assert!(declared.complete);
    assert_eq!(record.payouts.unwrap().per_unit_weight, 169_700);
    assert_eq!(record.self_funded_weight_bp, Some(0));
}

#[test]
fn a_resigned_validator_is_kept_with_its_account_hand_written_from_the_spec() {
    let snapshot = vote_snapshot(&[page("indexer-validator-snapshot.two.answer.json")]).unwrap();
    assert_eq!(snapshot.records.len(), 2);
    let gone = snapshot.record("zzval").unwrap();
    assert_eq!(gone.status, ValidatorStatus::ResignedPermanent);
    assert_eq!(gone.rank, None);
    assert_eq!(snapshot.voter(EXAMPLEVAL), Voter::Validator);
    assert_eq!(snapshot.voter(&gone.address), Voter::Ordinary);
}

#[test]
fn the_pages_of_one_read_join_and_a_missing_page_is_named_hand_written_from_the_spec() {
    let both = page("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first.validators.truncate(1);
    first.next_offset = Some(1);
    let mut second = both.clone();
    second.validators.remove(0);
    let joined = vote_snapshot(&[first.clone(), second]).unwrap();
    assert_eq!(joined, vote_snapshot(&[both]).unwrap());
    // The recorded first page of two alone says two validators and holds one.
    let recorded_first = page("indexer-validator-snapshot.page.answer.json");
    assert_eq!(
        vote_snapshot(&[recorded_first]),
        Err(SnapshotProblem::Incomplete { held: 1, total: 2 })
    );
    assert_eq!(vote_snapshot(&[]), Err(SnapshotProblem::NoPages));
}

#[test]
fn pages_that_are_not_the_successive_pages_of_one_read_are_named_hand_written_from_the_spec() {
    let both = page("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first.validators.truncate(1);
    first.next_offset = Some(1);
    let mut second = both.clone();
    second.validators.remove(0);
    // The same page twice, and the pages the wrong way round.
    assert_eq!(
        vote_snapshot(&[first.clone(), first.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    assert_eq!(
        vote_snapshot(&[second.clone(), first.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    // A validator out of its place in a page.
    let mut swapped = both.clone();
    swapped.validators.reverse();
    assert_eq!(
        vote_snapshot(&[swapped]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    // A first page whose content is right but whose `next_offset` points elsewhere than where
    // it ends (a plain-number edit of the offset).
    let mut misdirected = first.clone();
    misdirected.next_offset = Some(5);
    assert_eq!(
        vote_snapshot(&[misdirected, second.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    assert!(vote_snapshot(&[first, second]).is_ok());
}

#[test]
fn pages_of_two_blocks_are_not_joined_plain_number_edit_of_the_height_hand_written_from_the_spec() {
    let both = page("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first.validators.truncate(1);
    let mut second = both.clone();
    second.validators.remove(0);
    second.block_identifier.index += 1;
    assert_eq!(
        vote_snapshot(&[first, second]),
        Err(SnapshotProblem::MixedPages)
    );
}

#[test]
fn the_indexers_snapshot_and_a_relay_list_of_the_same_validators_agree_on_what_both_know_hand_written_from_the_spec()
 {
    let answer = page("indexer-validator-snapshot.two.answer.json");
    let from_indexer = vote_snapshot(std::slice::from_ref(&answer)).unwrap();
    // The relay lists the same validators with the same names, accounts, ranks, weights and
    // voters; its counters are the lifetime ones, which here are the window's.
    let relay = RelaySnapshot {
        height: answer.block_identifier.index,
        seats: answer.seats,
        block_time_seconds: answer.block_time_seconds,
        validators: answer
            .validators
            .iter()
            .map(|v| RelayValidator {
                name: v.name.clone(),
                address: v.address.clone(),
                rank: v.rank,
                resignation: match v.status {
                    iceroot_sdk_api::v2::ValidatorStatus::Active => None,
                    iceroot_sdk_api::v2::ValidatorStatus::ResignedTemporary => {
                        Some(Resignation::Temporary)
                    }
                    iceroot_sdk_api::v2::ValidatorStatus::ResignedPermanent => {
                        Some(Resignation::Permanent)
                    }
                },
                vote_weight: v.vote_weight,
                voters: u32::try_from(v.voters).unwrap(),
                produced_blocks: v.production.forged,
                missed_blocks: Some(v.production.assigned - v.production.forged),
                registered_height: Some(v.registration_height),
                first_forged_height: None,
            })
            .collect(),
    };
    let from_relay = VoteSnapshot::from_relay(relay);
    assert_eq!(from_indexer.records.len(), from_relay.records.len());
    for (indexed, relayed) in from_indexer.records.iter().zip(&from_relay.records) {
        assert_eq!(indexed.name, relayed.name);
        assert_eq!(indexed.address, relayed.address);
        assert_eq!(indexed.rank, relayed.rank);
        assert_eq!(indexed.status, relayed.status);
        assert_eq!(indexed.seated, relayed.seated);
        assert_eq!(indexed.vote_weight, relayed.vote_weight);
        assert_eq!(indexed.voters, relayed.voters);
        assert_eq!(indexed.registered_height, relayed.registered_height);
        // A relay keeps no record for a validator with no assigned slot; the indexer states
        // zero of zero, and the library treats the two alike.
        assert_eq!(
            indexed
                .production
                .filter(|production| production.assigned > 0),
            relayed.production
        );
    }
    assert_eq!(from_indexer.height, from_relay.height);
    assert_eq!(from_indexer.seats, from_relay.seats);
    assert_eq!(
        from_indexer.block_time_seconds,
        from_relay.block_time_seconds
    );
    // The windowed facts only the indexer has.
    assert!(from_indexer.records[0].declarations.is_some());
    assert!(from_relay.records[0].declarations.is_none());
    for address in [EXAMPLEVAL, from_indexer.records[1].address.as_str()] {
        assert_eq!(from_indexer.voter(address), from_relay.voter(address));
    }
}
