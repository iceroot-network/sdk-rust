//! The finality members of the node API: the answers read into their types, the requests of the
//! `/finality/*` routes and the readers that hold their answers to what was asked, with answers
//! written by hand from the specification's tables and the recorded answers of a network that
//! does not enforce finality. An edit in memory changes plain numbers or words only, never a hash,
//! key, signature or encoded byte.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use iceroot_sdk_api::v2::{
    BlockAnswer, FinalityConfiguration, FinalityElection, FinalityMode, FinalityStatus,
    FinalityValidator, PendingRole, Status, TransactionAnswer,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn bytes(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2");
    fs::read(path.join(name)).unwrap()
}

fn value(name: &str) -> Value {
    serde_json::from_slice(&bytes(name)).unwrap()
}

fn read<T: DeserializeOwned>(name: &str) -> T {
    serde_json::from_slice(&bytes(name)).unwrap()
}

/// The answer is read into `T`, and writing `T` out again gives the answer: no member is lost and
/// none is invented.
fn loses_nothing<T: DeserializeOwned + Serialize>(name: &str) -> T {
    let read: T = read(name);
    assert_eq!(serde_json::to_value(&read).unwrap(), value(name), "{name}");
    read
}

fn refused<T: DeserializeOwned>(mut answer: Value, edit: impl FnOnce(&mut Value)) -> bool {
    edit(&mut answer);
    serde_json::from_value::<T>(answer).is_err()
}

#[test]
fn a_network_that_does_not_enforce_finality_has_no_finalized_member() {
    // The recorded answers of the earlier chapters of the API carry no finality member, and the
    // typed readers say so with `None`: they never read it as `false` or 0.
    let status: Status = loses_nothing("network-status.answer.json");
    assert_eq!(status.finalized_height(), None);
    let two: BlockAnswer = loses_nothing("block-two.answer.json");
    assert_eq!(two.block.finalized(), None);
    let genesis: BlockAnswer = loses_nothing("block-genesis.answer.json");
    assert_eq!(genesis.block.finalized(), None);
    assert!(
        genesis
            .block
            .transactions
            .iter()
            .all(|transaction| transaction.finalized().is_none())
    );
    let transaction: TransactionAnswer = loses_nothing("block-transaction.answer.json");
    assert_eq!(transaction.transaction.finalized(), None);
}

#[test]
fn the_members_of_an_enforcing_network_are_typed_over_the_views() {
    let status: Status = loses_nothing("network-status.enforced.answer.json");
    assert_eq!(status.finalized_height(), Some(1));
    // `finalized_height` is a number of the metadata, kept beside the chain's own members.
    assert_eq!(status.metadata.chain_id, 27_668);

    let two: BlockAnswer = loses_nothing("block-two.enforced.answer.json");
    assert_eq!(two.block.finalized(), Some(false));
    // The block-level transaction has no `finalized` member of its own.
    assert_eq!(two.block.transactions[0].finalized(), None);
    let final_two: BlockAnswer = loses_nothing("block-two.enforced-final.answer.json");
    assert_eq!(final_two.block.finalized(), Some(true));

    let genesis: BlockAnswer = loses_nothing("block-genesis.enforced.answer.json");
    assert_eq!(genesis.block.finalized(), Some(true));
    assert_eq!(genesis.block.transactions[0].finalized(), Some(true));

    let transaction: TransactionAnswer = loses_nothing("block-transaction.enforced.answer.json");
    assert_eq!(transaction.transaction.finalized(), Some(true));
    let pending: TransactionAnswer = loses_nothing("block-transaction.pending.answer.json");
    assert_eq!(pending.transaction.finalized(), Some(false));
}

#[test]
fn a_member_of_the_wrong_type_is_not_a_figure() {
    let mut status: Status = read("network-status.enforced.answer.json");
    status
        .metadata
        .other
        .insert("finalized_height".into(), json!("1"));
    assert_eq!(status.finalized_height(), None);
    let mut block: BlockAnswer = read("block-two.enforced.answer.json");
    block
        .block
        .metadata
        .other
        .insert("finalized".into(), json!(1));
    assert_eq!(block.block.finalized(), None);
    // A transaction's member is typed: a text is refused when the answer is read.
    assert!(refused::<TransactionAnswer>(
        value("block-transaction.enforced.answer.json"),
        |answer| answer["transaction"]["metadata"]["finalized"] = json!("true")
    ));
}

#[test]
fn the_finality_status_follows_the_example_of_the_specification() {
    let shadow: FinalityStatus = loses_nothing("finality-status.shadow.answer.json");
    assert_eq!(shadow.mode, FinalityMode::Shadow);
    assert_eq!(shadow.block_identifier.index, 300);
    assert_eq!(shadow.finalized_height, 190);
    assert_eq!(shadow.window_lag, 110);
    assert_eq!(shadow.fields_from_height, Some(1));
    assert!(shadow.counters.is_none());

    let counters: FinalityStatus = loses_nothing("finality-status.counters.answer.json");
    let counted = counters.counters.unwrap();
    assert_eq!(counted.prevote_unexpected, 2);
    assert_eq!(counted.previous_forged_below_latest, 1);

    let enforced: FinalityStatus = loses_nothing("finality-status.enforced.answer.json");
    assert_eq!(enforced.mode, FinalityMode::Enforced);

    // `fields_from_height` and `counters` may be null but are never left out.
    for member in ["fields_from_height", "counters", "finalized_height", "mode"] {
        assert!(
            refused::<FinalityStatus>(value("finality-status.shadow.answer.json"), |answer| {
                answer.as_object_mut().unwrap().remove(member);
            }),
            "{member}"
        );
    }
    // A member a later release adds is kept.
    let mut extended = value("finality-status.shadow.answer.json");
    extended["next_thing"] = json!({ "a": 1 });
    let read: FinalityStatus = serde_json::from_value(extended.clone()).unwrap();
    assert_eq!(read.other["next_thing"], json!({ "a": 1 }));
    assert_eq!(serde_json::to_value(&read).unwrap(), extended);
}

#[test]
fn the_validator_view_keeps_the_seat_apart_from_the_old_rank() {
    let seated: FinalityValidator = loses_nothing("finality-validator.answer.json");
    let detail = seated.detail.as_ref().unwrap();
    assert!(seated.enforced() && detail.seated && detail.eligible);
    assert_eq!(
        (detail.seated_rank, detail.ranking_rank),
        (Some(1), Some(1))
    );
    assert!(detail.jailed.is_none() && detail.pending_change.is_none());

    let jailed: FinalityValidator = loses_nothing("finality-validator.jailed.answer.json");
    let detail = jailed.detail.unwrap();
    assert!(!detail.seated && !detail.eligible);
    assert_eq!((detail.seated_rank, detail.ranking_rank), (None, Some(3)));
    let jail = detail.jailed.unwrap();
    assert_eq!(
        (
            jail.until_round,
            jail.withheld_until_round,
            jail.evidence_height
        ),
        (40, 60, 12)
    );
    let change = detail.pending_change.unwrap();
    assert_eq!(
        (change.election_height, change.role),
        (30, PendingRole::Leaving)
    );

    let none: FinalityValidator = loses_nothing("finality-validator.not-enforced.answer.json");
    assert!(!none.enforced() && none.detail.is_none());

    // Every member is there on an enforcing network (null where the table allows it), and none
    // is there on another.
    for member in [
        "seated",
        "seated_rank",
        "ranking_rank",
        "eligible",
        "jailed",
        "pending_change",
    ] {
        assert!(
            refused::<FinalityValidator>(value("finality-validator.answer.json"), |answer| {
                answer.as_object_mut().unwrap().remove(member);
            }),
            "{member}"
        );
    }
    assert!(refused::<FinalityValidator>(
        value("finality-validator.not-enforced.answer.json"),
        |answer| answer["seated"] = json!(true)
    ));
}

#[test]
fn the_election_view_pages_a_ranking_only_when_the_round_was_checked() {
    let checked: FinalityElection = loses_nothing("finality-election.answer.json");
    let detail = checked.detail.as_ref().unwrap();
    assert!(detail.checked());
    let ranking = detail.ranking.as_ref().unwrap();
    assert_eq!(ranking.entries.len(), 2);
    assert_eq!((ranking.total_count, ranking.next_offset), (2, None));
    assert!(detail.change.is_none());

    let page: FinalityElection = loses_nothing("finality-election.page.answer.json");
    let detail = page.detail.unwrap();
    assert_eq!(detail.ranking.unwrap().next_offset, Some(2));
    let change = detail.change.unwrap();
    assert_eq!(change.election_height, 2);

    let unchecked: FinalityElection = loses_nothing("finality-election.unchecked.answer.json");
    let detail = unchecked.detail.unwrap();
    assert!(!detail.checked() && detail.ranking.is_none());
    assert_eq!((detail.round, detail.sequence), (2, 0));

    let none: FinalityElection = loses_nothing("finality-election.not-enforced.answer.json");
    assert!(!none.enforced());

    assert!(refused::<FinalityElection>(
        value("finality-election.unchecked.answer.json"),
        |answer| answer["total_count"] = json!(0)
    ));
    assert!(refused::<FinalityElection>(
        value("finality-election.answer.json"),
        |answer| {
            answer.as_object_mut().unwrap().remove("total_count");
        }
    ));
    assert!(refused::<FinalityElection>(
        value("finality-election.not-enforced.answer.json"),
        |answer| answer["round"] = json!(2)
    ));
}

#[test]
fn the_configuration_has_its_eight_values_only_where_the_rules_are_enforced() {
    let enforced: FinalityConfiguration = loses_nothing("finality-configuration.answer.json");
    assert!(enforced.enforced());
    assert_eq!(enforced.rules_from_height, Some(1));
    let values = enforced.values.unwrap();
    assert_eq!((values.threshold, values.implied_vote_reach), (36, 24));
    assert_eq!(values.seats_per_change, 1);
    assert_eq!(values.withheld_rounds, 30);

    let shadow: FinalityConfiguration =
        loses_nothing("finality-configuration.not-enforced.answer.json");
    assert!(!shadow.enforced() && shadow.values.is_none());
    assert_eq!(shadow.rules_from_height, None);

    assert!(refused::<FinalityConfiguration>(
        value("finality-configuration.answer.json"),
        |answer| {
            answer.as_object_mut().unwrap().remove("stall_pause_rounds");
        }
    ));
    assert!(refused::<FinalityConfiguration>(
        value("finality-configuration.not-enforced.answer.json"),
        |answer| answer["threshold"] = json!(36)
    ));
    assert!(refused::<FinalityConfiguration>(
        value("finality-configuration.not-enforced.answer.json"),
        |answer| {
            answer.as_object_mut().unwrap().remove("rules_from_height");
        }
    ));
}
