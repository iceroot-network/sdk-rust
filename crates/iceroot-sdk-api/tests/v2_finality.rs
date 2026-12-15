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

use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{
    Api, BlockAnswer, BlockIdentifier, ChainMismatch, ChainPin, Configuration, Error, ErrorCode,
    FinalityConfiguration, FinalityElection, FinalityMode, FinalityStall, FinalityStatus,
    FinalityValidator, Hash32, OperationType, Paging, PartialBlockIdentifier, PendingRole,
    StallLevel, StallState, Status, TransactionAnswer, TransactionMetadata, Unchecked, ValidatorId,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const TIP: &str = "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe";
const POOL_TX: &str = "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378";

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
fn the_stall_state_has_the_three_levels_and_the_unenforced_answer_is_not_one_of_them() {
    for (name, level, rounds) in [
        ("ok", StallLevel::Ok, 1),
        ("stalled", StallLevel::Stalled, 12),
        ("paused", StallLevel::Paused, 40),
    ] {
        let stall: FinalityStall = loses_nothing(&format!("finality-stall.{name}.answer.json"));
        assert!(stall.enforced());
        assert_eq!(
            stall.state,
            StallState::Enforced {
                level,
                rounds_since_progress: rounds,
                last_finalized_at: 1
            }
        );
        assert_eq!(stall.state.level(), Some(level));
        assert_eq!(stall.state.is_stalled(), level != StallLevel::Ok);
    }
    let none: FinalityStall = loses_nothing("finality-stall.not-enforced.answer.json");
    assert!(!none.enforced());
    assert_eq!(none.state, StallState::NotEnforced);
    assert_eq!(none.state.level(), None);
    assert!(!none.state.is_stalled());

    // An answer that says one thing and shows the other is refused.
    assert!(refused::<FinalityStall>(
        value("finality-stall.not-enforced.answer.json"),
        |answer| answer["level"] = json!("ok")
    ));
    assert!(refused::<FinalityStall>(
        value("finality-stall.ok.answer.json"),
        |answer| {
            answer.as_object_mut().unwrap().remove("last_finalized_at");
        }
    ));
    assert!(refused::<FinalityStall>(
        value("finality-stall.ok.answer.json"),
        |answer| answer["level"] = json!("broken")
    ));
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

fn hash(text: &str) -> Hash32 {
    Hash32::from_hex(text).unwrap()
}

fn answer(name: &str) -> Response {
    Response::new(200, bytes(name))
}

fn api() -> Api {
    let pin = ChainPin::new(Some(27668), Some(*hash(GENESIS).as_bytes())).unwrap();
    let relay = Unchecked::new(pin, "iceroot-devnet").unwrap();
    let configuration: Configuration = relay
        .configuration()
        .decode(&answer("network-configuration.answer.json"))
        .unwrap();
    relay.accept(&configuration).unwrap()
}

/// The request is a POST of the fixture's body to the route.
fn sends<T>(call: &iceroot_sdk_api::v2::Call<T>, route: &str, fixture: &str) {
    let request = call.request();
    assert_eq!(request.path(), route);
    assert!(request.query().is_empty());
    let body: Value = serde_json::from_str(request.body().unwrap()).unwrap();
    assert_eq!(body, value(fixture), "{route}");
}

/// The answer in `name` with one plain edit, as a status 200 response.
fn edited(name: &str, edit: impl FnOnce(&mut Value)) -> Response {
    let mut body = value(name);
    edit(&mut body);
    Response::new(200, serde_json::to_vec(&body).unwrap())
}

fn is_bad(result: Result<impl std::fmt::Debug, Error>) -> bool {
    matches!(result, Err(Error::BadResponse { .. }))
}

#[test]
fn the_finality_status_is_asked_for_and_read_with_its_figures_held_to_the_tip() {
    let api = api();
    let call = api.finality_status();
    sends(&call, "/finality/status", "request-common.json");
    let status = call
        .decode(&answer("finality-status.enforced.answer.json"))
        .unwrap();
    assert_eq!(status.mode, FinalityMode::Enforced);
    assert_eq!(
        status.window_lag,
        status.block_identifier.index - status.finalized_height
    );
    // The specification's own example, of another tip, reads as it is written.
    let shadow = call
        .decode(&answer("finality-status.shadow.answer.json"))
        .unwrap();
    assert_eq!((shadow.finalized_height, shadow.window_lag), (190, 110));

    // A lag that is not the tip less the finalized height, and a finalized height above the tip,
    // are not figures of one tally.
    assert!(is_bad(
        call.decode(&edited(
            "finality-status.enforced.answer.json",
            |a| a["window_lag"] = json!(0)
        ))
    ));
    assert!(is_bad(call.decode(&edited(
        "finality-status.enforced.answer.json",
        |a| {
            a["finalized_height"] = json!(3);
            a["window_lag"] = json!(0);
        }
    ))));
    // A member of the wrong type, or one missing, is an answer of the wrong shape.
    assert!(is_bad(
        call.decode(&edited(
            "finality-status.enforced.answer.json",
            |a| a["mode"] = json!("both")
        ))
    ));
}

#[test]
fn a_finality_answer_of_another_genesis_is_not_believed() {
    // The recorded form of a relay of another chain: the block of height 1 is not the pinned one.
    let api = api();
    assert!(matches!(
        api.finality_status()
            .decode(&answer("finality-status.other-genesis.answer.json")),
        Err(Error::WrongChain(ChainMismatch::GenesisHash { .. }))
    ));
    assert!(matches!(
        api.finality_configuration()
            .decode(&answer("finality-configuration.other-genesis.answer.json")),
        Err(Error::WrongChain(_))
    ));
}

#[test]
fn a_stall_answer_of_another_genesis_is_not_believed() {
    assert!(matches!(
        api()
            .finality_stall()
            .decode(&answer("finality-stall.other-genesis.answer.json")),
        Err(Error::WrongChain(_))
    ));
}

#[test]
fn the_stall_is_asked_for_and_read() {
    let api = api();
    let call = api.finality_stall();
    sends(&call, "/finality/stall", "request-common.json");
    let stalled = call
        .decode(&answer("finality-stall.stalled.answer.json"))
        .unwrap();
    assert_eq!(stalled.state.level(), Some(StallLevel::Stalled));
    let none = call
        .decode(&answer("finality-stall.not-enforced.answer.json"))
        .unwrap();
    assert_eq!(none.state, StallState::NotEnforced);
    // The two do not mix.
    assert!(is_bad(call.decode(&edited(
        "finality-stall.not-enforced.answer.json",
        |a| a["rounds_since_progress"] = json!(0)
    ))));
}

#[test]
fn the_validator_is_asked_for_by_name_or_address_and_read() {
    let api = api();
    let by_name = ValidatorId::Name("exampleval".into());
    let call = api.finality_validator(&by_name).unwrap();
    sends(
        &call,
        "/finality/validator",
        "finality-validator.request.json",
    );
    let jailed = call
        .decode(&answer("finality-validator.jailed.answer.json"))
        .unwrap();
    assert_eq!(jailed.detail.unwrap().jailed.unwrap().evidence_height, 12);
    // By address, in either case; a bad name or address is refused before anything is sent.
    let address = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";
    let call = api
        .finality_validator(&ValidatorId::Address(address.to_uppercase()))
        .unwrap();
    let body: Value = serde_json::from_str(call.request().body().unwrap()).unwrap();
    assert_eq!(body["validator_identifier"], json!({ "address": address }));
    assert!(matches!(
        api.finality_validator(&ValidatorId::Name("Bad Name".into())),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(matches!(
        api.finality_validator(&ValidatorId::Address("tice1nope".into())),
        Err(Error::InvalidRequest { .. })
    ));
}

#[test]
fn the_configuration_is_asked_for_and_read() {
    let api = api();
    let call = api.finality_configuration();
    sends(&call, "/finality/configuration", "request-common.json");
    let enforced = call
        .decode(&answer("finality-configuration.answer.json"))
        .unwrap();
    assert!(enforced.enforced() && enforced.values.is_some());
    let shadow = call
        .decode(&answer("finality-configuration.not-enforced.answer.json"))
        .unwrap();
    assert!(!shadow.enforced() && shadow.values.is_none());
}

#[test]
fn the_election_is_paged_by_the_rules_of_every_list() {
    let api = api();
    let first = Paging::new(0, 2).unwrap();
    let call = api.finality_election(first);
    sends(
        &call,
        "/finality/election",
        "finality-election.request.json",
    );
    let page = call
        .decode(&answer("finality-election.page.answer.json"))
        .unwrap();
    assert_eq!(page.next_paging(first), Some(Paging::new(2, 2).unwrap()));
    let whole = call
        .decode(&answer("finality-election.answer.json"))
        .unwrap();
    assert_eq!(whole.next_paging(first), None);
    // A round that was not checked has no page, and a network that does not enforce has none.
    let unchecked = call
        .decode(&answer("finality-election.unchecked.answer.json"))
        .unwrap();
    assert_eq!(unchecked.next_paging(first), None);
    let none = call
        .decode(&answer("finality-election.not-enforced.answer.json"))
        .unwrap();
    assert!(!none.enforced());

    // More entries than the page holds, a next offset that is not the end of the page, and a page
    // that says more remain while holding none, all break the paging rules.
    assert!(is_bad(
        api.finality_election(Paging::new(0, 1).unwrap())
            .decode(&answer("finality-election.answer.json"))
    ));
    assert!(is_bad(
        call.decode(&edited(
            "finality-election.page.answer.json",
            |a| a["next_offset"] = json!(3)
        ))
    ));
    assert!(is_bad(call.decode(&edited(
        "finality-election.answer.json",
        |a| a["total_count"] = json!(5)
    ))));
}

#[test]
fn errors_of_the_finality_routes_are_the_nodes_table() {
    let api = api();
    let failure = |body: &str, status: u16| {
        Response::new(status, bytes(&format!("error-{body}.answer.json")))
    };
    // `unavailable` is a node that cannot say now: the host may ask again.
    let error = api
        .finality_status()
        .decode(&failure("unavailable", 503))
        .unwrap_err();
    assert!(error.is_retryable());
    assert!(matches!(&error, Error::Node(node) if node.code == ErrorCode::Unavailable));
    // An indexer does not serve the routes.
    let error = api
        .finality_configuration()
        .decode(&failure("not-supported", 501))
        .unwrap_err();
    assert!(matches!(&error, Error::Node(node) if node.code == ErrorCode::NotSupported));
    assert!(!error.is_retryable());
    let error = api
        .finality_validator(&ValidatorId::Name("exampleval".into()))
        .unwrap()
        .decode(&failure("validator-not-found", 404))
        .unwrap_err();
    assert!(matches!(&error, Error::Node(node) if node.code == ErrorCode::ValidatorNotFound));
}

#[test]
fn the_finality_members_of_the_other_readers_are_held_to_the_specification() {
    let api = api();
    // The recorded answers of a network without finality still read as before.
    assert!(
        api.status()
            .decode(&answer("network-status.answer.json"))
            .is_ok()
    );
    let status = api
        .status()
        .decode(&answer("network-status.enforced.answer.json"))
        .unwrap();
    assert_eq!(status.finalized_height(), Some(1));
    // A finalized height above the tip, 0 and a text are not heights of the chain.
    for bad in [json!(3), json!(0), json!("1"), json!(1.5)] {
        assert!(
            is_bad(api.status().decode(&edited(
                "network-status.enforced.answer.json",
                |a| a["metadata"]["finalized_height"] = bad.clone()
            ))),
            "{bad}"
        );
    }

    let call = api.block(PartialBlockIdentifier::default(), false);
    let enforced = call
        .decode(&answer("block-two.enforced.answer.json"))
        .unwrap();
    assert_eq!(enforced.block.finalized(), Some(false));
    assert!(is_bad(call.decode(&edited(
        "block-two.enforced.answer.json",
        |a| a["block"]["metadata"]["finalized"] = json!("no")
    ))));
    let genesis = api.block(
        PartialBlockIdentifier {
            index: Some(1),
            hash: None,
        },
        false,
    );
    assert!(
        genesis
            .decode(&answer("block-genesis.enforced.answer.json"))
            .is_ok()
    );
    // A transaction that says it is final in a block that says it is not, or the reverse, or
    // that says anything in a block that says nothing.
    for edit in [
        |a: &mut Value| a["block"]["transactions"][0]["metadata"]["finalized"] = json!(false),
        |a: &mut Value| {
            a["block"]["metadata"]
                .as_object_mut()
                .unwrap()
                .remove("finalized");
        },
    ] {
        assert!(is_bad(
            genesis.decode(&edited("block-genesis.enforced.answer.json", edit))
        ));
    }
}

#[test]
fn a_transaction_is_read_in_its_block_and_never_final_in_the_pool() {
    let api = api();
    let genesis = BlockIdentifier {
        index: 1,
        hash: hash(GENESIS),
    };
    let id = hash("11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c");
    let call = api.block_transaction(genesis, id, false);
    let read = call
        .decode(&answer("block-transaction.enforced.answer.json"))
        .unwrap();
    assert_eq!(read.transaction.finalized(), Some(true));
    let plain = call
        .decode(&answer("block-transaction.answer.json"))
        .unwrap();
    assert_eq!(plain.transaction.finalized(), None);

    let pool = api.mempool_transaction(hash(POOL_TX), false);
    assert!(
        pool.decode(&answer("mempool-transaction.answer.json"))
            .is_ok()
    );
    // A pool transaction that claims a finality state is not of the pool.
    assert!(is_bad(pool.decode(&edited(
        "mempool-transaction.answer.json",
        |a| a["transaction"]["metadata"]["finalized"] = json!(false)
    ))));
    // The same member in a block is what a block's transaction carries.
    let tip = BlockIdentifier {
        index: 2,
        hash: hash(TIP),
    };
    let call = api.block_transaction(tip, hash(POOL_TX), false);
    let pending = call
        .decode(&answer("block-transaction.pending.answer.json"))
        .unwrap();
    assert_eq!(pending.transaction.finalized(), Some(false));
}

#[test]
fn an_evidence_transaction_reads_with_its_operation_type_and_no_amount() {
    // Written from the view form of the specification: one `EVIDENCE` operation on the accused
    // validator's account, no amount, no fee, the sender of 32 zero bytes, no witness.
    let read: TransactionAnswer = loses_nothing("block-transaction.evidence.answer.json");
    let transaction = read.transaction;
    assert_eq!(transaction.operations.len(), 1);
    assert_eq!(transaction.operations[0].kind, OperationType::Evidence);
    assert!(transaction.operations[0].amount.is_none());
    assert_eq!(transaction.finalized(), Some(false));
    let TransactionMetadata::Transaction(details) = &transaction.metadata else {
        panic!("a transaction of an account");
    };
    assert_eq!((details.type_group, details.type_number), (0, 1));
    assert_eq!(
        (details.type_name.as_str(), details.fee, details.nonce),
        ("EVIDENCE", 0, 0)
    );
    assert!(details.witness.as_ref().unwrap().is_empty());
}
