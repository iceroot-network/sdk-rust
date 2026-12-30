//! The indexer client against the examples of the indexer specification: the pinning of an
//! indexer to the chain, the request of every route, the reading of every answer, and the rules
//! each reader holds an answer to.
//!
//! Fixtures named `indexer-*.answer.json` without `full`, `kinds`, `events`, `public`, `two`,
//! `one`, `page`, `voter`, `settling`, `history`, `zero` or `other-*` in the name are copied from the
//! specification's examples; the rest are hand written from its field tables (the test names say
//! `hand_written_from_the_spec`). An edit in memory changes plain numbers or words only (never a
//! hash, key, signature or encoded byte) and says so in the test's name. Fixtures with `live-devnet` in
//! the name are the answers the shared devnet gave (public data only), not examples of the specification.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use iceroot_sdk_api::v2::{
    AccountKeys, Api, BlockEventKind, BlockEventLog, BlockSearch, BlockSearchAnswer, ChainMismatch,
    ChainPin, Configuration, Error, ErrorCode, FundingAnswer, Hash32, Indexer, IndexerProblem,
    IndexerState, IndexerStatus, IndexerUnchecked, IntervalState, KeyEventKind, MissedSlotAnswer,
    MissedSlotSearch, OperationStatusFilter, Operator, Paging, PartialBlockIdentifier,
    PenaltiesAnswer, PenaltyKind, ReceivedAnswer, ReceivedKind, ReceivedQuery, ReliabilityAnswer,
    RoundHistory, SharingAnswer, SharingQuery, SnapshotAnswer, TermsTimeline, TransactionMetadata,
    TransactionSearch, TransactionSearchAnswer, ValidatorId, ValidatorStatus, VoteSearch,
    VoteSearchAnswer,
};
use iceroot_sdk_api::{Method, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const ALICE: &str = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
const BOB: &str = "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye";
const EXAMPLEVAL: &str = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";
const VOTER: &str = "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj";

fn bytes(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2");
    fs::read(path.join(name)).unwrap()
}

fn value(name: &str) -> Value {
    serde_json::from_slice(&bytes(name)).unwrap()
}

fn answer(name: &str) -> Response {
    Response::new(200, bytes(name))
}

/// A well-formed answer of the fixture with one plain number or word changed: it breaks one
/// stated rule of the route. No hash, key or encoded byte is touched.
fn plain_value_edit(fixture: &str, edit: impl FnOnce(&mut Value)) -> Response {
    let mut document = value(fixture);
    edit(&mut document);
    Response::new(200, document.to_string())
}

fn hash(text: &str) -> Hash32 {
    Hash32::from_hex(text).unwrap()
}

fn pin() -> ChainPin {
    ChainPin::new(Some(27668), Some(*hash(GENESIS).as_bytes())).unwrap()
}

fn unchecked() -> IndexerUnchecked {
    IndexerUnchecked::new(pin(), "iceroot-devnet").unwrap()
}

fn configuration() -> Configuration {
    unchecked()
        .configuration()
        .decode(&answer("network-configuration.answer.json"))
        .unwrap()
}

fn status_of(fixture: &str) -> IndexerStatus {
    unchecked().status().decode(&answer(fixture)).unwrap()
}

/// The client of an indexer whose status and configuration were checked against the full pin.
fn indexer() -> Indexer {
    unchecked()
        .accept(&status_of("indexer-status.answer.json"), &configuration())
        .unwrap()
}

fn body_of<T>(call: &iceroot_sdk_api::v2::Call<T>, route: &str) -> Value {
    let request = call.request();
    assert_eq!(request.method(), Method::Post);
    assert_eq!(request.path(), route);
    assert!(request.query().is_empty());
    serde_json::from_str(request.body().unwrap()).unwrap()
}

fn sends<T>(call: &iceroot_sdk_api::v2::Call<T>, route: &str, expected: Value) {
    assert_eq!(body_of(call, route), expected, "{route}");
}

fn net() -> Value {
    json!({ "blockchain": "iceroot", "network": "iceroot-devnet" })
}

/// Writing the answer out again gives the fixture: no field is lost.
fn loses_nothing<T: DeserializeOwned + Serialize>(fixture: &str, read: &T) {
    assert_eq!(
        serde_json::to_value(read).unwrap(),
        value(fixture),
        "{fixture}"
    );
}

fn bad<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert!(
        matches!(result, Err(Error::BadResponse { .. })),
        "{result:?}"
    );
}

/// The answer is refused as a bad response, by a rule whose message contains `fragment`.
fn refused<T: std::fmt::Debug>(result: Result<T, Error>, fragment: &str) {
    match result {
        Err(Error::BadResponse { detail, .. }) => {
            assert!(detail.contains(fragment), "{detail:?} lacks {fragment:?}");
        }
        other => panic!("{other:?}"),
    }
}

fn page(offset: u32, limit: u32) -> Paging {
    Paging::new(offset, limit).unwrap()
}

// ---- holding the indexer to the chain ----

#[test]
fn the_status_request_and_the_specifications_answer() {
    let call = unchecked().status();
    sends(
        &call,
        "/indexer/status",
        json!({ "network_identifier": net() }),
    );
    let status = call.decode(&answer("indexer-status.answer.json")).unwrap();
    loses_nothing("indexer-status.answer.json", &status);
    assert_eq!(status.chain_id, 27668);
    assert_eq!(status.genesis_hash, hash(GENESIS));
    assert_eq!(status.indexed_block_identifier.index, 2);
    assert_eq!(status.state, IndexerState::Following);
    assert_eq!(status.events.unwrap().newest_id, 3);
    assert_eq!(status.lag(), Some(0));
    assert!(status.reaches(2).is_ok());
}

#[test]
fn the_indexer_serves_the_configuration_and_is_held_to_the_pin() {
    let relay = unchecked();
    let call = relay.configuration();
    sends(
        &call,
        "/network/configuration",
        json!({ "network_identifier": net() }),
    );
    assert!(
        call.decode(&answer("network-configuration.answer.json"))
            .is_ok()
    );
    for (fixture, expect_chain_id) in [
        ("network-configuration.other-chain-id.answer.json", true),
        ("network-configuration.other-genesis.answer.json", false),
    ] {
        match call.decode(&answer(fixture)) {
            Err(Error::WrongChain(ChainMismatch::ChainId {
                expected: 27668, ..
            })) if expect_chain_id => {}
            Err(Error::WrongChain(ChainMismatch::GenesisHash { .. })) if !expect_chain_id => {}
            other => panic!("{fixture}: {other:?}"),
        }
    }
}

#[test]
fn an_indexer_bound_to_another_chain_is_refused_before_anything_else_of_it_is_used_hand_written_from_the_spec()
 {
    let call = unchecked().status();
    match call.decode(&answer("indexer-status.other-chain-id.answer.json")) {
        Err(Error::WrongChain(ChainMismatch::ChainId { expected, actual })) => {
            assert_eq!((expected, actual), (27668, 27669));
        }
        other => panic!("{other:?}"),
    }
    match call.decode(&answer("indexer-status.other-genesis.answer.json")) {
        Err(Error::WrongChain(ChainMismatch::GenesisHash { expected, actual })) => {
            assert_eq!(expected, GENESIS);
            assert_eq!(actual, "0f".repeat(32));
        }
        other => panic!("{other:?}"),
    }
    // The typed client re-reads the status held to the pin it found.
    let call = indexer().status();
    assert!(matches!(
        call.decode(&answer("indexer-status.other-genesis.answer.json")),
        Err(Error::WrongChain(ChainMismatch::GenesisHash { .. }))
    ));
}

#[test]
fn accept_refuses_a_status_of_another_ceremony_than_the_configuration_hand_written_from_the_spec() {
    // The ceremony id is read by an unpinned status read (the pin holds the chain id and the
    // genesis hash only); `accept` compares it with the configuration's.
    let status = status_of("indexer-status.other-ceremony.answer.json");
    match unchecked().accept(&status, &configuration()) {
        Err(Error::WrongChain(ChainMismatch::CeremonyId { expected, actual })) => {
            assert_eq!(actual, "1e".repeat(32));
            assert_ne!(expected, actual);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn accept_refuses_an_indexer_whose_relay_is_of_another_chain_and_one_that_halted_hand_written_from_the_spec()
 {
    let mismatch = status_of("indexer-status.chain-mismatch.answer.json");
    assert_eq!(mismatch.state, IndexerState::ChainMismatch);
    assert_eq!(
        unchecked().accept(&mismatch, &configuration()).unwrap_err(),
        Error::Indexer(IndexerProblem::RelayOfOtherChain)
    );
    let halted = status_of("indexer-status.halted.answer.json");
    assert!(halted.relay.is_none() && halted.events.is_none());
    assert_eq!(halted.lag(), None);
    assert_eq!(
        unchecked().accept(&halted, &configuration()).unwrap_err(),
        Error::Indexer(IndexerProblem::Halted)
    );
    assert_eq!(
        mismatch.reaches(1),
        Err(Error::Indexer(IndexerProblem::RelayOfOtherChain))
    );
    assert_eq!(
        halted.reaches(1),
        Err(Error::Indexer(IndexerProblem::Halted))
    );
    assert_eq!(Error::Indexer(IndexerProblem::Halted).code(), "Indexer");
}

#[test]
fn an_indexer_that_has_not_indexed_up_to_a_height_is_typed_hand_written_from_the_spec() {
    let catching = status_of("indexer-status.catching-up.answer.json");
    assert_eq!(catching.state, IndexerState::CatchingUp);
    assert_eq!(catching.lag(), Some(4));
    // A catching-up indexer is usable; whether it reaches a height is the next question.
    assert!(unchecked().accept(&catching, &configuration()).is_ok());
    assert!(catching.reaches(1).is_ok());
    let behind = catching.reaches(2).unwrap_err();
    assert_eq!(
        behind,
        Error::Indexer(IndexerProblem::Behind {
            needed: 2,
            indexed: 1
        })
    );
    assert!(behind.is_retryable());
    assert!(!Error::Indexer(IndexerProblem::Halted).is_retryable());
}

#[test]
fn a_first_contact_learns_the_chain_from_the_indexer_and_holds_it_afterwards_hand_written_from_the_spec()
 {
    let first = IndexerUnchecked::new(ChainPin::unpinned(), "iceroot-devnet").unwrap();
    let status = first
        .status()
        .decode(&answer("indexer-status.answer.json"))
        .unwrap();
    let configuration = first
        .configuration()
        .decode(&answer("network-configuration.answer.json"))
        .unwrap();
    let found = first.accept(&status, &configuration).unwrap();
    assert_eq!(found.pin().chain_id(), Some(27668));
    assert_eq!(found.pin().genesis_hash(), Some(*hash(GENESIS).as_bytes()));
    // The status of another genesis is a status of another chain once the pin is learned.
    assert!(matches!(
        found
            .status()
            .decode(&answer("indexer-status.other-genesis.answer.json")),
        Err(Error::WrongChain(ChainMismatch::GenesisHash { .. }))
    ));
}

#[test]
fn a_status_and_a_configuration_that_name_different_chains_are_refused_on_accept_hand_written_from_the_spec()
 {
    let other = status_of_unpinned("indexer-status.other-chain-id.answer.json");
    match unchecked().accept(&other, &configuration()) {
        Err(Error::WrongChain(ChainMismatch::ChainId {
            expected: 27668,
            actual: 27669,
        })) => {}
        other => panic!("{other:?}"),
    }
}

fn status_of_unpinned(fixture: &str) -> IndexerStatus {
    IndexerUnchecked::new(ChainPin::unpinned(), "iceroot-devnet")
        .unwrap()
        .status()
        .decode(&answer(fixture))
        .unwrap()
}

#[test]
fn the_shared_routes_come_from_the_relay_client_and_a_pool_route_is_answered_not_supported_hand_written_from_the_spec()
 {
    let indexer = indexer();
    let call = indexer
        .api()
        .block(PartialBlockIdentifier::default(), false);
    assert_eq!(call.request().path(), "/block");
    let api: &Api = indexer.api();
    let list = api.validator_list(&[ValidatorStatus::Active], Paging::first(), false);
    match list.decode(&Response::new(
        501,
        bytes("indexer-error-not-supported.answer.json"),
    )) {
        Err(Error::Node(error)) => {
            assert_eq!(error.code, ErrorCode::NotSupported);
            assert_eq!(error.served_by.as_deref(), Some("relay"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn indexer_behind_is_a_retriable_node_error_hand_written_from_the_spec() {
    let call = indexer()
        .validator_funding(&ValidatorId::Name("exampleval".into()), None)
        .unwrap();
    match call.decode(&Response::new(
        503,
        bytes("indexer-error-indexer-behind.answer.json"),
    )) {
        Err(Error::Node(error)) => {
            assert_eq!(error.code, ErrorCode::IndexerBehind);
            assert!(error.retriable);
            assert_eq!(error.status, 503);
        }
        other => panic!("{other:?}"),
    }
    match call.decode(&Response::new(
        404,
        bytes("indexer-error-validator-not-found.answer.json"),
    )) {
        Err(Error::Node(error)) => assert_eq!(error.code, ErrorCode::ValidatorNotFound),
        other => panic!("{other:?}"),
    }
}

// ---- search ----

#[test]
fn search_transactions_sends_the_specifications_example_and_reads_its_answer() {
    let indexer = indexer();
    let search = TransactionSearch {
        account: Some(ALICE.to_owned()),
        operation_type: Some("GENESIS_ISSUE".to_owned()),
        ..TransactionSearch::default()
    };
    let call = indexer.search_transactions(&search, page(0, 10)).unwrap();
    // The specification's example request names only `limit`; the SDK also sends `offset`.
    let mut sent = body_of(&call, "/search/transactions");
    let offset = sent.as_object_mut().unwrap().remove("offset").unwrap();
    assert_eq!(offset, json!(0));
    assert_eq!(
        sent,
        value("indexer-search-transactions.example.request.json")
    );

    let found: TransactionSearchAnswer = call
        .decode(&answer("indexer-search-transactions.answer.json"))
        .unwrap();
    loses_nothing("indexer-search-transactions.answer.json", &found);
    assert_eq!(found.total_count, 1);
    assert_eq!(found.transactions[0].block_identifier.index, 1);
    assert_eq!(found.transactions[0].transaction.operations.len(), 2);
    assert_eq!(found.next_paging(page(0, 10)).unwrap(), None);
}

#[test]
fn search_transactions_sends_every_condition_it_is_given() {
    let indexer = indexer();
    let search = TransactionSearch {
        operator: Some(Operator::Or),
        min_block: Some(1),
        max_block: Some(2),
        transaction: Some(hash(
            "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c",
        )),
        account: Some(ALICE.to_owned()),
        address: Some(BOB.to_uppercase()),
        currency: Some(iceroot_sdk_api::v2::Currency::root()),
        status: Some(OperationStatusFilter::Success),
        operation_type: Some("TRANSFER".to_owned()),
        success: Some(true),
        sender: Some(ALICE.to_owned()),
        recipient: Some(BOB.to_owned()),
        memo: Some("hello".to_owned()),
    };
    let call = indexer.search_transactions(&search, page(0, 50)).unwrap();
    let body = body_of(&call, "/search/transactions");
    assert_eq!(
        body,
        json!({
            "network_identifier": net(), "operator": "or", "max_block": 2, "min_block": 1,
            "offset": 0, "limit": 50,
            "transaction_identifier": { "hash": "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c" },
            "account_identifier": { "address": ALICE }, "address": BOB,
            "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0".repeat(64) } },
            "status": "SUCCESS", "type": "TRANSFER", "success": true,
            "sender": ALICE, "recipient": BOB, "memo": "hello"
        })
    );
    // With `or` a result need not meet every condition: the block the example returns is read.
    assert!(
        call.decode(&answer("indexer-search-transactions.answer.json"))
            .is_ok()
    );
}

#[test]
fn search_transactions_refuses_a_request_the_node_would_refuse() {
    let indexer = indexer();
    let bad_type = TransactionSearch {
        operation_type: Some("transfer".to_owned()),
        ..TransactionSearch::default()
    };
    assert!(matches!(
        indexer.search_transactions(&bad_type, Paging::first()),
        Err(Error::InvalidRequest { .. })
    ));
    let long_memo = TransactionSearch {
        memo: Some("x".repeat(256)),
        ..TransactionSearch::default()
    };
    assert!(
        indexer
            .search_transactions(&long_memo, Paging::first())
            .is_err()
    );
    let other_prefix = TransactionSearch {
        sender: Some("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_owned()),
        ..TransactionSearch::default()
    };
    assert!(
        indexer
            .search_transactions(&other_prefix, Paging::first())
            .is_err()
    );
}

#[test]
fn a_search_answer_must_meet_the_conditions_asked_for() {
    let indexer = indexer();
    let by_sender = TransactionSearch {
        sender: Some(BOB.to_owned()),
        ..TransactionSearch::default()
    };
    let call = indexer
        .search_transactions(&by_sender, Paging::first())
        .unwrap();
    // The genesis issuance has the zero address as sender, not `bob`.
    bad(call.decode(&answer("indexer-search-transactions.answer.json")));
    let outside = TransactionSearch {
        min_block: Some(2),
        ..TransactionSearch::default()
    };
    let call = indexer
        .search_transactions(&outside, Paging::first())
        .unwrap();
    bad(call.decode(&answer("indexer-search-transactions.answer.json")));
    let never = TransactionSearch {
        success: Some(false),
        ..TransactionSearch::default()
    };
    let call = indexer
        .search_transactions(&never, Paging::first())
        .unwrap();
    bad(call.decode(&answer("indexer-search-transactions.answer.json")));
    let any = indexer
        .search_transactions(&TransactionSearch::default(), Paging::first())
        .unwrap();
    // A plain edit of the total (a number): the page says one match but the total is zero.
    bad(any.decode(&plain_value_edit(
        "indexer-search-transactions.answer.json",
        |d| {
            d["total_count"] = json!(0);
        },
    )));
}

#[test]
fn the_block_event_log_is_read_by_offset_and_checked_for_gaps_hand_written_from_the_spec() {
    let indexer = indexer();
    let last = indexer.events_blocks(None, None).unwrap();
    sends(
        &last,
        "/events/blocks",
        json!({ "network_identifier": net() }),
    );
    let log: BlockEventLog = last
        .decode(&answer("indexer-events-blocks.answer.json"))
        .unwrap();
    loses_nothing("indexer-events-blocks.answer.json", &log);
    assert_eq!(log.max_sequence, 1);
    assert_eq!(log.events[1].block_identifier.index, 2);

    let first = indexer.events_blocks(Some(0), Some(2)).unwrap();
    sends(
        &first,
        "/events/blocks",
        json!({ "network_identifier": net(), "offset": 0, "limit": 2 }),
    );
    assert!(
        first
            .decode(&answer("indexer-events-blocks.answer.json"))
            .is_ok()
    );

    let removed = last
        .decode(&answer("indexer-events-blocks.removed.answer.json"))
        .unwrap();
    assert_eq!(removed.events[2].kind, BlockEventKind::BlockRemoved);

    // Asked for the last events, the answer must end at max_sequence; asked from offset 1 it
    // must start there.
    let from_one = indexer.events_blocks(Some(1), None).unwrap();
    bad(from_one.decode(&answer("indexer-events-blocks.answer.json")));
    assert!(indexer.events_blocks(None, Some(101)).is_err());
    assert!(indexer.events_blocks(None, Some(0)).is_err());
    // Past the end the list is empty.
    let beyond = indexer.events_blocks(Some(50), None).unwrap();
    let empty = plain_value_edit("indexer-events-blocks.answer.json", |d| {
        d["events"] = json!([])
    });
    assert!(beyond.decode(&empty).is_ok());
}

#[test]
fn search_blocks_by_producer_height_and_time_hand_written_from_the_spec() {
    let indexer = indexer();
    let search = BlockSearch {
        validator: Some(ValidatorId::Address(EXAMPLEVAL.to_owned())),
        min_block: Some(1),
        max_block: Some(2),
        min_time_ms: Some(1_767_225_600_000),
        max_time_ms: Some(1_767_225_608_000),
    };
    let call = indexer.search_blocks(&search, page(0, 10)).unwrap();
    sends(
        &call,
        "/search/blocks",
        json!({
            "network_identifier": net(),
            "validator_identifier": { "address": EXAMPLEVAL },
            "min_block": 1, "max_block": 2, "min_time_ms": 1_767_225_600_000_u64,
            "max_time_ms": 1_767_225_608_000_u64, "offset": 0, "limit": 10
        }),
    );
    let blocks: BlockSearchAnswer = call
        .decode(&answer("indexer-search-blocks.answer.json"))
        .unwrap();
    loses_nothing("indexer-search-blocks.answer.json", &blocks);
    assert_eq!(blocks.blocks[0].producer, EXAMPLEVAL);
    assert_eq!(blocks.blocks[0].forger_payout, 1_710_000_000_000_000_000);

    let two = call
        .decode(&answer("indexer-search-blocks.two.answer.json"))
        .unwrap();
    assert_eq!(two.blocks.len(), 2);
    loses_nothing("indexer-search-blocks.two.answer.json", &two);

    // By name, a page of one with more to come.
    let by_name = BlockSearch {
        validator: Some(ValidatorId::Name("exampleval".to_owned())),
        ..BlockSearch::default()
    };
    let paged = indexer.search_blocks(&by_name, page(0, 1)).unwrap();
    let first = paged
        .decode(&answer("indexer-search-blocks.page.answer.json"))
        .unwrap();
    assert_eq!(first.next_paging(page(0, 1)).unwrap(), Some(page(1, 1)));

    // A time outside the asked range, and blocks in the wrong order (a plain number edit).
    let late = BlockSearch {
        max_time_ms: Some(1_767_225_600_000),
        ..BlockSearch::default()
    };
    let call = indexer.search_blocks(&late, Paging::first()).unwrap();
    bad(call.decode(&answer("indexer-search-blocks.answer.json")));
    let all = indexer
        .search_blocks(&BlockSearch::default(), Paging::first())
        .unwrap();
    bad(all.decode(&plain_value_edit(
        "indexer-search-blocks.two.answer.json",
        |d| {
            d["blocks"][1]["block_identifier"]["index"] = json!(2);
        },
    )));
}

#[test]
fn search_missed_slots_reads_the_empty_example_and_a_hand_written_slot() {
    let indexer = indexer();
    let id = ValidatorId::Name("exampleval".to_owned());
    let search = MissedSlotSearch {
        validator: Some(id),
        min_block: Some(2),
        ..MissedSlotSearch::default()
    };
    let call = indexer
        .search_missed_slots(&search, Paging::first())
        .unwrap();
    sends(
        &call,
        "/search/missed-slots",
        json!({
            "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
            "min_block": 2, "offset": 0, "limit": 100
        }),
    );
    let none: MissedSlotAnswer = call
        .decode(&answer("indexer-search-missed-slots.answer.json"))
        .unwrap();
    assert!(none.missed_slots.is_empty());
    loses_nothing("indexer-search-missed-slots.answer.json", &none);
    let one = call
        .decode(&answer("indexer-search-missed-slots.one.answer.json"))
        .unwrap();
    assert_eq!(one.missed_slots[0].slot, 3);
    assert_eq!(one.missed_slots[0].time_seconds, 24);
    loses_nothing("indexer-search-missed-slots.one.answer.json", &one);
    // The scheduled validator must be the one asked for.
    let other = MissedSlotSearch {
        validator: Some(ValidatorId::Name("otherval".to_owned())),
        ..MissedSlotSearch::default()
    };
    let call = indexer
        .search_missed_slots(&other, Paging::first())
        .unwrap();
    bad(call.decode(&answer("indexer-search-missed-slots.one.answer.json")));
    // And the slot's two times must be the same instant (a plain number edit).
    let all = indexer
        .search_missed_slots(&MissedSlotSearch::default(), Paging::first())
        .unwrap();
    bad(all.decode(&plain_value_edit(
        "indexer-search-missed-slots.one.answer.json",
        |d| {
            d["missed_slots"][0]["time_seconds"] = json!(25);
        },
    )));
}

#[test]
fn search_votes_by_voter_and_validator() {
    let indexer = indexer();
    let search = VoteSearch {
        voter: Some(VOTER.to_owned()),
        validator: Some(ValidatorId::Name("exampleval".to_owned())),
        min_block: Some(5000),
        max_block: None,
    };
    let call = indexer.search_votes(&search, page(0, 20)).unwrap();
    sends(
        &call,
        "/search/votes",
        json!({
            "network_identifier": net(), "voter": VOTER,
            "validator_identifier": { "name": "exampleval" },
            "min_block": 5000, "offset": 0, "limit": 20
        }),
    );
    let votes: VoteSearchAnswer = call
        .decode(&answer("indexer-search-votes.answer.json"))
        .unwrap();
    loses_nothing("indexer-search-votes.answer.json", &votes);
    assert_eq!(votes.votes[0].votes.len(), 2);
    assert_eq!(votes.votes[0].votes[0].basis_points, 500);
    // The illustrative list does not add up to 10,000 and is not held to it. A vote that does
    // not name the validator asked for is not an answer to this request.
    let other = VoteSearch {
        validator: Some(ValidatorId::Name("thirdval".to_owned())),
        ..VoteSearch::default()
    };
    let call = indexer.search_votes(&other, Paging::first()).unwrap();
    bad(call.decode(&answer("indexer-search-votes.answer.json")));
    let later = VoteSearch {
        min_block: Some(6000),
        ..VoteSearch::default()
    };
    bad(indexer
        .search_votes(&later, Paging::first())
        .unwrap()
        .decode(&answer("indexer-search-votes.answer.json")));
}

// ---- the received table and the key history ----

#[test]
fn account_received_lists_credits_and_holds_them_to_the_table_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .account_received(ALICE, &ReceivedQuery::default(), page(0, 10))
        .unwrap();
    sends(
        &call,
        "/account/received",
        json!({
            "network_identifier": net(), "account_identifier": { "address": ALICE },
            "offset": 0, "limit": 10
        }),
    );
    let rows: ReceivedAnswer = call
        .decode(&answer("indexer-account-received.answer.json"))
        .unwrap();
    loses_nothing("indexer-account-received.answer.json", &rows);
    assert_eq!(rows.rows[0].kind, ReceivedKind::Issue);
    assert_eq!(
        rows.rows[0].amount.value.non_negative(),
        Some(60_000_000_000_000_000_000_000_000)
    );
    assert!(rows.rows[0].sender.is_none());

    // All four kinds, asked for by name; the block-level rows name the block as their
    // transaction and have no sender; a transfer has one.
    let query = ReceivedQuery {
        kinds: vec![
            ReceivedKind::Reward,
            ReceivedKind::Donation,
            ReceivedKind::Transfer,
            ReceivedKind::Issue,
        ],
        currency: Some(iceroot_sdk_api::v2::Currency::root()),
        min_block: Some(1),
        max_block: Some(3),
    };
    let call = indexer
        .account_received(ALICE, &query, Paging::first())
        .unwrap();
    let body = body_of(&call, "/account/received");
    assert_eq!(
        body["kinds"],
        json!(["reward", "donation", "transfer", "issue"])
    );
    let all = call
        .decode(&answer("indexer-account-received.kinds.answer.json"))
        .unwrap();
    loses_nothing("indexer-account-received.kinds.answer.json", &all);
    assert_eq!(all.rows[2].sender.as_deref(), Some(BOB));
    assert_eq!(all.rows[0].index, 1);

    // Without `kinds` the node lists the transaction-borne kinds only.
    let default = indexer
        .account_received(ALICE, &ReceivedQuery::default(), Paging::first())
        .unwrap();
    bad(default.decode(&answer("indexer-account-received.kinds.answer.json")));
    // Another address than the one asked for.
    let other = indexer
        .account_received(BOB, &ReceivedQuery::default(), Paging::first())
        .unwrap();
    bad(other.decode(&answer("indexer-account-received.answer.json")));
    // A kind a later release adds cannot be asked for.
    let unknown = ReceivedQuery {
        kinds: vec![ReceivedKind::Other("burn".into())],
        ..ReceivedQuery::default()
    };
    assert!(
        indexer
            .account_received(ALICE, &unknown, Paging::first())
            .is_err()
    );
}

#[test]
fn account_received_refuses_an_issue_row_with_a_sender_plain_word_edit() {
    let call = indexer()
        .account_received(ALICE, &ReceivedQuery::default(), Paging::first())
        .unwrap();
    refused(
        call.decode(&plain_value_edit(
            "indexer-account-received.answer.json",
            |d| {
                d["rows"][0]["sender"] = json!(BOB);
            },
        )),
        "conditions asked for",
    );
}

#[test]
fn account_received_accepts_asset_group_and_future_kinds_hand_written_from_the_spec() {
    let indexer = indexer();
    let gold = json!({
        "symbol": "GLD",
        "decimals": 6,
        "metadata": { "asset_id": "22".repeat(32) }
    });
    let root = json!({
        "symbol": "ROOT",
        "decimals": 18,
        "metadata": { "asset_id": "00".repeat(32) }
    });
    let block_hash = "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe";
    let genesis_hash = GENESIS;
    let row = |height: u64,
               block: &str,
               tx: &str,
               index: u64,
               kind: &str,
               sender: Option<&str>,
               currency: &Value,
               amount: &str| {
        let mut entry = json!({
            "block_identifier": { "index": height, "hash": block },
            "timestamp": if height == 1 { 1767225600000_u64 } else { 1767225608000_u64 },
            "transaction_identifier": { "hash": tx },
            "index": index,
            "kind": kind,
            "address": ALICE,
            "amount": { "value": amount, "currency": currency }
        });
        if let Some(sender) = sender {
            entry["sender"] = json!(sender);
        }
        entry
    };

    // Default query (`kinds` omitted): all five asset-group transaction kinds plus a future kind
    // and genesis `issue`, newest first (`packages/indexer/src/received.rs`, `assets.rs`).
    let answer_json = json!({
        "block_identifier": { "index": 2, "hash": block_hash },
        "timestamp": 1767225608000_u64,
        "rows": [
            row(2, block_hash, &"66".repeat(32), 5, "future_credit", None, &gold, "10"),
            row(2, block_hash, &"55".repeat(32), 4, "swap", Some(BOB), &root, "25"),
            row(2, block_hash, &"44".repeat(32), 3, "htlc_refund", Some(ALICE), &gold, "30"),
            row(2, block_hash, &"33".repeat(32), 2, "htlc_claim", Some(BOB), &gold, "40"),
            row(2, block_hash, &"22".repeat(32), 1, "time_lock_claim", Some(BOB), &gold, "100"),
            row(2, block_hash, &"11".repeat(32), 0, "asset_create", Some(BOB), &gold, "200"),
            row(1, genesis_hash, "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c", 0, "issue", None, &root, "1000"),
        ],
        "total_count": 7
    });
    let call = indexer
        .account_received(ALICE, &ReceivedQuery::default(), Paging::first())
        .unwrap();
    let decoded = call
        .decode(&Response::new(200, answer_json.to_string()))
        .unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), answer_json);
    let kinds: Vec<&ReceivedKind> = decoded.rows.iter().map(|r| &r.kind).collect();
    assert_eq!(
        kinds,
        [
            &ReceivedKind::Other("future_credit".to_owned()),
            &ReceivedKind::Swap,
            &ReceivedKind::HtlcRefund,
            &ReceivedKind::HtlcClaim,
            &ReceivedKind::TimeLockClaim,
            &ReceivedKind::AssetCreate,
            &ReceivedKind::Issue,
        ]
    );
    for kind in [
        ReceivedKind::AssetCreate,
        ReceivedKind::TimeLockClaim,
        ReceivedKind::HtlcClaim,
        ReceivedKind::HtlcRefund,
        ReceivedKind::Swap,
    ] {
        assert!(kind.is_transaction_borne() && kind.has_sender());
    }
    assert!(ReceivedKind::Issue.is_transaction_borne() && !ReceivedKind::Issue.has_sender());
    assert!(!ReceivedKind::Donation.is_transaction_borne() && !ReceivedKind::Donation.has_sender());
    assert!(!ReceivedKind::Reward.is_transaction_borne() && !ReceivedKind::Reward.has_sender());

    // The five asset-group kinds can be asked for by name.
    let asset_query = ReceivedQuery {
        kinds: vec![
            ReceivedKind::AssetCreate,
            ReceivedKind::TimeLockClaim,
            ReceivedKind::HtlcClaim,
            ReceivedKind::HtlcRefund,
            ReceivedKind::Swap,
        ],
        ..ReceivedQuery::default()
    };
    let named_call = indexer
        .account_received(ALICE, &asset_query, Paging::first())
        .unwrap();
    assert_eq!(
        body_of(&named_call, "/account/received")["kinds"],
        json!([
            "asset_create",
            "time_lock_claim",
            "htlc_claim",
            "htlc_refund",
            "swap"
        ])
    );
    let only_assets = json!({
        "block_identifier": { "index": 2, "hash": block_hash },
        "timestamp": 1767225608000_u64,
        "rows": [
            row(2, block_hash, &"55".repeat(32), 4, "swap", Some(BOB), &root, "25"),
            row(2, block_hash, &"44".repeat(32), 3, "htlc_refund", Some(ALICE), &gold, "30"),
            row(2, block_hash, &"33".repeat(32), 2, "htlc_claim", Some(BOB), &gold, "40"),
            row(2, block_hash, &"22".repeat(32), 1, "time_lock_claim", Some(BOB), &gold, "100"),
            row(2, block_hash, &"11".repeat(32), 0, "asset_create", Some(BOB), &gold, "200"),
        ],
        "total_count": 5
    });
    assert!(
        named_call
            .decode(&Response::new(200, only_assets.to_string()))
            .is_ok()
    );

    // Every asset-group kind must carry a valid sender address.
    for kind in [
        "asset_create",
        "time_lock_claim",
        "htlc_claim",
        "htlc_refund",
        "swap",
    ] {
        let missing_sender = json!({
            "block_identifier": { "index": 2, "hash": block_hash },
            "timestamp": 1767225608000_u64,
            "rows": [row(2, block_hash, &"aa".repeat(32), 0, kind, None, &gold, "50")],
            "total_count": 1
        });
        refused(
            call.decode(&Response::new(200, missing_sender.to_string())),
            "conditions asked for",
        );
    }

    // A future kind with a sender is accepted if the sender address is valid, and refused if not.
    let future_with_sender = json!({
        "block_identifier": { "index": 2, "hash": block_hash },
        "timestamp": 1767225608000_u64,
        "rows": [row(2, block_hash, &"66".repeat(32), 0, "future_credit", Some(BOB), &gold, "10")],
        "total_count": 1
    });
    assert!(
        call.decode(&Response::new(200, future_with_sender.to_string()))
            .is_ok()
    );
    let future_bad_sender = json!({
        "block_identifier": { "index": 2, "hash": block_hash },
        "timestamp": 1767225608000_u64,
        "rows": [row(2, block_hash, &"66".repeat(32), 0, "future_credit", Some("not-an-address"), &gold, "10")],
        "total_count": 1
    });
    refused(
        call.decode(&Response::new(200, future_bad_sender.to_string())),
        "conditions asked for",
    );

    // When specific kinds were requested, an unrequested future kind is still refused.
    let only_transfer = indexer
        .account_received(
            ALICE,
            &ReceivedQuery {
                kinds: vec![ReceivedKind::Transfer],
                ..ReceivedQuery::default()
            },
            Paging::first(),
        )
        .unwrap();
    refused(
        only_transfer.decode(&Response::new(200, future_with_sender.to_string())),
        "conditions asked for",
    );
}

#[test]
fn account_keys_reads_the_key_history_in_order_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer.account_keys(ALICE, false, Some(1), None).unwrap();
    sends(
        &call,
        "/account/keys",
        json!({ "network_identifier": net(), "account_identifier": { "address": ALICE }, "min_block": 1 }),
    );
    let keys: AccountKeys = call
        .decode(&answer("indexer-account-keys.answer.json"))
        .unwrap();
    loses_nothing("indexer-account-keys.answer.json", &keys);
    assert!(keys.events.is_empty());

    let events = call
        .decode(&answer("indexer-account-keys.events.answer.json"))
        .unwrap();
    loses_nothing("indexer-account-keys.events.answer.json", &events);
    assert_eq!(events.events[0].event, KeyEventKind::AccountKeyCarried);
    assert_eq!(events.events[1].replaced_key_id, events.events[0].key_id);
    assert_eq!(events.events[2].threshold, Some(2));
    assert_eq!(events.events[2].members.as_ref().unwrap().len(), 2);

    // Public keys come with `include_keys` only, and only for events that have a key id.
    let with_keys = indexer.account_keys(ALICE, true, None, None).unwrap();
    let body = body_of(&with_keys, "/account/keys");
    assert_eq!(body["include_keys"], json!(true));
    let public = with_keys
        .decode(&answer("indexer-account-keys.public.answer.json"))
        .unwrap();
    assert!(public.events[0].public_key.is_some() && public.events[2].public_key.is_none());
    bad(call.decode(&answer("indexer-account-keys.public.answer.json")));
    // A range that excludes the events.
    let late = indexer.account_keys(ALICE, false, Some(6), None).unwrap();
    bad(late.decode(&answer("indexer-account-keys.events.answer.json")));
    // A multisig event with a key id (plain word edit of the event name keeps the key id).
    bad(call.decode(&plain_value_edit(
        "indexer-account-keys.events.answer.json",
        |d| {
            d["events"][0]["event"] = json!("multisig_registered");
        },
    )));
}

// ---- the validator reads ----

fn exampleval() -> ValidatorId {
    ValidatorId::Name("exampleval".to_owned())
}

#[test]
fn validator_rounds_are_newest_first_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .validator_rounds(&exampleval(), Some(1), Some(2), page(0, 10))
        .unwrap();
    sends(
        &call,
        "/validator/rounds",
        json!({
            "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
            "min_round": 1, "max_round": 2, "offset": 0, "limit": 10
        }),
    );
    let rounds: RoundHistory = call
        .decode(&answer("indexer-validator-rounds.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-rounds.answer.json", &rounds);
    assert_eq!(rounds.rounds[0].round, 2);
    assert_eq!(rounds.rounds[0].rank, 1);
    assert!(rounds.rounds[0].seated);
    let two = call
        .decode(&answer("indexer-validator-rounds.two.answer.json"))
        .unwrap();
    assert_eq!(two.rounds[1].round, 1);
    // Round 1's snapshot is the genesis block; a round outside the asked range is refused.
    let late = indexer
        .validator_rounds(&exampleval(), Some(3), None, Paging::first())
        .unwrap();
    bad(late.decode(&answer("indexer-validator-rounds.answer.json")));
    let any = indexer
        .validator_rounds(&exampleval(), None, None, Paging::first())
        .unwrap();
    bad(any.decode(&plain_value_edit(
        "indexer-validator-rounds.two.answer.json",
        |d| {
            d["rounds"][1]["round"] = json!(2);
        },
    )));
}

#[test]
fn validator_terms_compute_when_the_terms_take_effect_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .validator_terms(&exampleval(), None, Paging::first())
        .unwrap();
    sends(
        &call,
        "/validator/terms",
        json!({
            "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
            "offset": 0, "limit": 100
        }),
    );
    let terms: TermsTimeline = call
        .decode(&answer("indexer-validator-terms.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-terms.answer.json", &terms);
    assert_eq!(terms.terms[0].effective_from_seconds, 259_200);
    assert_eq!(terms.in_force, Some(terms.terms[0].clone()));
    // A weekly declaration at second 264,200 takes effect at second 604,800 and is the one in
    // force at the stamp (second 1,905,000).
    let two = call
        .decode(&answer("indexer-validator-terms.two.answer.json"))
        .unwrap();
    assert_eq!(two.in_force, Some(two.terms[1].clone()));
    loses_nothing("indexer-validator-terms.two.answer.json", &two);
    // The same terms read as of the genesis block: the stamp is that block (named), so the
    // answer for the tip is another block's.
    let named = PartialBlockIdentifier {
        index: Some(1),
        hash: None,
    };
    let at = indexer
        .validator_terms(&exampleval(), Some(named), Paging::first())
        .unwrap();
    bad(at.decode(&answer("indexer-validator-terms.answer.json")));
    // Plain-number edits: a wrong effective time; the wrong entry in force.
    bad(call.decode(&plain_value_edit(
        "indexer-validator-terms.answer.json",
        |d| {
            d["terms"][0]["effective_from_seconds"] = json!(172_800);
        },
    )));
    bad(call.decode(&plain_value_edit(
        "indexer-validator-terms.two.answer.json",
        |d| {
            d["in_force"]["share_basis_points"] = json!(1);
        },
    )));
}

#[test]
fn validator_sharing_checks_the_formulas_of_the_measurement_hand_written_from_the_spec() {
    let indexer = indexer();
    // The specification's example request names a voter, and its example answer prints the voter
    // line the request asks for (in the interval and in the summary): the pair is consistent.
    let with_voter = SharingQuery {
        voter: Some(VOTER.to_owned()),
        window_days: Some(30),
        ..SharingQuery::default()
    };
    let call = indexer
        .validator_sharing(&exampleval(), &with_voter, page(0, 10))
        .unwrap();
    let mut sent = body_of(&call, "/validator/sharing");
    sent.as_object_mut().unwrap().remove("offset");
    let mut expected = value("indexer-validator-sharing.example.request.json");
    expected.as_object_mut().unwrap().remove("limit");
    sent.as_object_mut().unwrap().remove("limit");
    assert_eq!(sent, expected);
    assert_eq!(body_of(&call, "/validator/sharing")["limit"], json!(10));
    let sharing: SharingAnswer = call
        .decode(&answer("indexer-validator-sharing.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-sharing.answer.json", &sharing);
    let interval = &sharing.intervals[0];
    assert_eq!(interval.state, IntervalState::Closed);
    assert_eq!(interval.owed, 1_064_000_000_000_000_000);
    assert_eq!(interval.ratio_ppm, 318_984);
    assert_eq!(interval.shows_shortfall, Some(true));
    assert_eq!(sharing.summary.ratio_ppm, 318_984);
    let line = interval.voter.as_ref().unwrap();
    assert_eq!(
        (line.expected, line.credited, line.shortfall),
        (
            119_700_000_000_000_000,
            100_000_000_000_000_000,
            19_700_000_000_000_000
        )
    );
    assert_eq!(sharing.summary.voter.as_ref(), Some(line));

    // The same request without a voter asks for no voter line: the example answer, which has
    // one, is not an answer to it, and the example with the line left out is.
    let without = indexer
        .validator_sharing(
            &exampleval(),
            &SharingQuery {
                window_days: Some(30),
                ..SharingQuery::default()
            },
            page(0, 10),
        )
        .unwrap();
    sends(
        &without,
        "/validator/sharing",
        json!({
            "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
            "window_days": 30, "offset": 0, "limit": 10
        }),
    );
    bad(without.decode(&answer("indexer-validator-sharing.answer.json")));
    let plain = without
        .decode(&plain_value_edit(
            "indexer-validator-sharing.answer.json",
            |d| {
                d["intervals"][0].as_object_mut().unwrap().remove("voter");
                d["summary"].as_object_mut().unwrap().remove("voter");
            },
        ))
        .unwrap();
    assert!(plain.intervals[0].voter.is_none() && plain.summary.voter.is_none());

    let line = call
        .decode(&answer("indexer-validator-sharing.voter.answer.json"))
        .unwrap();
    assert_eq!(line.intervals[0].voter.as_ref().unwrap().shortfall, 0);
    loses_nothing("indexer-validator-sharing.voter.answer.json", &line);

    // A settling interval next to the closed one.
    let settling = without
        .decode(&answer("indexer-validator-sharing.settling.answer.json"))
        .unwrap();
    assert_eq!(settling.intervals[0].state, IntervalState::Settling);
    assert!(settling.intervals[0].shows_shortfall.is_none());
    assert_eq!(settling.summary.closed_intervals, 1);

    // Plain-number edits that break a stated formula or rule.
    for edit in [
        |d: &mut Value| d["intervals"][0]["ratio_ppm"] = json!(318_985),
        |d: &mut Value| d["intervals"][0]["snapshots"] = json!(0),
        |d: &mut Value| d["intervals"][0]["owed"] = json!("1064000000000000001"),
        |d: &mut Value| d["intervals"][0]["shortfall"] = json!("724600000000000001"),
        |d: &mut Value| d["intervals"][0]["state"] = json!("settling"),
        |d: &mut Value| d["intervals"][0]["shows_shortfall"] = json!(false),
        |d: &mut Value| d["summary"]["closed_intervals"] = json!(2),
        |d: &mut Value| d["summary"]["credited"] = json!("339400000000000001"),
        |d: &mut Value| d["intervals"][0]["terms"]["interval_days"] = json!(7),
        |d: &mut Value| d["intervals"][0]["start_seconds"] = json!(1_728_001),
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-sharing.answer.json",
            edit,
        )));
    }
    assert!(
        indexer
            .validator_sharing(
                &exampleval(),
                &SharingQuery {
                    window_days: Some(14),
                    ..SharingQuery::default()
                },
                Paging::first()
            )
            .is_err()
    );
}

#[test]
fn validator_declarations_hold_the_memo_fields_to_the_grammars_shape_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .validator_declarations(&exampleval(), None, Paging::first())
        .unwrap();
    sends(
        &call,
        "/validator/declarations",
        json!({
            "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
            "offset": 0, "limit": 100
        }),
    );
    // The specification's example is stamped at block 100, the block that carries the memo, and
    // lists the current declaration again as the newest entry, with `total_count` 1: it reads
    // into the type, loses nothing, and is a consistent answer.
    let example = call
        .decode(&answer("indexer-validator-declarations.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-declarations.answer.json", &example);
    assert_eq!(example.block_identifier.index, 100);
    assert_eq!(example.total_count, 1);
    assert_eq!(example.declarations.len(), 1);
    assert_eq!(example.current.as_ref(), Some(&example.declarations[0]));
    assert_eq!(example.declarations[0].complete, Some(true));

    let full = call
        .decode(&answer("indexer-validator-declarations.full.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-declarations.full.answer.json", &full);
    let current = full.current.as_ref().unwrap();
    assert_eq!(current.operator.as_deref(), Some("Example Operator"));
    assert_eq!(current.complete, Some(true));
    assert_eq!(full.declarations[0], *current);
    assert!(!full.declarations[1].parsed);
    assert_eq!(full.declarations[2].complete, Some(false));

    // A parsed memo whose fields say otherwise, an unparsed memo with fields, a country in
    // lower case, and a current that is not the newest parsed memo (plain word edits).
    for edit in [
        |d: &mut Value| d["declarations"][2]["complete"] = json!(true),
        |d: &mut Value| d["declarations"][1]["operator"] = json!("A"),
        |d: &mut Value| d["declarations"][2]["country"] = json!("de"),
        |d: &mut Value| d["declarations"][0]["host"] = json!("Other Host"),
        |d: &mut Value| d["current"]["parsed"] = json!(false),
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-declarations.full.answer.json",
            edit,
        )));
    }
}

#[test]
fn validator_funding_follows_the_formula_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer.validator_funding(&exampleval(), None).unwrap();
    sends(
        &call,
        "/validator/funding",
        json!({ "network_identifier": net(), "validator_identifier": { "name": "exampleval" } }),
    );
    let funding: FundingAnswer = call
        .decode(&answer("indexer-validator-funding.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-funding.answer.json", &funding);
    assert_eq!(funding.funding.self_funded_bp, 2000);
    let zero = call
        .decode(&answer("indexer-validator-funding.zero.answer.json"))
        .unwrap();
    assert_eq!(zero.funding.self_funded_bp, 0);
    bad(call.decode(&plain_value_edit(
        "indexer-validator-funding.answer.json",
        |d| {
            d["funding"]["self_funded_bp"] = json!(2001);
        },
    )));
    bad(call.decode(&plain_value_edit(
        "indexer-validator-funding.zero.answer.json",
        |d| {
            d["funding"]["funded_voters"] = json!(1);
        },
    )));
}

#[test]
fn validator_reliability_asks_for_windows_and_checks_the_figures_hand_written_from_the_spec() {
    let indexer = indexer();
    let named = PartialBlockIdentifier::default();
    let call = indexer
        .validator_reliability(&exampleval(), Some(named), &[])
        .unwrap();
    sends(
        &call,
        "/validator/reliability",
        json!({
            "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
            "block_identifier": {}
        }),
    );
    let reliability: ReliabilityAnswer = call
        .decode(&answer("indexer-validator-reliability.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-reliability.answer.json", &reliability);
    assert_eq!(reliability.windows[0].ppm, Some(999_500));
    assert_eq!(reliability.as_of_seconds, 1_905_000);

    let history = call
        .decode(&answer("indexer-validator-reliability.history.answer.json"))
        .unwrap();
    assert_eq!(
        history.windows[0].reason,
        Some(iceroot_sdk_api::v2::NoFigure::InsufficientHistory)
    );
    assert_eq!(history.windows[1].ppm, Some(999_500));
    loses_nothing(
        "indexer-validator-reliability.history.answer.json",
        &history,
    );
    let none = call
        .decode(&answer(
            "indexer-validator-reliability.no-slots.answer.json",
        ))
        .unwrap();
    assert!(
        none.windows
            .iter()
            .all(|w| w.reason == Some(iceroot_sdk_api::v2::NoFigure::NoSlots))
    );
    loses_nothing("indexer-validator-reliability.no-slots.answer.json", &none);

    let some = indexer
        .validator_reliability(&exampleval(), None, &[90, 30, 365])
        .unwrap();
    assert_eq!(
        body_of(&some, "/validator/reliability")["windows"],
        json!([90, 30, 365])
    );
    assert!(
        some.decode(&answer("indexer-validator-reliability.answer.json"))
            .is_ok()
    );
    let only = indexer
        .validator_reliability(&exampleval(), None, &[30])
        .unwrap();
    bad(only.decode(&answer("indexer-validator-reliability.answer.json")));
    assert!(
        indexer
            .validator_reliability(&exampleval(), None, &[30, 30])
            .is_err()
    );
    assert!(
        indexer
            .validator_reliability(&exampleval(), None, &[7])
            .is_err()
    );
    for edit in [
        |d: &mut Value| d["windows"][0]["ppm"] = json!(999_501),
        |d: &mut Value| d["as_of_seconds"] = json!(1_905_001),
        |d: &mut Value| d["windows"][0]["produced"] = json!(0),
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-reliability.answer.json",
            edit,
        )));
    }
}

// ---- the penalties ----

#[test]
fn validator_penalties_are_oldest_first_and_checked_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .validator_penalties(&exampleval(), None, Paging::first())
        .unwrap();
    sends(
        &call,
        "/validator/penalties",
        json!({
            "network_identifier": net(),
            "validator_identifier": { "name": "exampleval" },
            "offset": 0,
            "limit": 100
        }),
    );

    let one: PenaltiesAnswer = call
        .decode(&answer("indexer-validator-penalties.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-penalties.answer.json", &one);
    assert_eq!(one.total_count, 1);
    assert_eq!(one.next_offset, None);
    assert_eq!(one.next_paging(Paging::first()).unwrap(), None);
    assert_eq!(one.penalties.len(), 1);
    let record = &one.penalties[0];
    assert_eq!(record.block_identifier.index, 12_500);
    assert_eq!(record.timestamp, 1_767_325_600_000);
    assert_eq!(record.kind, PenaltyKind::DoubleForge);
    assert_eq!(
        (
            record.jail_start_round,
            record.jail_end_round,
            record.withheld_until_round
        ),
        (236, 432, 364)
    );

    let empty = call
        .decode(&answer("indexer-validator-penalties.empty.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-penalties.empty.answer.json", &empty);
    assert!(empty.penalties.is_empty());
    assert_eq!(empty.total_count, 0);
    assert_eq!(empty.next_paging(Paging::first()).unwrap(), None);

    let two = call
        .decode(&answer("indexer-validator-penalties.two.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-penalties.two.answer.json", &two);
    assert_eq!(two.total_count, 2);
    assert_eq!(two.penalties[0].kind, PenaltyKind::OverlappingVotes);
    assert_eq!(two.penalties[1].kind, PenaltyKind::PrevotedDecreased);
    assert_eq!(two.next_paging(Paging::first()).unwrap(), None);

    // By address, with an explicit block stamp and paging.
    let named = PartialBlockIdentifier {
        index: Some(238_126),
        hash: Some(hash(&"11".repeat(32))),
    };
    let by_address = indexer
        .validator_penalties(
            &ValidatorId::Address(EXAMPLEVAL.to_owned()),
            Some(named),
            page(0, 1),
        )
        .unwrap();
    sends(
        &by_address,
        "/validator/penalties",
        json!({
            "network_identifier": net(),
            "validator_identifier": { "address": EXAMPLEVAL },
            "block_identifier": { "index": 238_126, "hash": "11".repeat(32) },
            "offset": 0,
            "limit": 1
        }),
    );
    let first_page = by_address
        .decode(&answer("indexer-validator-penalties.page.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-penalties.page.answer.json", &first_page);
    assert_eq!(
        first_page.next_paging(page(0, 1)).unwrap(),
        Some(page(1, 1))
    );
    // An answer whose next offset lies past 1,000,000 is refused by next_paging.
    let mut unreachable = first_page.clone();
    unreachable.next_offset = Some(1_000_001);
    assert!(matches!(
        unreachable.next_paging(page(0, 1)),
        Err(Error::InvalidRequest { .. })
    ));

    // Request validation refuses invalid validator identifiers.
    assert!(matches!(
        indexer.validator_penalties(&ValidatorId::Name(String::new()), None, Paging::first()),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(matches!(
        indexer.validator_penalties(
            &ValidatorId::Address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_owned()),
            None,
            Paging::first()
        ),
        Err(Error::InvalidRequest { .. })
    ));

    // A stamp that disagrees with the requested block is refused.
    let other_block = PartialBlockIdentifier {
        index: Some(1),
        hash: Some(hash(GENESIS)),
    };
    let at_genesis = indexer
        .validator_penalties(&exampleval(), Some(other_block), Paging::first())
        .unwrap();
    bad(at_genesis.decode(&answer("indexer-validator-penalties.answer.json")));

    // Node errors: validator_not_found and indexer_behind.
    let missing = call
        .decode(&Response::new(
            404,
            bytes("indexer-error-validator-not-found.answer.json"),
        ))
        .unwrap_err();
    assert!(matches!(
        missing,
        Error::Node(ref node) if node.code == ErrorCode::ValidatorNotFound && !node.retriable
    ));
    let behind = call
        .decode(&Response::new(
            503,
            bytes("indexer-error-indexer-behind.answer.json"),
        ))
        .unwrap_err();
    assert!(matches!(
        behind,
        Error::Node(ref node) if node.code == ErrorCode::IndexerBehind && node.retriable
    ));
}

#[test]
fn validator_penalties_refuses_answers_that_break_the_specification() {
    let indexer = indexer();
    let call = indexer
        .validator_penalties(&exampleval(), None, Paging::first())
        .unwrap();

    // A wrong genesis hash at height 1 is WrongChain even when paging also breaks.
    let wrong_genesis = plain_value_edit("indexer-validator-penalties.answer.json", |d| {
        d["penalties"][0]["block_identifier"]["index"] = json!(1);
        d["total_count"] = json!(0);
    });
    assert!(matches!(
        call.decode(&wrong_genesis),
        Err(Error::WrongChain(ChainMismatch::GenesisHash { .. }))
    ));

    // Even with the pinned genesis hash, height 1 cannot carry an EVIDENCE penalty.
    let at_genesis = plain_value_edit("indexer-validator-penalties.answer.json", |d| {
        d["penalties"][0]["block_identifier"]["index"] = json!(1);
        d["penalties"][0]["block_identifier"]["hash"] = json!(GENESIS);
    });
    bad(call.decode(&at_genesis));

    // Single-entry rule checks.
    for edit in [
        |d: &mut Value| d["penalties"][0]["block_identifier"]["index"] = json!(238_127),
        |d: &mut Value| d["penalties"][0]["block_identifier"]["index"] = json!(238_126),
        |d: &mut Value| {
            d["penalties"][0]["block_identifier"]["index"] = json!(238_126);
            d["penalties"][0]["block_identifier"]["hash"] = json!("11".repeat(32));
        },
        |d: &mut Value| d["penalties"][0]["timestamp"] = json!(1_769_130_601_000_u64),
        |d: &mut Value| d["penalties"][0]["timestamp"] = json!(1_767_325_600_500_u64),
        |d: &mut Value| d["penalties"][0]["timestamp"] = json!(1_767_225_599_000_u64),
        |d: &mut Value| d["timestamp"] = json!(1_769_130_600_500_u64),
        |d: &mut Value| d["penalties"][0]["kind"] = json!("UnknownContradiction"),
        |d: &mut Value| d["penalties"][0]["jail_start_round"] = json!(0),
        |d: &mut Value| d["penalties"][0]["jail_end_round"] = json!(236),
        |d: &mut Value| d["penalties"][0]["jail_end_round"] = json!(200),
        |d: &mut Value| d["penalties"][0]["withheld_until_round"] = json!(236),
        |d: &mut Value| d["penalties"][0]["withheld_until_round"] = json!(200),
        |d: &mut Value| d["total_count"] = json!(0),
        |d: &mut Value| d["next_offset"] = json!(1),
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-penalties.answer.json",
            edit,
        )));
    }

    // Two-entry ordering, same-block consistency and uniqueness checks.
    for edit in [
        |d: &mut Value| d["penalties"][1]["block_identifier"]["index"] = json!(12_499),
        |d: &mut Value| d["penalties"][1]["timestamp"] = json!(1_767_325_599_000_u64),
        |d: &mut Value| d["penalties"][1]["jail_start_round"] = json!(235),
        // Same height with different block hash.
        |d: &mut Value| {
            d["penalties"][1]["block_identifier"]["index"] = json!(12_500);
            d["penalties"][1]["timestamp"] = json!(1_767_325_600_000_u64);
            d["penalties"][1]["jail_start_round"] = json!(236);
        },
        // Same height and hash with different timestamp.
        |d: &mut Value| {
            d["penalties"][1]["block_identifier"]["index"] = json!(12_500);
            d["penalties"][1]["block_identifier"]["hash"] = json!("66".repeat(32));
            d["penalties"][1]["jail_start_round"] = json!(236);
        },
        // Same height, hash and timestamp with different round.
        |d: &mut Value| {
            d["penalties"][1]["block_identifier"]["index"] = json!(12_500);
            d["penalties"][1]["block_identifier"]["hash"] = json!("66".repeat(32));
            d["penalties"][1]["timestamp"] = json!(1_767_325_600_000_u64);
        },
        // Duplicate transaction identifier.
        |d: &mut Value| {
            d["penalties"][1]["transaction_identifier"]["hash"] = json!("77".repeat(32));
        },
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-penalties.two.answer.json",
            edit,
        )));
    }

    // Same block with matching hash, timestamp and round and distinct transaction ids is valid.
    assert!(
        call.decode(&plain_value_edit(
            "indexer-validator-penalties.two.answer.json",
            |d| {
                d["penalties"][1]["block_identifier"]["index"] = json!(12_500);
                d["penalties"][1]["block_identifier"]["hash"] = json!("66".repeat(32));
                d["penalties"][1]["timestamp"] = json!(1_767_325_600_000_u64);
                d["penalties"][1]["jail_start_round"] = json!(236);
            }
        ))
        .is_ok()
    );
}

// ---- the snapshot ----

#[test]
fn validator_snapshot_is_read_for_a_vote_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer.validator_snapshot(None, page(0, 100));
    sends(
        &call,
        "/validator/snapshot",
        json!({ "network_identifier": net(), "offset": 0, "limit": 100 }),
    );
    let snapshot: SnapshotAnswer = call
        .decode(&answer("indexer-validator-snapshot.answer.json"))
        .unwrap();
    loses_nothing("indexer-validator-snapshot.answer.json", &snapshot);
    assert_eq!(
        (
            snapshot.window_days,
            snapshot.seats,
            snapshot.block_time_seconds
        ),
        (30, 1, 8)
    );
    assert_eq!(snapshot.source, "indexer");
    let validator = &snapshot.validators[0];
    assert_eq!(validator.name, "exampleval");
    assert_eq!(validator.status, ValidatorStatus::Active);
    assert_eq!(validator.rank, Some(1));
    assert_eq!(validator.production.assigned, 6003);
    assert_eq!(
        validator.payouts.as_ref().unwrap().per_weight_ppb,
        Some(169_700)
    );
    assert_eq!(
        validator.declarations.as_ref().unwrap().country.as_deref(),
        Some("DE")
    );

    let two = call
        .decode(&answer("indexer-validator-snapshot.two.answer.json"))
        .unwrap();
    assert!(two.validators[1].rank.is_none() && two.validators[1].payouts.is_none());
    loses_nothing("indexer-validator-snapshot.two.answer.json", &two);
    let first = indexer.validator_snapshot(None, page(0, 1));
    let page_one = first
        .decode(&answer("indexer-validator-snapshot.page.answer.json"))
        .unwrap();
    assert_eq!(page_one.next_paging(page(0, 1)).unwrap(), Some(page(1, 1)));

    // As of the genesis block: the stamp must be that block.
    let named = PartialBlockIdentifier {
        index: Some(1),
        hash: Some(hash(GENESIS)),
    };
    let at = indexer.validator_snapshot(Some(named), Paging::first());
    assert_eq!(
        body_of(&at, "/validator/snapshot")["block_identifier"]["index"],
        json!(1)
    );
    bad(at.decode(&answer("indexer-validator-snapshot.answer.json")));

    for edit in [
        |d: &mut Value| d["validators"][0]["payouts"]["per_weight_ppb"] = json!(169_701),
        |d: &mut Value| d["validators"][0]["production"]["forged"] = json!(6004),
        |d: &mut Value| d["validators"][0]["declarations"]["complete"] = json!(false),
        |d: &mut Value| d["validators"][0]["rank"] = json!(0),
        |d: &mut Value| d["window_days"] = json!(90),
        |d: &mut Value| d["source"] = json!("relay"),
        |d: &mut Value| d["validators"][0]["self_funded_bp"] = json!(10_001),
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-snapshot.answer.json",
            edit,
        )));
    }
    // Names must increase.
    bad(call.decode(&plain_value_edit(
        "indexer-validator-snapshot.two.answer.json",
        |d| {
            d["validators"][1]["name"] = json!("exampleval");
        },
    )));
}

#[test]
fn validator_snapshot_refuses_duplicate_ranks_on_a_page() {
    let indexer = indexer();
    let call = indexer.validator_snapshot(None, page(0, 100));
    bad(call.decode(&plain_value_edit(
        "indexer-validator-snapshot.two.answer.json",
        |d| {
            d["validators"][1]["rank"] = json!(1);
        },
    )));
    // Distinct ranks and multiple unranked validators on the same page remain valid.
    assert!(
        call.decode(&plain_value_edit(
            "indexer-validator-snapshot.two.answer.json",
            |d| {
                d["validators"][1]["rank"] = json!(2);
            },
        ))
        .is_ok()
    );
    assert!(
        call.decode(&plain_value_edit(
            "indexer-validator-snapshot.two.answer.json",
            |d| {
                d["validators"][0]["rank"] = Value::Null;
                d["validators"][1]["rank"] = Value::Null;
            },
        ))
        .is_ok()
    );
}

#[test]
fn every_fixture_names_the_pinned_genesis_block_at_height_one_unless_it_is_another_chains() {
    fn walk(name: &str, node: &Value) {
        match node {
            Value::Object(map) => {
                if map.get("index") == Some(&json!(1))
                    && let Some(Value::String(text)) = map.get("hash")
                {
                    assert_eq!(text, GENESIS, "{name}");
                }
                map.values().for_each(|child| walk(name, child));
            }
            Value::Array(items) => items.iter().for_each(|child| walk(name, child)),
            _ => {}
        }
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2");
    let mut checked = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.starts_with("indexer-") && name.ends_with(".json") && !name.contains("other-") {
            walk(&name, &value(&name));
            checked += 1;
        }
    }
    assert!(checked >= 40, "{checked}");
}

#[test]
fn the_indexers_network_status_keeps_the_lag_it_adds_hand_written_from_the_spec() {
    // The indexer's `/network/status` is the relay's with `metadata.indexed_lag` added; the
    // relay-style client holds it to the pin and keeps the new field.
    let indexer = indexer();
    let call = indexer.api().status();
    let status = call
        .decode(&answer("indexer-network-status.answer.json"))
        .unwrap();
    assert_eq!(status.metadata.other.get("indexed_lag"), Some(&json!(0)));
    loses_nothing("indexer-network-status.answer.json", &status);
    assert!(matches!(
        call.decode(&answer("network-status.other-genesis.answer.json")),
        Err(Error::WrongChain(ChainMismatch::GenesisHash { .. }))
    ));
}

#[test]
fn an_offset_past_the_end_is_an_empty_page_not_a_contradiction() {
    let indexer = indexer();
    let call = indexer
        .search_blocks(&BlockSearch::default(), page(500, 10))
        .unwrap();
    let empty = plain_value_edit("indexer-search-blocks.answer.json", |d| {
        d["blocks"] = json!([]);
        d["total_count"] = json!(3);
    });
    assert!(call.decode(&empty).unwrap().blocks.is_empty());
    // A page with entries that reach past the total is a contradiction.
    bad(call.decode(&answer("indexer-search-blocks.answer.json")));
}

#[test]
fn the_height_filters_hold_under_or_and_entries_lie_at_or_below_the_stamp() {
    let indexer = indexer();
    let or = TransactionSearch {
        operator: Some(Operator::Or),
        sender: Some(BOB.to_owned()),
        min_block: Some(2),
        ..TransactionSearch::default()
    };
    // The match is in block 1: a height filter is not a condition `or` can drop.
    bad(indexer
        .search_transactions(&or, Paging::first())
        .unwrap()
        .decode(&answer("indexer-search-transactions.answer.json")));
    // A plain height edit puts the found transaction above the stamp (block 2).
    let any = indexer
        .search_transactions(&TransactionSearch::default(), Paging::first())
        .unwrap();
    bad(any.decode(&plain_value_edit(
        "indexer-search-transactions.answer.json",
        |d| {
            d["transactions"][0]["block_identifier"]["index"] = json!(3);
        },
    )));
}

#[test]
fn the_event_log_is_not_accepted_short_or_wrongly_empty() {
    let indexer = indexer();
    let last = indexer.events_blocks(None, None).unwrap();
    // The log has more events than the page holds (a plain number edit of max_sequence).
    bad(last.decode(&plain_value_edit(
        "indexer-events-blocks.answer.json",
        |d| {
            d["max_sequence"] = json!(5);
        },
    )));
    // Asked from the offset of the last event, an empty list is wrong; past the end it is right.
    let at_end = indexer.events_blocks(Some(1), None).unwrap();
    let empty = |d: &mut Value| d["events"] = json!([]);
    bad(at_end.decode(&plain_value_edit(
        "indexer-events-blocks.answer.json",
        empty,
    )));
    let beyond = indexer.events_blocks(Some(2), None).unwrap();
    assert!(
        beyond
            .decode(&plain_value_edit(
                "indexer-events-blocks.answer.json",
                empty
            ))
            .is_ok()
    );
    // Asked for the first event only, two events are more than the page.
    let one = indexer.events_blocks(Some(0), Some(1)).unwrap();
    bad(one.decode(&answer("indexer-events-blocks.answer.json")));
}

#[test]
fn a_declaration_must_be_what_its_memo_says_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .validator_declarations(&exampleval(), None, Paging::first())
        .unwrap();
    for edit in [
        |d: &mut Value| d["declarations"][2]["country"] = json!("FR"),
        |d: &mut Value| {
            d["declarations"][0]["memo"] = json!("iceroot:decl:v10 country=DE");
            d["current"]["memo"] = json!("iceroot:decl:v10 country=DE");
        },
        |d: &mut Value| {
            d["declarations"][2]["memo"] = json!("iceroot:decl:v1 country=DE country=DE");
        },
        |d: &mut Value| d["declarations"][2]["memo"] = json!("iceroot:decl:v1 country=DE,"),
        // The newest parsed memo is not `current`: the first entry is made the unparsed one.
        |d: &mut Value| {
            d["declarations"][0]["parsed"] = json!(false);
            for field in ["operator", "host", "country", "complete"] {
                d["declarations"][0].as_object_mut().unwrap().remove(field);
            }
        },
        // A stamp below the declaring block.
        |d: &mut Value| d["block_identifier"]["index"] = json!(50),
    ] {
        bad(call.decode(&plain_value_edit(
            "indexer-validator-declarations.full.answer.json",
            edit,
        )));
    }
}

#[test]
fn reliability_figures_follow_the_seven_day_rule_of_the_specification_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .validator_reliability(&exampleval(), None, &[])
        .unwrap();
    let history = "indexer-validator-reliability.history.answer.json";
    // The figure needs exactly 604,800 seat seconds (7 days): there it exists, one second
    // below it does not.
    assert!(
        call.decode(&plain_value_edit(history, |d| {
            d["windows"][1]["seated_seconds"] = json!(604_800);
        }))
        .is_ok()
    );
    refused(
        call.decode(&plain_value_edit(history, |d| {
            d["windows"][1]["seated_seconds"] = json!(604_799);
        })),
        "reliability figure",
    );
    // `insufficient_history` is below 7 days, `no_slots` from 7 days.
    refused(
        call.decode(&plain_value_edit(history, |d| {
            d["windows"][0]["seated_seconds"] = json!(604_800);
        })),
        "reliability figure",
    );
    let no_slots = "indexer-validator-reliability.no-slots.answer.json";
    refused(
        call.decode(&plain_value_edit(no_slots, |d| {
            for window in d["windows"].as_array_mut().unwrap() {
                window["seated_seconds"] = json!(604_799);
            }
        })),
        "reliability figure",
    );
    // More seat time than the window holds: the 30-day window is 2,592,000 seconds long.
    refused(
        call.decode(&plain_value_edit(history, |d| {
            d["windows"][0]["seated_seconds"] = json!(2_592_001);
            d["windows"][0]["reason"] = json!("no_slots");
        })),
        "reliability figure",
    );
    // The windows are nested ranges: a longer window cannot hold fewer blocks or less seat time.
    refused(
        call.decode(&plain_value_edit(history, |d| {
            d["windows"][2]["produced"] = json!(10);
            d["windows"][2]["ppm"] = json!(769_230);
        })),
        "contradict each other",
    );
    refused(
        call.decode(&plain_value_edit(history, |d| {
            d["windows"][2]["seated_seconds"] = json!(2_000_000);
        })),
        "contradict each other",
    );
    // Windows that all begin at the epoch (the as-of time is younger than 30 days) are one window.
    refused(
        call.decode(&plain_value_edit(
            "indexer-validator-reliability.answer.json",
            |d| d["windows"][2]["produced"] = json!(6001),
        )),
        "contradict each other",
    );
}

#[test]
fn the_received_table_keeps_its_structure_by_height_and_order_hand_written_from_the_spec() {
    let indexer = indexer();
    let call = indexer
        .account_received(ALICE, &ReceivedQuery::default(), Paging::first())
        .unwrap();
    // An issue row belongs to the genesis block alone.
    bad(call.decode(&plain_value_edit(
        "indexer-account-received.answer.json",
        |d| {
            d["rows"][0]["block_identifier"]["index"] = json!(2);
        },
    )));
    let query = ReceivedQuery {
        kinds: vec![
            ReceivedKind::Reward,
            ReceivedKind::Donation,
            ReceivedKind::Transfer,
            ReceivedKind::Issue,
        ],
        ..ReceivedQuery::default()
    };
    let all = indexer
        .account_received(ALICE, &query, Paging::first())
        .unwrap();
    // The reward is the last row of its block, so the newest-first list shows it first; a
    // donation before the reward breaks the reverse of the table order.
    bad(all.decode(&plain_value_edit(
        "indexer-account-received.kinds.answer.json",
        |d| {
            d["rows"][0]["kind"] = json!("donation");
            d["rows"][1]["kind"] = json!("reward");
        },
    )));
}

#[test]
fn the_summarys_voter_line_is_the_sum_of_the_intervals_lines_hand_written_from_the_spec() {
    let indexer = indexer();
    let with_voter = SharingQuery {
        voter: Some(VOTER.to_owned()),
        ..SharingQuery::default()
    };
    let call = indexer
        .validator_sharing(&exampleval(), &with_voter, Paging::first())
        .unwrap();
    assert!(
        call.decode(&answer("indexer-validator-sharing.voter.answer.json"))
            .is_ok()
    );
    bad(call.decode(&plain_value_edit(
        "indexer-validator-sharing.voter.answer.json",
        |d| {
            d["summary"]["voter"]["expected"] = json!("239400000000000001");
            d["summary"]["voter"]["shortfall"] = json!("1");
        },
    )));
}

#[test]
fn the_memos_of_the_specifications_table_are_read_with_the_parsed_flag_it_gives_hand_written_from_the_spec()
 {
    let indexer = indexer();
    let call = indexer
        .validator_declarations(&exampleval(), None, Paging::first())
        .unwrap();
    // (memo, the fields its newest reading declares; `None` when the memo is unparsed)
    let table: [(&str, Option<[Option<&str>; 3]>); 13] = [
        (
            "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE",
            Some([
                Some("Example Operator"),
                Some("Example Hosting"),
                Some("DE"),
            ]),
        ),
        ("iceroot:decl:v1 country=DE", Some([None, None, Some("DE")])),
        ("iceroot:decl:v1", Some([None, None, None])),
        (
            "iceroot:decl:v1 operator=A%20B",
            Some([Some("A B"), None, None]),
        ),
        ("iceroot:decl:v1 country=de", None),
        ("iceroot:decl:v1 operator=A operator=B", None),
        ("iceroot:decl:v1 operator=A,B", None),
        ("iceroot:decl:v1 operator=%C2%A0x", None),
        ("iceroot:decl:v1 operator=%0A", None),
        ("iceroot:decl:v1 operator=%20", None),
        ("iceroot:decl:v1 operator=A%20", None),
        ("iceroot:decl:v1 operator=%E2%80%AE", None),
        ("iceroot:decl:v2 operator=A", None),
    ];
    let record = |memo: &str, fields: &Option<[Option<&str>; 3]>, parsed: bool| {
        let mut entry = json!({
            "block_identifier": { "index": 100, "hash": "22".repeat(32) }, "timestamp": 1_767_226_400_000_u64,
            "transaction_identifier": { "hash": "33".repeat(32) }, "memo": memo, "parsed": parsed
        });
        if parsed {
            let [operator, host, country] = fields.unwrap_or_default();
            for (name, text) in [("operator", operator), ("host", host), ("country", country)] {
                if let Some(text) = text {
                    entry[name] = json!(text);
                }
            }
            entry["complete"] = json!(operator.is_some() && host.is_some() && country.is_some());
        }
        let mut answer = value("indexer-validator-declarations.full.answer.json");
        answer["declarations"] = json!([entry.clone()]);
        answer["total_count"] = json!(1);
        if parsed {
            answer["current"] = entry;
        } else {
            answer.as_object_mut().unwrap().remove("current");
        }
        Response::new(200, answer.to_string())
    };
    for (memo, fields) in &table {
        // The reading the specification gives is accepted.
        assert!(
            call.decode(&record(memo, fields, fields.is_some())).is_ok(),
            "{memo}"
        );
    }
    // The opposite reading is refused for every memo of the table: a memo that follows the
    // grammar and the rules of the values is a declaration (claiming it unparsed is refused),
    // and one that breaks them is not (claiming it parsed is refused).
    for (memo, fields) in &table {
        let spec_says_parsed = fields.is_some();
        let claimed_fields = if spec_says_parsed {
            None
        } else {
            Some([Some("x"), None, None])
        };
        assert!(
            call.decode(&record(memo, &claimed_fields, !spec_says_parsed))
                .is_err(),
            "{memo}"
        );
    }
    // A no-break space is a white-space character (category Zs): a record that declares it is
    // refused, and the memo that carries it is read as unparsed (the table above).
    let nbsp = "iceroot:decl:v1 operator=%C2%A0x";
    assert!(
        call.decode(&record(nbsp, &Some([Some("\u{a0}x"), None, None]), true))
            .is_err()
    );
}

#[test]
fn an_entry_at_the_stamps_height_is_the_stamps_block() {
    let any = indexer()
        .search_transactions(&TransactionSearch::default(), Paging::first())
        .unwrap();
    // A plain height edit puts the found transaction at height 2, where the stamp is block `a6e1…`
    // and the transaction's block is the genesis hash.
    refused(
        any.decode(&plain_value_edit(
            "indexer-search-transactions.answer.json",
            |d| d["transactions"][0]["block_identifier"]["index"] = json!(2),
        )),
        "another block at its height",
    );
}

#[test]
fn a_status_read_again_is_held_to_the_ceremony_it_was_accepted_with_hand_written_from_the_spec() {
    let call = indexer().status();
    assert!(call.decode(&answer("indexer-status.answer.json")).is_ok());
    match call.decode(&answer("indexer-status.other-ceremony.answer.json")) {
        Err(Error::WrongChain(ChainMismatch::CeremonyId { actual, .. })) => {
            assert_eq!(actual, "1e".repeat(32));
        }
        other => panic!("{other:?}"),
    }
    // The state is the caller's to read: a halted indexer is returned, and `reaches` says no.
    let halted = call
        .decode(&answer("indexer-status.halted.answer.json"))
        .unwrap();
    assert_eq!(
        halted.reaches(1),
        Err(Error::Indexer(IndexerProblem::Halted))
    );
}

#[test]
fn a_next_page_beyond_the_nodes_paging_is_an_error_not_the_end_hand_written_from_the_spec() {
    let call = indexer()
        .search_blocks(&BlockSearch::default(), page(0, 1))
        .unwrap();
    let mut first = call
        .decode(&answer("indexer-search-blocks.page.answer.json"))
        .unwrap();
    assert_eq!(first.next_paging(page(0, 1)).unwrap(), Some(page(1, 1)));
    // A value of the typed answer, not bytes: more than a million entries remain.
    first.next_offset = Some(1_000_100);
    assert!(matches!(
        first.next_paging(page(0, 1)),
        Err(Error::InvalidRequest { .. })
    ));
}

#[test]
fn records_keep_the_invariants_the_specification_states_hand_written_from_the_spec() {
    let indexer = indexer();
    let keys = indexer.account_keys(ALICE, false, None, None).unwrap();
    // A threshold above the member count (a plain number edit).
    refused(
        keys.decode(&plain_value_edit(
            "indexer-account-keys.events.answer.json",
            |d| d["events"][2]["threshold"] = json!(3),
        )),
        "conditions asked for",
    );
    let snapshot = indexer.validator_snapshot(None, Paging::first());
    let file = "indexer-validator-snapshot.answer.json";
    // `payouts` is absent when no interval closed; weight needs voters.
    refused(
        snapshot.decode(&plain_value_edit(file, |d| {
            d["validators"][0]["payouts"]["intervals"] = json!(0);
        })),
        "validator record",
    );
    refused(
        snapshot.decode(&plain_value_edit(file, |d| {
            d["validators"][0]["voters"] = json!(0);
        })),
        "validator record",
    );
    let rounds = indexer
        .validator_rounds(&exampleval(), None, None, Paging::first())
        .unwrap();
    refused(
        rounds.decode(&plain_value_edit(
            "indexer-validator-rounds.answer.json",
            |d| {
                d["rounds"][0]["vote_weight"] = json!("5");
            },
        )),
        "round",
    );
    // A log read from its first event is not empty while events exist.
    let log = indexer.events_blocks(None, None).unwrap();
    refused(
        log.decode(&plain_value_edit(
            "indexer-events-blocks.answer.json",
            |d| d["events"] = json!([]),
        )),
        "event log",
    );
}

// ---- an answer of another chain is refused by every route's reader ----

#[test]
fn a_route_answer_that_names_another_genesis_block_is_refused_hand_written_from_the_spec() {
    let call = indexer()
        .account_received(ALICE, &ReceivedQuery::default(), page(0, 10))
        .unwrap();
    // The same answer with the first block's hash of the other chain: well-formed, and refused as
    // the other chain it is.
    let other = answer("indexer-account-received.other-genesis.answer.json");
    match call.decode(&other) {
        Err(Error::WrongChain(ChainMismatch::GenesisHash { expected, actual })) => {
            assert_eq!(expected, GENESIS);
            assert_ne!(actual, GENESIS);
            let status: Value = value("indexer-status.other-genesis.answer.json");
            assert_eq!(actual, status["genesis_hash"].as_str().unwrap());
        }
        other => panic!("{other:?}"),
    }
    // The recorded answer of the pinned chain is read.
    assert!(
        call.decode(&answer("indexer-account-received.answer.json"))
            .is_ok()
    );
}

#[test]
fn an_answer_of_another_chain_is_the_chain_error_whatever_else_it_gets_wrong_plain_number_edit() {
    let call = indexer()
        .account_received(ALICE, &ReceivedQuery::default(), page(0, 10))
        .unwrap();
    // The total says there is no row and one is listed: the paging rule is broken too. The other
    // chain is what the client reports.
    let both_wrong = plain_value_edit("indexer-account-received.other-genesis.answer.json", |d| {
        d["total_count"] = json!(0);
    });
    assert!(matches!(
        call.decode(&both_wrong),
        Err(Error::WrongChain(ChainMismatch::GenesisHash { .. }))
    ));
    // On the pinned chain the same edit is a bad answer.
    let only_paging = plain_value_edit("indexer-account-received.answer.json", |d| {
        d["total_count"] = json!(0);
    });
    assert!(matches!(
        call.decode(&only_paging),
        Err(Error::BadResponse { .. })
    ));
}

// ---- one single operation meets the operation conditions ----

#[test]
fn a_search_under_and_is_answered_by_one_operation_that_meets_every_operation_condition_hand_written_from_the_spec()
 {
    let indexer = indexer();
    let search = |account: &str, kind: &str, operator: Option<Operator>| TransactionSearch {
        operator,
        account: Some(account.to_owned()),
        operation_type: Some(kind.to_owned()),
        ..TransactionSearch::default()
    };
    let sent = |account: &str, kind: &str, operator: Option<Operator>| {
        indexer
            .search_transactions(&search(account, kind, operator), page(0, 10))
            .unwrap()
    };
    // The recorded answer: both operations are of the type GENESIS_ISSUE, one on each account.
    let recorded = answer("indexer-search-transactions.answer.json");
    assert!(sent(BOB, "GENESIS_ISSUE", None).decode(&recorded).is_ok());
    // An account that no operation has, and a type that none has.
    assert!(matches!(
        sent(EXAMPLEVAL, "GENESIS_ISSUE", None).decode(&recorded),
        Err(Error::BadResponse { detail, .. }) if detail.contains("operation conditions")
    ));
    assert!(matches!(
        sent(BOB, "TRANSFER", None).decode(&recorded),
        Err(Error::BadResponse { detail, .. }) if detail.contains("operation conditions")
    ));
    // Under `or` the conditions need not all hold.
    assert!(
        sent(EXAMPLEVAL, "GENESIS_ISSUE", Some(Operator::Or))
            .decode(&recorded)
            .is_ok()
    );
    // The second operation made a transfer (a plain-word edit): each condition is met by some
    // operation, but by no single one.
    let split = plain_value_edit("indexer-search-transactions.answer.json", |d| {
        d["transactions"][0]["transaction"]["operations"][1]["type"] = json!("TRANSFER");
    });
    assert!(matches!(
        sent(BOB, "GENESIS_ISSUE", None).decode(&split),
        Err(Error::BadResponse { detail, .. }) if detail.contains("operation conditions")
    ));
    assert!(sent(BOB, "TRANSFER", None).decode(&split).is_ok());
    assert!(sent(ALICE, "GENESIS_ISSUE", None).decode(&split).is_ok());
    // The currency and the status are conditions on the same operation.
    let root = TransactionSearch {
        currency: Some(iceroot_sdk_api::v2::Currency::root()),
        status: Some(OperationStatusFilter::Success),
        success: Some(true),
        address: Some(ALICE.to_owned()),
        ..TransactionSearch::default()
    };
    let call = indexer.search_transactions(&root, page(0, 10)).unwrap();
    assert!(call.decode(&recorded).is_ok());
    let unsuccessful = plain_value_edit("indexer-search-transactions.answer.json", |d| {
        for index in 0..2 {
            d["transactions"][0]["transaction"]["operations"][index]["status"] = json!("FAILED");
        }
    });
    assert!(matches!(
        call.decode(&unsuccessful),
        Err(Error::BadResponse { detail, .. }) if detail.contains("operation conditions")
    ));
}

// ---- the history of a validator: block-level records next to transactions ----

const LIVE_GENESIS: &str = "780acbf08d64b213334714e2b226b3a1f20505cdd17dc8a277714705bb28ab9e";
const LIVE_VALIDATOR: &str = "tice1zrldj8fv3s6sfxzysp5v25rnnryv2u5hcug49zs727x2wknhth4sffgwhu";
const LIVE_RECIPIENT: &str = "tice1xrrcjmrhxnpuf7c6sxm3g6p8gj87kfufdz22gu4ln36fefxdrmwq2cpjpk";

/// The client of the shared devnet, held to its own pin: the answers of `*.live-devnet.*` fixtures are the ones
/// the devnet's relay and indexer gave (public data only: addresses, hashes, heights, amounts).
fn live_indexer() -> Indexer {
    let pin = ChainPin::new(Some(27668), Some(*hash(LIVE_GENESIS).as_bytes())).unwrap();
    let unchecked = IndexerUnchecked::new(pin, "devnet").unwrap();
    let configuration = unchecked
        .configuration()
        .decode(&answer("network-configuration.live-devnet.answer.json"))
        .unwrap();
    let status = unchecked
        .status()
        .decode(&answer("indexer-status.live-devnet.answer.json"))
        .unwrap();
    unchecked.accept(&status, &configuration).unwrap()
}

#[test]
fn a_validators_history_holds_block_level_records_and_the_answer_is_read() {
    let search = TransactionSearch {
        address: Some(LIVE_VALIDATOR.to_owned()),
        ..TransactionSearch::default()
    };
    let call = live_indexer()
        .search_transactions(&search, page(0, 25))
        .unwrap();
    let fixture = "indexer-search-transactions.live-devnet-validator-history.answer.json";
    let found: TransactionSearchAnswer = call.decode(&answer(fixture)).unwrap();
    assert_eq!(found.transactions.len(), 25);
    assert_eq!(found.total_count, 4280);
    assert_eq!(found.next_offset, Some(25));
    let blocks = found
        .transactions
        .iter()
        .filter(|entry| matches!(entry.transaction.metadata, TransactionMetadata::Block(_)))
        .count();
    // The page mixes both kinds: the block-level records have no sender, no type name and no fee.
    assert!(
        blocks >= 10 && blocks < found.transactions.len(),
        "{blocks}"
    );
    assert!(matches!(
        found.transactions[0].transaction.metadata,
        TransactionMetadata::Block(_)
    ));
    let rewards = found.transactions[0]
        .transaction
        .operations
        .iter()
        .filter(|operation| String::from(operation.kind.clone()) == "REWARD")
        .count();
    assert_eq!(rewards, 1);
}

#[test]
fn a_donation_recipients_history_and_a_search_by_block_id_are_read() {
    let indexer = live_indexer();
    let by_account = TransactionSearch {
        address: Some(LIVE_RECIPIENT.to_owned()),
        ..TransactionSearch::default()
    };
    let call = indexer
        .search_transactions(&by_account, page(0, 5))
        .unwrap();
    let fixture = "indexer-search-transactions.live-devnet-donation-recipient.answer.json";
    let found: TransactionSearchAnswer = call.decode(&answer(fixture)).unwrap();
    loses_nothing(fixture, &found);
    assert_eq!(found.transactions.len(), 5);
    assert_eq!(found.next_paging(page(0, 5)).unwrap(), Some(page(5, 5)));
    // A block-level transaction is searched by the id of its block.
    let fixture = "indexer-search-transactions.live-devnet-block-id.answer.json";
    let id = value(fixture)["transactions"][0]["transaction"]["transaction_identifier"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let by_id = TransactionSearch {
        transaction: Some(hash(&id)),
        ..TransactionSearch::default()
    };
    let call = indexer.search_transactions(&by_id, page(0, 1)).unwrap();
    let found: TransactionSearchAnswer = call.decode(&answer(fixture)).unwrap();
    assert!(matches!(
        found.transactions[0].transaction.metadata,
        TransactionMetadata::Block(_)
    ));
}

#[test]
fn cleanup_lag_is_distinct_from_an_unavailable_index() {
    for (file, lag) in [
        ("sealed-v1/indexer-status.lag.json", 1),
        ("sealed-v1/indexer-status.sealing.json", 0),
    ] {
        let status = status_of_unpinned(file);
        loses_nothing(file, &status);
        let progress = status.sealing.unwrap();
        assert_eq!(progress.lag, lag);
        assert_eq!(progress.primary_cursor - progress.index_cursor, lag);
        status.reaches(2).unwrap();
    }
    let error = unchecked()
        .status()
        .decode(&Response::new(
            503,
            bytes("sealed-v1/error-indexer-unavailable.json"),
        ))
        .unwrap_err();
    assert!(
        matches!(error, Error::Node(node) if node.code == ErrorCode::Unavailable && node.retriable)
    );
}

#[test]
fn mixed_history_keeps_full_authority_rows_and_omits_ambiguous_sizes() {
    let index = indexer();
    for name in [
        "sealed-v1/options.unconfigured.indexer.json",
        "sealed-v1/options.history.indexer.json",
    ] {
        loses_nothing(name, &index.api().options().decode(&answer(name)).unwrap());
    }
    let search = TransactionSearch {
        min_block: Some(2),
        ..Default::default()
    };
    let page = index.search_transactions(&search, Paging::first()).unwrap();
    let block = index.api().block(
        PartialBlockIdentifier {
            index: Some(2),
            hash: None,
        },
        true,
    );
    let mut results = Vec::new();
    for (page_name, block_name) in [
        (
            "sealed-v1/search.full-negotiated.json",
            "sealed-v1/block.mixed-full.json",
        ),
        ("sealed-v1/search.mixed.json", "sealed-v1/block.mixed.json"),
    ] {
        let found = page.decode(&answer(page_name)).unwrap();
        loses_nothing(page_name, &found);
        let read = block.decode(&answer(block_name)).unwrap();
        loses_nothing(block_name, &read);
        let mut rows = read.block.transactions;
        for row in &mut rows {
            let TransactionMetadata::Transaction(details) = &mut row.metadata else {
                panic!()
            };
            assert_eq!(details.raw.take().is_none(), details.is_sealed());
        }
        assert_eq!(rows.len(), 4);
        assert!(
            found
                .transactions
                .iter()
                .map(|hit| &hit.transaction)
                .eq(rows.iter().rev())
        );
        results.push(rows);
    }
    let mut expected = results.remove(0);
    for (position, row) in expected.iter_mut().enumerate() {
        let TransactionMetadata::Transaction(details) = &mut row.metadata else {
            panic!()
        };
        if position == 2 {
            assert_eq!(details.type_name, "SECOND_KEY_REGISTER");
            continue;
        }
        details.witness_status = Some(iceroot_sdk_api::v2::WitnessStatus::Sealed);
        details.witness = None;
        if position != 0 {
            details.size = None;
        }
    }
    assert_eq!(expected, results[0]);
}

#[test]
fn indexer_history_does_not_inherit_relay_options_and_retries_the_whole_page() {
    let relay = indexer();
    let index = indexer();
    relay
        .api()
        .options()
        .decode(&answer("sealed-v1/options.history.relay.json"))
        .unwrap();
    let search = TransactionSearch {
        min_block: Some(2),
        ..Default::default()
    };
    let make = || index.search_transactions(&search, Paging::first()).unwrap();
    let call = make();
    let legacy = r#"{"network_identifier":{"blockchain":"iceroot","network":"iceroot-devnet"},"min_block":2,"offset":0,"limit":100}"#;
    assert_eq!(call.request().body(), Some(legacy));
    let err = call
        .decode(&Response::new(
            400,
            bytes("sealed-v1/error-search-history-version-required.json"),
        ))
        .unwrap_err();
    let refresh = call.history_retry(&err).unwrap();
    assert_eq!(refresh.options().path(), "/network/options");
    let retry = refresh
        .retry(&answer("sealed-v1/options.history.indexer.json"))
        .unwrap();
    assert_eq!(&retry, make().request());
    assert_eq!(
        body_of(&make(), "/search/transactions")["history_version"],
        1
    );
    assert_eq!(
        call.decode(&answer("sealed-v1/search.mixed.json"))
            .unwrap()
            .transactions
            .len(),
        4
    );
    let err = make()
        .decode(&Response::new(
            400,
            bytes("sealed-v1/error-search-unknown-field.json"),
        ))
        .unwrap_err();
    assert!(call.history_retry(&err).is_none());
    assert_eq!(make().request().body(), Some(legacy));
    assert_eq!(relay.api().history_version(), Some(1));
}

#[test]
fn validator_rounds_keep_within_cutoff_ranking_rank_and_consensus_key_id() {
    let indexer = indexer();
    let id = ValidatorId::Name("exampleval".into());
    let key_id = "3c1f6a0e9b7d4852a1c0e6f3d97b2845e0a6c1d7f39b8e24056ad1c7f3e9b802";
    let call = indexer
        .validator_rounds(&id, None, None, Paging::first())
        .unwrap();

    // By-slot rounds: seated entry with key id, unseated entry without key id, and an incumbent
    // outside the cutoff (`within_cutoff: false`) that still holds a seat key id (`indexer.md` 2.9).
    let mut doc = value("indexer-validator-rounds.answer.json");
    let first = doc["rounds"][0].clone();
    let mut round3 = first.clone();
    round3["round"] = json!(3);
    round3["rank"] = json!(1);
    round3["within_cutoff"] = json!(true);
    round3["seated"] = json!(true);
    round3["ranking_rank"] = json!(1);
    round3["consensus_key_id"] = json!(key_id);

    let mut round2 = first.clone();
    round2["round"] = json!(2);
    round2["rank"] = json!(4);
    round2["within_cutoff"] = json!(false);
    round2["seated"] = json!(false);
    round2["ranking_rank"] = json!(4);
    round2["consensus_key_id"] = json!(key_id);

    let mut round1 = first;
    round1["round"] = json!(1);
    round1["rank"] = json!(5);
    round1["within_cutoff"] = json!(false);
    round1["seated"] = json!(false);
    round1["ranking_rank"] = json!(5);

    doc["rounds"] = json!([round3, round2, round1]);
    doc["total_count"] = json!(3);

    let decoded = call.decode(&Response::new(200, doc.to_string())).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), doc);
    assert_eq!(decoded.rounds[0].within_cutoff, Some(true));
    assert_eq!(decoded.rounds[0].ranking_rank, Some(1));
    assert_eq!(decoded.rounds[0].consensus_key_id, Hash32::from_hex(key_id));
    assert_eq!(decoded.rounds[1].within_cutoff, Some(false));
    assert_eq!(decoded.rounds[1].consensus_key_id, Hash32::from_hex(key_id));
    assert_eq!(decoded.rounds[2].ranking_rank, Some(5));
    assert_eq!(decoded.rounds[2].consensus_key_id, None);

    // `within_cutoff` must agree with `seated`, `ranking_rank` must match `rank`, and
    // `consensus_key_id` only appears on by-slot rounds alongside `ranking_rank`.
    let mismatch_cutoff = plain_value_edit("indexer-validator-rounds.answer.json", |d| {
        d["rounds"][0]["within_cutoff"] = json!(false);
    });
    bad(call.decode(&mismatch_cutoff));

    let mismatch_rank = plain_value_edit("indexer-validator-rounds.answer.json", |d| {
        d["rounds"][0]["ranking_rank"] = json!(2);
    });
    bad(call.decode(&mismatch_rank));

    let key_without_ranking_rank = plain_value_edit("indexer-validator-rounds.answer.json", |d| {
        d["rounds"][0]["consensus_key_id"] = json!(key_id);
    });
    bad(call.decode(&key_without_ranking_rank));
}

#[test]
fn validator_snapshot_keeps_resignation_and_checks_its_rules() {
    let indexer = indexer();
    let call = indexer.validator_snapshot(None, Paging::first());

    let mut with_height = value("indexer-validator-snapshot.answer.json");
    with_height["validators"][0]["status"] = json!("resigned_temporary");
    with_height["validators"][0]["resignation"] = json!({
        "reason": "inactivity",
        "height": 100,
        "last_inactive_round": 25,
        "earliest_revoke_height": 201
    });
    let decoded = call
        .decode(&Response::new(200, with_height.to_string()))
        .unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), with_height);

    let mut with_null = with_height.clone();
    with_null["validators"][0]["resignation"]["earliest_revoke_height"] = Value::Null;
    let decoded_null = call
        .decode(&Response::new(200, with_null.to_string()))
        .unwrap();
    assert_eq!(serde_json::to_value(&decoded_null).unwrap(), with_null);

    // `resignation` on an active validator or with invalid heights/rounds is refused.
    let active_resign = plain_value_edit("indexer-validator-snapshot.answer.json", |d| {
        d["validators"][0]["resignation"] = with_height["validators"][0]["resignation"].clone();
    });
    bad(call.decode(&active_resign));

    let mut bad_earliest = with_height;
    bad_earliest["validators"][0]["resignation"]["earliest_revoke_height"] = json!(100);
    bad(call.decode(&Response::new(200, bad_earliest.to_string())));
}

#[test]
fn indexer_status_keeps_release() {
    let mut doc = value("indexer-status.answer.json");
    doc["release"] = json!("v0.2.0-testnet.1");
    let status = unchecked()
        .status()
        .decode(&Response::new(200, doc.to_string()))
        .unwrap();
    assert_eq!(serde_json::to_value(&status).unwrap(), doc);
    assert_eq!(status.release.as_deref(), Some("v0.2.0-testnet.1"));
}

#[test]
fn search_answers_credit_the_recipient_asked_for() {
    let indexer = indexer();
    let ask = |search: TransactionSearch| {
        indexer
            .search_transactions(&search, page(0, 10))
            .unwrap()
            .decode(&answer("indexer-search-transactions.answer.json"))
    };
    let by = |recipient: &str| TransactionSearch {
        recipient: Some(recipient.to_owned()),
        ..TransactionSearch::default()
    };
    // The found transaction credits ALICE and BOB (upper case is the same address).
    assert!(ask(by(ALICE)).is_ok());
    assert!(ask(by(&BOB.to_uppercase())).is_ok());
    // It does not credit EXAMPLEVAL.
    bad(ask(by(EXAMPLEVAL)));
}

#[test]
fn search_recipient_needs_a_credit_not_a_debit() {
    let indexer = indexer();
    let search = TransactionSearch {
        recipient: Some(BOB.to_owned()),
        ..TransactionSearch::default()
    };
    let call = indexer.search_transactions(&search, page(0, 10)).unwrap();
    bad(call.decode(&plain_value_edit(
        "indexer-search-transactions.answer.json",
        |d| {
            let row = &mut d["transactions"][0]["transaction"]["operations"][1];
            row["amount"]["value"] = json!("-40000000000000000000000000");
        },
    )));
}

#[test]
fn search_with_or_needs_one_condition_to_hold() {
    let indexer = indexer();
    let ask = |search: TransactionSearch| {
        indexer
            .search_transactions(&search, page(0, 10))
            .unwrap()
            .decode(&answer("indexer-search-transactions.answer.json"))
    };
    let or = TransactionSearch {
        operator: Some(Operator::Or),
        ..TransactionSearch::default()
    };
    // Neither the sender nor the memo is the one asked for.
    bad(ask(TransactionSearch {
        sender: Some(BOB.to_owned()),
        memo: Some("hello".to_owned()),
        ..or.clone()
    }));
    // One of the two holds; also a condition of an operation, and the recipient.
    for honest in [
        TransactionSearch {
            sender: Some(BOB.to_owned()),
            account: Some(ALICE.to_owned()),
            ..or.clone()
        },
        TransactionSearch {
            sender: Some(BOB.to_owned()),
            recipient: Some(BOB.to_owned()),
            ..or.clone()
        },
        TransactionSearch {
            memo: Some("hello".to_owned()),
            success: Some(true),
            ..or.clone()
        },
        TransactionSearch {
            success: Some(false),
            operation_type: Some("GENESIS_ISSUE".to_owned()),
            ..or.clone()
        },
        or.clone(),
        TransactionSearch {
            min_block: Some(1),
            ..or.clone()
        },
    ] {
        assert!(ask(honest.clone()).is_ok(), "{honest:?}");
    }
}
