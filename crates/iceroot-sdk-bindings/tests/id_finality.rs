//! The finality surface of the node API client through the bindings' JSON forms: the five
//! `finality*` operations of a relay's session, the members of a network that enforces finality
//! on the answers that carry them, and the capability rule.
//!
//! The answers are the recorded and hand-written ones of the client's fixtures
//! (`iceroot-sdk-api/tests/fixtures/v2`); the ones of a network that does not enforce finality are
//! the recorded answers of the earlier chapters, which have no finality member. Nothing is
//! altered: a request is refused with a plain argument, a relay of another chain is a fixture of
//! its own, and the machine never sleeps.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use iceroot_sdk::Profile;
use iceroot_sdk_bindings::id::api::{PreparedCall, Session, profile_with_finality};
use iceroot_sdk_bindings::id::indexer::IndexerSession;
use iceroot_sdk_bindings::{BindingError, profile};
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const TIP: &str = "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe";
const TX: &str = "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378";
const GENESIS_TX: &str = "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c";

fn fixture(name: &str) -> String {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../iceroot-sdk-api/tests/fixtures/v2");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

fn value(name: &str) -> Value {
    serde_json::from_str(&fixture(name)).unwrap()
}

fn profile(chain: &str) -> Profile {
    profile::from_json(
        &json!({
            "id": "id-devnet",
            "backend": "iceroot",
            "api": { "relays": ["http://127.0.0.1:4003/api"] },
            "chain": serde_json::from_str::<Value>(chain).unwrap(),
            "keyScheme": "slip10-mldsa65",
            "coinType": 1,
        })
        .to_string(),
    )
    .unwrap()
}

fn pinned() -> Profile {
    profile(&format!(
        r#"{{"chainId":"27668","genesisHash":"{GENESIS}"}}"#
    ))
}

fn session() -> Session {
    let mut session = Session::new(&pinned(), "iceroot-devnet").unwrap();
    session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.answer.json").as_bytes(),
        )
        .unwrap();
    session
}

fn indexer() -> IndexerSession {
    let mut indexer = IndexerSession::new(&pinned(), "iceroot-devnet").unwrap();
    indexer
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.answer.json").as_bytes(),
        )
        .unwrap();
    indexer
        .accept_status(200, "", fixture("indexer-status.answer.json").as_bytes())
        .unwrap();
    indexer.accept().unwrap();
    indexer
}

fn request(call: &PreparedCall) -> Value {
    serde_json::from_str(&call.request()).unwrap()
}

fn sent_body(call: &PreparedCall) -> Value {
    serde_json::from_str(request(call)["body"].as_str().unwrap()).unwrap()
}

fn read(call: &PreparedCall, answer: &str) -> Value {
    serde_json::from_str(&call.decode(200, "", fixture(answer).as_bytes()).unwrap()).unwrap()
}

fn fails<T: std::fmt::Debug>(result: Result<T, BindingError>) -> BindingError {
    result.unwrap_err()
}

// ---- the operations ----

#[test]
fn the_finality_routes_are_prepared_with_the_specifications_body_and_answered_as_the_node_writes() {
    let session = session();
    let routes: [(&str, Value, &str, &str, &str); 7] = [
        (
            "finalityStatus",
            json!({}),
            "/finality/status",
            "request-common.json",
            "finality-status.enforced.answer.json",
        ),
        (
            "finalityStall",
            json!({}),
            "/finality/stall",
            "request-common.json",
            "finality-stall.stalled.answer.json",
        ),
        (
            "finalityConfiguration",
            json!({}),
            "/finality/configuration",
            "request-common.json",
            "finality-configuration.answer.json",
        ),
        (
            "finalityValidator",
            json!({ "name": "exampleval" }),
            "/finality/validator",
            "finality-validator.request.json",
            "finality-validator.answer.json",
        ),
        (
            "finalityValidator",
            json!({ "name": "exampleval" }),
            "/finality/validator",
            "finality-validator.request.json",
            "finality-validator.jailed.answer.json",
        ),
        (
            "finalityElection",
            json!({ "page": { "offset": 0, "limit": 2 } }),
            "/finality/election",
            "finality-election.request.json",
            "finality-election.answer.json",
        ),
        (
            "finalityElection",
            json!({ "page": { "offset": 0, "limit": 2 } }),
            "/finality/election",
            "finality-election.request.json",
            "finality-election.page.answer.json",
        ),
    ];
    for (operation, args, target, request_fixture, answer) in routes {
        let call = session.prepare(operation, &args.to_string()).unwrap();
        let sent = request(&call);
        assert_eq!(sent["method"], "POST", "{operation}");
        assert_eq!(sent["path"], target, "{operation}");
        assert_eq!(sent["target"], target, "{operation}");
        assert_eq!(sent_body(&call), value(request_fixture), "{operation}");
        // The answer comes back as the node wrote it, every member in its own name.
        assert_eq!(read(&call, answer), value(answer), "{answer}");
    }
}

#[test]
fn a_network_that_does_not_enforce_finality_answers_with_the_stamp_and_nothing_else() {
    let session = session();
    let cases = [
        (
            "finalityStall",
            json!({}),
            "finality-stall.not-enforced.answer.json",
        ),
        (
            "finalityValidator",
            json!({ "name": "exampleval" }),
            "finality-validator.not-enforced.answer.json",
        ),
        (
            "finalityElection",
            json!({}),
            "finality-election.not-enforced.answer.json",
        ),
        (
            "finalityConfiguration",
            json!({}),
            "finality-configuration.not-enforced.answer.json",
        ),
    ];
    for (operation, args, answer) in cases {
        let call = session.prepare(operation, &args.to_string()).unwrap();
        let read = read(&call, answer);
        assert_eq!(read, value(answer), "{operation}");
        assert!(read.get("enforced") != Some(&json!(true)), "{operation}");
        assert!(read.get("seated").is_none(), "{operation}");
        assert!(read.get("level").is_none(), "{operation}");
        assert!(read.get("threshold").is_none(), "{operation}");
    }
}

#[test]
fn the_members_of_finality_ride_on_the_status_the_block_and_the_transaction_only_where_they_exist()
{
    let session = session();
    let status = session.prepare("networkStatus", "{}").unwrap();
    // A network that enforces finality: the status carries the finalized height.
    let enforced = read(&status, "network-status.enforced.answer.json");
    assert_eq!(enforced["metadata"]["finalized_height"], 1);
    // A network that does not: nothing is supplied.
    let plain = read(&status, "network-status.answer.json");
    assert!(plain["metadata"].get("finalized_height").is_none());

    let block = session
        .prepare("block", r#"{"block":{"index":2}}"#)
        .unwrap();
    let final_block = read(&block, "block-two.enforced-final.answer.json");
    assert_eq!(final_block["block"]["metadata"]["finalized"], true);
    let pending_block = read(&block, "block-two.enforced.answer.json");
    assert_eq!(pending_block["block"]["metadata"]["finalized"], false);
    let plain_block = read(&block, "block-two.answer.json");
    assert!(plain_block["block"]["metadata"].get("finalized").is_none());

    let transaction = session
        .prepare(
            "blockTransaction",
            &json!({ "block": { "index": 2, "hash": TIP }, "transaction": TX }).to_string(),
        )
        .unwrap();
    let final_transaction = read(&transaction, "block-transaction.pending-final.answer.json");
    assert_eq!(
        final_transaction["transaction"]["metadata"]["finalized"],
        true
    );
    let pending = read(&transaction, "block-transaction.pending.answer.json");
    assert_eq!(pending["transaction"]["metadata"]["finalized"], false);
    // The recorded answer of a network that does not enforce finality is that of its genesis transaction.
    let plain = session
        .prepare(
            "blockTransaction",
            &json!({ "block": { "index": 1, "hash": GENESIS }, "transaction": GENESIS_TX })
                .to_string(),
        )
        .unwrap();
    let plain_transaction = read(&plain, "block-transaction.answer.json");
    assert!(
        plain_transaction["transaction"]["metadata"]
            .get("finalized")
            .is_none()
    );
}

#[test]
fn an_answer_that_contradicts_itself_is_refused_and_a_relay_of_another_chain_is_too() {
    let session = session();
    // The status of the finality tally agrees with the tip or it is refused: the lag is the tip
    // less the finalized height.
    let status = session.prepare("finalityStatus", "{}").unwrap();
    let mut answer = value("finality-status.enforced.answer.json");
    answer["window_lag"] = json!(5);
    let error = fails(status.decode(200, "", answer.to_string().as_bytes()));
    assert_eq!(error.code(), "BadResponse");
    // A relay of another chain is refused by its stamp.
    let error = fails(status.decode(
        200,
        "",
        fixture("finality-status.other-genesis.answer.json").as_bytes(),
    ));
    assert_eq!(error.code(), "WrongChain");
}

#[test]
fn the_arguments_of_the_finality_routes_are_checked_when_a_call_is_prepared() {
    let session = session();
    let refuses = |operation: &str, args: Value| {
        let error = fails(session.prepare(operation, &args.to_string()));
        assert!(
            matches!(error.code(), "InvalidArgument" | "InvalidRequest"),
            "{operation} {args}: {error}"
        );
    };
    // A member the route does not read.
    refuses("finalityStatus", json!({ "page": {} }));
    refuses("finalityStall", json!({ "name": "x" }));
    refuses("finalityConfiguration", json!({ "block": {} }));
    refuses("finalityElection", json!({ "name": "x" }));
    refuses("finalityValidator", json!({ "name": "x", "page": {} }));
    // A validator is named by exactly one of name and address.
    refuses("finalityValidator", json!({}));
    refuses(
        "finalityValidator",
        json!({ "name": "exampleval", "address": "tice1x" }),
    );
    // The election's paging keeps the node's limits.
    refuses(
        "finalityElection",
        json!({ "page": { "offset": 0, "limit": 0 } }),
    );
    refuses(
        "finalityElection",
        json!({ "page": { "offset": 0, "limit": 101 } }),
    );
    refuses(
        "finalityElection",
        json!({ "page": { "offset": 1_000_001, "limit": 10 } }),
    );
}

#[test]
fn an_unchecked_session_and_an_indexer_are_never_sent_a_finality_route() {
    let unchecked = Session::new(&pinned(), "iceroot-devnet").unwrap();
    let indexer = indexer();
    let operations = [
        "finalityStatus",
        "finalityStall",
        "finalityValidator",
        "finalityElection",
        "finalityConfiguration",
    ];
    for operation in operations {
        let error = fails(unchecked.prepare(operation, "{}"));
        assert_eq!(error.code(), "RelayNotChecked", "{operation}");
        // The indexer answers these not_supported: the session refuses them at the call.
        let error = fails(indexer.prepare(operation, "{}"));
        assert_eq!(error.code(), "InvalidArgument", "{operation}");
        assert!(error.message().contains("relay"), "{operation}");
    }
}

// ---- the capability ----

#[test]
fn the_finality_capability_follows_the_configuration_the_relay_gave_and_nothing_else() {
    let profile = pinned();
    assert!(!profile::has(&profile, "finality"));
    let enforced =
        profile_with_finality(&profile, &fixture("finality-configuration.answer.json")).unwrap();
    assert!(profile::has(&enforced, "finality"));
    assert!(profile::capabilities(&enforced).contains(&"finality".to_owned()));
    // Switched off again by a later answer that says the network does not enforce.
    let off = profile_with_finality(
        &enforced,
        &fixture("finality-configuration.not-enforced.answer.json"),
    )
    .unwrap();
    assert!(!profile::has(&off, "finality"));
    // The other capabilities are untouched either way.
    let others = |p: &Profile| {
        profile::capabilities(p)
            .into_iter()
            .filter(|name| name != "finality")
            .collect::<Vec<_>>()
    };
    assert_eq!(others(&enforced), others(&profile));
    assert_eq!(others(&off), others(&profile));
    // A network that does not enforce never gains it.
    let plain = profile_with_finality(
        &profile,
        &fixture("finality-configuration.not-enforced.answer.json"),
    )
    .unwrap();
    assert!(!profile::has(&plain, "finality"));
    // What is not an answer of the route is not read.
    for text in [
        "{}",
        "[]",
        "not json",
        &fixture("finality-status.enforced.answer.json"),
    ] {
        let error = fails(profile_with_finality(&profile, text));
        assert_eq!(error.code(), "InvalidArgument", "{text}");
    }
}
