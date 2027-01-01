//! The indexer client through the bindings' JSON surface, against the recorded fixtures of the
//! indexer client: an indexer is held to the chain by its status and configuration before any
//! route can be prepared, every request is the `POST` of the specification's body, every answer
//! comes back as the node's JSON, and the errors keep their codes.
//!
//! The fixtures are the ones of the Rust client (`iceroot-sdk-api/tests/fixtures/v2`). The ones
//! named `...hand_written_from_the_spec` in that crate's tests are hand written from the
//! specification's field tables; the sharing and declarations answers are the specification's
//! corrected examples, byte for byte. No input is altered: a refusal is shown with another
//! recorded fixture (an indexer of another chain) or with a plain argument.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use iceroot_sdk::Profile;
use iceroot_sdk_bindings::BindingError;
use iceroot_sdk_bindings::id::api::PreparedCall;
use iceroot_sdk_bindings::id::indexer::{IndexerSession, next_page};
use iceroot_sdk_bindings::profile;
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const ALICE: &str = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
const EXAMPLEVAL: &str = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";
const VOTER: &str = "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj";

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

fn new_session() -> IndexerSession {
    IndexerSession::new(&pinned(), "iceroot-devnet").unwrap()
}

fn read(session: &mut IndexerSession, configuration: &str, status: &str) {
    session
        .accept_configuration(200, "", fixture(configuration).as_bytes())
        .unwrap();
    session
        .accept_status(200, "", fixture(status).as_bytes())
        .unwrap();
}

/// A session whose configuration and status were read and accepted.
fn checked() -> IndexerSession {
    let mut session = new_session();
    read(
        &mut session,
        "network-configuration.answer.json",
        "indexer-status.answer.json",
    );
    session.accept().unwrap();
    assert!(session.is_checked());
    session
}

fn request(call: &PreparedCall) -> Value {
    serde_json::from_str(&call.request()).unwrap()
}

fn body(call: &PreparedCall) -> Value {
    let request = request(call);
    serde_json::from_str(request["body"].as_str().unwrap()).unwrap()
}

fn code(error: &BindingError) -> &'static str {
    error.code()
}

fn net() -> Value {
    json!({ "blockchain": "iceroot", "network": "iceroot-devnet" })
}

fn fails<T: std::fmt::Debug>(result: Result<T, BindingError>) -> BindingError {
    result.unwrap_err()
}

// ---- holding the indexer to the chain ----

#[test]
fn an_unchecked_indexer_can_only_be_asked_for_its_configuration_and_status() {
    let session = new_session();
    assert!(!session.is_checked());
    assert_eq!(session.pin(), None);
    let configuration = request(&session.configuration());
    assert_eq!(configuration["method"], "POST");
    assert_eq!(configuration["target"], "/network/configuration");
    let status = request(&session.status());
    assert_eq!(status["method"], "POST");
    assert_eq!(status["target"], "/indexer/status");
    assert_eq!(
        body(&session.status()),
        json!({ "network_identifier": net() })
    );
    for operation in [
        "searchTransactions",
        "validatorSnapshot",
        "block",
        "mempool",
    ] {
        let error = fails(session.prepare(operation, "{}"));
        assert_eq!(code(&error), "RelayNotChecked", "{operation}");
    }
    assert_eq!(code(&fails(session.event_stream(""))), "RelayNotChecked");
    assert_eq!(code(&fails(session.reaches("1"))), "RelayNotChecked");
    assert_eq!(code(&fails(session.lag())), "RelayNotChecked");
}

#[test]
fn the_indexer_is_accepted_when_both_answers_are_read_and_agree() {
    let mut session = new_session();
    // Nothing read: not accepted.
    assert_eq!(code(&fails(session.accept())), "RelayNotChecked");
    let configuration = session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.answer.json").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&configuration).unwrap(),
        value("network-configuration.answer.json")
    );
    // One answer of two: not accepted.
    assert_eq!(code(&fails(session.accept())), "RelayNotChecked");
    let status = session
        .accept_status(200, "", fixture("indexer-status.answer.json").as_bytes())
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&status).unwrap(),
        value("indexer-status.answer.json")
    );
    assert!(!session.is_checked());
    let pin: Value = serde_json::from_str(&session.accept().unwrap()).unwrap();
    assert_eq!(
        pin,
        json!({
            "chainId": "27668", "genesisHash": GENESIS,
            "network": "iceroot-devnet", "hrp": "tice"
        })
    );
    assert!(session.is_checked());
    assert_eq!(
        serde_json::from_str::<Value>(&session.pin().unwrap()).unwrap(),
        pin
    );
    // Accepting again is the same pin.
    assert_eq!(
        serde_json::from_str::<Value>(&session.accept().unwrap()).unwrap(),
        pin
    );
}

#[test]
fn every_indexer_configuration_must_use_the_profile_prefix() {
    let mut other = value("network-configuration.answer.json");
    other["hrp"] = json!("ice");
    for mut session in [new_session(), checked()] {
        let error = fails(session.accept_configuration(200, "", other.to_string().as_bytes()));
        assert_eq!(error.code(), "WrongChain");
        assert_eq!(error.details()["problem"], "address-prefix");
    }
}

#[test]
fn every_indexer_configuration_must_use_the_expected_token() {
    for (field, wrong) in [("symbol", json!("COIN")), ("decimals", json!(8))] {
        let mut other = value("network-configuration.answer.json");
        other["token"][field] = wrong;
        for mut session in [new_session(), checked()] {
            let error = fails(session.accept_configuration(200, "", other.to_string().as_bytes()));
            assert_eq!(error.code(), "WrongToken", "{field}");
        }
    }
}

#[test]
fn an_indexer_of_another_chain_is_refused_before_any_fact_of_it_is_used() {
    for (fixture_name, problem) in [
        ("indexer-status.other-chain-id.answer.json", "chain-id"),
        ("indexer-status.other-genesis.answer.json", "genesis-hash"),
    ] {
        let mut session = new_session();
        let error = fails(session.accept_status(200, "", fixture(fixture_name).as_bytes()));
        assert_eq!(code(&error), "WrongChain", "{fixture_name}");
        assert_eq!(error.details()["problem"], problem);
        // The answer was not kept and nothing else is available.
        assert_eq!(code(&fails(session.accept())), "RelayNotChecked");
        assert_eq!(
            code(&fails(session.prepare("searchBlocks", "{}"))),
            "RelayNotChecked"
        );
    }
    for (fixture_name, problem) in [
        (
            "network-configuration.other-chain-id.answer.json",
            "chain-id",
        ),
        (
            "network-configuration.other-genesis.answer.json",
            "genesis-hash",
        ),
    ] {
        let mut session = new_session();
        let error = fails(session.accept_configuration(200, "", fixture(fixture_name).as_bytes()));
        assert_eq!(code(&error), "WrongChain", "{fixture_name}");
        assert_eq!(error.details()["problem"], problem);
        assert!(!session.is_checked());
    }
    // A checked indexer that later answers as another chain is refused too, and its held
    // answers stay what they were.
    let mut session = checked();
    let error = fails(session.accept_status(
        200,
        "",
        fixture("indexer-status.other-genesis.answer.json").as_bytes(),
    ));
    assert_eq!(code(&error), "WrongChain");
    assert!(session.reaches("2").is_ok());
}

#[test]
fn the_ceremony_the_relay_and_the_status_name_must_be_one_and_the_state_must_be_usable() {
    let mut session = new_session();
    read(
        &mut session,
        "network-configuration.answer.json",
        "indexer-status.other-ceremony.answer.json",
    );
    let error = fails(session.accept());
    assert_eq!(code(&error), "WrongChain");
    assert_eq!(error.details()["problem"], "ceremony-id");
    assert!(error.details()["expected"].is_string() && error.details()["actual"].is_string());
    assert!(!session.is_checked());

    for (fixture_name, problem) in [
        (
            "indexer-status.chain-mismatch.answer.json",
            "relay-of-other-chain",
        ),
        ("indexer-status.halted.answer.json", "halted"),
    ] {
        let mut session = new_session();
        read(
            &mut session,
            "network-configuration.answer.json",
            fixture_name,
        );
        let error = fails(session.accept());
        assert_eq!(code(&error), "Indexer", "{fixture_name}");
        assert_eq!(error.details()["problem"], problem);
        assert!(!session.is_checked());
    }
    // A catching-up indexer is usable.
    let mut session = new_session();
    read(
        &mut session,
        "network-configuration.answer.json",
        "indexer-status.catching-up.answer.json",
    );
    session.accept().unwrap();
}

#[test]
fn whether_the_indexer_has_reached_a_height_is_read_from_its_latest_status() {
    let mut session = checked();
    // Following with block 2 indexed and its relay at 2.
    session.reaches("1").unwrap();
    session.reaches("2").unwrap();
    assert_eq!(session.lag().unwrap(), Some("0".to_owned()));
    let error = fails(session.reaches("3"));
    assert_eq!(code(&error), "Indexer");
    assert_eq!(
        error.details(),
        &json!({ "problem": "behind", "needed": "3", "indexed": "2" })
    );
    // The status read again: a catching-up indexer that is at block 1.
    session
        .accept_status(
            200,
            "",
            fixture("indexer-status.catching-up.answer.json").as_bytes(),
        )
        .unwrap();
    session.reaches("1").unwrap();
    assert_eq!(code(&fails(session.reaches("2"))), "Indexer");
    assert_eq!(session.lag().unwrap(), Some("4".to_owned()));
    assert_eq!(code(&fails(session.reaches("-1"))), "InvalidArgument");
    assert_eq!(code(&fails(session.reaches("01"))), "InvalidArgument");
    // A status read again holds the ceremony the indexer was accepted with.
    let error = fails(session.accept_status(
        200,
        "",
        fixture("indexer-status.other-ceremony.answer.json").as_bytes(),
    ));
    assert_eq!(code(&error), "WrongChain");
    assert_eq!(error.details()["problem"], "ceremony-id");
}

// ---- the routes ----

/// One route: the operation, its arguments, the target, the body the specification's request
/// holds, and the recorded answer.
struct Route {
    operation: &'static str,
    args: Value,
    target: &'static str,
    body: Value,
    answer: &'static str,
}

fn routes() -> Vec<Route> {
    vec![
        Route {
            operation: "searchTransactions",
            args: json!({
                "account": ALICE, "type": "GENESIS_ISSUE", "page": { "offset": 0, "limit": 10 }
            }),
            target: "/search/transactions",
            body: {
                let mut example = value("indexer-search-transactions.example.request.json");
                example["offset"] = json!(0);
                example
            },
            answer: "indexer-search-transactions.answer.json",
        },
        Route {
            operation: "eventsBlocks",
            args: json!({}),
            target: "/events/blocks",
            body: json!({ "network_identifier": net() }),
            answer: "indexer-events-blocks.answer.json",
        },
        Route {
            operation: "searchBlocks",
            args: json!({
                "validator": { "address": EXAMPLEVAL }, "minBlock": 1, "maxBlock": 2,
                "minTimeMs": 1_767_225_600_000_u64, "maxTimeMs": "1767225608000",
                "page": { "offset": 0, "limit": 10 }
            }),
            target: "/search/blocks",
            body: json!({
                "network_identifier": net(),
                "validator_identifier": { "address": EXAMPLEVAL },
                "min_block": 1, "max_block": 2, "min_time_ms": 1_767_225_600_000_u64,
                "max_time_ms": 1_767_225_608_000_u64, "offset": 0, "limit": 10
            }),
            answer: "indexer-search-blocks.answer.json",
        },
        Route {
            operation: "searchMissedSlots",
            args: json!({ "validator": { "name": "exampleval" }, "minBlock": 2 }),
            target: "/search/missed-slots",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
                "min_block": 2, "offset": 0, "limit": 100
            }),
            answer: "indexer-search-missed-slots.answer.json",
        },
        Route {
            operation: "searchVotes",
            args: json!({
                "voter": VOTER, "validator": { "name": "exampleval" }, "minBlock": 5000,
                "page": { "offset": 0, "limit": 20 }
            }),
            target: "/search/votes",
            body: json!({
                "network_identifier": net(), "voter": VOTER,
                "validator_identifier": { "name": "exampleval" },
                "min_block": 5000, "offset": 0, "limit": 20
            }),
            answer: "indexer-search-votes.answer.json",
        },
        Route {
            operation: "accountReceived",
            args: json!({ "address": ALICE, "page": { "offset": 0, "limit": 10 } }),
            target: "/account/received",
            body: json!({
                "network_identifier": net(), "account_identifier": { "address": ALICE },
                "offset": 0, "limit": 10
            }),
            answer: "indexer-account-received.answer.json",
        },
        Route {
            operation: "accountKeys",
            args: json!({ "address": ALICE }),
            target: "/account/keys",
            body: json!({ "network_identifier": net(), "account_identifier": { "address": ALICE } }),
            answer: "indexer-account-keys.answer.json",
        },
        Route {
            operation: "validatorRounds",
            args: json!({
                "validator": { "name": "exampleval" }, "minRound": 1, "maxRound": 2,
                "page": { "offset": 0, "limit": 10 }
            }),
            target: "/validator/rounds",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
                "min_round": 1, "max_round": 2, "offset": 0, "limit": 10
            }),
            answer: "indexer-validator-rounds.answer.json",
        },
        Route {
            operation: "validatorTerms",
            args: json!({ "validator": { "name": "exampleval" } }),
            target: "/validator/terms",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
                "offset": 0, "limit": 100
            }),
            answer: "indexer-validator-terms.answer.json",
        },
        // The specification's example request and its corrected example answer: the voter line
        // the request asks for is printed.
        Route {
            operation: "validatorSharing",
            args: json!({
                "validator": { "name": "exampleval" }, "voter": VOTER, "windowDays": 30,
                "page": { "offset": 0, "limit": 10 }
            }),
            target: "/validator/sharing",
            body: {
                let mut example = value("indexer-validator-sharing.example.request.json");
                example["offset"] = json!(0);
                example
            },
            answer: "indexer-validator-sharing.answer.json",
        },
        // The corrected example: stamped at the block that carries the memo, with the current
        // declaration listed again as the newest entry.
        Route {
            operation: "validatorDeclarations",
            args: json!({ "validator": { "name": "exampleval" } }),
            target: "/validator/declarations",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
                "offset": 0, "limit": 100
            }),
            answer: "indexer-validator-declarations.answer.json",
        },
        Route {
            operation: "validatorFunding",
            args: json!({ "validator": { "name": "exampleval" } }),
            target: "/validator/funding",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" }
            }),
            answer: "indexer-validator-funding.answer.json",
        },
        Route {
            operation: "validatorReliability",
            args: json!({ "validator": { "name": "exampleval" }, "block": {} }),
            target: "/validator/reliability",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
                "block_identifier": {}
            }),
            answer: "indexer-validator-reliability.answer.json",
        },
        Route {
            operation: "validatorPenalties",
            args: json!({ "validator": { "name": "exampleval" } }),
            target: "/validator/penalties",
            body: json!({
                "network_identifier": net(), "validator_identifier": { "name": "exampleval" },
                "offset": 0, "limit": 100
            }),
            answer: "indexer-validator-penalties.answer.json",
        },
        Route {
            operation: "validatorSnapshot",
            args: json!({ "page": { "offset": 0, "limit": 100 } }),
            target: "/validator/snapshot",
            body: json!({ "network_identifier": net(), "offset": 0, "limit": 100 }),
            answer: "indexer-validator-snapshot.answer.json",
        },
    ]
}

#[test]
fn every_route_sends_the_specifications_request_and_reads_its_answer_back_unchanged() {
    let session = checked();
    for route in routes() {
        let call = session
            .prepare(route.operation, &route.args.to_string())
            .unwrap_or_else(|error| panic!("{}: {error}", route.operation));
        let sent = request(&call);
        assert_eq!(sent["method"], "POST", "{}", route.operation);
        assert_eq!(sent["target"], route.target, "{}", route.operation);
        assert_eq!(body(&call), route.body, "{}", route.operation);
        assert_eq!(
            sent["headers"],
            json!([
                ["Accept", "application/json"],
                ["Content-Type", "application/json"]
            ]),
            "{}",
            route.operation
        );
        let answer = call
            .decode(200, "", fixture(route.answer).as_bytes())
            .unwrap_or_else(|error| panic!("{}: {error}", route.operation));
        assert_eq!(
            serde_json::from_str::<Value>(&answer).unwrap(),
            value(route.answer),
            "{}",
            route.operation
        );
    }
}

#[test]
fn validator_penalties_route_pages_and_reports_errors() {
    let session = checked();
    let call = session
        .prepare(
            "validatorPenalties",
            &json!({
                "validator": { "address": EXAMPLEVAL },
                "block": { "index": 238_126, "hash": "11".repeat(32) },
                "page": { "offset": 0, "limit": 1 }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(
        body(&call),
        json!({
            "network_identifier": net(),
            "validator_identifier": { "address": EXAMPLEVAL },
            "block_identifier": { "index": 238_126, "hash": "11".repeat(32) },
            "offset": 0,
            "limit": 1
        })
    );
    let page_one = call
        .decode(
            200,
            "",
            fixture("indexer-validator-penalties.page.answer.json").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(
            &next_page(&page_one, r#"{"offset":0,"limit":1}"#)
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        json!({ "offset": 1, "limit": 1 })
    );

    let full = session
        .prepare(
            "validatorPenalties",
            &json!({ "validator": { "name": "exampleval" } }).to_string(),
        )
        .unwrap();
    let empty = full
        .decode(
            200,
            "",
            fixture("indexer-validator-penalties.empty.answer.json").as_bytes(),
        )
        .unwrap();
    assert_eq!(next_page(&empty, "").unwrap(), None);

    let missing = fails(full.decode(
        404,
        "",
        fixture("indexer-error-validator-not-found.answer.json").as_bytes(),
    ));
    assert_eq!(code(&missing), "Node");
    assert_eq!(missing.details()["code"], 2002);
    assert_eq!(missing.details()["retriable"], false);

    let behind = fails(full.decode(
        503,
        "",
        fixture("indexer-error-indexer-behind.answer.json").as_bytes(),
    ));
    assert_eq!(code(&behind), "Node");
    assert_eq!(behind.details()["code"], 4001);
    assert_eq!(behind.details()["retriable"], true);

    assert_eq!(
        code(&fails(session.prepare(
            "validatorPenalties",
            r#"{"validator":{"name":"exampleval"},"extra":1}"#
        ))),
        "InvalidArgument"
    );
}

#[test]
fn the_corrected_sharing_example_reads_as_one_consistent_answer_with_the_voter_line() {
    let session = checked();
    let args = routes()
        .into_iter()
        .find(|route| route.operation == "validatorSharing")
        .unwrap()
        .args;
    let with_voter = session
        .prepare("validatorSharing", &args.to_string())
        .unwrap();
    let answer: Value = serde_json::from_str(
        &with_voter
            .decode(
                200,
                "",
                fixture("indexer-validator-sharing.answer.json").as_bytes(),
            )
            .unwrap(),
    )
    .unwrap();
    let line = json!({
        "expected": "119700000000000000", "credited": "100000000000000000",
        "shortfall": "19700000000000000"
    });
    assert_eq!(answer["intervals"][0]["voter"], line);
    assert_eq!(answer["summary"]["voter"], line);
    assert_eq!(answer["summary"]["ratio_ppm"], 318_984);
    // The same request without a voter asks for no voter line: the answer to it is another one.
    let without = session
        .prepare(
            "validatorSharing",
            &json!({ "validator": { "name": "exampleval" }, "windowDays": 30,
                "page": { "offset": 0, "limit": 10 } })
            .to_string(),
        )
        .unwrap();
    assert!(body(&without).get("voter").is_none());
    assert_eq!(
        code(&fails(without.decode(
            200,
            "",
            fixture("indexer-validator-sharing.answer.json").as_bytes()
        ))),
        "BadResponse"
    );
}

#[test]
fn the_corrected_declarations_example_is_stamped_at_its_block_and_lists_the_current_entry() {
    let session = checked();
    let call = session
        .prepare(
            "validatorDeclarations",
            r#"{"validator":{"name":"exampleval"}}"#,
        )
        .unwrap();
    let answer: Value = serde_json::from_str(
        &call
            .decode(
                200,
                "",
                fixture("indexer-validator-declarations.answer.json").as_bytes(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer["block_identifier"]["index"], 100);
    assert_eq!(answer["total_count"], 1);
    assert_eq!(answer["declarations"].as_array().unwrap().len(), 1);
    assert_eq!(answer["declarations"][0], answer["current"]);
    assert_eq!(answer["current"]["complete"], true);
}

#[test]
fn the_routes_the_indexer_shares_with_the_relay_are_built_by_the_nodes_code() {
    let session = checked();
    let block = session
        .prepare("block", r#"{"block":{"index":2}}"#)
        .unwrap();
    let sent = request(&block);
    assert_eq!(sent["method"], "POST");
    assert_eq!(sent["target"], "/block");
    let status = session.prepare("networkStatus", "{}").unwrap();
    assert_eq!(request(&status)["target"], "/network/status");
    let balance = session
        .prepare("accountBalance", &json!({ "address": ALICE }).to_string())
        .unwrap();
    assert_eq!(request(&balance)["target"], "/account/balance");
    // The indexer's own network status adds the lag it keeps.
    let lagged = status
        .decode(
            200,
            "",
            fixture("indexer-network-status.answer.json").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&lagged).unwrap(),
        value("indexer-network-status.answer.json")
    );
    // The configuration is read with its own two calls, which hold it to the ceremony; the
    // generic operation is not offered.
    assert!(
        session
            .configuration()
            .request()
            .contains("/network/configuration")
    );
    let error = fails(session.prepare("networkConfiguration", "{}"));
    assert_eq!(code(&error), "InvalidArgument");
    assert!(error.message().contains("accept_configuration"));
}

#[test]
fn the_pool_and_live_state_operations_are_refused_at_the_call_because_the_relay_serves_them() {
    let session = checked();
    for operation in [
        "mempool",
        "mempoolTransaction",
        "accountDetails",
        "submit",
        "validatorList",
        "validator",
        "validatorVoters",
        "roundValidators",
        "name",
        // The signed indexer routes both asset reads to the relay (not_supported, served_by relay).
        "assetList",
        "asset",
    ] {
        let error = fails(session.prepare(operation, "{}"));
        assert_eq!(code(&error), "InvalidArgument", "{operation}");
        assert!(error.message().contains("relay"), "{operation}");
    }
    let error = fails(session.prepare("searchEverything", "{}"));
    assert_eq!(code(&error), "InvalidArgument");
}

#[test]
fn arguments_are_strict_and_the_indexers_own_limits_are_kept() {
    let session = checked();
    let refuses = |operation: &str, args: Value| {
        let error = fails(session.prepare(operation, &args.to_string()));
        assert!(
            matches!(code(&error), "InvalidArgument" | "InvalidRequest"),
            "{operation} {args}: {error}"
        );
    };
    // A member the route does not read.
    refuses("searchBlocks", json!({ "minBlok": 1 }));
    refuses(
        "validatorFunding",
        json!({ "validator": { "name": "x" }, "page": {} }),
    );
    // A validator is one of name and address, and some routes need it.
    refuses("validatorFunding", json!({}));
    refuses(
        "validatorFunding",
        json!({ "validator": { "name": "exampleval", "address": EXAMPLEVAL } }),
    );
    refuses("validatorFunding", json!({ "validator": {} }));
    refuses(
        "validatorFunding",
        json!({ "validator": { "nam": "exampleval" } }),
    );
    // The values of the routes.
    refuses("searchTransactions", json!({ "operator": "xor" }));
    refuses("searchTransactions", json!({ "status": "FAILED" }));
    refuses("searchTransactions", json!({ "type": "transfer" }));
    refuses("searchTransactions", json!({ "success": "yes" }));
    refuses("searchTransactions", json!({ "currency": "XYZ" }));
    refuses("searchTransactions", json!({ "transaction": "abc" }));
    refuses(
        "searchTransactions",
        json!({ "page": { "offset": 0, "limit": 101 } }),
    );
    refuses(
        "searchTransactions",
        json!({ "page": { "offset": 1_000_001, "limit": 10 } }),
    );
    refuses("eventsBlocks", json!({ "limit": 101 }));
    refuses("eventsBlocks", json!({ "limit": 0 }));
    refuses(
        "accountReceived",
        json!({ "address": ALICE, "kinds": ["bounty"] }),
    );
    refuses(
        "accountReceived",
        json!({ "address": ALICE, "kinds": "issue" }),
    );
    refuses("accountReceived", json!({}));
    refuses("accountReceived", json!({ "address": "not-an-address" }));
    refuses(
        "accountKeys",
        json!({ "address": ALICE, "includeKeys": "yes" }),
    );
    refuses(
        "validatorSharing",
        json!({ "validator": { "name": "x" }, "windowDays": 14 }),
    );
    refuses(
        "validatorReliability",
        json!({ "validator": { "name": "x" }, "windows": [30, 30] }),
    );
    refuses(
        "validatorReliability",
        json!({ "validator": { "name": "x" }, "windows": [7] }),
    );
    refuses("validatorSnapshot", json!({ "block": { "index": -1 } }));
    // Arguments that must be JSON.
    assert_eq!(
        code(&fails(session.prepare("searchBlocks", "[]"))),
        "InvalidArgument"
    );
    assert_eq!(
        code(&fails(session.prepare("searchBlocks", "not json"))),
        "InvalidArgument"
    );
    // What is accepted: heights as numbers or decimal strings, ROOT by name or 64 zeros.
    session
        .prepare(
            "searchTransactions",
            &json!({ "minBlock": "5", "maxBlock": 9, "currency": "ROOT" }).to_string(),
        )
        .unwrap();
    session
        .prepare(
            "searchTransactions",
            &json!({ "currency": "0".repeat(64), "operator": "or" }).to_string(),
        )
        .unwrap();
    session.prepare("searchBlocks", "{}").unwrap();
    session
        .prepare(
            "accountReceived",
            &json!({ "address": ALICE, "kinds": ["issue", "transfer", "donation", "reward"] })
                .to_string(),
        )
        .unwrap();
    let asset_kinds = session
        .prepare(
            "accountReceived",
            &json!({
                "address": ALICE,
                "kinds": [
                    "asset_create",
                    "time_lock_claim",
                    "htlc_claim",
                    "htlc_refund",
                    "swap"
                ]
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(
        body(&asset_kinds)["kinds"],
        json!([
            "asset_create",
            "time_lock_claim",
            "htlc_claim",
            "htlc_refund",
            "swap"
        ])
    );
}

#[test]
fn a_search_sends_every_condition_it_is_given() {
    let session = checked();
    let call = session
        .prepare(
            "searchTransactions",
            &json!({
                "operator": "or", "minBlock": 1, "maxBlock": 2, "transaction": "11".repeat(32),
                "account": ALICE, "address": ALICE, "currency": "ROOT", "status": "SUCCESS",
                "type": "TRANSFER", "success": true, "sender": ALICE, "recipient": ALICE,
                "memo": "hello", "page": { "offset": 5, "limit": 50 }
            })
            .to_string(),
        )
        .unwrap();
    let sent = body(&call);
    assert_eq!(sent["operator"], "or");
    assert_eq!(
        sent["transaction_identifier"],
        json!({ "hash": "11".repeat(32) })
    );
    assert_eq!(sent["account_identifier"], json!({ "address": ALICE }));
    assert_eq!(sent["status"], "SUCCESS");
    assert_eq!(sent["type"], "TRANSFER");
    assert_eq!(sent["success"], true);
    assert_eq!(sent["recipient"], ALICE);
    assert_eq!(sent["memo"], "hello");
    assert_eq!(
        (sent["offset"].clone(), sent["limit"].clone()),
        (json!(5), json!(50))
    );
    assert_eq!(sent["currency"]["symbol"], "ROOT");
}

// ---- errors of the node ----

#[test]
fn an_indexer_that_is_behind_answers_a_retriable_node_error_and_a_rate_limit_keeps_its_wait() {
    let session = checked();
    let call = session
        .prepare("validatorFunding", r#"{"validator":{"name":"exampleval"}}"#)
        .unwrap();
    let behind = fails(call.decode(
        503,
        "",
        fixture("indexer-error-indexer-behind.answer.json").as_bytes(),
    ));
    assert_eq!(code(&behind), "Node");
    assert_eq!(behind.details()["code"], 4001);
    assert_eq!(behind.details()["retriable"], true);
    assert_eq!(behind.details()["status"], 503);
    let missing = fails(call.decode(
        404,
        "",
        fixture("indexer-error-validator-not-found.answer.json").as_bytes(),
    ));
    assert_eq!(code(&missing), "Node");
    assert_eq!(missing.details()["code"], 2002);
    assert_eq!(missing.details()["retriable"], false);
    let limited = fails(call.decode(429, r#"[["Retry-After","7"]]"#, b""));
    assert_eq!(code(&limited), "RateLimited");
    assert_eq!(limited.details()["retryAfterSeconds"], 7);
    // The answer of a route the indexer does not serve names the relay.
    let pool = fails(call.decode(
        501,
        "",
        fixture("indexer-error-not-supported.answer.json").as_bytes(),
    ));
    assert_eq!(code(&pool), "Node");
    assert_eq!(pool.details()["servedBy"], "relay");
}

#[test]
fn an_answer_that_contradicts_what_was_asked_is_a_bad_response() {
    let session = checked();
    // The sharing example answers a request that named a voter; a funding request is not
    // answered by it.
    let funding = session
        .prepare("validatorFunding", r#"{"validator":{"name":"exampleval"}}"#)
        .unwrap();
    let error = fails(funding.decode(
        200,
        "",
        fixture("indexer-validator-sharing.answer.json").as_bytes(),
    ));
    assert_eq!(code(&error), "BadResponse");
    // A vote that does not name the validator asked for.
    let votes = session
        .prepare("searchVotes", r#"{"validator":{"name":"thirdval"}}"#)
        .unwrap();
    let error = fails(votes.decode(
        200,
        "",
        fixture("indexer-search-votes.answer.json").as_bytes(),
    ));
    assert_eq!(code(&error), "BadResponse");
    // An answer of another chain at the first block is the chain error, not a bad response.
    let received = session
        .prepare("accountReceived", &json!({ "address": ALICE }).to_string())
        .unwrap();
    let error = fails(received.decode(
        200,
        "",
        fixture("indexer-account-received.other-genesis.answer.json").as_bytes(),
    ));
    assert_eq!(code(&error), "WrongChain");
}

// ---- paging ----

#[test]
fn the_next_page_follows_next_offset_and_ends_with_it() {
    let first = json!({ "next_offset": 1, "total_count": 2 }).to_string();
    let asked = json!({ "offset": 0, "limit": 1 }).to_string();
    let next: Value = serde_json::from_str(&next_page(&first, &asked).unwrap().unwrap()).unwrap();
    assert_eq!(next, json!({ "offset": 1, "limit": 1 }));
    let last = json!({ "total_count": 2 }).to_string();
    assert_eq!(next_page(&last, &asked).unwrap(), None);
    // A call without `page` asked for the first page of 100.
    let more = json!({ "next_offset": 100, "total_count": 250 }).to_string();
    let next: Value = serde_json::from_str(&next_page(&more, "").unwrap().unwrap()).unwrap();
    assert_eq!(next, json!({ "offset": 100, "limit": 100 }));
    // A listing the node's paging does not reach is an error, not the end.
    let far = json!({ "next_offset": 1_000_001, "total_count": 2_000_000 }).to_string();
    assert_eq!(code(&fails(next_page(&far, &asked))), "InvalidRequest");
    // What is not a page asked for (a page the node would refuse is `InvalidRequest`, as for
    // `page`), or not a paged answer, is not read as the end of a list.
    assert_eq!(code(&fails(next_page("[", &asked))), "InvalidArgument");
    assert_eq!(
        code(&fails(next_page(&first, r#"{"offset":0,"limit":500}"#))),
        "InvalidRequest"
    );
    assert_eq!(
        code(&fails(next_page(&first, r#"{"offset":0,"limit":0}"#))),
        "InvalidRequest"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&next_page(&first, r#"{"limit":1}"#).unwrap().unwrap())
            .unwrap(),
        json!({ "offset": 1, "limit": 1 })
    );
    assert_eq!(
        code(&fails(next_page(&first, r#"{"limit":"1"}"#))),
        "InvalidArgument"
    );
    assert_eq!(
        code(&fails(next_page(&first, r#"{"offset":0,"limit":1,"x":1}"#))),
        "InvalidArgument"
    );
    // A `next_offset` that does not move past the page asked for would loop a reader.
    for next in [5, 3] {
        let answer = json!({ "next_offset": next, "total_count": 9 }).to_string();
        assert_eq!(
            code(&fails(next_page(&answer, r#"{"offset":5,"limit":1}"#))),
            "InvalidArgument",
            "{answer}"
        );
    }
    // Answers that are objects but not a page; a bare array or null in the answer position is
    // in the security test list, not here.
    for not_paged in [r#"{"next_offset":1}"#, r#"{"events":[]}"#] {
        assert_eq!(
            code(&fails(next_page(not_paged, &asked))),
            "InvalidArgument",
            "{not_paged}"
        );
    }
}

#[test]
fn the_page_of_the_recorded_first_snapshot_page_leads_to_the_second() {
    let session = checked();
    let call = session
        .prepare("validatorSnapshot", r#"{"page":{"offset":0,"limit":1}}"#)
        .unwrap();
    let answer = call
        .decode(
            200,
            "",
            fixture("indexer-validator-snapshot.page.answer.json").as_bytes(),
        )
        .unwrap();
    let next: Value = serde_json::from_str(
        &next_page(&answer, r#"{"offset":0,"limit":1}"#)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(next, json!({ "offset": 1, "limit": 1 }));
}

// ---- an indexer that changes after it was accepted ----

#[test]
fn a_status_of_a_halted_indexer_read_after_accept_is_refused_by_accept_and_reaches() {
    for (fixture_name, problem) in [
        ("indexer-status.halted.answer.json", "halted"),
        (
            "indexer-status.chain-mismatch.answer.json",
            "relay-of-other-chain",
        ),
    ] {
        let mut session = checked();
        session
            .accept_status(200, "", fixture(fixture_name).as_bytes())
            .unwrap();
        // The status is kept as read, and the indexer is judged unusable by accept and reaches.
        let error = fails(session.accept());
        assert_eq!(code(&error), "Indexer", "{fixture_name}");
        assert_eq!(error.details()["problem"], problem);
        assert_eq!(code(&fails(session.reaches("1"))), "Indexer");
        // A status that is fine again makes it usable again.
        session
            .accept_status(200, "", fixture("indexer-status.answer.json").as_bytes())
            .unwrap();
        session.accept().unwrap();
        session.reaches("2").unwrap();
    }
}

#[test]
fn a_configuration_of_another_ceremony_is_refused_whether_it_comes_before_or_after_accept() {
    // Before: the configuration names the ceremony 1e1e..., the status the one of the recorded
    // example.
    let mut session = new_session();
    read(
        &mut session,
        "network-configuration.other-ceremony.answer.json",
        "indexer-status.answer.json",
    );
    let error = fails(session.accept());
    assert_eq!(code(&error), "WrongChain");
    assert_eq!(error.details()["problem"], "ceremony-id");
    assert!(!session.is_checked());
    // After: a checked indexer whose configuration is read again names the same ceremony.
    let mut session = checked();
    let error = fails(session.accept_configuration(
        200,
        "",
        fixture("network-configuration.other-ceremony.answer.json").as_bytes(),
    ));
    assert_eq!(code(&error), "WrongChain");
    assert_eq!(error.details()["problem"], "ceremony-id");
    assert!(error.details()["expected"] != error.details()["actual"]);
    session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.answer.json").as_bytes(),
        )
        .unwrap();
    assert!(session.is_checked());
}

#[test]
fn search_uses_only_the_indexers_own_advertised_version() {
    let session = checked();
    let options = session.prepare("networkOptions", "{}").unwrap();
    for (file, expected) in [
        ("sealed-v1/options.history.indexer.json", Some(json!(1))),
        ("sealed-v1/options.unconfigured.indexer.json", None),
    ] {
        options.decode(200, "", fixture(file).as_bytes()).unwrap();
        for args in ["{}", r#"{"historyVersion":1}"#, r#"{"history_version":1}"#] {
            let call = session.prepare("searchTransactions", args).unwrap();
            assert_eq!(body(&call).get("history_version"), expected.as_ref());
        }
    }
    assert!(
        session
            .prepare("searchTransactions", r#"{"historyVersion":2}"#)
            .is_err()
    );
}

#[test]
fn indexer_paging_and_next_page_default_omitted_offset_and_limit() {
    let session = checked();
    let call = session
        .prepare("searchBlocks", r#"{"page":{"offset":100}}"#)
        .unwrap();
    assert_eq!(body(&call)["offset"], 100);
    assert_eq!(body(&call)["limit"], 100);

    let call = session
        .prepare("searchBlocks", r#"{"page":{"limit":50}}"#)
        .unwrap();
    assert_eq!(body(&call)["offset"], 0);
    assert_eq!(body(&call)["limit"], 50);

    let answer = json!({ "total_count": 250, "next_offset": 200 }).to_string();
    let next = next_page(&answer, r#"{"offset":100}"#).unwrap().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&next).unwrap(),
        json!({ "offset": 200, "limit": 100 })
    );

    let answer = json!({ "total_count": 250, "next_offset": 50 }).to_string();
    let next = next_page(&answer, r#"{"limit":50}"#).unwrap().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&next).unwrap(),
        json!({ "offset": 50, "limit": 50 })
    );
}
