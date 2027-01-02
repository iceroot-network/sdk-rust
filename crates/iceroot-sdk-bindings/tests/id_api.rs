//! The v2 node API client through the bindings' JSON surface, against the recorded fixtures of
//! the client: an unchecked relay can only be asked for its configuration, every request is a
//! `POST` of the fixture's body, every answer comes back as JSON, and the errors keep their codes.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use iceroot_sdk::Profile;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_bindings::id::api::{PreparedCall, Session, signing_facts, signing_facts_for};
use iceroot_sdk_bindings::id::build::{Builder, Signed};
use iceroot_sdk_bindings::id::chain::FeeScheduleHandle;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::profile;
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const ALICE: &str = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";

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

/// A session whose relay's configuration was read.
fn session_with(configuration: &str) -> Session {
    let mut session = Session::new(&pinned(), "iceroot-devnet").unwrap();
    session
        .accept_configuration(200, "", fixture(configuration).as_bytes())
        .unwrap();
    session
}

fn session() -> Session {
    session_with("network-configuration.answer.json")
}

fn request(call: &PreparedCall) -> Value {
    serde_json::from_str(&call.request()).unwrap()
}

/// The call is a `POST` of the fixture's body to the route.
fn sends(call: &PreparedCall, route: &str, body: &str) {
    let sent = request(call);
    assert_eq!(sent["method"], "POST");
    assert_eq!(sent["path"], route);
    assert_eq!(sent["target"], route);
    let headers = sent["headers"].to_string();
    assert!(headers.contains("Content-Type"), "{headers}");
    let text = sent["body"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), value(body));
}

fn read(call: &PreparedCall, status: u16, answer: &str) -> Value {
    serde_json::from_str(&call.decode(status, "", fixture(answer).as_bytes()).unwrap()).unwrap()
}

#[test]
fn an_unchecked_relay_can_only_be_asked_for_its_configuration() {
    let session = Session::new(&pinned(), "iceroot-devnet").unwrap();
    assert!(!session.is_checked());
    assert!(session.pin().is_none());
    sends(
        &session.configuration(),
        "/network/configuration",
        "request-common.json",
    );
    for operation in [
        "networkStatus",
        "accountDetails",
        "submit",
        "mempool",
        "anything",
    ] {
        let error = session.prepare(operation, "{}").err().unwrap();
        assert_eq!(error.code(), "RelayNotChecked", "{operation}");
    }
    assert_eq!(
        session.fee_schedule().err().unwrap().code(),
        "RelayNotChecked"
    );
}

#[test]
fn the_network_list_names_the_network_to_ask_about() {
    let call = PreparedCall::network_list();
    sends(&call, "/network/list", "network-list.request.json");
    let list = read(&call, 200, "network-list.answer.json");
    assert_eq!(list["network_identifiers"][0]["network"], "iceroot-devnet");
}

#[test]
fn the_configuration_checks_the_relay_and_makes_the_session() {
    let mut session = Session::new(&pinned(), "iceroot-devnet").unwrap();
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
    assert!(session.is_checked());
    let pin: Value = serde_json::from_str(&session.pin().unwrap()).unwrap();
    assert_eq!(pin["chainId"], "27668");
    assert_eq!(pin["genesisHash"], GENESIS);
    assert_eq!(pin["hrp"], "tice");
    // Reading it again is the same call.
    sends(
        &session.configuration(),
        "/network/configuration",
        "request-common.json",
    );
}

#[test]
fn a_profile_that_pins_nothing_pins_by_the_first_relay() {
    let mut session = Session::new(&profile("{}"), "iceroot-devnet").unwrap();
    session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.answer.json").as_bytes(),
        )
        .unwrap();
    let pin: Value = serde_json::from_str(&session.pin().unwrap()).unwrap();
    assert_eq!(pin["chainId"], "27668");
}

#[test]
fn the_first_relay_configuration_must_use_the_profile_prefix() {
    let mut relay = Session::new(&pinned(), "iceroot-devnet").unwrap();
    let mut other = value("network-configuration.answer.json");
    other["hrp"] = json!("ice");
    let error = relay
        .accept_configuration(200, "", other.to_string().as_bytes())
        .unwrap_err();
    assert_eq!(error.code(), "WrongChain");
    assert_eq!(
        error.details(),
        &json!({"problem": "address-prefix", "expected": "tice"})
    );
    assert!(!relay.is_checked());
}

#[test]
fn a_later_relay_configuration_cannot_change_the_profile_prefix() {
    let mut relay = session();
    let mut other = value("network-configuration.answer.json");
    other["hrp"] = json!("ice");
    let body = other.to_string();
    let error = relay
        .accept_configuration(200, "", body.as_bytes())
        .unwrap_err();
    assert_eq!(error.code(), "WrongChain");
    relay.id_chain(&pinned()).unwrap();
    let call = relay.prepare("networkConfiguration", "{}").unwrap();
    assert_eq!(
        call.decode(200, "", body.as_bytes()).unwrap_err().code(),
        "WrongChain"
    );
}

#[test]
fn a_relay_of_another_chain_is_refused_before_anything_of_it_is_used() {
    for (answer, problem) in [
        (
            "network-configuration.other-genesis.answer.json",
            "genesis-hash",
        ),
        (
            "network-configuration.other-chain-id.answer.json",
            "chain-id",
        ),
        ("network-configuration.other-network.answer.json", "network"),
    ] {
        let mut session = Session::new(&pinned(), "iceroot-devnet").unwrap();
        let error = session
            .accept_configuration(200, "", fixture(answer).as_bytes())
            .unwrap_err();
        assert_eq!(error.code(), "WrongChain", "{answer}");
        assert_eq!(error.details()["problem"], problem, "{answer}");
        assert!(!session.is_checked(), "{answer}");
    }
    // The decoders hold every later answer to the pin as well.
    let status = session().prepare("networkStatus", "{}").unwrap();
    let error = status
        .decode(
            200,
            "",
            fixture("network-status.other-genesis.answer.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(error.code(), "WrongChain");
}

#[test]
fn every_route_is_prepared_with_the_fixtures_body_and_decoded_as_json() {
    let session = session();
    let cases: Vec<(&str, Value, &str, &str, &str)> = vec![
        (
            "networkStatus",
            json!({}),
            "/network/status",
            "request-common.json",
            "network-status.answer.json",
        ),
        (
            "networkFees",
            json!({ "estimates": [{ "operation": "TRANSFER", "size": 5426, "signatures": 1 }] }),
            "/network/fees",
            "network-fees.request.json",
            "network-fees.answer.json",
        ),
        (
            "mempool",
            json!({}),
            "/mempool",
            "mempool.request.json",
            "mempool.answer.json",
        ),
        (
            "mempoolTransaction",
            json!({ "transaction": "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378" }),
            "/mempool/transaction",
            "mempool-transaction.request.json",
            "mempool-transaction.answer.json",
        ),
        (
            "accountBalance",
            json!({ "address": ALICE }),
            "/account/balance",
            "account-balance.request.json",
            "account-balance.answer.json",
        ),
        (
            "accountAllBalances",
            json!({ "address": ALICE }),
            "/account/all-balances",
            "account-all-balances.request.json",
            "account-all-balances.answer.json",
        ),
        (
            "accountDetails",
            json!({ "address": ALICE }),
            "/account/details",
            "account-details.request.json",
            "account-details.answer.json",
        ),
        (
            "submit",
            json!({ "transactions": ["0102030405", "06070809"] }),
            "/transaction/submit",
            "transaction-submit.request.json",
            "transaction-submit.answer.json",
        ),
        (
            "validatorList",
            json!({ "statuses": ["active"] }),
            "/validator/list",
            "validator-list.request.json",
            "validator-list.answer.json",
        ),
        (
            "roundValidators",
            json!({}),
            "/round/validators",
            "round-validators.request.json",
            "round-validators.answer.json",
        ),
        (
            "block",
            json!({}),
            "/block",
            "block.request.json",
            "block-two.answer.json",
        ),
        (
            "blockTransaction",
            json!({
                "block": { "index": 1, "hash": GENESIS },
                "transaction": "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c",
            }),
            "/block/transaction",
            "block-transaction.request.json",
            "block-transaction.answer.json",
        ),
        (
            "validator",
            json!({ "name": "exampleval" }),
            "/validator",
            "validator.request.json",
            "validator.answer.json",
        ),
        (
            "validatorVoters",
            json!({ "name": "exampleval" }),
            "/validator/voters",
            "validator-voters.request.json",
            "validator-voters.answer.json",
        ),
        (
            "name",
            json!({ "name": "exampleval" }),
            "/name",
            "name.request.json",
            "name.answer.json",
        ),
        (
            "asset",
            json!({ "assetId": "ROOT" }),
            "/asset",
            "asset.request.json",
            "asset.answer.json",
        ),
        (
            "assetList",
            json!({}),
            "/asset/list",
            "asset-list.request.json",
            "asset-list.answer.json",
        ),
    ];
    for (operation, mut args, route, body, answer) in cases {
        // The fixtures ask about the account their request names.
        if args.get("address").is_some() {
            args["address"] = value(body)["account_identifier"]["address"].clone();
        }
        let call = session.prepare(operation, &args.to_string()).unwrap();
        sends(&call, route, body);
        let decoded = read(&call, 200, answer);
        // The answer is the fixture, field for field.
        assert_eq!(decoded, value(answer), "{operation}");
    }
}

#[test]
fn arguments_are_checked_when_a_call_is_prepared() {
    let session = session();
    for (operation, args) in [
        ("noSuchOperation", "{}"),
        ("accountDetails", "{}"),
        ("accountDetails", r#"{"address":1}"#),
        ("mempoolTransaction", r#"{"transaction":"xyz"}"#),
        ("mempool", r#"{"page":{"offset":0,"limit":101}}"#),
        ("submit", r#"{"transactions":[]}"#),
        ("validator", r#"{"name":"a","address":"b"}"#),
        ("validator", "{}"),
        ("accountBalance", r#"{"address":"x","currencies":["ff"]}"#),
        ("block", r#"{"block":{"hash":"zz"}}"#),
        (
            "networkFees",
            r#"{"estimates":[{"operation":"TRANSFER","size":0,"signatures":1}]}"#,
        ),
    ] {
        let error = session.prepare(operation, args).err().unwrap();
        assert!(
            ["InvalidArgument", "InvalidRequest"].contains(&error.code()),
            "{operation} {args}: {error:?}"
        );
    }
    assert_eq!(
        session
            .prepare("accountDetails", "not json")
            .err()
            .unwrap()
            .code(),
        "InvalidArgument"
    );
}

#[test]
fn the_rate_limit_is_a_typed_value_and_the_nodes_errors_keep_their_table() {
    let call = session().prepare("mempool", "{}").unwrap();
    let limited = call
        .decode(429, "", fixture("rate-limited.answer.json").as_bytes())
        .unwrap_err();
    assert_eq!(limited.code(), "RateLimited");
    assert_eq!(limited.details()["retryAfterSeconds"], 60);
    // The edge's wait in a header, when the body names none.
    let header = call
        .decode(
            429,
            r#"[["Retry-After","7"]]"#,
            fixture("error-rate-limited-no-wait.answer.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(header.details()["retryAfterSeconds"], 7);
    let bare = call
        .decode(
            429,
            "",
            fixture("error-rate-limited-no-wait.answer.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(bare.code(), "RateLimited");
    assert!(bare.details().get("retryAfterSeconds").is_none());

    let node = call
        .decode(
            404,
            "",
            fixture("error-block-not-found.answer.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(node.code(), "Node");
    assert_eq!(node.details()["code"], 2000);
    assert_eq!(node.details()["message"], "block_not_found");
    assert_eq!(node.details()["status"], 404);
    assert!(node.details()["retriable"].is_boolean());
}

#[test]
fn a_missing_lock_carries_the_lock_not_found_message() {
    let lock_id = "22".repeat(32);
    let call = session()
        .prepare("lock", &json!({ "lockId": lock_id }).to_string())
        .unwrap();
    let body = json!({
        "code": 2006,
        "message": "lock_not_found",
        "retriable": false,
    })
    .to_string();
    let error = call.decode(404, "", body.as_bytes()).unwrap_err();
    assert_eq!(error.code(), "Node");
    assert_eq!(error.details()["status"], 404);
    assert_eq!(error.details()["code"], 2006);
    assert_eq!(error.details()["message"], "lock_not_found");
    assert_eq!(error.details()["retriable"], false);
}

#[test]
fn validator_and_round_answers_keep_extended_node_fields_through_bindings() {
    let call = session()
        .prepare("validator", r#"{"name":"exampleval"}"#)
        .unwrap();
    let mut doc: Value = serde_json::from_str(&fixture("validator.answer.json")).unwrap();
    doc["validator"]["status"] = json!("resigned_temporary");
    doc["validator"]["resignation"] = json!({
        "reason": "inactivity",
        "height": 50,
        "last_inactive_round": 12,
        "earliest_revoke_height": null
    });
    doc["validator"]["ranking"]["within_cutoff"] = json!(true);
    doc["validator"]["attestation"]["release"] = json!("v0.2.0-testnet.1");
    doc["validator"]["vote_offline"] = json!(true);
    let out: Value =
        serde_json::from_str(&call.decode(200, "", doc.to_string().as_bytes()).unwrap()).unwrap();
    assert_eq!(out, doc);

    let round_call = session().prepare("roundValidators", "{}").unwrap();
    let mut round_doc: Value =
        serde_json::from_str(&fixture("round-validators.answer.json")).unwrap();
    round_doc["validators"][0]["consensus_key_id"] =
        json!("3c1f6a0e9b7d4852a1c0e6f3d97b2845e0a6c1d7f39b8e24056ad1c7f3e9b802");
    round_doc["validators"][0]["vote_weight"] = json!("250000000000000000000");
    round_doc["validators"][0]["ranking_rank"] = json!(3);
    let round_out: Value = serde_json::from_str(
        &round_call
            .decode(200, "", round_doc.to_string().as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(round_out, round_doc);
}

#[test]
fn a_verdict_of_a_submission_keeps_its_typed_refusals() {
    let call = session()
        .prepare("submit", r#"{"transactions":["0102030405","06070809"]}"#)
        .unwrap();
    let verdict = read(&call, 200, "transaction-submit.answer.json");
    assert_eq!(verdict["invalid"].as_array().unwrap().len(), 1);
    let none = call
        .decode(
            422,
            "",
            fixture("transaction-submit.none-accepted.answer.json").as_bytes(),
        )
        .unwrap();
    assert!(serde_json::from_str::<Value>(&none).unwrap()["invalid"].is_array());
    // The status has to agree with the verdict.
    let disagree = call
        .decode(
            200,
            "",
            fixture("transaction-submit.none-accepted.answer.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(disagree.code(), "BadResponse");
}

#[test]
fn the_decoder_reason_stays_in_the_details() {
    let text = r#""unexpected-value""#;
    let error = Session::new(&pinned(), "iceroot-devnet")
        .unwrap()
        .accept_configuration(200, "", text.as_bytes())
        .unwrap_err();
    assert_eq!(error.code(), "BadResponse");
    assert_eq!(error.details()["status"], 200);
    assert!(!error.message().contains("unexpected-value"));
    assert!(
        error.details()["detail"]
            .as_str()
            .unwrap()
            .contains("unexpected-value")
    );
}

#[test]
fn the_fee_decoder_reason_stays_in_the_details() {
    let text = r#""unexpected-value""#;
    for error in [
        FeeScheduleHandle::from_configuration(text).unwrap_err(),
        FeeScheduleHandle::from_next_block_fees(text).unwrap_err(),
    ] {
        assert_eq!(error.code(), "InvalidArgument");
        assert!(!error.message().contains("unexpected-value"));
        assert!(
            error.details()["detail"]
                .as_str()
                .unwrap()
                .contains("unexpected-value")
        );
    }
}

#[test]
fn a_milestone_key_stays_in_the_details() {
    let mut configuration = value("network-configuration.answer.json");
    configuration["milestone"]["unexpected-key"] = json!(1);
    let error = FeeScheduleHandle::from_configuration(&configuration.to_string()).unwrap_err();
    assert_eq!(error.code(), "InvalidNetwork");
    assert!(!error.message().contains("unexpected-key"));
    assert!(
        error.details()["detail"]
            .as_str()
            .unwrap()
            .contains("unexpected-key")
    );
}

#[test]
fn the_session_gives_the_fee_schedule_of_its_configuration() {
    // The recorded example lists no fee values; a network's configuration does.
    assert_eq!(
        session().fee_schedule().err().unwrap().code(),
        "FeeUnavailable"
    );
    let full = session_with("network-configuration.full-milestone.answer.json");
    let schedule = full.fee_schedule().unwrap();
    assert_eq!(
        schedule.floor("transfer", 5426, 1).unwrap(),
        "40562500000000000"
    );
}

#[test]
fn the_nonce_and_the_floor_of_the_next_transaction() {
    let schedule = FeeScheduleHandle::first_milestone();
    let details = fixture("account-details.answer.json");
    // The node's pool holds one transaction of the account: the next nonce is 2, with no key.
    let facts: Value = serde_json::from_str(
        &signing_facts(&details, "[]", &schedule, "transfer", 5426, 1).unwrap(),
    )
    .unwrap();
    assert_eq!(facts["nonce"], "2");
    // The confirmed nonce is what an offer of the account names; the next nonce is the wrong one.
    let confirmed: u64 = facts["confirmedNonce"].as_str().unwrap().parse().unwrap();
    assert!(confirmed < 2, "{confirmed}");
    assert_eq!(facts["carriesKey"], false);
    assert!(facts["feeFloor"].as_str().unwrap().parse::<u128>().unwrap() > 0);
    // A transaction of the account read from the pool at nonce 5 raises it.
    let pooled = value("mempool-transaction.nonce-five.answer.json")["transaction"].clone();
    let facts: Value = serde_json::from_str(
        &signing_facts(
            &details,
            &json!([pooled]).to_string(),
            &schedule,
            "transfer",
            5426,
            1,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(facts["nonce"], "6");
    // An account with nothing on record and nothing pending signs its key at nonce 1.
    let new = fixture("account-details.new.answer.json");
    let facts: Value = serde_json::from_str(
        &signing_facts(&new, "[]", &schedule, "name-register", 400, 1).unwrap(),
    )
    .unwrap();
    assert_eq!(facts["nonce"], "1");
    assert_eq!(facts["carriesKey"], true);
    assert_eq!(
        signing_facts("{}", "[]", &schedule, "transfer", 1, 1)
            .err()
            .unwrap()
            .code(),
        "InvalidArgument"
    );
}

#[test]
fn a_later_read_of_the_configuration_replaces_the_fee_values_in_force() {
    // The first read states no fee values; a later read (after a milestone) does.
    let mut session = session();
    assert_eq!(
        session.fee_schedule().err().unwrap().code(),
        "FeeUnavailable"
    );
    session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.full-milestone.answer.json").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        session
            .fee_schedule()
            .unwrap()
            .floor("transfer", 5426, 1)
            .unwrap(),
        "40562500000000000"
    );
    // A later read of another chain is refused all the same, and changes nothing.
    let error = session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.other-genesis.answer.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(error.code(), "WrongChain");
    assert!(session.fee_schedule().is_ok());
}

#[test]
fn a_misspelt_argument_is_an_error_and_not_a_request_without_it() {
    let session = session();
    for (operation, args) in [
        ("accountDetails", r#"{"address":"x","include_keys":true}"#),
        ("block", r#"{"includeraw":true}"#),
        ("mempool", r#"{"page":{"offset":0,"limit":10,"size":1}}"#),
        ("block", r#"{"block":{"height":1}}"#),
        ("networkStatus", r#"{"x":1}"#),
    ] {
        let error = session.prepare(operation, args).err().unwrap();
        assert_eq!(error.code(), "InvalidArgument", "{operation} {args}");
    }
}

#[test]
fn the_routes_of_locks_exits_and_asset_filters_are_prepared_and_checked() {
    let session = session();
    let address = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
    let id = "22".repeat(32);
    let body = |call: &PreparedCall| -> Value {
        serde_json::from_str(request(call)["body"].as_str().unwrap()).unwrap()
    };
    let call = session
        .prepare("lock", &json!({ "lockId": id }).to_string())
        .unwrap();
    assert_eq!(request(&call)["path"], "/lock");
    assert_eq!(body(&call)["lock_id"], id);
    let call = session
        .prepare(
            "accountLocks",
            &json!({ "address": address, "role": "recipient", "kind": "htlc" }).to_string(),
        )
        .unwrap();
    assert_eq!(request(&call)["path"], "/account/locks");
    assert_eq!(body(&call)["role"], "recipient");
    assert_eq!(body(&call)["kind"], "htlc");
    let call = session
        .prepare("assetExits", &json!({ "assetId": id }).to_string())
        .unwrap();
    assert_eq!(request(&call)["path"], "/asset/exits");
    let call = session
        .prepare(
            "assetList",
            &json!({ "creator": address, "symbol": "GOLD" }).to_string(),
        )
        .unwrap();
    assert_eq!(body(&call)["symbol"], "GOLD");
    let call = session
        .prepare(
            "networkFees",
            r#"{"estimates":[{"operation":"TIME_LOCK_TRANSFER","size":300,"signatures":1,"units":4}]}"#,
        )
        .unwrap();
    assert_eq!(body(&call)["estimates"][0]["units"], 4);
    for (operation, args) in [
        ("lock", r#"{"lockId":"zz"}"#.to_owned()),
        ("lock", "{}".to_owned()),
        (
            "accountLocks",
            json!({ "address": address, "role": "owner" }).to_string(),
        ),
        (
            "accountLocks",
            json!({ "address": address, "kind": "escrow" }).to_string(),
        ),
        ("assetExits", r#"{"assetId":"ROOT","x":1}"#.to_owned()),
        ("assetList", r#"{"symbol":""}"#.to_owned()),
        (
            "networkFees",
            r#"{"estimates":[{"operation":"TRANSFER","size":10,"signatures":1,"units":0}]}"#
                .to_owned(),
        ),
    ] {
        let error = session.prepare(operation, &args).err().unwrap();
        assert!(
            ["InvalidArgument", "InvalidRequest"].contains(&error.code()),
            "{operation} {args}: {error:?}"
        );
    }
}

#[test]
fn the_asset_capabilities_are_read_from_the_milestone_the_relay_states() {
    use iceroot_sdk::profile::Capability;
    use iceroot_sdk_bindings::id::api::profile_with_milestone;
    let profile = pinned();
    let plain = fixture("network-configuration.answer.json");
    let before = profile_with_milestone(&profile, &plain).unwrap();
    for capability in [
        Capability::Assets,
        Capability::TimeLocks,
        Capability::Htlc,
        Capability::Swaps,
        Capability::MigrationExit,
    ] {
        assert!(!before.capabilities().has(capability), "{capability}");
    }
    let mut released: Value = serde_json::from_str(&plain).unwrap();
    for switch in ["seedbed.assets", "seedbed.timeLocks", "seedbed.htlc"] {
        released["milestone"][switch] = serde_json::json!(true);
    }
    released["milestone"]["timeLocks.maxEntries"] = serde_json::json!(256);
    released["milestone"]["timeLocks.minEntryWholeUnits"] = serde_json::json!(1);
    released["milestone"]["htlc.minLockBlocks"] = serde_json::json!(10);
    let after = profile_with_milestone(&profile, &released.to_string()).unwrap();
    assert!(after.capabilities().has(Capability::Assets));
    assert!(after.capabilities().has(Capability::MigrationExit));
    assert!(after.capabilities().has(Capability::TimeLocks));
    assert!(after.capabilities().has(Capability::Htlc));
    assert!(!after.capabilities().has(Capability::Swaps));
    assert_eq!(
        profile_with_milestone(&profile, "not json")
            .unwrap_err()
            .code(),
        "InvalidArgument"
    );
}

#[test]
fn an_existing_relay_cannot_supply_the_offline_network_file() {
    let relay = session();
    let offline = Profile::id_offline("27668", GENESIS, iceroot_sdk::profile::Hrp::Ice).unwrap();
    assert!(relay.id_chain(&offline).is_err());
}

#[test]
fn history_arguments_cannot_override_the_server_or_change_pool_requests() {
    let relay = session();
    let other = session();
    let row = value("sealed-v1/block-transaction.sealed.json");
    let block = value("sealed-v1/block.sealed.json")["block"]["block_identifier"].clone();
    let tx = &row["transaction"]["transaction_identifier"]["hash"];
    let body = |session: &Session, operation, args: Value| -> Value {
        let call = session.prepare(operation, &args.to_string()).unwrap();
        serde_json::from_str(call.raw_request().body().unwrap()).unwrap()
    };
    let options = relay.prepare("networkOptions", "{}").unwrap();
    read(&options, 200, "sealed-v1/options.history.relay.json");
    for name in ["historyVersion", "history_version"] {
        let args = json!({name:1, "includeRaw":true});
        assert_eq!(body(&relay, "block", args.clone())["history_version"], 1);
        assert!(body(&other, "block", args).get("history_version").is_none());
        let args = json!({name:1, "transaction":tx, "block":block});
        assert_eq!(body(&relay, "blockTransaction", args)["history_version"], 1);
        let args = json!({"transaction":tx, name:1});
        assert_eq!(
            body(&relay, "mempoolTransaction", args),
            body(&other, "mempoolTransaction", json!({"transaction": tx}))
        );
    }
    for invalid in [
        r#"{"historyVersion":2}"#,
        r#"{"history_version":"1"}"#,
        r#"{"historyVersion":1,"history_version":1}"#,
    ] {
        assert!(relay.prepare("block", invalid).is_err());
    }
    assert!(
        relay
            .prepare("networkStatus", r#"{"historyVersion":1}"#)
            .is_err()
    );
    let call = relay.prepare("block", "{}").unwrap();
    let error = call
        .decode(
            400,
            "",
            fixture("sealed-v1/error-unknown-field.json").as_bytes(),
        )
        .unwrap_err();
    assert_eq!(error.details()["field"], "history_version");
    assert_eq!(error.details()["refusal"], "unknown_field");
    assert!(
        body(&relay, "block", json!({}))
            .get("history_version")
            .is_none()
    );
}

#[test]
fn only_the_matching_full_row_has_signed_bytes() {
    use iceroot_sdk_bindings::id::build::Signed;
    let full = value("sealed-v1/block-transaction.full-negotiated.json");
    let row = &full["transaction"];
    let transaction = Signed::decode_history(&row.to_string()).unwrap();
    assert_eq!(transaction.id(), row["transaction_identifier"]["hash"]);
    assert_eq!(transaction.to_hex(), row["metadata"]["raw"]);
    for name in [
        "sealed-v1/block-transaction.sealed.json",
        "sealed-v1/block-transaction.sealed-unknown-size.json",
    ] {
        let row = &value(name)["transaction"];
        assert_eq!(
            Signed::decode_history(&row.to_string()).unwrap_err().code(),
            "SealedTransaction"
        );
    }
    let search = value("sealed-v1/search.full-negotiated.json");
    let row = &search["transactions"][0]["transaction"];
    assert_eq!(
        Signed::decode_history(&row.to_string()).unwrap_err().code(),
        "InvalidHistoryBytes"
    );
}

#[test]
fn the_floor_of_a_burn_and_a_time_lock_is_asked_with_the_facts_that_decide_it() {
    // sdk-rust #32: at the first milestone's values with the asset release, the kind alone gives 0
    // for any burn and one entry's surcharge for any time lock.
    let schedule = FeeScheduleHandle::first_milestone_with_asset_release().unwrap();
    let details = fixture("account-details.answer.json");
    let floor_of = |kind: &str, length: u32, detail: Option<&str>| -> u128 {
        let facts: Value = serde_json::from_str(
            &signing_facts_for(&details, "[]", &schedule, kind, length, 1, detail).unwrap(),
        )
        .unwrap();
        let direct = schedule.floor_detailed(kind, length, 1, detail).unwrap();
        assert_eq!(facts["feeFloor"], direct, "{kind}");
        direct.parse().unwrap()
    };
    // The old calls are the kind-only floor, and the new one without facts agrees with them.
    let kind_only: Value =
        serde_json::from_str(&signing_facts(&details, "[]", &schedule, "burn", 5426, 1).unwrap())
            .unwrap();
    assert_eq!(kind_only["feeFloor"], "0");
    assert_eq!(schedule.floor("burn", 5426, 1).unwrap(), "0");
    assert_eq!(floor_of("burn", 5426, None), 0);
    assert_eq!(floor_of("burn", 5426, Some("{\"burnsRoot\":true}")), 0);
    // An asset burn of 5,426 bytes pays the size term alone: 1,213 x 3.125 x 10^13.
    assert_eq!(
        floor_of("burn", 5426, Some("{\"burnsRoot\":false}")),
        37_906_250_000_000_000
    );
    // A time lock of four entries pays 96,000 addonBytes (3 ROOT) more than the kind-only floor.
    let one = floor_of("time-lock-transfer", 400, None);
    assert_eq!(
        floor_of("time-lock-transfer", 400, Some("{\"entries\":1}")),
        one
    );
    assert_eq!(
        floor_of("time-lock-transfer", 400, Some("{\"entries\":4}")) - one,
        3_000_000_000_000_000_000
    );
    // The facts of another kind are ignored; wrong facts are refused.
    assert_eq!(
        floor_of(
            "transfer",
            5426,
            Some("{\"burnsRoot\":false,\"entries\":9}")
        ),
        floor_of("transfer", 5426, None)
    );
    for bad in [
        "[]",
        "{\"burnsRoot\":\"no\"}",
        "{\"entries\":-1}",
        "{\"entries\":4294967296}",
        // A misspelled fact is not the kind-only floor without notice.
        "{\"burnRoot\":false}",
        "{\"burnsRoot\":false,\"entry\":1}",
    ] {
        assert_eq!(
            schedule
                .floor_detailed("burn", 1, 1, Some(bad))
                .unwrap_err()
                .code(),
            "InvalidArgument",
            "{bad}"
        );
    }
}

#[test]
fn a_page_defaults_omitted_offset_and_limit_while_refusing_zero_limit() {
    let session = session();
    let address = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
    let body = |operation: &str, args: Value| -> Value {
        let call = session.prepare(operation, &args.to_string()).unwrap();
        serde_json::from_str(request(&call)["body"].as_str().unwrap()).unwrap()
    };

    for (args, expected_offset, expected_limit) in [
        (json!({ "page": { "offset": 100 } }), 100, 100),
        (json!({ "page": { "limit": 50 } }), 0, 50),
        (json!({ "page": {} }), 0, 100),
        (
            json!({ "page": { "offset": 100, "limit": null } }),
            100,
            100,
        ),
        (json!({ "page": { "offset": null, "limit": 50 } }), 0, 50),
    ] {
        let sent = body("mempool", args.clone());
        assert_eq!(sent["offset"], expected_offset, "{args}");
        assert_eq!(sent["limit"], expected_limit, "{args}");
    }

    let locks = body(
        "accountLocks",
        json!({ "address": address, "page": { "offset": 100 } }),
    );
    assert_eq!(locks["offset"], 100);
    assert_eq!(locks["limit"], 100);

    // Explicit limit 0 and out-of-range values remain refused with InvalidRequest.
    for args in [
        json!({ "page": { "offset": 100, "limit": 0 } }),
        json!({ "page": { "limit": 0 } }),
        json!({ "page": { "offset": 1_000_001 } }),
        json!({ "page": { "limit": 101 } }),
    ] {
        let error = session
            .prepare("mempool", &args.to_string())
            .expect_err("refused");
        assert_eq!(error.code(), "InvalidRequest", "{args}: {error:?}");
    }

    // Wrong field types remain InvalidArgument.
    for args in [
        json!({ "page": { "offset": "100" } }),
        json!({ "page": { "limit": -1 } }),
    ] {
        let error = session
            .prepare("mempool", &args.to_string())
            .expect_err("refused");
        assert_eq!(error.code(), "InvalidArgument", "{args}: {error:?}");
    }
}

/// A transaction is read, and a vote built, by the rules the relay's own configuration states, not by the
/// fresh genesis's: a network with fewer seats takes votes for fewer validators.
#[test]
fn a_vote_is_built_and_read_by_the_limits_the_configuration_states() {
    let mut stated = value("network-configuration.full-milestone.answer.json");
    stated["milestone"]["vote"] = json!({
        "minEntries": 1, "maxEntries": 5, "maxBasisPointsPerValidator": 10_000, "maxContentBytes": 1_280,
    });
    let mut session = Session::new(&pinned(), "iceroot-devnet").unwrap();
    session
        .accept_configuration(200, "", stated.to_string().as_bytes())
        .unwrap();
    let facts = session.milestone_facts().unwrap();
    let key = IdKey::from_seed(&mut [7; 32]).unwrap();
    let sender = key.address(Hrp::Tice).unwrap();
    let chain = session.id_chain(&pinned()).unwrap();
    let builder = |facts| {
        Builder::new(&chain, &session.fee_schedule().unwrap(), &sender, "1", "")
            .unwrap()
            .with_milestone(facts)
            .unwrap()
    };
    let one = r#"[{"validator":"alder","basisPoints":10000}]"#;
    let signed = builder(facts)
        .vote(one)
        .unwrap()
        .sign(&[(0, &key)])
        .unwrap();
    let read = Signed::decode_under(&signed.bytes(), &facts).unwrap();
    assert_eq!(read.id(), signed.id());
    // A vote of before, by the fresh genesis's limits, still reads: the configuration is the tip's.
    let twenty = json!(
        (b'a'..=b't')
            .map(|c| json!({ "validator": format!("alder{}", char::from(c)), "basisPoints": 500 }))
            .collect::<Vec<_>>()
    );
    let earlier = builder(iceroot_sdk_id::relay::MilestoneFacts::default())
        .vote(&twenty.to_string())
        .unwrap()
        .sign(&[(0, &key)])
        .unwrap();
    assert_eq!(
        Signed::decode_under(&earlier.bytes(), &facts).unwrap().id(),
        earlier.id()
    );
    // A builder holds to the configuration's own bound, and without one the fresh genesis's limits stay.
    let six = json!((b'a'..=b'f').map(|c| json!({ "validator": format!("alder{}", char::from(c)), "basisPoints": if c == b'a' { 5_000 } else { 1_000 } })).collect::<Vec<_>>());
    assert_eq!(
        builder(facts).vote(&six.to_string()).unwrap_err().code(),
        "BuildRefused"
    );
    let fresh = iceroot_sdk_id::relay::MilestoneFacts::default();
    assert_eq!(builder(fresh).vote(one).unwrap_err().code(), "BuildRefused");
    assert!(Signed::decode_under(&signed.bytes(), &fresh).is_err());
}

/// The longest transaction is the one the configuration states: a builder holds to a shorter limit, and
/// a reader takes what a longer one allows, and never less than the fresh genesis's.
#[test]
fn the_longest_transaction_is_the_one_the_configuration_states() {
    let with_limit = |bytes: u32| {
        let mut stated = value("network-configuration.full-milestone.answer.json");
        stated["milestone"]["block.maxTransactionBytes"] = json!(bytes);
        let mut session = Session::new(&pinned(), "iceroot-devnet").unwrap();
        session
            .accept_configuration(200, "", stated.to_string().as_bytes())
            .unwrap();
        session
    };
    let key = IdKey::from_seed(&mut [7; 32]).unwrap();
    let sender = key.address(Hrp::Tice).unwrap();
    let transfer = |session: &Session| {
        let chain = session.id_chain(&pinned()).unwrap();
        Builder::new(&chain, &session.fee_schedule().unwrap(), &sender, "1", "")
            .unwrap()
            .with_milestone(session.milestone_facts().unwrap())
            .unwrap()
            .transfer(&json!([{ "address": sender, "amount": "1" }]).to_string())
            .and_then(|draft| draft.sign(&[(0, &key)]))
    };
    let (short, usual, long) = (with_limit(1_000), with_limit(32_768), with_limit(65_536));
    assert!(transfer(&short).is_err());
    let signed = transfer(&usual).unwrap();
    for session in [&short, &usual, &long] {
        let facts = session.milestone_facts().unwrap();
        assert!(Signed::decode_under(&signed.bytes(), &facts).is_ok());
    }
    // 40,000 bytes that are no transaction: only the longer limit gets to what they hold.
    let reason = |session: &Session| {
        Signed::decode_under(&vec![0; 40_000], &session.milestone_facts().unwrap())
            .unwrap_err()
            .to_string()
    };
    assert_eq!(reason(&short), reason(&usual));
    assert_ne!(reason(&usual), reason(&long));
}

/// A double-sign record stands in the blocks and in the accused validator's history on a network that
/// enforces finality. It reads, and it never passes for a signed transaction.
#[test]
fn an_evidence_transaction_reads_back_and_does_not_verify() {
    // Envelope of format 1, type 0/1, nonce 0, the zero sender, no fee, no memo; the object; no witness.
    let transaction = |first: u8, second: u8| {
        let mut bytes = vec![0; 64];
        bytes[0] = 1;
        bytes[5] = 1;
        bytes.push(1);
        for mark in [first, second] {
            let mut header = [0; 249];
            header[0] = 1;
            header[248] = mark;
            bytes.extend(249_u16.to_le_bytes());
            bytes.extend(header);
            bytes.extend([0; 3_312]);
        }
        bytes.push(0);
        bytes
    };
    let facts = session().milestone_facts().unwrap();
    // The object lists its two headers in the order of their ids, so one of the two orders is an object.
    let read: Vec<_> = [(1, 2), (2, 1)]
        .into_iter()
        .map(|(a, b)| Signed::decode_under(&transaction(a, b), &facts))
        .collect();
    let refused: Vec<_> = read
        .iter()
        .filter_map(|r| r.as_ref().err())
        .map(ToString::to_string)
        .collect();
    let [record] = &read
        .iter()
        .filter_map(|r| r.as_ref().ok())
        .collect::<Vec<_>>()[..]
    else {
        panic!("one of the two is a record: {refused:?}");
    };
    let summary: Value = serde_json::from_str(&record.summary("tice").unwrap()).unwrap();
    assert_eq!(
        (&summary["kind"], &summary["signatureCount"]),
        (&json!("evidence"), &json!(0))
    );
    let chain = session().id_chain(&pinned()).unwrap();
    let key = IdKey::from_seed(&mut [7; 32]).unwrap();
    for key in [None, Some(&key)] {
        assert_eq!(
            record.verify(&chain, None, key).unwrap_err().code(),
            "InvalidSignature"
        );
    }
}
