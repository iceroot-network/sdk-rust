//! The v2 client against the examples of the API specification: the request of every route,
//! the reading of every answer, the pinning of a relay, the node's errors and the rate limit.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use iceroot_sdk_api::v2::{
    AmountValue, Api, AuthState, BlockIdentifier, ChainMismatch, ChainPin, Configuration, Currency,
    CurrencyMetadata, Error, ErrorCode, FeeQuery, Hash32, MempoolPage, OperationType, Options,
    Paging, PartialBlockIdentifier, Status, SyncStage, TransactionMetadata, Unchecked,
    network_list,
};
use iceroot_sdk_api::{Method, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const ALICE: &str = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
const BOB: &str = "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye";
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

fn answer(name: &str) -> Response {
    Response::new(200, bytes(name))
}

fn hash(text: &str) -> Hash32 {
    Hash32::from_hex(text).unwrap()
}

fn pin() -> ChainPin {
    ChainPin::new(Some(27668), Some(*hash(GENESIS).as_bytes())).unwrap()
}

/// The client of a relay whose configuration was checked against the full pin.
fn api() -> Api {
    let relay = Unchecked::new(pin(), "iceroot-devnet").unwrap();
    let configuration = relay
        .configuration()
        .decode(&answer("network-configuration.answer.json"));
    relay.accept(&configuration.unwrap()).unwrap()
}

/// The request is a POST of the fixture's body to the route.
fn sends<T>(call: &iceroot_sdk_api::v2::Call<T>, route: &str, fixture: &str) {
    let request = call.request();
    assert_eq!(request.method(), Method::Post);
    assert_eq!(request.path(), route);
    assert!(request.query().is_empty());
    let body: Value = serde_json::from_str(request.body().unwrap()).unwrap();
    assert_eq!(body, value(fixture), "{route}");
}

/// The answer is read into `T`, and writing `T` out again gives the answer: no field is lost.
fn loses_nothing<T: DeserializeOwned + Serialize>(fixture: &str, read: &T) {
    assert_eq!(
        serde_json::to_value(read).unwrap(),
        value(fixture),
        "{fixture}"
    );
    let again: T = serde_json::from_slice(&bytes(fixture)).unwrap();
    assert_eq!(serde_json::to_value(&again).unwrap(), value(fixture));
}

#[test]
fn network_list_asks_for_nothing_and_names_one_network() {
    let call = network_list();
    sends(&call, "/network/list", "network-list.request.json");
    let list = call.decode(&answer("network-list.answer.json")).unwrap();
    assert_eq!(list.network_identifiers[0].network, "iceroot-devnet");
    loses_nothing("network-list.answer.json", &list);
}

#[test]
fn configuration_is_read_and_makes_the_client() {
    let relay = Unchecked::new(pin(), "iceroot-devnet").unwrap();
    let call = relay.configuration();
    sends(&call, "/network/configuration", "request-common.json");
    let configuration = call
        .decode(&answer("network-configuration.answer.json"))
        .unwrap();
    loses_nothing("network-configuration.answer.json", &configuration);
    assert_eq!(configuration.chain_id, 27668);
    assert_eq!(configuration.genesis_hash, hash(GENESIS));
    assert_eq!(configuration.milestones.len(), 1);
    let api = relay.accept(&configuration).unwrap();
    assert_eq!(api.hrp(), "tice");
    assert_eq!(api.network(), "iceroot-devnet");
    sends(
        &api.configuration(),
        "/network/configuration",
        "request-common.json",
    );
}

#[test]
fn status_options_and_fees_follow_the_examples() {
    let api = api();
    sends(&api.status(), "/network/status", "request-common.json");
    let status = api
        .status()
        .decode(&answer("network-status.answer.json"))
        .unwrap();
    loses_nothing("network-status.answer.json", &status);
    assert_eq!(status.current_block_identifier.index, 2);
    assert!(status.sync_status.synced && status.peers.is_none());

    sends(&api.options(), "/network/options", "request-common.json");
    let options = api
        .options()
        .decode(&answer("network-options.answer.json"))
        .unwrap();
    loses_nothing("network-options.answer.json", &options);
    // The error entries the node lists are the table of the specification.
    for entry in &options.allow.errors {
        let code = ErrorCode::from_code(entry.code);
        assert_eq!(code.message(), Some(entry.message.as_str()));
        assert_eq!(code.retriable(), entry.retriable);
    }

    let asked = [FeeQuery {
        operation: "TRANSFER".into(),
        size: 5426,
        signatures: 1,
        units: None,
    }];
    let call = api.fees(&asked).unwrap();
    sends(&call, "/network/fees", "network-fees.request.json");
    let fees = call.decode(&answer("network-fees.answer.json")).unwrap();
    loses_nothing("network-fees.answer.json", &fees);
    assert_eq!(fees.estimates.unwrap()[0].fee, 40_562_500_000_000_000);
    // An estimate that is not the one asked for is not believed; the limits are the route's.
    let other = [FeeQuery {
        operation: "VOTE".into(),
        size: 5426,
        signatures: 1,
        units: None,
    }];
    let err = api
        .fees(&other)
        .unwrap()
        .decode(&answer("network-fees.answer.json"));
    assert!(matches!(err, Err(Error::BadResponse { .. })));
    assert!(api.fees(&vec![asked[0].clone(); 21]).is_err());
    assert!(
        api.fees(&[FeeQuery {
            size: 0,
            ..asked[0].clone()
        }])
        .is_err()
    );
}

#[test]
fn blocks_are_read_by_height_hash_or_tip() {
    let api = api();
    let call = api.block(PartialBlockIdentifier::default(), false);
    sends(&call, "/block", "block.request.json");
    let two = call.decode(&answer("block-two.answer.json")).unwrap();
    loses_nothing("block-two.answer.json", &two);
    assert_eq!(
        two.block.block_identifier,
        BlockIdentifier {
            index: 2,
            hash: hash(TIP)
        }
    );
    assert!(matches!(
        two.block.transactions[0].metadata,
        TransactionMetadata::Block(_)
    ));
    assert_eq!(
        two.block.transactions[0].operations[0].kind,
        OperationType::Donation
    );
    assert_eq!(two.block.metadata.reward, 1_800_000_000_000_000_000);

    let by_index = PartialBlockIdentifier {
        index: Some(1),
        hash: None,
    };
    let call = api.block(by_index, true);
    let body: Value = serde_json::from_str(call.request().body().unwrap()).unwrap();
    assert_eq!(body["block_identifier"], json!({ "index": 1 }));
    assert_eq!(body["include_raw"], json!(true));
    let genesis = call.decode(&answer("block-genesis.answer.json")).unwrap();
    loses_nothing("block-genesis.answer.json", &genesis);
    assert_eq!(
        genesis.block.parent_block_identifier,
        genesis.block.block_identifier
    );
    let TransactionMetadata::Transaction(details) = &genesis.block.transactions[0].metadata else {
        panic!("the issuance is a transaction");
    };
    assert_eq!(
        (details.type_name.as_str(), details.size),
        ("GENESIS_ISSUE", Some(197))
    );
    // A block that is not the one asked for is not believed.
    let both = PartialBlockIdentifier {
        index: Some(2),
        hash: Some(hash(GENESIS)),
    };
    let err = api
        .block(both, false)
        .decode(&answer("block-genesis.answer.json"));
    assert!(matches!(err, Err(Error::BadResponse { .. })));
    let err = api
        .block(by_index, false)
        .decode(&answer("block-two.answer.json"));
    assert!(matches!(err, Err(Error::BadResponse { .. })));
}

#[test]
fn transactions_of_a_block_and_of_the_pool() {
    let api = api();
    let block = BlockIdentifier {
        index: 1,
        hash: hash(GENESIS),
    };
    let issue = hash("11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c");
    let call = api.block_transaction(block, issue, false);
    sends(
        &call,
        "/block/transaction",
        "block-transaction.request.json",
    );
    let found = call
        .decode(&answer("block-transaction.answer.json"))
        .unwrap();
    loses_nothing("block-transaction.answer.json", &found);
    let err = api
        .block_transaction(block, hash(POOL_TX), false)
        .decode(&answer("block-transaction.answer.json"));
    assert!(matches!(err, Err(Error::BadResponse { .. })));

    let call = api.mempool_transaction(hash(POOL_TX), false);
    sends(
        &call,
        "/mempool/transaction",
        "mempool-transaction.request.json",
    );
    let pooled = call
        .decode(&answer("mempool-transaction.answer.json"))
        .unwrap();
    loses_nothing("mempool-transaction.answer.json", &pooled);
    let transaction = pooled.transaction;
    assert!(
        transaction.operations[0]
            .amount
            .as_ref()
            .unwrap()
            .value
            .negative
    );
    assert_eq!(
        transaction.operations[1]
            .related_operations
            .as_ref()
            .map(Vec::len),
        None
    );
    let TransactionMetadata::Transaction(details) = transaction.metadata else {
        panic!("a transfer");
    };
    assert_eq!(
        (details.nonce, details.fee, details.position),
        (1, 40_562_500_000_000_000, None)
    );
    assert_eq!(details.witness.unwrap()[0].signature_length, 3309);
    assert_eq!(details.memo, "invoice 1042");
}

#[test]
fn the_mempool_pages_by_offset() {
    let api = api();
    let call = api.mempool(Paging::first());
    sends(&call, "/mempool", "mempool.request.json");
    let page = call.decode(&answer("mempool.answer.json")).unwrap();
    loses_nothing("mempool.answer.json", &page);
    assert_eq!(
        (page.total_count, page.next_paging(Paging::first())),
        (1, None)
    );

    let two = Paging::new(0, 2).unwrap();
    let first: MempoolPage = api
        .mempool(two)
        .decode(&answer("mempool.page.answer.json"))
        .unwrap();
    let next = first.next_paging(two).unwrap();
    assert_eq!((next.offset(), next.limit()), (2, 2));
    let last = api
        .mempool(next)
        .decode(&answer("mempool.last-page.answer.json"))
        .unwrap();
    assert_eq!(last.next_paging(next), None);
    // A page larger than asked for, or one that does not continue where it should, is refused.
    let one = Paging::new(0, 1).unwrap();
    assert!(
        api.mempool(one)
            .decode(&answer("mempool.page.answer.json"))
            .is_err()
    );
    assert!(
        api.mempool(two)
            .decode(&answer("mempool.last-page.answer.json"))
            .is_err()
    );
    for (offset, limit) in [(1_000_001, 1), (0, 0), (0, 101)] {
        assert!(Paging::new(offset, limit).is_err());
    }
    assert!(Paging::new(1_000_000, 100).is_ok());
}

#[test]
fn accounts_balances_and_nonces() {
    let api = api();
    let call = api.account_balance(ALICE, None, &[]).unwrap();
    sends(&call, "/account/balance", "account-balance.request.json");
    let balance = call.decode(&answer("account-balance.answer.json")).unwrap();
    loses_nothing("account-balance.answer.json", &balance);
    assert_eq!(
        balance.balances[0].value.non_negative(),
        Some(60_000_000_000_000_000_000_000_000)
    );
    assert_eq!((balance.metadata.nonce, balance.metadata.exists), (0, true));

    let call = api.account_all_balances(BOB, None, &[]).unwrap();
    sends(
        &call,
        "/account/all-balances",
        "account-all-balances.request.json",
    );
    let all = call
        .decode(&answer("account-all-balances.answer.json"))
        .unwrap();
    loses_nothing("account-all-balances.answer.json", &all);
    assert_eq!(all.account_balances[0].balance_type, "spendable");

    // An address may be given in capitals; the request carries it in lower case.
    let upper = api
        .account_details(&ALICE.to_ascii_uppercase(), false)
        .unwrap();
    sends(&upper, "/account/details", "account-details.request.json");
    let details = upper
        .decode(&answer("account-details.answer.json"))
        .unwrap();
    loses_nothing("account-details.answer.json", &details);
    assert_eq!(
        (details.nonce, details.mempool_nonce, details.next_nonce()),
        (0, 1, Some(2))
    );
    // Nonce 1 of this account is in the pool, so its next transaction is nonce 2 and carries no
    // key although nothing is on record yet.
    assert!(!details.next_carries_key() && details.authentication.state == AuthState::None);
    let fresh: iceroot_sdk_api::v2::AccountDetails =
        serde_json::from_slice(&bytes("account-details.new.answer.json")).unwrap();
    assert!(fresh.next_carries_key() && fresh.next_nonce() == Some(1));

    let validator = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";
    let call = api.account_details(validator, false).unwrap();
    sends(
        &call,
        "/account/details",
        "account-details.full.request.json",
    );
    let full = call
        .decode(&answer("account-details.full.answer.json"))
        .unwrap();
    loses_nothing("account-details.full.answer.json", &full);
    let keys = api.account_details(validator, true).unwrap();
    let body: Value = serde_json::from_str(keys.request().body().unwrap()).unwrap();
    assert_eq!(body["include_keys"], json!(true));
    assert_eq!(full.next_nonce(), Some(10));
    assert!(!full.next_carries_key());
    assert_eq!(full.authentication.members.as_ref().map(Vec::len), Some(3));
    assert_eq!(full.vote.as_ref().unwrap()[0].basis_points, 10_000);
    assert_eq!(full.validator.as_ref().unwrap().status, "active");

    // Pending transactions of the account in the pool count too; those of others do not.
    let pooled = api
        .mempool_transaction(hash(POOL_TX), false)
        .decode(&answer("mempool-transaction.answer.json"))
        .unwrap()
        .transaction;
    // Hand-written from the specification: the pooled transaction at nonce 5, and one sent by
    // the other account of the examples.
    let pooled_at = |fixture: &str, id: &str| {
        api.mempool_transaction(hash(id), false)
            .decode(&answer(fixture))
            .unwrap()
            .transaction
    };
    let ahead = pooled_at(
        "mempool-transaction.nonce-five.answer.json",
        "d3da6f976d3a2ada5523315079f9c02c07b178e1b88ba80e04617e1a4f6e1a5e",
    );
    let other = pooled_at(
        "mempool-transaction.other-sender.answer.json",
        "b41166361c16daa917703f61e3817539b6515d0e4d92a686b20f8681794b25aa",
    );
    assert_eq!(details.next_nonce_with(&[pooled.clone(), ahead]), Some(6));
    assert_eq!(details.next_nonce_with(&[other]), Some(2));
    let mut used_up = details.clone();
    used_up.mempool_nonce = u64::MAX;
    assert_eq!(used_up.next_nonce(), None);
}

#[test]
fn an_account_answer_is_the_one_asked_for() {
    let api = api();
    let wrong = answer("account-details.new.answer.json");
    let err = api.account_details(ALICE, false).unwrap().decode(&wrong);
    assert!(matches!(err, Err(Error::BadResponse { .. })));
    let fresh = "tice1vpskycmyv4nxw6rfdf4kcmtwdac8zunnw36hvamc09a8klra0elsnp9sg8";
    let details = api
        .account_details(fresh, false)
        .unwrap()
        .decode(&wrong)
        .unwrap();
    assert_eq!((details.exists, details.next_nonce()), (false, Some(1)));
    // Currencies asked for are the currencies answered, in order.
    let mut other = iceroot_sdk_api::v2::Currency::root();
    other.metadata.asset_id = Hash32::from_bytes([0x11; 32]);
    let root = iceroot_sdk_api::v2::Currency::root();
    let ask = |currencies: &[_]| api.account_balance(ALICE, None, currencies).unwrap();
    assert!(
        ask(std::slice::from_ref(&root))
            .decode(&answer("account-balance.answer.json"))
            .is_ok()
    );
    assert!(
        ask(&[other])
            .decode(&answer("account-balance.answer.json"))
            .is_err()
    );
    // An address of another network, or in mixed case, is not sent.
    for bad in [
        "",
        "ice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujq",
        "tice1Wehry",
        "tice1",
        "x tice1ab",
    ] {
        assert!(api.account_details(bad, false).is_err(), "{bad:?}");
        assert!(api.account_balance(bad, None, &[]).is_err());
    }
}

#[test]
fn a_relay_of_another_chain_is_refused_before_anything_else_is_used() {
    let relay = Unchecked::new(pin(), "iceroot-devnet").unwrap();
    for (fixture, wrong) in [
        ("network-configuration.other-chain-id.answer.json", "chain"),
        ("network-configuration.other-genesis.answer.json", "genesis"),
        ("network-configuration.other-network.answer.json", "network"),
    ] {
        let err = relay.configuration().decode(&answer(fixture)).unwrap_err();
        let Error::WrongChain(mismatch) = err else {
            panic!("{fixture}: {err:?}")
        };
        match (wrong, mismatch) {
            (
                "chain",
                ChainMismatch::ChainId {
                    expected: 27668,
                    actual: 27669,
                },
            )
            | ("network", ChainMismatch::Network { .. }) => {}
            ("genesis", ChainMismatch::GenesisHash { expected, actual }) => {
                assert_eq!((expected.as_str(), &actual[..4]), (GENESIS, "5c97"));
            }
            (_, other) => panic!("{fixture}: {other:?}"),
        }
    }
    // The configuration of one relay does not make the client of another.
    let other: Configuration =
        serde_json::from_slice(&bytes("network-configuration.other-chain-id.answer.json")).unwrap();
    assert!(matches!(relay.accept(&other), Err(Error::WrongChain(_))));

    // A client made for the right relay is not fooled by an answer of the other chain either.
    let api = api();
    for fixture in [
        "network-status.other-chain-id.answer.json",
        "network-status.other-genesis.answer.json",
    ] {
        let err = api.status().decode(&answer(fixture));
        assert!(matches!(err, Err(Error::WrongChain(_))), "{fixture}");
    }
}

#[test]
fn every_stamped_route_holds_the_relay_to_the_pinned_chain() {
    // Hand-written from the specification: the example answer of each route, stamped with the
    // genesis block of another chain, a well-formed answer that breaks one stated rule.
    let api = api();
    let asked = [FeeQuery {
        operation: "TRANSFER".into(),
        size: 5426,
        signatures: 1,
        units: None,
    }];
    let refused = |result: Result<(), Error>| match result {
        Err(Error::WrongChain(ChainMismatch::GenesisHash { expected, actual })) => {
            assert_eq!((expected.as_str(), &actual[..4]), (GENESIS, "5c97"));
        }
        other => panic!("{other:?}"),
    };
    refused(
        api.fees(&asked)
            .unwrap()
            .decode(&answer("network-fees.other-genesis.answer.json"))
            .map(drop),
    );
    refused(
        api.account_balance(ALICE, None, &[])
            .unwrap()
            .decode(&answer("account-balance.other-genesis.answer.json"))
            .map(drop),
    );
    refused(
        api.account_all_balances(BOB, None, &[])
            .unwrap()
            .decode(&answer("account-all-balances.other-genesis.answer.json"))
            .map(drop),
    );
    refused(
        api.account_details(ALICE, false)
            .unwrap()
            .decode(&answer("account-details.other-genesis.answer.json"))
            .map(drop),
    );
}

#[test]
fn a_first_contact_pins_what_the_first_relay_says_and_holds_the_rest_to_it() {
    let learn = |pin: ChainPin| {
        let relay = Unchecked::new(pin, "iceroot-devnet").unwrap();
        let read = relay
            .configuration()
            .decode(&answer("network-configuration.answer.json"));
        relay.accept(&read.unwrap()).unwrap()
    };
    for start in [
        ChainPin::unpinned(),
        ChainPin::new(Some(27668), None).unwrap(),
    ] {
        let api = learn(start);
        assert_eq!(api.pin().chain_id(), Some(27668));
        assert_eq!(api.pin().genesis_hash(), Some(*hash(GENESIS).as_bytes()));
        // The next relay is held to what was learned.
        let second = Unchecked::new(*api.pin(), "iceroot-devnet").unwrap();
        let other = answer("network-configuration.other-genesis.answer.json");
        assert!(matches!(
            second.configuration().decode(&other),
            Err(Error::WrongChain(_))
        ));
    }
    assert!(ChainPin::new(Some(0), None).is_err());
    for name in ["", "Iceroot", "a b", &"a".repeat(65)] {
        assert!(Unchecked::new(pin(), name).is_err(), "{name:?}");
    }
}

#[test]
fn a_rate_limit_is_a_value_for_the_transport() {
    let api = api();
    let limited = Response::new(429, bytes("rate-limited.answer.json"));
    let err = api.status().decode(&limited).unwrap_err();
    assert_eq!(
        err,
        Error::RateLimited {
            retry_after: Some(Duration::from_secs(60))
        }
    );
    assert!(err.is_retryable());
    assert_eq!(err.code(), "RateLimited");
    // Without the body's wait, the header's.
    let by_header = Response::new(429, bytes("error-rate-limited-no-wait.answer.json"))
        .with_header("retry-after", "30");
    let err = api.status().decode(&by_header).unwrap_err();
    assert_eq!(
        err,
        Error::RateLimited {
            retry_after: Some(Duration::from_secs(30))
        }
    );
    let no_wait = Response::new(429, bytes("error-rate-limited-no-wait.answer.json"));
    let unsaid = api.status().decode(&no_wait).unwrap_err();
    assert_eq!(unsaid, Error::RateLimited { retry_after: None });
    // The same call is sent again once the transport has waited.
    let call = api.status();
    assert!(call.decode(&limited).is_err());
    assert!(call.decode(&answer("network-status.answer.json")).is_ok());
}

#[test]
fn the_nodes_errors_are_typed() {
    let api = api();
    let read = |status: u16, fixture: &str| {
        api.block(PartialBlockIdentifier::default(), false)
            .decode(&Response::new(status, bytes(fixture)))
            .unwrap_err()
    };
    let Error::Node(missing) = read(404, "error-block-not-found.answer.json") else {
        panic!()
    };
    assert_eq!(
        (missing.code, missing.status, missing.retriable),
        (ErrorCode::BlockNotFound, 404, true)
    );
    assert!(Error::Node(missing).is_retryable());
    let Error::Node(refused) = read(400, "error-invalid-request.answer.json") else {
        panic!()
    };
    assert_eq!(refused.code, ErrorCode::InvalidRequest);
    assert_eq!(
        (refused.refusal.as_deref(), refused.field.as_deref()),
        (Some("unknown_field"), Some("height"))
    );
    let Error::Node(mismatch) = read(400, "error-network-mismatch.answer.json") else {
        panic!()
    };
    assert_eq!(mismatch.code, ErrorCode::NetworkMismatch);
    let Error::Node(syncing) = read(503, "error-node-syncing.answer.json") else {
        panic!()
    };
    assert!(syncing.retriable && syncing.code == ErrorCode::NodeSyncing);
    let Error::Node(elsewhere) = read(501, "error-not-supported.answer.json") else {
        panic!()
    };
    assert_eq!(elsewhere.code, ErrorCode::NotSupported);
    assert_eq!(elsewhere.served_by.as_deref(), Some("indexer"));
    let history = api
        .account_balance(
            ALICE,
            Some(PartialBlockIdentifier {
                index: Some(1),
                hash: None,
            }),
            &[],
        )
        .unwrap()
        .decode(&Response::new(
            400,
            bytes("error-historical-lookup.answer.json"),
        ));
    assert!(
        matches!(history, Err(Error::Node(e)) if e.code == ErrorCode::HistoricalLookupUnsupported)
    );
    // A code this SDK does not list is kept; a message that is not the code's is not believed.
    let later = json!({ "code": 7777, "message": "something_new", "retriable": true }).to_string();
    let err = api.status().decode(&Response::new(500, later)).unwrap_err();
    assert!(matches!(err, Error::Node(e) if e.code == ErrorCode::Unlisted(7777)));
    let wrong = json!({ "code": 2000, "message": "block_missing", "retriable": true }).to_string();
    assert!(matches!(
        api.status().decode(&Response::new(404, wrong)),
        Err(Error::BadResponse { .. })
    ));
}

#[test]
fn paging_and_stamps_must_make_progress_and_name_the_block_asked_for() {
    let api = api();
    // A page that says more remain but holds nothing would never end a paging loop.
    let empty = json!({ "transaction_identifiers": [], "total_count": 10, "next_offset": 0 });
    let page = api
        .mempool(Paging::first())
        .decode(&Response::new(200, empty.to_string()));
    assert!(matches!(page, Err(Error::BadResponse { .. })));
    // An answer for the tip is not an answer for the block asked for.
    let history = PartialBlockIdentifier {
        index: Some(1),
        hash: None,
    };
    let call = api.account_balance(ALICE, Some(history), &[]).unwrap();
    let err = call.decode(&answer("account-balance.answer.json"));
    assert!(matches!(err, Err(Error::BadResponse { .. })));
    let tip = PartialBlockIdentifier {
        index: Some(2),
        hash: Some(hash(TIP)),
    };
    let call = api.account_balance(ALICE, Some(tip), &[]).unwrap();
    assert!(call.decode(&answer("account-balance.answer.json")).is_ok());
    let call = api.account_all_balances(BOB, Some(history), &[]).unwrap();
    assert!(
        call.decode(&answer("account-all-balances.answer.json"))
            .is_err()
    );
}

#[test]
fn the_error_table_decides_whether_to_try_again() {
    let api = api();
    // A body that claims a retry for an error the table never retries is not believed.
    let body = json!({ "code": 1000, "message": "invalid_request", "retriable": true });
    let err = api
        .status()
        .decode(&Response::new(400, body.to_string()))
        .unwrap_err();
    assert!(matches!(&err, Error::Node(e) if !e.retriable && e.status == 400));
    assert!(!err.is_retryable());
}

#[test]
fn an_error_code_must_belong_to_its_http_status() {
    let api = api();
    let decode = |status: u16, body: Value| {
        api.status()
            .decode(&Response::new(status, body.to_string()))
            .unwrap_err()
    };
    let unavailable = json!({ "code": 6001, "message": "unavailable", "retriable": true });
    let rate_limited = json!({ "code": 5000, "message": "rate_limited", "retriable": true });
    let invalid = json!({ "code": 1000, "message": "invalid_request", "retriable": false });
    let missing_block = json!({ "code": 2000, "message": "block_not_found", "retriable": true });

    for (status, body) in [
        (403, unavailable.clone()),
        (405, unavailable.clone()),
        (422, unavailable.clone()),
        (500, unavailable.clone()),
        (403, rate_limited.clone()),
        (500, rate_limited),
        (503, invalid),
        (400, missing_block),
    ] {
        let err = decode(status, body);
        assert!(
            matches!(err, Error::BadResponse { status: got, .. } if got == status),
            "HTTP {status}: {err:?}"
        );
        assert!(!err.is_retryable(), "HTTP {status}");
    }

    // Matching status for a listed retriable code remains retriable `Error::Node`.
    let err = decode(503, unavailable);
    assert!(matches!(
        err,
        Error::Node(ref node) if node.code == ErrorCode::Unavailable && node.retriable
    ));
    assert!(err.is_retryable());

    // HTTP 429 remains `RateLimited`, even with a non-JSON body.
    let plain_429 =
        Response::new(429, b"too many requests".to_vec()).with_header("Retry-After", "5");
    assert_eq!(
        api.status().decode(&plain_429).unwrap_err(),
        Error::RateLimited {
            retry_after: Some(Duration::from_secs(5))
        }
    );

    // Unlisted codes only keep `retriable: true` on 502, 503 and 504.
    let unlisted = json!({ "code": 7777, "message": "something_new", "retriable": true });
    for status in [400, 403, 405, 422, 500, 501] {
        let err = decode(status, unlisted.clone());
        assert!(
            matches!(
                err,
                Error::Node(ref node)
                    if node.code == ErrorCode::Unlisted(7777)
                        && node.status == status
                        && !node.retriable
            ),
            "HTTP {status}: {err:?}"
        );
        assert!(!err.is_retryable(), "HTTP {status}");
    }
    for status in [502, 503, 504] {
        let err = decode(status, unlisted.clone());
        assert!(
            matches!(
                err,
                Error::Node(ref node)
                    if node.code == ErrorCode::Unlisted(7777)
                        && node.status == status
                        && node.retriable
            ),
            "HTTP {status}: {err:?}"
        );
        assert!(err.is_retryable(), "HTTP {status}");
    }
}

#[test]
fn types_keep_the_shapes_of_the_specification() {
    // Every type of the asset group has a name of its own, in both directions.
    for name in [
        "ASSET_CREATE",
        "ASSET_METADATA_UPDATE",
        "AUTHORITY_PROPOSE",
        "AUTHORITY_ACCEPT",
        "AUTHORITY_CANCEL",
        "AUTHORITY_RENOUNCE",
        "TIME_LOCK_TRANSFER",
        "TIME_LOCK_CLAIM",
        "HTLC_LOCK",
        "HTLC_CLAIM",
        "HTLC_REFUND",
        "SWAP",
        "ASSET_EXIT",
    ] {
        let parsed = OperationType::from(name.to_owned());
        assert!(!matches!(parsed, OperationType::Other(_)), "{name}");
        assert_eq!(String::from(parsed), name);
    }
    assert_eq!(OperationType::from("SWAP".to_owned()), OperationType::Swap);
    assert_eq!(String::from(OperationType::NameClaim), "NAME_CLAIM");
    // `EVIDENCE` is a name of its own, in both directions, and never `Other`.
    assert_eq!(
        OperationType::from("EVIDENCE".to_owned()),
        OperationType::Evidence
    );
    assert_eq!(String::from(OperationType::Evidence), "EVIDENCE");
    assert_eq!(
        serde_json::to_value(OperationType::Evidence).unwrap(),
        json!("EVIDENCE")
    );
    // Every operation name of the specification's table of `/network/fees` is a named variant.
    for name in [
        "GENESIS_ISSUE",
        "EVIDENCE",
        "SECOND_KEY_REGISTER",
        "VALIDATOR_REGISTER",
        "TRANSFER",
        "VALIDATOR_RESIGN",
        "BURN",
        "VOTE",
        "KEY_ROTATE",
        "VALIDATOR_UPDATE",
        "MULTISIG_REGISTER",
        "NAME_REGISTER",
        "NAME_CLAIM",
        "SHARE_DECLARE",
        "FEE",
        "REWARD",
        "DONATION",
    ] {
        let kind = OperationType::from(name.to_owned());
        assert!(!matches!(kind, OperationType::Other(_)), "{name}");
        assert_eq!(String::from(kind), name);
    }
    assert_eq!(
        AmountValue::parse("-40562500000000000").unwrap().magnitude,
        40_562_500_000_000_000
    );
    // Types are readable on their own, without the client.
    let status: Status = serde_json::from_slice(&bytes("network-status.answer.json")).unwrap();
    assert_eq!(status.metadata.seats, 1);
    let options: Options = serde_json::from_slice(&bytes("network-options.answer.json")).unwrap();
    assert_eq!(options.allow.operation_types.len(), 16);
    assert_eq!(options.metadata.operations[0].type_name, "TRANSFER");
}

/// The answers written by hand from the specification's field tables (not copied from an
/// example) are well-formed answers of their routes: each is read, and writing it out again
/// gives it back.
#[test]
fn hand_written_from_the_spec_answers_are_read_without_loss() {
    use iceroot_sdk_api::v2::{AccountDetails, MempoolPage, TransactionAnswer};
    let read = |name: &str| bytes(name);
    let transaction: TransactionAnswer =
        serde_json::from_slice(&read("block-transaction.answer.json")).unwrap();
    loses_nothing("block-transaction.answer.json", &transaction);
    for name in ["mempool.page.answer.json", "mempool.last-page.answer.json"] {
        let page: MempoolPage = serde_json::from_slice(&read(name)).unwrap();
        loses_nothing(name, &page);
    }
    for name in [
        "account-details.new.answer.json",
        "account-details.full.answer.json",
    ] {
        let details: AccountDetails = serde_json::from_slice(&read(name)).unwrap();
        loses_nothing(name, &details);
    }
    let full: Configuration =
        serde_json::from_slice(&read("network-configuration.full-milestone.answer.json")).unwrap();
    loses_nothing("network-configuration.full-milestone.answer.json", &full);
    assert_eq!(
        full.milestone["dynamicFees.witnessAllowance"],
        json!({ "ml-dsa-65": 3000 })
    );
}

#[test]
fn sealed_history_keeps_the_account_view_and_the_block_credit() {
    let api = api();
    for name in [
        "sealed-v1/options.unconfigured.relay.json",
        "sealed-v1/options.history.relay.json",
    ] {
        loses_nothing(name, &api.options().decode(&answer(name)).unwrap());
    }
    let at = PartialBlockIdentifier {
        index: Some(2),
        hash: None,
    };
    let read = |file| {
        let result = api.block(at, true).decode(&answer(file)).unwrap();
        loses_nothing(file, &result);
        result.block
    };
    let sealed = read("sealed-v1/block.sealed.json");
    let full = read("sealed-v1/block.full-negotiated.json");
    assert_eq!(sealed.transactions[1..], full.transactions[1..]);
    let transaction = sealed.transactions[0].transaction_identifier.hash;
    let call = api.block_transaction(sealed.block_identifier, transaction, true);
    for (name, block) in [
        ("sealed-v1/block-transaction.sealed.json", &sealed),
        ("sealed-v1/block-transaction.full-negotiated.json", &full),
    ] {
        let result = call.decode(&answer(name)).unwrap();
        loses_nothing(name, &result);
        assert_eq!(result.transaction, block.transactions[0]);
    }
    let mut expected = full.transactions[0].clone();
    let TransactionMetadata::Transaction(details) = &mut expected.metadata else {
        panic!()
    };
    assert!(details.witness.take().is_some() && details.raw.take().is_some());
    assert!(details.carried_key.is_some() && details.size.is_some());
    details.witness_status = Some(iceroot_sdk_api::v2::WitnessStatus::Sealed);
    assert_eq!(expected, sealed.transactions[0]);
}

#[test]
fn every_original_unconfigured_capture_still_decodes() {
    fn capture(n: usize) -> Response {
        let raw = bytes(&format!("sealed-v1/unchanged-off/api-{n}"));
        let (head, body) = raw.split_at(raw.iter().position(|&b| b == b'\n').unwrap() + 1);
        let status = std::str::from_utf8(head)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        Response::new(status.parse().unwrap(), body)
    }
    fn check<T: DeserializeOwned + Serialize>(call: iceroot_sdk_api::v2::Call<T>, n: usize) -> T {
        assert!(!call.request().body().unwrap().contains("history_version"));
        let response = capture(n);
        let read = call.decode(&response).unwrap();
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::from_slice::<Value>(response.body()).unwrap(),
            "capture {n}"
        );
        read
    }
    let list = check(network_list(), 0);
    let relay = Unchecked::new(ChainPin::unpinned(), &list.network_identifiers[0].network).unwrap();
    // This recording has its own genesis. Use the identity in its status for the checked client.
    let status: Status = serde_json::from_slice(capture(2).body()).unwrap();
    let mut configuration: Configuration =
        serde_json::from_slice(&bytes("network-configuration.answer.json")).unwrap();
    configuration.genesis_hash = status.genesis_block_identifier.hash;
    let api = relay.accept(&configuration).unwrap();
    assert_eq!(check(api.options(), 1).history_version(), None);
    check(api.status(), 2);
    check(api.mempool(Paging::first()), 3);
    for height in 1..=4 {
        let n = 1 + height * 3;
        let at = PartialBlockIdentifier {
            index: Some(height as u64),
            hash: None,
        };
        let block = check(api.block(at, true), n).block;
        assert_eq!(block.transactions.len(), 2);
        for (i, row) in block.transactions.iter().enumerate() {
            let call = api.block_transaction(
                block.block_identifier,
                row.transaction_identifier.hash,
                true,
            );
            assert_eq!(check(call, n + i + 1).transaction, *row);
        }
    }
    let err = api
        .block(Default::default(), false)
        .decode(&capture(16))
        .unwrap_err();
    assert!(
        matches!(err, Error::Node(node) if node.is_unknown_field() && node.field.as_deref() == Some("history_version"))
    );
}

#[test]
fn only_an_advertised_version_enables_history_and_only_its_own_refusal_clears_it() {
    let api = api();
    let other = self::api();
    let mut options = value("sealed-v1/options.history.relay.json");
    for (versions, expected) in [
        (json!([2]), None),
        (json!([]), None),
        (json!([1, 2]), Some(1)),
    ] {
        options["history_versions"] = versions;
        api.options()
            .decode(&Response::new(200, options.to_string()))
            .unwrap();
        assert_eq!(api.history_version(), expected);
    }
    let call = api.clone().block(Default::default(), false);
    assert_eq!(other.history_version(), None);
    let err = call
        .decode(&Response::new(
            400,
            bytes("error-invalid-request.answer.json"),
        ))
        .unwrap_err();
    assert!(call.history_retry(&err).is_none());
    assert_eq!(api.history_version(), Some(1));
    let mut refusal = value("sealed-v1/error-history-version-required.json");
    refusal["details"]["field"] = json!("height");
    let err = call
        .decode(&Response::new(400, refusal.to_string()))
        .unwrap_err();
    assert!(call.history_retry(&err).is_none());
    assert_eq!(api.history_version(), Some(1));
    api.options()
        .decode(&answer("sealed-v1/options.unconfigured.relay.json"))
        .unwrap();
    assert_eq!(api.history_version(), None);
}

#[test]
fn history_does_not_relax_witness_requirements_or_allow_sealed_signed_bytes() {
    let api = api();
    let call = api.block(Default::default(), true);
    let full = value("sealed-v1/block.full-negotiated.json");
    for field in ["raw", "witness"] {
        let mut sealed = value("sealed-v1/block.sealed.json");
        sealed["block"]["transactions"][0]["metadata"][field] =
            full["block"]["transactions"][0]["metadata"][field].clone();
        assert!(matches!(
            call.decode(&Response::new(200, sealed.to_string())),
            Err(Error::BadResponse { .. })
        ));
    }
    for field in ["witness", "size"] {
        let mut incomplete = full.clone();
        incomplete["block"]["transactions"][0]["metadata"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(matches!(
            call.decode(&Response::new(200, incomplete.to_string())),
            Err(Error::BadResponse { .. })
        ));
    }
}

#[test]
fn status_accepts_upgrade_required_and_future_sync_stages() {
    let api = api();
    let held_doc = {
        let mut doc = value("network-status.answer.json");
        doc["sync_status"]["stage"] = json!("upgrade_required");
        doc["sync_status"]["synced"] = json!(false);
        doc["metadata"]["unknown_activation"] = json!({
            "height": 3,
            "protocol_version": 2,
            "seats": 3,
            "of": 4,
            "quorum": 3,
            "upgrade_required": true
        });
        doc
    };
    let held = api
        .status()
        .decode(&Response::new(200, held_doc.to_string()))
        .unwrap();
    assert_eq!(held.sync_status.stage, SyncStage::UpgradeRequired);
    assert!(!held.sync_status.synced);
    assert_eq!(serde_json::to_value(&held).unwrap(), held_doc);

    let future_doc = {
        let mut doc = value("network-status.answer.json");
        doc["sync_status"]["stage"] = json!("catching_up_headers");
        doc["sync_status"]["synced"] = json!(false);
        doc
    };
    let future = api
        .status()
        .decode(&Response::new(200, future_doc.to_string()))
        .unwrap();
    assert_eq!(
        future.sync_status.stage,
        SyncStage::Other("catching_up_headers".to_owned())
    );
    assert_eq!(serde_json::to_value(&future).unwrap(), future_doc);
}

#[test]
fn transaction_details_keep_asset_totals() {
    let api = api();
    let genesis = BlockIdentifier {
        index: 1,
        hash: hash(GENESIS),
    };
    let tx_id = hash("11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c");
    let call = api.block_transaction(genesis, tx_id, false);

    // Non-empty `asset_totals` ordered by ascending asset id (`packages/api/src/facts.rs`).
    let root_total = json!({
        "currency": {
            "symbol": "ROOT",
            "decimals": 18,
            "metadata": { "asset_id": "00".repeat(32) }
        },
        "issued": "0",
        "burned": "0",
        "exited": "0",
        "outflow": "25",
        "inflow": "25"
    });
    let gold_total = json!({
        "currency": {
            "symbol": "GLD",
            "decimals": 6,
            "metadata": { "asset_id": "22".repeat(32) }
        },
        "issued": "1000",
        "burned": "0",
        "exited": "0",
        "outflow": "100",
        "inflow": "1000"
    });
    let mut with_totals = value("block-transaction.answer.json");
    with_totals["transaction"]["metadata"]["asset_totals"] = json!([root_total, gold_total]);
    let decoded = call
        .decode(&Response::new(200, with_totals.to_string()))
        .unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), with_totals);
    let TransactionMetadata::Transaction(details) = &decoded.transaction.metadata else {
        panic!("not a transaction");
    };
    let totals = details.asset_totals.as_ref().unwrap();
    assert_eq!(totals.len(), 2);
    assert_eq!((totals[0].outflow, totals[0].inflow), (25, 25));
    assert_eq!((totals[1].issued, totals[1].inflow), (1000, 1000));

    // Empty `asset_totals: []` (emitted on post-activation transfers) is distinct from absent.
    let mut empty_totals = value("block-transaction.answer.json");
    empty_totals["transaction"]["metadata"]["asset_totals"] = json!([]);
    let decoded_empty = call
        .decode(&Response::new(200, empty_totals.to_string()))
        .unwrap();
    assert_eq!(serde_json::to_value(&decoded_empty).unwrap(), empty_totals);

    // Out-of-order `asset_totals` (higher asset id first) is refused.
    let mut reversed = value("block-transaction.answer.json");
    reversed["transaction"]["metadata"]["asset_totals"] = json!([gold_total, root_total]);
    assert!(matches!(
        call.decode(&Response::new(200, reversed.to_string())),
        Err(Error::BadResponse { .. })
    ));
}

#[test]
fn a_non_empty_page_cannot_run_past_the_total() {
    let api = api();
    let entries = |count: usize| -> Vec<Value> {
        (0..count)
            .map(|n| json!({ "hash": format!("{n:064x}") }))
            .collect()
    };
    // Offset 90 with 20 entries runs past total 100 even when next_offset is absent.
    let overflow = json!({
        "transaction_identifiers": entries(20),
        "total_count": 100
    });
    let page = api
        .mempool(Paging::new(90, 20).unwrap())
        .decode(&Response::new(200, overflow.to_string()));
    assert!(
        matches!(page, Err(Error::BadResponse { .. })),
        "expected BadResponse for offset 90 + 20 > total 100, got {page:?}"
    );
    // Offset past the end with entries contradicts the total.
    let past_end = json!({
        "transaction_identifiers": entries(5),
        "total_count": 50
    });
    let page = api
        .mempool(Paging::new(100, 10).unwrap())
        .decode(&Response::new(200, past_end.to_string()));
    assert!(
        matches!(page, Err(Error::BadResponse { .. })),
        "expected BadResponse for offset 100 + 5 > total 50, got {page:?}"
    );
    // Non-empty page against total 0 is refused.
    let zero_total = json!({
        "transaction_identifiers": entries(1),
        "total_count": 0
    });
    assert!(matches!(
        api.mempool(Paging::new(0, 10).unwrap())
            .decode(&Response::new(200, zero_total.to_string())),
        Err(Error::BadResponse { .. })
    ));
    // An offset past the end with an empty page is valid, as is an exact boundary page.
    let empty_past_end = json!({
        "transaction_identifiers": [],
        "total_count": 50
    });
    assert!(
        api.mempool(Paging::new(100, 10).unwrap())
            .decode(&Response::new(200, empty_past_end.to_string()))
            .unwrap()
            .transaction_identifiers
            .is_empty()
    );
    let exact_end = json!({
        "transaction_identifiers": entries(10),
        "total_count": 100
    });
    assert_eq!(
        api.mempool(Paging::new(90, 20).unwrap())
            .decode(&Response::new(200, exact_end.to_string()))
            .unwrap()
            .transaction_identifiers
            .len(),
        10
    );
}

#[test]
fn all_balances_must_hold_the_asked_currencies_each_once() {
    let api = api();
    let root_id = "00".repeat(32);
    let gold_id = "11".repeat(32);
    let silver_id = "22".repeat(32);
    let currency = |symbol: &str, decimals: u32, id: &str| Currency {
        symbol: symbol.to_owned(),
        decimals,
        metadata: CurrencyMetadata { asset_id: hash(id) },
    };
    let root = currency("ROOT", 18, &root_id);
    let gold = currency("GOLD", 6, &gold_id);
    let amount = |value: &str, symbol: &str, decimals: u32, id: &str| {
        json!({
            "value": value,
            "currency": {
                "symbol": symbol,
                "decimals": decimals,
                "metadata": { "asset_id": id }
            }
        })
    };
    let root_amt = amount("40000000000000000000000000", "ROOT", 18, &root_id);
    let gold_amt = amount("1000", "GOLD", 6, &gold_id);
    let silver_amt = amount("500", "SLV", 6, &silver_id);
    let with_groups = |groups: Value| {
        let mut doc = value("account-all-balances.answer.json");
        doc["account_balances"] = groups;
        Response::new(200, doc.to_string())
    };

    // Valid fixture answers: unfiltered and matching [ROOT].
    assert!(
        api.account_all_balances(BOB, None, &[])
            .unwrap()
            .decode(&answer("account-all-balances.answer.json"))
            .is_ok()
    );
    assert!(
        api.account_all_balances(BOB, None, std::slice::from_ref(&root))
            .unwrap()
            .decode(&answer("account-all-balances.answer.json"))
            .is_ok()
    );
    // Valid multi-asset filtered answer.
    let two_asked = api
        .account_all_balances(BOB, None, &[root.clone(), gold.clone()])
        .unwrap();
    assert!(
        two_asked
            .decode(&with_groups(json!([
                { "balance_type": "spendable", "balances": [root_amt, gold_amt] }
            ])))
            .is_ok()
    );
    // Valid real-node answer when locks are in force: lock groups are unfiltered by currencies.
    assert!(
        api.account_all_balances(BOB, None, std::slice::from_ref(&root))
            .unwrap()
            .decode(&with_groups(json!([
                { "balance_type": "spendable", "balances": [root_amt], "metadata": {} },
                { "balance_type": "locked_as_sender", "balances": [gold_amt], "metadata": {} },
                {
                    "balance_type": "locked_as_recipient",
                    "balances": [silver_amt],
                    "metadata": { "claimable_now": [] }
                }
            ])))
            .is_ok()
    );

    // Wrong currency: asked for GOLD, relay answered ROOT.
    let wrong = api
        .account_all_balances(BOB, None, std::slice::from_ref(&gold))
        .unwrap()
        .decode(&answer("account-all-balances.answer.json"));
    assert!(
        matches!(wrong, Err(Error::BadResponse { .. })),
        "expected BadResponse for wrong currency, got {wrong:?}"
    );
    // Dropped currency: asked for [ROOT, GOLD], relay answered [ROOT].
    assert!(matches!(
        two_asked.decode(&answer("account-all-balances.answer.json")),
        Err(Error::BadResponse { .. })
    ));
    // Substituted currency: asked for [ROOT, GOLD], relay answered [ROOT, SLV].
    assert!(matches!(
        two_asked.decode(&with_groups(json!([
            { "balance_type": "spendable", "balances": [root_amt, silver_amt] }
        ]))),
        Err(Error::BadResponse { .. })
    ));
    // Reordered currencies: asked for [ROOT, GOLD], relay answered [GOLD, ROOT].
    assert!(matches!(
        two_asked.decode(&with_groups(json!([
            { "balance_type": "spendable", "balances": [gold_amt, root_amt] }
        ]))),
        Err(Error::BadResponse { .. })
    ));
    // Duplicate currency when filtered.
    assert!(matches!(
        two_asked.decode(&with_groups(json!([
            { "balance_type": "spendable", "balances": [root_amt, root_amt] }
        ]))),
        Err(Error::BadResponse { .. })
    ));
    assert!(matches!(
        api.account_all_balances(BOB, None, std::slice::from_ref(&root))
            .unwrap()
            .decode(&with_groups(json!([
                { "balance_type": "spendable", "balances": [root_amt, root_amt] }
            ]))),
        Err(Error::BadResponse { .. })
    ));
    // Duplicate currency or missing ROOT when unfiltered.
    let unfiltered = api.account_all_balances(BOB, None, &[]).unwrap();
    for bad in [
        json!([{ "balance_type": "spendable", "balances": [root_amt, root_amt] }]),
        json!([{ "balance_type": "spendable", "balances": [root_amt, gold_amt, gold_amt] }]),
        json!([{ "balance_type": "spendable", "balances": [gold_amt] }]),
        json!([{ "balance_type": "spendable", "balances": [] }]),
        // Empty account_balances list or missing spendable group.
        json!([]),
        json!([{ "balance_type": "locked_as_sender", "balances": [gold_amt] }]),
        // Duplicate balance_type groups.
        json!([
            { "balance_type": "spendable", "balances": [root_amt] },
            { "balance_type": "spendable", "balances": [root_amt] }
        ]),
        json!([
            { "balance_type": "spendable", "balances": [root_amt] },
            { "balance_type": "locked_as_sender", "balances": [gold_amt] },
            { "balance_type": "locked_as_sender", "balances": [silver_amt] }
        ]),
        // Duplicate asset inside a locked group.
        json!([
            { "balance_type": "spendable", "balances": [root_amt] },
            { "balance_type": "locked_as_sender", "balances": [gold_amt, gold_amt] }
        ]),
    ] {
        assert!(
            matches!(
                unfiltered.decode(&with_groups(bad.clone())),
                Err(Error::BadResponse { .. })
            ),
            "expected BadResponse for {bad}"
        );
    }
}
