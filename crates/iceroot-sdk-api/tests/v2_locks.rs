//! The routes of locks and exits (`/lock`, `/account/locks`, `/asset/exits`), the asset filters of
//! `/asset/list` and the `units` of a fee estimate, against answers written as the API
//! specification shows them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{
    Api, Call, ChainPin, Error, FeeQuery, Hash32, LockKind, LockRole, LockState, Paging, Unchecked,
};
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const TIP: &str = "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe";
const ALICE: &str = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
const BOB: &str = "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye";
const ASSET: &str = "11111111111111111111111111111111111111111111111111111111111111aa";
const LOCK: &str = "22222222222222222222222222222222222222222222222222222222222222bb";
const TX: &str = "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378";

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2");
    std::fs::read(path.join(name)).unwrap()
}

fn hash(text: &str) -> Hash32 {
    Hash32::from_hex(text).unwrap()
}

fn api() -> Api {
    let pin = ChainPin::new(Some(27668), Some(*hash(GENESIS).as_bytes())).unwrap();
    let relay = Unchecked::new(pin, "iceroot-devnet").unwrap();
    let configuration = relay
        .configuration()
        .decode(&Response::new(
            200,
            fixture("network-configuration.answer.json"),
        ))
        .unwrap();
    relay.accept(&configuration).unwrap()
}

fn body<T>(call: &Call<T>) -> Value {
    serde_json::from_str(call.request().body().unwrap()).unwrap()
}

fn ok(value: &Value) -> Response {
    Response::new(200, value.to_string().into_bytes())
}

fn stamp() -> Value {
    json!({ "index": 2, "hash": TIP })
}

fn currency() -> Value {
    json!({ "symbol": "GOLD", "decimals": 6, "metadata": { "asset_id": ASSET } })
}

fn time_lock() -> Value {
    json!({
        "block_identifier": stamp(),
        "timestamp": 1_767_225_608_000_u64,
        "lock": {
            "lock_id": LOCK,
            "kind": "time-lock",
            "currency": currency(),
            "amount": "5000000",
            "sender": ALICE,
            "recipient": BOB,
            "state": "open",
            "created": { "transaction_identifier": { "hash": TX }, "height": 2 },
            "closed": null,
            "secret": null,
            "unlock_slot": 100,
            "unlock_time": 600
        }
    })
}

#[test]
fn a_lock_is_read_by_its_id() {
    let call = api().lock(hash(LOCK));
    assert_eq!(call.request().path(), "/lock");
    assert_eq!(body(&call)["lock_id"], LOCK);
    let answer = call.decode(&ok(&time_lock())).unwrap();
    assert_eq!(answer.lock.kind, LockKind::TimeLock);
    assert_eq!(answer.lock.state, LockState::Open);
    assert_eq!(answer.lock.amount, 5_000_000);
    assert_eq!(answer.lock.unlock_slot, Some(100));
}

#[test]
fn a_missing_lock_is_decoded_as_lock_not_found() {
    let body = json!({
        "code": 2006,
        "message": "lock_not_found",
        "retriable": false,
    });
    let err = api()
        .lock(hash(LOCK))
        .decode(&Response::new(404, body.to_string()))
        .unwrap_err();
    let iceroot_sdk_api::v2::Error::Node(node) = err else {
        panic!("expected Node error, got {err:?}");
    };
    assert_eq!(node.status, 404);
    assert_eq!(node.code, iceroot_sdk_api::v2::ErrorCode::LockNotFound);
    assert_eq!(node.code.code(), 2006);
    assert_eq!(node.code.message(), Some("lock_not_found"));
    assert_eq!(node.code.http_status(), Some(404));
    assert!(!node.retriable);

    // Mismatched status or message for 2006 is rejected as BadResponse.
    assert!(matches!(
        api()
            .lock(hash(LOCK))
            .decode(&Response::new(500, body.to_string())),
        Err(iceroot_sdk_api::v2::Error::BadResponse { status: 500, .. })
    ));
    let wrong_msg = json!({
        "code": 2006,
        "message": "wrong_name",
        "retriable": false,
    });
    assert!(matches!(
        api()
            .lock(hash(LOCK))
            .decode(&Response::new(404, wrong_msg.to_string())),
        Err(iceroot_sdk_api::v2::Error::BadResponse { status: 404, .. })
    ));
}

#[test]
fn a_lock_that_is_not_the_one_asked_or_disagrees_with_itself_is_refused() {
    let call = api().lock(hash(TX));
    assert!(call.decode(&ok(&time_lock())).is_err());

    // Open with a close, a time lock with a hash lock, and a zero amount are all refused.
    let mut closed = time_lock();
    closed["lock"]["closed"] = json!({ "transaction_identifier": { "hash": TX }, "height": 3 });
    assert!(api().lock(hash(LOCK)).decode(&ok(&closed)).is_err());
    let mut mixed = time_lock();
    mixed["lock"]["hash_lock"] = json!(TX);
    assert!(api().lock(hash(LOCK)).decode(&ok(&mixed)).is_err());
    let mut zero = time_lock();
    zero["lock"]["amount"] = json!("0");
    assert!(api().lock(hash(LOCK)).decode(&ok(&zero)).is_err());
}

#[test]
fn a_claimed_hash_lock_shows_its_secret() {
    let answer = json!({
        "block_identifier": stamp(),
        "timestamp": 1_767_225_608_000_u64,
        "lock": {
            "lock_id": LOCK,
            "kind": "htlc",
            "currency": currency(),
            "amount": "7",
            "sender": ALICE,
            "recipient": BOB,
            "state": "claimed",
            "created": { "transaction_identifier": { "hash": TX }, "height": 2 },
            "closed": { "transaction_identifier": { "hash": TX }, "height": 3 },
            "secret": TX,
            "hash_lock": TX,
            "expiry_height": 50,
            "expiry_final": false,
            "safe_claim_until_height": 50
        }
    });
    let read = api().lock(hash(LOCK)).decode(&ok(&answer)).unwrap();
    assert_eq!(read.lock.secret, Some(hash(TX)));
    // A time lock cannot reveal a secret.
    let mut wrong = time_lock();
    wrong["lock"]["state"] = json!("claimed");
    wrong["lock"]["closed"] = answer["lock"]["closed"].clone();
    wrong["lock"]["secret"] = json!(TX);
    assert!(api().lock(hash(LOCK)).decode(&ok(&wrong)).is_err());
}

fn account_locks_answer() -> Value {
    json!({
        "block_identifier": stamp(),
        "timestamp": 1_767_225_608_000_u64,
        "locks": [{
            "lock_id": LOCK,
            "kind": "time-lock",
            "role": "recipient",
            "currency": currency(),
            "amount": "5000000",
            "sender": ALICE,
            "recipient": BOB,
            "claimable_now": false
        }],
        "total_count": 1
    })
}

#[test]
fn the_open_locks_of_an_account_are_read_with_their_filters() {
    let call = api()
        .account_locks(
            BOB,
            Some(LockRole::Recipient),
            Some(LockKind::TimeLock),
            Paging::first(),
        )
        .unwrap();
    assert_eq!(call.request().path(), "/account/locks");
    let sent = body(&call);
    assert_eq!(sent["role"], "recipient");
    assert_eq!(sent["kind"], "time-lock");
    assert_eq!(sent["account_identifier"]["address"], BOB);
    let answer = call.decode(&ok(&account_locks_answer())).unwrap();
    assert_eq!(answer.locks.len(), 1);
    assert!(!answer.locks[0].claimable_now);

    // An entry of the other role, or of another kind, than the one asked is refused.
    let call = api()
        .account_locks(BOB, Some(LockRole::Sender), None, Paging::first())
        .unwrap();
    assert!(call.decode(&ok(&account_locks_answer())).is_err());
    let call = api()
        .account_locks(BOB, None, Some(LockKind::Htlc), Paging::first())
        .unwrap();
    assert!(call.decode(&ok(&account_locks_answer())).is_err());
    // A lock of somebody else's is refused.
    let call = api()
        .account_locks(ALICE, Some(LockRole::Recipient), None, Paging::first())
        .unwrap();
    assert!(call.decode(&ok(&account_locks_answer())).is_err());
    // No filter is sent when none is asked.
    let call = api()
        .account_locks(BOB, None, None, Paging::first())
        .unwrap();
    assert!(body(&call).get("role").is_none());
    assert!(body(&call).get("kind").is_none());
}

#[test]
fn a_locks_page_cannot_run_past_the_total() {
    let mut overflow = account_locks_answer();
    overflow["total_count"] = json!(100);
    let call = api()
        .account_locks(BOB, None, None, Paging::new(100, 10).unwrap())
        .unwrap();
    let result = call.decode(&ok(&overflow));
    assert!(
        matches!(result, Err(Error::BadResponse { .. })),
        "expected BadResponse for offset 100 + 1 > total 100, got {result:?}"
    );
    let mut past_end = account_locks_answer();
    past_end["total_count"] = json!(50);
    let result = call.decode(&ok(&past_end));
    assert!(
        matches!(result, Err(Error::BadResponse { .. })),
        "expected BadResponse for offset 100 + 1 > total 50, got {result:?}"
    );
    let mut empty_past_end = account_locks_answer();
    empty_past_end["locks"] = json!([]);
    empty_past_end["total_count"] = json!(50);
    assert!(call.decode(&ok(&empty_past_end)).unwrap().locks.is_empty());
}

#[test]
fn the_exits_of_an_asset_carry_their_memo() {
    let call = api().asset_exits(hash(ASSET), Paging::first());
    assert_eq!(call.request().path(), "/asset/exits");
    assert_eq!(body(&call)["asset_id"], ASSET);
    let answer = json!({
        "block_identifier": stamp(),
        "timestamp": 1_767_225_608_000_u64,
        "asset_id": ASSET,
        "migrated_out": "40",
        "exits": [{
            "transaction_identifier": { "hash": TX },
            "height": 2,
            "sender": ALICE,
            "amount": "40",
            "memo": { "text": "bridge:0xabc", "hex": "6272696467653a3078616263" }
        }],
        "total_count": 1,
        "note": "the chain does not check the memo or the destination"
    });
    let read = call.decode(&ok(&answer)).unwrap();
    assert_eq!(read.migrated_out, 40);
    assert_eq!(read.exits[0].memo.text, "bridge:0xabc");
    // Another asset than the one asked is refused.
    let other = api().asset_exits(hash(LOCK), Paging::first());
    assert!(other.decode(&ok(&answer)).is_err());
}

#[test]
fn an_exit_whose_memo_text_is_not_its_bytes_is_refused() {
    let call = api().asset_exits(hash(ASSET), Paging::first());
    let decode = |text: &str, hex: &str| {
        call.decode(&ok(&json!({
            "block_identifier": stamp(),
            "timestamp": 1_767_225_608_000_u64,
            "asset_id": ASSET,
            "migrated_out": "40",
            "exits": [{
                "transaction_identifier": { "hash": TX },
                "height": 2,
                "sender": ALICE,
                "amount": "40",
                "memo": { "text": text, "hex": hex }
            }],
            "total_count": 1,
            "note": "the chain does not check the memo or the destination"
        })))
    };
    for (text, hex) in [
        ("", ""),
        ("a", "61"),
        ("0xab", "30786162"),
        ("é\n", "c3a90a"),
    ] {
        assert!(decode(text, hex).is_ok(), "{text:?} {hex}");
    }
    for (text, hex) in [
        ("0xab", "30786163"),
        ("0xab", "307861"),
        ("0xab", "3078616200"),
        ("0xab", ""),
        ("", "30786162"),
        ("0xab", "3078616"),
        ("é", "C3A9"),
        ("ab", "é é"),
    ] {
        let refused = decode(text, hex);
        assert!(
            matches!(refused, Err(Error::BadResponse { .. })),
            "{text:?} {hex}: {refused:?}"
        );
    }
}

#[test]
fn the_asset_list_can_be_filtered_by_creator_and_symbol() {
    let call = api()
        .asset_list_filtered(Paging::first(), Some(ALICE), Some("GOLD"))
        .unwrap();
    assert_eq!(call.request().path(), "/asset/list");
    let sent = body(&call);
    assert_eq!(sent["creator"], ALICE);
    assert_eq!(sent["symbol"], "GOLD");
    // A symbol that cannot exist is refused before anything is sent.
    assert!(
        api()
            .asset_list_filtered(Paging::first(), None, Some(""))
            .is_err()
    );
    assert!(
        api()
            .asset_list_filtered(Paging::first(), None, Some("THIRTEENCHARS"))
            .is_err()
    );
    assert!(
        api()
            .asset_list_filtered(Paging::first(), Some("nonsense"), None)
            .is_err()
    );
}

#[test]
fn a_filtered_asset_list_must_match_its_creator_and_symbol_filters() {
    let native_asset = |id: &str, symbol: &str, creator: &str| {
        json!({
            "currency": {
                "symbol": symbol,
                "decimals": 6,
                "metadata": { "asset_id": id }
            },
            "counters": {
                "issued": "1000",
                "burned": "0",
                "migrated_out": "0",
                "hosted": "1000"
            },
            "supply": "1000",
            "name": "Gold",
            "supply_policy": "fixed",
            "metadata": null,
            "authorities": { "asset": { "holder": creator, "pending": null } },
            "locked": "0",
            "created": {
                "transaction_identifier": { "hash": TX },
                "height": 2,
                "creator": creator
            }
        })
    };
    let root_asset = || {
        json!({
            "currency": {
                "symbol": "ROOT",
                "decimals": 18,
                "metadata": { "asset_id": "00".repeat(32) }
            },
            "counters": {
                "issued": "100000001800000000000000000",
                "burned": "0",
                "migrated_out": "0",
                "hosted": "100000001800000000000000000"
            },
            "supply": "100000001800000000000000000",
            "root": {
                "block_rewards": "1800000000000000000",
                "burned_fees": "0",
                "donations": "90000000000000000"
            }
        })
    };
    let page = |assets: Vec<Value>| {
        let total = assets.len();
        json!({
            "block_identifier": stamp(),
            "timestamp": 1_767_225_608_000_u64,
            "assets": assets,
            "total_count": total
        })
    };
    let gold_by_alice = page(vec![native_asset(ASSET, "GOLD", ALICE)]);
    let gold_by_bob = page(vec![native_asset(ASSET, "GOLD", BOB)]);
    let silver_by_alice = page(vec![native_asset(ASSET, "SILVER", ALICE)]);
    let root_only = page(vec![root_asset()]);
    let empty = page(vec![]);

    // Matching creator (including uppercase input) and matching symbol pass.
    let by_both = api()
        .asset_list_filtered(
            Paging::first(),
            Some(&ALICE.to_ascii_uppercase()),
            Some("GOLD"),
        )
        .unwrap();
    assert_eq!(by_both.decode(&ok(&gold_by_alice)).unwrap().assets.len(), 1);
    assert!(by_both.decode(&ok(&empty)).unwrap().assets.is_empty());
    // Filtering by symbol ROOT alone accepts ROOT.
    let root_symbol = api()
        .asset_list_filtered(Paging::first(), None, Some("ROOT"))
        .unwrap();
    assert_eq!(root_symbol.decode(&ok(&root_only)).unwrap().assets.len(), 1);

    // Wrong creator, ROOT (no creator), or wrong symbol is refused.
    let by_creator = api()
        .asset_list_filtered(Paging::first(), Some(ALICE), None)
        .unwrap();
    let wrong_creator = by_creator.decode(&ok(&gold_by_bob));
    assert!(
        matches!(wrong_creator, Err(Error::BadResponse { .. })),
        "expected BadResponse for wrong creator, got {wrong_creator:?}"
    );
    assert!(matches!(
        by_creator.decode(&ok(&root_only)),
        Err(Error::BadResponse { .. })
    ));
    let by_symbol = api()
        .asset_list_filtered(Paging::first(), None, Some("GOLD"))
        .unwrap();
    assert!(matches!(
        by_symbol.decode(&ok(&silver_by_alice)),
        Err(Error::BadResponse { .. })
    ));
    assert!(matches!(
        by_symbol.decode(&ok(&root_only)),
        Err(Error::BadResponse { .. })
    ));
    assert!(matches!(
        by_both.decode(&ok(&gold_by_bob)),
        Err(Error::BadResponse { .. })
    ));
    assert!(matches!(
        by_both.decode(&ok(&silver_by_alice)),
        Err(Error::BadResponse { .. })
    ));
    assert!(matches!(
        by_both.decode(&ok(&root_only)),
        Err(Error::BadResponse { .. })
    ));
}

#[test]
fn a_fee_estimate_can_ask_for_units() {
    let query = FeeQuery {
        operation: "TIME_LOCK_TRANSFER".to_owned(),
        size: 300,
        signatures: 1,
        units: Some(3),
    };
    let call = api().fees(&[query]).unwrap();
    let sent = body(&call);
    assert_eq!(sent["estimates"][0]["units"], 3);
    let zero = FeeQuery {
        operation: "TIME_LOCK_TRANSFER".to_owned(),
        size: 300,
        signatures: 1,
        units: Some(0),
    };
    assert!(api().fees(&[zero]).is_err());
}

fn details(type_name: &str, body: Value) -> iceroot_sdk_api::v2::TransactionDetails {
    serde_json::from_value(json!({
        "format": 1,
        "type_group": 3,
        "type": 0,
        "type_name": type_name,
        "nonce": "2",
        "sender": ALICE,
        "fee": "1",
        "memo": "",
        "size": 300,
        "body": body,
        "witness": [],
    }))
    .unwrap()
}

#[test]
fn the_bodies_of_the_asset_group_are_read_into_their_types() {
    use iceroot_sdk_api::v2::TypedBody;
    let typed = |name: &str, body: Value| details(name, body).typed_body().unwrap().unwrap();
    let TypedBody::AssetCreate(create) = typed(
        "ASSET_CREATE",
        json!({
            "name": "Gold", "symbol": "GOLD", "decimals": 6, "supply": "1000",
            "metadata": { "uri": "https://example.org/g.json", "content_hash": TX },
            "distribution": [{ "recipient": BOB, "amount": "250" }],
        }),
    ) else {
        panic!("not a creation");
    };
    assert_eq!((create.decimals, create.supply), (6, 1000));
    assert_eq!(create.distribution[0].amount, 250);
    assert_eq!(create.metadata.unwrap().content_hash, hash(TX));
    let TypedBody::TimeLockTransfer(lock) = typed(
        "TIME_LOCK_TRANSFER",
        json!({ "asset_id": ASSET, "entries": [{ "amount": "5", "recipient": BOB, "unlock_slot": 99 }] }),
    ) else {
        panic!("not a time lock");
    };
    assert_eq!(lock.entries[0].unlock_slot, 99);
    let TypedBody::HtlcLock(htlc) = typed(
        "HTLC_LOCK",
        json!({ "asset_id": ASSET, "recipient": BOB, "amount": "7", "hash_lock": TX, "expiry_height": 50 }),
    ) else {
        panic!("not a hash lock");
    };
    assert_eq!(htlc.expiry_height, 50);
    let TypedBody::Swap(swap) = typed(
        "SWAP",
        json!({
            "offer_version": 1, "maker": BOB, "give_asset": ASSET, "give_amount": "10",
            "want_asset": LOCK, "want_amount": "20", "expiry_height": 9, "maker_nonce": "4",
            "offer_witness": [{ "member": 0, "scheme": 2, "signature_length": 3309, "key_id": TX }],
            "offer_id": TX,
        }),
    ) else {
        panic!("not a swap");
    };
    assert_eq!(
        (swap.give_amount, swap.want_amount, swap.maker_nonce),
        (10, 20, 4)
    );
    assert_eq!(swap.offer_witness.len(), 1);
    assert!(matches!(
        typed("VALIDATOR_RESIGN", json!({ "kind": "revoke" })),
        TypedBody::ValidatorResign(_)
    ));
    assert!(matches!(
        typed("AUTHORITY_ACCEPT", json!({ "asset_id": ASSET, "role": 0 })),
        TypedBody::AuthorityAccept(_)
    ));
    // A type outside the group is left to the node's own JSON; a body of the wrong shape is refused.
    assert!(
        details("TRANSFER", json!({}))
            .typed_body()
            .unwrap()
            .is_none()
    );
    assert!(
        details("ASSET_EXIT", json!({ "asset_id": ASSET, "amount": 5 }))
            .typed_body()
            .is_err()
    );
    assert!(
        details("HTLC_CLAIM", json!({ "asset_id": ASSET }))
            .typed_body()
            .is_err()
    );
}
