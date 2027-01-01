//! The declaration memo, the facts shown beside a name and the vote snapshot of the indexer's
//! pages, through the bindings' JSON surface.
//!
//! The memos are plain strings judged by the specification's grammar (the rule tests need no
//! key, signature or encoded byte); the pages of the snapshot are the recorded answers of the
//! indexer client, cut into pages at a validator boundary.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use iceroot_sdk_bindings::BindingError;
use iceroot_sdk_bindings::id::facts::{
    declaration_build, declaration_escape, declaration_from_transaction, declaration_parse,
    name_facts, vote_snapshot_from_indexer, vote_snapshot_from_indexer_with_overlays,
    vote_snapshot_from_indexer_with_penalties,
};
use iceroot_sdk_bindings::vote::vote_call;
use serde_json::{Value, json};

const EXAMPLEVAL: &str = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";

fn fixture(name: &str) -> String {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../iceroot-sdk-api/tests/fixtures/v2");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

fn value(name: &str) -> Value {
    serde_json::from_str(&fixture(name)).unwrap()
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn fails<T: std::fmt::Debug>(result: Result<T, BindingError>) -> BindingError {
    result.unwrap_err()
}

// ---- the declaration memo ----

#[test]
fn a_memo_is_read_as_the_declaration_it_makes() {
    let full = declaration_parse(
        "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE",
    )
    .unwrap();
    assert_eq!(
        json_of(&full),
        json!({
            "operator": "Example Operator", "host": "Example Hosting", "country": "DE",
            "complete": true
        })
    );
    // Fields in any order, and a field left out is absent and makes it incomplete.
    assert_eq!(
        json_of(&declaration_parse("iceroot:decl:v1 country=DE operator=Acme").unwrap()),
        json!({ "operator": "Acme", "country": "DE", "complete": false })
    );
    assert_eq!(
        json_of(&declaration_parse("iceroot:decl:v1").unwrap()),
        json!({ "complete": false })
    );
    // A value with a multi-byte character, escaped by byte.
    assert_eq!(
        json_of(&declaration_parse("iceroot:decl:v1 operator=Z%C3%BCrich").unwrap()),
        json!({ "operator": "Zürich", "complete": false })
    );
}

#[test]
fn a_memo_that_breaks_a_rule_is_unparsed_and_says_which() {
    let refused = |memo: &str, details: Value| {
        let error = fails(declaration_parse(memo));
        assert_eq!(error.code(), "InvalidDeclaration", "{memo}");
        assert_eq!(error.details(), &details, "{memo}");
    };
    refused("invoice 1042", json!({ "problem": "prefix" }));
    refused("iceroot:decl:v2 operator=A", json!({ "problem": "prefix" }));
    refused(
        "iceroot:decl:v1 operator=Zürich",
        json!({ "problem": "not-ascii" }),
    );
    refused("iceroot:decl:v1operator=A", json!({ "problem": "grammar" }));
    refused("iceroot:decl:v1 operator", json!({ "problem": "grammar" }));
    refused(
        "iceroot:decl:v1 operator=A b",
        json!({ "problem": "grammar" }),
    );
    refused(
        "iceroot:decl:v1 operator=A%2",
        json!({ "problem": "grammar" }),
    );
    refused(
        "iceroot:decl:v1 website=A",
        json!({ "problem": "unknown-field" }),
    );
    refused(
        "iceroot:decl:v1 host=A host=B",
        json!({ "problem": "duplicate-field", "field": "host" }),
    );
    refused(
        "iceroot:decl:v1 country=de",
        json!({ "problem": "value", "field": "country", "reason": "not-country-code" }),
    );
    refused(
        "iceroot:decl:v1 operator=%20A",
        json!({ "problem": "value", "field": "operator", "reason": "edge-space" }),
    );
    refused(
        "iceroot:decl:v1 operator=A%C2%A0B",
        json!({
            "problem": "value", "field": "operator", "reason": "character", "character": "U+00A0"
        }),
    );
    refused(
        "iceroot:decl:v1 operator=A%00",
        json!({
            "problem": "value", "field": "operator", "reason": "character", "character": "U+0000"
        }),
    );
    refused(
        "iceroot:decl:v1 operator=%FF",
        json!({ "problem": "value", "field": "operator", "reason": "not-utf8" }),
    );
    refused(
        &format!("iceroot:decl:v1 operator={}", "a".repeat(65)),
        json!({ "problem": "value", "field": "operator", "reason": "too-long" }),
    );
    refused(
        &format!("iceroot:decl:v1 operator={}", "a".repeat(250)),
        json!({ "problem": "too-long" }),
    );
}

#[test]
fn a_built_memo_is_read_back_as_the_declaration_it_was_built_from() {
    for declaration in [
        json!({}),
        json!({ "operator": "Example Operator" }),
        json!({ "operator": "Example Operator", "host": "Example Hosting", "country": "DE" }),
        json!({ "host": "a/b?c=d&e", "country": "US" }),
        json!({ "operator": "Zürich Node GmbH", "host": "ホスティング", "country": "CH" }),
        json!({ "operator": "50% off", "host": "~._-" }),
    ] {
        let memo = declaration_build(&declaration.to_string()).unwrap();
        assert!(memo.starts_with("iceroot:decl:v1"), "{memo}");
        assert!(memo.is_ascii() && memo.len() <= 255, "{memo}");
        let mut read = json_of(&declaration_parse(&memo).unwrap());
        let complete = read.as_object_mut().unwrap().remove("complete").unwrap();
        assert_eq!(read, declaration, "{memo}");
        assert_eq!(
            complete,
            json!(
                declaration.get("operator").is_some()
                    && declaration.get("host").is_some()
                    && declaration.get("country").is_some()
            )
        );
    }
    // The memo of the specification's example declaration, written in the order of the fields.
    assert_eq!(
        declaration_build(
            r#"{"country":"DE","host":"Example Hosting","operator":"Example Operator"}"#
        )
        .unwrap(),
        "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE"
    );
}

#[test]
fn a_declaration_that_cannot_be_written_is_refused() {
    let refused = |declaration: Value| {
        let error = fails(declaration_build(&declaration.to_string()));
        assert!(
            matches!(error.code(), "InvalidDeclaration" | "InvalidArgument"),
            "{declaration}: {error}"
        );
        error
    };
    assert_eq!(
        refused(json!({ "country": "de" })).details()["reason"],
        "not-country-code"
    );
    assert_eq!(
        refused(json!({ "operator": "" })).details()["reason"],
        "empty"
    );
    assert_eq!(
        refused(json!({ "operator": " A" })).details()["reason"],
        "edge-space"
    );
    assert_eq!(
        refused(json!({ "operator": "a\u{202e}b" })).details()["reason"],
        "character"
    );
    assert_eq!(
        refused(json!({ "operator": "a".repeat(65) })).details()["reason"],
        "too-long"
    );
    // Three values of 64 bytes written with escapes pass the 255-byte limit.
    let long = json!({
        "operator": "é".repeat(32), "host": "é".repeat(32), "country": "DE"
    });
    assert_eq!(refused(long).details()["problem"], "too-long");
    refused(json!({ "website": "A" }));
    refused(json!({ "operator": 7 }));
    assert_eq!(fails(declaration_build("[]")).code(), "InvalidArgument");
}

#[test]
fn a_text_a_validator_chose_is_shown_escaped() {
    assert_eq!(declaration_escape("Example Operator"), "Example Operator");
    assert_eq!(declaration_escape("a\u{202e}b"), "a\\u{202E}b");
    assert_eq!(
        declaration_escape("line\nbreak\ttab"),
        "line\\u{000A}break\\u{0009}tab"
    );
    assert_eq!(declaration_escape("back\\slash"), "back\\\\slash");
}

#[test]
fn the_memo_of_a_transaction_is_read_back_when_it_has_one() {
    let fixture = value("block-transaction.answer.json");
    // The transaction of the specification's example carries no memo: no declaration.
    assert_eq!(
        declaration_from_transaction(&fixture["transaction"].to_string()).unwrap(),
        None
    );
    // The same transaction with a memo text in the memo field (a plain text edit; no hash, key
    // or signature is touched).
    let mut with_memo = fixture["transaction"].clone();
    with_memo["metadata"]["memo"] =
        json!("iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE");
    let read = declaration_from_transaction(&with_memo.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(
        json_of(&read),
        json!({
            "operator": "Example Operator", "host": "Example Hosting", "country": "DE",
            "complete": true
        })
    );
    // A memo that is no declaration is one that does not apply.
    with_memo["metadata"]["memo"] = json!("invoice 1042");
    let error = fails(declaration_from_transaction(&with_memo.to_string()));
    assert_eq!(error.code(), "InvalidDeclaration");
    assert_eq!(error.details()["problem"], "prefix");
    assert_eq!(
        fails(declaration_from_transaction("{}")).code(),
        "InvalidArgument"
    );
}

// ---- names ----

#[test]
fn the_facts_beside_a_name_are_counted_from_the_block_it_was_read_at() {
    let answer = fixture("name.answer.json");
    let facts = json_of(&name_facts(&answer, Some(8)).unwrap());
    assert_eq!(
        facts,
        json!({
            "name": "exampleval", "address": EXAMPLEVAL,
            "asOf": {
                "index": "2",
                "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe"
            },
            "registrationHeight": "1", "ageBlocks": "1", "transferCount": "0",
            "lastClaimHeight": null, "sinceLastClaimBlocks": null, "validator": true,
            "ageSeconds": "8", "sinceLastClaimSeconds": null
        })
    );
    // With no block time given there is no figure in seconds.
    let blocks = json_of(&name_facts(&answer, None).unwrap());
    assert_eq!(blocks["ageBlocks"], "1");
    assert_eq!(blocks["ageSeconds"], Value::Null);

    // A name claimed twice, the last time at height 1 of an answer read at block 2 (plain
    // numbers of the record changed).
    let mut claimed = value("name.answer.json");
    claimed["name"]["transfer_count"] = json!(2);
    claimed["name"]["last_claim_height"] = json!(2);
    claimed["name"]["validator"] = json!(false);
    let facts = json_of(&name_facts(&claimed.to_string(), Some(8)).unwrap());
    assert_eq!(facts["transferCount"], "2");
    assert_eq!(facts["lastClaimHeight"], "2");
    assert_eq!(facts["sinceLastClaimBlocks"], "0");
    assert_eq!(facts["sinceLastClaimSeconds"], "0");
    assert_eq!(facts["validator"], false);
    assert_eq!(fails(name_facts("{}", None)).code(), "InvalidArgument");
}

// ---- the vote snapshot ----

fn pages_of_two() -> (Value, Value) {
    let both = value("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first["validators"].as_array_mut().unwrap().truncate(1);
    first["next_offset"] = json!(1);
    let mut second = both;
    second["validators"].as_array_mut().unwrap().remove(0);
    (first, second)
}

#[test]
fn an_invalid_snapshot_name_stays_in_the_details() {
    let mut page = value("indexer-validator-snapshot.answer.json");
    page["validators"][0]["name"] = json!("unknown name");
    let error = fails(vote_snapshot_from_indexer(&json!([page]).to_string()));
    assert_eq!(error.code(), "InvalidSnapshot");
    assert!(!error.message().contains("unknown name"));
    assert_eq!(error.details()["name"], "unknown name");
}

#[test]
fn the_pages_of_one_read_make_the_vote_library_snapshot() {
    let one = json!([value("indexer-validator-snapshot.answer.json")]).to_string();
    let snapshot = json_of(&vote_snapshot_from_indexer(&one).unwrap());
    assert_eq!(snapshot["source"], "indexer");
    assert_eq!(snapshot["height"], "238126");
    assert_eq!(snapshot["windowDays"], 30);
    assert_eq!(snapshot["seats"], 1);
    assert_eq!(snapshot["blockTimeSeconds"], 8);
    let record = &snapshot["records"][0];
    assert_eq!(record["name"], "exampleval");
    assert_eq!(record["address"], EXAMPLEVAL);
    assert_eq!(record["rank"], 1);
    assert_eq!(record["seated"], true);
    assert_eq!(record["status"], "active");
    assert_eq!(record["voters"], 3);
    assert_eq!(record["production"]["assigned"], 6003);
    assert_eq!(record["declarations"]["operator"], "Example Operator");
    assert_eq!(record["declarations"]["hosting"], "Example Hosting");
    assert_eq!(record["declarations"]["country"], "DE");
    assert_eq!(record["declarations"]["complete"], true);
    assert_eq!(record["payouts"]["perUnitWeight"], "169700");

    // Two pages of one read join to the snapshot of the answer that held both.
    let (first, second) = pages_of_two();
    let joined = vote_snapshot_from_indexer(&json!([first, second]).to_string()).unwrap();
    let whole = vote_snapshot_from_indexer(
        &json!([value("indexer-validator-snapshot.two.answer.json")]).to_string(),
    )
    .unwrap();
    assert_eq!(joined, whole);
    let two = json_of(&whole);
    assert_eq!(two["records"].as_array().unwrap().len(), 2);
    // The resigned validator is kept, with its account and no seat.
    assert_eq!(two["records"][1]["name"], "zzval");
    assert_eq!(two["records"][1]["status"], "resigned-permanent");
    assert_eq!(two["records"][1]["seated"], false);
}

#[test]
fn the_snapshot_of_the_pages_is_what_the_vote_library_reads() {
    let (first, second) = pages_of_two();
    let snapshot = vote_snapshot_from_indexer(&json!([first, second]).to_string()).unwrap();
    // The core module's vote functions take this JSON: the library validates it, and it knows
    // the resigned validator's account cannot vote.
    vote_call("validateSnapshot", &snapshot, "", "").unwrap();
    assert_eq!(
        vote_call("voter", &snapshot, EXAMPLEVAL, "").unwrap(),
        "validator"
    );
    let evaluated = json_of(&vote_call("evaluate", &snapshot, "reliability", "").unwrap());
    assert_eq!(evaluated.as_array().unwrap().len(), 2);
}

#[test]
fn pages_that_are_not_the_pages_of_one_read_are_named() {
    let (first, second) = pages_of_two();
    let problem = |pages: Value| {
        let error = fails(vote_snapshot_from_indexer(&pages.to_string()));
        assert_eq!(error.code(), "SnapshotPages");
        error
    };
    assert_eq!(problem(json!([])).details()["problem"], "no-pages");
    // The recorded first page of two alone says two validators and holds one.
    let alone = problem(json!([value(
        "indexer-validator-snapshot.page.answer.json"
    )]));
    assert_eq!(
        alone.details(),
        &json!({ "problem": "incomplete", "held": "1", "total": "2" })
    );
    // The same page twice, and the pages the wrong way round.
    assert_eq!(
        problem(json!([first.clone(), first.clone()])).details()["problem"],
        "out-of-order"
    );
    assert_eq!(
        problem(json!([second.clone(), first.clone()])).details()["problem"],
        "out-of-order"
    );
    // Pages of two blocks (a plain number of the second page's stamp).
    let mut later = second;
    later["block_identifier"]["index"] = json!(238_127);
    assert_eq!(
        problem(json!([first, later])).details()["problem"],
        "mixed-pages"
    );
    assert_eq!(
        fails(vote_snapshot_from_indexer("{}")).code(),
        "InvalidArgument"
    );
    assert_eq!(
        fails(vote_snapshot_from_indexer("[1]")).code(),
        "InvalidArgument"
    );
}

#[test]
fn vote_snapshot_penalties_and_overlays_round_trip_through_vote_call() {
    let one_val = value("indexer-validator-snapshot.answer.json");
    let two_vals = value("indexer-validator-snapshot.two.answer.json");
    let jailed = value("indexer-validator-penalties.answer.json");
    let empty = value("indexer-validator-penalties.empty.answer.json");

    // Omitting penalties (None or "null") leaves penalties: null and emits no-penalty-record.
    let one_pages = json!([one_val]).to_string();
    let plain = vote_snapshot_from_indexer(&one_pages).unwrap();
    assert_eq!(
        vote_snapshot_from_indexer_with_penalties(&one_pages, None).unwrap(),
        plain
    );
    assert_eq!(
        vote_snapshot_from_indexer_with_penalties(&one_pages, Some("null")).unwrap(),
        plain
    );
    assert_eq!(
        vote_snapshot_from_indexer_with_overlays(&one_pages, Some("null")).unwrap(),
        plain
    );
    assert_eq!(json_of(&plain)["records"][0]["penalties"], Value::Null);
    let eval_unknown = json_of(&vote_call("evaluate", &plain, "diversity", "").unwrap());
    assert_eq!(eval_unknown[0]["eligible"], true);
    assert!(
        eval_unknown[0]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "no-penalty-record")
    );

    // Known-empty penalty page sets all flags false (distinct from null), while omitted zzval
    // keeps null.
    let two_pages = json!([two_vals]).to_string();
    let clean_penalties = json!([
        { "validator": { "address": EXAMPLEVAL }, "pages": [empty] }
    ])
    .to_string();
    let clean_snapshot =
        vote_snapshot_from_indexer_with_penalties(&two_pages, Some(&clean_penalties)).unwrap();
    vote_call("validateSnapshot", &clean_snapshot, "", "").unwrap();
    let clean_json = json_of(&clean_snapshot);
    assert_eq!(
        clean_json["records"][0]["penalties"],
        json!({ "jailedInWindow": false, "equivocationInWindow": false, "ever": false })
    );
    assert_eq!(clean_json["records"][1]["penalties"], Value::Null);
    let eval_clean = json_of(&vote_call("evaluate", &clean_snapshot, "diversity", "").unwrap());
    assert!(
        eval_clean[0]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "no-penalties-in-window")
    );
    let eval_clean_new =
        json_of(&vote_call("evaluate", &clean_snapshot, "support-newcomers", "").unwrap());
    assert!(
        eval_clean_new[0]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "no-penalties-ever")
    );

    // Jailed-in-window validator is excluded in every mode.
    let jailed_penalties = json!([
        { "validator": { "name": "exampleval" }, "pages": [jailed] }
    ])
    .to_string();
    let jailed_snapshot =
        vote_snapshot_from_indexer_with_penalties(&one_pages, Some(&jailed_penalties)).unwrap();
    vote_call("validateSnapshot", &jailed_snapshot, "", "").unwrap();
    for mode in [
        "diversity",
        "reliability",
        "maximum-rewards",
        "support-newcomers",
    ] {
        let evaluated = json_of(&vote_call("evaluate", &jailed_snapshot, mode, "").unwrap());
        assert_eq!(evaluated[0]["eligible"], false, "{mode}");
        assert!(
            evaluated[0]["shortfalls"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["kind"] == "penalized-in-window"
                    && s["jailed"] == true
                    && s["equivocation"] == true),
            "{mode}: {evaluated}"
        );
    }

    // Penalty recorded before the 30-day window counts only as "ever".
    let day_ms = 86_400_000_u64;
    let mut old_snap = value("indexer-validator-snapshot.answer.json");
    let old_ts = value("indexer-validator-penalties.answer.json")["penalties"][0]["timestamp"]
        .as_u64()
        .unwrap()
        + 40 * day_ms;
    old_snap["timestamp"] = json!(old_ts);
    let mut old_pen = value("indexer-validator-penalties.answer.json");
    old_pen["timestamp"] = json!(old_ts);
    let old_snapshot = vote_snapshot_from_indexer_with_overlays(
        &json!([old_snap]).to_string(),
        Some(
            &json!({
                "penalties": [{ "validator": { "name": "exampleval" }, "pages": [old_pen] }]
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(
        json_of(&old_snapshot)["records"][0]["penalties"],
        json!({ "jailedInWindow": false, "equivocationInWindow": false, "ever": true })
    );
    let eval_old_div = json_of(&vote_call("evaluate", &old_snapshot, "diversity", "").unwrap());
    assert_eq!(eval_old_div[0]["eligible"], true);
    let eval_old_new =
        json_of(&vote_call("evaluate", &old_snapshot, "support-newcomers", "").unwrap());
    assert_eq!(eval_old_new[0]["eligible"], false);
    assert!(
        eval_old_new[0]["shortfalls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["kind"] == "penalized-ever")
    );

    // check() through vote_call flags a previously selected pick that gets jailed.
    let mut big_page = value("indexer-validator-snapshot.answer.json");
    big_page["seats"] = json!(25);
    let template = big_page["validators"][0].clone();
    let validators: Vec<Value> = (0..25u8)
        .map(|i| {
            let mut v = template.clone();
            v["name"] = json!(format!("val{}", char::from(b'a' + i)));
            v["address"] = json!(format!("tice1addr{:02}", i + 1));
            v["rank"] = json!(u32::from(i) + 1);
            v["seated"] = json!(true);
            v
        })
        .collect();
    big_page["validators"] = Value::Array(validators);
    big_page["total_count"] = json!(25);
    let big_pages = json!([big_page]).to_string();
    let before = vote_snapshot_from_indexer(&big_pages).unwrap();
    let selection = vote_call(
        "select",
        &before,
        &json!({
            "mode": "diversity",
            "account": "tice1holder",
            "count": 20,
            "draw": 0,
            "rules": {
                "minEntries": 20,
                "maxEntries": 53,
                "maxEntryBasisPoints": 500,
                "maxBytes": 1280,
                "names": "lowercase-letters",
                "validatorsMayVote": false
            }
        })
        .to_string(),
        "",
    )
    .unwrap();
    let picked_name = json_of(&selection)["entries"][0]["validator"]
        .as_str()
        .unwrap()
        .to_owned();
    let after = vote_snapshot_from_indexer_with_penalties(
        &big_pages,
        Some(
            &json!([{
                "validator": { "name": picked_name },
                "pages": [value("indexer-validator-penalties.answer.json")]
            }])
            .to_string(),
        ),
    )
    .unwrap();
    let findings = json_of(&vote_call("check", &selection, &after, "").unwrap());
    let flagged: Vec<&Value> = findings
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| !f["shortfalls"].as_array().unwrap().is_empty())
        .collect();
    assert_eq!(flagged.len(), 1);
    assert_eq!(flagged[0]["validator"], picked_name);
    assert!(
        flagged[0]["shortfalls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["kind"] == "penalized-in-window")
    );

    // Refusals: SnapshotPages problem "penalties" and InvalidArgument on unknown fields.
    let unknown_val = fails(vote_snapshot_from_indexer_with_penalties(
        &one_pages,
        Some(
            &json!([{
                "validator": { "name": "ghost" },
                "pages": [value("indexer-validator-penalties.empty.answer.json")]
            }])
            .to_string(),
        ),
    ));
    assert_eq!(unknown_val.code(), "SnapshotPages");
    assert_eq!(unknown_val.details()["problem"], "penalties");

    let extra_overlay = fails(vote_snapshot_from_indexer_with_overlays(
        &one_pages,
        Some(r#"{"unknown":true}"#),
    ));
    assert_eq!(extra_overlay.code(), "InvalidArgument");

    let extra_entry = fails(vote_snapshot_from_indexer_with_penalties(
        &one_pages,
        Some(r#"[{"validator":{"name":"exampleval"},"pages":[],"extra":1}]"#),
    ));
    assert_eq!(extra_entry.code(), "InvalidArgument");
}
