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
    name_facts, vote_snapshot_from_indexer,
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
