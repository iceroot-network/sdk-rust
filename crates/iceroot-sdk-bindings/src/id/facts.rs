//! What a wallet or explorer reads out of the indexer's data without a connection: the
//! declaration memo of a validator, the facts shown beside a name, and the vote library's snapshot
//! built from the pages of the indexer's snapshot route.
//!
//! All of it is pure. Values the bindings make are camelCase with the 64-bit integers as decimal
//! strings; the answers they read are the node's own JSON, as [`super::indexer`] writes them.
//!
//! | Function | In | Out |
//! |---|---|---|
//! | [`declaration_parse`] | a memo | `{ operator?, host?, country?, complete }` |
//! | [`declaration_build`] | `{ operator?, host?, country? }` | the memo |
//! | [`declaration_escape`] | a text a validator chose | the text with its refused characters written as `\u{XXXX}` |
//! | [`declaration_from_transaction`] | a `blockTransaction` answer's transaction | the declaration its memo makes, or nothing |
//! | [`name_facts`] | a `name` answer, the block time | `{ name, address, asOf, registrationHeight, ageBlocks, transferCount, lastClaimHeight, sinceLastClaimBlocks, validator, ageSeconds, sinceLastClaimSeconds }` |
//! | [`vote_snapshot_from_indexer`] | the pages of one read of the snapshot route, in order | the vote library's snapshot |
//!
//! A memo that is not a declaration, or a declaration that cannot be written, is
//! `InvalidDeclaration` with `details.problem`: `prefix`, `too-long`, `not-ascii`, `grammar`,
//! `unknown-field`, `duplicate-field` (with `field`) or `value` (with `field` and `reason`:
//! `empty`, `too-long`, `not-utf8`, `character` with the code point in `character`, `edge-space`,
//! `not-country-code`). Pages that do not make one read of the snapshot are `SnapshotPages` with
//! `details.problem`: `no-pages`, `mixed-pages`, `out-of-order` or `incomplete` (with `held` and
//! `total`), and `other` for a problem a later release adds that this one cannot name; a snapshot the vote library refuses is its own `InvalidSnapshot`.

use iceroot_sdk::api::v2::{
    Declaration, DeclarationField, DeclarationProblem, NameAnswer, SnapshotAnswer, Transaction,
    ValueProblem, escape_for_display,
};
use iceroot_sdk_id::vote::{SnapshotProblem, vote_snapshot};
use serde_json::{Map, Value, json};

use super::{only, problem_details};
use crate::error::{BindingError, Result};
use crate::json;

fn field_name(field: DeclarationField) -> &'static str {
    field.name()
}

fn declaration_error(problem: DeclarationProblem) -> BindingError {
    let (name, extra) = match problem {
        DeclarationProblem::Prefix => ("prefix", json!({})),
        DeclarationProblem::TooLong => ("too-long", json!({})),
        DeclarationProblem::NotAscii => ("not-ascii", json!({})),
        DeclarationProblem::Grammar => ("grammar", json!({})),
        DeclarationProblem::UnknownField => ("unknown-field", json!({})),
        DeclarationProblem::DuplicateField(field) => {
            ("duplicate-field", json!({ "field": field_name(field) }))
        }
        DeclarationProblem::Value { field, problem } => {
            let (reason, character) = match problem {
                ValueProblem::Empty => ("empty", None),
                ValueProblem::TooLong => ("too-long", None),
                ValueProblem::NotUtf8 => ("not-utf8", None),
                ValueProblem::Character(character) => ("character", Some(character)),
                ValueProblem::EdgeSpace => ("edge-space", None),
                ValueProblem::NotCountryCode => ("not-country-code", None),
            };
            let mut extra = json!({ "field": field_name(field), "reason": reason });
            if let (Some(character), Some(object)) = (character, extra.as_object_mut()) {
                object.insert(
                    "character".to_owned(),
                    json!(format!("U+{:04X}", u32::from(character))),
                );
            }
            ("value", extra)
        }
    };
    BindingError::with_details(
        "InvalidDeclaration",
        problem.to_string(),
        problem_details(name, extra),
    )
}

fn declaration_value(declaration: &Declaration) -> Value {
    let mut object = Map::new();
    for (key, value) in [
        ("operator", &declaration.operator),
        ("host", &declaration.host),
        ("country", &declaration.country),
    ] {
        if let Some(text) = value {
            object.insert(key.to_owned(), json!(text));
        }
    }
    object.insert("complete".to_owned(), json!(declaration.complete()));
    Value::Object(object)
}

/// The declaration a memo makes, as JSON `{ operator?, host?, country?, complete }` (a field the
/// memo leaves out is absent), or `InvalidDeclaration`: a memo that breaks a rule is unparsed, it
/// exists in history and does not apply.
pub fn declaration_parse(memo: &str) -> Result<String> {
    let declaration = Declaration::parse(memo).map_err(declaration_error)?;
    Ok(declaration_value(&declaration).to_string())
}

/// The memo of the declaration `declaration` (JSON `{ operator?, host?, country? }`): the prefix,
/// then the fields it states in the order operator, host, country, each value written with `%XX`
/// for every byte outside the unreserved set. [`declaration_parse`] reads it back. A value that
/// breaks the rules of the values, or a memo of more than 255 bytes, is `InvalidDeclaration`.
pub fn declaration_build(declaration: &str) -> Result<String> {
    let object = json::parse_object(declaration, "the declaration")?;
    only(&object, &["operator", "host", "country"], "the declaration")?;
    let text =
        |key: &str| Ok::<_, BindingError>(json::optional_string(&object, key)?.map(str::to_owned));
    Declaration {
        operator: text("operator")?,
        host: text("host")?,
        country: text("country")?,
    }
    .build()
    .map_err(declaration_error)
}

/// `text` safe to show: every character of the categories a declaration refuses (control, format,
/// line and paragraph separators, space separators other than U+0020) is written as `\u{XXXX}`,
/// and a backslash as `\\`. A display shows any text a validator chose through this.
pub fn declaration_escape(text: &str) -> String {
    escape_for_display(text)
}

/// The declaration the memo of `transaction` (a transaction of a `blockTransaction` answer, in
/// the node's JSON) makes: `None` for a transaction with no memo and for a block-level
/// transaction, else the declaration in the form of [`declaration_parse`], or `InvalidDeclaration`
/// when the memo is unparsed. That the sender is a validator's account, and whether this memo is
/// the one that applies, are questions of the chain's history (`validatorDeclarations`).
pub fn declaration_from_transaction(transaction: &str) -> Result<Option<String>> {
    let transaction: Transaction = serde_json::from_str(transaction).map_err(|error| {
        BindingError::argument(format!("the transaction is not an answer: {error}"))
    })?;
    Declaration::from_transaction(&transaction)
        .map(|read| {
            read.map(|declaration| declaration_value(&declaration).to_string())
                .map_err(declaration_error)
        })
        .transpose()
}

/// The facts a display shows about a name, from a `name` answer (JSON, the node's form) as of the
/// block it was read at: `{ name, address, asOf: { index, hash }, registrationHeight, ageBlocks,
/// transferCount, lastClaimHeight, sinceLastClaimBlocks, validator, ageSeconds,
/// sinceLastClaimSeconds }`. The numbers are decimal strings; `lastClaimHeight` and
/// `sinceLastClaimBlocks` are `null` for a name never claimed. The seconds are `null` unless a
/// `block_time_seconds` (the configuration's) is given, and the second of them also for a name
/// never claimed; a name's age counts blocks, so they are the figures for a chain that keeps its
/// block time.
pub fn name_facts(answer: &str, block_time_seconds: Option<u32>) -> Result<String> {
    let answer: NameAnswer = serde_json::from_str(answer)
        .map_err(|error| BindingError::argument(format!("the name is not an answer: {error}")))?;
    let facts = answer.facts();
    let text = |number: Option<u64>| number.map(|number| number.to_string());
    Ok(json!({
        "name": facts.name,
        "address": facts.address,
        "asOf": { "index": facts.as_of.index.to_string(), "hash": facts.as_of.hash.to_hex() },
        "registrationHeight": facts.registration_height.to_string(),
        "ageBlocks": facts.age_blocks.to_string(),
        "transferCount": facts.transfer_count.to_string(),
        "lastClaimHeight": text(facts.last_claim_height),
        "sinceLastClaimBlocks": text(facts.since_last_claim_blocks),
        "validator": facts.validator,
        "ageSeconds": block_time_seconds.and_then(|time| text(facts.age_seconds(time))),
        "sinceLastClaimSeconds": block_time_seconds
            .and_then(|time| text(facts.since_last_claim_seconds(time))),
    })
    .to_string())
}

/// The vote library's snapshot (JSON, the form `voteCall` reads) of one read of the indexer's
/// snapshot route: `pages` is a JSON array of the `validatorSnapshot` answers in order, every page
/// read at the block the first one was read at. Every registered validator is kept, resigned ones
/// included, so the snapshot knows which accounts may not vote. The pages are answers a checked
/// session decoded (`validatorSnapshot` of an accepted indexer): the function judges that they
/// are the pages of one read, and the pin and the stamp were judged when each was decoded.
pub fn vote_snapshot_from_indexer(pages: &str) -> Result<String> {
    let pages: Vec<SnapshotAnswer> = serde_json::from_str(pages).map_err(|error| {
        BindingError::argument(format!("the pages are not snapshot answers: {error}"))
    })?;
    let snapshot = vote_snapshot(&pages).map_err(|problem| match problem {
        SnapshotProblem::NoPages => pages_error("no-pages", &problem, json!({})),
        SnapshotProblem::MixedPages => pages_error("mixed-pages", &problem, json!({})),
        SnapshotProblem::PagesOutOfOrder => pages_error("out-of-order", &problem, json!({})),
        SnapshotProblem::Incomplete { held, total } => pages_error(
            "incomplete",
            &problem,
            json!({ "held": held.to_string(), "total": total.to_string() }),
        ),
        SnapshotProblem::Roster => pages_error("roster", &problem, json!({})),
        SnapshotProblem::Vote(error) => BindingError::from(error),
        _ => pages_error("other", &problem, json!({})),
    })?;
    Ok(crate::vote::snapshot_json(&snapshot))
}

fn pages_error(problem: &str, error: &SnapshotProblem, extra: Value) -> BindingError {
    BindingError::with_details(
        "SnapshotPages",
        error.to_string(),
        problem_details(problem, extra),
    )
}
