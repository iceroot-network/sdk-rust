//! The recorded Solar ownership-proof vectors (`vectors/sdk/S08-ownership-proofs.jsonl`, made by
//! the IceRoot Legacy Signer's own format checks and the reference implementation's keys,
//! addresses and signatures) run through this package's public API. A proof made today must
//! verify, and be written, byte for byte as before.
//!
//! With the environment variable `LEGACY_VECTORS_DUMP` set to a path, the test also writes the
//! outcome of every record there, one line each, so that two builds can be compared as files.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::path::{Path, PathBuf};

use heartwood_crypto::utils::hex;
use iceroot_sdk_legacy::address::Address;
use iceroot_sdk_legacy::ownership::{
    self, IceRootAccount, OwnershipProof, ProofExpected, ProofRequest, SolarKey,
};
use iceroot_sdk_legacy::{Aux, Error, ProofProblem};
use serde_json::{Value, json};

const CLASS: &str = "S08-ownership-proofs";

fn vectors_file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/sdk")
        .join(format!("{CLASS}.jsonl"))
}

/// One case: its line, operation, name, input and the oracle's output or error.
struct Record {
    line: usize,
    op: String,
    name: Option<String>,
    input: Value,
    expected: Result<Value, Value>,
}

impl Record {
    fn label(&self) -> String {
        match &self.name {
            Some(name) => format!("{CLASS}:{} {} {name:?}", self.line, self.op),
            None => format!("{CLASS}:{} {}", self.line, self.op),
        }
    }
}

fn load() -> (Value, Vec<Record>) {
    let path = vectors_file();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut lines = text.lines().enumerate();
    let (_, first) = lines.next().expect("a meta record");
    let meta: Value = serde_json::from_str(first).expect("the meta record is JSON");
    assert_eq!(meta["op"], "meta");
    assert_eq!(meta["class"], CLASS);
    assert_eq!(meta["format"], "heartwood-vectors/1");
    let records: Vec<Record> = lines
        .map(|(index, line)| {
            let value: Value = serde_json::from_str(line).expect("a JSON record");
            let expected = match (value.get("output"), value.get("error")) {
                (Some(output), None) => Ok(output.clone()),
                (None, Some(error)) => Err(error.clone()),
                _ => panic!(
                    "line {}: a record has exactly one of output and error",
                    index + 1
                ),
            };
            Record {
                line: index + 1,
                op: value["op"].as_str().expect("an op").to_owned(),
                name: value.get("name").and_then(Value::as_str).map(str::to_owned),
                input: value["input"].clone(),
                expected,
            }
        })
        .collect();
    assert_eq!(meta["records"].as_u64(), Some(records.len() as u64));
    (meta, records)
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

/// The records the legacy signer accepts and this package refuses (in both `proof.build` and
/// `proof.parse` for the first): its format check reads the source address by its pattern only,
/// and the issue time with JavaScript's `Date.parse`; it reads a typed account with
/// JavaScript's Unicode `toLowerCase`. No signer makes such a proof for a real key and a real
/// time.
const STRICTER: [(&str, &str); 6] = [
    (
        "an S address of network byte 62",
        "the package also checks the source address's checksum and network byte 63",
    ),
    (
        "address with a bad checksum",
        "the package also checks the source address's checksum and network byte 63",
    ),
    (
        "issued on 30 February",
        "only real dates are read; Date.parse rolls the day over into March",
    ),
    (
        "issued on 29 February of a common year",
        "only real dates are read; Date.parse rolls the day over into March",
    ),
    (
        "issued at 24:00:00",
        "hours 0 to 23 are read; Date.parse reads 24:00:00 as the next midnight",
    ),
    (
        "in capitals with a Kelvin sign for K",
        "a typed account with a character outside ASCII is refused; toLowerCase maps the Kelvin \
         sign to k",
    ),
];

fn stricter(record: &Record) -> Option<&'static str> {
    let name = record.name.as_deref()?;
    STRICTER
        .iter()
        .find(|(case, _)| *case == name)
        .map(|(_, reason)| *reason)
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Matched,
    Divergent,
}

/// The result of one record as a line of the dump: the output as compact JSON, or the refusal.
fn line_of(result: &Result<Value, Error>) -> String {
    match result {
        Ok(value) => serde_json::to_string(value).expect("JSON text"),
        Err(Error::InvalidProof { problem }) => format!("refused {}", problem.as_str()),
        Err(other) => format!("error {other}"),
    }
}

fn judge(record: &Record, result: &Result<Value, Error>) -> Result<Outcome, String> {
    match (&record.expected, result) {
        (Ok(expected), Ok(actual)) => {
            let (e, a) = (
                serde_json::to_string(expected).expect("JSON text"),
                serde_json::to_string(actual).expect("JSON text"),
            );
            if e == a {
                Ok(Outcome::Matched)
            } else {
                Err(format!("\n    expected {e}\n    actual   {a}"))
            }
        }
        (Ok(_), Err(Error::InvalidProof { .. })) if stricter(record).is_some() => {
            Ok(Outcome::Divergent)
        }
        (Err(_), Err(Error::InvalidProof { .. })) => Ok(Outcome::Matched),
        (expected, actual) => Err(format!("expected {expected:?}, got {actual:?}")),
    }
}

fn compute(record: &Record) -> Result<Value, Error> {
    let input = &record.input;
    match record.op.as_str() {
        "proof.account" => IceRootAccount::parse(text(&input["text"])).map(
            |account| json!({ "account": account.as_str(), "network": account.network().as_str() }),
        ),
        "proof.build" => {
            let address = Address::parse_any_network(text(&input["address"])).map_err(|_| {
                Error::InvalidProof {
                    problem: ProofProblem::Address,
                }
            })?;
            let account = IceRootAccount::parse_canonical(text(&input["account"]))?;
            ownership::build(&ProofRequest {
                address: &address,
                account: &account,
                nonce: text(&input["nonce"]),
                issued_at_ms: input["issuedAtMs"].as_i64().expect("a time"),
            })
            .map(|message| json!({ "message": message }))
        }
        "proof.parse" => {
            let expected = ProofExpected {
                address: input["expected"].get("address").and_then(Value::as_str),
            };
            let now = input["now"].as_i64().expect("a time");
            ownership::parse(text(&input["message"]), &expected, now).map(|fields| {
                json!({
                    "network": ownership::SOURCE_NETWORK,
                    "address": fields.address,
                    "account": fields.account.as_str(),
                    "accountNetwork": fields.account.network().as_str(),
                    "nonce": fields.nonce,
                    "issuedAt": fields.issued_at,
                    "issuedAtMs": fields.issued_at_ms,
                })
            })
        }
        "proof.sign" => {
            let key = SolarKey::from_passphrase(text(&input["passphrase"])).expect("a key");
            let aux = Aux::fixed(hex::decode_array(text(&input["aux"])).expect("32 bytes"));
            let now = input["now"].as_i64().expect("a time");
            let proof = ownership::sign_with(&key, text(&input["message"]), now, aux)?;
            // The JSON reads back as the same proof, which verifies.
            let again = OwnershipProof::from_json(&proof.to_json()).expect("a proof");
            assert_eq!(
                again,
                proof,
                "{}: the signed proof does not read back",
                record.label()
            );
            assert!(ownership::verify(&proof, now).is_ok(), "{}", record.label());
            // As made from the signature alone, the way a Ledger's signature is checked.
            let from_signature = OwnershipProof::from_signature(
                &proof.message,
                &proof.public_key,
                &proof.signature,
                now,
            );
            assert_eq!(from_signature.as_ref(), Ok(&proof), "{}", record.label());
            Ok(json!({ "proof": proof.to_json_value(), "json": proof.to_json() }))
        }
        "proof.verify" => {
            let now = input["now"].as_i64().expect("a time");
            let verdict = OwnershipProof::from_json_value(&input["proof"])
                .and_then(|proof| ownership::verify(&proof, now));
            Ok(json!({ "valid": verdict.is_ok() }))
        }
        other => panic!("{}: unknown operation {other}", record.label()),
    }
}

#[test]
fn s08_ownership_proofs() {
    let (meta, records) = load();
    assert_eq!(
        meta["sourceNetworkByte"].as_u64(),
        Some(u64::from(ownership::SOLAR_NETWORK_BYTE))
    );
    let mut dump = std::env::var_os("LEGACY_VECTORS_DUMP")
        .map(|path| std::fs::File::create(path).expect("the dump file"));
    let (mut matched, mut divergent) = (0, 0);
    let mut failures = Vec::new();
    for record in &records {
        let result = compute(record);
        if let Some(file) = dump.as_mut() {
            writeln!(file, "{} {}", record.line, line_of(&result)).expect("write");
        }
        match judge(record, &result) {
            Ok(Outcome::Matched) => matched += 1,
            Ok(Outcome::Divergent) => {
                eprintln!(
                    "{}: difference: {}",
                    record.label(),
                    stricter(record).unwrap()
                );
                divergent += 1;
            }
            Err(message) => failures.push(format!("{}: {message}", record.label())),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} records failed:\n{}",
        failures.len(),
        records.len(),
        failures.join("\n")
    );
    assert_eq!((matched, divergent), (112, 7));
}
