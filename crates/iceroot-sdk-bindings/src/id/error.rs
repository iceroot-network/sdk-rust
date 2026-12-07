//! The errors of the IceRoot chain's formats, as the bindings' stable codes.
//!
//! | Code | Raised for | `details` |
//! |---|---|---|
//! | `InvalidPath` | a derivation path | `problem`: `shape`, `step` or `not-hardened` |
//! | `InvalidSeed` | a seed that is not 32 bytes | `actual` |
//! | `DerivationFailed`, `SigningFailed` | the derivation or a signature could not be made | |
//! | `RandomnessUnavailable` | no random bytes for a new key | |
//! | `InvalidAddress` | address text | `reason`: `mixed_case`, `bad_format`, `bad_checksum`, `wrong_network`, `bad_length`, `bad_padding` |
//! | `InvalidAmount`, `InvalidAsset` | amount or asset id text | `reason` |
//! | `InvalidNetwork` | a network description | `reason`, `detail` |
//! | `ChainMismatch` | a network, relay or answer that is not the profile's chain | `problem`, and `expected`/`actual` where it has them |
//! | `FeeBelowFloor` | a fee under the floor | `floor`, `fee` (decimal strings) |
//! | `FeeUnavailable` | a value the milestone does not set | `problem`, `key` |
//! | `InvalidFee` | any other fee problem | `problem` |
//! | `BuildRefused` | a transaction that cannot be put together | `problem`, and its fields |
//! | `InvalidName` | a name that breaks a rule | `reason`: `bad_name`, `name_forbidden_substring`, `name_reserved`, `name_banned` |
//! | `NameListUnavailable` | a name list version this release lacks | |
//! | `DecodeRefused` | transaction bytes the decoder refuses | `reason` |
//! | `InvalidPublicKey`, `InvalidSignature` | key or signature text | |
//! | `Indexer` | an indexer that cannot be used | `problem`: `relay-of-other-chain`, `halted` or `behind` (with `needed` and `indexed`, decimal strings), or `other` for a problem of a later release |
//! | `InvalidDeclaration` | a memo that is no declaration, or a declaration that cannot be written | `problem`, and `field`, `reason` (and `character`) for a value |
//! | `SnapshotPages` | pages that are not the pages of one read of the snapshot route | `problem`: `no-pages`, `mixed-pages`, `out-of-order` or `incomplete` (with `held` and `total`), or `other` for a problem of a later release |
//! | `EventStream` | the event stream cannot be used any further (a value of `push`, not thrown) | `problem`, see [`super::stream`] |
//!
//! The errors of the core (a recovery phrase, a profile) keep the core's codes, and the node API's
//! (`InvalidRequest`, `RateLimited`, `Node`, `WrongChain`, `BadResponse`) are described in
//! [`super::api`] and [`super::indexer`]. A relay of another chain also has the problem `ceremony-id`
//! (an indexer whose status and configuration name two ceremonies).

use iceroot_sdk_id::{BuildProblem, ChainProblem, Error, FeeProblem};
use serde_json::{Value, json};

use crate::error::BindingError;

impl From<Error> for BindingError {
    fn from(error: Error) -> BindingError {
        let message = error.to_string();
        let with = |code: &'static str, details: Value| {
            BindingError::with_details(code, message.clone(), details)
        };
        match error {
            Error::Path(problem) => with(
                "InvalidPath",
                json!({ "problem": match problem {
                    iceroot_sdk_id::error::PathProblem::Shape => "shape",
                    iceroot_sdk_id::error::PathProblem::Step => "step",
                    iceroot_sdk_id::error::PathProblem::NotHardened => "not-hardened",
                    _ => "other",
                } }),
            ),
            Error::Core(core) => BindingError::from(core),
            Error::SeedLength { actual } => with("InvalidSeed", json!({ "actual": actual })),
            Error::Derivation => with("DerivationFailed", json!({})),
            Error::Randomness => with("RandomnessUnavailable", json!({})),
            Error::Signing => with("SigningFailed", json!({})),
            Error::Address(reason) => with("InvalidAddress", json!({ "reason": reason.code() })),
            Error::Amount(reason) => with("InvalidAmount", json!({ "reason": reason.code() })),
            Error::Asset(reason) => with("InvalidAsset", json!({ "reason": reason.code() })),
            Error::Network(reason) => with(
                "InvalidNetwork",
                json!({ "reason": reason.code(), "detail": reason.to_string() }),
            ),
            Error::Chain(problem) => with("ChainMismatch", chain_details(&problem)),
            Error::Fee(FeeProblem::BelowFloor { floor, fee }) => with(
                "FeeBelowFloor",
                json!({ "floor": floor.to_string(), "fee": fee.to_string() }),
            ),
            Error::Fee(FeeProblem::Unset(key)) => {
                with("FeeUnavailable", json!({ "problem": "unset", "key": key }))
            }
            Error::Fee(problem) => with(
                "InvalidFee",
                json!({ "problem": match problem {
                    FeeProblem::MinFeeZero => "min-fee-zero",
                    FeeProblem::NoSurcharge => "no-surcharge",
                    FeeProblem::AddonRange => "addon-range",
                    FeeProblem::Overflow => "overflow",
                    _ => "other",
                } }),
            ),
            Error::Problem(problem) => with("BuildRefused", build_details(&problem)),
            Error::Name(reason) => with("InvalidName", json!({ "reason": reason.code() })),
            Error::NameList(_) => with("NameListUnavailable", json!({})),
            Error::Build(reason) => with(
                "BuildRefused",
                json!({ "problem": "builder", "reason": reason.code() }),
            ),
            Error::Decode(reason) => with("DecodeRefused", json!({ "reason": reason.code() })),
            _ => with("BuildRefused", json!({ "problem": "other" })),
        }
    }
}

/// The fields of a chain problem.
fn chain_details(problem: &ChainProblem) -> Value {
    let mut details = json!({ "problem": problem.as_str() });
    let extra = match problem {
        ChainProblem::Prefix { expected, actual } => {
            json!({ "expected": expected, "actual": actual })
        }
        ChainProblem::CoinType { expected, actual } => {
            json!({ "expected": expected, "actual": actual })
        }
        // A chain id is up to 2^64 - 1: a decimal string, as everywhere in the bindings.
        ChainProblem::ChainId { expected, actual } => {
            json!({ "expected": expected.to_string(), "actual": actual.to_string() })
        }
        ChainProblem::GenesisHash { expected, actual } => {
            json!({ "expected": expected, "actual": actual })
        }
        _ => json!({}),
    };
    if let (Value::Object(details), Value::Object(extra)) = (&mut details, extra) {
        details.extend(extra);
    }
    details
}

/// The name and fields of a build problem.
fn build_details(problem: &BuildProblem) -> Value {
    match problem {
        BuildProblem::NonceZero => json!({ "problem": "nonce-zero" }),
        BuildProblem::NonceExhausted => json!({ "problem": "nonce-exhausted" }),
        BuildProblem::Signers => json!({ "problem": "signers" }),
        BuildProblem::WitnessMembers { planned, given } => {
            json!({ "problem": "witness-members", "planned": planned, "given": given })
        }
        BuildProblem::NotInGenesis { operation } => {
            json!({ "problem": "not-in-genesis", "operation": operation })
        }
        BuildProblem::GenesisFee => json!({ "problem": "genesis-fee" }),
        BuildProblem::ClaimNotFirst => json!({ "problem": "claim-not-first" }),
        BuildProblem::ClaimantMismatch => json!({ "problem": "claimant-mismatch" }),
        BuildProblem::ForeignAuthorization => json!({ "problem": "foreign-authorization" }),
        BuildProblem::SelfClaim => json!({ "problem": "self-claim" }),
        BuildProblem::MilestoneUnset(key) => json!({ "problem": "milestone-unset", "key": key }),
        BuildProblem::NoAuthorization => json!({ "problem": "no-authorization" }),
        BuildProblem::AuthorizationMembers => json!({ "problem": "authorization-members" }),
        BuildProblem::StaleAuthorization {
            signed_for,
            current,
        } => json!({
            "problem": "stale-authorization",
            "signedFor": signed_for.to_string(),
            "current": current.to_string(),
        }),
        BuildProblem::AuthorizationExpired { expiry, height } => json!({
            "problem": "authorization-expired",
            "expiry": expiry,
            "height": height.to_string(),
        }),
        _ => json!({ "problem": "other" }),
    }
}
