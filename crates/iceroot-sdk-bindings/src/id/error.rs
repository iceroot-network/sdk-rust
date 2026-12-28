//! The errors of the IceRoot chain's formats, as the bindings' stable codes.
//!
//! | Code | Raised for | `details` |
//! |---|---|---|
//! | `InvalidPath` | a derivation path | `problem`: `shape`, `step` or `not-hardened` |
//! | `InvalidSeed` | a seed that is not 32 bytes, or zero bytes only | `actual`; `reason`: `wiped` |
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
//! | `SealedTransaction` | a history row whose signatures can no longer be verified | |
//! | `InvalidHistoryBytes` | a row without matching signed transaction bytes | |
//! | `DecodeRefused` | transaction bytes the decoder refuses | `reason` |
//! | `InvalidPublicKey`, `InvalidSignature` | key or signature text | |
//! | `Indexer` | an indexer that cannot be used | `problem`: `relay-of-other-chain`, `halted` or `behind` (with `needed` and `indexed`, decimal strings), or `other` for a problem of a later release |
//! | `InvalidDeclaration` | a memo that is no declaration, or a declaration that cannot be written | `problem`, and `field`, `reason` (and `character`) for a value |
//! | `SnapshotPages` | pages that are not the pages of one read of the snapshot route | `problem`: `no-pages`, `mixed-pages`, `out-of-order`, `incomplete` (with `held` and `total`), `roster` or `penalties`, or `other` for a problem of a later release |
//! | `EventStream` | the event stream cannot be used any further (a value of `push`, not thrown) | `problem`, see [`super::stream`] |
//!
//! The `problem` of a `BuildRefused`, one name for each refusal (a host branches on it, never on the
//! message); a refusal of a later release is `other`:
//!
//! | `problem` | Raised for | Other fields |
//! |---|---|---|
//! | `nonce-zero`, `nonce-exhausted` | a nonce of 0, or no nonce left | |
//! | `signers`, `witness-members` | signing members that are not the ones the fee was planned for | `planned`, `given` for `witness-members` |
//! | `missing-signers` | the held keys are not the ones an account's record needs | `state`, `needed` |
//! | `not-in-genesis`, `genesis-fee` | a transaction the genesis block does not admit, or a fee in it | `operation` for `not-in-genesis` |
//! | `claim-not-first`, `claimant-mismatch`, `foreign-authorization`, `self-claim`, `no-authorization`, `authorization-members` | a name claim and its authorization | |
//! | `stale-authorization`, `authorization-expired` | an authorization of another nonce, or past its expiry | `signedFor`, `current`; `expiry`, `height` |
//! | `milestone-unset` | a value the milestone does not set | `key` |
//! | `not-in-force` | an operation whose switch is off in the milestone (the node's `reserved_type`) | `operation` |
//! | `exit-needs-memo` | an `ASSET_EXIT` whose memo is empty or shows nothing (white space, invisible code points) | |
//! | `root-cannot-exit` | an `ASSET_EXIT` of ROOT | |
//! | `burn-below-minimum` | a burn of ROOT under the network's minimum (`burn.minimumAmount`, the node's `burn_below_minimum`) | `amount`, `minimum` (decimal strings, base units) |
//! | `htlc-expiry-too-soon` | a hash lock that expires before the earliest the next block accepts | `expiry`, `earliest` (decimal string) |
//! | `offer-expired` | a swap's offer that has expired | `expiry`, `height` (decimal string) |
//! | `time-lock-entry-below-minimum` | a time-locked entry under the network's minimum | `amount`, `minimum` (decimal strings, base units) |
//! | `witness-verify`, `offer-signature` | a witness or an offer's signatures that do not hold | `reason`: `witness_members`, `bad_signature` or `unavailable`; `member` for `bad_signature` |
//! | `offer-maker` | an offer made for another maker than the account that signs it | |
//! | `swap-self-trade`, `swap-too-large` | a swap whose taker is the maker, or that does not fit a transaction | |
//! | `offer-file:<code>` | an offer file the specification refuses | `code` (the specification's refusal code) |
//! | `builder` | Heartwood Core's builder refused | `reason`: the code of the rule, such as `memo_too_long` or `count_out_of_range` |
//!
//! The errors of the core (a recovery phrase, a profile) keep the core's codes, and the node API's
//! (`InvalidRequest`, `RateLimited`, `Node`, `WrongChain`, `BadResponse`) are described in
//! [`super::api`] and [`super::indexer`]. A relay of another chain also has the problem `ceremony-id`
//! (an indexer whose status and configuration name two ceremonies).

use iceroot_sdk_id::wire::{BuildError, MemoError, VerifyError};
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
            Error::WipedSeed => with("InvalidSeed", json!({ "reason": "wiped" })),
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
                json!({ "problem": "builder", "reason": builder_reason(&reason) }),
            ),
            Error::SealedTransaction => with("SealedTransaction", json!({})),
            Error::InvalidHistoryBytes => with("InvalidHistoryBytes", json!({})),
            Error::Decode(reason) => with("DecodeRefused", json!({ "reason": reason.code() })),
            _ => with("BuildRefused", json!({ "problem": "other" })),
        }
    }
}

/// The reason of a refusal of Heartwood Core's builder: the code of its reader or decoder, and a name
/// of its own where the builder's error carries none (a memo, a name, a signature, the witnesses).
fn builder_reason(error: &BuildError) -> &'static str {
    match error {
        BuildError::Memo(MemoError::TooLong { .. }) => "memo_too_long",
        BuildError::Memo(MemoError::BadUtf8) => "bad_utf8",
        BuildError::Name(name) => name.code(),
        BuildError::Sign(_) => "signing_failed",
        BuildError::Body(_) | BuildError::Refused(_) => {
            error.code().unwrap_or("too_many_witnesses")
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
        BuildProblem::ExitNeedsMemo => json!({ "problem": "exit-needs-memo" }),
        BuildProblem::RootCannotExit => json!({ "problem": "root-cannot-exit" }),
        BuildProblem::HtlcExpiryTooSoon { expiry, earliest } => json!({
            "problem": "htlc-expiry-too-soon",
            "expiry": expiry,
            "earliest": earliest.to_string(),
        }),
        BuildProblem::OfferExpired { expiry, height } => json!({
            "problem": "offer-expired",
            "expiry": expiry,
            "height": height.to_string(),
        }),
        BuildProblem::TimeLockEntryBelowMinimum { amount, minimum } => json!({
            "problem": "time-lock-entry-below-minimum",
            "amount": amount.to_string(),
            "minimum": minimum.to_string(),
        }),
        BuildProblem::WitnessVerify(error) => verify_details("witness-verify", error),
        BuildProblem::OfferSignature(error) => verify_details("offer-signature", error),
        BuildProblem::NotInForce { operation } => {
            json!({ "problem": "not-in-force", "operation": operation })
        }
        BuildProblem::BurnBelowMinimum { amount, minimum } => json!({
            "problem": "burn-below-minimum",
            "amount": amount.to_string(),
            "minimum": minimum.to_string(),
        }),
        BuildProblem::OfferMaker => json!({ "problem": "offer-maker" }),
        BuildProblem::SwapSelfTrade => json!({ "problem": "swap-self-trade" }),
        BuildProblem::SwapTooLarge => json!({ "problem": "swap-too-large" }),
        BuildProblem::OfferFile(code) => {
            json!({ "problem": format!("offer-file:{code}"), "code": code })
        }
        _ => json!({ "problem": "other" }),
    }
}

/// The problem `name` of a signature that does not hold, with the verifier's code (`witness_members`
/// or `bad_signature`, `unavailable` when the verifier could not judge) and the member at fault.
fn verify_details(name: &str, error: &VerifyError) -> Value {
    let mut details = json!({
        "problem": name,
        "reason": error.code().unwrap_or("unavailable"),
    });
    if let (VerifyError::BadSignature { member }, Value::Object(map)) = (error, &mut details) {
        map.insert("member".to_owned(), json!(member));
    }
    details
}

#[cfg(test)]
mod tests {
    use iceroot_sdk_id::BuildProblem;
    use iceroot_sdk_id::wire::VerifyError;

    use super::*;

    fn refused(problem: BuildProblem) -> BindingError {
        BindingError::from(Error::Problem(problem))
    }

    /// A memo that Heartwood Core's builder refuses has a reason, though the builder's error has no
    /// code for it.
    #[test]
    fn a_refused_memo_has_a_reason() {
        for (error, reason) in [
            (
                BuildError::Memo(MemoError::TooLong { len: 256 }),
                "memo_too_long",
            ),
            (BuildError::Memo(MemoError::BadUtf8), "bad_utf8"),
        ] {
            let error = BindingError::from(Error::Build(error));
            assert_eq!(error.code(), "BuildRefused");
            assert_eq!(error.details()["problem"], "builder");
            assert_eq!(error.details()["reason"], reason);
        }
    }

    /// Every refusal of the builders reaches the host as `BuildRefused` with its own name, never
    /// `other`, and the fields the table in the module's documentation promises.
    #[test]
    fn every_build_problem_has_a_named_code() {
        let cases = [
            (BuildProblem::NonceZero, "nonce-zero"),
            (BuildProblem::NonceExhausted, "nonce-exhausted"),
            (BuildProblem::Signers, "signers"),
            (
                BuildProblem::WitnessMembers {
                    planned: vec![0, 1],
                    given: vec![0],
                },
                "witness-members",
            ),
            (
                BuildProblem::NotInGenesis {
                    operation: "TRANSFER",
                },
                "not-in-genesis",
            ),
            (BuildProblem::GenesisFee, "genesis-fee"),
            (BuildProblem::ClaimNotFirst, "claim-not-first"),
            (BuildProblem::ClaimantMismatch, "claimant-mismatch"),
            (BuildProblem::ForeignAuthorization, "foreign-authorization"),
            (BuildProblem::SelfClaim, "self-claim"),
            (BuildProblem::MilestoneUnset("x"), "milestone-unset"),
            (BuildProblem::NoAuthorization, "no-authorization"),
            (BuildProblem::AuthorizationMembers, "authorization-members"),
            (
                BuildProblem::StaleAuthorization {
                    signed_for: 2,
                    current: 3,
                },
                "stale-authorization",
            ),
            (
                BuildProblem::AuthorizationExpired {
                    expiry: 5,
                    height: 6,
                },
                "authorization-expired",
            ),
            (BuildProblem::ExitNeedsMemo, "exit-needs-memo"),
            (BuildProblem::RootCannotExit, "root-cannot-exit"),
            (
                BuildProblem::HtlcExpiryTooSoon {
                    expiry: 100,
                    earliest: 110,
                },
                "htlc-expiry-too-soon",
            ),
            (
                BuildProblem::OfferExpired {
                    expiry: 100,
                    height: 100,
                },
                "offer-expired",
            ),
            (
                BuildProblem::TimeLockEntryBelowMinimum {
                    amount: 1,
                    minimum: 2,
                },
                "time-lock-entry-below-minimum",
            ),
            (
                BuildProblem::WitnessVerify(VerifyError::WitnessMembers),
                "witness-verify",
            ),
            (
                BuildProblem::OfferSignature(VerifyError::BadSignature { member: 1 }),
                "offer-signature",
            ),
            (
                BuildProblem::NotInForce { operation: "SWAP" },
                "not-in-force",
            ),
            (
                BuildProblem::BurnBelowMinimum {
                    amount: 1,
                    minimum: 2,
                },
                "burn-below-minimum",
            ),
            (BuildProblem::OfferMaker, "offer-maker"),
            (BuildProblem::SwapSelfTrade, "swap-self-trade"),
            (BuildProblem::SwapTooLarge, "swap-too-large"),
            (
                BuildProblem::OfferFile("offer_expired"),
                "offer-file:offer_expired",
            ),
        ];
        for (problem, name) in cases {
            let error = refused(problem.clone());
            assert_eq!(error.code(), "BuildRefused", "{problem:?}");
            assert_eq!(error.details()["problem"], name, "{problem:?}");
        }
    }

    #[test]
    fn the_fields_of_a_refusal_are_in_its_details() {
        let soon = refused(BuildProblem::HtlcExpiryTooSoon {
            expiry: 100,
            earliest: 110,
        });
        assert_eq!(soon.details()["expiry"], 100);
        assert_eq!(soon.details()["earliest"], "110");
        let low = refused(BuildProblem::TimeLockEntryBelowMinimum {
            amount: 5,
            minimum: 100,
        });
        assert_eq!(low.details()["amount"], "5");
        assert_eq!(low.details()["minimum"], "100");
        let offer = refused(BuildProblem::OfferExpired {
            expiry: 7,
            height: 9,
        });
        assert_eq!(offer.details()["height"], "9");
        let bad = refused(BuildProblem::OfferSignature(VerifyError::BadSignature {
            member: 2,
        }));
        assert_eq!(bad.details()["reason"], "bad_signature");
        assert_eq!(bad.details()["member"], 2);
        let file = refused(BuildProblem::OfferFile("offer_expired"));
        assert_eq!(file.details()["code"], "offer_expired");
    }
}
