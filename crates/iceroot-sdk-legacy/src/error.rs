//! The one error type of the legacy proof package, with the stable codes and details the
//! classical release gave the same refusals, so that an application's handling does not change.

use std::fmt;

use serde_json::{Value, json};

/// An error of the legacy proof package.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An ownership proof or its message fails a check.
    #[error("invalid ownership proof: {problem}")]
    InvalidProof {
        /// The check it fails.
        problem: ProofProblem,
    },
    /// An argument is refused: its value can never be valid for the call.
    #[error("invalid argument: {reason}")]
    InvalidArgument {
        /// What is wrong.
        reason: &'static str,
    },
    /// No randomness is available for a nonce or a signature.
    #[error("no randomness is available")]
    RandomnessUnavailable,
    /// A signature could not be made.
    #[error("signing failed: {reason}")]
    SigningFailed {
        /// What happened.
        reason: String,
    },
    /// A key was used after it was released.
    #[error("the key was released")]
    KeyReleased,
}

impl Error {
    /// The stable code of the error: `InvalidProof`, `InvalidArgument`, `RandomnessUnavailable`,
    /// `SigningFailed` or `KeyReleased`.
    pub const fn code(&self) -> &'static str {
        match self {
            Error::InvalidProof { .. } => "InvalidProof",
            Error::InvalidArgument { .. } => "InvalidArgument",
            Error::RandomnessUnavailable => "RandomnessUnavailable",
            Error::SigningFailed { .. } => "SigningFailed",
            Error::KeyReleased => "KeyReleased",
        }
    }

    /// The structured details of the error, as a JSON object. The keys of each code are part of
    /// the API.
    pub fn details(&self) -> Value {
        match self {
            Error::RandomnessUnavailable | Error::KeyReleased => json!({}),
            Error::InvalidArgument { reason } => json!({ "reason": reason }),
            Error::SigningFailed { reason } => json!({ "reason": reason }),
            Error::InvalidProof { problem } => json!({ "reason": problem.as_str() }),
        }
    }
}

/// The check an ownership proof or its message fails (see [`crate::ownership`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProofProblem {
    /// Not a proof message of the supported version: its length, its characters (printable ASCII
    /// lines only), its number of lines or its fixed text.
    Format,
    /// A field line does not start with its label.
    Field,
    /// The source network is not Solar mainnet.
    SourceNetwork,
    /// The source address is not a Solar mainnet address.
    Address,
    /// The IceRoot account is not a valid account in lowercase: a typing error, another prefix
    /// or another length.
    Account,
    /// The nonce is not 64 lowercase hex digits.
    Nonce,
    /// The issue time is malformed, or more than five minutes ahead of the reader's clock.
    IssuedAt,
    /// The source address is not the one expected: the signing key's, or the proof's own.
    Mismatch,
    /// The public key is not a valid compressed key in lowercase hex.
    Key,
    /// The signature is malformed or does not verify.
    Signature,
    /// The signed proof's JSON is not a proof of the supported version: its type, version,
    /// network, algorithm or fields.
    Json,
}

impl ProofProblem {
    /// A stable string for the problem: `format`, `field`, `source-network`, `address`,
    /// `account`, `nonce`, `issued-at`, `mismatch`, `key`, `signature` or `json`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ProofProblem::Format => "format",
            ProofProblem::Field => "field",
            ProofProblem::SourceNetwork => "source-network",
            ProofProblem::Address => "address",
            ProofProblem::Account => "account",
            ProofProblem::Nonce => "nonce",
            ProofProblem::IssuedAt => "issued-at",
            ProofProblem::Mismatch => "mismatch",
            ProofProblem::Key => "key",
            ProofProblem::Signature => "signature",
            ProofProblem::Json => "json",
        }
    }
}

impl fmt::Display for ProofProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProofProblem::Format => "not an ownership proof message of a supported version",
            ProofProblem::Field => "a field is missing its label",
            ProofProblem::SourceNetwork => "the source network is not Solar mainnet",
            ProofProblem::Address => "the source address is not a Solar mainnet address",
            ProofProblem::Account => {
                "the IceRoot account has a typing error or is not in lowercase"
            }
            ProofProblem::Nonce => "the nonce is not 64 lowercase hex digits",
            ProofProblem::IssuedAt => "the issue time is malformed or ahead of the clock",
            ProofProblem::Mismatch => "the source address is not the one expected",
            ProofProblem::Key => "the public key is malformed",
            ProofProblem::Signature => "the signature is malformed or does not verify",
            ProofProblem::Json => "not a signed ownership proof of a supported version",
        })
    }
}
