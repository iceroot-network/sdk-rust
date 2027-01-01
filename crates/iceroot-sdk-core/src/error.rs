//! Errors: one type for the whole SDK, with a stable code and structured details.
//!
//! Every fallible SDK function returns [`Error`]. Its [`Error::code`] is a stable string that is
//! part of the API (the TypeScript and Go SDKs raise the same codes), [`Error::details`] carries
//! the structured facts as JSON, and the `Display` text is a human message that may change.
//!
//! Error values never contain secrets: a phrase problem names the position of a word, never the
//! word, and no key material appears anywhere.

use std::fmt;

use serde_json::{Value, json};

use iceroot_sdk_api::ApiError;

use crate::profile::Capability;

/// A stable error code. The string form ([`ErrorCode::as_str`]) is part of the SDK's API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// A recovery phrase is not a valid BIP39 English phrase.
    InvalidPhrase,
    /// A recovery phrase has fewer than 18 words.
    PhraseTooShort,
    /// An account or address index is out of range.
    InvalidPath,
    /// An amount does not parse or is out of range.
    InvalidAmount,
    /// A vote breaks the network's vote rules.
    InvalidVote,
    /// A sign-in message fails a check.
    InvalidSignIn,
    /// A request to a node could not be built from its arguments.
    InvalidRequest,
    /// A network profile is incomplete or malformed.
    InvalidProfile,
    /// An argument is refused: its value can never be valid for the call, such as a message to
    /// sign that is not UTF-8 text.
    InvalidArgument,
    /// No node could be reached.
    NodeUnavailable,
    /// The node refused the request for its rate limit.
    RateLimited,
    /// A request timed out.
    Timeout,
    /// The node's response cannot be used.
    BadResponse,
    /// The node has no such resource.
    NotFound,
    /// The node refused the request.
    Refused,
    /// The network does not support the operation.
    UnsupportedOnNetwork,
    /// The WebAssembly module was used before it was initialized.
    SdkNotInitialized,
    /// No randomness is available for a key or signature.
    RandomnessUnavailable,
    /// A signature could not be made.
    SigningFailed,
    /// A key was used after it was released.
    KeyReleased,
}

impl ErrorCode {
    /// The stable string form of the code, as the TypeScript and Go SDKs report it.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidPhrase => "InvalidPhrase",
            ErrorCode::PhraseTooShort => "PhraseTooShort",
            ErrorCode::InvalidPath => "InvalidPath",
            ErrorCode::InvalidAmount => "InvalidAmount",
            ErrorCode::InvalidVote => "InvalidVote",
            ErrorCode::InvalidSignIn => "InvalidSignIn",
            ErrorCode::InvalidRequest => "InvalidRequest",
            ErrorCode::InvalidProfile => "InvalidProfile",
            ErrorCode::InvalidArgument => "InvalidArgument",
            ErrorCode::NodeUnavailable => "NodeUnavailable",
            ErrorCode::RateLimited => "RateLimited",
            ErrorCode::Timeout => "Timeout",
            ErrorCode::BadResponse => "BadResponse",
            ErrorCode::NotFound => "NotFound",
            ErrorCode::Refused => "Refused",
            ErrorCode::UnsupportedOnNetwork => "UnsupportedOnNetwork",
            ErrorCode::SdkNotInitialized => "SdkNotInitialized",
            ErrorCode::RandomnessUnavailable => "RandomnessUnavailable",
            ErrorCode::SigningFailed => "SigningFailed",
            ErrorCode::KeyReleased => "KeyReleased",
        }
    }

    /// The group the code belongs to.
    pub const fn group(self) -> ErrorGroup {
        match self {
            ErrorCode::InvalidPhrase
            | ErrorCode::PhraseTooShort
            | ErrorCode::InvalidPath
            | ErrorCode::InvalidAmount
            | ErrorCode::InvalidVote
            | ErrorCode::InvalidSignIn
            | ErrorCode::InvalidRequest
            | ErrorCode::InvalidProfile
            | ErrorCode::InvalidArgument => ErrorGroup::Input,
            ErrorCode::NodeUnavailable
            | ErrorCode::RateLimited
            | ErrorCode::Timeout
            | ErrorCode::BadResponse
            | ErrorCode::NotFound
            | ErrorCode::Refused => ErrorGroup::Network,
            ErrorCode::UnsupportedOnNetwork | ErrorCode::SdkNotInitialized => ErrorGroup::Support,
            ErrorCode::RandomnessUnavailable
            | ErrorCode::SigningFailed
            | ErrorCode::KeyReleased => ErrorGroup::Crypto,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The group of an [`ErrorCode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorGroup {
    /// The caller's input is refused.
    Input,
    /// The node or the network is not usable.
    Network,
    /// The network or the runtime does not support the call.
    Support,
    /// A key or signature operation failed.
    Crypto,
}

/// An SDK error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A recovery phrase is not a valid BIP39 English phrase.
    #[error("the recovery phrase is not valid: {problem}")]
    InvalidPhrase {
        /// What is wrong with it.
        problem: PhraseProblem,
    },
    /// A recovery phrase has fewer words than new keys require.
    #[error("the recovery phrase has {words} words; keys need at least {minimum}")]
    PhraseTooShort {
        /// Words in the phrase.
        words: usize,
        /// The fewest words accepted.
        minimum: usize,
    },
    /// An account or address index is not below 2^31, the range of hardened derivation.
    #[error("account {account} and index {index} must both be below 2^31")]
    InvalidPath {
        /// The account number given.
        account: u32,
        /// The address index given.
        index: u32,
    },
    /// An amount does not parse or is out of range.
    #[error("invalid amount: {problem}")]
    InvalidAmount {
        /// What is wrong with it.
        problem: AmountProblem,
    },
    /// A vote breaks the network's vote rules.
    #[error("invalid vote: {problem}")]
    InvalidVote {
        /// What is wrong with it.
        problem: VoteProblem,
    },
    /// A sign-in message fails a check.
    #[error("invalid sign-in message: {problem}")]
    InvalidSignIn {
        /// The check it fails.
        problem: SignInProblem,
    },
    /// A request to a node could not be built from its arguments, such as a relay URL without
    /// a scheme or a page out of range.
    #[error("invalid request: {reason}")]
    InvalidRequest {
        /// What is wrong.
        reason: String,
    },
    /// A network profile is incomplete or malformed: a relay or indexer URL that is not usable, or
    /// a chain id or genesis hash to pin that is not valid.
    #[error("invalid profile: {reason}")]
    InvalidProfile {
        /// What is wrong.
        reason: &'static str,
    },
    /// An argument is refused: its value can never be valid for the call, such as a message to
    /// sign that is not UTF-8 text.
    #[error("invalid argument: {reason}")]
    InvalidArgument {
        /// What is wrong.
        reason: &'static str,
    },
    /// No node could be reached.
    #[error("no node is available: {reason}")]
    NodeUnavailable {
        /// What happened.
        reason: String,
    },
    /// The node refused the request for its rate limit.
    #[error("rate limited by the node")]
    RateLimited {
        /// Seconds the node asked to wait, if it said.
        retry_after_seconds: Option<u64>,
    },
    /// A request timed out.
    #[error("the request timed out")]
    Timeout,
    /// The node's response cannot be used.
    #[error("the node's response cannot be used")]
    BadResponse {
        /// What is wrong with it.
        reason: String,
    },
    /// The node has no such resource, where the request needs one (a lookup that may find nothing
    /// returns `None` instead).
    #[error("not found")]
    NotFound {
        /// The node's message, at most 200 characters and escaped. Text a node chose: it is in
        /// the details, never in the error's message.
        message: String,
    },
    /// The node refused the request with an error status, such as 422 for an argument it does not
    /// accept.
    #[error("the node refused the request with HTTP {status}")]
    Refused {
        /// The HTTP status.
        status: u16,
        /// The node's message, at most 200 characters and escaped. Text a node chose: it is in
        /// the details, never in the error's message.
        message: String,
    },
    /// The network does not support the operation.
    #[error("{capability} is not supported on the network {profile}")]
    UnsupportedOnNetwork {
        /// The capability the operation needs.
        capability: Capability,
        /// The profile id.
        profile: String,
    },
    /// The WebAssembly module was used before it was initialized.
    #[error("the SDK is not initialized")]
    SdkNotInitialized,
    /// No randomness is available for a key or signature.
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
    /// The stable code of the error.
    pub const fn code(&self) -> ErrorCode {
        match self {
            Error::InvalidPhrase { .. } => ErrorCode::InvalidPhrase,
            Error::PhraseTooShort { .. } => ErrorCode::PhraseTooShort,
            Error::InvalidPath { .. } => ErrorCode::InvalidPath,
            Error::InvalidAmount { .. } => ErrorCode::InvalidAmount,
            Error::InvalidVote { .. } => ErrorCode::InvalidVote,
            Error::InvalidSignIn { .. } => ErrorCode::InvalidSignIn,
            Error::InvalidRequest { .. } => ErrorCode::InvalidRequest,
            Error::InvalidProfile { .. } => ErrorCode::InvalidProfile,
            Error::InvalidArgument { .. } => ErrorCode::InvalidArgument,
            Error::NodeUnavailable { .. } => ErrorCode::NodeUnavailable,
            Error::RateLimited { .. } => ErrorCode::RateLimited,
            Error::Timeout => ErrorCode::Timeout,
            Error::BadResponse { .. } => ErrorCode::BadResponse,
            Error::NotFound { .. } => ErrorCode::NotFound,
            Error::Refused { .. } => ErrorCode::Refused,
            Error::UnsupportedOnNetwork { .. } => ErrorCode::UnsupportedOnNetwork,
            Error::SdkNotInitialized => ErrorCode::SdkNotInitialized,
            Error::RandomnessUnavailable => ErrorCode::RandomnessUnavailable,
            Error::SigningFailed { .. } => ErrorCode::SigningFailed,
            Error::KeyReleased => ErrorCode::KeyReleased,
        }
    }

    /// The structured details of the error, as a JSON object. The keys of each code are part of
    /// the API.
    pub fn details(&self) -> Value {
        match self {
            Error::InvalidPhrase { problem } => problem.details(),
            Error::PhraseTooShort { words, minimum } => {
                json!({ "words": words, "minimum": minimum })
            }
            Error::InvalidPath { account, index } => json!({ "account": account, "index": index }),
            Error::InvalidAmount { problem } => problem.details(),
            Error::Timeout
            | Error::SdkNotInitialized
            | Error::RandomnessUnavailable
            | Error::KeyReleased => json!({}),
            Error::InvalidVote { problem } => problem.details(),
            Error::InvalidProfile { reason } | Error::InvalidArgument { reason } => {
                json!({ "reason": reason })
            }
            Error::InvalidRequest { reason }
            | Error::NodeUnavailable { reason }
            | Error::BadResponse { reason }
            | Error::SigningFailed { reason } => json!({ "reason": reason }),
            Error::InvalidSignIn { problem } => json!({ "reason": problem.as_str() }),
            Error::RateLimited {
                retry_after_seconds,
            } => json!({ "retryAfterSeconds": retry_after_seconds }),
            Error::NotFound { message } => json!({ "message": message }),
            Error::Refused { status, message } => json!({ "status": status, "message": message }),
            Error::UnsupportedOnNetwork {
                capability,
                profile,
            } => json!({ "capability": capability.as_str(), "profile": profile }),
        }
    }
}

impl From<ApiError> for Error {
    /// The error with the client's code: `InvalidRequest`, `RateLimited`, `NotFound`, `Refused`,
    /// `BadResponse`, `NodeUnavailable` or `Timeout`.
    fn from(error: ApiError) -> Error {
        match error {
            ApiError::InvalidRequest { reason } => Error::InvalidRequest { reason },
            ApiError::RateLimited { retry_after } => Error::RateLimited {
                retry_after_seconds: retry_after.map(|wait| {
                    wait.as_secs()
                        .saturating_add(u64::from(wait.subsec_nanos() > 0))
                }),
            },
            ApiError::NotFound { message } => Error::NotFound { message },
            ApiError::Refused {
                status, message, ..
            } => Error::Refused { status, message },
            ApiError::BadResponse { status, detail } => Error::BadResponse {
                reason: format!("HTTP {status}: {detail}"),
            },
            ApiError::NodeUnavailable { detail } => Error::NodeUnavailable { reason: detail },
            ApiError::Timeout => Error::Timeout,
            other => Error::BadResponse {
                reason: other.to_string(),
            },
        }
    }
}

/// What is wrong with a recovery phrase. Never names a word: a phrase is secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PhraseProblem {
    /// The phrase has no words.
    Empty,
    /// The phrase is not UTF-8 text.
    NotText,
    /// The word at `position` (1-based) is not in the BIP39 English list.
    UnknownWord {
        /// 1-based position of the word.
        position: usize,
    },
    /// The number of words is not one BIP39 defines (12, 15, 18, 21 or 24).
    WordCount {
        /// Words in the phrase.
        words: usize,
    },
    /// A valid BIP39 phrase of 12 or 15 words, which is too short for keys.
    TooShort {
        /// Words in the phrase.
        words: usize,
    },
    /// The checksum does not match: a word is wrong or two words are swapped.
    Checksum,
}

impl PhraseProblem {
    /// A stable string for the problem: `empty`, `not-text`, `unknown-word`, `word-count`,
    /// `too-short` or `checksum`.
    pub const fn as_str(self) -> &'static str {
        match self {
            PhraseProblem::Empty => "empty",
            PhraseProblem::NotText => "not-text",
            PhraseProblem::UnknownWord { .. } => "unknown-word",
            PhraseProblem::WordCount { .. } => "word-count",
            PhraseProblem::TooShort { .. } => "too-short",
            PhraseProblem::Checksum => "checksum",
        }
    }

    fn details(self) -> Value {
        match self {
            PhraseProblem::UnknownWord { position } => {
                json!({ "reason": self.as_str(), "position": position })
            }
            PhraseProblem::WordCount { words } | PhraseProblem::TooShort { words } => {
                json!({ "reason": self.as_str(), "words": words })
            }
            PhraseProblem::Empty | PhraseProblem::NotText | PhraseProblem::Checksum => {
                json!({ "reason": self.as_str() })
            }
        }
    }
}

impl fmt::Display for PhraseProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PhraseProblem::Empty => f.write_str("it has no words"),
            PhraseProblem::NotText => f.write_str("it is not UTF-8 text"),
            PhraseProblem::UnknownWord { position } => {
                write!(f, "word {position} is not in the BIP39 English list")
            }
            PhraseProblem::WordCount { words } => {
                write!(f, "{words} words; a phrase has 12, 15, 18, 21 or 24")
            }
            PhraseProblem::TooShort { words } => {
                write!(f, "{words} words; keys need 18, 21 or 24")
            }
            PhraseProblem::Checksum => f.write_str("the checksum does not match"),
        }
    }
}

/// What is wrong with an amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AmountProblem {
    /// The text is empty.
    Empty,
    /// The text is not a plain decimal number (digits with at most one point).
    Format,
    /// The text has more digits after the point than the asset has decimals.
    TooManyDecimals {
        /// The asset's decimals.
        decimals: u8,
    },
    /// The asset's decimals are more than the SDK represents (38).
    Decimals {
        /// The decimals given.
        decimals: u8,
    },
    /// The amount is larger than the field that carries it.
    TooLarge,
    /// The amount is zero where a positive amount is required.
    Zero,
    /// The amount is below the network's minimum for the operation.
    BelowMinimum {
        /// The minimum, in base units.
        minimum: u128,
    },
}

impl AmountProblem {
    /// A stable string for the problem: `empty`, `format`, `too-many-decimals`, `decimals`,
    /// `too-large`, `zero` or `below-minimum`.
    pub const fn as_str(self) -> &'static str {
        match self {
            AmountProblem::Empty => "empty",
            AmountProblem::Format => "format",
            AmountProblem::TooManyDecimals { .. } => "too-many-decimals",
            AmountProblem::Decimals { .. } => "decimals",
            AmountProblem::TooLarge => "too-large",
            AmountProblem::Zero => "zero",
            AmountProblem::BelowMinimum { .. } => "below-minimum",
        }
    }

    fn details(self) -> Value {
        match self {
            AmountProblem::TooManyDecimals { decimals } | AmountProblem::Decimals { decimals } => {
                json!({ "reason": self.as_str(), "decimals": decimals })
            }
            AmountProblem::BelowMinimum { minimum } => {
                json!({ "reason": self.as_str(), "minimum": minimum.to_string() })
            }
            AmountProblem::Empty
            | AmountProblem::Format
            | AmountProblem::TooLarge
            | AmountProblem::Zero => json!({ "reason": self.as_str() }),
        }
    }
}

impl fmt::Display for AmountProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AmountProblem::Empty => f.write_str("no amount given"),
            AmountProblem::Format => f.write_str("not a plain decimal number"),
            AmountProblem::TooManyDecimals { decimals } => {
                write!(f, "more than {decimals} digits after the point")
            }
            AmountProblem::Decimals { decimals } => {
                write!(f, "{decimals} decimals is more than 38")
            }
            AmountProblem::TooLarge => f.write_str("too large"),
            AmountProblem::Zero => f.write_str("the amount must be above zero"),
            AmountProblem::BelowMinimum { minimum } => {
                write!(f, "below the minimum of {minimum} base units")
            }
        }
    }
}

/// What is wrong with a vote.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VoteProblem {
    /// More entries than the network allows.
    TooManyEntries {
        /// Entries given.
        count: usize,
        /// The most entries allowed.
        maximum: usize,
    },
    /// The shares do not add up to 10,000 basis points.
    Sum {
        /// The sum of the shares.
        basis_points: u32,
    },
    /// An entry has a share of 0 or above 10,000 basis points.
    Share {
        /// The validator of the entry.
        validator: String,
        /// Its share.
        basis_points: u16,
    },
    /// An entry names a text that is not a validator name.
    Name {
        /// The text given.
        validator: String,
    },
    /// A share in the relay API's percentage form is not a multiple of 0.01 from 0.01 to 100.
    Percentage {
        /// The validator of the entry.
        validator: String,
    },
    /// Two entries name the same validator.
    Duplicate {
        /// The validator named twice.
        validator: String,
    },
    /// The vote does not fit the vote field's size limit.
    TooLarge {
        /// Size of the encoded vote in bytes.
        bytes: usize,
        /// The limit.
        maximum: usize,
    },
}

impl VoteProblem {
    /// A stable string for the problem: `too-many-entries`, `sum`, `share`, `name`,
    /// `percentage`, `duplicate` or `too-large`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            VoteProblem::TooManyEntries { .. } => "too-many-entries",
            VoteProblem::Sum { .. } => "sum",
            VoteProblem::Share { .. } => "share",
            VoteProblem::Name { .. } => "name",
            VoteProblem::Percentage { .. } => "percentage",
            VoteProblem::Duplicate { .. } => "duplicate",
            VoteProblem::TooLarge { .. } => "too-large",
        }
    }

    fn details(&self) -> Value {
        let reason = self.as_str();
        match self {
            VoteProblem::TooManyEntries { count, maximum } => {
                json!({ "reason": reason, "count": count, "maximum": maximum })
            }
            VoteProblem::Sum { basis_points } => {
                json!({ "reason": reason, "basisPoints": basis_points })
            }
            VoteProblem::Share {
                validator,
                basis_points,
            } => json!({ "reason": reason, "validator": validator, "basisPoints": basis_points }),
            VoteProblem::Name { validator }
            | VoteProblem::Percentage { validator }
            | VoteProblem::Duplicate { validator } => {
                json!({ "reason": reason, "validator": validator })
            }
            VoteProblem::TooLarge { bytes, maximum } => {
                json!({ "reason": reason, "bytes": bytes, "maximum": maximum })
            }
        }
    }
}

impl fmt::Display for VoteProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoteProblem::TooManyEntries { count, maximum } => {
                write!(f, "{count} entries; at most {maximum} are allowed")
            }
            VoteProblem::Sum { basis_points } => {
                write!(
                    f,
                    "the shares add up to {basis_points} basis points, not 10000"
                )
            }
            VoteProblem::Share {
                validator,
                basis_points,
            } => write!(
                f,
                "the share of {validator:?} is {basis_points} basis points; it must be 1 to 10000"
            ),
            VoteProblem::Name { validator } => write!(f, "{validator:?} is not a validator name"),
            VoteProblem::Percentage { validator } => write!(
                f,
                "the share of {validator:?} is not a multiple of 0.01 from 0.01 to 100"
            ),
            VoteProblem::Duplicate { validator } => write!(f, "{validator:?} is named twice"),
            VoteProblem::TooLarge { bytes, maximum } => {
                write!(f, "the vote is {bytes} bytes; at most {maximum} fit")
            }
        }
    }
}

/// The check a sign-in message fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignInProblem {
    /// Not a sign-in message of the supported format (lines, fixed text, length).
    Format,
    /// A field line is missing or malformed.
    Field,
    /// The origin is not a secure origin, or the URI is not the origin's `/login`.
    Origin,
    /// The message is for another network.
    Network,
    /// The public key, address or nonce has the wrong form, or the address is not the key's.
    Identity,
    /// The origin, public key or address differs from the one expected.
    Mismatch,
    /// The times are malformed, out of order, too far apart or expired.
    Expired,
}

impl SignInProblem {
    /// A stable string for the problem: `format`, `field`, `origin`, `network`, `identity`,
    /// `mismatch` or `expired`.
    pub const fn as_str(self) -> &'static str {
        match self {
            SignInProblem::Format => "format",
            SignInProblem::Field => "field",
            SignInProblem::Origin => "origin",
            SignInProblem::Network => "network",
            SignInProblem::Identity => "identity",
            SignInProblem::Mismatch => "mismatch",
            SignInProblem::Expired => "expired",
        }
    }
}

impl fmt::Display for SignInProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignInProblem::Format => "not a supported sign-in message",
            SignInProblem::Field => "a field is missing or malformed",
            SignInProblem::Origin => "the website is not a secure origin",
            SignInProblem::Network => "the message is for another network",
            SignInProblem::Identity => "the identity or nonce is malformed",
            SignInProblem::Mismatch => "the origin or identity does not match this request",
            SignInProblem::Expired => "the message has expired or has invalid times",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bad_response_reason_stays_in_the_details() {
        let error = ApiError::BadResponse {
            status: 200,
            detail: "unexpected-value".into(),
        };
        assert!(!error.to_string().contains("unexpected-value"));
        let error = Error::from(error);
        assert!(!error.to_string().contains("unexpected-value"));
        assert_eq!(error.details()["reason"], "HTTP 200: unexpected-value");
    }

    #[test]
    fn codes_and_details() {
        let error = Error::PhraseTooShort {
            words: 12,
            minimum: 18,
        };
        assert_eq!(error.code().as_str(), "PhraseTooShort");
        assert_eq!(error.code().group(), ErrorGroup::Input);
        assert_eq!(error.details(), json!({ "words": 12, "minimum": 18 }));
        let error = Error::InvalidPhrase {
            problem: PhraseProblem::UnknownWord { position: 3 },
        };
        assert_eq!(
            error.details(),
            json!({ "reason": "unknown-word", "position": 3 })
        );
        assert_eq!(
            error.to_string(),
            "the recovery phrase is not valid: word 3 is not in the BIP39 English list"
        );
        let error = Error::RateLimited {
            retry_after_seconds: Some(3),
        };
        assert_eq!(error.code().as_str(), "RateLimited");
        assert_eq!(error.code().group(), ErrorGroup::Network);
        assert_eq!(error.details(), json!({ "retryAfterSeconds": 3 }));
        assert_eq!(
            Error::Refused {
                status: 422,
                message: "no".into()
            }
            .details(),
            json!({ "status": 422, "message": "no" })
        );
    }
}
