//! The errors of this crate.

use heartwood_crypto_id::errors::ConfigError;
use heartwood_crypto_id::transactions::builders::BuildError;
use heartwood_crypto_id::transactions::codec::DecodeError;
use heartwood_crypto_id::transactions::types::BodyError;
use heartwood_primitives_id::errors::{AddressError, AmountError, AssetError};

/// Why a path was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PathProblem {
    /// The path does not start with `m` and a step.
    #[error("the path does not start with m/ and at least one step")]
    Shape,
    /// A step is not a number below 2^31 followed by `'` or `h`.
    #[error("a step is not a number below 2^31 followed by ' or h")]
    Step,
    /// A step is not hardened. Only hardened steps exist.
    #[error("a step is not hardened")]
    NotHardened,
}

/// Why a network is not the one a profile is bound to, or cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChainProblem {
    /// The profile does not use the ID formats.
    #[error("the profile does not use the IceRoot formats")]
    NotIdProfile,
    /// The profile has no address prefix.
    #[error("the profile has no address prefix")]
    NoPrefix,
    /// Another address prefix.
    #[error("the address prefix is {actual}, not {expected}")]
    Prefix {
        /// The profile's prefix.
        expected: &'static str,
        /// The network's.
        actual: &'static str,
    },
    /// Another coin type.
    #[error("the coin type is {actual}, not {expected}")]
    CoinType {
        /// The profile's coin type.
        expected: u32,
        /// The network's.
        actual: u32,
    },
    /// Another chain id.
    #[error("the chain id is {actual}, not {expected}")]
    ChainId {
        /// The pinned (or loaded) chain id.
        expected: u64,
        /// The one found.
        actual: u64,
    },
    /// Another genesis hash.
    #[error("the genesis hash is {actual}, not {expected}")]
    GenesisHash {
        /// The pinned (or loaded) genesis hash, in hex.
        expected: String,
        /// The one found, in hex.
        actual: String,
    },
    /// The network has no genesis hash yet, so nothing can be bound to it.
    #[error("the network has no genesis hash yet")]
    NoGenesis,
}

impl ChainProblem {
    /// A stable string for the problem: `not-id-profile`, `no-prefix`, `prefix`, `coin-type`,
    /// `chain-id`, `genesis-hash` or `no-genesis`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ChainProblem::NotIdProfile => "not-id-profile",
            ChainProblem::NoPrefix => "no-prefix",
            ChainProblem::Prefix { .. } => "prefix",
            ChainProblem::CoinType { .. } => "coin-type",
            ChainProblem::ChainId { .. } => "chain-id",
            ChainProblem::GenesisHash { .. } => "genesis-hash",
            ChainProblem::NoGenesis => "no-genesis",
        }
    }
}

/// Why a fee could not be worked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FeeProblem {
    /// The base rate is 0; the specification requires an integer above 0.
    #[error("the base rate of the fee is 0")]
    MinFeeZero,
    /// A value the milestone should set is not set.
    #[error("the milestone does not set {0}")]
    Unset(&'static str),
    /// The operation has no surcharge to set (a ROOT burn, a resignation, the genesis issuance).
    #[error("the operation has no surcharge")]
    NoSurcharge,
    /// A surcharge is above 2^40 bytes, the most the configuration allows.
    #[error("a surcharge is above 2^40 bytes")]
    AddonRange,
    /// The floor does not fit 128 bits.
    #[error("the fee floor does not fit 128 bits")]
    Overflow,
    /// The fee asked for is below the floor.
    #[error("the fee {fee} is below the floor {floor}")]
    BelowFloor {
        /// The floor, in base units.
        floor: u128,
        /// The fee asked for, in base units.
        fee: u128,
    },
}

/// Why a transaction could not be put together, apart from Heartwood Core's own refusals.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildProblem {
    /// A transaction of an account has a nonce from 1; 0 belongs to the genesis issuance.
    #[error("a nonce starts at 1")]
    NonceZero,
    /// The signing members must be one or more, each below the most a milestone allows, no
    /// member twice, and member 0 at the account's first transaction.
    #[error(
        "the signing members are none, too many, out of range, repeated or lack member 0 at nonce 1"
    )]
    Signers,
    /// The witness entries are not those of the members the builder planned the fee for.
    #[error("the witness is for members {given:?}, the fee was worked out for {planned:?}")]
    WitnessMembers {
        /// The members the builder planned for.
        planned: Vec<u8>,
        /// The members of the entries given.
        given: Vec<u8>,
    },
}

/// The errors of keys and accounts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A path was refused.
    #[error("the path was refused: {0}")]
    Path(#[from] PathProblem),
    /// A phrase, passphrase or account number was refused, or the profile does not use ML-DSA-65
    /// keys.
    #[error(transparent)]
    Core(#[from] iceroot_sdk_core::Error),
    /// A seed is not 32 bytes long.
    #[error("a seed has {actual} bytes, not 32")]
    SeedLength {
        /// The length given.
        actual: usize,
    },
    /// The key derivation failed.
    #[error("the key derivation failed")]
    Derivation,
    /// No randomness was available for a new seed.
    #[error("no random bytes available")]
    Randomness,
    /// A signature could not be made.
    #[error("signing failed")]
    Signing,
    /// Address text was refused.
    #[error(transparent)]
    Address(#[from] AddressError),
    /// A base-unit amount text was refused.
    #[error(transparent)]
    Amount(#[from] AmountError),
    /// An asset id text was refused.
    #[error(transparent)]
    Asset(#[from] AssetError),
    /// The network description was refused.
    #[error("the network description was refused: {0}")]
    Network(#[from] ConfigError),
    /// The network is not the one the profile is bound to, or has no genesis yet.
    #[error("the network is not the profile's: {0}")]
    Chain(#[from] ChainProblem),
    /// The fee could not be worked out or is below the floor.
    #[error("fee: {0}")]
    Fee(#[from] FeeProblem),
    /// A transaction could not be put together.
    #[error("transaction: {0}")]
    Problem(#[from] BuildProblem),
    /// Heartwood Core's builder refused the transaction; the code of the refusal is
    /// [`heartwood_crypto_id::transactions::builders::BuildError::code`].
    #[error("the transaction was refused: {0}")]
    Build(#[from] BuildError),
    /// Heartwood Core's decoder refused transaction bytes; the code of the refusal is
    /// [`DecodeError::code`].
    #[error("the transaction bytes were refused: {0}")]
    Decode(#[from] DecodeError<BodyError>),
}
