//! The errors of this crate.

use heartwood_crypto_id::errors::ConfigError;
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
}
