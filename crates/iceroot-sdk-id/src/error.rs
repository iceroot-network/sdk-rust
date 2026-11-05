//! The errors of this crate.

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
}
