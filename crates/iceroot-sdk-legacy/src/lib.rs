//! `iceroot-sdk-legacy`: the legacy proof package of the IceRoot SDK.
//!
//! The SDK's main packages speak the IceRoot chain's own formats only. This small package keeps
//! the one function of the classical release that is still needed: the ownership proofs of Solar
//! addresses ([`ownership`]), whose proofs made so far must verify exactly as they do today. It
//! is frozen: it depends on the byte-exact layer of the classical release (`heartwood-crypto` at
//! the tag `crypto-v0.1.0`, which is what the proofs made so far were made with), shares no type
//! with the other crates, and is not re-exported by them.
//!
//! - [`ownership`]: build, parse, sign and verify the version 1 proof of a Solar address, naming
//!   an IceRoot account. `docs/ownership-proofs.md` specifies the format.
//! - [`address`]: the Base58Check address of the classical release, for the proofs' source
//!   address (network byte 63).
//! - [`error`]: the one error type, with stable codes.
//!
//! Rules for the whole crate: no unsafe code, no panics on untrusted input, no I/O and no clock
//! (the caller passes the time), and no secret in any `Debug` output or error.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod address;
pub mod error;
pub mod ownership;

mod message;
mod time;
mod utils;

pub use crate::address::Address;
pub use crate::error::{Error, ProofProblem};

/// The auxiliary randomness of a signature. Outside tests only [`Aux::random`] exists.
pub use heartwood_crypto::Aux;
/// A public key, as `heartwood-crypto` parses it.
pub use heartwood_crypto::PublicKey;
