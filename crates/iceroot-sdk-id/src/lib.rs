//! `iceroot-sdk-id`: keys and signing for the IceRoot network's own chain.
//!
//! The chain's accounts and validators use ML-DSA-65 keys. This crate holds what a client needs
//! to make them, and nothing else:
//!
//! - [`derive`](mod@derive): a 32-byte ML-DSA-65 seed from a BIP39 seed by hardened derivation (HMAC-SHA512
//!   with the key `"ML-DSA-65 seed"`, then hardened steps), and the parser of a hardened path.
//! - [`key`]: [`MlDsaKey`], a seed with its public key, key id, node id and address, which signs
//!   messages and transaction witnesses through Heartwood Core.
//! - [`account`]: [`IdAccount`], the key at `m/44'/coin'/account'/0'/index'` of a recovery phrase.
//! - [`address`]: [`IdAddress`], an account address and its Bech32m text (`tice` or `ice`).
//! - [`amount`]: ROOT amounts, 128 bits at 18 decimals, in display text and in the base-unit
//!   text of the wire.
//! - [`chain`]: [`IdChain`], the network description bound to an ID profile: chain id, genesis
//!   hash, address prefix, and the signing scope.
//!
//! Heartwood Core makes every public key, address, key id and signature; this crate adds the
//! derivation, which Heartwood does not have, and the wiping of secrets. The account API never
//! derives a validator's consensus or node key from a phrase: they are made from 32-byte seeds
//! ([`MlDsaKey::from_seed`]). The development fixture derives its validator seeds at the
//! generator's test-only paths.
//!
//! Rules for the whole crate: no unsafe code, no panics on untrusted input, no I/O and no clock,
//! and no secret in any `Debug` output or error.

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

pub mod account;
pub mod address;
pub mod amount;
pub mod chain;
pub mod derive;
pub mod error;
pub mod key;

pub use crate::account::IdAccount;
pub use crate::address::IdAddress;
pub use crate::chain::IdChain;
pub use crate::error::{ChainProblem, Error};
pub use crate::key::MlDsaKey;
