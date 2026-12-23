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
//! - [`fee`]: [`FeeSchedule`], the fee floor of the milestone in force.
//! - [`build`]: [`IdBuilder`], which builds transactions with their fee worked out, and
//!   [`IdDraft`], which gives the message to sign, takes the witness entries and returns the
//!   transaction ([`IdTransaction`]).
//! - [`offer`]: [`IdOffer`] and [`IdSignedOffer`], the maker's side of an atomic swap: the offer,
//!   its signing path and the offer file a taker reads. [`htlc`]: the secret and the hash lock of
//!   a hash time-locked transfer.
//! - [`names`]: [`NameRules`], the rules a new name must meet, and [`NameAuthorization`], the
//!   holder's signed permission for a name claim.
//! - [`message`] and [`signin`]: message signatures (ML-DSA-65 over the off-chain message tag, the
//!   chain id and the genesis hash), the plain path that refuses sign-in text, and the sign-in
//!   message of version 2 with its checked signing path and the server's verification.
//! - [`ceremony`]: [`IdCeremony`], the context of the signatures inside the genesis block.
//! - [`chain`]: [`IdChain`], the network description bound to an ID profile: chain id, genesis
//!   hash, address prefix, and the signing scope.
//! - [`wire`]: the types of Heartwood Core that appear in this crate's signatures (keys,
//!   signatures, witness entries, operation kinds, the transaction rules), re-exported so that a
//!   binding needs no dependency of its own on them.
//! - [`vote`]: the vote library's snapshot read from the indexer's snapshot route.
//! - [`relay`]: the chain pin the node API client holds a relay to, the check of a relay's
//!   configuration against an [`IdChain`], and the fee floor read from that configuration.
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
pub mod build;
pub mod ceremony;
pub mod chain;
pub mod derive;
pub mod error;
pub mod fee;
pub mod htlc;
pub mod key;
pub mod message;
pub mod names;
pub mod offer;
pub mod relay;
mod scrub;
pub mod signin;
pub mod vote;
pub mod wire;

pub use crate::account::IdAccount;
pub use crate::address::IdAddress;
pub use crate::build::{
    AssetMetadata, Fee, IdBuilder, IdDraft, IdTransaction, NewAsset, TimeLockOutput, ValidatorKey,
};
pub use crate::ceremony::IdCeremony;
pub use crate::chain::IdChain;
pub use crate::error::{BuildProblem, ChainProblem, Error, FeeProblem};
pub use crate::fee::{FeeSchedule, FloorDetail};
pub use crate::key::MlDsaKey;
pub use crate::names::{NameAuthorization, NameRules};
pub use crate::offer::{IdOffer, IdSignedOffer};
