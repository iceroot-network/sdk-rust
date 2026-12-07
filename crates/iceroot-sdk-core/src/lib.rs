//! `iceroot-sdk-core`: the core of the IceRoot SDK.
//!
//! What every part of the SDK shares, without any input or output: the network profile, recovery
//! phrases, exact amounts, the wallet derivation path and the rules about what a plain message
//! signature may cover. The IceRoot chain's own formats (ML-DSA-65 keys, Bech32m addresses, the
//! builders of its transactions and the client of its node API) build on it in `iceroot-sdk-id`,
//! and the WebAssembly and native bindings expose both.
//!
//! - [`profile`]: the network profile, its backend, format stage and capabilities.
//! - [`phrase`] and [`derivation`]: BIP39 recovery phrases and the wallet derivation path.
//! - [`keys`]: the options of an account made from a phrase.
//! - [`amount`]: exact amounts.
//! - [`message`] and [`signin`]: what a plain message signature may cover, and the sign-in
//!   message.
//! - [`error`]: the one error type, with stable codes.
//!
//! The values both this crate and the node API client use (asset ids, vote entries, supply
//! figures and rejection reasons) are the client's own types, re-exported here.
//!
//! Rules for the whole crate: no unsafe code, no panics on untrusted input, no I/O and no clock
//! (the caller passes the time), no floating point in amounts, and no secret in any `Debug` output
//! or error.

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

pub mod amount;
pub mod derivation;
pub mod error;
pub mod keys;
pub mod message;
pub mod phrase;
pub mod profile;
pub mod signin;

mod time;
mod utils;

pub use crate::amount::{Amount, AssetId};
pub use crate::error::{Error, ErrorCode};
pub use crate::keys::AccountOptions;
pub use crate::phrase::Mnemonic;
pub use crate::profile::{Capability, Profile, Stage};
