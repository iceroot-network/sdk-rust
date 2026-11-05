//! The boundary the IceRoot SDK's bindings share.
//!
//! The SDK's TypeScript interface has two implementations: the WebAssembly module of the
//! TypeScript package, and the native Tauri plugin (`tauri-plugin-iceroot`) behind the same
//! interface for desktop and mobile apps. Both hand the same calls to the SDK's Rust core, so the
//! code that reads their arguments and writes their answers lives here once: each function takes
//! the values the TypeScript wrapper passes (JSON text in the shape of the TypeScript API, bytes,
//! numbers) and returns the answer in the same shape, and each failure is a [`BindingError`] with
//! the core's stable code and structured details. A binding adds only what its host needs: the
//! WebAssembly module its exports and JavaScript values, the plugin its commands and the key
//! handles it keeps.
//!
//! Rules for the whole crate:
//!
//! - Secret keys stay in the binding: a host receives public keys, addresses and signatures only,
//!   and [`id::keys::IdKey::release`] and [`legacy::ProofKey::release`] wipe a key where it is held.
//!   Phrases and passwords given as bytes are overwritten with zeros whatever the outcome, and
//!   owned copies of secrets are wiped when a call ends.
//! - Untrusted input never causes a panic: every failure is a [`BindingError`].
//! - No I/O. Requests to a node are built and their answers decoded here ([`id::api`]); the host sends
//!   them (the TypeScript wrapper with `fetch`, the plugin with reqwest).
//! - Structured values cross as JSON text. Amounts and nonces are decimal strings, because
//!   JavaScript numbers cannot hold every `u64` or `u128`; the TypeScript wrappers make them
//!   `bigint`.
//!
//! The feature `id` (on by default) holds the IceRoot chain's own formats in [`id`]; a host that
//! turns default features off links none of ML-DSA-65, the Bech32m addresses, the builders and the
//! version 2 node client.
//!
//! The features `fixed-aux` and `keystore-testing` add the test seams of the bindings' test builds
//! (fixed signing randomness, the keystore vectors' salts and nonces); no build that ships enables
//! them.

pub mod api;
pub mod digest;
pub mod error;
#[cfg(feature = "id")]
pub mod id;
pub mod json;
pub mod keystore;
#[cfg(feature = "legacy")]
pub mod legacy;
pub mod phrase;
pub mod profile;
pub mod vote;
mod write;

pub use crate::error::{BindingError, Result};
