//! The IceRoot chain's own formats: ML-DSA-65 keys, Bech32m addresses, ROOT amounts, the builders
//! of its transactions and the client of its node API (version 2).
//!
//! The same rules as the rest of the bindings hold:
//!
//! - Secret keys stay in the binding. [`keys::IdKey`] holds an ML-DSA-65 key made from a recovery
//!   phrase or a 32-byte seed; a host receives public keys, addresses and signatures only, signs
//!   through the key, and there is no way to read the seed back. [`keys::IdKey::release`] wipes
//!   the key where it is held.
//! - Structured values cross as JSON text, bytes as lower-case hexadecimal text (public keys,
//!   signatures, hashes) or as byte arrays (signing payloads, signed transactions). ROOT amounts,
//!   nonces, chain ids and every other integer of 64 bits or more are decimal strings; smaller
//!   integers are numbers.
//! - Nothing here does I/O. The node API's requests are built and its answers decoded
//!   ([`api`]); the host sends them.
//!
//! | Module | What |
//! |---|---|
//! | [`keys`] | [`keys::IdKey`]: the account at a path of a recovery phrase, or a key of a seed |
//! | [`chain`] | [`chain::IdChainHandle`] (the profile's pinned chain), [`chain::Ceremony`], [`chain::FeeScheduleHandle`], addresses, ROOT amounts and the name rules |
//! | [`build`] | [`build::Builder`], [`build::Draft`], [`build::Signed`] and [`build::Authorization`] |
//! | [`api`] | [`api::Session`] and [`api::PreparedCall`]: the v2 requests and their decoders |
//!
//! The codes of the errors are in [`error`].

pub mod api;
pub mod build;
pub mod chain;
pub mod error;
pub mod keys;

use iceroot_sdk::profile::Hrp;
use iceroot_sdk_id::wire::{AnyPublicKey, SchemeId};
use iceroot_sdk_id::{IdAddress, MlDsaKey};

use crate::error::{BindingError, Result};

/// The lower-case hexadecimal text of `bytes`.
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of the hexadecimal text `text` (either case, an even number of digits), named
/// `what` in the error.
pub fn hex_decode(text: &str, what: &str) -> Result<Vec<u8>> {
    let bad = || BindingError::argument(format!("{what} is not hexadecimal text"));
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(bad());
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).map_err(|_| bad())?;
            u8::from_str_radix(digits, 16).map_err(|_| bad())
        })
        .collect()
}

/// The address in `text` with the prefix `hrp` (`tice` or `ice`).
pub fn parse_address(hrp: Hrp, text: &str) -> Result<IdAddress> {
    Ok(IdAddress::parse(text, hrp)?)
}

/// The prefix named by `text`: `tice` or `ice`.
pub fn parse_hrp(text: &str) -> Result<Hrp> {
    match text {
        "tice" => Ok(Hrp::Tice),
        "ice" => Ok(Hrp::Ice),
        _ => Err(BindingError::argument(
            "an address prefix is \"tice\" or \"ice\"",
        )),
    }
}

/// The ML-DSA-65 public key in the hexadecimal text `text`.
pub fn parse_public_key(text: &str) -> Result<AnyPublicKey> {
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &hex_decode(text, "a public key")?).map_err(|_| {
        BindingError::new(
            "InvalidPublicKey",
            "a public key is 1,952 bytes of an ML-DSA-65 key",
        )
    })
}

/// The key id, node id and address (all as hexadecimal text) that a key's public part gives.
pub(crate) fn key_ids(key: &MlDsaKey) -> (String, String, String) {
    (
        hex_encode(&key.key_id().0),
        hex_encode(&key.node_id()),
        hex_encode(key.address().as_bytes()),
    )
}
