//! The IceRoot chain's own formats: ML-DSA-65 keys, Bech32m addresses, ROOT amounts, the builders
//! of its transactions and the client of its node API (version 2).
//!
//! The same rules as the rest of the bindings hold. The hosts (the WebAssembly module, the native
//! plugin) wrap these functions and types:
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
//! - Arguments are strict: a member a function does not read is an error, not a value left out
//!   without notice. Amounts, nonces, heights and chain ids are decimal strings with no sign and no
//!   leading zero (the base-unit text of the wire), and bytes are hexadecimal digits only.
//!
//! | Module | What |
//! |---|---|
//! | [`keys`] | [`keys::IdKey`]: the account at a path of a recovery phrase (given, or held by a keystore the binding opens), or a key of a seed |
//! | [`chain`] | [`chain::IdChainHandle`] (the profile's pinned chain), [`chain::Ceremony`], [`chain::FeeScheduleHandle`], addresses, ROOT amounts and the name rules |
//! | [`build`] | [`build::Builder`], [`build::Draft`], [`build::Signed`] and [`build::Authorization`] |
//! | [`assets`] | the builders of the asset group (native assets and their authority, the exit, time locks, hash locks, swaps) and of the validator resignation, and the JSON a preview and a summary write for each of them |
//! | [`offer`] | [`offer::Offer`] and [`offer::SignedOffer`]: a swap offer, its signing and the offer file |
//! | [`signer`] | [`signer::plan`]: which held keys sign for an account (a rotated account key, a second key, the members of a multisig account), from the account's record |
//! | [`signin`] | message signatures and the sign-in message, version 2: [`signin::build_sign_in`], [`signin::parse_sign_in`], [`signin::verify_sign_in`], [`signin::verify_message`], and `IdKey::sign_message` and `IdKey::sign_sign_in` |
//! | [`api`] | [`api::Session`] and [`api::PreparedCall`]: the v2 requests and their decoders |
//! | [`indexer`] | [`indexer::IndexerSession`]: the client of the indexer's routes, held to the chain by its status and configuration |
//! | [`stream`] | [`stream::IndexerStream`]: one connection of the indexer's event stream, fed chunks of bytes |
//! | [`wait`] | [`wait::FinalityWait`]: the wait for a transaction to be final, which the host drives |
//! | [`facts`] | the declaration memo, the facts shown beside a name and the vote snapshot of the indexer's pages |
//!
//! The codes of the errors are in [`error`].

pub mod api;
pub mod assets;
pub mod build;
pub mod chain;
pub mod error;
pub mod facts;
pub mod indexer;
pub mod keys;
pub mod offer;
pub mod signer;
pub mod signin;
pub mod signing;
pub mod stream;
pub mod wait;
pub mod wallet;

use iceroot_sdk::Amount;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_id::wire::{AnyPublicKey, SchemeId};
use iceroot_sdk_id::{IdAddress, MlDsaKey};

use serde_json::{Map, Value};

use crate::error::{BindingError, Result};
use crate::json;

/// Keep the decoder's explanation of a node answer out of the displayed message.
fn bad_answer(message: &'static str) -> impl FnOnce(serde_json::Error) -> BindingError {
    move |error| {
        let detail = iceroot_sdk::api::node_text(&error.to_string());
        BindingError::with_details(
            "InvalidArgument",
            message,
            serde_json::json!({ "detail": detail }),
        )
    }
}

/// The `details` of an error: the member `problem` and the members of `extra` (a JSON object, or
/// nothing). `problem` is written last, so no member of `extra` can replace it.
pub(crate) fn problem_details(problem: &str, extra: Value) -> Value {
    let mut details = match extra {
        Value::Object(members) => members,
        _ => Map::new(),
    };
    details.insert("problem".to_owned(), Value::String(problem.to_owned()));
    Value::Object(details)
}

/// The number in the base-unit text of the wire, which `value` must be: ASCII digits only, no
/// sign, no leading zero, at most 2^128 - 1. A JavaScript number is not accepted, since it could
/// not hold every value.
pub fn decimal(value: &Value, what: &str) -> Result<u128> {
    let text = value
        .as_str()
        .ok_or_else(|| BindingError::argument(format!("{what} is not a string")))?;
    iceroot_sdk_id::amount::parse_base_units(text)
        .map(iceroot_sdk::Amount::base_units)
        .map_err(|_| {
            // Text of the right form is refused only for its size.
            let formed = !text.is_empty()
                && !text.starts_with('0')
                && text.bytes().all(|byte| byte.is_ascii_digit());
            BindingError::argument(if formed {
                format!("{what} is out of range")
            } else {
                format!("{what} is not a decimal integer without a sign or a leading zero")
            })
        })
}

/// As [`decimal`], at most 2^64 - 1.
pub fn decimal_u64(value: &Value, what: &str) -> Result<u64> {
    u64::try_from(decimal(value, what)?)
        .map_err(|_| BindingError::argument(format!("{what} is out of range")))
}

/// As [`decimal_u64`], where a JSON number is accepted too.
pub fn number_or_decimal_u64(value: &Value, what: &str) -> Result<u64> {
    match value.as_u64() {
        Some(number) => Ok(number),
        None if value.is_string() => decimal_u64(value, what),
        None => Err(BindingError::argument(format!(
            "{what} is not a whole number of at most 2^64 - 1"
        ))),
    }
}

/// The amount member `key` of `object`, in the base-unit text of the wire.
pub fn amount_member(object: &Map<String, Value>, key: &str) -> Result<Amount> {
    decimal(json::member(object, key)?, key).map(Amount::from_base_units)
}

/// Refuses a member of `object` that is not in `allowed`: a misspelt name is an error, not a
/// value that is silently left out.
pub fn only(object: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<()> {
    match object.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(unknown) => Err(BindingError::argument(format!(
            "{what} has no member named {unknown:?}"
        ))),
        None => Ok(()),
    }
}

/// The lower-case hexadecimal text of `bytes`.
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of the hexadecimal text `text` (either case, an even number of digits), named
/// `what` in the error.
pub fn hex_decode(text: &str, what: &str) -> Result<Vec<u8>> {
    let bad = || BindingError::argument(format!("{what} is not hexadecimal text"));
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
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
