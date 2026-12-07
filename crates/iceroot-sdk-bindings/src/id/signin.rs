//! Message signatures and the sign-in message, version 2, on the chain's own format.
//!
//! A website's server builds the message ([`build_sign_in`]) and, once the wallet has signed,
//! checks it again ([`verify_sign_in`]); the wallet checks it before the holder is asked
//! ([`parse_sign_in`]) and signs it with [`IdKey::sign_sign_in`], never with the plain
//! [`IdKey::sign_message`], which refuses it (as it refuses version 1's text).

use iceroot_sdk::signin::SignInExpected;
use iceroot_sdk_id::signin::{self, SignInRequest};
use iceroot_sdk_id::{message, wire::AnySignature, wire::SchemeId};
use serde_json::{Value, json};

use super::chain::IdChainHandle;
use super::keys::IdKey;
use super::{hex_decode, hex_encode, only, parse_public_key};
use crate::error::{BindingError, Result};
use crate::json;

/// A time in milliseconds since 1970-01-01T00:00:00Z from JavaScript, which must be a whole
/// number a double holds exactly.
pub(crate) fn milliseconds(now_ms: f64) -> Result<i64> {
    if !now_ms.is_finite() || now_ms.fract() != 0.0 || now_ms.abs() > 9_007_199_254_740_991.0 {
        return Err(BindingError::argument(
            "now is not a whole number of milliseconds",
        ));
    }
    // The check above keeps the value within the integers a double holds exactly.
    #[allow(clippy::cast_possible_truncation)]
    Ok(now_ms as i64)
}

/// The latest time in seconds a sign-in message may carry: the year 9999.
const MAX_SECONDS: u64 = 253_402_300_799;

fn signature_json(signed: message::MessageSignature) -> String {
    json!({
        "publicKey": hex_encode(signed.public_key.as_bytes()),
        "signature": hex_encode(signed.signature.as_bytes()),
        "algorithm": message::ALGORITHM,
        "network": signed.network,
    })
    .to_string()
}

fn parse_signature(text: &str) -> Result<AnySignature> {
    AnySignature::from_bytes(SchemeId::MlDsa65, &hex_decode(text, "a signature")?)
        .map_err(|_| BindingError::new("InvalidSignature", "a signature is an ML-DSA-65 signature"))
}

fn expected_of(object: &serde_json::Map<String, Value>) -> Result<SignInExpected<'_>> {
    only(
        object,
        &["origin", "publicKey", "address"],
        "the expected fields",
    )?;
    Ok(SignInExpected {
        origin: json::optional_string(object, "origin")?,
        public_key: json::optional_string(object, "publicKey")?,
        address: json::optional_string(object, "address")?,
    })
}

fn fields_json(challenge: &iceroot_sdk::signin::v2::Challenge) -> String {
    json!({
        "origin": challenge.origin,
        "uri": challenge.uri,
        "network": challenge.network,
        "publicKey": challenge.public_key,
        "address": challenge.address,
        "nonce": challenge.nonce,
        "issuedAtMs": challenge.issued_at_ms,
        "expiresAtMs": challenge.expires_at_ms,
    })
    .to_string()
}

/// The sign-in message of `request` on the network of `chain`. `request` is JSON: `{ origin,
/// publicKey, nonce, issuedAt, expiresAt }`, the key as 3,904 hexadecimal digits and the times in
/// whole seconds since 1970-01-01T00:00:00Z.
pub fn build_sign_in(chain: &IdChainHandle, request: &str) -> Result<String> {
    let request = json::parse_object(request, "the sign-in request")?;
    only(
        &request,
        &["origin", "publicKey", "nonce", "issuedAt", "expiresAt"],
        "the sign-in request",
    )?;
    let public_key = parse_public_key(json::string(&request, "publicKey")?)?;
    Ok(signin::build(
        chain.chain(),
        &SignInRequest {
            origin: json::string(&request, "origin")?,
            public_key: &public_key,
            nonce: json::string(&request, "nonce")?,
            issued_at: seconds(&request, "issuedAt")?,
            expires_at: seconds(&request, "expiresAt")?,
        },
    )?)
}

fn seconds(request: &serde_json::Map<String, Value>, key: &str) -> Result<i64> {
    i64::try_from(json::unsigned(request, key, MAX_SECONDS)?)
        .map_err(|_| BindingError::argument(format!("{key} is not a time in seconds")))
}

/// The fields of the sign-in `message` after every check on `chain`, at the time `now_ms`
/// (milliseconds since 1970-01-01T00:00:00Z). `expected` is JSON: `{ origin?, publicKey?,
/// address? }`. Returns JSON: `{ origin, uri, network, publicKey, address, nonce, issuedAtMs,
/// expiresAtMs }`; a refusal is `InvalidSignIn` with the reason.
pub fn parse_sign_in(
    chain: &IdChainHandle,
    message: &str,
    expected: &str,
    now_ms: f64,
) -> Result<String> {
    let expected = json::parse_object(expected, "the expected fields")?;
    let challenge = signin::parse(
        chain.chain(),
        message,
        &expected_of(&expected)?,
        milliseconds(now_ms)?,
    )?;
    Ok(fields_json(&challenge))
}

/// What a server runs on a signed sign-in `message` and its hexadecimal `signature`: the checks
/// of [`parse_sign_in`], then the signature by the key the message names. Returns the fields as
/// [`parse_sign_in`] does.
pub fn verify_sign_in(
    chain: &IdChainHandle,
    message: &str,
    expected: &str,
    now_ms: f64,
    signature: &str,
) -> Result<String> {
    let expected = json::parse_object(expected, "the expected fields")?;
    let challenge = signin::verify(
        chain.chain(),
        message,
        &expected_of(&expected)?,
        milliseconds(now_ms)?,
        &parse_signature(signature)?,
    )?;
    Ok(fields_json(&challenge))
}

/// Whether `signature` (hex) is the signature of the text `message` by `public_key` (hex) on
/// `chain`. A key or signature of the wrong form fails the check and is never an error.
pub fn verify_message(
    chain: &IdChainHandle,
    message: &[u8],
    public_key: &str,
    signature: &str,
) -> bool {
    let (Ok(text), Ok(key), Ok(signature)) = (
        std::str::from_utf8(message),
        parse_public_key(public_key),
        parse_signature(signature),
    ) else {
        return false;
    };
    message::verify(chain.chain(), text, &key, &signature)
}

impl IdKey {
    /// The message signature of `message`'s bytes on `chain`: ML-DSA-65 over the off-chain message
    /// tag, the chain id, the genesis hash and the SHA-256 of the text. JSON: `{ publicKey,
    /// signature, algorithm, network }`, hexadecimal text. The bytes must be UTF-8 text; any other
    /// bytes, an ownership proof's or an account link's text and any sign-in message of version 1
    /// or 2 are refused with `InvalidArgument`: a sign-in message is signed only with
    /// [`IdKey::sign_sign_in`].
    pub fn sign_message(&self, chain: &IdChainHandle, message: &[u8]) -> Result<String> {
        Ok(signature_json(message::sign(
            chain.chain(),
            self.key()?,
            message,
        )?))
    }

    /// The signature of the sign-in `message`, for the website of `origin` (as the browser
    /// reports it), at `now_ms`: the message is checked against that origin, this key's public key
    /// and address, the network of `chain` and the time first, and signed only if every check
    /// passes. JSON as [`IdKey::sign_message`]; a refusal is `InvalidSignIn` with the reason.
    pub fn sign_sign_in(
        &self,
        chain: &IdChainHandle,
        message: &str,
        origin: &str,
        now_ms: f64,
    ) -> Result<String> {
        Ok(signature_json(signin::sign(
            chain.chain(),
            self.key()?,
            message,
            origin,
            milliseconds(now_ms)?,
        )?))
    }
}
