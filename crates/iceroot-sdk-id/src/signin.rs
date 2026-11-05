//! The sign-in message, version 2, on the chain's own format: built by a website's server,
//! checked and signed by the wallet, and checked again by the server.
//!
//! The text and its forms are [`iceroot_sdk_core::signin::v2`]'s. This module adds what needs the
//! chain and the key types: the network line is the chain's name, the address is the key's own
//! (in the chain's prefix), and the signature is [`crate::message`]'s, which the server verifies
//! with [`verify`].
//!
//! The wallet signs with [`sign`] only: it checks the message against the origin of the page that
//! asks (as the browser reports it, never one the page claims), the key's own identity and the
//! time, and signs nothing that fails. [`crate::message::sign`], the plain path, refuses every
//! sign-in message of both versions, so a website cannot have one signed through it.

use heartwood_primitives_id::{AnyPublicKey, AnySignature, SchemeId};
use iceroot_sdk_core::error::{Error as CoreError, SignInProblem};
use iceroot_sdk_core::signin::SignInExpected;
use iceroot_sdk_core::signin::v2::{self, Challenge, Fields};

use crate::address::IdAddress;
use crate::chain::IdChain;
use crate::error::Error;
use crate::key::{MlDsaKey, hex};
use crate::message::{self, MessageSignature};

/// What a server puts in a new sign-in message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRequest<'a> {
    /// The website's origin, for example `https://validators.example`.
    pub origin: &'a str,
    /// The signer's public key.
    pub public_key: &'a AnyPublicKey,
    /// A single-use nonce: 64 lowercase hex digits from 32 random bytes.
    pub nonce: &'a str,
    /// When the message is issued, in seconds since 1970-01-01T00:00:00Z.
    pub issued_at: i64,
    /// When it expires, in seconds since 1970-01-01T00:00:00Z; at most 300 seconds later.
    pub expires_at: i64,
}

fn problem(problem: SignInProblem) -> Error {
    Error::Core(CoreError::InvalidSignIn { problem })
}

/// The address text of `public_key` on `chain`.
fn address_text(chain: &IdChain, public_key: &AnyPublicKey) -> String {
    chain.address_text(&IdAddress::from_public_key(public_key))
}

/// The sign-in message of `request` on `chain`.
///
/// # Errors
///
/// [`Error::Core`] with `InvalidSignIn` and the reason when a field breaks its form.
pub fn build(chain: &IdChain, request: &SignInRequest<'_>) -> Result<String, Error> {
    Ok(v2::compose(&Fields {
        origin: request.origin,
        network: chain.name(),
        public_key: &hex(request.public_key.as_bytes()),
        address: &address_text(chain, request.public_key),
        nonce: request.nonce,
        issued_at: request.issued_at,
        expires_at: request.expires_at,
    })?)
}

/// Check the sign-in `message` for `chain`, against what the reader `expected`, at the reader's
/// time `now_ms` (milliseconds since 1970-01-01T00:00:00Z). Unset expectations are not compared,
/// so a wallet sets every one: the origin of the page that asks, and the selected identity's
/// public key and address.
///
/// # Errors
///
/// [`Error::Core`] with `InvalidSignIn` and the reason: the forms and times first (see
/// [`v2::parse_text`]; the times must be whole seconds in UTC with the letter `Z`, as [`build`]
/// writes them, and any other form of them is `expired`), then `network` (another network's name), `identity` (a public key that
/// is not an ML-DSA-65 key, or an address that is not the key's on this network) and `mismatch`
/// (an expectation that differs).
pub fn parse(
    chain: &IdChain,
    message: &str,
    expected: &SignInExpected<'_>,
    now_ms: i64,
) -> Result<Challenge, Error> {
    let challenge = v2::parse_text(message, Some(now_ms))?;
    require_canonical_times(message, &challenge)?;
    if challenge.network != chain.name() {
        return Err(problem(SignInProblem::Network));
    }
    challenge_key(chain, &challenge)?;
    let mismatch =
        |wanted: Option<&str>, actual: &str| wanted.is_some_and(|wanted| wanted != actual);
    if mismatch(expected.origin, &challenge.origin)
        || mismatch(expected.public_key, &challenge.public_key)
        || mismatch(expected.address, &challenge.address)
    {
        return Err(problem(SignInProblem::Mismatch));
    }
    Ok(challenge)
}

/// The checked path reads the times only in the form [`build`] writes: whole seconds, in UTC, with
/// the letter `Z`. The text of one challenge is then one text. The plain path's refusal
/// ([`iceroot_sdk_core::signin::is_sign_in_text`]) stays wider and also covers a fraction of a
/// second or an offset.
fn require_canonical_times(message: &str, challenge: &Challenge) -> Result<(), Error> {
    let canonical = |ms: i64| (ms % 1000 == 0).then_some(ms / 1000);
    let (Some(issued_at), Some(expires_at)) = (
        canonical(challenge.issued_at_ms),
        canonical(challenge.expires_at_ms),
    ) else {
        return Err(problem(SignInProblem::Expired));
    };
    let again = v2::compose(&Fields {
        origin: &challenge.origin,
        network: &challenge.network,
        public_key: &challenge.public_key,
        address: &challenge.address,
        nonce: &challenge.nonce,
        issued_at,
        expires_at,
    })?;
    if again == message {
        Ok(())
    } else {
        Err(problem(SignInProblem::Expired))
    }
}

/// The public key a checked challenge names, once its address is shown to be the key's.
fn challenge_key(chain: &IdChain, challenge: &Challenge) -> Result<AnyPublicKey, Error> {
    let bytes = heartwood_primitives_id::hex::decode(&challenge.public_key)
        .map_err(|_| problem(SignInProblem::Identity))?;
    let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes)
        .map_err(|_| problem(SignInProblem::Identity))?;
    if address_text(chain, &key) != challenge.address {
        return Err(problem(SignInProblem::Identity));
    }
    Ok(key)
}

/// Sign the sign-in `message` with `key`, for the website of `origin` (the origin of the page
/// that asks, as the browser reports it), at the signer's time `now_ms`.
///
/// The message is first checked with [`parse`], expecting `origin` and the key's own public key
/// and address, so a challenge made for another website, another identity or another network, or
/// one that has lapsed, is never signed.
///
/// # Errors
///
/// [`Error::Core`] with `InvalidSignIn` and the reason when a check fails.
pub fn sign(
    chain: &IdChain,
    key: &MlDsaKey,
    message: &str,
    origin: &str,
    now_ms: i64,
) -> Result<MessageSignature, Error> {
    let public_key = hex(key.public_key().as_bytes());
    let address = address_text(chain, key.public_key());
    parse(
        chain,
        message,
        &SignInExpected {
            origin: Some(origin),
            public_key: Some(&public_key),
            address: Some(&address),
        },
        now_ms,
    )?;
    message::signature_of(chain, key, message)
}

/// What a server runs on a signed sign-in message: the message is checked as [`parse`] does, and
/// `signature` must be its named key's signature of it on `chain`. Returns the checked fields,
/// whose `nonce` the server compares with the one it issued and then spends.
///
/// # Errors
///
/// [`Error::Core`] with `InvalidSignIn` and the reason; `identity` also when the signature is not
/// the named key's.
pub fn verify(
    chain: &IdChain,
    message: &str,
    expected: &SignInExpected<'_>,
    now_ms: i64,
    signature: &AnySignature,
) -> Result<Challenge, Error> {
    let challenge = parse(chain, message, expected, now_ms)?;
    let key = challenge_key(chain, &challenge)?;
    if !message::verify(chain, message, &key, signature) {
        return Err(problem(SignInProblem::Identity));
    }
    Ok(challenge)
}
