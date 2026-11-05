//! The message signature a proof carries: BIP340 Schnorr over the SHA-256 of the message, signed
//! as the reference implementation signs any message. Only the proof's own signing and checking
//! are here; the SDK signs no other message in this format.

use heartwood_crypto::Aux;
use heartwood_crypto::PublicKey;
use heartwood_crypto::crypto::sig::{self, SchemeId, Signature, SigningDomain};
use heartwood_crypto::errors::SigError;
use heartwood_crypto::identities::KeyPair;

use crate::error::Error;

/// The algorithm name of message signatures in the classical format.
pub const ALGORITHM: &str = "secp256k1-bip340-sha256";

/// The signing domain of off-chain messages. In the classical format the domain changes no bytes.
const MESSAGE_DOMAIN: SigningDomain = SigningDomain::Message;

/// The BIP340 signature of the 32-byte `digest` by `keys`, signed as it is, in the message
/// domain.
pub(crate) fn sign_digest_with_keys(
    keys: &KeyPair,
    digest: &[u8; 32],
    aux: Aux,
) -> Result<Signature, Error> {
    sig::sign(
        SchemeId::Secp256k1Bip340,
        MESSAGE_DOMAIN,
        digest,
        keys.secret_key(),
        aux,
    )
    .map_err(|error| match error {
        SigError::Randomness => Error::RandomnessUnavailable,
        other => Error::SigningFailed {
            reason: other.to_string(),
        },
    })
}

/// Whether `signature` is a BIP340 signature of the 32-byte `digest` for `public_key`, read as
/// the reference implementation reads it: a 33-byte key by its x coordinate, a 32-byte key as an
/// x-only key; any other key fails.
pub(crate) fn verify_digest(digest: &[u8; 32], signature: &Signature, public_key: &[u8]) -> bool {
    sig::verify(
        SchemeId::Secp256k1Bip340,
        MESSAGE_DOMAIN,
        digest,
        signature,
        public_key,
    )
}

/// The public key in `text`, if it is a valid compressed key in lowercase hex (`02` or `03` and
/// 32 bytes).
pub(crate) fn compressed_key(text: &str) -> Option<PublicKey> {
    let valid_form = text.len() == 66
        && (text.starts_with("02") || text.starts_with("03"))
        && crate::utils::is_lower_hex(text);
    if !valid_form {
        return None;
    }
    PublicKey::from_hex(text).ok()
}
