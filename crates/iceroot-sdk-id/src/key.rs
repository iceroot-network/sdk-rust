//! An ML-DSA-65 key made from a 32-byte seed.

use std::fmt;

use heartwood_crypto_id::transactions::codec::{TransactionId, Witness};
use heartwood_crypto_id::transactions::signer::sign_entry;
use heartwood_primitives_id::errors::SigError;
use heartwood_primitives_id::keyid::node_id;
use heartwood_primitives_id::signing::{self, AnySecretKey, SigningMessage, SigningScope};
use heartwood_primitives_id::{AnyPublicKey, AnySignature, KeyId, MlDsaSeed};
use zeroize::Zeroizing;

use crate::address::IdAddress;
use crate::error::Error;

/// The length of an ML-DSA-65 key generation seed.
pub const SEED_LEN: usize = 32;

/// An ML-DSA-65 key: its 32-byte seed, wiped when the key is dropped, and the public key made
/// from it.
///
/// A key signs; nothing hands the seed out. `Debug` shows the key id only.
pub struct MlDsaKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    public_key: AnyPublicKey,
}

impl MlDsaKey {
    /// The key of the seed `seed` (FIPS 204 `KeyGen_internal`). Any 32 bytes are a valid seed.
    pub fn from_seed(seed: Zeroizing<[u8; SEED_LEN]>) -> MlDsaKey {
        let public_key = signing_seed(&seed, None).public_key();
        MlDsaKey { seed, public_key }
    }

    /// The key of the seed in `bytes`, which must be 32 bytes long.
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<MlDsaKey, Error> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        if bytes.len() != SEED_LEN {
            return Err(Error::SeedLength {
                actual: bytes.len(),
            });
        }
        seed.copy_from_slice(bytes);
        Ok(MlDsaKey::from_seed(seed))
    }

    /// A new key from the operating system's randomness.
    pub fn generate() -> Result<MlDsaKey, Error> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Randomness)?;
        Ok(MlDsaKey::from_seed(seed))
    }

    /// The public key.
    pub fn public_key(&self) -> &AnyPublicKey {
        &self.public_key
    }

    /// The key id: the tagged hash of the scheme byte and the public key.
    pub fn key_id(&self) -> KeyId {
        self.public_key.key_id()
    }

    /// The node id of this key used as a node key.
    pub fn node_id(&self) -> [u8; 32] {
        node_id(self.public_key.scheme(), self.public_key.as_bytes())
    }

    /// The address of this key used as an account key.
    pub fn address(&self) -> IdAddress {
        IdAddress::from_public_key(&self.public_key)
    }

    /// A signature of `message` by this key: hedged, and checked by the verifier before it is
    /// returned.
    ///
    /// This is the unrestricted primitive: it signs any [`SigningMessage`] and makes none of the
    /// checks of the typed paths. A signature of a message or of a sign-in challenge is made only
    /// through [`crate::message::sign`] and [`crate::signin::sign`]; the plain message path
    /// refuses every sign-in message, and a program that builds a message signer on this function
    /// takes that duty on itself.
    pub fn sign(&self, message: &SigningMessage) -> Result<AnySignature, Error> {
        signing::sign(&self.secret(), message).map_err(signing_error)
    }

    /// The witness entry of `member` for the transaction `id` under `scope`, made by Heartwood
    /// Core's signer. `carry_key` says whether the entry carries the public key: only member 0 of
    /// a transaction with nonce 1 does.
    pub fn sign_witness(
        &self,
        id: &TransactionId,
        member: u8,
        carry_key: bool,
        scope: &SigningScope,
    ) -> Result<Witness, Error> {
        sign_entry(id, member, &self.secret(), carry_key, scope).map_err(signing_error)
    }

    /// A short-lived secret key for one signature, given its public key so that signing does not
    /// derive it again. The copy of the seed is wiped when it is dropped.
    pub(crate) fn secret(&self) -> AnySecretKey {
        AnySecretKey::MlDsa65(signing_seed(&self.seed, Some(self.public_key.clone())))
    }
}

fn signing_seed(seed: &[u8; SEED_LEN], known: Option<AnyPublicKey>) -> MlDsaSeed {
    let mut copy = Zeroizing::new([0u8; SEED_LEN]);
    copy.copy_from_slice(seed);
    let seed = MlDsaSeed::from_bytes(copy);
    match known {
        Some(public_key) => seed.with_known_public_key(public_key),
        None => seed,
    }
}

/// A failure of Heartwood's signer: no randomness is its own error, because a caller may retry;
/// every other failure (including a signature the signer's own check discarded) is `Signing`.
fn signing_error(error: SigError) -> Error {
    match error {
        SigError::Randomness => Error::Randomness,
        _ => Error::Signing,
    }
}

/// The lower-case hexadecimal text of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("key_id", &hex(&self.key_id().0))
            .finish_non_exhaustive()
    }
}
