//! An ML-DSA-65 key made from a 32-byte seed.

use std::fmt;

use heartwood_crypto::transactions::codec::{TransactionId, Witness};
use heartwood_crypto::transactions::signer::sign_entry;
use heartwood_primitives::errors::SigError;
use heartwood_primitives::keyid::node_id;
use heartwood_primitives::signing::{self, AnySecretKey, SigningMessage, SigningScope};
use heartwood_primitives::{AnyPublicKey, AnySignature, KeyId, MlDsaSeed};
use zeroize::Zeroizing;

use crate::address::IdAddress;
use crate::error::Error;
use crate::scrub;

/// The length of an ML-DSA-65 key generation seed.
pub const SEED_LEN: usize = 32;

/// An ML-DSA-65 key: its 32-byte seed, wiped when the key is dropped, and the public key made
/// from it.
///
/// A key signs; nothing hands the seed out. `Debug` shows the key id only.
///
/// The seed lives on the heap, in a buffer of its own that is made once and never grows. A key is
/// moved (into a handle, into the node of a map) and a move copies the bytes of the value: with
/// the seed inline, every move would leave a copy of it behind in the place the key came from.
pub struct MlDsaKey {
    seed: Zeroizing<Box<[u8]>>,
    public_key: AnyPublicKey,
}

impl MlDsaKey {
    /// The key of the seed `seed` (FIPS 204 `KeyGen_internal`). Any 32 bytes are a valid seed.
    pub fn from_seed(seed: Zeroizing<[u8; SEED_LEN]>) -> MlDsaKey {
        MlDsaKey::with_seed(Zeroizing::new(Box::from(seed.as_slice())))
    }

    /// The key of the seed held in `seed`, whose buffer is exactly [`SEED_LEN`] bytes long.
    fn with_seed(seed: Zeroizing<Box<[u8]>>) -> MlDsaKey {
        let public_key = signing_seed(&seed, None).public_key();
        // Key generation expands the seed in frames of the signer's library, far below this one.
        scrub::stack();
        MlDsaKey { seed, public_key }
    }

    /// The key of the seed in `bytes`, which must be 32 bytes long and not zero bytes only: that is
    /// what is left of an array a call has wiped, and everybody knows the key of 32 zero bytes.
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<MlDsaKey, Error> {
        if bytes.len() != SEED_LEN {
            return Err(Error::SeedLength {
                actual: bytes.len(),
            });
        }
        if bytes.iter().fold(0, |seen, byte| seen | byte) == 0 {
            return Err(Error::WipedSeed);
        }
        // Copied from the caller's bytes straight into the key's own buffer.
        Ok(MlDsaKey::with_seed(Zeroizing::new(Box::from(bytes))))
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
        self.with_secret(|secret| signing::sign(secret, message))
            .map_err(signing_error)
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
        self.with_secret(|secret| sign_entry(id, member, secret, carry_key, scope))
            .map_err(signing_error)
    }

    /// Runs `f` with a short-lived secret key for one signature, given its public key so that
    /// signing does not derive it again. The copy of the seed is wiped when `f` returns, and so
    /// is the stack below, where the signer's frames leave the seed and what it expanded to.
    pub(crate) fn with_secret<R>(&self, f: impl FnOnce(&AnySecretKey) -> R) -> R {
        let secret = AnySecretKey::MlDsa65(signing_seed(&self.seed, Some(self.public_key.clone())));
        let result = f(&secret);
        drop(secret);
        scrub::stack();
        result
    }
}

fn signing_seed(seed: &[u8], known: Option<AnyPublicKey>) -> MlDsaSeed {
    let mut copy = Zeroizing::new([0u8; SEED_LEN]);
    // The key's buffer is exactly `SEED_LEN` bytes long.
    copy.iter_mut().zip(seed).for_each(|(to, from)| *to = *from);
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

/// Runs the ML-DSA self-test once per process: verification refuses to run before it has passed.
pub(crate) fn ensure_self_test() -> Result<(), Error> {
    if !heartwood_primitives::mldsa::self_test_has_passed()
        && heartwood_primitives::mldsa::selftest::run().is_err()
    {
        return Err(Error::Signing);
    }
    Ok(())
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
