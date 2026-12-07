//! Hardened derivation of ML-DSA-65 seeds.
//!
//! ```text
//! seed64   = PBKDF2-HMAC-SHA512(NFKD(phrase), "mnemonic" || NFKD(passphrase), 2048, 64)   (BIP39)
//! I        = HMAC-SHA512(key = "ML-DSA-65 seed", data = seed64)      k = I[0..32], c = I[32..64]
//! child i  : I = HMAC-SHA512(key = c, data = 0x00 || k || ser32(i)), for i >= 2^31 only
//! seed     = k of the last node: the 32-byte key generation seed (xi) of an ML-DSA-65 key
//! ```
//!
//! Every step is hardened, so no extended public key exists and a path names one key. The master
//! key differs from the BIP32 master (`"Bitcoin seed"`), so the same phrase gives a classical key
//! and an ML-DSA-65 key that are unrelated. Unlike a secp256k1 scalar, every 32-byte string is a
//! valid seed, so a step never fails for its value.

use hmac::{Hmac, KeyInit, Mac};
use iceroot_sdk_core::phrase::Seed;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::{Error, PathProblem};

/// The first hardened index, `2^31`.
pub const HARDENED: u32 = 0x8000_0000;

/// The HMAC key of the master node.
const MASTER_KEY: &[u8] = b"ML-DSA-65 seed";

/// A key and a chain code, wiped when dropped.
struct Node {
    key: Zeroizing<[u8; 32]>,
    chain_code: Zeroizing<[u8; 32]>,
}

/// `HMAC-SHA512(key, parts joined)`, wiped when dropped.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key).map_err(|_| Error::Derivation)?;
    for part in parts {
        mac.update(part);
    }
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

fn node_of(i: &[u8; 64]) -> Node {
    let (left, right) = i.split_at(32);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(left);
    chain_code.copy_from_slice(right);
    Node { key, chain_code }
}

/// The 32-byte seed at the end of `steps`, starting from the BIP39 seed `seed`. Every step must
/// be hardened (at least [`HARDENED`]); otherwise the path is refused.
pub fn seed_at(seed: &Seed, steps: &[u32]) -> Result<Zeroizing<[u8; 32]>, Error> {
    seed_at_bytes(seed.as_bytes(), steps)
}

/// [`seed_at`] from the 64 bytes of a BIP39 seed.
pub fn seed_at_bytes(seed: &[u8; 64], steps: &[u32]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if steps.iter().any(|step| *step < HARDENED) {
        return Err(PathProblem::NotHardened.into());
    }
    let mut node = node_of(&*hmac_sha512(MASTER_KEY, &[seed])?);
    for step in steps {
        let i = hmac_sha512(
            node.chain_code.as_slice(),
            &[&[0u8], node.key.as_slice(), &step.to_be_bytes()],
        )?;
        node = node_of(&i);
    }
    Ok(node.key)
}

/// The hardened steps of a path such as `m/44'/1'/0'/0'/0'`. A step is a decimal number below
/// 2^31 followed by `'` or `h`; a step without the mark is refused as not hardened.
pub fn parse_path(path: &str) -> Result<Vec<u32>, PathProblem> {
    let mut parts = path.split('/');
    if parts.next() != Some("m") {
        return Err(PathProblem::Shape);
    }
    let mut steps = Vec::new();
    for part in parts {
        let digits = part
            .strip_suffix('\'')
            .or_else(|| part.strip_suffix('h'))
            .ok_or(PathProblem::NotHardened)?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PathProblem::Step);
        }
        let number: u32 = digits.parse().map_err(|_| PathProblem::Step)?;
        if number >= HARDENED {
            return Err(PathProblem::Step);
        }
        steps.push(number | HARDENED);
    }
    if steps.is_empty() {
        return Err(PathProblem::Shape);
    }
    Ok(steps)
}
