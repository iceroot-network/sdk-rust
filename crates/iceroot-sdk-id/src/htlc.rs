//! The secret of a hash time-locked transfer and its hash lock.
//!
//! An `HTLC_LOCK` names the SHA-256 of a 32-byte secret; whoever knows the secret claims the
//! lock, and the claim makes it public. The hash lock is the plain SHA-256 with no tag, so that
//! the same lock works on another chain (`docs/spec/assets.md` section 1). The secret is a key
//! of sorts: it is wiped when dropped and is never printed.

use zeroize::Zeroizing;

use crate::error::Error;

/// The hash lock of `secret`: its plain SHA-256.
pub fn hash_lock(secret: &[u8; 32]) -> [u8; 32] {
    heartwood_crypto::assets::hash_lock(secret)
}

/// A new random 32-byte secret, from the operating system (the browser's `getRandomValues` in a
/// browser). [`Error::Randomness`] when none is available; a caller may retry.
pub fn new_secret() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(|_| Error::Randomness)?;
    Ok(secret)
}
