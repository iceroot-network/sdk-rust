//! The wallet's own use of recovery phrases and keystores. The rules (policy, password, ceiling,
//! never weaker, reopened before trusted) live in `iceroot_sdk_bindings::id::wallet`, one
//! implementation shared with the browser's module; this module binds them to the desktop or
//! phone policy and to the plugin's handles. The rules, decided here and not by the page: the page cannot choose the parameters, the memory ceiling, the
//! password rule or whether a keystore moves to weaker parameters.
//!
//! - **Phrases made here stay here.** A new phrase is held by the plugin under a number. The page
//!   asks once to be shown its words (to write them down) and seals the phrase by its number: the
//!   phrase never comes back to native from the page.
//! - **Policy.** A new keystore is Argon2id and XChaCha20-Poly1305 at the desktop preset (256 MiB,
//!   3 passes, 4 lanes), or at the mobile preset (128 MiB, 3 passes, 4 lanes) in a build with the
//!   feature `mobile`. A password has at least 12 characters and at most the format's cap. A
//!   keystore is opened only if its header is one of the three presets (desktop, mobile, web) and
//!   its payload is a phrase's entropy; the memory ceiling is that of the preset this build
//!   writes, whatever the page says, so a `mobile` build refuses a desktop-preset keystore before
//!   any key derivation. A keystore is never written with fewer resources than it had, except the export
//!   for another wallet, which is the web preset by design.
//! - **Reopened before it is trusted.** A keystore this module writes is opened once more with the
//!   password and must give the same address before it is returned, so the old keystore is
//!   retired only after the new one is known to open.
//!
//! What crosses to the page: handles, addresses, public keys, keystore text, and, from
//! [`phrase_words`] and [`reveal`] only, the words of a recovery phrase.

use iceroot_sdk::Profile;
use iceroot_sdk::keystore::Preset;
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::id::wallet::{self, Policy};
use zeroize::Zeroizing;

use crate::codec::{Secret, SecretText};
use crate::error::Result;
use crate::id::{self, KeyInfo};
#[cfg(test)]
use crate::link::hrp_of;
use crate::state::{Iceroot, Page};

pub(crate) use iceroot_sdk_bindings::id::wallet::{Restored, Sealed};

/// The policy of this build: the desktop preset (256 MiB, 3 passes, 4 lanes), or the mobile preset
/// (128 MiB, 3 passes, 4 lanes) in a build with the feature `mobile`, which also lowers the
/// memory ceiling to that preset's.
#[cfg(not(feature = "mobile"))]
const POLICY: Policy = Policy::DESKTOP;
/// The policy of this build (feature `mobile`).
#[cfg(feature = "mobile")]
const POLICY: Policy = Policy::MOBILE;

/// The parameters of every keystore this wallet writes.
#[cfg(test)]
const WRITTEN: Preset = POLICY.written();

/// The most memory a keystore may ask for.
#[cfg(test)]
fn ceiling_kib() -> u32 {
    POLICY.ceiling_kib()
}

// ---- phrases made here -------------------------------------------------------------------------

/// A new 24-word phrase, held here under a number.
pub(crate) fn phrase_new(state: &Iceroot, page: &Page) -> Result<u64> {
    let mnemonic = iceroot_sdk_bindings::phrase::generate_phrase()?;
    state.add_phrase(page, mnemonic)
}

/// The words of a held phrase, once: they are shown to be written down, and a second ask is
/// refused (`AlreadyShown`). The phrase stays held, to be sealed by its number.
pub(crate) fn phrase_words(state: &Iceroot, label: &str, phrase: u64) -> Result<SecretText> {
    state.show_phrase(label, phrase)
}

// ---- sealing -------------------------------------------------------------------------------------

/// Seals `mnemonic` under `password` for a new wallet at index 0. The keystore is opened again with
/// the password and must give the phrase's own address.
pub(crate) fn seal(profile: &Profile, mnemonic: &Mnemonic, password: &Secret) -> Result<Sealed> {
    Ok(wallet::seal(
        profile,
        mnemonic,
        &mut password.copy(),
        POLICY,
    )?)
}

/// Seals a phrase the holder typed (an import). The phrase is wiped when the call ends.
pub(crate) fn seal_typed(profile: &Profile, phrase: Secret, password: &Secret) -> Result<Sealed> {
    let mut phrase = phrase;
    Ok(wallet::seal_typed(
        profile,
        phrase.bytes_mut(),
        &mut password.copy(),
        POLICY,
    )?)
}

// ---- opening -------------------------------------------------------------------------------------

/// Opens the key at `index` of the keystore `text`, and holds it only if its address is
/// `expected`: another wallet's keystore, or a wrong index, holds nothing. Slow on purpose: call
/// off the async runtime, then [`hold`].
pub(crate) fn derive(
    profile: &Profile,
    text: &str,
    password: Secret,
    index: u32,
    expected: &str,
) -> Result<IdKey> {
    let mut password = password;
    Ok(wallet::derive(
        profile,
        text,
        password.bytes_mut(),
        index,
        expected,
        POLICY,
    )?)
}

/// Holds a key [`derive`] made, for `page` (dropped when the wallets locked meanwhile).
pub(crate) fn hold(state: &Iceroot, page: &Page, key: IdKey, profile: &Profile) -> Result<KeyInfo> {
    id::hold_key(state, page, key, profile)
}

/// The recovery phrase of a keystore, behind its password and its address: the words for the one
/// screen that shows them again. Slow on purpose.
pub(crate) fn reveal(
    profile: &Profile,
    text: &str,
    password: Secret,
    index: u32,
    expected: &str,
) -> Result<SecretText> {
    let mut password = password;
    let mnemonic = wallet::reveal(profile, text, password.bytes_mut(), index, expected, POLICY)?;
    Ok(SecretText(Zeroizing::new(mnemonic.phrase().to_owned())))
}

/// The keystore for another wallet to open: the same phrase and password at the web preset, which
/// every platform opens. The one place a keystore is written with less than it had, and only for
/// the copy that leaves.
pub(crate) fn export(text: &str, password: Secret) -> Result<String> {
    let mut password = password;
    Ok(wallet::export(text, password.bytes_mut(), POLICY)?)
}

/// Restores a wallet from a keystore file and its password: its first address and public key, and
/// the keystore moved to this build's preset when it is weaker (never to less memory). A moved
/// keystore is opened again and must give the same address before it is returned; otherwise the
/// original comes back unmoved with a refusal.
pub(crate) fn restore(profile: &Profile, text: &str, password: Secret) -> Result<Restored> {
    let mut password = password;
    Ok(wallet::restore(
        profile,
        text,
        password.bytes_mut(),
        POLICY,
    )?)
}

#[cfg(test)]
mod tests;
