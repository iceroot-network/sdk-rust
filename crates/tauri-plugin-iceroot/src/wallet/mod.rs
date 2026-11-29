//! The wallet's own use of recovery phrases and keystores, with the rules of the wallet decided
//! here and not by the page: the page cannot choose the parameters, the memory ceiling, the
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
use iceroot_sdk::keystore::{self, Header, MAX_PASSWORD_BYTES, Params, PayloadKind, Preset};
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk_bindings::id::hex_encode;
use iceroot_sdk_bindings::id::keys::IdKey;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{Secret, SecretText};
use crate::error::{Error, Result};
use crate::id::{self, KeyInfo};
use crate::link::hrp_of;
use crate::state::{Iceroot, Page};

/// The fewest characters of a wallet password.
pub(crate) const MIN_PASSWORD_CHARS: usize = 12;

/// The parameters of every keystore this wallet writes: the desktop preset (256 MiB, 3 passes,
/// 4 lanes), or the mobile preset (128 MiB, 3 passes, 4 lanes) in a build with the feature
/// `mobile`.
#[cfg(not(feature = "mobile"))]
const WRITTEN: Preset = Preset::Desktop;
/// The parameters of every keystore this wallet writes (feature `mobile`).
#[cfg(feature = "mobile")]
const WRITTEN: Preset = Preset::Mobile;

/// The most memory a keystore may ask for: what this build writes (the desktop preset's, or with
/// the feature `mobile` the mobile preset's, so a phone is never asked for more memory than it
/// writes).
fn ceiling_kib() -> u32 {
    WRITTEN.params().memory_kib()
}

/// A new keystore's public side: the first address and public key of its phrase, and the
/// keystore in its text form (`irks:`).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Sealed {
    address: String,
    public_key: String,
    keystore: String,
}

/// A keystore moved or kept, with whether it moved.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Restored {
    address: String,
    public_key: String,
    keystore: String,
    moved: bool,
}

fn invalid_password(message: &'static str) -> Error {
    Error::coded("InvalidPassword", message)
}

/// The password as text, refused unless it is a password this wallet accepts for a new keystore.
fn new_password(password: &Secret) -> Result<&str> {
    password_rule(password.text("the password")?)
}

/// The password rule on a text: 12 characters at least, and within the keystore's byte cap.
fn password_rule(text: &str) -> Result<&str> {
    if text.chars().count() < MIN_PASSWORD_CHARS {
        return Err(invalid_password("a password has at least 12 characters"));
    }
    if text.len() > MAX_PASSWORD_BYTES {
        return Err(invalid_password(
            "this password is longer than a keystore takes",
        ));
    }
    Ok(text)
}

/// The keystore text as bytes, with the header checked before any key derivation: it must be one
/// of the three presets and hold a phrase's entropy.
fn checked(text: &str) -> Result<(Vec<u8>, Header)> {
    let bytes = keystore::dearmor(text).map_err(iceroot_sdk_bindings::BindingError::from)?;
    let header = keystore::inspect(&bytes).map_err(iceroot_sdk_bindings::BindingError::from)?;
    let params = header.params();
    let known = Preset::ALL.iter().any(|preset| preset.params() == params);
    if params.memory_kib() > ceiling_kib() {
        return Err(Error::coded(
            "ParamsOutOfRange",
            "this keystore was made for a computer with more memory than this device uses, so it was not opened",
        ));
    }
    if header.payload_kind() != PayloadKind::Bip39Entropy || !known {
        return Err(Error::coded(
            "ParamsOutOfRange",
            "this keystore was not written with this wallet's settings, so it was not opened",
        ));
    }
    Ok((bytes, header))
}

fn wrong_wallet() -> Error {
    Error::coded("WrongWallet", "this keystore belongs to another wallet")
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
    let text = new_password(password)?;
    let hrp = hrp_of(profile)?;
    let mut copy = Zeroizing::new(mnemonic.phrase().as_bytes().to_vec());
    let derived = IdKey::from_phrase_secrets(profile, &mut copy, 0, 0, &mut [])?;
    let payload = keystore::Payload::bip39_entropy(mnemonic.entropy())
        .map_err(iceroot_sdk_bindings::BindingError::from)?;
    let stored = keystore::encrypt(&payload, text, WRITTEN.params())
        .map_err(iceroot_sdk_bindings::BindingError::from)?;
    let address = derived.address(hrp)?;
    let public_key = hex_encode(&derived.public_key()?);
    let mut again = Zeroizing::new(text.as_bytes().to_vec());
    let reopened = IdKey::from_keystore(
        profile,
        &stored,
        &mut again,
        0,
        0,
        &mut [],
        Some(ceiling_kib()),
    )?;
    if reopened.address(hrp)? != address {
        return Err(Error::coded(
            "WrongPasswordOrCorrupt",
            "the keystore did not open to the phrase's own address, so nothing was saved",
        ));
    }
    Ok(Sealed {
        address,
        public_key,
        keystore: keystore::armor(&stored),
    })
}

/// Seals a phrase the holder typed (an import). The phrase is wiped when the call ends.
pub(crate) fn seal_typed(profile: &Profile, phrase: Secret, password: &Secret) -> Result<Sealed> {
    let mut phrase = phrase;
    let mnemonic = Mnemonic::parse_utf8(phrase.bytes_mut())?;
    phrase.bytes_mut().zeroize();
    seal(profile, &mnemonic, password)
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
    let (bytes, _) = checked(text)?;
    let mut password = password;
    let key = IdKey::from_keystore(
        profile,
        &bytes,
        password.bytes_mut(),
        0,
        index,
        &mut [],
        Some(ceiling_kib()),
    )?;
    if key.address(hrp_of(profile)?)? != expected {
        return Err(wrong_wallet());
    }
    Ok(key)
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
    let (bytes, _) = checked(text)?;
    let mut password = password;
    let mnemonic = iceroot_sdk_bindings::keystore::keystore_decrypt(
        &bytes,
        password.bytes_mut(),
        Some(ceiling_kib()),
    )?;
    let mut copy = Zeroizing::new(mnemonic.phrase().as_bytes().to_vec());
    let key = IdKey::from_phrase_secrets(profile, &mut copy, 0, index, &mut [])?;
    if key.address(hrp_of(profile)?)? != expected {
        return Err(wrong_wallet());
    }
    Ok(SecretText(Zeroizing::new(mnemonic.phrase().to_owned())))
}

/// The keystore for another wallet to open: the same phrase and password at the web preset, which
/// every platform opens. The one place a keystore is written with less than it had, and only for
/// the copy that leaves.
pub(crate) fn export(text: &str, password: Secret) -> Result<String> {
    // A keystore is only written under a password this wallet accepts for a new one.
    new_password(&password)?;
    let (bytes, _) = checked(text)?;
    let mut password = password;
    let moved = iceroot_sdk_bindings::keystore::keystore_reencrypt_with_bounds(
        &bytes,
        password.bytes_mut(),
        &params_json(Preset::Web.params()),
        Some(ceiling_kib()),
    )?;
    Ok(keystore::armor(&moved))
}

/// Restores a wallet from a keystore file and its password: its first address and public key, and
/// the keystore moved to this build's preset when it is weaker (never to less memory). A moved
/// keystore is opened again and must give the same address before it is returned; otherwise the
/// original comes back unmoved with a refusal.
pub(crate) fn restore(profile: &Profile, text: &str, password: Secret) -> Result<Restored> {
    let (bytes, header) = checked(text)?;
    let hrp = hrp_of(profile)?;
    let mut password = password;
    let held = Zeroizing::new(password.bytes_mut().to_vec());
    let key = IdKey::from_keystore(
        profile,
        &bytes,
        password.bytes_mut(),
        0,
        0,
        &mut [],
        Some(ceiling_kib()),
    )?;
    let address = key.address(hrp)?;
    let public_key = hex_encode(&key.public_key()?);
    let params = header.params();
    if !params.is_weaker_than(&WRITTEN.params()) {
        return Ok(Restored {
            address,
            public_key,
            keystore: keystore::armor(&bytes),
            moved: false,
        });
    }
    // The moved keystore is written under the same rule as a new one. The rule runs on the copy kept
    // before `from_keystore` overwrote the password, never on the overwritten bytes.
    password_rule(
        std::str::from_utf8(&held).map_err(|_| Error::argument("the password is not UTF-8"))?,
    )?;
    let mut copy = held.clone();
    let moved = iceroot_sdk_bindings::keystore::keystore_reencrypt_with_bounds(
        &bytes,
        &mut copy,
        &params_json(WRITTEN.params()),
        Some(ceiling_kib()),
    )?;
    let mut again = held;
    let reopened = IdKey::from_keystore(
        profile,
        &moved,
        &mut again,
        0,
        0,
        &mut [],
        Some(ceiling_kib()),
    )?;
    if reopened.address(hrp)? != address {
        return Err(Error::coded(
            "WrongPasswordOrCorrupt",
            "the moved keystore did not open to the same address, so the old one was kept",
        ));
    }
    Ok(Restored {
        address,
        public_key,
        keystore: keystore::armor(&moved),
        moved: true,
    })
}

fn params_json(params: Params) -> String {
    format!(
        "{{\"memoryKib\":{},\"iterations\":{},\"parallelism\":{}}}",
        params.memory_kib(),
        params.iterations(),
        params.parallelism()
    )
}

#[cfg(test)]
mod tests;
