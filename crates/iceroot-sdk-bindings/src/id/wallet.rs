//! The wallet's rules for recovery phrases and keystores, decided here and not by the page, so
//! that the desktop plugin, the browser's WebAssembly module and the phone share one
//! implementation.
//!
//! - **Policy.** A [`Policy`] names the preset every new keystore is written at and the most
//!   memory a keystore may ask for when it is opened: the desktop preset (256 MiB, 3 passes, 4
//!   lanes), the mobile preset (128 MiB, 3 passes, 4 lanes) or the web preset (64 MiB, 4 passes, 4
//!   lanes; a browser opens keystores up to the desktop ceiling). The page cannot choose them.
//! - **Password.** At least 12 characters and at most the format's cap, on every write: seal,
//!   change, export and a restore that moves a keystore.
//! - **Opened only if known.** A keystore is opened only if its header is one of the three presets
//!   and its payload is a phrase's entropy; the ceiling is checked from the header before any key
//!   derivation.
//! - **Never weaker.** A keystore is never written with fewer resources than it had, except the
//!   export for another wallet, which is the web preset by design.
//! - **Reopened before it is trusted.** A keystore written here is opened once more with the
//!   password and must give the same address before it is returned.
//!
//! Secrets cross as UTF-8 bytes in the caller's buffers, which every function overwrites with
//! zeros whatever the outcome.

use iceroot_sdk::Profile;
use iceroot_sdk::keystore::{self, Header, MAX_PASSWORD_BYTES, Params, PayloadKind, Preset};
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk::profile::Hrp;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use super::hex_encode;
use super::keys::IdKey;
use crate::error::{BindingError, Result};

/// The fewest characters of a wallet password.
pub const MIN_PASSWORD_CHARS: usize = 12;

/// The most accounts one unlock lists.
pub const MAX_ACCOUNTS: u32 = 20;

/// What a wallet writes and what it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    written: Preset,
    ceiling_kib: u32,
}

impl Policy {
    /// The desktop wallet: writes and opens up to the desktop preset.
    pub const DESKTOP: Policy = Policy::same(Preset::Desktop);
    /// The phone: writes and opens up to the mobile preset.
    pub const MOBILE: Policy = Policy::same(Preset::Mobile);
    /// The browser: writes the web preset and opens keystores of up to the desktop preset's
    /// memory.
    pub const WEB: Policy = Policy {
        written: Preset::Web,
        ceiling_kib: Preset::Desktop.params().memory_kib(),
    };

    const fn same(preset: Preset) -> Policy {
        Policy {
            written: preset,
            ceiling_kib: preset.params().memory_kib(),
        }
    }

    /// The preset every new keystore is written at.
    pub const fn written(&self) -> Preset {
        self.written
    }

    /// The most memory, in KiB, a keystore may ask for.
    pub const fn ceiling_kib(&self) -> u32 {
        self.ceiling_kib
    }
}

/// A new keystore's public side: the first address and public key of its phrase, and the
/// keystore in its text form (`irks:`).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sealed {
    /// The first address.
    pub address: String,
    /// Its public key, hexadecimal.
    pub public_key: String,
    /// The keystore, `irks:` and base64url.
    pub keystore: String,
}

/// A keystore moved or kept, with whether it moved.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    /// The first address.
    pub address: String,
    /// Its public key, hexadecimal.
    pub public_key: String,
    /// The keystore, `irks:` and base64url.
    pub keystore: String,
    /// Whether the keystore moved to the policy's preset.
    pub moved: bool,
}

/// The address prefix of an IceRoot profile, which it must name.
pub fn hrp_of(profile: &Profile) -> Result<Hrp> {
    profile
        .chain()
        .hrp
        .ok_or_else(|| BindingError::argument("the profile names no address prefix"))
}

fn invalid_password(message: &'static str) -> BindingError {
    BindingError::new("InvalidPassword", message)
}

/// The password as text, refused unless it is a password a wallet accepts for a new keystore.
pub fn new_password(password: &[u8]) -> Result<&str> {
    let text = core::str::from_utf8(password)
        .map_err(|_| BindingError::argument("the password is not UTF-8 text"))?;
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
/// of the three presets, ask for no more memory than the policy allows, and hold a phrase's
/// entropy.
pub fn checked(policy: Policy, text: &str) -> Result<(Vec<u8>, Header)> {
    let bytes = keystore::dearmor(text).map_err(BindingError::from)?;
    let header = keystore::inspect(&bytes).map_err(BindingError::from)?;
    let params = header.params();
    let known = Preset::ALL.iter().any(|preset| preset.params() == params);
    if params.memory_kib() > policy.ceiling_kib {
        return Err(BindingError::new(
            "ParamsOutOfRange",
            "this keystore was made for a computer with more memory than this device uses, so it was not opened",
        ));
    }
    if header.payload_kind() != PayloadKind::Bip39Entropy || !known {
        return Err(BindingError::new(
            "ParamsOutOfRange",
            "this keystore was not written with this wallet's settings, so it was not opened",
        ));
    }
    Ok((bytes, header))
}

fn wrong_wallet() -> BindingError {
    BindingError::new("WrongWallet", "this keystore belongs to another wallet")
}

fn params_json(params: Params) -> String {
    format!(
        "{{\"memoryKib\":{},\"iterations\":{},\"parallelism\":{}}}",
        params.memory_kib(),
        params.iterations(),
        params.parallelism()
    )
}

/// Opens the keystore `bytes` again with the copy `password` and checks it gives `address`.
fn reopen(
    profile: &Profile,
    bytes: &[u8],
    password: &[u8],
    policy: Policy,
    address: &str,
    refusal: &'static str,
) -> Result<()> {
    let mut again = Zeroizing::new(password.to_vec());
    let reopened = IdKey::from_keystore(
        profile,
        bytes,
        &mut again,
        0,
        0,
        &mut [],
        Some(policy.ceiling_kib),
    )?;
    if reopened.address(hrp_of(profile)?)? != address {
        return Err(BindingError::new("WrongPasswordOrCorrupt", refusal));
    }
    Ok(())
}

/// Seals `mnemonic` under `password` for a new wallet at index 0. The keystore is opened again
/// with the password and must give the phrase's own address.
pub fn seal(
    profile: &Profile,
    mnemonic: &Mnemonic,
    password: &mut [u8],
    policy: Policy,
) -> Result<Sealed> {
    let result = seal_inner(profile, mnemonic, password, policy);
    password.zeroize();
    result
}

fn seal_inner(
    profile: &Profile,
    mnemonic: &Mnemonic,
    password: &[u8],
    policy: Policy,
) -> Result<Sealed> {
    let text = new_password(password)?;
    let hrp = hrp_of(profile)?;
    let mut copy = Zeroizing::new(mnemonic.phrase().as_bytes().to_vec());
    let derived = IdKey::from_phrase_secrets(profile, &mut copy, 0, 0, &mut [])?;
    let payload =
        keystore::Payload::bip39_entropy(mnemonic.entropy()).map_err(BindingError::from)?;
    let stored =
        keystore::encrypt(&payload, text, policy.written.params()).map_err(BindingError::from)?;
    let address = derived.address(hrp)?;
    let public_key = hex_encode(&derived.public_key()?);
    reopen(
        profile,
        &stored,
        password,
        policy,
        &address,
        "the keystore did not open to the phrase's own address, so nothing was saved",
    )?;
    Ok(Sealed {
        address,
        public_key,
        keystore: keystore::armor(&stored),
    })
}

/// Seals a phrase the holder typed (an import). The phrase and the password are wiped when the
/// call ends.
pub fn seal_typed(
    profile: &Profile,
    phrase: &mut [u8],
    password: &mut [u8],
    policy: Policy,
) -> Result<Sealed> {
    let mnemonic = Mnemonic::parse_utf8(phrase).map_err(BindingError::from);
    phrase.zeroize();
    match mnemonic {
        Ok(mnemonic) => seal(profile, &mnemonic, password, policy),
        Err(error) => {
            password.zeroize();
            Err(error)
        }
    }
}

/// Opens the key at `index` of the keystore `text`, and returns it only if its address is
/// `expected`: another wallet's keystore, or a wrong index, gives nothing. Slow on purpose.
pub fn derive(
    profile: &Profile,
    text: &str,
    password: &mut [u8],
    index: u32,
    expected: &str,
    policy: Policy,
) -> Result<IdKey> {
    let bytes = match checked(policy, text) {
        Ok((bytes, _)) => bytes,
        Err(error) => {
            password.zeroize();
            return Err(error);
        }
    };
    let key = IdKey::from_keystore(
        profile,
        &bytes,
        password,
        0,
        index,
        &mut [],
        Some(policy.ceiling_kib),
    )?;
    if key.address(hrp_of(profile)?)? != expected {
        return Err(wrong_wallet());
    }
    Ok(key)
}

/// Opens the key at `index` of the keystore `text` without an expected address: the first
/// unlock of a wallet whose address is not stored. Slow on purpose.
pub fn derive_any(
    profile: &Profile,
    text: &str,
    password: &mut [u8],
    index: u32,
    policy: Policy,
) -> Result<IdKey> {
    let bytes = match checked(policy, text) {
        Ok((bytes, _)) => bytes,
        Err(error) => {
            password.zeroize();
            return Err(error);
        }
    };
    IdKey::from_keystore(
        profile,
        &bytes,
        password,
        0,
        index,
        &mut [],
        Some(policy.ceiling_kib),
    )
}

/// The keys at indexes `0..count` of the keystore `text`, from ONE opening of the keystore (one
/// key derivation of the password, however many accounts), for a wallet that lists several
/// accounts. Slow on purpose.
pub fn derive_many(
    profile: &Profile,
    text: &str,
    password: &mut [u8],
    count: u32,
    policy: Policy,
) -> Result<Vec<IdKey>> {
    let bytes = match checked(policy, text) {
        Ok((bytes, _)) => bytes,
        Err(error) => {
            password.zeroize();
            return Err(error);
        }
    };
    if count == 0 || count > MAX_ACCOUNTS {
        password.zeroize();
        return Err(BindingError::argument(
            "a wallet lists between 1 and 20 accounts",
        ));
    }
    let mnemonic = crate::keystore::keystore_decrypt(&bytes, password, Some(policy.ceiling_kib))?;
    (0..count)
        .map(|index| IdKey::from_mnemonic(profile, &mnemonic, 0, index, ""))
        .collect()
}

/// The recovery phrase of a keystore, behind its password and its address: the words for the one
/// screen that shows them again. Slow on purpose.
pub fn reveal(
    profile: &Profile,
    text: &str,
    password: &mut [u8],
    index: u32,
    expected: &str,
    policy: Policy,
) -> Result<Mnemonic> {
    let bytes = match checked(policy, text) {
        Ok((bytes, _)) => bytes,
        Err(error) => {
            password.zeroize();
            return Err(error);
        }
    };
    let mnemonic = crate::keystore::keystore_decrypt(&bytes, password, Some(policy.ceiling_kib))?;
    let mut copy = Zeroizing::new(mnemonic.phrase().as_bytes().to_vec());
    let key = IdKey::from_phrase_secrets(profile, &mut copy, 0, index, &mut [])?;
    if key.address(hrp_of(profile)?)? != expected {
        return Err(wrong_wallet());
    }
    Ok(mnemonic)
}

/// The keystore for another wallet to open: the same phrase and password at the web preset, which
/// every platform opens. The one place a keystore is written with less than it had, and only for
/// the copy that leaves.
pub fn export(text: &str, password: &mut [u8], policy: Policy) -> Result<String> {
    let result = export_inner(text, password, policy);
    password.zeroize();
    result
}

fn export_inner(text: &str, password: &[u8], policy: Policy) -> Result<String> {
    // A keystore is only written under a password this wallet accepts for a new one.
    new_password(password)?;
    let (bytes, _) = checked(policy, text)?;
    let held = Zeroizing::new(password.to_vec());
    let mut original_password = held.clone();
    let original = crate::keystore::keystore_decrypt(
        &bytes,
        &mut original_password,
        Some(policy.ceiling_kib),
    )?;
    let mut copy = held.clone();
    let moved = crate::keystore::keystore_reencrypt_with_bounds(
        &bytes,
        &mut copy,
        &params_json(Preset::Web.params()),
        Some(policy.ceiling_kib),
    )?;
    // The file that leaves is opened again with the same password: it must carry the web
    // preset and the same phrase before it is returned.
    let header = keystore::inspect(&moved).map_err(BindingError::from)?;
    if header.params() != Preset::Web.params() || header.payload_kind() != PayloadKind::Bip39Entropy
    {
        return Err(BindingError::new(
            "WrongPasswordOrCorrupt",
            "the exported keystore was not written with the web settings, so it was not returned",
        ));
    }
    let mut again = held.clone();
    let reopened = crate::keystore::keystore_decrypt(&moved, &mut again, Some(policy.ceiling_kib))?;
    if reopened.phrase() != original.phrase() {
        return Err(BindingError::new(
            "WrongPasswordOrCorrupt",
            "the exported keystore did not open to the same phrase, so it was not returned",
        ));
    }
    Ok(keystore::armor(&moved))
}

/// Restores a wallet from a keystore file and its password: its first address and public key, and
/// the keystore moved to the policy's preset when it is weaker (never to less memory). A moved
/// keystore is opened again and must give the same address before it is returned.
pub fn restore(
    profile: &Profile,
    text: &str,
    password: &mut [u8],
    policy: Policy,
) -> Result<Restored> {
    let result = restore_inner(profile, text, password, policy);
    password.zeroize();
    result
}

fn restore_inner(
    profile: &Profile,
    text: &str,
    password: &[u8],
    policy: Policy,
) -> Result<Restored> {
    let (bytes, header) = checked(policy, text)?;
    let hrp = hrp_of(profile)?;
    let held = Zeroizing::new(password.to_vec());
    let mut first = held.clone();
    let key = IdKey::from_keystore(
        profile,
        &bytes,
        &mut first,
        0,
        0,
        &mut [],
        Some(policy.ceiling_kib),
    )?;
    let address = key.address(hrp)?;
    let public_key = hex_encode(&key.public_key()?);
    if !header.params().is_weaker_than(&policy.written.params()) {
        return Ok(Restored {
            address,
            public_key,
            keystore: keystore::armor(&bytes),
            moved: false,
        });
    }
    // The moved keystore is written under the same rule as a new one.
    new_password(&held)?;
    let mut copy = held.clone();
    let moved = crate::keystore::keystore_reencrypt_with_bounds(
        &bytes,
        &mut copy,
        &params_json(policy.written.params()),
        Some(policy.ceiling_kib),
    )?;
    reopen(
        profile,
        &moved,
        &held,
        policy,
        &address,
        "the moved keystore did not open to the same address, so the old one was kept",
    )?;
    Ok(Restored {
        address,
        public_key,
        keystore: keystore::armor(&moved),
        moved: true,
    })
}

/// The keystore under a new password, once the old one opens it: the same phrase, the old
/// parameters (never weaker than the policy writes), and a fresh salt and nonce. The result is
/// opened again with the new password and must give the same address before it is returned.
pub fn change_password(
    profile: &Profile,
    text: &str,
    old_password: &mut [u8],
    new_password_bytes: &mut [u8],
    policy: Policy,
) -> Result<Sealed> {
    let result = change_inner(profile, text, old_password, new_password_bytes, policy);
    old_password.zeroize();
    new_password_bytes.zeroize();
    result
}

fn change_inner(
    profile: &Profile,
    text: &str,
    old: &[u8],
    new: &[u8],
    policy: Policy,
) -> Result<Sealed> {
    new_password(new)?;
    let (bytes, header) = checked(policy, text)?;
    let hrp = hrp_of(profile)?;
    let mut first = Zeroizing::new(old.to_vec());
    let key = IdKey::from_keystore(
        profile,
        &bytes,
        &mut first,
        0,
        0,
        &mut [],
        Some(policy.ceiling_kib),
    )?;
    let address = key.address(hrp)?;
    let public_key = hex_encode(&key.public_key()?);
    let params = if header.params().is_weaker_than(&policy.written.params()) {
        policy.written.params()
    } else {
        header.params()
    };
    let mut old_copy = Zeroizing::new(old.to_vec());
    let mut new_copy = Zeroizing::new(new.to_vec());
    let changed = crate::keystore::keystore_change_password_with_bounds(
        &bytes,
        &mut old_copy,
        &mut new_copy,
        &params_json(params),
        Some(policy.ceiling_kib),
    )?;
    reopen(
        profile,
        &changed,
        new,
        policy,
        &address,
        "the keystore under the new password did not open to the same address, so the old one was kept",
    )?;
    Ok(Sealed {
        address,
        public_key,
        keystore: keystore::armor(&changed),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policies_state_what_they_write_and_open() {
        assert_eq!(Policy::DESKTOP.written(), Preset::Desktop);
        assert_eq!(Policy::DESKTOP.ceiling_kib(), 256 * 1024);
        assert_eq!(Policy::MOBILE.written(), Preset::Mobile);
        assert_eq!(Policy::MOBILE.ceiling_kib(), 128 * 1024);
        assert_eq!(Policy::WEB.written(), Preset::Web);
        assert_eq!(Policy::WEB.ceiling_kib(), 256 * 1024);
    }

    #[test]
    fn a_password_has_twelve_characters() {
        assert!(new_password(b"elevenchars").is_err());
        assert_eq!(new_password(b"twelve chars").unwrap(), "twelve chars");
        // Characters, not bytes: twelve of two bytes each is accepted, eleven is not.
        assert!(new_password("ééééééééééé".as_bytes()).is_err());
        assert!(new_password("éééééééééééé".as_bytes()).is_ok());
        assert!(new_password(&[0xff; 20]).is_err());
    }
}
