//! Keys whose secrets the binding holds.

use iceroot_sdk::Profile;
use iceroot_sdk::derivation::DerivationPath;
use iceroot_sdk::keys::AccountOptions;
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_id::{IdAccount, MlDsaKey};
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use super::{hex_encode, key_ids};
use crate::error::{BindingError, Result};
use crate::keystore::keystore_decrypt;

/// An ML-DSA-65 key: the account at a path of a recovery phrase, or the key of a 32-byte seed (a
/// validator's consensus or node key, a second key or a multisig member). The secret never leaves
/// the binding's memory: a host receives public keys, addresses and signatures only, and signs
/// through the key. [`IdKey::release`] wipes the key; dropping the value wipes it too.
pub struct IdKey {
    held: Option<Held>,
    path: Option<String>,
}

/// Refuses a BIP39 passphrase of zero bytes only: it is what is left of an array an earlier call has
/// wiped, and it would quietly give the key of another account. An empty one is no passphrase.
fn refuse_wiped(passphrase: &str) -> Result<()> {
    if !passphrase.is_empty() && passphrase.bytes().fold(0, |seen, byte| seen | byte) == 0 {
        return Err(BindingError::argument(
            "the passphrase is zero bytes only, as an array is once a call has wiped it; give each call an array of its own",
        ));
    }
    Ok(())
}

/// What holds the secret: an account of a phrase, or a key of a seed.
enum Held {
    Account(IdAccount),
    Key(MlDsaKey),
}

impl IdKey {
    /// The account at `account` and `index` of the recovery phrase `phrase` (18, 21 or 24 BIP39
    /// English words), with the optional BIP39 `passphrase`, at `m/44'/coin'/account'/0'/index'`
    /// with the coin type of `profile`, which must be an IceRoot profile in the chain's own
    /// formats. The owned copies of the phrase and passphrase are wiped.
    pub fn from_phrase(
        profile: &Profile,
        phrase: String,
        account: u32,
        index: u32,
        passphrase: String,
    ) -> Result<IdKey> {
        let phrase = Zeroizing::new(phrase);
        let passphrase = Zeroizing::new(passphrase);
        let mnemonic = Mnemonic::parse(&phrase)?;
        IdKey::from_mnemonic(profile, &mnemonic, account, index, &passphrase)
    }

    /// As [`IdKey::from_phrase`], from the phrase's UTF-8 bytes, which are overwritten with zeros
    /// whatever the outcome.
    pub fn from_phrase_bytes(
        profile: &Profile,
        phrase: &mut [u8],
        account: u32,
        index: u32,
        passphrase: String,
    ) -> Result<IdKey> {
        let passphrase = Zeroizing::new(passphrase);
        IdKey::from_bytes(profile, phrase, account, index, &passphrase)
    }

    /// As [`IdKey::from_phrase_bytes`], with the passphrase as UTF-8 bytes too. Both slices are
    /// overwritten with zeros whatever the outcome, and no text but the one the derivation reads is
    /// made of the passphrase: a host that cannot wipe a string passes it this way. A passphrase of
    /// zero bytes only is refused: give each call an array of its own.
    pub fn from_phrase_secrets(
        profile: &Profile,
        phrase: &mut [u8],
        account: u32,
        index: u32,
        passphrase: &mut [u8],
    ) -> Result<IdKey> {
        let text = core::str::from_utf8(passphrase)
            .map(|text| Zeroizing::new(text.to_owned()))
            .map_err(|_| BindingError::argument("the passphrase is not UTF-8"));
        passphrase.zeroize();
        match text {
            Ok(passphrase) => IdKey::from_bytes(profile, phrase, account, index, &passphrase),
            Err(error) => {
                phrase.zeroize();
                Err(error)
            }
        }
    }

    /// The account at `account` and `index` of the recovery phrase the keystore `keystore` holds,
    /// opened with `password` and made with the BIP39 `passphrase` (empty for none), at the path
    /// [`IdKey::from_phrase`] gives. The phrase and its entropy are made and dropped inside this
    /// call, in memory that is wiped when it is dropped; the caller receives the key and never
    /// the phrase. `max_memory_kib` lowers the memory the keystore may ask for, as
    /// [`keystore_decrypt`] takes it.
    ///
    /// Both secret slices are overwritten with zeros whatever the outcome, and an account and index
    /// that cannot be derived are refused before the keystore is opened, which costs a key
    /// derivation. A keystore that holds no phrase (a payload kind this release does not open) is
    /// `UnsupportedPayload`, a wrong password or a keystore changed after it was written is
    /// `WrongPasswordOrCorrupt`, and no key is made in either case. A passphrase of zero bytes only is
    /// refused before the keystore is opened, as in [`IdKey::from_phrase_secrets`].
    pub fn from_keystore(
        profile: &Profile,
        keystore: &[u8],
        password: &mut [u8],
        account: u32,
        index: u32,
        passphrase: &mut [u8],
        max_memory_kib: Option<u32>,
    ) -> Result<IdKey> {
        let result = (|| {
            DerivationPath::new(profile.coin_type(), account, index)?;
            let passphrase = core::str::from_utf8(passphrase)
                .map(|text| Zeroizing::new(text.to_owned()))
                .map_err(|_| BindingError::argument("the passphrase is not UTF-8"))?;
            refuse_wiped(&passphrase)?;
            let mnemonic = keystore_decrypt(keystore, password, max_memory_kib)?;
            IdKey::from_mnemonic(profile, &mnemonic, account, index, &passphrase)
        })();
        // Whichever step refused, and whether or not the keystore opened (it wipes the password
        // itself), neither secret outlives the call.
        password.zeroize();
        passphrase.zeroize();
        result
    }

    fn from_bytes(
        profile: &Profile,
        phrase: &mut [u8],
        account: u32,
        index: u32,
        passphrase: &str,
    ) -> Result<IdKey> {
        let result = Mnemonic::parse_utf8(phrase)
            .map_err(BindingError::from)
            .and_then(|mnemonic| {
                IdKey::from_mnemonic(profile, &mnemonic, account, index, passphrase)
            });
        phrase.zeroize();
        result
    }

    /// The account of a phrase the caller already holds as a [`Mnemonic`] (one a keystore
    /// opened, say). A passphrase of zero bytes only is refused.
    pub fn from_mnemonic(
        profile: &Profile,
        mnemonic: &Mnemonic,
        account: u32,
        index: u32,
        passphrase: &str,
    ) -> Result<IdKey> {
        refuse_wiped(passphrase)?;
        let options = AccountOptions {
            account,
            index,
            passphrase,
        };
        let account = IdAccount::from_phrase(profile, mnemonic, &options)?;
        let path = account.path().to_string();
        Ok(IdKey {
            held: Some(Held::Account(account)),
            path: Some(path),
        })
    }

    /// The key of the 32-byte seed `seed`, which is overwritten with zeros whatever the outcome.
    /// A validator's keys are made this way and never from a phrase.
    pub fn from_seed(seed: &mut [u8]) -> Result<IdKey> {
        let key = MlDsaKey::from_seed_bytes(seed);
        seed.zeroize();
        Ok(IdKey {
            held: Some(Held::Key(key?)),
            path: None,
        })
    }

    /// A new key from the platform's random generator (`crypto.getRandomValues` in
    /// WebAssembly).
    pub fn generate() -> Result<IdKey> {
        Ok(IdKey {
            held: Some(Held::Key(MlDsaKey::generate()?)),
            path: None,
        })
    }

    /// The public key (1,952 bytes).
    pub fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.key()?.public_key().as_bytes().to_vec())
    }

    /// The identifiers the public key gives, in JSON: `{ publicKey, keyId, nodeId, address }`, all
    /// hexadecimal text; `address` is the address's 32 bytes (see [`IdKey::address`] for the
    /// Bech32m text).
    pub fn identity(&self) -> Result<String> {
        let key = self.key()?;
        let (key_id, node_id, address) = key_ids(key);
        Ok(json!({
            "publicKey": hex_encode(key.public_key().as_bytes()),
            "keyId": key_id,
            "nodeId": node_id,
            "address": address,
        })
        .to_string())
    }

    /// The address as Bech32m text with the prefix `hrp`.
    pub fn address(&self, hrp: Hrp) -> Result<String> {
        Ok(self.key()?.address().to_text(hrp))
    }

    /// The derivation path of a key from a recovery phrase, for example `m/44'/1'/0'/0'/0'`.
    pub fn path(&self) -> Option<String> {
        self.path.clone()
    }

    /// Whether the key was released.
    pub fn released(&self) -> bool {
        self.held.is_none()
    }

    /// Wipes the key. Every later use fails with `KeyReleased`.
    pub fn release(&mut self) {
        // Dropping the key where it is overwrites its seed.
        self.held = None;
    }

    /// The key, unless it was released.
    pub fn key(&self) -> Result<&MlDsaKey> {
        match &self.held {
            Some(Held::Account(account)) => Ok(account.key()),
            Some(Held::Key(key)) => Ok(key),
            None => Err(BindingError::from(iceroot_sdk::Error::KeyReleased)),
        }
    }
}

impl std::fmt::Debug for IdKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdKey")
            .field("released", &self.held.is_none())
            .finish_non_exhaustive()
    }
}
