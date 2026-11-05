//! Accounts: the key at a path of a recovery phrase.

use std::fmt;

use heartwood_primitives_id::{Address, Hrp};
use iceroot_sdk_core::derivation::DerivationPath;
use iceroot_sdk_core::profile::{Capability, KeyScheme, Profile};
use iceroot_sdk_core::{AccountOptions, Mnemonic};

use crate::derive;
use crate::error::Error;
use crate::key::MlDsaKey;

/// An account of the network's own chain: an ML-DSA-65 key made from a recovery phrase at
/// `m/44'/coin'/account'/0'/index'`, with the profile's coin type.
///
/// The key is wiped when the account is dropped. `Debug` shows the address and the path.
pub struct IdAccount {
    key: MlDsaKey,
    path: DerivationPath,
}

impl IdAccount {
    /// The account at `options.account` and `options.index` of `phrase`, with the coin type of
    /// `profile`, which must use ML-DSA-65 keys. A different BIP39 passphrase gives different
    /// keys from the same phrase.
    pub fn from_phrase(
        profile: &Profile,
        phrase: &Mnemonic,
        options: &AccountOptions<'_>,
    ) -> Result<IdAccount, Error> {
        match profile.key_scheme() {
            KeyScheme::Slip10MlDsa65 => {}
            KeyScheme::Bip32Secp256k1 => {
                return Err(iceroot_sdk_core::Error::UnsupportedOnNetwork {
                    capability: Capability::PhraseAccounts,
                    profile: profile.id().to_owned(),
                }
                .into());
            }
        }
        let path = DerivationPath::new(profile.coin_type(), options.account, options.index)?;
        let seed = phrase.seed(options.passphrase)?;
        let key = MlDsaKey::from_seed(derive::seed_at(&seed, &path.steps())?);
        Ok(IdAccount { key, path })
    }

    /// The account's key.
    pub fn key(&self) -> &MlDsaKey {
        &self.key
    }

    /// The path the key was derived at.
    pub fn path(&self) -> DerivationPath {
        self.path
    }

    /// The account's address.
    pub fn address(&self) -> Address {
        self.key.address()
    }

    /// The address as Bech32m text with the prefix `hrp`.
    pub fn address_text(&self, hrp: Hrp) -> String {
        self.address().to_text(hrp)
    }
}

impl fmt::Debug for IdAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdAccount")
            .field("address", &self.address().to_text(Hrp::Tice))
            .field("path", &self.path.to_string())
            .finish_non_exhaustive()
    }
}
