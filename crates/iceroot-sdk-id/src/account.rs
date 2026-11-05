//! Accounts: the key at a path of a recovery phrase.

use std::fmt;

use iceroot_sdk_core::derivation::DerivationPath;
use iceroot_sdk_core::profile::{Backend, Capability, Hrp, KeyScheme, Profile, Stage};
use iceroot_sdk_core::{AccountOptions, Mnemonic};

use crate::address::IdAddress;
use crate::derive;
use crate::error::{ChainProblem, Error};
use crate::key::MlDsaKey;

/// An account of the network's own chain: an ML-DSA-65 key made from a recovery phrase at
/// `m/44'/coin'/account'/0'/index'`, with the profile's coin type.
///
/// The key is wiped when the account is dropped. `Debug` shows the address bytes (in hex, as no
/// prefix is known) and the path.
pub struct IdAccount {
    key: MlDsaKey,
    path: DerivationPath,
}

impl IdAccount {
    /// The account at `options.account` and `options.index` of `phrase`, with the coin type of
    /// `profile`, which must be an IceRoot profile at the ID stage with ML-DSA-65 keys (any other
    /// is refused with [`ChainProblem::NotIdProfile`], or as unsupported when its keys are not
    /// ML-DSA-65). A different BIP39 passphrase gives different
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
        // The same profile test as `IdChain`: a post-quantum profile of today's backend derives
        // the same keys, but its addresses and transactions are not these.
        if profile.backend() != Backend::IceRoot || profile.stage() != Stage::Id {
            return Err(ChainProblem::NotIdProfile.into());
        }
        let path = DerivationPath::new(profile.coin_type(), options.account, options.index)?;
        IdAccount::from_phrase_at(phrase, &path, options.passphrase)
    }

    /// The account at `path` of `phrase` and the BIP39 passphrase `passphrase` (empty for none),
    /// whatever the coin type of the path.
    pub fn from_phrase_at(
        phrase: &Mnemonic,
        path: &DerivationPath,
        passphrase: &str,
    ) -> Result<IdAccount, Error> {
        let seed = phrase.seed(passphrase)?;
        let key = MlDsaKey::from_seed(derive::seed_at(&seed, &path.steps())?);
        Ok(IdAccount { key, path: *path })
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
    pub fn address(&self) -> IdAddress {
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
            .field("address_bytes", &crate::key::hex(self.address().as_bytes()))
            .field("path", &self.path.to_string())
            .finish_non_exhaustive()
    }
}
