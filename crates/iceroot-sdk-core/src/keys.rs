//! The options of an account made from a recovery phrase.
//!
//! The accounts themselves, with their keys, are the IceRoot chain's own (`iceroot-sdk-id`);
//! this module holds what every scheme reads from the caller: which account and address index of
//! the phrase, and the optional BIP39 passphrase.

use std::fmt;

/// Options of an account made from a recovery phrase.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountOptions<'a> {
    /// The account number (below 2^31).
    pub account: u32,
    /// The address index within the account (below 2^31).
    pub index: u32,
    /// The optional BIP39 passphrase; empty for none. A different passphrase gives different
    /// keys from the same phrase.
    pub passphrase: &'a str,
}

impl fmt::Debug for AccountOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountOptions")
            .field("account", &self.account)
            .field("index", &self.index)
            .field(
                "passphrase",
                &if self.passphrase.is_empty() { "" } else { ".." },
            )
            .finish()
    }
}
