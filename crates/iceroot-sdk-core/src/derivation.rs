//! The wallet derivation path: `m/44'/coin'/account'/0'/index'`, every step hardened.
//!
//! A phrase account's key is derived at this path from the BIP39 seed of its phrase, by the
//! scheme of the profile's key scheme (SLIP-0010 for ML-DSA-65 seeds in the IceRoot chain's own
//! formats, implemented in `iceroot-sdk-id`). This module holds the path and its rules, which
//! every scheme shares.

use std::fmt;

use crate::error::Error;

/// The first hardened index, `2^31`.
pub const HARDENED: u32 = 0x8000_0000;

/// The BIP44 purpose of the wallet path.
const PURPOSE: u32 = 44;

/// A wallet path `m/44'/coin'/account'/0'/index'`, every step hardened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerivationPath {
    coin_type: u32,
    account: u32,
    index: u32,
}

impl DerivationPath {
    /// The path of `account` and `index` under `coin_type`. Each must be below `2^31`: they become
    /// hardened steps.
    pub fn new(coin_type: u32, account: u32, index: u32) -> Result<DerivationPath, Error> {
        if account >= HARDENED || index >= HARDENED || coin_type >= HARDENED {
            return Err(Error::InvalidPath { account, index });
        }
        Ok(DerivationPath {
            coin_type,
            account,
            index,
        })
    }

    /// The coin type.
    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// The account number.
    pub fn account(&self) -> u32 {
        self.account
    }

    /// The address index.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The five steps, as hardened indexes.
    pub fn steps(&self) -> [u32; 5] {
        [PURPOSE, self.coin_type, self.account, 0, self.index].map(|step| step | HARDENED)
    }
}

impl fmt::Display for DerivationPath {
    /// `m/44'/1'/0'/0'/0'`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "m/{PURPOSE}'/{}'/{}'/0'/{}'",
            self.coin_type, self.account, self.index
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let path = DerivationPath::new(1, 0, 7).unwrap();
        assert_eq!(path.to_string(), "m/44'/1'/0'/0'/7'");
        assert_eq!(
            path.steps(),
            [
                44 | HARDENED,
                1 | HARDENED,
                HARDENED,
                HARDENED,
                7 | HARDENED
            ]
        );
        assert_eq!(
            DerivationPath::new(1, HARDENED, 0),
            Err(Error::InvalidPath {
                account: HARDENED,
                index: 0
            })
        );
        assert!(DerivationPath::new(1, 0, u32::MAX).is_err());
    }
}
