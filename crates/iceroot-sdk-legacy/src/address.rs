//! Solar addresses: a network byte and the RIPEMD-160 of a public key, written in Base58Check.
//! The proofs of this package use network byte 63 (Solar mainnet) only.

use std::fmt;

use heartwood_crypto::identities::{self, PublicKey};

/// An address of the classical release: 34 Base58 characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(identities::Address);

/// The text is not an address: its characters, checksum or length are wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAddress;

impl fmt::Display for InvalidAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an address")
    }
}

impl std::error::Error for InvalidAddress {}

impl Address {
    /// The address in `text`, of any network byte.
    pub fn parse_any_network(text: &str) -> Result<Address, InvalidAddress> {
        identities::Address::from_base58(text)
            .map(Address)
            .map_err(|_| InvalidAddress)
    }

    /// The address in `text`, which must have network byte `network`.
    pub fn parse_for_network_byte(text: &str, network: u8) -> Result<Address, InvalidAddress> {
        let address = Address::parse_any_network(text)?;
        if address.network_byte() == network {
            Ok(address)
        } else {
            Err(InvalidAddress)
        }
    }

    /// The address of `public_key` on the network with byte `network`.
    pub fn from_public_key_for_network_byte(public_key: &PublicKey, network: u8) -> Address {
        Address(identities::Address::from_public_key(public_key, network))
    }

    /// The network byte.
    pub fn network_byte(&self) -> u8 {
        self.0.network()
    }

    /// The 21 bytes: the network byte and the hash of the key.
    pub fn as_bytes(&self) -> &[u8; 21] {
        self.0.as_bytes()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_base58())
    }
}
