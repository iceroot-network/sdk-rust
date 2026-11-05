//! Account addresses: 32 bytes and their Bech32m text.
//!
//! An address is the tagged hash of a public key's scheme and bytes. Its text is the network's
//! prefix (`tice` on every network but mainnet, `ice` on mainnet), the separator `1`, 52 data
//! symbols and a six-symbol Bech32m checksum (BIP-350). Text is written in lower case; text in
//! all upper case is read as lower case, and text that mixes cases is refused. The coding and its
//! refusals are Heartwood Core's, so that a client and a node cannot disagree on a byte.

use std::fmt;

use heartwood_primitives_id::AnyPublicKey;
use heartwood_primitives_id::address::{Address, Hrp as WireHrp};
use iceroot_sdk_core::profile::{Hrp, Profile};

use crate::error::{ChainProblem, Error};

/// An account address.
///
/// `Debug` shows the 32 bytes in hex. The text needs a prefix, so there is no `Display`: use
/// [`IdAddress::to_text`] or [`IdAddress::to_text_for`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdAddress(Address);

impl IdAddress {
    /// The all-zero address: the sender of the genesis issuance. It is a normal address value.
    pub const ZERO: IdAddress = IdAddress(Address::ZERO);

    /// The address with the 32 bytes `bytes`.
    pub const fn from_bytes(bytes: [u8; 32]) -> IdAddress {
        IdAddress(Address::from_bytes(bytes))
    }

    /// The address of the public key `key`.
    pub fn from_public_key(key: &AnyPublicKey) -> IdAddress {
        IdAddress(Address::from_public_key(key))
    }

    /// The address's 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Heartwood Core's address value, for its builders.
    pub const fn to_wire(self) -> Address {
        self.0
    }

    /// The Bech32m text with the prefix `hrp`, in lower case.
    pub fn to_text(&self, hrp: Hrp) -> String {
        self.0.to_text(wire_hrp(hrp))
    }

    /// The Bech32m text with the prefix of `profile`'s network.
    ///
    /// A profile without a prefix is refused with [`ChainProblem::NoPrefix`].
    pub fn to_text_for(&self, profile: &Profile) -> Result<String, Error> {
        Ok(self.to_text(profile_hrp(profile)?))
    }

    /// The address in `text`, which must carry the prefix `hrp`.
    ///
    /// The first failing check names the refusal: mixed case, format, checksum, then the prefix
    /// (the other network's is `wrong_network`, any other is `bad_format`), the number of
    /// symbols, the padding bits.
    pub fn parse(text: &str, hrp: Hrp) -> Result<IdAddress, Error> {
        Ok(IdAddress(Address::parse(text, wire_hrp(hrp))?))
    }

    /// The address in `text`, which must carry the prefix of `profile`'s network.
    pub fn parse_for(profile: &Profile, text: &str) -> Result<IdAddress, Error> {
        IdAddress::parse(text, profile_hrp(profile)?)
    }
}

impl From<Address> for IdAddress {
    fn from(address: Address) -> IdAddress {
        IdAddress(address)
    }
}

impl fmt::Debug for IdAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IdAddress({})",
            heartwood_primitives_id::hex::encode(self.0.as_bytes())
        )
    }
}

/// Heartwood Core's prefix for the profile's prefix.
pub(crate) fn wire_hrp(hrp: Hrp) -> WireHrp {
    match hrp {
        Hrp::Ice => WireHrp::Ice,
        Hrp::Tice => WireHrp::Tice,
    }
}

/// The profile's prefix for Heartwood Core's.
pub(crate) fn sdk_hrp(hrp: WireHrp) -> Hrp {
    match hrp {
        WireHrp::Ice => Hrp::Ice,
        WireHrp::Tice => Hrp::Tice,
    }
}

fn profile_hrp(profile: &Profile) -> Result<Hrp, Error> {
    profile
        .chain()
        .hrp
        .ok_or(Error::Chain(ChainProblem::NoPrefix))
}
