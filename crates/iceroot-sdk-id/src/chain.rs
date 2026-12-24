//! The chain an ID profile is bound to: its identity from the network description.
//!
//! [`IdChain::load`] reads the network description (`network.json`: name, chain id, address
//! prefix, genesis hash, token, coin type) with Heartwood Core's strict loader, and checks it
//! against the profile: the address prefix always, the coin type when the file states one, the
//! chain id and the genesis hash when the profile has them pinned. A profile without them is
//! pinned by the first load ([`IdChain::profile`] returns the pinned profile, for the
//! application to keep), and a later load of another chain is refused with
//! [`ChainProblem::ChainId`] or [`ChainProblem::GenesisHash`]. A network that has no genesis yet
//! pins only its chain id; its genesis hash is pinned by the first load that has one, and from
//! then on a network without it is refused ([`ChainProblem::NoGenesis`]).
//!
//! Mainnet's chain id is taken with mainnet's address prefix only, whatever the profile has pinned.
//! The chain id and the genesis hash are in every signature and the prefix is in none, so a test
//! network with mainnet's identity would lead to signatures that are valid on mainnet.
//!
//! Everything here is offline. A node's answer is checked with [`IdChain::check_identity`], so
//! that no relay of another chain is believed. The signing scope of a chain is made by
//! [`IdChain::signing_scope`]; a network without a genesis yet has none.

use heartwood_crypto::managers::Network;
use heartwood_crypto::managers::seedbed::PUBLIC_CHAIN_IDS;
use heartwood_primitives::hex;
use heartwood_primitives::signing::{ChainIdentity, SigningContext, SigningScope};
use iceroot_sdk_core::profile::{Backend, Hrp, KeyScheme, Profile, Stage};

use crate::address::IdAddress;
use crate::address::{sdk_hrp, wire_hrp};
use crate::error::{ChainProblem, Error};

/// Names the one backend, stage and key scheme the ID code is written for.
///
/// The match has no wildcard arm, and the three enums are not `#[non_exhaustive]`, so a variant
/// added to any of them stops this crate from compiling here until the code is made for it.
pub(crate) fn assert_id_formats(profile: &Profile) {
    match (profile.backend(), profile.stage(), profile.key_scheme()) {
        (Backend::IceRoot, Stage::Id, KeyScheme::Slip10MlDsa65) => {}
    }
}

/// A loaded network description bound to an ID profile. Cheap to clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdChain {
    profile: Profile,
    network: Network,
}

impl IdChain {
    /// Load the network description `network_json` for `profile`.
    ///
    /// The description is read strictly; its first fault is [`Error::Network`].
    pub fn load(profile: &Profile, network_json: &str) -> Result<IdChain, Error> {
        IdChain::from_network(profile, Network::load(network_json)?)
    }

    /// The same for a description already read.
    pub fn from_network(profile: &Profile, network: Network) -> Result<IdChain, Error> {
        assert_id_formats(profile);
        let prefix = profile.chain().hrp.ok_or(ChainProblem::NoPrefix)?;
        if prefix != sdk_hrp(network.hrp) {
            return Err(ChainProblem::Prefix {
                expected: prefix.as_str(),
                actual: network.hrp.as_str(),
            }
            .into());
        }
        let [mainnet, _] = PUBLIC_CHAIN_IDS;
        if network.chain_id == mainnet && prefix != Hrp::Ice {
            return Err(ChainProblem::Prefix {
                expected: Hrp::Ice.as_str(),
                actual: prefix.as_str(),
            }
            .into());
        }
        if let Some(coin_type) = network.slip44
            && coin_type != profile.coin_type()
        {
            return Err(ChainProblem::CoinType {
                expected: profile.coin_type(),
                actual: coin_type,
            }
            .into());
        }
        if let Some(expected) = profile.chain().pinned_chain_id()?
            && expected != network.chain_id
        {
            return Err(ChainProblem::ChainId {
                expected,
                actual: network.chain_id,
            }
            .into());
        }
        if let Some(expected) = profile.chain().pinned_genesis_hash()? {
            match network.genesis_hash {
                Some(actual) if actual == expected => {}
                Some(actual) => {
                    return Err(ChainProblem::GenesisHash {
                        expected: hex::encode(&expected),
                        actual: hex::encode(&actual),
                    }
                    .into());
                }
                None => return Err(ChainProblem::NoGenesis.into()),
            }
        }
        let mut pinned = profile
            .clone()
            .with_chain_id(&network.chain_id.to_string())?;
        if let Some(hash) = network.genesis_hash {
            pinned = pinned.with_genesis_hash(&hex::encode(&hash))?;
        }
        Ok(IdChain {
            profile: pinned,
            network,
        })
    }

    /// The profile with the chain id and, if the network has a genesis, the genesis hash pinned.
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The network description as read.
    pub fn network(&self) -> &Network {
        &self.network
    }

    /// The network's name.
    pub fn name(&self) -> &str {
        &self.network.name
    }

    /// The chain id: 1 to 2^64 - 1, which every signature is bound to.
    pub fn chain_id(&self) -> u64 {
        self.network.chain_id
    }

    /// The genesis hash, if the network has a genesis.
    pub fn genesis_hash(&self) -> Option<[u8; 32]> {
        self.network.genesis_hash
    }

    /// The address prefix of the network.
    pub fn hrp(&self) -> Hrp {
        sdk_hrp(self.network.hrp)
    }

    /// The address in `text`, which must carry the network's prefix.
    pub fn parse_address(&self, text: &str) -> Result<IdAddress, Error> {
        IdAddress::parse(text, self.hrp())
    }

    /// The text of `address` with the network's prefix.
    pub fn address_text(&self, address: &IdAddress) -> String {
        address.to_text(self.hrp())
    }

    /// The chain and context that signatures are made under, for Heartwood Core's builders and
    /// signers. A network without a genesis hash has none: [`ChainProblem::NoGenesis`].
    pub fn signing_scope(&self) -> Result<SigningScope, Error> {
        let genesis_hash = self.network.genesis_hash.ok_or(ChainProblem::NoGenesis)?;
        Ok(SigningScope {
            chain: ChainIdentity {
                chain_id: self.network.chain_id,
                genesis_hash,
                hrp: wire_hrp(self.hrp()),
            },
            context: SigningContext::Chain,
        })
    }

    /// Whether a node that reports `chain_id` and `genesis_hash` serves this chain. A node of
    /// another chain, or of the same chain before its genesis, is refused; so is any answer when
    /// this network has no genesis yet.
    pub fn check_identity(&self, chain_id: u64, genesis_hash: &[u8; 32]) -> Result<(), Error> {
        if chain_id != self.network.chain_id {
            return Err(ChainProblem::ChainId {
                expected: self.network.chain_id,
                actual: chain_id,
            }
            .into());
        }
        match self.network.genesis_hash {
            Some(expected) if expected == *genesis_hash => Ok(()),
            Some(expected) => Err(ChainProblem::GenesisHash {
                expected: hex::encode(&expected),
                actual: hex::encode(genesis_hash),
            }
            .into()),
            None => Err(ChainProblem::NoGenesis.into()),
        }
    }
}
