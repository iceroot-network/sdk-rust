//! The genesis ceremony: the context that signatures inside the genesis block are bound to.
//!
//! The genesis block cannot contain its own hash, so every signature and proof of possession in
//! it is bound to the ceremony id instead, in the place where every later block has the genesis
//! hash. The id commits to the chain id, the network's name, the network epoch and 32 random
//! bytes (the ceremony nonce) fixed before anyone signs. A request made for another ceremony is
//! invalid in this block, and the other way round.
//!
//! An [`IdCeremony`] gives [`IdBuilder::for_ceremony`](crate::IdBuilder::for_ceremony) the scope
//! to sign in. The network does not need a genesis hash for it: the ceremony comes first.

use heartwood_primitives_id::address::Hrp as WireHrp;
use heartwood_primitives_id::signing::{ChainIdentity, SigningContext, SigningScope, ceremony_id};
use iceroot_sdk_core::profile::Hrp;

use crate::address::wire_hrp;
use crate::chain::IdChain;
use crate::error::{ChainProblem, Error};
use crate::key::hex;

/// The ceremony of a genesis block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdCeremony {
    chain_id: u64,
    hrp: WireHrp,
    id: [u8; 32],
}

impl IdCeremony {
    /// The ceremony of `chain`'s network with the 32-byte nonce `nonce`: its id is the tagged
    /// hash of the chain id, the network's name, its epoch and the nonce.
    pub fn new(chain: &IdChain, nonce: &[u8; 32]) -> Result<IdCeremony, Error> {
        let network = chain.network();
        IdCeremony::derive(
            network.chain_id,
            chain.hrp(),
            &network.name,
            network.epoch_seconds,
            nonce,
        )
    }

    /// The ceremony of the network `network_name` (1 to 255 ASCII bytes) with chain id
    /// `chain_id`, address prefix `hrp` and epoch `epoch_seconds` (seconds since 1970-01-01
    /// 00:00:00 UTC), with the 32-byte nonce `nonce`.
    pub fn derive(
        chain_id: u64,
        hrp: Hrp,
        network_name: &str,
        epoch_seconds: u32,
        nonce: &[u8; 32],
    ) -> Result<IdCeremony, Error> {
        let id = ceremony_id(chain_id, network_name, epoch_seconds, nonce)
            .map_err(|_| ChainProblem::CeremonyName)?;
        Ok(IdCeremony {
            chain_id,
            hrp: wire_hrp(hrp),
            id,
        })
    }

    /// The ceremony with the id `id`, as the coordinator publishes it. Compare it with the id the
    /// coordinator's nonce gives ([`IdCeremony::new`]) when the nonce is known.
    pub fn from_id(chain: &IdChain, id: [u8; 32]) -> IdCeremony {
        IdCeremony {
            chain_id: chain.chain_id(),
            hrp: wire_hrp(chain.hrp()),
            id,
        }
    }

    /// The ceremony id.
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// The ceremony id in lower-case hexadecimal.
    pub fn id_hex(&self) -> String {
        hex(&self.id)
    }

    /// The chain id the ceremony is for.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The scope that signatures inside the genesis block are made in. The genesis hash is not
    /// part of a ceremony message: the scope carries zeros in its place.
    pub fn signing_scope(&self) -> SigningScope {
        SigningScope {
            chain: ChainIdentity {
                chain_id: self.chain_id,
                genesis_hash: [0; 32],
                hrp: self.hrp,
            },
            context: SigningContext::Ceremony(self.id),
        }
    }
}
