//! The builders of names, reward-sharing terms and validators.
//!
//! These are the operations that need more than an account key: a name registration is judged by
//! the lists of the milestone ([`NameRules`](crate::names::NameRules)), a claim carries the
//! holder's authorization, and a validator is registered with two keys of its own, each with its
//! proof of possession. A validator's keys are made from 32-byte seeds
//! ([`MlDsaKey::from_seed`](crate::MlDsaKey::from_seed)), never from a recovery phrase.

use heartwood_crypto_id::transactions::registry::OperationKind;
use heartwood_crypto_id::transactions::types::ProvenKey;
use heartwood_primitives_id::KeyRole;

use super::{IdBuilder, IdDraft};
use crate::address::IdAddress;
use crate::error::{BuildProblem, Error};
use crate::names::NameAuthorization;

/// One of a validator's two keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatorKey {
    /// The key that signs blocks and attestations (role 2). A change is enacted at a round start.
    Consensus,
    /// The key of the validator's node (role 3). A change takes effect at once.
    Node,
}

impl ValidatorKey {
    /// The role the key's proof of possession is made for.
    pub const fn role(self) -> KeyRole {
        match self {
            ValidatorKey::Consensus => KeyRole::Consensus,
            ValidatorKey::Node => KeyRole::Node,
        }
    }
}

impl IdBuilder {
    /// `NAME_REGISTER` of `name`, for an account that holds no name. The name must pass the
    /// builder's name rules (syntax, protected words, reserved names, banned list; the protected
    /// words are allowed in the genesis block). Whether the name is free is for the node.
    pub fn name_register(&self, name: &str) -> Result<IdDraft, Error> {
        self.check_name(name)?;
        self.draft(|builder| builder.name_register(name))
    }

    /// `NAME_CLAIM`: the sender, a fresh account, takes the name `authorization` gives it. The
    /// claim is the sender's first transaction (nonce 1), signed by its one key; the sender is
    /// the claimant the authorization names, and the authorization is signed and made on this
    /// chain.
    ///
    /// `holder_nonce_now` is the holder's nonce and `next_height` the height of the next block,
    /// both from the node: a claim whose authorization is stale or expired is refused here
    /// ([`NameAuthorization::check_current`]) before it is signed and paid for.
    pub fn name_claim(
        &self,
        authorization: &NameAuthorization,
        holder_nonce_now: u64,
        next_height: u64,
    ) -> Result<IdDraft, Error> {
        if self.in_genesis() {
            return Err(BuildProblem::NotInGenesis {
                operation: OperationKind::NameClaim.name(),
            }
            .into());
        }
        if self.nonce != 1 {
            return Err(BuildProblem::ClaimNotFirst.into());
        }
        if self.signers != [0] {
            return Err(BuildProblem::Signers.into());
        }
        if authorization.claimant() != self.sender {
            return Err(BuildProblem::ClaimantMismatch.into());
        }
        if *authorization.scope() != self.scope {
            return Err(BuildProblem::ForeignAuthorization.into());
        }
        let entries = authorization.entries();
        let most = self.rules.max_witness_entries;
        if entries.is_empty() {
            return Err(BuildProblem::NoAuthorization.into());
        }
        if entries.len() > usize::from(most) || entries.iter().any(|entry| entry.member >= most) {
            return Err(BuildProblem::AuthorizationMembers.into());
        }
        authorization.check_current(holder_nonce_now, next_height)?;
        self.draft(|builder| {
            builder.name_claim(
                authorization.name(),
                authorization.holder().to_wire(),
                authorization.holder_nonce(),
                authorization.expiry(),
                authorization.entries().to_vec(),
            )
        })
    }

    /// `SHARE_DECLARE`: a validator's reward-sharing terms. `share_basis_points` is 0 to 10,000,
    /// `interval_days` is 1 or 7 and `payout` is the address the shares are paid from.
    pub fn share_declare(
        &self,
        share_basis_points: u16,
        interval_days: u8,
        payout: IdAddress,
    ) -> Result<IdDraft, Error> {
        self.draft(|builder| {
            builder.share_declare(share_basis_points, interval_days, payout.to_wire())
        })
    }

    /// `VALIDATOR_REGISTER` with the consensus key and the node key, each proved for its role
    /// (`prove(KeyRole::Consensus, ..)` and `prove(KeyRole::Node, ..)`). The two keys must
    /// differ. `name` is the name to register with the validator, or `None` for an account that
    /// already holds one; a new name must pass the builder's name rules.
    pub fn validator_register(
        &self,
        name: Option<&str>,
        consensus: ProvenKey,
        node: ProvenKey,
    ) -> Result<IdDraft, Error> {
        if let Some(name) = name {
            self.check_name(name)?;
        }
        self.draft(|builder| builder.validator_register(name, consensus.clone(), node.clone()))
    }

    /// `VALIDATOR_UPDATE`: the key of `slot` becomes `key`, proved for the slot's role.
    pub fn validator_update(&self, slot: ValidatorKey, key: ProvenKey) -> Result<IdDraft, Error> {
        self.draft(|builder| builder.validator_update(slot.role(), key.clone()))
    }

    /// A name offered to a registration: the lists in force, with the protected words allowed in
    /// the genesis block.
    fn check_name(&self, name: &str) -> Result<(), Error> {
        if self.in_genesis() {
            self.names.check_in_genesis(name)
        } else {
            self.names.check(name)
        }
    }
}
