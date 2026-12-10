//! The builders of the asset group and of the validator resignation: native assets and their
//! authority, the exit, time-locked and hash-locked transfers and the swap.
//!
//! Every builder wraps Heartwood Core's (`transactions::builders`), which writes the body and
//! reads it again under the rules, so a body the rules refuse is refused here with the reader's
//! code ([`heartwood_crypto::transactions::builders::BuildError::code`]). Nothing here makes a
//! signature or a hash of its own. The fee is the floor of `docs/spec/assets.md` section 8,
//! worked out by [`IdBuilder`] as for every other operation.
//!
//! The operations of the group are taken by the node only where their switch is on
//! (`seedbed.assets`, `seedbed.timeLocks`, `seedbed.htlc`, `seedbed.swaps`): build them under
//! [`IdBuilder::with_milestone`], whose facts come from the node's configuration. Under the
//! fresh genesis's rules the builders refuse them with `reserved_type`.

use heartwood_crypto::assets::fields::{REFUSED_CODE_POINTS, SPACE_SEPARATORS};
use heartwood_crypto::assets::{EscrowId, MetadataRef, MetadataUri};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{BodyError, Operation, ResignKind};
use heartwood_primitives::AssetId as WireAsset;
use iceroot_sdk_core::amount::{Amount, AssetId};

use super::{IdBuilder, IdDraft};
use crate::address::IdAddress;
use crate::error::{BuildProblem, Error};
use crate::offer::IdSignedOffer;
use crate::relay::time_lock_entry_minimum;
use heartwood_crypto::transactions::builders::BuildError;

/// The pointer to an asset's hosted metadata document: where it is and the SHA-256 of what is
/// there. Consensus stores both and never reads the document (`docs/spec/asset-metadata.md`
/// says what the document holds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetMetadata {
    /// `https://` or `ipfs://`, 8 to 256 printable ASCII bytes.
    pub uri: String,
    /// The SHA-256 of the hosted document.
    pub content_hash: [u8; 32],
}

impl AssetMetadata {
    fn to_wire(&self) -> Result<MetadataRef, BuildError> {
        let uri = MetadataUri::parse(self.uri.as_bytes())
            .map_err(|error| BuildError::Body(BodyError::Asset(error)))?;
        Ok(MetadataRef {
            uri,
            content_hash: self.content_hash,
        })
    }
}

/// The fields of an `ASSET_CREATE`. The sender is the creator and the asset's authority; the
/// whole supply is credited at the creation (nothing is minted afterwards): each entry of the
/// distribution list its amount, the creator the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAsset {
    /// 1 to 32 bytes of text within the name rules of `docs/spec/assets.md` section 3.
    pub name: String,
    /// 1 to 12 bytes, `A` to `Z` and `0` to `9`.
    pub symbol: String,
    /// 0 to 18.
    pub decimals: u8,
    /// The supply in base units, at least 1.
    pub supply: Amount,
    /// The hosted metadata document, if any.
    pub metadata: Option<AssetMetadata>,
    /// 0 to 256 recipients with their amounts; the builder puts them in the order the wire
    /// requires. No recipient twice, no amount 0, the sum at most the supply.
    pub distribution: Vec<(IdAddress, Amount)>,
}

/// One entry of a `TIME_LOCK_TRANSFER`: `amount` base units for `recipient`, claimable from the
/// slot `unlock_slot` on (the slot counts from the network's epoch, `blockTime` seconds each).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeLockOutput {
    /// Who may claim the entry.
    pub recipient: IdAddress,
    /// The amount in base units, at least 1 (and a whole unit of the asset on the networks that
    /// say so, [`IdBuilder::check_time_lock_minimum`]).
    pub amount: Amount,
    /// The first slot at which the entry can be claimed.
    pub unlock_slot: u32,
}

/// Whether an exit's memo shows anything a person could read as a destination: at least one
/// character that is not white space and not an invisible code point. The invisible ones are the
/// node's own table of the code points a name may never hold (`REFUSED_CODE_POINTS`: the
/// controls, every default-ignorable code point such as U+200B, the braille blank U+2800 and the
/// Hangul filler U+3164) and its space separators. The chain reads no memo, so this is the
/// SDK's rule, not a consensus one: an empty memo and one of nothing visible lose the units alike.
pub fn memo_names_a_destination(memo: &str) -> bool {
    memo.chars().any(|c| {
        let point = u32::from(c);
        !(c.is_whitespace()
            || SPACE_SEPARATORS.contains(&point)
            || REFUSED_CODE_POINTS
                .iter()
                .any(|&(low, high)| (low..=high).contains(&point)))
    })
}

fn wire(asset: AssetId) -> WireAsset {
    WireAsset::from_bytes(asset.to_bytes())
}

impl IdBuilder {
    /// Refuses `kind` where the milestone the builder was given has its switch off, before its
    /// fields are looked at: the node reads such a pair as `reserved_type`.
    fn require(&self, kind: OperationKind) -> Result<(), Error> {
        if self.in_genesis() {
            return Err(BuildProblem::NotInGenesis {
                operation: kind.name(),
            }
            .into());
        }
        if kind.feature().is_some() && !self.rules.takes_asset_pair(kind.group(), kind.type_id()) {
            return Err(BuildProblem::NotInForce {
                operation: kind.name(),
            }
            .into());
        }
        Ok(())
    }

    /// `VALIDATOR_RESIGN`: the sender, a validator, resigns for a time
    /// ([`ResignKind::Temporary`], able to return), for good ([`ResignKind::Permanent`]) or
    /// revokes ([`ResignKind::Revoke`], `docs/spec/operations.md` section 7.5). Its fee floor is
    /// 0. A validator's own operation: a wallet for phones or browsers does not call it.
    pub fn validator_resign(&self, kind: ResignKind) -> Result<IdDraft, Error> {
        self.draft(|builder| builder.validator_resign(kind))
    }

    /// `ASSET_CREATE`: a new native asset whose authority is the sender. The asset's id is
    /// worked out from the chain, the sender and the nonce ([`IdDraft::created_asset`]).
    pub fn asset_create(&self, asset: &NewAsset) -> Result<IdDraft, Error> {
        self.require(OperationKind::AssetCreate)?;
        let metadata = asset
            .metadata
            .as_ref()
            .map(AssetMetadata::to_wire)
            .transpose()?;
        let distribution: Vec<_> = asset
            .distribution
            .iter()
            .map(|(recipient, amount)| (recipient.to_wire(), amount.base_units()))
            .collect();
        self.draft(|builder| {
            builder.asset_create(
                &asset.name,
                &asset.symbol,
                asset.decimals,
                asset.supply.base_units(),
                metadata.clone(),
                &distribution,
            )
        })
    }

    /// `ASSET_METADATA_UPDATE`: the pointer to the hosted document of `asset`, which only its
    /// authority may change; `None` removes the pointer.
    pub fn asset_metadata_update(
        &self,
        asset: AssetId,
        metadata: Option<&AssetMetadata>,
    ) -> Result<IdDraft, Error> {
        self.require(OperationKind::AssetMetadataUpdate)?;
        let metadata = metadata.map(AssetMetadata::to_wire).transpose()?;
        self.draft(|builder| builder.asset_metadata_update(wire(asset), metadata.clone()))
    }

    /// `AUTHORITY_PROPOSE`: the authority of `asset` is offered to `holder`, who takes it with
    /// [`IdBuilder::authority_accept`].
    pub fn authority_propose(&self, asset: AssetId, holder: IdAddress) -> Result<IdDraft, Error> {
        self.require(OperationKind::AuthorityPropose)?;
        self.draft(|builder| builder.authority_propose(wire(asset), holder.to_wire()))
    }

    /// `AUTHORITY_ACCEPT`: the sender, the holder a proposal names, takes the authority of
    /// `asset`.
    pub fn authority_accept(&self, asset: AssetId) -> Result<IdDraft, Error> {
        self.require(OperationKind::AuthorityAccept)?;
        self.draft(|builder| builder.authority_accept(wire(asset)))
    }

    /// `AUTHORITY_CANCEL`: the authority withdraws its pending proposal on `asset`.
    pub fn authority_cancel(&self, asset: AssetId) -> Result<IdDraft, Error> {
        self.require(OperationKind::AuthorityCancel)?;
        self.draft(|builder| builder.authority_cancel(wire(asset)))
    }

    /// `AUTHORITY_RENOUNCE`: the authority of `asset` gives it up for good; nobody can change the
    /// asset's metadata afterwards.
    pub fn authority_renounce(&self, asset: AssetId) -> Result<IdDraft, Error> {
        self.require(OperationKind::AuthorityRenounce)?;
        self.draft(|builder| builder.authority_renounce(wire(asset)))
    }

    /// `ASSET_EXIT`: `amount` base units of `asset` leave this chain for another. The builder's
    /// memo is the destination, which the chain never reads: **an exit without a memo is
    /// refused** ([`BuildProblem::ExitNeedsMemo`]), because the units would be lost
    /// (`docs/spec/assets.md` section 4.10). A memo that shows nothing names no destination
    /// either, so it is refused too: one of only white space, of invisible code points (U+200B,
    /// U+2800 and U+3164 among them) or of both ([`memo_names_a_destination`]). ROOT never exits (the node refuses it,
    /// `root_cannot_exit`); this builder refuses it too ([`BuildProblem::RootCannotExit`]).
    pub fn asset_exit(&self, asset: AssetId, amount: Amount) -> Result<IdDraft, Error> {
        if asset.is_root() {
            return Err(BuildProblem::RootCannotExit.into());
        }
        if !memo_names_a_destination(self.memo.as_str()) {
            return Err(BuildProblem::ExitNeedsMemo.into());
        }
        self.asset_exit_unguarded(asset, amount)
    }

    /// `ASSET_EXIT` with none of the two guards of [`IdBuilder::asset_exit`]: whatever memo the
    /// builder holds, an empty one included, and ROOT included. The chain accepts the first (the
    /// units are lost) and refuses the second, so no wallet calls this; it exists to build the
    /// protocol's own test vectors, which include both.
    pub fn asset_exit_unguarded(&self, asset: AssetId, amount: Amount) -> Result<IdDraft, Error> {
        self.require(OperationKind::AssetExit)?;
        self.draft(|builder| builder.asset_exit(wire(asset), amount.base_units()))
    }

    /// `TIME_LOCK_TRANSFER`: each entry of `entries` puts an amount of `asset` into escrow for
    /// its recipient until its unlock slot; 1 to `timeLocks.maxEntries` entries (256), which may
    /// name the same recipient. The fee pays the surcharge once per entry. Built only where the
    /// time locks are in force ([`IdBuilder::with_milestone`]). The id of each entry's lock
    /// follows from the transaction ([`IdDraft::escrow_ids`]).
    pub fn time_lock_transfer(
        &self,
        asset: AssetId,
        entries: &[TimeLockOutput],
    ) -> Result<IdDraft, Error> {
        self.require(OperationKind::TimeLockTransfer)?;
        let entries: Vec<_> = entries
            .iter()
            .map(|entry| {
                (
                    entry.recipient.to_wire(),
                    entry.amount.base_units(),
                    entry.unlock_slot,
                )
            })
            .collect();
        self.draft(|builder| builder.time_lock_transfer(wire(asset), &entries))
    }

    /// The network's minimum for one entry of a time-locked transfer of an asset with `decimals`
    /// decimals: every entry must be at least `timeLocks.minEntryWholeUnits` whole units of the
    /// asset. The node judges this against the asset's record; the builder knows neither, so a
    /// wallet reads the asset's decimals and calls this before it builds. Without the milestone's
    /// facts ([`IdBuilder::with_milestone`]) nothing is checked.
    pub fn check_time_lock_minimum(
        &self,
        decimals: u8,
        entries: &[TimeLockOutput],
    ) -> Result<(), Error> {
        let Some(whole_units) = self.time_lock_min_whole_units else {
            return Ok(());
        };
        let minimum = time_lock_entry_minimum(whole_units, decimals).ok_or(BuildError::Body(
            BodyError::Asset(heartwood_crypto::assets::AssetBodyError::InvalidDecimals),
        ))?;
        for entry in entries {
            if entry.amount.base_units() < minimum {
                return Err(BuildProblem::TimeLockEntryBelowMinimum {
                    amount: entry.amount.base_units(),
                    minimum,
                }
                .into());
            }
        }
        Ok(())
    }

    /// Whether a hash lock may expire at `expiry_height` when the next block is at `next_height`:
    /// the node refuses an expiry fewer than `htlc.minLockBlocks` blocks away
    /// (`htlc_expiry_too_soon`). The builder does not know the chain's height, so a wallet reads
    /// it and calls this before it builds. Without the milestone's facts
    /// ([`IdBuilder::with_milestone`]) nothing is checked.
    pub fn check_htlc_expiry(&self, next_height: u64, expiry_height: u32) -> Result<(), Error> {
        let Some(min_lock_blocks) = self.htlc_min_lock_blocks else {
            return Ok(());
        };
        Ok(crate::relay::check_htlc_expiry(
            next_height,
            expiry_height,
            min_lock_blocks,
        )?)
    }

    /// `TIME_LOCK_CLAIM`: the sender claims the entries `ids` of `asset`, 1 to 256 distinct lock
    /// ids, each unlocked and each payable to the sender. The ids are those of
    /// [`IdDraft::escrow_ids`] of the transfer that made them, or of the node's list of the
    /// account's locks.
    pub fn time_lock_claim(&self, asset: AssetId, ids: &[EscrowId]) -> Result<IdDraft, Error> {
        self.require(OperationKind::TimeLockClaim)?;
        self.draft(|builder| builder.time_lock_claim(wire(asset), ids))
    }

    /// `HTLC_LOCK`: `amount` base units of `asset` are put into escrow for `recipient`, who may
    /// claim them with the secret whose SHA-256 is `hash_lock` ([`crate::htlc::hash_lock`]) until
    /// `expiry_height`, after which the sender may take them back. The lock's id is the
    /// transaction's id ([`IdDraft::escrow_ids`]). Built only where hash locks are in force.
    pub fn htlc_lock(
        &self,
        asset: AssetId,
        recipient: IdAddress,
        amount: Amount,
        hash_lock: [u8; 32],
        expiry_height: u32,
    ) -> Result<IdDraft, Error> {
        self.require(OperationKind::HtlcLock)?;
        self.draft(|builder| {
            builder.htlc_lock(
                wire(asset),
                recipient.to_wire(),
                amount.base_units(),
                hash_lock,
                expiry_height,
            )
        })
    }

    /// `HTLC_CLAIM`: the recipient claims the lock `escrow` of `asset` with the 32-byte `secret`,
    /// which the claim makes public. The secret is not kept here.
    pub fn htlc_claim(
        &self,
        asset: AssetId,
        escrow: EscrowId,
        secret: [u8; 32],
    ) -> Result<IdDraft, Error> {
        self.require(OperationKind::HtlcClaim)?;
        self.draft(|builder| builder.htlc_claim(wire(asset), escrow, secret))
    }

    /// `HTLC_REFUND`: the sender takes back the lock `escrow` of `asset`, whose expiry has been
    /// reached and is final.
    pub fn htlc_refund(&self, asset: AssetId, escrow: EscrowId) -> Result<IdDraft, Error> {
        self.require(OperationKind::HtlcRefund)?;
        self.draft(|builder| builder.htlc_refund(wire(asset), escrow))
    }

    /// `SWAP`: the sender, the taker, carries the maker's signed offer and so exchanges the
    /// offer's two sides with the maker in one step. The fee counts the offer's signatures too.
    /// The taker cannot be the maker ([`BuildProblem::SwapSelfTrade`]), and a swap whose two
    /// witnesses together do not fit a transaction (a 5-of-5 maker and a 5-of-5 taker) is refused
    /// before it is signed ([`BuildProblem::SwapTooLarge`]). Built only where swaps are in force.
    pub fn swap(&self, offer: &IdSignedOffer) -> Result<IdDraft, Error> {
        self.require(OperationKind::Swap)?;
        if offer.offer().maker() == self.sender {
            return Err(BuildProblem::SwapSelfTrade.into());
        }
        let draft =
            self.draft(|builder| builder.swap(offer.offer().to_wire(), offer.witness().to_vec()))?;
        if draft.length() > self.rules.max_transaction_bytes {
            return Err(BuildProblem::SwapTooLarge.into());
        }
        Ok(draft)
    }
}

impl IdDraft {
    /// For an `ASSET_CREATE`, the id the new asset gets: worked out from the chain, the sender
    /// and the nonce, so it is known before anyone signs. `None` for every other operation.
    pub fn created_asset(&self) -> Option<AssetId> {
        matches!(self.unsigned.operation, Operation::AssetCreate(_)).then(|| {
            let creator = heartwood_primitives::Address::from_bytes(self.unsigned.sender);
            let id = heartwood_crypto::assets::native_asset_id(
                self.scope.chain.chain_id,
                &self.scope.chain.genesis_hash,
                &creator,
                self.unsigned.nonce,
            );
            AssetId::from_bytes(*id.as_bytes())
        })
    }

    /// For a `TIME_LOCK_TRANSFER`, the id of each entry's lock in order; for an `HTLC_LOCK`, the
    /// one id of the lock, which is the transaction's own id. Empty for every other operation.
    /// These are the ids a claim or a refund names.
    pub fn escrow_ids(&self) -> Vec<EscrowId> {
        match &self.unsigned.operation {
            Operation::TimeLockTransfer(transfer) => (0..transfer.entries().len())
                .filter_map(|index| u16::try_from(index).ok())
                .map(|index| EscrowId::time_lock(&self.id, index))
                .collect(),
            Operation::HtlcLock(_) => vec![EscrowId::htlc(&self.id)],
            _ => Vec::new(),
        }
    }

    /// Whether the draft is of the operation `kind`.
    pub fn is(&self, kind: OperationKind) -> bool {
        self.kind == kind
    }
}
