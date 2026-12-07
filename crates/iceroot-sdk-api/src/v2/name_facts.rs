//! What a wallet or explorer shows next to a name.
//!
//! A name is a label and no proof of identity: it is shown with the holder's address, the name's
//! age and how often and when it last changed hands. [`Api::name`](super::Api::name) reads the
//! record (`names.resolve`) and [`NameAnswer::facts`] turns the answer into those facts, counted
//! from the block the record was read at. Verified labels, look-alike flags and the display
//! blocklist are lists that releases ship and are not part of this module.

use super::records::{NameAnswer, NameRecord};
use super::types::BlockIdentifier;

/// The facts a display shows about a name, as of one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFacts {
    /// The name (1 to 20 lowercase letters).
    pub name: String,
    /// The holder's address, always shown beside the name.
    pub address: String,
    /// The block the record was read at.
    pub as_of: BlockIdentifier,
    /// The height of the registration (1 for a genesis name).
    pub registration_height: u64,
    /// Blocks from the registration to the block the record was read at.
    pub age_blocks: u64,
    /// How many times the name has been claimed; 0 for a name never moved.
    pub transfer_count: u64,
    /// The height of the latest claim, if the name was ever claimed.
    pub last_claim_height: Option<u64>,
    /// Blocks from the latest claim to the block the record was read at.
    pub since_last_claim_blocks: Option<u64>,
    /// Whether the holder is or was a validator, so the name never moves.
    pub validator: bool,
}

impl NameFacts {
    /// The facts of a record read at `as_of`.
    pub fn new(record: &NameRecord, as_of: BlockIdentifier) -> NameFacts {
        let last_claim = (record.last_claim_height != 0).then_some(record.last_claim_height);
        NameFacts {
            name: record.name.clone(),
            address: record.holder.clone(),
            as_of,
            registration_height: record.registration_height,
            age_blocks: as_of.index.saturating_sub(record.registration_height),
            transfer_count: record.transfer_count,
            last_claim_height: last_claim,
            since_last_claim_blocks: last_claim.map(|height| as_of.index.saturating_sub(height)),
            validator: record.validator,
        }
    }

    /// Whether the name has ever changed hands.
    pub fn was_transferred(&self) -> bool {
        self.transfer_count > 0
    }

    /// The age in seconds at a block time of `block_time_seconds` (the configuration's); `None`
    /// when it does not fit 64 bits. A name's age counts blocks, so this is the figure for a
    /// chain that keeps its block time.
    pub fn age_seconds(&self, block_time_seconds: u32) -> Option<u64> {
        self.age_blocks.checked_mul(u64::from(block_time_seconds))
    }

    /// The seconds since the latest claim at a block time of `block_time_seconds`; `None` for a
    /// name never claimed.
    pub fn since_last_claim_seconds(&self, block_time_seconds: u32) -> Option<u64> {
        self.since_last_claim_blocks?
            .checked_mul(u64::from(block_time_seconds))
    }
}

impl NameAnswer {
    /// The facts a display shows about the name, counted from the block it was read at.
    pub fn facts(&self) -> NameFacts {
        NameFacts::new(&self.name, self.block_identifier)
    }
}
