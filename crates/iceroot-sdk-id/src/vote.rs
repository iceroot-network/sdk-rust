//! The vote library's snapshot from the indexer's `/validator/snapshot` route.
//!
//! The indexer keeps what a relay does not: the window's production, the declaration that
//! applies, the measured payouts and the self-funded share. [`vote_snapshot`] joins the pages of
//! one read of the route into an [`IndexerSnapshot`] and builds the snapshot with
//! [`VoteSnapshot::from_indexer`]. Every registered validator is kept, resigned ones included,
//! with its account, so [`VoteSnapshot::voter`] knows which accounts may not vote.

use iceroot_sdk_api::v2::{SnapshotAnswer, ValidatorStatus};
use iceroot_vote::{
    Declarations, IndexerPayouts, IndexerSnapshot, IndexerValidator, Production, Resignation,
    SnapshotError, VoteSnapshot,
};
use thiserror::Error;

/// Why the pages of the snapshot route do not make a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SnapshotProblem {
    /// No page was given.
    #[error("no page of the snapshot was given")]
    NoPages,
    /// The pages are not of one read: another block, window, seat count, block time or source.
    #[error("the pages of the snapshot are not of one block")]
    MixedPages,
    /// The pages are not the successive pages of one read: a page (but the last) whose
    /// `next_offset` is not the number of validators up to and including it, or names that do
    /// not rise from one validator to the next.
    #[error("the pages of the snapshot are not successive pages of one read")]
    PagesOutOfOrder,
    /// The pages do not hold every validator the first page counts.
    #[error("the pages hold {held} validators of {total}")]
    Incomplete {
        /// The validators in the pages.
        held: u64,
        /// The count the indexer states.
        total: u64,
    },
    /// The data is not a snapshot the vote library accepts.
    #[error("the vote library refuses the snapshot: {0}")]
    Vote(#[from] SnapshotError),
}

/// The vote snapshot of one read of `/validator/snapshot`, given as all its pages in order (read
/// every page at the block the first one was read at: `block` of the later requests is the first
/// answer's `block_identifier`).
pub fn vote_snapshot(pages: &[SnapshotAnswer]) -> Result<VoteSnapshot, SnapshotProblem> {
    let first = pages.first().ok_or(SnapshotProblem::NoPages)?;
    if pages.iter().any(|page| {
        page.block_identifier != first.block_identifier
            || page.timestamp != first.timestamp
            || page.window_days != first.window_days
            || page.seats != first.seats
            || page.block_time_seconds != first.block_time_seconds
            || page.source != first.source
            || page.total_count != first.total_count
    }) {
        return Err(SnapshotProblem::MixedPages);
    }
    // Each page but the last says where the next one starts, and the names rise throughout.
    let mut held = 0u64;
    let mut last_name: Option<&str> = None;
    for (at, page) in pages.iter().enumerate() {
        held = held.saturating_add(u64::try_from(page.validators.len()).unwrap_or(u64::MAX));
        let is_last = at + 1 == pages.len();
        if !is_last && page.next_offset != Some(held) {
            return Err(SnapshotProblem::PagesOutOfOrder);
        }
        for validator in &page.validators {
            if last_name.is_some_and(|previous| previous >= validator.name.as_str()) {
                return Err(SnapshotProblem::PagesOutOfOrder);
            }
            last_name = Some(validator.name.as_str());
        }
    }
    if held != first.total_count {
        return Err(SnapshotProblem::Incomplete {
            held,
            total: first.total_count,
        });
    }
    let validators = pages
        .iter()
        .flat_map(|page| page.validators.iter())
        .map(|validator| IndexerValidator {
            name: validator.name.clone(),
            address: validator.address.clone(),
            resignation: match validator.status {
                ValidatorStatus::Active => None,
                ValidatorStatus::ResignedTemporary => Some(Resignation::Temporary),
                ValidatorStatus::ResignedPermanent => Some(Resignation::Permanent),
            },
            registration_height: validator.registration_height,
            rank: validator.rank,
            seated: validator.seated,
            seated_seconds: validator.seated_seconds,
            vote_weight: validator.vote_weight,
            voters: validator.voters,
            production: Production {
                forged: validator.production.forged,
                assigned: validator.production.assigned,
            },
            declarations: validator
                .declarations
                .as_ref()
                .map(|declared| Declarations {
                    operator: declared.operator.clone(),
                    hosting: declared.host.clone(),
                    country: declared.country.clone(),
                    complete: declared.complete,
                }),
            payouts: validator.payouts.as_ref().map(|payouts| IndexerPayouts {
                intervals: payouts.intervals,
                per_weight_ppb: payouts.per_weight_ppb,
            }),
            self_funded_bp: validator.self_funded_bp,
        })
        .collect();
    Ok(VoteSnapshot::from_indexer(IndexerSnapshot {
        height: first.block_identifier.index,
        window_days: first.window_days,
        seats: first.seats,
        block_time_seconds: first.block_time_seconds,
        validators,
    })?)
}
