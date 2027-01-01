//! The vote library's snapshot from the indexer's `/validator/snapshot` route.
//!
//! The indexer keeps what a relay does not: the window's production, the declaration that
//! applies, the measured payouts, the self-funded share, and (on a network that enforces
//! finality) the per-validator penalty history from `/validator/penalties`. [`vote_snapshot`]
//! joins the pages of one read of `/validator/snapshot` into an [`IndexerSnapshot`] and builds
//! the snapshot with [`VoteSnapshot::from_indexer`]. [`vote_snapshot_with_penalties`] adds known
//! finality penalty pages per validator, and [`vote_snapshot_with_overlays`] combines snapshot
//! pages with any combination of the current round roster, live relay `vote_offline` flags and
//! finality penalties. For a live selection without penalties, [`vote_snapshot_with_relay`]
//! remains unchanged. Every registered validator is kept, resigned ones included, with its
//! account, so [`VoteSnapshot::voter`] knows which accounts may not vote.

use std::collections::{BTreeMap, BTreeSet};

use iceroot_sdk_api::v2::{
    Hash32, PenaltiesAnswer, RoundAnswer, SnapshotAnswer, ValidatorId, ValidatorPage,
    ValidatorStatus,
};
use iceroot_vote::{
    Declarations, IndexerPayouts, IndexerPenalty, IndexerSnapshot, IndexerValidator, Penalties,
    Production, Resignation, SnapshotError, VoteSnapshot,
};
use thiserror::Error;

/// All pages of `/validator/penalties` read for one validator at the snapshot's block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorPenalties {
    /// The validator the pages were requested for (by name or address).
    pub validator: ValidatorId,
    /// Every page of `/validator/penalties` for that validator, in order.
    pub pages: Vec<PenaltiesAnswer>,
}

/// Optional overlays combined with `/validator/snapshot` pages at one block.
#[derive(Debug, Clone, Copy, Default)]
pub struct VoteSnapshotOverlays<'a> {
    /// Current `/round/validators` answer at the snapshot's block.
    pub roster: Option<&'a RoundAnswer>,
    /// Every page of `/validator/list` at the snapshot's block, for live `vote_offline` flags.
    pub listed: Option<&'a [ValidatorPage]>,
    /// Known finality penalty pages (`/validator/penalties`) per validator at the snapshot's
    /// block. Leave `None` on a network that does not enforce finality or when no penalty record
    /// was read; an omitted validator stays unknown (`None`), whereas an explicit empty
    /// `PenaltiesAnswer` page records a known clean history (`Some(Penalties::default())`).
    pub penalties: Option<&'a [ValidatorPenalties]>,
}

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
    /// The seat count, roster or account identities do not agree.
    #[error("the snapshot does not account for the complete round roster")]
    Roster,
    /// The penalty records do not match the snapshot's validators or contain invalid entries.
    #[error("the penalty records do not match the snapshot")]
    Penalties,
    /// The data is not a snapshot the vote library accepts.
    #[error("the vote library refuses the snapshot: {}", .0.as_str())]
    Vote(#[from] SnapshotError),
}

/// Build from checked snapshot pages and the current `/round/validators` answer on the same
/// chain. Use this when the indexer may still report the vote cutoff. Read the relay roster
/// first and request every page at that block, including its hash. Retry the complete read
/// on a mismatch. On a network that counts its rounds by height, a tip that ends a round
/// already reports the next round's roster (`first_height == index + 1` with zero blocks
/// produced on every seat), which is accepted. The indexer supplies rank and historical
/// measurements independently. It does not report which validators are offline: for a live
/// selection use [`vote_snapshot_with_relay`] or [`vote_snapshot_with_overlays`].
pub fn vote_snapshot_with_roster(
    pages: Vec<SnapshotAnswer>,
    roster: &RoundAnswer,
) -> Result<VoteSnapshot, SnapshotProblem> {
    vote_snapshot_with_overlays(
        &pages,
        VoteSnapshotOverlays {
            roster: Some(roster),
            listed: None,
            penalties: None,
        },
    )
}

/// [`vote_snapshot_with_roster`] for a live selection: also takes over which validators the relay
/// reports offline (`vote_offline`). `listed` is every page of the same relay's `/validator/list`,
/// in order, read at the roster's block and timestamp. Read `/validator/list` without a status
/// filter (an empty slice), because the snapshot keeps resigned validators and a filtered list
/// fails with [`SnapshotProblem::Roster`]. Every page must match the roster's block
/// and timestamp and share one `total_count`, cover every validator once without gaps or
/// out-of-order paging, and name the exact same validators (by address and name) as the indexer
/// snapshot. The indexer does not know live offline status, so without this a mode can name a
/// validator whose node stopped and the relay refuses the vote. A validator the relay says nothing
/// about (an older relay, or a view without a pool record) keeps `None`, which means unknown and
/// not offline. To also attach finality penalty records, use [`vote_snapshot_with_overlays`].
pub fn vote_snapshot_with_relay(
    pages: Vec<SnapshotAnswer>,
    roster: &RoundAnswer,
    listed: &[ValidatorPage],
) -> Result<VoteSnapshot, SnapshotProblem> {
    vote_snapshot_with_overlays(
        &pages,
        VoteSnapshotOverlays {
            roster: Some(roster),
            listed: Some(listed),
            penalties: None,
        },
    )
}

/// The vote snapshot of one read of `/validator/snapshot`, optionally enriched with per-validator
/// finality penalty pages (`/validator/penalties`) read at the same block.
///
/// Passing `None` keeps today's behaviour: every validator has `penalties: None` (unknown).
/// On a network that does not enforce finality, `/validator/penalties` answers an empty list, so
/// callers should check finality enforcement (for example `/finality/configuration`) and pass
/// `None` when finality is not enforced.
pub fn vote_snapshot_with_penalties(
    pages: &[SnapshotAnswer],
    penalties: Option<&[ValidatorPenalties]>,
) -> Result<VoteSnapshot, SnapshotProblem> {
    vote_snapshot_with_overlays(
        pages,
        VoteSnapshotOverlays {
            roster: None,
            listed: None,
            penalties,
        },
    )
}

/// The vote snapshot of one read of `/validator/snapshot`, combined with any optional overlays
/// read at the same block: the current `/round/validators` roster, every page of `/validator/list`
/// for live `vote_offline` flags, and known `/validator/penalties` pages on a network that
/// enforces finality.
///
/// Leaving `overlays.penalties` as `None` (or omitting a validator from the slice) leaves that
/// validator's penalties unknown (`None`); supplying an empty `PenaltiesAnswer` page stamped at
/// the snapshot's block records a known clean history (`Some(Penalties::default())`).
pub fn vote_snapshot_with_overlays(
    pages: &[SnapshotAnswer],
    overlays: VoteSnapshotOverlays<'_>,
) -> Result<VoteSnapshot, SnapshotProblem> {
    let first = pages.first().ok_or(SnapshotProblem::NoPages)?;

    let mut offline = if let Some(listed) = overlays.listed {
        let (stamp, timestamp) = overlays
            .roster
            .map_or((first.block_identifier, first.timestamp), |roster| {
                (roster.block_identifier, roster.timestamp)
            });
        Some(collect_offline(listed, stamp, timestamp)?)
    } else {
        None
    };

    let seated_override = if let Some(roster) = overlays.roster {
        Some(match_roster(pages, first, roster)?)
    } else {
        None
    };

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
    let seated = pages
        .iter()
        .flat_map(|page| &page.validators)
        .filter(|v| {
            seated_override
                .as_ref()
                .map_or(v.seated, |set| set.contains(v.address.as_str()))
        })
        .count();
    if usize::try_from(first.seats) != Ok(seated) {
        return Err(SnapshotProblem::Roster);
    }
    if pages.last().is_some_and(|page| page.next_offset.is_some()) {
        return Err(SnapshotProblem::PagesOutOfOrder);
    }

    let penalty_summaries = match overlays.penalties {
        Some(entries) => summarize_penalties(pages, first, entries)?,
        None => BTreeMap::new(),
    };

    let validators = pages
        .iter()
        .flat_map(|page| page.validators.iter())
        .map(|validator| {
            let is_seated = seated_override.as_ref().map_or(validator.seated, |set| {
                set.contains(validator.address.as_str())
            });
            IndexerValidator {
                name: validator.name.clone(),
                address: validator.address.clone(),
                resignation: match validator.status {
                    ValidatorStatus::Active => None,
                    ValidatorStatus::ResignedTemporary => Some(Resignation::Temporary),
                    ValidatorStatus::ResignedPermanent => Some(Resignation::Permanent),
                },
                registration_height: validator.registration_height,
                rank: validator.rank,
                seated: is_seated,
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
            }
        })
        .collect();
    let mut snapshot = VoteSnapshot::from_indexer_with_penalties(
        IndexerSnapshot {
            height: first.block_identifier.index,
            window_days: first.window_days,
            seats: first.seats,
            block_time_seconds: first.block_time_seconds,
            validators,
        },
        &penalty_summaries,
    )?;

    if let Some(ref mut offline) = offline {
        for record in &mut snapshot.records {
            match offline.remove(record.address.as_str()) {
                Some((name, vote_offline)) if name == record.name => {
                    record.vote_offline = vote_offline;
                }
                _ => return Err(SnapshotProblem::Roster),
            }
        }
        if !offline.is_empty() {
            return Err(SnapshotProblem::Roster);
        }
    }
    Ok(snapshot)
}

/// The vote snapshot of one read of `/validator/snapshot`, given as all its pages in order (read
/// every page at the block the first one was read at: `block` of the later requests is the first
/// answer's `block_identifier`). This uses the indexer's seat flags directly and leaves
/// `vote_offline` and `penalties` unknown (`None`). For a live selection use
/// [`vote_snapshot_with_relay`] or [`vote_snapshot_with_overlays`]; when only penalty records are
/// added use [`vote_snapshot_with_penalties`]; when only the current round roster is available,
/// use [`vote_snapshot_with_roster`].
pub fn vote_snapshot(pages: &[SnapshotAnswer]) -> Result<VoteSnapshot, SnapshotProblem> {
    vote_snapshot_with_overlays(pages, VoteSnapshotOverlays::default())
}

fn match_roster<'a>(
    pages: &[SnapshotAnswer],
    first: &SnapshotAnswer,
    roster: &'a RoundAnswer,
) -> Result<BTreeSet<&'a str>, SnapshotProblem> {
    let next_round_at_tip = first
        .block_identifier
        .index
        .checked_add(1)
        .is_some_and(|next| roster.first_height == next)
        && roster
            .validators
            .iter()
            .all(|seat| seat.blocks_produced == 0);
    if first.block_identifier != roster.block_identifier
        || first.timestamp != roster.timestamp
        || first.seats != roster.seats
        || (roster.first_height > first.block_identifier.index && !next_round_at_tip)
    {
        return Err(SnapshotProblem::MixedPages);
    }
    let mut remaining: BTreeMap<&str, &str> = roster
        .validators
        .iter()
        .map(|seat| (seat.address.as_str(), seat.name.as_str()))
        .collect();
    if usize::try_from(roster.seats) != Ok(remaining.len())
        || remaining.len() != roster.validators.len()
    {
        return Err(SnapshotProblem::Roster);
    }
    let seated: BTreeSet<&'a str> = roster
        .validators
        .iter()
        .map(|seat| seat.address.as_str())
        .collect();
    for validator in pages.iter().flat_map(|page| &page.validators) {
        let name = remaining.remove(validator.address.as_str());
        if name.is_some_and(|name| validator.name != name) {
            return Err(SnapshotProblem::Roster);
        }
    }
    if !remaining.is_empty() {
        return Err(SnapshotProblem::Roster);
    }
    Ok(seated)
}

fn collect_offline(
    listed: &[ValidatorPage],
    stamp: iceroot_sdk_api::v2::BlockIdentifier,
    timestamp: u64,
) -> Result<BTreeMap<&str, (&str, Option<bool>)>, SnapshotProblem> {
    let total = listed.first().ok_or(SnapshotProblem::NoPages)?.total_count;
    let mut held = 0u64;
    for (at, page) in listed.iter().enumerate() {
        if page.block_identifier != stamp
            || page.timestamp != timestamp
            || page.total_count != total
        {
            return Err(SnapshotProblem::MixedPages);
        }
        held = held.saturating_add(u64::try_from(page.validators.len()).unwrap_or(u64::MAX));
        let is_last = at + 1 == listed.len();
        if !is_last && (page.validators.is_empty() || page.next_offset != Some(held)) {
            return Err(SnapshotProblem::PagesOutOfOrder);
        }
    }
    if held != total {
        return Err(SnapshotProblem::Incomplete { held, total });
    }
    if listed.last().is_some_and(|page| page.next_offset.is_some()) {
        return Err(SnapshotProblem::PagesOutOfOrder);
    }
    let mut offline = BTreeMap::new();
    for validator in listed.iter().flat_map(|page| &page.validators) {
        let live = (validator.name.as_str(), validator.vote_offline);
        if offline.insert(validator.address.as_str(), live).is_some() {
            return Err(SnapshotProblem::Roster);
        }
    }
    Ok(offline)
}

fn summarize_penalties(
    pages: &[SnapshotAnswer],
    first: &SnapshotAnswer,
    entries: &[ValidatorPenalties],
) -> Result<BTreeMap<String, Penalties>, SnapshotProblem> {
    let mut by_name = BTreeSet::new();
    let mut by_address = BTreeMap::new();
    for validator in pages.iter().flat_map(|page| &page.validators) {
        by_name.insert(validator.name.as_str());
        by_address.insert(
            validator.address.to_ascii_lowercase(),
            validator.name.as_str(),
        );
    }
    let mut summaries = BTreeMap::new();
    for entry in entries {
        let canonical = match &entry.validator {
            ValidatorId::Name(name) => by_name
                .get(name.as_str())
                .copied()
                .ok_or(SnapshotProblem::Penalties)?,
            ValidatorId::Address(address) => by_address
                .get(&address.to_ascii_lowercase())
                .copied()
                .ok_or(SnapshotProblem::Penalties)?,
        };
        if summaries.contains_key(canonical) {
            return Err(SnapshotProblem::Penalties);
        }
        let first_page = entry.pages.first().ok_or(SnapshotProblem::NoPages)?;
        let total = first_page.total_count;
        let mut held = 0u64;
        let mut last: Option<(u64, Hash32, u64, u64)> = None;
        let mut seen_txs = BTreeSet::new();
        let mut records = Vec::new();
        for (at, page) in entry.pages.iter().enumerate() {
            if page.block_identifier != first.block_identifier
                || page.timestamp != first.timestamp
                || page.total_count != total
            {
                return Err(SnapshotProblem::MixedPages);
            }
            held = held.saturating_add(u64::try_from(page.penalties.len()).unwrap_or(u64::MAX));
            let is_last = at + 1 == entry.pages.len();
            if !is_last && (page.penalties.is_empty() || page.next_offset != Some(held)) {
                return Err(SnapshotProblem::PagesOutOfOrder);
            }
            for row in &page.penalties {
                if row.block_identifier.index < 2
                    || row.block_identifier.index > first.block_identifier.index
                    || (row.block_identifier.index == first.block_identifier.index
                        && (row.block_identifier.hash != first.block_identifier.hash
                            || row.timestamp != first.timestamp))
                    || row.timestamp > first.timestamp
                    || row.jail_start_round == 0
                    || row.jail_end_round <= row.jail_start_round
                    || row.withheld_until_round <= row.jail_start_round
                {
                    return Err(SnapshotProblem::Penalties);
                }
                if let Some((prev_height, prev_hash, prev_time, prev_round)) = last {
                    if row.block_identifier.index < prev_height
                        || row.timestamp < prev_time
                        || row.jail_start_round < prev_round
                    {
                        return Err(SnapshotProblem::PagesOutOfOrder);
                    }
                    if row.block_identifier.index == prev_height
                        && (row.block_identifier.hash != prev_hash
                            || row.timestamp != prev_time
                            || row.jail_start_round != prev_round)
                    {
                        return Err(SnapshotProblem::Penalties);
                    }
                }
                if !seen_txs.insert(row.transaction_identifier.hash) {
                    return Err(SnapshotProblem::PagesOutOfOrder);
                }
                last = Some((
                    row.block_identifier.index,
                    row.block_identifier.hash,
                    row.timestamp,
                    row.jail_start_round,
                ));
                records.push(IndexerPenalty {
                    height: row.block_identifier.index,
                    timestamp_ms: row.timestamp,
                    jail_start_round: row.jail_start_round,
                    jail_end_round: row.jail_end_round,
                });
            }
        }
        if held != total {
            return Err(SnapshotProblem::Incomplete { held, total });
        }
        if entry
            .pages
            .last()
            .is_some_and(|page| page.next_offset.is_some())
        {
            return Err(SnapshotProblem::PagesOutOfOrder);
        }
        summaries.insert(
            canonical.to_owned(),
            Penalties::from_indexer_records(
                &records,
                first.timestamp,
                first.window_days,
                first.seats,
                first.block_time_seconds,
            ),
        );
    }
    Ok(summaries)
}
