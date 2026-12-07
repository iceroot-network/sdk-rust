//! The finality views of the node API: the five `/finality/*` answers, in the node's own field
//! names.
//!
//! A network either enforces the finality rules or it does not. On one that does not, the
//! answers of `/finality/stall`, `/finality/validator`, `/finality/election` and
//! `/finality/configuration` are the stamp and `enforced: false` (or `rules_from: false`) and
//! nothing else, and no block, transaction or status answer carries a finality member. These
//! types keep that difference in the type: the members that exist only on an enforcing network
//! are an `Option` (or an enum variant) that is `None` otherwise, and an answer that says one
//! thing and shows the other is refused when it is read. Nothing is filled in for a member the
//! node did not send.
//!
//! Every type reads and writes the node's JSON form, so an answer read into one of these types
//! and written out again is the answer. A member a later release adds is kept in `other`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::types::BlockIdentifier;

/// A member that is absent, `null` or a value: the three states the answers of this module use.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Slot<T> {
    Absent,
    Null,
    Value(T),
}

/// The state of a member the answer leaves out (`Slot` has no `Default`: that would ask the same of
/// the member's type).
fn absent<T>() -> Slot<T> {
    Slot::Absent
}

impl<T> Slot<T> {
    fn is_absent(&self) -> bool {
        matches!(self, Slot::Absent)
    }

    fn of(option: Option<T>) -> Self {
        option.map_or(Slot::Null, Slot::Value)
    }

    /// `Some(inner)` when the member is there (`inner` is `None` for `null`).
    fn present(self) -> Option<Option<T>> {
        match self {
            Slot::Absent => None,
            Slot::Null => Some(None),
            Slot::Value(value) => Some(Some(value)),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Slot<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Slot::of(Option::<T>::deserialize(deserializer)?))
    }
}

impl<T: Serialize> Serialize for Slot<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Slot::Value(value) => value.serialize(serializer),
            _ => serializer.serialize_none(),
        }
    }
}

/// A member that must be there and may be `null`.
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// The mode of the node's finality tally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FinalityMode {
    /// The network lifts the finality fields without enforcing the rules.
    Shadow,
    /// The network's milestone values set `finality.rulesFrom`.
    Enforced,
}

/// The five counters of the recorder of the shadow period, each counted since the node started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCounters {
    /// Tips seen below the finalized height.
    pub tip_below_finalized: u64,
    /// Prevotes that were not the expected ones.
    pub prevote_unexpected: u64,
    /// Pairs of contradicting headers.
    pub contradicting_pairs: u64,
    /// Branch verdicts that differ.
    pub branch_verdict_differs: u64,
    /// Headers whose `MHPF` is below the height of the same producer's latest block.
    pub previous_forged_below_latest: u64,
}

/// `/finality/status`: the figures of the node's finality tally at the stamped tip. The route
/// answers on every network that lifts the finality fields, in both modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityStatus {
    /// The tip the figures are of.
    pub block_identifier: BlockIdentifier,
    /// The tip's time in milliseconds since 1970.
    pub timestamp: u64,
    /// Shadow or enforced.
    pub mode: FinalityMode,
    /// The highest height the node's tally holds final at the stamped tip. It can step back after
    /// a branch switch above it.
    pub finalized_height: u64,
    /// The tally's expected maximum prevoted height for the next header.
    pub expected_max_height_prevoted: u64,
    /// The height at which the tally was anchored.
    pub anchor: u64,
    /// The tip's height less `finalized_height`.
    pub window_lag: u64,
    /// Whether the finality fields of the block header are lifted at the tip.
    pub fields_from: bool,
    /// The height of the milestone entry that lifts the fields, or `None` (`null`) when none does.
    #[serde(deserialize_with = "nullable")]
    pub fields_from_height: Option<u64>,
    /// The recorder's counters, or `None` (`null`) while no recorder runs (always on an enforcing
    /// network).
    #[serde(deserialize_with = "nullable")]
    pub counters: Option<FinalityCounters>,
    /// Members a later release adds.
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

/// The level of the stall rule at the tip's round.
///
/// This is the chain's own state, the progress of finality. It is not the state of a connection
/// to a relay, which a client shows separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StallLevel {
    /// Finality advances as it should.
    Ok,
    /// No advance for the alert number of rounds.
    Stalled,
    /// No advance for the pause number of rounds.
    Paused,
}

/// What `/finality/stall` says: nothing on a network that does not enforce finality, else the
/// level and the figures it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StallState {
    /// The network does not enforce finality: there is no stall to report, and repeating the
    /// request does not change that.
    NotEnforced,
    /// The network enforces finality.
    Enforced {
        /// The level of the stall rule.
        level: StallLevel,
        /// The rounds from the round of the last advance of the finalized height to the tip's
        /// round.
        rounds_since_progress: u64,
        /// The height of the last block whose application advanced the finalized height.
        last_finalized_at: u64,
    },
}

impl StallState {
    /// The level, `None` on a network that does not enforce finality.
    pub const fn level(&self) -> Option<StallLevel> {
        match self {
            StallState::NotEnforced => None,
            StallState::Enforced { level, .. } => Some(*level),
        }
    }

    /// Whether finality has stopped advancing for the alert number of rounds or more (`Stalled`
    /// or `Paused`). False on a network that does not enforce finality.
    pub const fn is_stalled(&self) -> bool {
        matches!(
            self,
            StallState::Enforced {
                level: StallLevel::Stalled | StallLevel::Paused,
                ..
            }
        )
    }
}

#[derive(Serialize, Deserialize)]
struct StallWire {
    block_identifier: BlockIdentifier,
    timestamp: u64,
    enforced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    level: Option<StallLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rounds_since_progress: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_finalized_at: Option<u64>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

/// `/finality/stall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StallWire", into = "StallWire")]
pub struct FinalityStall {
    /// The tip the answer is of.
    pub block_identifier: BlockIdentifier,
    /// The tip's time in milliseconds since 1970.
    pub timestamp: u64,
    /// The stall rule's state.
    pub state: StallState,
    /// Members a later release adds.
    pub other: Map<String, Value>,
}

impl FinalityStall {
    /// Whether the network enforces finality.
    pub const fn enforced(&self) -> bool {
        matches!(self.state, StallState::Enforced { .. })
    }
}

impl TryFrom<StallWire> for FinalityStall {
    type Error = String;

    fn try_from(wire: StallWire) -> Result<Self, String> {
        let state = match (
            wire.enforced,
            wire.level,
            wire.rounds_since_progress,
            wire.last_finalized_at,
        ) {
            (false, None, None, None) => StallState::NotEnforced,
            (true, Some(level), Some(rounds_since_progress), Some(last_finalized_at)) => {
                StallState::Enforced {
                    level,
                    rounds_since_progress,
                    last_finalized_at,
                }
            }
            (false, ..) => {
                return Err("a network that does not enforce finality has no stall members".into());
            }
            (true, ..) => {
                return Err(
                    "a network that enforces finality gives the level and both figures".into(),
                );
            }
        };
        Ok(FinalityStall {
            block_identifier: wire.block_identifier,
            timestamp: wire.timestamp,
            state,
            other: wire.other,
        })
    }
}

impl From<FinalityStall> for StallWire {
    fn from(stall: FinalityStall) -> Self {
        let (enforced, level, rounds_since_progress, last_finalized_at) = match stall.state {
            StallState::NotEnforced => (false, None, None, None),
            StallState::Enforced {
                level,
                rounds_since_progress,
                last_finalized_at,
            } => (
                true,
                Some(level),
                Some(rounds_since_progress),
                Some(last_finalized_at),
            ),
        };
        StallWire {
            block_identifier: stall.block_identifier,
            timestamp: stall.timestamp,
            enforced,
            level,
            rounds_since_progress,
            last_finalized_at,
            other: stall.other,
        }
    }
}

/// The jail of a validator, while it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jail {
    /// The jail bound: the round below which the validator is jailed.
    pub until_round: u64,
    /// The withheld bound.
    pub withheld_until_round: u64,
    /// The height of the block that recorded the evidence.
    pub evidence_height: u64,
}

/// Whether a pending set change takes a validator out of the set or puts it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PendingRole {
    /// The validator leaves its seat.
    Leaving,
    /// The validator enters a seat.
    Entering,
}

/// The pending set change that names a validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChange {
    /// The height of the election check that recorded the change.
    pub election_height: u64,
    /// Leaving or entering.
    pub role: PendingRole,
}

/// What `/finality/validator` says of a validator on a network that enforces finality.
///
/// A seat is not the rank the `/validator` route calls `seated`: that member keeps its old meaning
/// (the rank was within the seats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorFinality {
    /// Whether the validator holds a seat in the round of the tip.
    pub seated: bool,
    /// Its place among the seated validators at the round's start, or `None`.
    pub seated_rank: Option<u64>,
    /// Its place in the ranking of every registered validator at the round's start (the jailed
    /// and the resigned included), or `None` when it was not registered then.
    pub ranking_rank: Option<u64>,
    /// Registered, not jailed and not resigned.
    pub eligible: bool,
    /// The jail, `Some` exactly while the validator is jailed.
    pub jailed: Option<Jail>,
    /// The pending set change that names the validator, or `None`.
    pub pending_change: Option<PendingChange>,
}

#[derive(Serialize, Deserialize)]
struct ValidatorWire {
    block_identifier: BlockIdentifier,
    timestamp: u64,
    enforced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seated: Option<bool>,
    #[serde(default = "absent", skip_serializing_if = "Slot::is_absent")]
    seated_rank: Slot<u64>,
    #[serde(default = "absent", skip_serializing_if = "Slot::is_absent")]
    ranking_rank: Slot<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eligible: Option<bool>,
    #[serde(default = "absent", skip_serializing_if = "Slot::is_absent")]
    jailed: Slot<Jail>,
    #[serde(default = "absent", skip_serializing_if = "Slot::is_absent")]
    pending_change: Slot<PendingChange>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

/// `/finality/validator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ValidatorWire", into = "ValidatorWire")]
pub struct FinalityValidator {
    /// The tip the answer is of.
    pub block_identifier: BlockIdentifier,
    /// The tip's time in milliseconds since 1970.
    pub timestamp: u64,
    /// What the node says of the validator; `None` on a network that does not enforce finality.
    pub detail: Option<ValidatorFinality>,
    /// Members a later release adds.
    pub other: Map<String, Value>,
}

impl FinalityValidator {
    /// Whether the network enforces finality.
    pub const fn enforced(&self) -> bool {
        self.detail.is_some()
    }
}

impl TryFrom<ValidatorWire> for FinalityValidator {
    type Error = String;

    fn try_from(wire: ValidatorWire) -> Result<Self, String> {
        let members = (
            wire.seated,
            wire.seated_rank.present(),
            wire.ranking_rank.present(),
            wire.eligible,
            wire.jailed.present(),
            wire.pending_change.present(),
        );
        let detail = match (wire.enforced, members) {
            (false, (None, None, None, None, None, None)) => None,
            (
                true,
                (
                    Some(seated),
                    Some(seated_rank),
                    Some(ranking_rank),
                    Some(eligible),
                    Some(jailed),
                    Some(pending_change),
                ),
            ) => Some(ValidatorFinality {
                seated,
                seated_rank,
                ranking_rank,
                eligible,
                jailed,
                pending_change,
            }),
            (false, _) => {
                return Err(
                    "a network that does not enforce finality has no validator members".into(),
                );
            }
            (true, _) => {
                return Err("a network that enforces finality gives every validator member".into());
            }
        };
        Ok(FinalityValidator {
            block_identifier: wire.block_identifier,
            timestamp: wire.timestamp,
            detail,
            other: wire.other,
        })
    }
}

impl From<FinalityValidator> for ValidatorWire {
    fn from(answer: FinalityValidator) -> Self {
        let enforced = answer.detail.is_some();
        let mut wire = ValidatorWire {
            block_identifier: answer.block_identifier,
            timestamp: answer.timestamp,
            enforced,
            seated: None,
            seated_rank: Slot::Absent,
            ranking_rank: Slot::Absent,
            eligible: None,
            jailed: Slot::Absent,
            pending_change: Slot::Absent,
            other: answer.other,
        };
        if let Some(detail) = answer.detail {
            wire.seated = Some(detail.seated);
            wire.seated_rank = Slot::of(detail.seated_rank);
            wire.ranking_rank = Slot::of(detail.ranking_rank);
            wire.eligible = Some(detail.eligible);
            wire.jailed = Slot::of(detail.jailed);
            wire.pending_change = Slot::of(detail.pending_change);
        }
        wire
    }
}

/// One validator in the election check's ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionEntry {
    /// The validator's address.
    pub address: String,
    /// Whether it is eligible.
    pub eligible: bool,
    /// Whether it was seated in the round, as held before the check.
    pub seated: bool,
}

/// The set change the block that opened the round recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionChange {
    /// The height of the block that recorded the change.
    pub election_height: u64,
    /// The address of the validator that leaves.
    pub leaving: String,
    /// The address of the validator that enters.
    pub entering: String,
}

/// One page of the check's ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElectionRanking {
    /// The validators of the page, in the order of the check's ranking.
    pub entries: Vec<ElectionEntry>,
    /// The number of validators in the ranking, exact.
    pub total_count: u64,
    /// Where the next page starts, present only when entries remain.
    pub next_offset: Option<u64>,
}

/// What `/finality/election` says on a network that enforces finality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElectionFinality {
    /// The tip's round.
    pub round: u64,
    /// The set's sequence number after the round start.
    pub sequence: u64,
    /// One page of the ranking, `Some` exactly when the block that opened the round ran a check.
    pub ranking: Option<ElectionRanking>,
    /// The change that block recorded, or `None`.
    pub change: Option<ElectionChange>,
}

impl ElectionFinality {
    /// Whether the block that opened the round ran an election check.
    pub const fn checked(&self) -> bool {
        self.ranking.is_some()
    }
}

#[derive(Serialize, Deserialize)]
struct ElectionWire {
    block_identifier: BlockIdentifier,
    timestamp: u64,
    enforced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ranking: Option<Vec<ElectionEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    total_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_offset: Option<u64>,
    #[serde(default = "absent", skip_serializing_if = "Slot::is_absent")]
    change: Slot<ElectionChange>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

/// `/finality/election`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ElectionWire", into = "ElectionWire")]
pub struct FinalityElection {
    /// The tip the answer is of.
    pub block_identifier: BlockIdentifier,
    /// The tip's time in milliseconds since 1970.
    pub timestamp: u64,
    /// What the node says of the election check; `None` on a network that does not enforce
    /// finality.
    pub detail: Option<ElectionFinality>,
    /// Members a later release adds.
    pub other: Map<String, Value>,
}

impl FinalityElection {
    /// Whether the network enforces finality.
    pub const fn enforced(&self) -> bool {
        self.detail.is_some()
    }
}

impl TryFrom<ElectionWire> for FinalityElection {
    type Error = String;

    fn try_from(wire: ElectionWire) -> Result<Self, String> {
        let none_of_it = wire.round.is_none()
            && wire.checked.is_none()
            && wire.sequence.is_none()
            && wire.ranking.is_none()
            && wire.total_count.is_none()
            && wire.next_offset.is_none()
            && wire.change.is_absent();
        let detail = if !wire.enforced {
            if !none_of_it {
                return Err(
                    "a network that does not enforce finality has no election members".into(),
                );
            }
            None
        } else {
            let (Some(round), Some(checked), Some(sequence), Some(change)) = (
                wire.round,
                wire.checked,
                wire.sequence,
                wire.change.present(),
            ) else {
                return Err("a network that enforces finality gives the round, the check, the sequence and the change".into());
            };
            let ranking = match (checked, wire.ranking, wire.total_count) {
                (true, Some(entries), Some(total_count)) => Some(ElectionRanking {
                    entries,
                    total_count,
                    next_offset: wire.next_offset,
                }),
                (false, None, None) if wire.next_offset.is_none() => None,
                (true, ..) => {
                    return Err("a checked round gives its ranking and the count".into());
                }
                (false, ..) => {
                    return Err("a round without a check has no ranking, count or next page".into());
                }
            };
            Some(ElectionFinality {
                round,
                sequence,
                ranking,
                change,
            })
        };
        Ok(FinalityElection {
            block_identifier: wire.block_identifier,
            timestamp: wire.timestamp,
            detail,
            other: wire.other,
        })
    }
}

impl From<FinalityElection> for ElectionWire {
    fn from(answer: FinalityElection) -> Self {
        let mut wire = ElectionWire {
            block_identifier: answer.block_identifier,
            timestamp: answer.timestamp,
            enforced: answer.detail.is_some(),
            round: None,
            checked: None,
            sequence: None,
            ranking: None,
            total_count: None,
            next_offset: None,
            change: Slot::Absent,
            other: answer.other,
        };
        if let Some(detail) = answer.detail {
            wire.round = Some(detail.round);
            wire.checked = Some(detail.ranking.is_some());
            wire.sequence = Some(detail.sequence);
            wire.change = Slot::of(detail.change);
            if let Some(ranking) = detail.ranking {
                wire.ranking = Some(ranking.entries);
                wire.total_count = Some(ranking.total_count);
                wire.next_offset = ranking.next_offset;
            }
        }
        wire
    }
}

/// The eight values of the finality rules in force at the tip of a network that enforces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityValues {
    /// `T`: the votes that make a height final.
    pub threshold: u64,
    /// `W`: a header implies no vote below its height less this.
    pub implied_vote_reach: u64,
    /// The seats one gated set change replaces.
    pub seats_per_change: u64,
    /// `finality.electionCheckRounds`.
    pub election_check_rounds: u64,
    /// `finality.stallAlertRounds`.
    pub stall_alert_rounds: u64,
    /// `finality.stallPauseRounds`.
    pub stall_pause_rounds: u64,
    /// `finality.jailElectionChecks`.
    pub jail_election_checks: u64,
    /// `finality.withheldRounds`.
    pub withheld_rounds: u64,
}

#[derive(Serialize, Deserialize)]
struct ConfigurationWire {
    block_identifier: BlockIdentifier,
    timestamp: u64,
    rules_from: bool,
    #[serde(deserialize_with = "nullable")]
    rules_from_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    threshold: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    implied_vote_reach: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seats_per_change: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    election_check_rounds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stall_alert_rounds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stall_pause_rounds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jail_election_checks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    withheld_rounds: Option<u64>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

/// `/finality/configuration`: whether the network's milestone values enforce finality and, if
/// they do, the values in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigurationWire", into = "ConfigurationWire")]
pub struct FinalityConfiguration {
    /// The tip the answer is of.
    pub block_identifier: BlockIdentifier,
    /// The tip's time in milliseconds since 1970.
    pub timestamp: u64,
    /// Whether the milestone values set `finality.rulesFrom` to `true`.
    pub rules_from: bool,
    /// The height of the entry that sets the key, or `None` (`null`) when none does.
    pub rules_from_height: Option<u64>,
    /// The values in force; `Some` exactly when the network enforces finality.
    pub values: Option<FinalityValues>,
    /// Members a later release adds.
    pub other: Map<String, Value>,
}

impl FinalityConfiguration {
    /// Whether the network enforces finality (`rules_from`). This is the fact the finality
    /// capability is read from.
    pub const fn enforced(&self) -> bool {
        self.rules_from
    }
}

impl TryFrom<ConfigurationWire> for FinalityConfiguration {
    type Error = String;

    fn try_from(wire: ConfigurationWire) -> Result<Self, String> {
        let all = (
            wire.threshold,
            wire.implied_vote_reach,
            wire.seats_per_change,
            wire.election_check_rounds,
            wire.stall_alert_rounds,
            wire.stall_pause_rounds,
            wire.jail_election_checks,
            wire.withheld_rounds,
        );
        let values = match (wire.rules_from, all) {
            (false, (None, None, None, None, None, None, None, None)) => None,
            (
                true,
                (
                    Some(threshold),
                    Some(implied_vote_reach),
                    Some(seats_per_change),
                    Some(election_check_rounds),
                    Some(stall_alert_rounds),
                    Some(stall_pause_rounds),
                    Some(jail_election_checks),
                    Some(withheld_rounds),
                ),
            ) => Some(FinalityValues {
                threshold,
                implied_vote_reach,
                seats_per_change,
                election_check_rounds,
                stall_alert_rounds,
                stall_pause_rounds,
                jail_election_checks,
                withheld_rounds,
            }),
            (false, _) => {
                return Err("a network that does not enforce finality has no rule values".into());
            }
            (true, _) => {
                return Err("a network that enforces finality gives the eight rule values".into());
            }
        };
        Ok(FinalityConfiguration {
            block_identifier: wire.block_identifier,
            timestamp: wire.timestamp,
            rules_from: wire.rules_from,
            rules_from_height: wire.rules_from_height,
            values,
            other: wire.other,
        })
    }
}

impl From<FinalityConfiguration> for ConfigurationWire {
    fn from(answer: FinalityConfiguration) -> Self {
        let v = answer.values;
        ConfigurationWire {
            block_identifier: answer.block_identifier,
            timestamp: answer.timestamp,
            rules_from: answer.rules_from,
            rules_from_height: answer.rules_from_height,
            threshold: v.map(|v| v.threshold),
            implied_vote_reach: v.map(|v| v.implied_vote_reach),
            seats_per_change: v.map(|v| v.seats_per_change),
            election_check_rounds: v.map(|v| v.election_check_rounds),
            stall_alert_rounds: v.map(|v| v.stall_alert_rounds),
            stall_pause_rounds: v.map(|v| v.stall_pause_rounds),
            jail_election_checks: v.map(|v| v.jail_election_checks),
            withheld_rounds: v.map(|v| v.withheld_rounds),
            other: answer.other,
        }
    }
}
