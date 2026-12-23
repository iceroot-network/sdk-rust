//! The vote library's snapshot from the pages of the indexer's snapshot route, read from the
//! recorded answers of the indexer client's fixtures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{
    ChainPin, Configuration, Hash32, Indexer, IndexerUnchecked, Paging, SnapshotAnswer,
};
use iceroot_sdk_id::vote::{SnapshotProblem, vote_snapshot};
use iceroot_vote::{
    RelaySnapshot, RelayValidator, Resignation, SnapshotSource, ValidatorStatus, VoteSnapshot,
    Voter,
};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const EXAMPLEVAL: &str = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5";

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../iceroot-sdk-api/tests/fixtures/v2")
        .join(name);
    fs::read(path).unwrap()
}

fn indexer() -> Indexer {
    let pin = ChainPin::new(
        Some(27668),
        Some(*Hash32::from_hex(GENESIS).unwrap().as_bytes()),
    )
    .unwrap();
    let unchecked = IndexerUnchecked::new(pin, "iceroot-devnet").unwrap();
    let configuration: Configuration = unchecked
        .configuration()
        .decode(&Response::new(
            200,
            fixture("network-configuration.answer.json"),
        ))
        .unwrap();
    let status = unchecked
        .status()
        .decode(&Response::new(200, fixture("indexer-status.answer.json")))
        .unwrap();
    unchecked.accept(&status, &configuration).unwrap()
}

fn page(name: &str) -> SnapshotAnswer {
    // The recorded first page of two was read with a limit of one.
    let paging = if name.contains(".page.") {
        Paging::new(0, 1).unwrap()
    } else {
        Paging::first()
    };
    indexer()
        .validator_snapshot(None, paging)
        .decode(&Response::new(200, fixture(name)))
        .unwrap()
}

#[test]
fn the_specifications_snapshot_becomes_a_vote_snapshot() {
    let answer = page("indexer-validator-snapshot.answer.json");
    let snapshot = vote_snapshot(&[answer]).unwrap();
    assert_eq!(snapshot.source, SnapshotSource::Indexer);
    assert_eq!(snapshot.height, 238_126);
    assert_eq!((snapshot.seats, snapshot.block_time_seconds), (1, 8));
    assert_eq!(snapshot.records.len(), 1);
    let record = snapshot.record("exampleval").unwrap();
    assert_eq!(record.address, EXAMPLEVAL);
    assert_eq!(record.status, ValidatorStatus::Active);
    assert_eq!(record.seated_days_in_window, Some(22));
    assert_eq!(record.voters, 3);
    assert_eq!(record.production.unwrap().assigned, 6003);
    let declared = record.declarations.as_ref().unwrap();
    assert_eq!(declared.operator.as_deref(), Some("Example Operator"));
    assert_eq!(declared.hosting.as_deref(), Some("Example Hosting"));
    assert!(declared.complete);
    assert_eq!(record.payouts.unwrap().per_unit_weight, 169_700);
    assert_eq!(record.self_funded_weight_bp, Some(0));
}

#[test]
fn a_resigned_validator_is_kept_with_its_account_hand_written_from_the_spec() {
    let snapshot = vote_snapshot(&[page("indexer-validator-snapshot.two.answer.json")]).unwrap();
    assert_eq!(snapshot.records.len(), 2);
    let gone = snapshot.record("zzval").unwrap();
    assert_eq!(gone.status, ValidatorStatus::ResignedPermanent);
    assert_eq!(gone.rank, None);
    assert_eq!(snapshot.voter(EXAMPLEVAL), Voter::Validator);
    assert_eq!(snapshot.voter(&gone.address), Voter::Ordinary);
}

#[test]
fn the_pages_of_one_read_join_and_a_missing_page_is_named_hand_written_from_the_spec() {
    let both = page("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first.validators.truncate(1);
    first.next_offset = Some(1);
    let mut second = both.clone();
    second.validators.remove(0);
    let joined = vote_snapshot(&[first.clone(), second]).unwrap();
    assert_eq!(joined, vote_snapshot(&[both]).unwrap());
    // The recorded first page of two alone says two validators and holds one.
    let recorded_first = page("indexer-validator-snapshot.page.answer.json");
    assert_eq!(
        vote_snapshot(&[recorded_first]),
        Err(SnapshotProblem::Incomplete { held: 1, total: 2 })
    );
    assert_eq!(vote_snapshot(&[]), Err(SnapshotProblem::NoPages));
}

#[test]
fn pages_that_are_not_the_successive_pages_of_one_read_are_named_hand_written_from_the_spec() {
    let both = page("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first.validators.truncate(1);
    first.next_offset = Some(1);
    let mut second = both.clone();
    second.validators.remove(0);
    // The same page twice, and the pages the wrong way round.
    assert_eq!(
        vote_snapshot(&[first.clone(), first.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    assert_eq!(
        vote_snapshot(&[second.clone(), first.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    // A validator out of its place in a page.
    let mut swapped = both.clone();
    swapped.validators.reverse();
    assert_eq!(
        vote_snapshot(&[swapped]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    // A first page whose content is right but whose `next_offset` points elsewhere than where
    // it ends (a plain-number edit of the offset).
    let mut misdirected = first.clone();
    misdirected.next_offset = Some(5);
    assert_eq!(
        vote_snapshot(&[misdirected, second.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    assert!(vote_snapshot(&[first, second]).is_ok());
}

#[test]
fn pages_of_two_blocks_are_not_joined_plain_number_edit_of_the_height_hand_written_from_the_spec() {
    let both = page("indexer-validator-snapshot.two.answer.json");
    let mut first = both.clone();
    first.validators.truncate(1);
    let mut second = both.clone();
    second.validators.remove(0);
    second.block_identifier.index += 1;
    assert_eq!(
        vote_snapshot(&[first, second]),
        Err(SnapshotProblem::MixedPages)
    );
}

#[test]
fn the_indexers_snapshot_and_a_relay_list_of_the_same_validators_agree_on_what_both_know_hand_written_from_the_spec()
 {
    let answer = page("indexer-validator-snapshot.two.answer.json");
    let from_indexer = vote_snapshot(std::slice::from_ref(&answer)).unwrap();
    // The relay lists the same validators with the same names, accounts, ranks, weights and
    // voters; its counters are the lifetime ones, which here are the window's.
    let relay = RelaySnapshot {
        height: answer.block_identifier.index,
        seats: answer.seats,
        block_time_seconds: answer.block_time_seconds,
        validators: answer
            .validators
            .iter()
            .map(|v| RelayValidator {
                name: v.name.clone(),
                address: v.address.clone(),
                rank: v.rank,
                seated: v.seated,
                resignation: match v.status {
                    iceroot_sdk_api::v2::ValidatorStatus::Active => None,
                    iceroot_sdk_api::v2::ValidatorStatus::ResignedTemporary => {
                        Some(Resignation::Temporary)
                    }
                    iceroot_sdk_api::v2::ValidatorStatus::ResignedPermanent => {
                        Some(Resignation::Permanent)
                    }
                },
                vote_weight: v.vote_weight,
                voters: u32::try_from(v.voters).unwrap(),
                produced_blocks: v.production.forged,
                missed_blocks: Some(v.production.assigned - v.production.forged),
                registered_height: Some(v.registration_height),
                first_forged_height: None,
                vote_offline: None,
            })
            .collect(),
    };
    let from_relay = VoteSnapshot::from_relay(relay);
    assert_eq!(from_indexer.records.len(), from_relay.records.len());
    for (indexed, relayed) in from_indexer.records.iter().zip(&from_relay.records) {
        assert_eq!(indexed.name, relayed.name);
        assert_eq!(indexed.address, relayed.address);
        assert_eq!(indexed.rank, relayed.rank);
        assert_eq!(indexed.status, relayed.status);
        assert_eq!(indexed.seated, relayed.seated);
        assert_eq!(indexed.vote_weight, relayed.vote_weight);
        assert_eq!(indexed.voters, relayed.voters);
        assert_eq!(indexed.registered_height, relayed.registered_height);
        // A relay keeps no record for a validator with no assigned slot; the indexer states
        // zero of zero, and the library treats the two alike.
        assert_eq!(
            indexed
                .production
                .filter(|production| production.assigned > 0),
            relayed.production
        );
    }
    assert_eq!(from_indexer.height, from_relay.height);
    assert_eq!(from_indexer.seats, from_relay.seats);
    assert_eq!(
        from_indexer.block_time_seconds,
        from_relay.block_time_seconds
    );
    // The windowed facts only the indexer has.
    assert!(from_indexer.records[0].declarations.is_some());
    assert!(from_relay.records[0].declarations.is_none());
    for address in [EXAMPLEVAL, from_indexer.records[1].address.as_str()] {
        assert_eq!(from_indexer.voter(address), from_relay.voter(address));
    }
}

#[test]
fn checked_snapshot_keeps_the_roster_separate_from_rank_and_eligibility() {
    use iceroot_vote::{Mode, Reason, Shortfall, evaluate};

    for (rank, status) in [
        (Some(2), "active"),
        (None, "active"),
        (None, "resigned_temporary"),
    ] {
        let mut wire: serde_json::Value =
            serde_json::from_slice(&fixture("indexer-validator-snapshot.two.answer.json")).unwrap();
        let rows = &mut wire["validators"];
        rows[0]["seated"] = false.into();
        rows[1]["seated"] = true.into();
        rows[1]["rank"] = rank.into();
        rows[1]["status"] = status.into();
        let api = indexer();
        let checked = api.validator_snapshot(None, Paging::first());
        let answer = checked
            .decode(&Response::new(200, wire.to_string()))
            .unwrap();
        let snapshot = vote_snapshot(&[answer]).unwrap();
        let judged = evaluate(&snapshot, Mode::MaximumRewards).unwrap();
        let waiter = &judged[0];
        let incumbent = &judged[1];
        assert!(waiter.shortfalls.contains(&Shortfall::NotSeated));
        assert!(!incumbent.shortfalls.contains(&Shortfall::NotSeated));
        assert!(matches!(
            waiter.reasons[0],
            Reason::Status {
                rank: Some(1),
                seated: false,
                ..
            }
        ));
        assert!(
            matches!(incumbent.reasons[0], Reason::Status { rank: actual, seated: true, .. } if actual == rank)
        );
        if status != "active" {
            assert!(!incumbent.eligible);
            assert!(
                incumbent
                    .shortfalls
                    .iter()
                    .any(|s| matches!(s, Shortfall::Resigned { .. }))
            );
        }

        for (key, bad) in [
            ("rank", 0.into()),
            ("address", "invalid".into()),
            ("seated_seconds", u64::MAX.into()),
        ] {
            let mut invalid = wire.clone();
            invalid["validators"][1][key] = bad;
            assert!(
                api.validator_snapshot(None, Paging::first())
                    .decode(&Response::new(200, invalid.to_string()))
                    .is_err()
            );
        }
    }
}

#[test]
fn legacy_cutoff_flags_are_replaced_only_with_a_complete_matching_roster() {
    use iceroot_sdk_api::v2::RoundAnswer;
    use iceroot_sdk_id::vote::vote_snapshot_with_roster;
    use iceroot_vote::{Mode, Shortfall, evaluate};

    let mut both = page("indexer-validator-snapshot.two.answer.json");
    let mut roster: RoundAnswer =
        serde_json::from_slice(&fixture("round-validators.answer.json")).unwrap();
    let incumbent = &mut both.validators[1];
    incumbent.status = iceroot_sdk_api::v2::ValidatorStatus::Active;
    incumbent.rank = Some(2);
    roster.block_identifier = both.block_identifier;
    roster.timestamp = both.timestamp;
    roster.validators[0].address.clone_from(&incumbent.address);
    roster.validators[0].name.clone_from(&incumbent.name);
    let snapshot = vote_snapshot_with_roster(vec![both.clone()], &roster).unwrap();
    let judged = evaluate(&snapshot, Mode::MaximumRewards).unwrap();
    assert!(judged[0].shortfalls.contains(&Shortfall::NotSeated));
    assert!(!judged[1].shortfalls.contains(&Shortfall::NotSeated));
    assert_eq!(snapshot.records[1].rank, Some(2));

    let mut conflicting = roster.clone();
    conflicting.block_identifier.hash = Hash32::from_hex(&"ee".repeat(32)).unwrap();
    assert_eq!(
        vote_snapshot_with_roster(vec![both.clone()], &conflicting),
        Err(SnapshotProblem::MixedPages)
    );
    let mut missing = roster.clone();
    missing.validators.clear();
    assert_eq!(
        vote_snapshot_with_roster(vec![both.clone()], &missing),
        Err(SnapshotProblem::Roster)
    );
    let mut duplicate = roster.clone();
    duplicate.validators.push(roster.validators[0].clone());
    assert_eq!(
        vote_snapshot_with_roster(vec![both.clone()], &duplicate),
        Err(SnapshotProblem::Roster)
    );
    let mut unknown = roster.clone();
    unknown.validators[0].name = "unknown".into();
    assert_eq!(
        vote_snapshot_with_roster(vec![both.clone()], &unknown),
        Err(SnapshotProblem::Roster)
    );
    both.validators[0].seated = false;
    assert_eq!(vote_snapshot(&[both]), Err(SnapshotProblem::Roster));
}

#[test]
fn round_ending_roster_at_next_height_is_accepted_only_with_zero_blocks_produced() {
    use iceroot_sdk_api::v2::RoundAnswer;
    use iceroot_sdk_id::vote::vote_snapshot_with_roster;

    let mut both = page("indexer-validator-snapshot.two.answer.json");
    let mut roster: RoundAnswer =
        serde_json::from_slice(&fixture("round-validators.answer.json")).unwrap();
    let incumbent = &mut both.validators[1];
    incumbent.status = iceroot_sdk_api::v2::ValidatorStatus::Active;
    incumbent.rank = Some(2);
    roster.block_identifier = both.block_identifier;
    roster.timestamp = both.timestamp;
    roster.first_height = both.block_identifier.index + 1;
    roster.validators[0].address.clone_from(&incumbent.address);
    roster.validators[0].name.clone_from(&incumbent.name);
    roster.validators[0].blocks_produced = 0;

    let snapshot = vote_snapshot_with_roster(vec![both.clone()], &roster).unwrap();
    assert!(!snapshot.record("exampleval").unwrap().seated);
    assert!(snapshot.record("zzval").unwrap().seated);

    // Non-zero blocks_produced contradicts a round that has not yet opened at tip + 1.
    let mut produced = roster.clone();
    produced.validators[0].blocks_produced = 1;
    assert_eq!(
        vote_snapshot_with_roster(vec![both.clone()], &produced),
        Err(SnapshotProblem::MixedPages)
    );

    // A roster starting past tip + 1 is never valid at this tip.
    let mut too_far = roster;
    too_far.first_height = both.block_identifier.index + 2;
    assert_eq!(
        vote_snapshot_with_roster(vec![both], &too_far),
        Err(SnapshotProblem::MixedPages)
    );
}

#[test]
fn live_vote_snapshot_overlays_relay_offline_flags_under_the_same_rules() {
    use iceroot_sdk_api::v2::{RoundAnswer, ValidatorPage};
    use iceroot_sdk_id::vote::{vote_snapshot_with_relay, vote_snapshot_with_roster};
    use iceroot_vote::{Mode, Shortfall, evaluate};

    let mut both = page("indexer-validator-snapshot.two.answer.json");
    let mut roster: RoundAnswer =
        serde_json::from_slice(&fixture("round-validators.answer.json")).unwrap();
    let incumbent = &mut both.validators[1];
    incumbent.status = iceroot_sdk_api::v2::ValidatorStatus::Active;
    incumbent.rank = Some(2);
    roster.block_identifier = both.block_identifier;
    roster.timestamp = both.timestamp;
    roster.validators[0].address.clone_from(&incumbent.address);
    roster.validators[0].name.clone_from(&incumbent.name);

    let mut whole: ValidatorPage =
        serde_json::from_slice(&fixture("validator-list.answer.json")).unwrap();
    whole.block_identifier = both.block_identifier;
    whole.timestamp = both.timestamp;
    let template = whole.validators[0].clone();
    whole.validators = both
        .validators
        .iter()
        .map(|validator| {
            let mut live = template.clone();
            live.name.clone_from(&validator.name);
            live.address.clone_from(&validator.address);
            live
        })
        .collect();
    whole.total_count = 2;
    whole.next_offset = None;

    let build =
        |listed: &[ValidatorPage]| vote_snapshot_with_relay(vec![both.clone()], &roster, listed);
    let states = |listed: &[ValidatorPage]| -> Vec<Option<bool>> {
        build(listed)
            .unwrap()
            .records
            .iter()
            .map(|record| record.vote_offline)
            .collect()
    };

    // Single page carrying live `vote_offline` flags; `evaluate` excludes the offline validator.
    whole.validators[0].vote_offline = Some(true);
    whole.validators[1].vote_offline = Some(false);
    let snapshot = build(&[whole.clone()]).unwrap();
    assert_eq!(
        snapshot
            .records
            .iter()
            .map(|record| record.vote_offline)
            .collect::<Vec<_>>(),
        [Some(true), Some(false)]
    );
    let judged = evaluate(&snapshot, Mode::Diversity).unwrap();
    assert!(!judged[0].eligible);
    assert!(judged[0].shortfalls.contains(&Shortfall::Offline));
    assert!(judged[1].eligible);

    // The relay orders by rank, not by name: reverse order gives the same snapshot.
    let mut reversed = whole.clone();
    reversed.validators.reverse();
    assert_eq!(states(&[reversed]), [Some(true), Some(false)]);

    // An older relay omitting `vote_offline` leaves `None` (unknown) and matches the roster-only
    // snapshot exactly.
    let mut silent = whole.clone();
    for validator in &mut silent.validators {
        validator.vote_offline = None;
    }
    assert_eq!(
        build(&[silent]),
        vote_snapshot_with_roster(vec![both.clone()], &roster)
    );

    // Multi-page relay list (two pages).
    let mut first = whole.clone();
    let mut second = whole.clone();
    first.validators.truncate(1);
    first.next_offset = Some(1);
    second.validators.remove(0);
    assert_eq!(
        states(&[first.clone(), second.clone()]),
        [Some(true), Some(false)]
    );

    // Missing, incomplete, out-of-order, repeated, wrong-block, wrong-time, wrong-total,
    // empty-middle, extra, or mismatched-name pages are refused.
    assert_eq!(build(&[]), Err(SnapshotProblem::NoPages));
    assert_eq!(
        build(&[first.clone()]),
        Err(SnapshotProblem::Incomplete { held: 1, total: 2 })
    );
    assert_eq!(
        build(&[second.clone()]),
        Err(SnapshotProblem::Incomplete { held: 1, total: 2 })
    );
    assert_eq!(
        build(&[second.clone(), first.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );
    assert_eq!(
        build(&[first.clone(), first.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );

    let mut trailing_offset = whole.clone();
    trailing_offset.next_offset = Some(2);
    assert_eq!(
        build(&[trailing_offset]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );

    let mut empty_middle = first.clone();
    empty_middle.validators.clear();
    empty_middle.next_offset = Some(1);
    assert_eq!(
        build(&[first.clone(), empty_middle, second.clone()]),
        Err(SnapshotProblem::PagesOutOfOrder)
    );

    let mut later_block = second.clone();
    later_block.block_identifier.index += 1;
    assert_eq!(
        build(&[first.clone(), later_block]),
        Err(SnapshotProblem::MixedPages)
    );

    let mut later_time = second.clone();
    later_time.timestamp += 1;
    assert_eq!(
        build(&[first.clone(), later_time]),
        Err(SnapshotProblem::MixedPages)
    );

    let mut different_total = second;
    different_total.total_count = 3;
    assert_eq!(
        build(&[first, different_total]),
        Err(SnapshotProblem::MixedPages)
    );

    let mut duplicate = whole.clone();
    duplicate.validators[1] = duplicate.validators[0].clone();
    assert_eq!(build(&[duplicate]), Err(SnapshotProblem::Roster));

    let mut wrong_name = whole.clone();
    wrong_name.validators[1].name = "unknown".into();
    assert_eq!(build(&[wrong_name]), Err(SnapshotProblem::Roster));

    let mut extra = whole;
    let mut outsider = extra.validators[0].clone();
    outsider.name = "outsider".into();
    outsider.address = "tice1a6tx5cs3yja4fnf2tya27kkkrn65f0yy6a3gjq9rxve2y2uvyzzs4j38de".into();
    extra.validators.push(outsider);
    extra.total_count = 3;
    assert_eq!(build(&[extra]), Err(SnapshotProblem::Roster));
}

#[test]
fn vote_snapshot_with_penalties_counts_known_records_and_keeps_unknown_unknown() {
    use iceroot_sdk_api::v2::{PenaltiesAnswer, ValidatorId};
    use iceroot_sdk_id::vote::{
        ValidatorPenalties, VoteSnapshotOverlays, vote_snapshot_with_overlays,
        vote_snapshot_with_penalties,
    };
    use iceroot_vote::{
        Mode, Penalties, PickSource, Reason, SelectRequest, Shortfall, VoteRules, check, evaluate,
        select,
    };

    let penalty_page = |name: &str| -> PenaltiesAnswer {
        let paging = if name.contains(".page.") {
            Paging::new(0, 1).unwrap()
        } else {
            Paging::first()
        };
        indexer()
            .validator_penalties(&ValidatorId::Name("exampleval".to_owned()), None, paging)
            .unwrap()
            .decode(&Response::new(200, fixture(name)))
            .unwrap()
    };

    let both = page("indexer-validator-snapshot.two.answer.json");
    let one = page("indexer-validator-snapshot.answer.json");

    // Passing None matches vote_snapshot and leaves every validator unknown.
    let without = vote_snapshot_with_penalties(std::slice::from_ref(&one), None).unwrap();
    assert_eq!(without, vote_snapshot(std::slice::from_ref(&one)).unwrap());
    assert_eq!(without.record("exampleval").unwrap().penalties, None);
    let eval_unknown = evaluate(&without, Mode::Diversity).unwrap();
    assert!(eval_unknown[0].eligible);
    assert!(eval_unknown[0].reasons.contains(&Reason::NoPenaltyRecord));

    // Known-empty penalty page for exampleval (by uppercase address) sets Some(default()),
    // while omitted zzval stays None (unknown).
    let empty = penalty_page("indexer-validator-penalties.empty.answer.json");
    let known_clean = vote_snapshot_with_penalties(
        std::slice::from_ref(&both),
        Some(&[ValidatorPenalties {
            validator: ValidatorId::Address(EXAMPLEVAL.to_ascii_uppercase()),
            pages: vec![empty.clone()],
        }]),
    )
    .unwrap();
    assert_eq!(
        known_clean.record("exampleval").unwrap().penalties,
        Some(Penalties::default())
    );
    assert_eq!(known_clean.record("zzval").unwrap().penalties, None);
    let clean_div = evaluate(&known_clean, Mode::Diversity).unwrap();
    assert!(clean_div[0].reasons.contains(&Reason::NoPenaltiesInWindow));
    assert!(!clean_div[0].reasons.contains(&Reason::NoPenaltyRecord));
    let clean_new = evaluate(&known_clean, Mode::SupportNewcomers).unwrap();
    assert!(clean_new[0].reasons.contains(&Reason::NoPenaltiesEver));
    assert!(!clean_new[0].reasons.contains(&Reason::NoPenaltyRecord));

    // Multi-page penalty assembly: page 1 of 2 + page 2 of 2 matches the whole two-entry answer.
    let two = penalty_page("indexer-validator-penalties.two.answer.json");
    let page_one = penalty_page("indexer-validator-penalties.page.answer.json");
    let mut page_two = two.clone();
    page_two.penalties.remove(0);
    let from_joined = vote_snapshot_with_penalties(
        std::slice::from_ref(&one),
        Some(&[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![page_one, page_two],
        }]),
    )
    .unwrap();
    let from_whole = vote_snapshot_with_penalties(
        std::slice::from_ref(&one),
        Some(&[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![two],
        }]),
    )
    .unwrap();
    assert_eq!(from_joined, from_whole);

    // Recorded penalty inside the 30-day window excludes the validator in every mode.
    let jailed_answer = penalty_page("indexer-validator-penalties.answer.json");
    let jailed = vote_snapshot_with_penalties(
        std::slice::from_ref(&one),
        Some(&[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![jailed_answer.clone()],
        }]),
    )
    .unwrap();
    assert_eq!(
        jailed.record("exampleval").unwrap().penalties,
        Some(Penalties {
            jailed_in_window: true,
            equivocation_in_window: true,
            ever: true,
        })
    );
    for mode in [
        Mode::Diversity,
        Mode::Reliability,
        Mode::MaximumRewards,
        Mode::SupportNewcomers,
    ] {
        let eval = evaluate(&jailed, mode).unwrap();
        assert!(!eval[0].eligible, "{mode:?} must exclude jailed validator");
        assert!(
            eval[0].shortfalls.contains(&Shortfall::PenalizedInWindow {
                jailed: true,
                equivocation: true,
            }),
            "{mode:?}: {:?}",
            eval[0].shortfalls
        );
    }

    // A penalty recorded more than 30 days before the snapshot (with jail ended before the
    // window) counts only as "ever": eligible in Diversity/Reliability/MaximumRewards, excluded
    // in SupportNewcomers.
    let day_ms = 86_400_000_u64;
    let mut old_snapshot = one.clone();
    old_snapshot.timestamp = jailed_answer.penalties[0].timestamp + 40 * day_ms;
    let mut old_penalties = jailed_answer.clone();
    old_penalties.timestamp = old_snapshot.timestamp;
    let old_only = vote_snapshot_with_penalties(
        std::slice::from_ref(&old_snapshot),
        Some(&[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![old_penalties],
        }]),
    )
    .unwrap();
    assert_eq!(
        old_only.record("exampleval").unwrap().penalties,
        Some(Penalties {
            jailed_in_window: false,
            equivocation_in_window: false,
            ever: true,
        })
    );
    for mode in [Mode::Diversity, Mode::Reliability, Mode::MaximumRewards] {
        let eval = evaluate(&old_only, mode).unwrap();
        assert!(eval[0].eligible, "{mode:?} allows before-window penalty");
        assert!(eval[0].reasons.contains(&Reason::NoPenaltiesInWindow));
    }
    let eval_newcomers = evaluate(&old_only, Mode::SupportNewcomers).unwrap();
    assert!(!eval_newcomers[0].eligible);
    assert!(
        eval_newcomers[0]
            .shortfalls
            .contains(&Shortfall::PenalizedEver)
    );

    // Full check() round-trip on a 25-validator snapshot: a previously picked validator that gets
    // jailed is excluded from new selections and reported by check().
    let mut big = one;
    big.seats = 25;
    let template = big.validators[0].clone();
    big.validators = (0..25u8)
        .map(|i| {
            let mut v = template.clone();
            v.name = format!("val{}", char::from(b'a' + i));
            v.address = format!("tice1addr{:02}", i + 1);
            v.rank = Some(u32::from(i) + 1);
            v.seated = true;
            v
        })
        .collect();
    big.total_count = 25;
    let before = vote_snapshot_with_penalties(std::slice::from_ref(&big), None).unwrap();
    let mut prior = select(
        &before,
        &SelectRequest {
            rules: VoteRules::ICEROOT,
            ..SelectRequest::new(Mode::Diversity, "tice1holder")
        },
    )
    .unwrap();
    let victim = prior.entries[0].validator.clone();
    prior.entries[0].source = PickSource::Mode;
    let after = vote_snapshot_with_overlays(
        std::slice::from_ref(&big),
        VoteSnapshotOverlays {
            roster: None,
            listed: None,
            penalties: Some(&[ValidatorPenalties {
                validator: ValidatorId::Name(victim.clone()),
                pages: vec![jailed_answer],
            }]),
        },
    )
    .unwrap();
    let findings = check(&prior, &after).unwrap();
    let failing: Vec<_> = findings
        .iter()
        .filter(|f| !f.shortfalls.is_empty())
        .collect();
    assert_eq!(failing.len(), 1);
    assert_eq!(failing[0].validator, victim);
    assert!(
        failing[0]
            .shortfalls
            .contains(&Shortfall::PenalizedInWindow {
                jailed: true,
                equivocation: true,
            })
    );
}

#[test]
fn vote_snapshot_with_overlays_combines_roster_relay_and_penalties_and_refuses_bad_penalties() {
    use iceroot_sdk_api::v2::{PenaltiesAnswer, RoundAnswer, ValidatorId, ValidatorPage};
    use iceroot_sdk_id::vote::{
        ValidatorPenalties, VoteSnapshotOverlays, vote_snapshot_with_overlays,
        vote_snapshot_with_penalties,
    };
    use iceroot_vote::Penalties;

    let mut both = page("indexer-validator-snapshot.two.answer.json");
    let incumbent = &mut both.validators[1];
    incumbent.status = iceroot_sdk_api::v2::ValidatorStatus::Active;
    incumbent.rank = Some(2);

    let mut roster: RoundAnswer =
        serde_json::from_slice(&fixture("round-validators.answer.json")).unwrap();
    roster.block_identifier = both.block_identifier;
    roster.timestamp = both.timestamp;
    roster.first_height = both.block_identifier.index + 1;
    roster.validators[0].address.clone_from(&incumbent.address);
    roster.validators[0].name.clone_from(&incumbent.name);
    roster.validators[0].blocks_produced = 0;

    let mut listed: ValidatorPage =
        serde_json::from_slice(&fixture("validator-list.answer.json")).unwrap();
    listed.block_identifier = both.block_identifier;
    listed.timestamp = both.timestamp;
    let template = listed.validators[0].clone();
    listed.validators = both
        .validators
        .iter()
        .enumerate()
        .map(|(idx, v)| {
            let mut item = template.clone();
            item.name.clone_from(&v.name);
            item.address.clone_from(&v.address);
            item.vote_offline = Some(idx == 1);
            item
        })
        .collect();
    listed.total_count = 2;
    listed.next_offset = None;

    let jailed: PenaltiesAnswer =
        serde_json::from_slice(&fixture("indexer-validator-penalties.answer.json")).unwrap();
    let clean: PenaltiesAnswer =
        serde_json::from_slice(&fixture("indexer-validator-penalties.empty.answer.json")).unwrap();

    let combined = vote_snapshot_with_overlays(
        std::slice::from_ref(&both),
        VoteSnapshotOverlays {
            roster: Some(&roster),
            listed: Some(std::slice::from_ref(&listed)),
            penalties: Some(&[
                ValidatorPenalties {
                    validator: ValidatorId::Name("exampleval".to_owned()),
                    pages: vec![jailed.clone()],
                },
                ValidatorPenalties {
                    validator: ValidatorId::Address(both.validators[1].address.clone()),
                    pages: vec![clean.clone()],
                },
            ]),
        },
    )
    .unwrap();
    let ex = combined.record("exampleval").unwrap();
    assert!(!ex.seated);
    assert_eq!(ex.vote_offline, Some(false));
    assert_eq!(
        ex.penalties,
        Some(Penalties {
            jailed_in_window: true,
            equivocation_in_window: true,
            ever: true,
        })
    );
    let zz = combined.record("zzval").unwrap();
    assert!(zz.seated);
    assert_eq!(zz.vote_offline, Some(true));
    assert_eq!(zz.penalties, Some(Penalties::default()));

    // Refusals of invalid penalty inputs.
    let check_err = |entries: &[ValidatorPenalties], expected: SnapshotProblem| {
        assert_eq!(
            vote_snapshot_with_penalties(std::slice::from_ref(&both), Some(entries)),
            Err(expected)
        );
    };

    // Empty pages list for a validator.
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![],
        }],
        SnapshotProblem::NoPages,
    );

    // Unknown validator name or address.
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("ghost".to_owned()),
            pages: vec![clean.clone()],
        }],
        SnapshotProblem::Penalties,
    );

    // Duplicate validator (by name and by address).
    check_err(
        &[
            ValidatorPenalties {
                validator: ValidatorId::Name("exampleval".to_owned()),
                pages: vec![clean.clone()],
            },
            ValidatorPenalties {
                validator: ValidatorId::Address(EXAMPLEVAL.to_owned()),
                pages: vec![clean.clone()],
            },
        ],
        SnapshotProblem::Penalties,
    );

    // Wrong block stamp, wrong timestamp, wrong total across pages.
    let mut wrong_block = clean.clone();
    wrong_block.block_identifier.index += 1;
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![wrong_block],
        }],
        SnapshotProblem::MixedPages,
    );

    let mut wrong_time = clean.clone();
    wrong_time.timestamp += 1_000;
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![wrong_time],
        }],
        SnapshotProblem::MixedPages,
    );

    let page_one: PenaltiesAnswer =
        serde_json::from_slice(&fixture("indexer-validator-penalties.page.answer.json")).unwrap();
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![page_one.clone()],
        }],
        SnapshotProblem::Incomplete { held: 1, total: 2 },
    );

    let mut trailing = jailed.clone();
    trailing.next_offset = Some(1);
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![trailing],
        }],
        SnapshotProblem::PagesOutOfOrder,
    );

    // Duplicate tx across pages.
    let mut dup_second = page_one.clone();
    dup_second.next_offset = None;
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![page_one.clone(), dup_second],
        }],
        SnapshotProblem::PagesOutOfOrder,
    );

    // Invalid entry fields (height 1, jail_end_round <= jail_start_round, entry above stamp).
    let mut genesis_entry = jailed.clone();
    genesis_entry.penalties[0].block_identifier.index = 1;
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![genesis_entry],
        }],
        SnapshotProblem::Penalties,
    );

    let mut bad_jail = jailed.clone();
    bad_jail.penalties[0].jail_end_round = bad_jail.penalties[0].jail_start_round;
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![bad_jail],
        }],
        SnapshotProblem::Penalties,
    );

    let mut future_entry = jailed;
    future_entry.penalties[0].block_identifier.index = both.block_identifier.index + 1;
    check_err(
        &[ValidatorPenalties {
            validator: ValidatorId::Name("exampleval".to_owned()),
            pages: vec![future_entry],
        }],
        SnapshotProblem::Penalties,
    );
}
