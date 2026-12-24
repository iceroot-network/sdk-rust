//! The builders of transfers, burns, votes and key operations: the fee floor against the worked
//! examples of the specification, the transactions Heartwood Core's decoder reads back, the
//! two-of-three payment through the signing payload, and the vote rules against the vote
//! library's.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::verifier::Authentication;
use heartwood_primitives::mldsa::{self, CrossCheckPolicy, Sampling};
use heartwood_primitives::{AnyPublicKey, KeyRole};
use iceroot_sdk_core::Profile;
use iceroot_sdk_core::amount::Amount;
use iceroot_sdk_core::profile::{Capability, Hrp};
use iceroot_sdk_id::{
    BuildProblem, Error, Fee, FeeProblem, FeeSchedule, IdAddress, IdBuilder, IdChain,
    IdTransaction, MlDsaKey, ValidatorKey,
};

use common::{id_chain, key_of, network_json};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

fn builder(sender: &MlDsaKey, nonce: u64) -> IdBuilder {
    IdBuilder::new(
        &id_chain(27668, GENESIS),
        FeeSchedule::first_milestone(),
        sender.address(),
        nonce,
    )
    .unwrap()
}

fn units(floor: Amount) -> u128 {
    floor.base_units() / FeeSchedule::first_milestone().min_fee()
}

fn root(units: u128) -> Amount {
    Amount::from_base_units(units * 1_000_000_000_000_000_000)
}

/// 20 to 53 names of lower-case letters in increasing order, with shares that sum to 10,000.
fn vote_of(count: usize, length: usize) -> Vec<(String, u16)> {
    let names: Vec<String> = (0..count)
        .map(|index| {
            let letters = |mut n: usize| {
                (0..length)
                    .map(|_| {
                        let letter = char::from(b'a' + u8::try_from(n % 26).unwrap());
                        n /= 26;
                        letter
                    })
                    .collect::<String>()
            };
            letters(index).chars().rev().collect()
        })
        .collect();
    let total = 10_000u16;
    let each = total / u16::try_from(count).unwrap();
    let mut shares = vec![each; count];
    shares[0] += total - each * u16::try_from(count).unwrap();
    names.into_iter().zip(shares).collect()
}

fn as_refs(vote: &[(String, u16)]) -> Vec<(&str, u16)> {
    vote.iter()
        .map(|(name, share)| (name.as_str(), *share))
        .collect()
}

#[test]
fn a_builder_makes_only_what_the_profile_is_capable_of() {
    let alice = key_of("dev/account/0");
    let bob = key_of("vec/bob").address();
    // The offline rehearsal: transfers only, with mainnet's form of addresses.
    let profile = Profile::id_offline("27668", GENESIS, Hrp::Ice).unwrap();
    let network = network_json(27668, GENESIS).replace(r#""tice""#, r#""ice""#);
    let chain = IdChain::load(&profile, &network).unwrap();
    let offline =
        IdBuilder::new(&chain, FeeSchedule::first_milestone(), alice.address(), 2).unwrap();
    assert!(offline.transfer(&[(bob, root(1))]).is_ok());

    let drafts = |builder: &IdBuilder| {
        let new = key_of("vec/new");
        let proven = |role| builder.prove(role, &new).unwrap();
        let member = |label| key_of(label).public_key().clone();
        [
            (Capability::Burn, builder.burn(root(1))),
            (Capability::Vote, builder.vote(&[])),
            (
                Capability::SecondKey,
                builder.second_key_register(proven(KeyRole::Second)),
            ),
            (
                Capability::KeyRotation,
                builder.key_rotate(RotateTarget::Account, proven(KeyRole::Account)),
            ),
            (
                Capability::Multisig,
                builder.multisig_register(2, &[member("vec/bob"), member("vec/new")]),
            ),
            (Capability::Names, builder.name_register("someone")),
            (Capability::ShareDeclare, builder.share_declare(100, 1, bob)),
            (
                Capability::ValidatorRegistration,
                builder.validator_update(ValidatorKey::Node, proven(KeyRole::Node)),
            ),
        ]
    };
    for (needed, draft) in drafts(&offline) {
        match draft.map(|draft| draft.kind()) {
            Err(Error::Core(iceroot_sdk_core::Error::UnsupportedOnNetwork {
                capability,
                profile,
            })) => assert_eq!((capability, profile.as_str()), (needed, "id-offline")),
            other => panic!("{needed}: {other:?}"),
        }
    }
    // The same drafts on a network that has them all.
    for (needed, draft) in drafts(&builder(&alice, 2)) {
        assert!(draft.is_ok(), "{needed}: {:?}", draft.err());
    }
}

#[test]
fn the_fee_floor_is_the_worked_example_of_the_specification() {
    let alice = key_of("dev/account/0");
    let bob = key_of("vec/bob").address();
    let one = |nonce: u64, signers: &[u8]| {
        builder(&alice, nonce)
            .with_signers(signers)
            .unwrap()
            .transfer(&[(bob, root(1))])
            .unwrap()
    };
    // A transfer to one recipient: key on record, first transaction, second key, 3-of-5.
    assert_eq!(units(one(2, &[0]).fee_floor()), 316);
    assert_eq!(one(2, &[0]).length(), 3462);
    assert_eq!(units(one(1, &[0]).fee_floor()), 1292);
    assert_eq!(one(1, &[0]).length(), 5414);
    assert_eq!(units(one(4, &[0, 1]).fee_floor()), 474);
    assert_eq!(units(one(4, &[0, 1, 2]).fee_floor()), 631);
    assert_eq!(one(4, &[0, 1, 2]).length(), 10092);
    // The fee defaults to the floor, in ROOT: 0.009875.
    assert_eq!(one(2, &[0]).fee(), one(2, &[0]).fee_floor());
    assert_eq!(one(2, &[0]).fee().base_units(), 9_875_000_000_000_000);
    // Two recipients and the memo "hi".
    let two = builder(&alice, 2)
        .with_memo("hi")
        .unwrap()
        .transfer(&[(bob, root(1)), (alice.address(), root(2))])
        .unwrap();
    assert_eq!((units(two.fee_floor()), two.length()), (341, 3512));
    // Votes: 20 names of one letter, 53 names of 20 letters.
    let short = vote_of(20, 1);
    let draft = builder(&alice, 2).vote(&as_refs(&short)).unwrap();
    assert_eq!((units(draft.fee_floor()), draft.length()), (329, 3461));
    let long = vote_of(53, 20);
    let draft = builder(&alice, 2).vote(&as_refs(&long)).unwrap();
    assert_eq!((units(draft.fee_floor()), draft.length()), (898, 4600));
    // A burn of ROOT pays no floor, and a burn above its minimum is otherwise an ordinary draft.
    let burn = builder(&alice, 2).burn(root(1)).unwrap();
    assert_eq!(burn.fee_floor().base_units(), 0);
    assert_eq!(burn.fee().base_units(), 0);
    // Keys: each carries one proof, so two signatures count.
    let new = key_of("vec/new");
    let proven = |role| builder(&alice, 2).prove(role, &new).unwrap();
    let second = builder(&alice, 2)
        .second_key_register(proven(KeyRole::Second))
        .unwrap();
    assert_eq!(
        (units(second.fee_floor()), second.signature_count()),
        (1422, 2)
    );
    let rotate = builder(&alice, 2)
        .key_rotate(RotateTarget::Account, proven(KeyRole::Account))
        .unwrap();
    assert_eq!((units(rotate.fee_floor()), rotate.length()), (1423, 8647));
    let members: Vec<AnyPublicKey> = (0..3)
        .map(|index| key_of(&format!("dev/account/{index}")).public_key().clone())
        .collect();
    let multisig = builder(&alice, 2).multisig_register(2, &members).unwrap();
    assert_eq!(
        (units(multisig.fee_floor()), multisig.length()),
        (3140, 9247)
    );
}

#[test]
fn an_exact_fee_must_reach_the_floor_and_an_unchecked_one_need_not() {
    let alice = key_of("dev/account/0");
    let bob = key_of("vec/bob").address();
    let floor = builder(&alice, 2)
        .transfer(&[(bob, root(1))])
        .unwrap()
        .fee_floor();
    let with = |fee| builder(&alice, 2).with_fee(fee).transfer(&[(bob, root(1))]);
    assert_eq!(with(Fee::Exact(floor)).unwrap().fee(), floor);
    let above = Amount::from_base_units(floor.base_units() + 1);
    assert_eq!(with(Fee::Exact(above)).unwrap().fee(), above);
    let below = Amount::from_base_units(floor.base_units() - 1);
    assert!(matches!(
        with(Fee::Exact(below)),
        Err(Error::Fee(FeeProblem::BelowFloor { floor: f, fee })) if f == floor.base_units() && fee == floor.base_units() - 1
    ));
    let unchecked = with(Fee::Unchecked(below)).unwrap();
    assert_eq!(unchecked.fee(), below);
    assert_eq!(unchecked.fee_floor(), floor);
}

#[test]
fn the_schedule_reads_the_milestone_in_force() {
    use heartwood_crypto::managers::Milestones;
    use iceroot_sdk_core::profile::Hrp;
    let donation = IdAddress::from_bytes([0x61; 32]).to_text(Hrp::Tice);
    let entry = serde_json::json!({ "milestones": [{
        "height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
        "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
        "block.maxPayload": 4_194_304, "block.maxTransactionBytes": 32768,
        "dynamicFees.minFee": "31250000000000",
        "dynamicFees.witnessAllowance": { "ml-dsa-65": 3000 },
        "dynamicFees.addonBytes": { "transfer": 85, "vote": 98, "multiSignature": 16 },
        "donations": [{ "address": donation, "basisPoints": 500 }],
    }]});
    let milestones =
        Milestones::load(&entry.to_string(), heartwood_primitives::address::Hrp::Tice).unwrap();
    let schedule = FeeSchedule::from_params(milestones.at(2)).unwrap();
    assert_eq!(schedule.min_fee(), 31_250_000_000_000);
    assert_eq!(schedule.witness_allowance(), 3000);
    assert_eq!(schedule.addon_bytes(OperationKind::Transfer), 85);
    assert_eq!(schedule.addon_bytes(OperationKind::Vote), 98);
    // A surcharge the milestone does not name is 0, as it is for the node.
    assert_eq!(schedule.addon_bytes(OperationKind::NameRegister), 0);
    // The same floor as the first-milestone values for a transfer, whose three values agree.
    let alice = key_of("dev/account/0");
    let bob = key_of("vec/bob").address();
    let build = |fees: FeeSchedule| {
        IdBuilder::new(&id_chain(27668, GENESIS), fees, alice.address(), 2)
            .unwrap()
            .transfer(&[(bob, root(1))])
            .unwrap()
            .fee_floor()
    };
    assert_eq!(build(schedule), build(FeeSchedule::first_milestone()));
}

#[test]
fn builder_and_schedule_refuse_what_the_rules_refuse() {
    let alice = key_of("dev/account/0");
    let bob = key_of("vec/bob").address();
    let chain = id_chain(27668, GENESIS);
    let new = |nonce| {
        IdBuilder::new(
            &chain,
            FeeSchedule::first_milestone(),
            alice.address(),
            nonce,
        )
    };
    assert!(matches!(
        new(0),
        Err(Error::Problem(BuildProblem::NonceZero))
    ));
    for members in [&[][..], &[0, 0], &[5], &[0, 1, 2, 3, 4, 5]] {
        assert!(
            matches!(
                new(2).unwrap().with_signers(members),
                Err(Error::Problem(BuildProblem::Signers))
            ),
            "{members:?}"
        );
    }
    // The first transaction of an account is signed by member 0, which carries the key.
    assert!(matches!(
        new(1).unwrap().with_signers(&[1]),
        Err(Error::Problem(BuildProblem::Signers))
    ));
    assert!(new(1).unwrap().with_signers(&[0, 1]).is_ok());
    assert!(new(2).unwrap().with_signers(&[1]).is_ok());
    // New rules are held to the members already chosen.
    let fewer = TxRules {
        max_witness_entries: 3,
        ..TxRules::default()
    };
    assert!(matches!(
        new(2)
            .unwrap()
            .with_signers(&[0, 1, 2, 3, 4])
            .unwrap()
            .with_rules(fewer.clone()),
        Err(Error::Problem(BuildProblem::Signers))
    ));
    assert!(
        new(2)
            .unwrap()
            .with_signers(&[0, 1, 2])
            .unwrap()
            .with_rules(fewer)
            .is_ok()
    );
    let long_memo = "m".repeat(256);
    assert!(matches!(
        new(2).unwrap().with_memo(&long_memo),
        Err(Error::Build(_))
    ));
    let at = |count| {
        let outputs = vec![(bob, root(1)); count];
        new(2).unwrap().transfer(&outputs)
    };
    assert!(at(256).is_ok());
    assert!(matches!(at(257), Err(Error::Build(_))));
    assert!(matches!(at(0), Err(Error::Build(_))));
    assert!(matches!(
        new(2).unwrap().transfer(&[(bob, Amount::ZERO)]),
        Err(Error::Build(_))
    ));
    // The schedule: a base rate above 0, a surcharge within 2^40, none for a burn.
    assert_eq!(FeeSchedule::new(0, 3000), Err(FeeProblem::MinFeeZero));
    let schedule = FeeSchedule::new(1, 3000).unwrap();
    assert_eq!(
        schedule
            .clone()
            .with_addon_bytes(OperationKind::Transfer, (1 << 40) + 1),
        Err(FeeProblem::AddonRange)
    );
    assert!(
        schedule
            .clone()
            .with_addon_bytes(OperationKind::Transfer, 1 << 40)
            .is_ok()
    );
    assert_eq!(
        schedule.with_addon_bytes(OperationKind::Burn, 1),
        Err(FeeProblem::NoSurcharge)
    );
    let first = FeeSchedule::first_milestone();
    assert_eq!(first.addon_bytes(OperationKind::Vote), 98);
    assert_eq!(first.addon_bytes(OperationKind::Burn), 0);
}

fn decodes(transaction: &IdTransaction) -> Transaction<Operation> {
    let rules = TxRules::default();
    let read = Transaction::<Operation>::decode(transaction.bytes(), &rules).unwrap();
    assert_eq!(&read, transaction.inner());
    assert_eq!(
        IdTransaction::decode(transaction.bytes(), &rules).unwrap(),
        *transaction
    );
    read
}

#[test]
fn a_built_transfer_and_vote_decode_and_their_signatures_verify() {
    mldsa::selftest::run().unwrap();
    let alice = key_of("dev/account/0");
    let bob = key_of("vec/bob").address();
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    // The account's first transaction carries its key; later ones do not.
    let first = builder(&alice, 1)
        .with_memo("first")
        .unwrap()
        .transfer(&[(bob, root(3))])
        .unwrap();
    let signed = first.sign(&[(0, &alice)]).unwrap();
    assert_eq!(signed.len(), first.length());
    assert_eq!(signed.signature_count(), first.signature_count());
    assert_eq!(signed.fee(), first.fee());
    assert_eq!(signed.id_hex(), first.id().to_hex());
    let read = decodes(&signed);
    assert_eq!(read.carried_key(), Some(alice.public_key()));
    read.verify_witness(
        &Authentication::from_carried_key(&read).unwrap(),
        &scope,
        &POLICY,
    )
    .unwrap();
    let later = builder(&alice, 2)
        .transfer(&[(bob, root(1)), (bob, root(2))])
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    assert_eq!(decodes(&later).carried_key(), None);
    let vote = vote_of(25, 3);
    let draft = builder(&alice, 2).vote(&as_refs(&vote)).unwrap();
    let signed = draft.sign(&[(0, &alice)]).unwrap();
    assert_eq!(signed.len(), draft.length());
    let read = decodes(&signed);
    read.verify_witness(
        &Authentication::Key(alice.public_key().clone()),
        &scope,
        &POLICY,
    )
    .unwrap();
    // A vote given out of order is put in order, and the burn decodes too.
    let mut shuffled = as_refs(&vote);
    shuffled.reverse();
    assert_eq!(builder(&alice, 2).vote(&shuffled).unwrap().id(), draft.id());
    let burn = builder(&alice, 2)
        .burn(root(1))
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    decodes(&burn);
}

#[test]
fn the_planned_size_is_the_real_size_for_every_set_of_members() {
    let keys: Vec<MlDsaKey> = (0..5).map(|i| key_of(&format!("vec/member{i}"))).collect();
    let to = key_of("vec/bob").address();
    for nonce in [1, 2] {
        // Five entries is the most a transaction carries.
        for members in [&[0u8][..], &[0, 1], &[0, 2], &[0, 1, 2, 3, 4]] {
            let draft = IdBuilder::new(
                &id_chain(27668, GENESIS),
                FeeSchedule::first_milestone(),
                keys[0].address(),
                nonce,
            )
            .unwrap()
            .with_signers(members)
            .unwrap()
            .transfer(&[(to, root(1))])
            .unwrap();
            let pairs: Vec<(u8, &MlDsaKey)> = members
                .iter()
                .map(|member| (*member, &keys[usize::from(*member)]))
                .collect();
            let signed = draft.sign(&pairs).unwrap();
            assert_eq!(signed.len(), draft.length(), "nonce {nonce}, {members:?}");
            assert_eq!(signed.signature_count(), members.len());
            assert_eq!(draft.signature_count(), members.len());
            decodes(&signed);
        }
    }
}

#[test]
fn a_transfer_of_256_recipients_with_the_longest_memo_is_built_planned_and_decoded() {
    let alice = key_of("dev/account/0");
    let outputs: Vec<_> = (0..256u128)
        .map(|index| {
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(&index.to_le_bytes());
            (
                IdAddress::from_bytes(bytes),
                Amount::from_base_units(index + 1),
            )
        })
        .collect();
    let memo = "m".repeat(255);
    let draft = builder(&alice, 1)
        .with_memo(&memo)
        .unwrap()
        .transfer(&outputs)
        .unwrap();
    let signed = draft.sign(&[(0, &alice)]).unwrap();
    assert_eq!(signed.len(), draft.length());
    assert!(signed.len() < 32_768);
    decodes(&signed);
    // The floor grows with the length: 48 bytes a recipient, half of them paid for.
    let one = builder(&alice, 1).transfer(&outputs[..1]).unwrap();
    assert!(draft.fee_floor() > one.fee_floor());
}

#[test]
fn a_two_of_three_payment_is_signed_by_two_members_through_the_payload() {
    mldsa::selftest::run().unwrap();
    let keys: Vec<MlDsaKey> = (0..3)
        .map(|i| key_of(&format!("dev/account/{i}")))
        .collect();
    let holder = &keys[0];
    let members: Vec<AnyPublicKey> = keys.iter().map(|key| key.public_key().clone()).collect();
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    // Register the account as 2-of-3 (it signs with its own key), then pay with members 0 and 2.
    let register = builder(holder, 1).multisig_register(2, &members).unwrap();
    decodes(&register.sign(&[(0, holder)]).unwrap());
    let to = key_of("vec/carol").address();
    let payment = builder(holder, 2)
        .with_signers(&[0, 2])
        .unwrap()
        .transfer(&[(to, root(1))])
        .unwrap();
    assert_eq!(payment.members(), [0, 2]);
    assert_eq!(payment.signature_count(), 2);
    // The payload is the one message; each signer works alone and the entries are attached.
    assert_eq!(payment.signing_payload().len(), 93);
    let w2 = payment.witness(2, &keys[2]).unwrap();
    let w0 = payment.witness(0, &keys[0]).unwrap();
    assert!(w0.public_key.is_none() && w2.public_key.is_none());
    let signed = payment.attach(&[w2.clone(), w0.clone()]).unwrap();
    assert_eq!(signed.len(), payment.length());
    let read = decodes(&signed);
    let record = Authentication::Multisig {
        threshold: 2,
        members,
    };
    read.verify_witness(&record, &scope, &POLICY).unwrap();
    // One valid signature is not enough for the 2-of-3 account: Heartwood's verifier refuses it.
    let one = builder(holder, 2)
        .with_signers(&[0])
        .unwrap()
        .transfer(&[(to, root(1))])
        .unwrap();
    let one_signed = one.sign(&[(0, &keys[0])]).unwrap();
    assert!(
        decodes(&one_signed)
            .verify_witness(&record, &scope, &POLICY)
            .is_err()
    );
    // Any two of the three members are enough.
    let other = builder(holder, 2)
        .with_signers(&[1, 2])
        .unwrap()
        .transfer(&[(to, root(1))])
        .unwrap();
    decodes(&other.sign(&[(1, &keys[1]), (2, &keys[2])]).unwrap())
        .verify_witness(&record, &scope, &POLICY)
        .unwrap();
    // One signature, or the wrong members, are not the planned witness.
    assert!(matches!(
        payment.attach(std::slice::from_ref(&w0)),
        Err(Error::Problem(BuildProblem::WitnessMembers { planned, given })) if planned == [0, 2] && given == [0]
    ));
    let w1 = payment.witness(1, &keys[1]).unwrap();
    assert!(matches!(
        payment.attach(&[w0, w1]),
        Err(Error::Problem(BuildProblem::WitnessMembers { .. }))
    ));
}

#[test]
fn the_vote_rules_are_the_vote_librarys_and_heartwoods() {
    use iceroot_vote::{VoteEntry, VoteRules, Voter, validate_vote};
    let rules = VoteRules::ICEROOT;
    let limits = TxRules::default().votes;
    assert_eq!(usize::from(rules.min_entries), limits.min_entries);
    assert_eq!(usize::from(rules.max_entries), limits.max_entries);
    assert_eq!(rules.max_entry_basis_points, limits.max_basis_points);
    assert_eq!(usize::from(rules.max_bytes), limits.max_content_bytes);
    let alice = key_of("dev/account/0");
    let good = vote_of(20, 2);
    let mut cases: Vec<(&str, Vec<(String, u16)>)> = vec![
        ("20 entries", good.clone()),
        ("53 entries", vote_of(53, 2)),
        // Any 19 entries break the share cap or the total as well: 19 shares of at most 500
        // cannot reach 10,000.
        ("19 entries", vote_of(19, 2)),
        ("a share of 501", {
            let mut vote = good.clone();
            vote[0].1 = 501;
            vote[1].1 = 499;
            vote
        }),
        ("a total of 9,999", {
            let mut vote = good.clone();
            vote[0].1 = 499;
            vote
        }),
        ("an upper case name", {
            let mut vote = good.clone();
            vote[0].0 = "AA".to_owned();
            vote
        }),
        ("a name with a digit", {
            let mut vote = good.clone();
            vote[0].0 = "a1".to_owned();
            vote
        }),
        ("a name of 21 letters", {
            let mut vote = good.clone();
            vote[0].0 = "a".repeat(21);
            vote
        }),
        ("a name twice", {
            let mut vote = good.clone();
            vote[1].0 = vote[0].0.clone();
            vote
        }),
        // 21 entries: twenty of 500 and one of 0, so the total is right and only the zero share
        // is wrong.
        ("a share of 0", {
            let mut vote = vote_of(21, 2);
            for entry in &mut vote {
                entry.1 = 500;
            }
            vote[20].1 = 0;
            vote
        }),
    ];
    cases.push(("54 entries", vote_of(54, 2)));
    for (label, vote) in cases {
        let entries: Vec<VoteEntry> = vote
            .iter()
            .map(|(validator, basis_points)| VoteEntry {
                validator: validator.clone(),
                basis_points: *basis_points,
            })
            .collect();
        let library = validate_vote(&entries, &rules, Voter::Ordinary).is_empty();
        let heartwood = builder(&alice, 2).vote(&as_refs(&vote)).is_ok();
        assert_eq!(library, heartwood, "{label}");
        assert_eq!(
            heartwood,
            matches!(label, "20 entries" | "53 entries"),
            "{label}"
        );
    }
    // A withdrawal names no one; both accept it.
    assert!(builder(&alice, 2).vote(&[]).is_ok());
    assert!(validate_vote(&[], &rules, Voter::Ordinary).is_empty());
}

#[test]
fn a_key_operation_proves_possession_for_its_own_slot() {
    mldsa::selftest::run().unwrap();
    let alice = key_of("dev/account/0");
    let new = key_of("vec/new");
    let signed = builder(&alice, 2)
        .with_signers(&[0])
        .unwrap()
        .second_key_register(builder(&alice, 2).prove(KeyRole::Second, &new).unwrap())
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    let read = decodes(&signed);
    let Operation::SecondKeyRegister(body) = &read.unsigned().operation else {
        panic!("not a second key")
    };
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    // The proof holds for the slot, the sender and the nonce it was made for, and for no other.
    let verify = |role, nonce| {
        body.key
            .verify(&POLICY, role, alice.address().as_bytes(), nonce, &scope)
            .is_ok()
    };
    assert!(verify(KeyRole::Second, 2));
    assert!(!verify(KeyRole::Account, 2));
    assert!(!verify(KeyRole::Second, 3));
    // A key rotation, of the account key, signed and decoded.
    let rotate = builder(&alice, 3)
        .key_rotate(
            RotateTarget::Account,
            builder(&alice, 3).prove(KeyRole::Account, &new).unwrap(),
        )
        .unwrap()
        .sign(&[(0, &alice)])
        .unwrap();
    decodes(&rotate);
}
