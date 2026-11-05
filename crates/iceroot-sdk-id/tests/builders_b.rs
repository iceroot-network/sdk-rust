//! The builders of names, reward-sharing terms and validators: the name rules against the
//! examples of the specification, the transactions Heartwood Core's decoder reads back, the
//! authorization of a claim and what makes it stale, and a registration signed in the genesis
//! ceremony.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use heartwood_crypto_id::transactions::builders::BuildError;
use heartwood_crypto_id::transactions::codec::{Transaction, TxRules};
use heartwood_crypto_id::transactions::types::{Operation, ProvenKey};
use heartwood_crypto_id::transactions::verifier::Authentication;
use heartwood_primitives_id::mldsa::{self, CrossCheckPolicy, InputKind, Sampling};
use heartwood_primitives_id::signing::{self, name_transfer_message};
use heartwood_primitives_id::{AnyPublicKey, KeyRole, Name};
use iceroot_sdk_core::amount::Amount;
use iceroot_sdk_id::{
    BuildProblem, Error, Fee, FeeSchedule, IdAddress, IdBuilder, IdCeremony, IdChain,
    IdTransaction, MlDsaKey, NameAuthorization, NameRules, ValidatorKey,
};

use common::{id_chain, key_of};

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";
const OTHER_GENESIS: &str = "3a1cf0d2e6b7a4c59d8e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e";
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

fn builder_on(chain: &IdChain, sender: &MlDsaKey, nonce: u64) -> IdBuilder {
    IdBuilder::new(
        chain,
        FeeSchedule::first_milestone(),
        sender.address(),
        nonce,
    )
    .unwrap()
}

fn builder(sender: &MlDsaKey, nonce: u64) -> IdBuilder {
    builder_on(&id_chain(27668, GENESIS), sender, nonce)
}

fn decodes(transaction: &IdTransaction, rules: &TxRules) -> Transaction<Operation> {
    let read = Transaction::<Operation>::decode(transaction.bytes(), rules).unwrap();
    assert_eq!(&read, transaction.inner());
    read
}

/// The code of a refusal by a name rule.
fn name_code(result: Result<(), Error>) -> &'static str {
    match result {
        Ok(()) => "accepted",
        Err(Error::Name(refusal)) => refusal.code(),
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn the_name_rules_judge_the_examples_of_the_specification() {
    let rules = NameRules::first().unwrap();
    assert_eq!(rules.version(), 1);
    let long = "abcdefghijklmnopqrstu";
    // Results for a name offered after the genesis block (names.md section 8); a name already
    // held is a rule of the state and is the node's to judge.
    for (name, expected) in [
        ("alice", "accepted"),
        ("a", "accepted"),
        (&long[..20], "accepted"),
        (long, "bad_name"),
        ("", "bad_name"),
        ("Alice", "bad_name"),
        ("alice1", "bad_name"),
        ("al-ice", "bad_name"),
        ("al ice", "bad_name"),
        ("iceroot", "name_forbidden_substring"),
        ("myheartwoodpool", "name_forbidden_substring"),
        ("iceroo", "accepted"),
        ("admin", "name_reserved"),
        ("administrator", "accepted"),
        ("rootbeer", "accepted"),
        ("validatoraa", "accepted"),
        ("xscammerx", "name_banned"),
    ] {
        assert_eq!(name_code(rules.check(name)), expected, "{name:?}");
    }
    // In the genesis block the protected words are allowed, and nothing else changes.
    for (name, expected) in [
        ("iceroot", "accepted"),
        ("myheartwoodpool", "accepted"),
        ("admin", "name_reserved"),
        ("xscammerx", "name_banned"),
        ("Alice", "bad_name"),
    ] {
        assert_eq!(
            name_code(rules.check_in_genesis(name)),
            expected,
            "{name:?}"
        );
    }
    // A list version this release does not have is refused, not guessed.
    assert!(matches!(NameRules::for_version(0), Err(Error::NameList(_))));
    assert!(matches!(NameRules::for_version(2), Err(Error::NameList(_))));
}

#[test]
fn a_built_name_registration_decodes_and_its_signature_verifies() {
    mldsa::selftest::run().unwrap();
    let alice = key_of("dev/account/1");
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    let draft = builder(&alice, 1).name_register("alice").unwrap();
    assert_eq!(draft.fee(), draft.fee_floor());
    // The surcharge of a name is the dearest part of its fee.
    assert!(draft.fee_floor().base_units() > 4_000_000 * FeeSchedule::first_milestone().min_fee());
    let signed = draft.sign(&[(0, &alice)]).unwrap();
    assert_eq!(signed.len(), draft.length());
    assert_eq!(signed.signature_count(), draft.signature_count());
    let read = decodes(&signed, &TxRules::default());
    assert!(matches!(&read.unsigned().operation, Operation::NameRegister(name) if name == "alice"));
    read.verify_witness(
        &Authentication::from_carried_key(&read).unwrap(),
        &scope,
        &POLICY,
    )
    .unwrap();
    // The lists are applied before a fee is worked out, with the rules the builder was given.
    for (name, code) in [
        ("iceroot", "name_forbidden_substring"),
        ("admin", "name_reserved"),
        ("xscammerx", "name_banned"),
        ("Alice", "bad_name"),
    ] {
        let refused = builder(&alice, 1).name_register(name).map(|_| ());
        assert_eq!(name_code(refused), code, "{name}");
    }
    assert!(builder(&alice, 1).name_register("administrator").is_ok());
}

#[test]
fn a_name_claim_is_authorised_by_the_holder_and_the_claimant_sends_it() {
    mldsa::selftest::run().unwrap();
    let chain = id_chain(27668, GENESIS);
    let scope = chain.signing_scope().unwrap();
    let (holder, claimant) = (key_of("dev/account/1"), key_of("vec/claimant"));
    // The holder signs for this claimant, its own nonce 3 and the expiry height 1,000.
    let authorization = NameAuthorization::new(
        &chain,
        "alice",
        holder.address(),
        claimant.address(),
        3,
        1000,
    )
    .unwrap()
    .sign(&[(0, &holder)])
    .unwrap();
    assert_eq!(authorization.name(), "alice");
    assert_eq!(
        (
            authorization.holder_nonce(),
            authorization.expiry(),
            authorization.entries().len()
        ),
        (3, 1000, 1)
    );
    let message = name_transfer_message(
        &Name::new("alice").unwrap(),
        &holder.address().to_wire(),
        &claimant.address().to_wire(),
        3,
        1000,
        &scope.chain,
        scope.context,
    );
    assert_eq!(authorization.message(), message.as_bytes());
    assert!(signing::verify(
        &POLICY,
        InputKind::Transaction,
        holder.public_key(),
        &message,
        &authorization.entries()[0].signature
    ));
    // The claim is the claimant's first transaction and carries the entries without a key.
    let draft = builder(&claimant, 1)
        .name_claim(&authorization, 3, 999)
        .unwrap();
    assert_eq!(draft.fee(), draft.fee_floor());
    // The holder's entry counts as a signature in the fee, beside the claimant's own.
    assert_eq!(draft.signature_count(), 2);
    let signed = draft.sign(&[(0, &claimant)]).unwrap();
    assert_eq!(signed.len(), draft.length());
    let read = decodes(&signed, &TxRules::default());
    let Operation::NameClaim(claim) = &read.unsigned().operation else {
        panic!("not a claim")
    };
    assert_eq!(claim.name, "alice");
    assert_eq!(claim.holder, *holder.address().as_bytes());
    assert_eq!((claim.holder_nonce, claim.expiry), (3, 1000));
    assert_eq!(claim.authorization, authorization.entries());
    read.verify_witness(
        &Authentication::from_carried_key(&read).unwrap(),
        &scope,
        &POLICY,
    )
    .unwrap();
    // The authorization holds while the holder's nonce is 3 and the height is below 1,000.
    authorization.check_current(3, 999).unwrap();
    assert!(matches!(
        authorization.check_current(3, 1000),
        Err(Error::Problem(BuildProblem::AuthorizationExpired {
            expiry: 1000,
            height: 1000
        }))
    ));
    // Any transaction of the holder moves its nonce on and voids the authorization.
    assert!(matches!(
        authorization.check_current(4, 10),
        Err(Error::Problem(BuildProblem::StaleAuthorization {
            signed_for: 3,
            current: 4
        }))
    ));
}

#[test]
fn a_multisig_holder_authorises_with_entries_collected_apart() {
    mldsa::selftest::run().unwrap();
    let chain = id_chain(27668, GENESIS);
    let scope = chain.signing_scope().unwrap();
    let keys: Vec<MlDsaKey> = (0..3).map(|i| key_of(&format!("vec/holder{i}"))).collect();
    let claimant = key_of("vec/claimant");
    let blank = NameAuthorization::new(
        &chain,
        "bobname",
        keys[0].address(),
        claimant.address(),
        7,
        5000,
    )
    .unwrap();
    // Members 2 and 0 sign apart, on their own devices, from the message alone.
    let late = blank.entry(2, &keys[2]).unwrap();
    let first = blank.entry(0, &keys[0]).unwrap();
    let authorization = blank.with_entries(&[late, first]).unwrap();
    let members: Vec<u8> = authorization.entries().iter().map(|e| e.member).collect();
    assert_eq!(members, [0, 2]);
    let draft = builder(&claimant, 1)
        .name_claim(&authorization, 7, 10)
        .unwrap();
    assert_eq!(draft.signature_count(), 3);
    let signed = draft.sign(&[(0, &claimant)]).unwrap();
    decodes(&signed, &TxRules::default());
    // Each entry is the signature of its member's key over the one message.
    let message = name_transfer_message(
        &Name::new("bobname").unwrap(),
        &keys[0].address().to_wire(),
        &claimant.address().to_wire(),
        7,
        5000,
        &scope.chain,
        scope.context,
    );
    for entry in authorization.entries() {
        let key: &AnyPublicKey = keys[usize::from(entry.member)].public_key();
        assert!(signing::verify(
            &POLICY,
            InputKind::Transaction,
            key,
            &message,
            &entry.signature
        ));
    }
}

#[test]
fn a_claim_is_refused_when_it_is_not_the_claimants_own_first_transaction() {
    let chain = id_chain(27668, GENESIS);
    let (holder, claimant) = (key_of("dev/account/1"), key_of("vec/claimant"));
    let signed = |claimant_address, chain: &IdChain| {
        NameAuthorization::new(chain, "alice", holder.address(), claimant_address, 1, 1000)
            .unwrap()
            .sign(&[(0, &holder)])
            .unwrap()
    };
    let good = signed(claimant.address(), &chain);
    assert!(builder(&claimant, 1).name_claim(&good, 1, 999).is_ok());
    // A claim is the first transaction of a fresh account: nonce 1, signed by its one key.
    assert!(matches!(
        builder(&claimant, 2).name_claim(&good, 1, 999),
        Err(Error::Problem(BuildProblem::ClaimNotFirst))
    ));
    assert!(matches!(
        builder(&claimant, 1)
            .with_signers(&[0, 1])
            .unwrap()
            .name_claim(&good, 1, 999),
        Err(Error::Problem(BuildProblem::Signers))
    ));
    // The holder's nonce has moved on, or the expiry height is reached: the node reads both.
    assert!(matches!(
        builder(&claimant, 1).name_claim(&good, 2, 999),
        Err(Error::Problem(BuildProblem::StaleAuthorization {
            signed_for: 1,
            current: 2
        }))
    ));
    assert!(matches!(
        builder(&claimant, 1).name_claim(&good, 1, 1000),
        Err(Error::Problem(BuildProblem::AuthorizationExpired { .. }))
    ));
    // Another account than the one the holder named.
    let other = key_of("vec/other");
    assert!(matches!(
        builder(&other, 1).name_claim(&good, 1, 999),
        Err(Error::Problem(BuildProblem::ClaimantMismatch))
    ));
    // An authorization signed on another chain.
    let foreign = signed(claimant.address(), &id_chain(27668, OTHER_GENESIS));
    assert!(matches!(
        builder(&claimant, 1).name_claim(&foreign, 1, 999),
        Err(Error::Problem(BuildProblem::ForeignAuthorization))
    ));
    // No signature yet, the same member twice, a member the rules do not have, and a holder
    // that claims from itself.
    let blank = NameAuthorization::new(
        &chain,
        "alice",
        holder.address(),
        claimant.address(),
        1,
        1000,
    )
    .unwrap();
    assert!(matches!(
        builder(&claimant, 1).name_claim(&blank, 1, 999),
        Err(Error::Problem(BuildProblem::NoAuthorization))
    ));
    assert!(matches!(
        blank.clone().with_entries(&[]),
        Err(Error::Problem(BuildProblem::NoAuthorization))
    ));
    let entry = blank.entry(0, &holder).unwrap();
    assert!(matches!(
        blank.clone().with_entries(&[entry.clone(), entry]),
        Err(Error::Problem(BuildProblem::AuthorizationMembers))
    ));
    let beyond = blank.clone().sign(&[(5, &holder)]).unwrap();
    assert!(matches!(
        builder(&claimant, 1).name_claim(&beyond, 1, 999),
        Err(Error::Problem(BuildProblem::AuthorizationMembers))
    ));
    assert!(matches!(
        NameAuthorization::new(&chain, "alice", holder.address(), holder.address(), 1, 1000),
        Err(Error::Problem(BuildProblem::SelfClaim))
    ));
    // A name of bad syntax cannot be authorised.
    assert!(matches!(
        NameAuthorization::new(
            &chain,
            "Alice",
            holder.address(),
            claimant.address(),
            1,
            1000
        ),
        Err(Error::Name(_))
    ));
    // The genesis block admits no claim.
    let ceremony = IdCeremony::new(&chain, &[9; 32]).unwrap();
    assert!(matches!(
        IdBuilder::for_ceremony(&ceremony, claimant.address(), 1)
            .unwrap()
            .name_claim(&good, 1, 1),
        Err(Error::Problem(BuildProblem::NotInGenesis {
            operation: "NAME_CLAIM"
        }))
    ));
}

#[test]
fn the_name_rules_are_read_from_the_milestone() {
    use heartwood_crypto_id::managers::Milestones;
    let donation = IdAddress::from_bytes([0x61; 32]).to_text(iceroot_sdk_core::profile::Hrp::Tice);
    let load = |extra: serde_json::Value| {
        let mut entry = serde_json::json!({
            "height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
            "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
            "block.maxPayload": 4_194_304, "block.maxTransactionBytes": 32768,
            "donations": [{ "address": donation, "basisPoints": 500 }],
        });
        entry
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Milestones::load(
            &serde_json::json!({ "milestones": [entry] }).to_string(),
            heartwood_primitives_id::address::Hrp::Tice,
        )
        .unwrap()
    };
    let named = load(serde_json::json!({ "names.listVersion": 1 }));
    let rules = NameRules::from_params(named.at(1)).unwrap();
    assert_eq!(rules, NameRules::first().unwrap());
    // A milestone that does not set the version, or sets one this release lacks, is refused.
    let silent = load(serde_json::json!({}));
    assert!(matches!(
        NameRules::from_params(silent.at(1)),
        Err(Error::Problem(BuildProblem::MilestoneUnset(
            "names.listVersion"
        )))
    ));
    let newer = load(serde_json::json!({ "names.listVersion": 2 }));
    assert!(matches!(
        NameRules::from_params(newer.at(1)),
        Err(Error::NameList(_))
    ));
    // The builder judges by the rules it is given.
    let alice = key_of("dev/account/1");
    assert!(
        builder(&alice, 1)
            .with_name_rules(rules)
            .name_register("alice")
            .is_ok()
    );
}

#[test]
fn reward_sharing_terms_are_built_decoded_and_held_to_their_range() {
    let validator = key_of("dev/account/2");
    let payout = key_of("vec/payout").address();
    let draft = builder(&validator, 2)
        .share_declare(1000, 7, payout)
        .unwrap();
    assert_eq!(draft.fee(), draft.fee_floor());
    let signed = draft.sign(&[(0, &validator)]).unwrap();
    let read = decodes(&signed, &TxRules::default());
    let Operation::ShareDeclare(terms) = &read.unsigned().operation else {
        panic!("not a declaration")
    };
    assert_eq!((terms.share_basis_points, terms.interval_days), (1000, 7));
    assert_eq!(terms.payout, *payout.as_bytes());
    // The ends of the range are terms; one more is not, and the interval is a day or a week.
    for (share, days) in [(0, 1), (10_000, 7)] {
        assert!(
            builder(&validator, 2)
                .share_declare(share, days, payout)
                .is_ok()
        );
    }
    for (share, days) in [(10_001, 7), (500, 0), (500, 3), (500, 30)] {
        let refused = builder(&validator, 2).share_declare(share, days, payout);
        assert!(
            matches!(&refused, Err(Error::Build(BuildError::Body(_)))),
            "{share} {days}: {refused:?}"
        );
    }
}

/// A validator's two keys from its seeds, with their proofs for the builder's sender and nonce.
fn proofs(builder: &IdBuilder, index: usize) -> (ProvenKey, ProvenKey) {
    let consensus = key_of(&format!("dev/val/{index}/consensus"));
    let node = key_of(&format!("dev/val/{index}/node"));
    (
        builder.prove(KeyRole::Consensus, &consensus).unwrap(),
        builder.prove(KeyRole::Node, &node).unwrap(),
    )
}

#[test]
fn a_validator_registration_carries_two_keys_with_their_proofs() {
    mldsa::selftest::run().unwrap();
    let account = key_of("dev/account/2");
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    let build = builder(&account, 1);
    let (consensus, node) = proofs(&build, 0);
    let draft = build
        .validator_register(Some("validatoraa"), consensus.clone(), node.clone())
        .unwrap();
    // The witness and the two proofs are three signatures in the fee.
    assert_eq!(draft.signature_count(), 3);
    assert_eq!(draft.fee(), draft.fee_floor());
    let signed = draft.sign(&[(0, &account)]).unwrap();
    assert_eq!(signed.len(), draft.length());
    let read = decodes(&signed, &TxRules::default());
    let Operation::ValidatorRegister(body) = &read.unsigned().operation else {
        panic!("not a registration")
    };
    assert_eq!(body.name.as_deref(), Some("validatoraa"));
    assert_eq!((&body.consensus, &body.node), (&consensus, &node));
    // Each proof holds for its own slot, this account and this nonce, and for no other.
    let holds = |key: &ProvenKey, role, nonce| {
        key.verify(&POLICY, role, account.address().as_bytes(), nonce, &scope)
            .is_ok()
    };
    assert!(holds(&body.consensus, KeyRole::Consensus, 1));
    assert!(holds(&body.node, KeyRole::Node, 1));
    assert!(!holds(&body.consensus, KeyRole::Node, 1));
    assert!(!holds(&body.node, KeyRole::Consensus, 1));
    assert!(!holds(&body.consensus, KeyRole::Consensus, 2));
    // An account that already holds a name registers without one.
    let later = builder(&account, 2);
    let (consensus, node) = proofs(&later, 0);
    assert!(later.validator_register(None, consensus, node).is_ok());
}

#[test]
fn a_validator_registration_is_held_to_the_rules_it_can_judge() {
    let account = key_of("dev/account/2");
    let build = builder(&account, 1);
    let (consensus, node) = proofs(&build, 1);
    // The name follows the lists.
    for (name, code) in [("admin", "name_reserved"), ("xscammerx", "name_banned")] {
        let refused = build
            .validator_register(Some(name), consensus.clone(), node.clone())
            .map(|_| ());
        assert_eq!(name_code(refused), code);
    }
    // One key in both slots (each proved for its own slot) is not two keys.
    let same = key_of("dev/val/1/consensus");
    let as_consensus = build.prove(KeyRole::Consensus, &same).unwrap();
    let as_node = build.prove(KeyRole::Node, &same).unwrap();
    let refused = build.validator_register(Some("validatorab"), as_consensus, as_node);
    assert!(
        matches!(&refused, Err(Error::Build(BuildError::Body(body))) if body.code() == "duplicate_key"),
        "{refused:?}"
    );
}

#[test]
fn a_validator_update_changes_either_key() {
    mldsa::selftest::run().unwrap();
    let account = key_of("dev/account/2");
    let scope = id_chain(27668, GENESIS).signing_scope().unwrap();
    let build = builder(&account, 2);
    for (slot, role) in [
        (ValidatorKey::Consensus, KeyRole::Consensus),
        (ValidatorKey::Node, KeyRole::Node),
    ] {
        assert_eq!(slot.role(), role);
        let fresh = key_of("vec/fresh-validator-key");
        let draft = build
            .validator_update(slot, build.prove(role, &fresh).unwrap())
            .unwrap();
        // One witness entry and one proof.
        assert_eq!(draft.signature_count(), 2);
        let signed = draft.sign(&[(0, &account)]).unwrap();
        assert_eq!(signed.len(), draft.length());
        let read = decodes(&signed, &TxRules::default());
        let Operation::ValidatorUpdate(body) = &read.unsigned().operation else {
            panic!("not an update")
        };
        assert_eq!(body.role, role);
        assert_eq!(&body.key.key, fresh.public_key());
        body.key
            .verify(&POLICY, role, account.address().as_bytes(), 2, &scope)
            .unwrap();
    }
    // A key proved for the other slot is a well-formed key with a proof that does not hold.
    let fresh = key_of("vec/fresh-validator-key");
    let wrong = build.prove(KeyRole::Node, &fresh).unwrap();
    let draft = build
        .validator_update(ValidatorKey::Consensus, wrong)
        .unwrap();
    let read = decodes(&draft.sign(&[(0, &account)]).unwrap(), &TxRules::default());
    let Operation::ValidatorUpdate(body) = &read.unsigned().operation else {
        panic!("not an update")
    };
    assert!(
        body.key
            .verify(
                &POLICY,
                KeyRole::Consensus,
                account.address().as_bytes(),
                2,
                &scope
            )
            .is_err()
    );
}

#[test]
fn a_genesis_registration_is_signed_in_the_ceremony_with_no_fee() {
    mldsa::selftest::run().unwrap();
    let chain = id_chain(27668, GENESIS);
    // The ceremony of the specification's example (genesis.md): iceroot-devnet, epoch
    // 2026-01-01T00:00:00Z, nonce 00 01 .. 1f.
    let nonce: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let ceremony = IdCeremony::new(&chain, &nonce).unwrap();
    assert_eq!(
        ceremony.id_hex(),
        "73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1"
    );
    assert_eq!(IdCeremony::from_id(&chain, *ceremony.id()), ceremony);
    let account = key_of("dev/account/2");
    let genesis_rules = TxRules::default().for_genesis();
    let build = IdBuilder::for_ceremony(&ceremony, account.address(), 1).unwrap();
    // The protected words are allowed in the genesis block's names.
    let (consensus, node) = proofs(&build, 2);
    let draft = build
        .validator_register(Some("iceroothq"), consensus.clone(), node.clone())
        .unwrap();
    assert_eq!(draft.fee().base_units(), 0);
    assert_eq!(draft.fee_floor().base_units(), 0);
    let signed = draft.sign(&[(0, &account)]).unwrap();
    let read = decodes(&signed, &genesis_rules);
    // Every signature and proof is bound to the ceremony id, and to nothing else.
    let scope = ceremony.signing_scope();
    read.verify_witness(
        &Authentication::from_carried_key(&read).unwrap(),
        &scope,
        &POLICY,
    )
    .unwrap();
    assert!(
        read.verify_witness(
            &Authentication::from_carried_key(&read).unwrap(),
            &chain.signing_scope().unwrap(),
            &POLICY
        )
        .is_err()
    );
    let Operation::ValidatorRegister(body) = &read.unsigned().operation else {
        panic!("not a registration")
    };
    assert!(
        body.consensus
            .verify(
                &POLICY,
                KeyRole::Consensus,
                account.address().as_bytes(),
                1,
                &scope
            )
            .is_ok()
    );
    assert!(
        body.node
            .verify(
                &POLICY,
                KeyRole::Node,
                account.address().as_bytes(),
                1,
                &chain.signing_scope().unwrap()
            )
            .is_err()
    );
    // The same registration on the chain is refused for the name; the payload is another.
    let on_chain = builder(&account, 1);
    assert_eq!(
        name_code(
            on_chain
                .validator_register(Some("iceroothq"), consensus.clone(), node.clone())
                .map(|_| ())
        ),
        "name_forbidden_substring"
    );
    // The same registration in another ceremony is the same transaction with another message
    // to sign.
    let named = build
        .validator_register(Some("validatoraa"), consensus.clone(), node.clone())
        .unwrap();
    let other = IdCeremony::new(&chain, &[1; 32]).unwrap();
    assert_ne!(other.id(), ceremony.id());
    let elsewhere = IdBuilder::for_ceremony(&other, account.address(), 1)
        .unwrap()
        .validator_register(Some("validatoraa"), consensus, node)
        .unwrap();
    assert_eq!(named.id(), elsewhere.id());
    assert_ne!(named.signing_payload(), elsewhere.signing_payload());
    // A name registration and a multisig registration are admitted too; a name still follows
    // the reserved names and the banned list.
    assert!(build.name_register("iceroothq").is_ok());
    assert_eq!(
        name_code(build.name_register("admin").map(|_| ())),
        "name_reserved"
    );
    let members = [
        account.public_key().clone(),
        key_of("vec/m1").public_key().clone(),
    ];
    assert!(build.multisig_register(2, &members).is_ok());
    // Nothing else is, and nothing is paid.
    let to = key_of("vec/bob").address();
    assert!(matches!(
        build.transfer(&[(to, Amount::from_base_units(1))]),
        Err(Error::Problem(BuildProblem::NotInGenesis {
            operation: "TRANSFER"
        }))
    ));
    assert!(matches!(
        build.share_declare(100, 1, to),
        Err(Error::Problem(BuildProblem::NotInGenesis { .. }))
    ));
    let paying = IdBuilder::for_ceremony(&ceremony, account.address(), 1)
        .unwrap()
        .with_fee(Fee::Exact(Amount::from_base_units(1)));
    assert!(matches!(
        paying.name_register("alice"),
        Err(Error::Problem(BuildProblem::GenesisFee))
    ));
    assert!(matches!(
        IdBuilder::for_ceremony(&ceremony, account.address(), 0),
        Err(Error::Problem(BuildProblem::NonceZero))
    ));
}
