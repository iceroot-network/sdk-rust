//! Which of a wallet's keys sign for an account, from the account's record on chain.
//!
//! An account is not always signed by the key its address came from. After a key rotation the
//! account key is another key; with a second key every transaction needs both keys; a multisig
//! account needs a threshold of its members. The node's `accountDetails` answer says which keys
//! the account has (their ids, in the member numbering). [`plan`] checks the record, refuses
//! (`InvalidArgument`) if it is malformed or names a member number or key more than once, and
//! matches it with the keys a wallet holds. It answers the sender and the (member, key) pairs
//! that sign, or refuses (`BuildRefused`, problem `missing-signers`) when the keys held are not
//! enough. Against the chain's confirmed record, a wallet that builds with the plan never makes
//! a transaction the node would refuse as `witness_members`, and a transaction of a rotated
//! account has the account's address as sender, not the address of the key that signs.
//!
//! The record is read at the confirmed height: a key operation still in the pool is not in it, so
//! a wallet reads the details again once the operation is confirmed before it builds the next
//! transaction.

use std::collections::BTreeSet;

use iceroot_sdk::profile::Hrp;
use serde_json::{Value, json};

use super::keys::IdKey;
use super::{hex_encode, parse_address};
use crate::error::{BindingError, Result};

/// The sender and the signers of an account's next transaction: `members` are (member, holder),
/// in increasing member order, where a holder is whatever the caller named a candidate key by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerPlan<H> {
    /// The account's address, as text with the prefix the plan was made for.
    pub address: String,
    /// The members that sign and the candidate that holds each one's key.
    pub members: Vec<(u8, H)>,
    /// The state of the account's record: `none`, `key`, `key_and_second` or `multisig`.
    pub state: String,
    /// The account's confirmed nonce (`nonce` of the details), when the details state it: the
    /// nonce a swap offer of the account names.
    pub confirmed_nonce: Option<u64>,
}

impl<H> SignerPlan<H> {
    /// The member numbers, in increasing order: the builder's `signers` option.
    pub fn member_numbers(&self) -> Vec<u8> {
        self.members.iter().map(|(member, _)| *member).collect()
    }

    /// The builder's options for the signers: a JSON object with the `signers` member, or
    /// `None` when the account key alone signs (the builder's default).
    pub fn signers_option(&self) -> Option<Value> {
        let members = self.member_numbers();
        (members != [0]).then(|| json!({ "signers": members }))
    }
}

fn missing(needed: &str, state: &str) -> BindingError {
    BindingError::with_details(
        "BuildRefused",
        format!(
            "the keys held do not sign for this account ({state}): {needed}; nothing was built"
        ),
        json!({ "problem": "missing-signers", "state": state, "needed": needed }),
    )
}

fn key_id_of(key: &IdKey) -> Result<String> {
    Ok(hex_encode(&key.key()?.key_id().0))
}

fn lower(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::to_ascii_lowercase)
}

/// Matches the `candidates` (a holder and its key each) with the record of an account.
/// `details` is the decoded `accountDetails` answer: a JSON object with `address`,
/// `authentication` and optional `nonce` (the other members are not read). The plan's address is
/// the account's, and its members the signers for the account's state:
///
/// - `none` (no key on record, the account's first transaction): the candidate whose own address
///   is the account's, as member 0;
/// - `key`: the candidate with the account key's id, as member 0 (the key of a rotation, whose
///   address is another);
/// - `key_and_second`: the candidates with the account key's id (member 0) and the second key's
///   id (member 1), both;
/// - `multisig`: the candidates with the ids of the members, the threshold's worth of them,
///   lowest member numbers first.
pub fn plan<H: Copy>(details: &str, hrp: Hrp, candidates: &[(H, &IdKey)]) -> Result<SignerPlan<H>> {
    let details: Value = serde_json::from_str(details)
        .map_err(super::bad_answer("the account details are not JSON"))?;
    let address = details
        .get("address")
        .and_then(Value::as_str)
        .ok_or_else(|| BindingError::argument("the account details have no address"))?;
    let address = parse_address(hrp, address)?.to_text(hrp);
    let record = details
        .get("authentication")
        .filter(|record| record.is_object())
        .ok_or_else(|| BindingError::argument("the account details have no authentication"))?;
    let state = record
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| BindingError::argument("the authentication has no state"))?
        .to_owned();

    let ids = candidates
        .iter()
        .map(|(holder, key)| Ok((*holder, key_id_of(key)?, *key)))
        .collect::<Result<Vec<_>>>()?;
    let holder_of = |id: &str| {
        ids.iter()
            .find(|(_, candidate, _)| candidate == id)
            .map(|(holder, _, _)| *holder)
    };
    let id_of = |member: &str| {
        lower(record.get(member)).ok_or_else(|| {
            BindingError::argument(format!("the authentication of this state has no {member}"))
        })
    };

    let members = match state.as_str() {
        "none" => {
            let own = ids
                .iter()
                .find(|(_, _, key)| key.address(hrp).is_ok_and(|own| own == address))
                .map(|(holder, _, _)| *holder)
                .ok_or_else(|| missing("the key of this address", &state))?;
            vec![(0, own)]
        }
        "key" => {
            let holder =
                holder_of(&id_of("key_id")?).ok_or_else(|| missing("the account key", &state))?;
            vec![(0, holder)]
        }
        "key_and_second" => {
            let account_id = id_of("key_id")?;
            let second_id = id_of("second_key_id")?;
            if account_id == second_id {
                return Err(BindingError::argument(
                    "the account key and the second key are the same key",
                ));
            }
            let account = holder_of(&account_id)
                .ok_or_else(|| missing("the account key and the second key", &state))?;
            let second = holder_of(&second_id)
                .ok_or_else(|| missing("the account key and the second key", &state))?;
            vec![(0, account), (1, second)]
        }
        "multisig" => {
            let threshold = record
                .get("threshold")
                .and_then(Value::as_u64)
                .and_then(|threshold| usize::try_from(threshold).ok())
                .filter(|threshold| *threshold > 0)
                .ok_or_else(|| BindingError::argument("the authentication has no threshold"))?;
            let listed = record
                .get("members")
                .and_then(Value::as_array)
                .ok_or_else(|| BindingError::argument("the authentication has no members"))?;
            let mut seen_members = BTreeSet::new();
            let mut seen_ids = BTreeSet::new();
            let mut held = Vec::new();
            for entry in listed {
                let member = entry
                    .get("member")
                    .and_then(Value::as_u64)
                    .and_then(|member| u8::try_from(member).ok())
                    .ok_or_else(|| BindingError::argument("a member has no number"))?;
                let id = lower(entry.get("key_id"))
                    .ok_or_else(|| BindingError::argument("a member has no key id"))?;
                if !seen_members.insert(member) {
                    return Err(BindingError::argument("a member number appears twice"));
                }
                let holder = holder_of(&id);
                if !seen_ids.insert(id) {
                    return Err(BindingError::argument("a member key id appears twice"));
                }
                if let Some(holder) = holder {
                    held.push((member, holder));
                }
            }
            held.sort_by_key(|(member, _)| *member);
            if held.len() < threshold {
                return Err(missing(
                    &format!("{threshold} of the members' keys, {} held", held.len()),
                    &state,
                ));
            }
            held.truncate(threshold);
            held
        }
        other => {
            return Err(BindingError::with_details(
                "InvalidArgument",
                "the authentication state is not one this release knows",
                json!({ "state": iceroot_sdk::api::node_text(other) }),
            ));
        }
    };
    // The details of the node state it as a decimal string; a number is read as well.
    let confirmed_nonce = match details.get("nonce") {
        Some(Value::String(text)) => Some(text.parse::<u64>().map_err(|_| {
            BindingError::argument("the nonce of the account details is not a decimal number")
        })?),
        Some(Value::Number(number)) => number.as_u64(),
        _ => None,
    };
    Ok(SignerPlan {
        address,
        members,
        state,
        confirmed_nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> IdKey {
        IdKey::from_seed(&mut [seed; 32]).unwrap()
    }

    fn id(key: &IdKey) -> String {
        key_id_of(key).unwrap()
    }

    fn account(authentication: Value) -> String {
        json!({
            "address": key(1).address(Hrp::Tice).unwrap(),
            "authentication": authentication,
        })
        .to_string()
    }

    #[test]
    fn an_account_without_a_key_on_record_is_signed_by_the_key_of_its_address() {
        let (own, other) = (key(1), key(2));
        let details = account(json!({ "state": "none" }));
        let plan = plan(&details, Hrp::Tice, &[(7u32, &other), (8, &own)]).unwrap();
        assert_eq!(plan.members, vec![(0, 8)]);
        assert_eq!(plan.signers_option(), None);
        let refused = super::plan(&details, Hrp::Tice, &[(7u32, &other)]).unwrap_err();
        assert_eq!(refused.code(), "BuildRefused");
        assert_eq!(refused.details()["problem"], "missing-signers");
    }

    #[test]
    fn a_rotated_account_is_signed_by_its_new_key_and_keeps_its_address() {
        let (old, new) = (key(1), key(2));
        let details = account(json!({ "state": "key", "key_id": id(&new) }));
        let plan = plan(&details, Hrp::Tice, &[(1u32, &old), (2, &new)]).unwrap();
        assert_eq!(plan.members, vec![(0, 2)]);
        assert_eq!(plan.address, old.address(Hrp::Tice).unwrap());
        // The old key is no longer the account key.
        assert!(super::plan(&details, Hrp::Tice, &[(1u32, &old)]).is_err());
    }

    #[test]
    fn a_second_key_needs_both_keys_in_their_members() {
        let (account_key, second) = (key(1), key(3));
        let details = account(json!({
            "state": "key_and_second",
            "key_id": id(&account_key),
            "second_key_id": id(&second),
        }));
        let both = plan(&details, Hrp::Tice, &[(1u32, &second), (2, &account_key)]).unwrap();
        assert_eq!(both.members, vec![(0, 2), (1, 1)]);
        assert_eq!(both.signers_option(), Some(json!({ "signers": [0, 1] })));
        let refused = super::plan(&details, Hrp::Tice, &[(2u32, &account_key)]).unwrap_err();
        assert_eq!(refused.details()["problem"], "missing-signers");
    }

    #[test]
    fn a_multisig_account_needs_a_threshold_of_its_members() {
        let keys = [key(4), key(5), key(6)];
        let details = account(json!({
            "state": "multisig",
            "threshold": 2,
            "members": [
                { "member": 0, "key_id": id(&keys[0]) },
                { "member": 1, "key_id": id(&keys[1]) },
                { "member": 2, "key_id": id(&keys[2]) },
            ],
        }));
        let held = [(10u32, &keys[2]), (11, &keys[0]), (12, &keys[1])];
        // The lowest two members sign, whatever order the keys are held in.
        let plan = plan(&details, Hrp::Tice, &held).unwrap();
        assert_eq!(plan.members, vec![(0, 11), (1, 12)]);
        let one = super::plan(&details, Hrp::Tice, &[(10u32, &keys[2])]).unwrap_err();
        assert_eq!(one.details()["problem"], "missing-signers");
        let skip = super::plan(&details, Hrp::Tice, &[(10u32, &keys[2]), (11, &keys[0])]).unwrap();
        assert_eq!(skip.members, vec![(0, 11), (2, 10)]);
    }

    #[test]
    fn an_unknown_state_stays_in_the_details() {
        let details = account(json!({ "state": "future" }));
        let error = plan::<u32>(&details, Hrp::Tice, &[]).unwrap_err();
        assert_eq!(error.code(), "InvalidArgument");
        assert!(!error.message().contains("future"));
        assert_eq!(error.details()["state"], "future");
    }

    #[test]
    fn details_that_are_not_an_account_record_are_refused() {
        let own = key(1);
        for text in [
            "nope",
            "{}",
            r#"{"address":"tice1x"}"#,
            &json!({ "address": own.address(Hrp::Tice).unwrap() }).to_string(),
            &account(json!({ "state": "future" })),
            &account(json!({ "state": "key" })),
        ] {
            assert!(plan(text, Hrp::Tice, &[(1u32, &own)]).is_err(), "{text}");
        }
        // An address of another network is refused.
        assert!(
            plan(
                &account(json!({ "state": "none" })),
                Hrp::Ice,
                &[(1u32, &own)]
            )
            .is_err()
        );
    }

    #[test]
    fn a_multisig_record_with_a_repeated_member_number_is_refused() {
        let keys = [key(4), key(5), key(6), key(7)];
        let repeated = account(json!({
            "state": "multisig",
            "threshold": 2,
            "members": [
                { "member": 0, "key_id": id(&keys[0]) },
                { "member": 1, "key_id": id(&keys[1]) },
                { "member": 2, "key_id": id(&keys[2]) },
                { "member": 2, "key_id": id(&keys[3]) },
            ],
        }));
        for held in [
            &[(12u32, &keys[2])][..],
            &[(12u32, &keys[2]), (13, &keys[3])],
            &[(10u32, &keys[0]), (11, &keys[1])],
            &[(10u32, &keys[0]), (11, &keys[1]), (12, &keys[2])],
        ] {
            let err = plan(&repeated, Hrp::Tice, held).unwrap_err();
            assert_eq!(err.code(), "InvalidArgument");
        }
        // A record with distinct member numbers gives the same plan as before.
        let valid = account(json!({
            "state": "multisig",
            "threshold": 2,
            "members": [
                { "member": 0, "key_id": id(&keys[0]) },
                { "member": 1, "key_id": id(&keys[1]) },
                { "member": 2, "key_id": id(&keys[2]) },
                { "member": 3, "key_id": id(&keys[3]) },
            ],
        }));
        let expected = plan(
            &valid,
            Hrp::Tice,
            &[(13u32, &keys[3]), (10, &keys[0]), (12, &keys[2])],
        )
        .unwrap();
        assert_eq!(expected.members, vec![(0, 10), (2, 12)]);
        assert_eq!(
            expected.signers_option(),
            Some(json!({ "signers": [0, 2] }))
        );
    }

    #[test]
    fn a_multisig_record_with_a_repeated_member_key_id_is_refused() {
        let keys = [key(4), key(5), key(6)];
        let lower_id = id(&keys[0]);
        let upper_id = lower_id.to_ascii_uppercase();
        assert_ne!(lower_id, upper_id);

        let mixed_case = account(json!({
            "state": "multisig",
            "threshold": 2,
            "members": [
                { "member": 0, "key_id": lower_id },
                { "member": 1, "key_id": upper_id },
                { "member": 2, "key_id": id(&keys[1]) },
                { "member": 3, "key_id": id(&keys[2]) },
            ],
        }));
        for held in [
            &[(10u32, &keys[0])][..],
            &[(11u32, &keys[1])],
            &[(11u32, &keys[1]), (12, &keys[2])],
            &[(10u32, &keys[0]), (11, &keys[1]), (12, &keys[2])],
        ] {
            let err = plan(&mixed_case, Hrp::Tice, held).unwrap_err();
            assert_eq!(err.code(), "InvalidArgument");
        }

        let exact_lower = account(json!({
            "state": "multisig",
            "threshold": 2,
            "members": [
                { "member": 0, "key_id": id(&keys[1]) },
                { "member": 1, "key_id": id(&keys[2]) },
                { "member": 2, "key_id": id(&keys[0]) },
                { "member": 3, "key_id": id(&keys[0]) },
            ],
        }));
        for held in [
            &[(10u32, &keys[0])][..],
            &[(11u32, &keys[1]), (12, &keys[2])],
        ] {
            let err = plan(&exact_lower, Hrp::Tice, held).unwrap_err();
            assert_eq!(err.code(), "InvalidArgument");
        }

        // Distinct member key ids, including mixed case, give the same plan as before.
        let valid = account(json!({
            "state": "multisig",
            "threshold": 2,
            "members": [
                { "member": 0, "key_id": upper_id },
                { "member": 1, "key_id": id(&keys[1]) },
                { "member": 2, "key_id": id(&keys[2]) },
            ],
        }));
        let expected = plan(&valid, Hrp::Tice, &[(12u32, &keys[2]), (10, &keys[0])]).unwrap();
        assert_eq!(expected.members, vec![(0, 10), (2, 12)]);
        assert_eq!(
            expected.signers_option(),
            Some(json!({ "signers": [0, 2] }))
        );
    }

    #[test]
    fn a_second_key_record_with_one_key_for_both_is_refused() {
        let (account_key, other) = (key(1), key(3));
        let lower_id = id(&account_key);
        let upper_id = lower_id.to_ascii_uppercase();
        assert_ne!(lower_id, upper_id);

        for second_key_id in [&lower_id, &upper_id] {
            let repeated = account(json!({
                "state": "key_and_second",
                "key_id": lower_id,
                "second_key_id": second_key_id,
            }));
            for held in [
                &[(1u32, &account_key)][..],
                &[(1u32, &account_key), (2, &other)],
                &[(2u32, &other)],
                &[],
            ] {
                let err = plan(&repeated, Hrp::Tice, held).unwrap_err();
                assert_eq!(err.code(), "InvalidArgument");
            }
        }

        // Distinct account and second keys, including mixed case, give the same plan as before.
        let valid = account(json!({
            "state": "key_and_second",
            "key_id": lower_id,
            "second_key_id": id(&other).to_ascii_uppercase(),
        }));
        let expected = plan(&valid, Hrp::Tice, &[(2u32, &other), (1, &account_key)]).unwrap();
        assert_eq!(expected.members, vec![(0, 1), (1, 2)]);
        assert_eq!(
            expected.signers_option(),
            Some(json!({ "signers": [0, 1] }))
        );
    }
}
