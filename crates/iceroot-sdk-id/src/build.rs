//! Building and signing transactions.
//!
//! An [`IdBuilder`] holds what every transaction of one account shares: the chain's signing
//! scope, the rules the decoder reads by, the fee schedule, the sender and its nonce, the memo,
//! the fee choice and the members that will sign. Each operation method returns an [`IdDraft`]:
//! the unsigned transaction, built by Heartwood Core's builder (which writes the body and reads
//! it again, so a body the rules refuse is refused here), with its fee already worked out.
//!
//! The fee is the floor of `fees.md` for the transaction as it will be signed: its length with
//! the witness of the planned members (the account key is carried in member 0's entry when the
//! nonce is 1) and its number of signatures, proofs of possession included. The floor does not
//! depend on the signatures' values, so it is worked out before anything is signed.
//!
//! Signing is split from building. [`IdDraft::signing_payload`] is the one message every member
//! signs; each signer makes its own witness entry with [`IdDraft::witness`], in any order and
//! offline; [`IdDraft::attach`] puts the entries together into the transaction Heartwood Core's
//! decoder accepts. [`IdDraft::sign`] does the three for keys held here.

use heartwood_crypto::transactions::builders::{BuildError, Builder};
use heartwood_crypto::transactions::codec::{
    Memo, Transaction, TransactionId, TxRules, UnsignedTransaction, WITNESS_KEY_LEN,
    WITNESS_SIGNATURE_LEN, Witness,
};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::serialiser::encode_unsigned;
use heartwood_crypto::transactions::types::{Operation, ProvenKey, RotateTarget};
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{AnyPublicKey, AssetId as WireAsset, KeyRole};
use iceroot_sdk_api::v2::{Transaction as HistoryTransaction, TransactionMetadata};
use iceroot_sdk_core::amount::{Amount, AssetId};
use iceroot_sdk_core::profile::{Capability, Profile};

use crate::address::IdAddress;
use crate::amount::{from_wire, to_wire};
use crate::ceremony::IdCeremony;
use crate::chain::IdChain;
use crate::error::{BuildProblem, Error, FeeProblem};
use crate::fee::FeeSchedule;
use crate::key::{MlDsaKey, hex};
use crate::names::NameRules;
use crate::relay::MilestoneFacts;

mod assets;
mod names_validators;

pub use self::assets::{AssetMetadata, NewAsset, TimeLockOutput, memo_names_a_destination};
pub use self::names_validators::ValidatorKey;

/// The bytes of a witness entry besides the signature and the key: the scheme, the member, the
/// key length and the signature length.
const ENTRY_OVERHEAD: usize = 1 + 1 + 2 + 2;

/// The members must be one or more, in increasing order, each below the most the rules allow,
/// at most that many, and member 0 at the account's first transaction.
fn check_signers(members: &[u8], nonce: u64, rules: &TxRules) -> Result<(), BuildProblem> {
    let most = rules.max_witness_entries;
    if members.is_empty()
        || members.len() > usize::from(most)
        || members.iter().any(|member| *member >= most)
        || (nonce == 1 && !members.contains(&0))
    {
        return Err(BuildProblem::Signers);
    }
    Ok(())
}

/// How the fee of a transaction is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fee {
    /// The floor: the least the network accepts.
    #[default]
    Floor,
    /// This fee, which must reach the floor.
    Exact(Amount),
    /// This fee, whatever the floor is. A fee below the floor is refused by every node
    /// (`fee_too_low`); this exists to make that refusal observable and for nothing else.
    Unchecked(Amount),
}

/// The capability of the profile that the operation `kind` needs. The asset group needs none here:
/// what is on there is said by the milestone's switches ([`IdBuilder::with_milestone`]).
fn capability_of(kind: OperationKind) -> Option<Capability> {
    match kind {
        OperationKind::Transfer => Some(Capability::Transfer),
        OperationKind::Burn => Some(Capability::Burn),
        OperationKind::Vote => Some(Capability::Vote),
        OperationKind::SecondKeyRegister => Some(Capability::SecondKey),
        OperationKind::KeyRotate => Some(Capability::KeyRotation),
        OperationKind::MultisigRegister => Some(Capability::Multisig),
        OperationKind::NameRegister | OperationKind::NameClaim => Some(Capability::Names),
        OperationKind::ShareDeclare => Some(Capability::ShareDeclare),
        OperationKind::ValidatorRegister | OperationKind::ValidatorUpdate => {
            Some(Capability::ValidatorRegistration)
        }
        OperationKind::ValidatorResign => Some(Capability::ValidatorResignation),
        _ => None,
    }
}

/// The builder of the transactions of one account at one nonce.
#[derive(Debug, Clone)]
pub struct IdBuilder {
    /// The profile whose capabilities the drafts keep to; `None` for the genesis block, whose
    /// operations are a list of their own.
    profile: Option<Profile>,
    scope: SigningScope,
    rules: TxRules,
    /// `None` for a transaction of the genesis block, which pays no fee.
    fees: Option<FeeSchedule>,
    names: NameRules,
    sender: IdAddress,
    nonce: u64,
    memo: Memo,
    fee: Fee,
    signers: Vec<u8>,
    /// `timeLocks.minEntryWholeUnits` of the milestone, when it is known
    /// ([`IdBuilder::with_milestone`]).
    time_lock_min_whole_units: Option<u64>,
    /// `htlc.minLockBlocks` of the milestone, when it is known ([`IdBuilder::with_milestone`]).
    htlc_min_lock_blocks: Option<u32>,
    /// `burn.minimumAmount` of the milestone, when it is known ([`IdBuilder::with_milestone`]).
    burn_minimum: Option<u128>,
}

impl IdBuilder {
    /// A builder for a transaction of `sender` with `nonce` (the account's next nonce, from 1) on
    /// `chain`, paying fees by `fees`. The chain must have a genesis hash, which the signatures
    /// are bound to ([`IdChain::signing_scope`]).
    ///
    /// The rules are the fresh genesis's: transactions of up to 32,768 bytes, at most 5 witness
    /// entries, votes of 20 to 53 entries (see [`IdBuilder::with_rules`]). The fee is the floor,
    /// the memo empty, and the account key alone signs.
    pub fn new(
        chain: &IdChain,
        fees: FeeSchedule,
        sender: IdAddress,
        nonce: u64,
    ) -> Result<IdBuilder, Error> {
        if nonce == 0 {
            return Err(BuildProblem::NonceZero.into());
        }
        Ok(IdBuilder {
            profile: Some(chain.profile().clone()),
            scope: chain.signing_scope()?,
            rules: TxRules::default(),
            fees: Some(fees),
            names: NameRules::first()?,
            sender,
            nonce,
            memo: Memo::default(),
            fee: Fee::Floor,
            signers: vec![0],
            time_lock_min_whole_units: None,
            htlc_min_lock_blocks: None,
            burn_minimum: None,
        })
    }

    /// A builder for a transaction of the genesis block of `ceremony`: `sender` registers a
    /// validator, a name or a multisig account with `nonce` (1 for an account's first
    /// transaction). Every signature and proof is bound to the ceremony id in place of the
    /// genesis hash, the fee is 0 and no other operation is admitted
    /// ([`BuildProblem::NotInGenesis`]). The substring rule for `iceroot` and `heartwood` is
    /// lifted for names.
    pub fn for_ceremony(
        ceremony: &IdCeremony,
        sender: IdAddress,
        nonce: u64,
    ) -> Result<IdBuilder, Error> {
        if nonce == 0 {
            return Err(BuildProblem::NonceZero.into());
        }
        Ok(IdBuilder {
            profile: None,
            scope: ceremony.signing_scope(),
            rules: TxRules::default().for_genesis(),
            fees: None,
            names: NameRules::first()?,
            sender,
            nonce,
            memo: Memo::default(),
            fee: Fee::Floor,
            signers: vec![0],
            time_lock_min_whole_units: None,
            htlc_min_lock_blocks: None,
            burn_minimum: None,
        })
    }

    /// Whether this builder makes transactions of the genesis block (it has no fee schedule).
    fn in_genesis(&self) -> bool {
        self.fees.is_none()
    }

    /// The same builder with the name rules `names`, the list version in force at the next
    /// block's height ([`NameRules::from_params`]). A builder starts with version 1, the fresh
    /// genesis's; a name registration is judged by the rules before it is built.
    pub fn with_name_rules(mut self, names: NameRules) -> IdBuilder {
        self.names = names;
        self
    }

    /// The same builder with the rules `rules`, the milestone values in force at the next
    /// block's height. The members that will sign are checked against the new rules
    /// ([`BuildProblem::Signers`]).
    pub fn with_rules(mut self, rules: TxRules) -> Result<IdBuilder, Error> {
        check_signers(&self.signers, self.nonce, &rules)?;
        self.rules = if self.in_genesis() {
            rules.for_genesis()
        } else {
            rules
        };
        Ok(self)
    }

    /// The same builder for a network on which the asset release is in force: `seedbed.assets`
    /// of the milestone values at the next block's height ([`crate::relay::milestone_facts`]).
    /// The decoder then reads a transfer of another asset than ROOT, which it refuses otherwise
    /// (`asset_not_accepted`), as every node of a network without the release does. A later
    /// [`IdBuilder::with_rules`] replaces the switch with the rules' own.
    ///
    /// This switches on native assets, their authority and the exit only. The time locks, hash
    /// locks and swaps have their own switches ([`IdBuilder::with_milestone`]).
    ///
    /// It does not change the fee schedule. One that does not state the surcharges of the release
    /// ([`FeeSchedule::with_asset_release`] does) drafts no operation that has one.
    pub fn with_assets(mut self) -> IdBuilder {
        self.rules.seedbed.assets = true;
        self
    }

    /// The same builder under the milestone `facts` of the next block (the node's configuration,
    /// [`crate::relay::milestone_facts`]): the name lists of its `names.listVersion`, when it
    /// sets one; the four switches of the asset release (a time-locked transfer, a hash lock or a
    /// swap is built only where its switch is on, as Heartwood Core's decoder reads it); the
    /// time-lock bounds; `timeLocks.minEntryWholeUnits`, which
    /// [`IdBuilder::check_time_lock_minimum`] reads; and `htlc.minLockBlocks`, which
    /// [`IdBuilder::check_htlc_expiry`] reads. A version of the name lists this release
    /// does not know is refused.
    pub fn with_milestone(mut self, facts: &MilestoneFacts) -> Result<IdBuilder, Error> {
        if let Some(version) = facts.name_list_version {
            self.names = NameRules::for_version(version)?;
        }
        // The asset release's own switch, once on (by `with_assets` or by `facts.assets`), stays on.
        let assets = self.rules.seedbed.assets || facts.assets;
        self.rules.seedbed = facts.seedbed;
        self.rules.seedbed.assets |= assets;
        self.rules.time_locks = facts.time_locks;
        self.time_lock_min_whole_units = facts.time_lock_min_entry_whole_units;
        self.htlc_min_lock_blocks = facts.htlc_min_lock_blocks;
        self.burn_minimum = facts.burn_minimum;
        Ok(self)
    }

    /// The same builder with the memo `text`, at most 255 bytes.
    pub fn with_memo(mut self, text: &str) -> Result<IdBuilder, Error> {
        self.memo = Memo::new(text).map_err(BuildError::Memo)?;
        Ok(self)
    }

    /// The same builder with the fee choice `fee`.
    pub fn with_fee(mut self, fee: Fee) -> IdBuilder {
        self.fee = fee;
        self
    }

    /// The same builder for a transaction signed by `members`: 0 the account key, 1 the second
    /// key, or the indexes of a multisig account's members. The fee is worked out for exactly
    /// these entries, and the witness must be exactly these (see [`IdDraft::attach`]).
    ///
    /// The first transaction of an account (nonce 1) is signed by member 0, whose entry carries
    /// the account key: it must be among the members.
    pub fn with_signers(mut self, members: &[u8]) -> Result<IdBuilder, Error> {
        let mut sorted = members.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != members.len() {
            return Err(BuildProblem::Signers.into());
        }
        check_signers(&sorted, self.nonce, &self.rules)?;
        self.signers = sorted;
        Ok(self)
    }

    /// The proof of possession of the key `key` for the slot `role`, bound to this builder's
    /// sender, nonce and chain: the key signs a message that names all four. The proof goes into
    /// a second key, a key rotation, a validator registration or an update.
    pub fn prove(&self, role: KeyRole, key: &MlDsaKey) -> Result<ProvenKey, Error> {
        let builder = self.heartwood(0)?;
        Ok(key.with_secret(|secret| builder.prove(role, secret))?)
    }

    /// `TRANSFER` of ROOT to each recipient, in the order given: 1 to 256 recipients, each amount
    /// above 0.
    pub fn transfer(&self, outputs: &[(IdAddress, Amount)]) -> Result<IdDraft, Error> {
        let outputs: Vec<_> = outputs
            .iter()
            .map(|(address, amount)| (address.to_wire(), to_wire(*amount)))
            .collect();
        self.draft(|builder| builder.transfer(&outputs))
    }

    /// `TRANSFER` of the asset `asset` to each recipient, in the order given: 1 to 256
    /// recipients, each amount above 0 in the asset's base units. The body is Heartwood Core's
    /// (`docs/spec/assets.md`: the asset id, then the lines of [`IdBuilder::transfer`]); the fee
    /// is in ROOT and its floor is a transfer's. An asset other than ROOT needs
    /// [`IdBuilder::with_assets`]; for ROOT this is [`IdBuilder::transfer`].
    pub fn transfer_asset(
        &self,
        asset: AssetId,
        outputs: &[(IdAddress, Amount)],
    ) -> Result<IdDraft, Error> {
        let asset = WireAsset::from_bytes(asset.to_bytes());
        let outputs: Vec<_> = outputs
            .iter()
            .map(|(address, amount)| (address.to_wire(), to_wire(*amount)))
            .collect();
        self.draft(|builder| builder.transfer_asset(asset, &outputs))
    }

    /// `BURN` of `amount` of ROOT. A ROOT burn has a fee floor of 0 and a minimum amount of
    /// `burn.minimumAmount` (0.02 ROOT): under the milestone's facts
    /// ([`IdBuilder::with_milestone`]) a burn below it is refused here
    /// ([`BuildProblem::BurnBelowMinimum`], the node's `burn_below_minimum`); for another asset
    /// see [`IdBuilder::burn_asset`].
    pub fn burn(&self, amount: Amount) -> Result<IdDraft, Error> {
        self.check_burn_minimum(AssetId::ROOT, amount)?;
        self.draft(|builder| builder.burn(to_wire(amount)))
    }

    /// `BURN` of `amount` base units of `asset`, which leaves the supply for good (a burn of an
    /// asset is counted as burned; to take units to another chain use
    /// [`IdBuilder::asset_exit`]). Another asset than ROOT needs [`IdBuilder::with_assets`]; the
    /// fee is in ROOT and, for another asset, it is the size term alone
    /// (`docs/spec/assets.md` section 2). The asset id of ROOT gives the burn of ROOT.
    pub fn burn_asset(&self, asset: AssetId, amount: Amount) -> Result<IdDraft, Error> {
        self.check_burn_minimum(asset, amount)?;
        let asset = WireAsset::from_bytes(asset.to_bytes());
        self.draft(|builder| builder.burn_asset(asset, to_wire(amount)))
    }

    /// Whether a burn of `amount` of `asset` meets the network's minimum: the node refuses a burn
    /// of ROOT below `burn.minimumAmount` (`burn_below_minimum`), cleanly at submit, after the
    /// holder has signed it, and a burn of another asset has no minimum. The builder reads the
    /// floor from the milestone's facts ([`IdBuilder::with_milestone`], from the node's
    /// configuration), the one number the node itself judges by; without them nothing is checked.
    /// [`IdBuilder::burn`] and [`IdBuilder::burn_asset`] make this check themselves, so a wallet
    /// calls it only to tell the holder early, before the amount is final.
    pub fn check_burn_minimum(&self, asset: AssetId, amount: Amount) -> Result<(), Error> {
        let Some(minimum) = self.burn_minimum else {
            return Ok(());
        };
        if asset.is_root() && amount.base_units() < minimum {
            return Err(BuildProblem::BurnBelowMinimum {
                amount: amount.base_units(),
                minimum,
            }
            .into());
        }
        Ok(())
    }

    /// `VOTE` for the validators named, as (name, basis points). The entries are put in the
    /// name order the wire requires. A vote names 20 to 53 validators, each name 1 to 20 letters
    /// `a-z`, each share 1 to 500 basis points, the shares sum to 10,000 and the body is at most
    /// 1,280 bytes. No entries at all is a withdrawal of the account's vote.
    pub fn vote(&self, entries: &[(&str, u16)]) -> Result<IdDraft, Error> {
        self.draft(|builder| builder.vote(entries))
    }

    /// `SECOND_KEY_REGISTER`: the account's second key, with its proof for
    /// [`KeyRole::Second`] (see [`IdBuilder::prove`]).
    pub fn second_key_register(&self, key: ProvenKey) -> Result<IdDraft, Error> {
        self.draft(|builder| builder.second_key_register(key.clone()))
    }

    /// `KEY_ROTATE` of the account key or the second key, with the new key's proof for the
    /// target's role: [`KeyRole::Account`] or [`KeyRole::Second`].
    pub fn key_rotate(&self, target: RotateTarget, key: ProvenKey) -> Result<IdDraft, Error> {
        self.draft(|builder| builder.key_rotate(target, key.clone()))
    }

    /// `MULTISIG_REGISTER`: the account becomes `threshold` of the `members`, whose order is the
    /// member numbering.
    pub fn multisig_register(
        &self,
        threshold: u8,
        members: &[AnyPublicKey],
    ) -> Result<IdDraft, Error> {
        self.draft(|builder| builder.multisig_register(threshold, members))
    }

    /// Heartwood Core's builder for this account with `fee`.
    fn heartwood(&self, fee: u128) -> Result<Builder<'_>, BuildError> {
        Builder::new(
            self.sender.to_wire(),
            self.nonce,
            heartwood_primitives::amount::Amount::new(fee),
            &self.scope,
            &self.rules,
        )
        .with_memo(self.memo.as_str())
    }

    /// The length of the transaction as it will be signed, and its number of signatures.
    fn signed_size(
        &self,
        unsigned: &UnsignedTransaction<Operation>,
    ) -> Result<(usize, usize), Error> {
        let body = encode_unsigned(unsigned).map_err(BuildError::Refused)?;
        let carried = self.nonce == 1 && self.signers.contains(&0);
        let entries = self.signers.len();
        let witness = 1
            + entries * (ENTRY_OVERHEAD + WITNESS_SIGNATURE_LEN)
            + if carried { WITNESS_KEY_LEN } else { 0 };
        let signatures = entries + unsigned.operation.body_signature_count();
        Ok((body.len() + witness, signatures))
    }

    /// The draft of the operation `make` builds: once with a fee of 0 to learn the size, then
    /// with the fee chosen.
    fn draft<F>(&self, make: F) -> Result<IdDraft, Error>
    where
        F: Fn(&Builder<'_>) -> Result<UnsignedTransaction<Operation>, BuildError>,
    {
        let sized = make(&self.heartwood(0)?)?;
        let (length, signatures) = self.signed_size(&sized)?;
        let kind = sized.operation.kind();
        if let Some(profile) = &self.profile
            && let Some(capability) = capability_of(kind)
        {
            profile.require(capability)?;
        }
        let floor = match &self.fees {
            Some(fees) => fees.floor_of(&sized.operation, length, signatures)?,
            None if kind.allowed_in_genesis() => 0,
            None => {
                return Err(BuildProblem::NotInGenesis {
                    operation: kind.name(),
                }
                .into());
            }
        };
        // The asset group is taken only where its switch is on: the decoder would refuse the
        // signed transaction as `reserved_type`, so the builder says so before anything is signed.
        if kind.feature().is_some() && !self.rules.takes_asset_pair(kind.group(), kind.type_id()) {
            return Err(BuildProblem::NotInForce {
                operation: kind.name(),
            }
            .into());
        }
        // A schedule without the release's surcharges would understate the floor (by 75 ROOT for
        // a new asset), and every node would refuse the signed transaction.
        if !matches!(self.fee, Fee::Unchecked(_))
            && self.fees.as_ref().is_some_and(|fees| !fees.states(kind))
        {
            return Err(FeeProblem::Unset("dynamicFees.addonBytes").into());
        }
        let fee = match self.fee {
            Fee::Floor => floor,
            Fee::Exact(amount) if amount.base_units() >= floor => amount.base_units(),
            Fee::Exact(amount) => {
                return Err(FeeProblem::BelowFloor {
                    floor,
                    fee: amount.base_units(),
                }
                .into());
            }
            Fee::Unchecked(amount) => amount.base_units(),
        };
        if self.in_genesis() && fee != 0 {
            return Err(BuildProblem::GenesisFee.into());
        }
        let unsigned = make(&self.heartwood(fee)?)?;
        let id = unsigned.id().map_err(BuildError::Refused)?;
        Ok(IdDraft {
            unsigned,
            id,
            kind,
            floor,
            length,
            signatures,
            scope: self.scope,
            rules: self.rules.clone(),
            members: self.signers.clone(),
        })
    }
}

/// A transaction built and ready to sign.
#[derive(Debug, Clone)]
pub struct IdDraft {
    unsigned: UnsignedTransaction<Operation>,
    id: TransactionId,
    kind: OperationKind,
    floor: u128,
    length: usize,
    signatures: usize,
    scope: SigningScope,
    rules: TxRules,
    members: Vec<u8>,
}

impl IdDraft {
    /// Heartwood Core's unsigned transaction.
    pub fn unsigned(&self) -> &UnsignedTransaction<Operation> {
        &self.unsigned
    }

    /// The operation.
    pub fn kind(&self) -> OperationKind {
        self.kind
    }

    /// The transaction id: the hash of the unsigned bytes, fixed before anyone signs.
    pub fn id(&self) -> &TransactionId {
        &self.id
    }

    /// The fee.
    pub fn fee(&self) -> Amount {
        Amount::from_base_units(self.unsigned.fee)
    }

    /// The least fee the network accepts for this transaction as it will be signed.
    pub fn fee_floor(&self) -> Amount {
        Amount::from_base_units(self.floor)
    }

    /// The length of the signed transaction in bytes.
    pub fn length(&self) -> usize {
        self.length
    }

    /// The number of signatures the fee floor counts: the witness entries and the proofs of
    /// possession in the body.
    pub fn signature_count(&self) -> usize {
        self.signatures
    }

    /// The members that sign, in increasing order.
    pub fn members(&self) -> &[u8] {
        &self.members
    }

    /// The message every member signs: the signing tag, the chain id, the genesis hash and the
    /// transaction id.
    pub fn signing_payload(&self) -> Vec<u8> {
        heartwood_crypto::transactions::signer::signing_payload(&self.id, &self.scope)
            .as_bytes()
            .to_vec()
    }

    /// The witness entry of `member` made with `key`. The entry carries the public key exactly
    /// when it is member 0 of a transaction with nonce 1.
    pub fn witness(&self, member: u8, key: &MlDsaKey) -> Result<Witness, Error> {
        let carry_key = self.unsigned.nonce == 1 && member == 0;
        key.sign_witness(&self.id, member, carry_key, &self.scope)
    }

    /// Sign with `keys`, given as (member, key), and return the transaction.
    pub fn sign(&self, keys: &[(u8, &MlDsaKey)]) -> Result<IdTransaction, Error> {
        let witnesses = keys
            .iter()
            .map(|(member, key)| self.witness(*member, key))
            .collect::<Result<Vec<_>, _>>()?;
        self.attach(&witnesses)
    }

    /// Put the witness entries together with the unsigned transaction. The entries are put in
    /// increasing member order, and their members must be exactly the ones the fee was worked
    /// out for ([`BuildProblem::WitnessMembers`]); Heartwood Core's decoder then reads the
    /// whole transaction back, and its refusal is [`Error::Build`].
    pub fn attach(&self, witnesses: &[Witness]) -> Result<IdTransaction, Error> {
        let mut entries = witnesses.to_vec();
        entries.sort_by_key(|entry| entry.member);
        let given: Vec<u8> = entries.iter().map(|entry| entry.member).collect();
        if given != self.members {
            return Err(BuildProblem::WitnessMembers {
                planned: self.members.clone(),
                given,
            }
            .into());
        }
        let inner = Transaction::from_parts(&self.unsigned, &entries, &self.rules)
            .map_err(BuildError::Refused)?;
        Ok(IdTransaction { inner })
    }
}

/// A signed transaction: one Heartwood Core's decoder accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdTransaction {
    inner: Transaction<Operation>,
}

impl IdTransaction {
    /// Read a node transaction with `include_raw`. Check the id before returning the decoded
    /// transaction. Use [verify](Self::verify) separately to check the signatures.
    ///
    /// A sealed row returns [Error::SealedTransaction] before any bytes are decoded.
    pub fn decode_history(row: &HistoryTransaction, rules: &TxRules) -> Result<Self, Error> {
        let TransactionMetadata::Transaction(details) = &row.metadata else {
            return Err(Error::InvalidHistoryBytes);
        };
        if details.is_sealed() {
            return Err(Error::SealedTransaction);
        }
        let raw = details.raw.as_deref().ok_or(Error::InvalidHistoryBytes)?;
        let bytes =
            heartwood_primitives::hex::decode(raw).map_err(|_| Error::InvalidHistoryBytes)?;
        let signed = Self::decode(&bytes, rules)?;
        if signed.id_hex() != row.transaction_identifier.hash.to_hex() {
            return Err(Error::InvalidHistoryBytes);
        }
        Ok(signed)
    }

    /// Decode signed `bytes` under `rules`, with Heartwood Core's decoder. For node rows use
    /// [decode_history](Self::decode_history). The `unsigned` field cannot supply signed bytes.
    pub fn decode(bytes: &[u8], rules: &TxRules) -> Result<IdTransaction, Error> {
        Ok(IdTransaction {
            inner: Transaction::decode(bytes, rules)?,
        })
    }

    /// Checks every witness entry against `record` (the account's keys on record, or the key the
    /// first entry carries) in the signing scope of `chain`: the members first, then each
    /// signature. A wallet verifies a transaction it received before it shows it as signed.
    pub fn verify(
        &self,
        chain: &crate::chain::IdChain,
        record: &heartwood_crypto::transactions::verifier::Authentication,
        policy: &heartwood_primitives::mldsa::CrossCheckPolicy,
    ) -> Result<(), Error> {
        crate::key::ensure_self_test()?;
        self.inner
            .verify_witness(record, &chain.signing_scope()?, policy)
            .map_err(|error| BuildProblem::WitnessVerify(error).into())
    }

    /// Heartwood Core's transaction.
    pub fn inner(&self) -> &Transaction<Operation> {
        &self.inner
    }

    /// The wire bytes.
    pub fn bytes(&self) -> &[u8] {
        self.inner.bytes()
    }

    /// The wire bytes in lower-case hexadecimal.
    pub fn to_hex(&self) -> String {
        hex(self.inner.bytes())
    }

    /// The transaction id in lower-case hexadecimal.
    pub fn id_hex(&self) -> String {
        self.inner.id().to_hex()
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the transaction has no bytes (it never has).
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The fee.
    pub fn fee(&self) -> Amount {
        from_wire(heartwood_primitives::amount::Amount::new(
            self.inner.unsigned().fee,
        ))
    }

    /// The number of signatures the fee floor counts.
    pub fn signature_count(&self) -> usize {
        self.inner.signature_count()
    }
}
