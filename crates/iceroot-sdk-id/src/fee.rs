//! The fee floor: what a transaction must pay at least.
//!
//! The floor is `(addonBytes[type] x units + ceil(size / 2)) x minFee` with
//! `size = max(len(T) - witnessAllowance x w, 0)`, where `len(T)` is the length of the whole
//! transaction, `w` the number of ML-DSA-65 signatures in it (witness entries, proofs of
//! possession in the body and the entries of a name claim's authorization), and `minFee`,
//! `witnessAllowance` and the `addonBytes` of each operation are values of the milestone in force.
//! A ROOT burn and a validator resignation have a floor of 0. The arithmetic is Heartwood Core's
//! ([`fee_floor`]), in checked 128-bit integers.
//!
//! A [`FeeSchedule`] holds the three kinds of value. The application takes them from the node's
//! configuration (the milestone in force at the next block's height) and passes them to the
//! builder; nothing here assumes a network's values. [`FeeSchedule::first_milestone`] has the
//! values the specification states for the first milestone entry, for tests and for a network
//! that keeps them.

use std::collections::BTreeMap;

use heartwood_crypto::assets::fees::{AssetFeeKey, addon_bytes_for, root_to_base_units};
use heartwood_crypto::managers::Params;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{Operation, ROOT_ASSET};
use heartwood_crypto::utils::fee_floor::{FeeError, addon_key, fee_floor, fee_floor_times};

use crate::error::FeeProblem;

/// The largest surcharge the configuration allows: 2^40 bytes.
pub const MAX_ADDON_BYTES: u64 = 1 << 40;

/// The values the fee floor is computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeSchedule {
    min_fee: u128,
    witness_allowance: u64,
    addon_bytes: BTreeMap<&'static str, u64>,
}

impl FeeSchedule {
    /// A schedule with the base rate `min_fee` (base units per unit of the formula, above 0) and
    /// `witness_allowance` free bytes per signature. Every operation starts with a surcharge of 0.
    pub fn new(min_fee: u128, witness_allowance: u64) -> Result<FeeSchedule, FeeProblem> {
        if min_fee == 0 {
            return Err(FeeProblem::MinFeeZero);
        }
        Ok(FeeSchedule {
            min_fee,
            witness_allowance,
            addon_bytes: BTreeMap::new(),
        })
    }

    /// The same schedule with `bytes` of surcharge for `kind`: at most 2^40, the range the
    /// configuration allows ([`FeeProblem::AddonRange`]). A burn, a resignation and the genesis
    /// issuance have no surcharge to set ([`FeeProblem::NoSurcharge`]).
    pub fn with_addon_bytes(mut self, kind: OperationKind, bytes: u64) -> Result<Self, FeeProblem> {
        let key = addon_key(kind).ok_or(FeeProblem::NoSurcharge)?;
        if bytes > MAX_ADDON_BYTES {
            return Err(FeeProblem::AddonRange);
        }
        self.addon_bytes.insert(key, bytes);
        Ok(self)
    }

    /// The same schedule with the surcharges of the asset release (`docs/spec/assets.md`, section
    /// 8) at this schedule's base rate: 75 ROOT to create an asset; 1 ROOT for a metadata update,
    /// each authority operation, each entry of a time-locked transfer and a hash lock; none for
    /// claims, refunds, swaps and exits. A network's own entry sets its values: use
    /// [`FeeSchedule::from_params`] for those. A base rate at which a surcharge is not a whole
    /// number of bytes is [`FeeProblem::AddonRange`].
    pub fn with_asset_release(mut self) -> Result<FeeSchedule, FeeProblem> {
        for key in AssetFeeKey::ALL {
            let base_units =
                root_to_base_units(key.release_surcharge_root()).ok_or(FeeProblem::Overflow)?;
            let bytes =
                addon_bytes_for(base_units, self.min_fee).map_err(|_| FeeProblem::AddonRange)?;
            self.addon_bytes.insert(key.name(), bytes);
        }
        Ok(self)
    }

    /// The values of the milestone `params` (as the node's configuration gives them).
    /// A value the milestone does not set is [`FeeProblem::Unset`]; an operation it does not name
    /// has a surcharge of 0.
    pub fn from_params(params: &Params) -> Result<FeeSchedule, FeeProblem> {
        let min_fee = params
            .min_fee
            .ok_or(FeeProblem::Unset("dynamicFees.minFee"))?;
        let allowance = params
            .witness_allowance
            .ok_or(FeeProblem::Unset("dynamicFees.witnessAllowance"))?;
        let mut schedule = FeeSchedule::new(min_fee, u64::from(allowance))?;
        // The thirteen surcharges of the asset release are set by a milestone that carries it; a
        // milestone without them leaves them out, and none is applied.
        for kind in OperationKind::ALL.into_iter().chain(OperationKind::ASSETS) {
            if let Some(key) = addon_key(kind)
                && let Some(bytes) = params.addon_bytes(key)
            {
                schedule = schedule.with_addon_bytes(kind, bytes)?;
            }
        }
        Ok(schedule)
    }

    /// The values of the first milestone entry: a base rate of 3.125 x 10^13, an allowance of
    /// 3,000 bytes per signature and the surcharges of the specification's table. A network's
    /// entry sets its own values; use [`FeeSchedule::from_params`] for those.
    pub fn first_milestone() -> FeeSchedule {
        const SURCHARGES: [(OperationKind, u64); 10] = [
            (OperationKind::Transfer, 85),
            (OperationKind::SecondKeyRegister, 99),
            (OperationKind::KeyRotate, 99),
            (OperationKind::MultisigRegister, 16),
            (OperationKind::Vote, 98),
            (OperationKind::ValidatorUpdate, 0),
            (OperationKind::ValidatorRegister, 8_000_000),
            (OperationKind::NameRegister, 4_000_000),
            (OperationKind::NameClaim, 4_000_000),
            (OperationKind::ShareDeclare, 800_000),
        ];
        let addon_bytes = SURCHARGES
            .into_iter()
            .filter_map(|(kind, bytes)| addon_key(kind).map(|key| (key, bytes)))
            .collect();
        FeeSchedule {
            min_fee: 31_250_000_000_000,
            witness_allowance: 3_000,
            addon_bytes,
        }
    }

    /// The base rate.
    pub const fn min_fee(&self) -> u128 {
        self.min_fee
    }

    /// The free bytes per signature.
    pub const fn witness_allowance(&self) -> u64 {
        self.witness_allowance
    }

    /// The surcharge of `kind` in bytes: 0 when none is set or the operation has none.
    pub fn addon_bytes(&self, kind: OperationKind) -> u64 {
        addon_key(kind)
            .and_then(|key| self.addon_bytes.get(key))
            .copied()
            .unwrap_or(0)
    }

    /// The least fee in base units of the transaction that carries `operation`, `length` bytes
    /// long with `signatures` signatures: [`FeeSchedule::floor`] of its kind, except where the
    /// operation and not only its kind decides. A `BURN` of an asset other than ROOT pays the
    /// size term alone (its surcharge is 0), where a ROOT `BURN` has a floor of 0, and a
    /// `TIME_LOCK_TRANSFER` pays its surcharge once per entry
    /// (`docs/spec/assets.md`, sections 2 and 8).
    pub fn floor_of(
        &self,
        operation: &Operation,
        length: usize,
        signatures: usize,
    ) -> Result<u128, FeeProblem> {
        let (addon, times) = match operation {
            Operation::Burn(burn) if burn.asset_id != ROOT_ASSET => (0, 1),
            Operation::TimeLockTransfer(transfer) => (
                u128::from(self.addon_bytes(OperationKind::TimeLockTransfer)),
                u128::from(transfer.units().max(1)),
            ),
            other => {
                let kind = other.kind();
                if addon_key(kind).is_none() {
                    return Ok(0);
                }
                (u128::from(self.addon_bytes(kind)), 1)
            }
        };
        fee_floor_times(
            u64::try_from(length).unwrap_or(u64::MAX),
            u64::try_from(signatures).unwrap_or(u64::MAX),
            self.witness_allowance,
            addon,
            times,
            self.min_fee,
        )
        .map_err(|error| match error {
            FeeError::AmountOverflow => FeeProblem::Overflow,
            FeeError::Unset(key) => FeeProblem::Unset(key),
        })
    }

    /// The least fee in base units of a transaction of `kind` that is `length` bytes long with
    /// `signatures` signatures. It is 0 for a ROOT burn and a validator resignation.
    pub fn floor(
        &self,
        kind: OperationKind,
        length: usize,
        signatures: usize,
    ) -> Result<u128, FeeProblem> {
        if addon_key(kind).is_none() {
            return Ok(0);
        }
        fee_floor(
            u64::try_from(length).unwrap_or(u64::MAX),
            u64::try_from(signatures).unwrap_or(u64::MAX),
            self.witness_allowance,
            u128::from(self.addon_bytes(kind)),
            self.min_fee,
        )
        .map_err(|error| match error {
            FeeError::AmountOverflow => FeeProblem::Overflow,
            FeeError::Unset(key) => FeeProblem::Unset(key),
        })
    }
}
