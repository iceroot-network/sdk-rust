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

/// The two facts beyond an operation's kind that decide its fee floor
/// ([`FeeSchedule::floor_detailed`]).
///
/// The floor of an operation is decided by its kind alone, except for two: a `BURN` is free when
/// the asset is ROOT and pays the size term alone when it is any other asset, and a
/// `TIME_LOCK_TRANSFER` pays its surcharge once per entry (`docs/spec/assets.md`, sections 2
/// and 8). The default is what the kind-only [`FeeSchedule::floor`] assumes: a ROOT burn and one
/// entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorDetail {
    /// For a `BURN`: whether the burned asset is ROOT. Ignored for every other kind.
    pub burns_root: bool,
    /// For a `TIME_LOCK_TRANSFER`: its number of entries (0 counts as 1). Ignored for every other
    /// kind.
    pub entries: u32,
}

impl Default for FloorDetail {
    fn default() -> FloorDetail {
        FloorDetail {
            burns_root: true,
            entries: 1,
        }
    }
}

impl FloorDetail {
    /// The facts of `operation`.
    pub fn of(operation: &Operation) -> FloorDetail {
        match operation {
            Operation::Burn(burn) => FloorDetail {
                burns_root: burn.asset_id == ROOT_ASSET,
                ..FloorDetail::default()
            },
            Operation::TimeLockTransfer(transfer) => FloorDetail {
                entries: transfer.units(),
                ..FloorDetail::default()
            },
            _ => FloorDetail::default(),
        }
    }
}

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

    /// The surcharge that this schedule states for `kind`, a stated 0 included; `None` when it states
    /// none, where [`FeeSchedule::addon_bytes`] reads 0.
    pub fn stated_addon_bytes(&self, kind: OperationKind) -> Option<u64> {
        addon_key(kind)
            .and_then(|key| self.addon_bytes.get(key))
            .copied()
    }

    /// Whether the floor this schedule gives for `kind` can be the network's. It cannot where the
    /// asset release puts a surcharge on the operation ([`FeeSchedule::with_asset_release`]) and
    /// this schedule does not state one: [`FeeSchedule::addon_bytes`] then reads 0. A stated 0 is
    /// a value like any other.
    pub(crate) fn states(&self, kind: OperationKind) -> bool {
        addon_key(kind).is_none_or(|key| {
            self.addon_bytes.contains_key(key)
                || !AssetFeeKey::ALL
                    .iter()
                    .any(|fee| fee.name() == key && fee.release_surcharge_root() != 0)
        })
    }

    /// The least fee in base units of the transaction that carries `operation`, `length` bytes
    /// long with `signatures` signatures: [`FeeSchedule::floor`] of its kind, except where the
    /// operation and not only its kind decides. A `BURN` of an asset other than ROOT pays the
    /// size term alone (its surcharge is 0), where a ROOT `BURN` has a floor of 0, and a
    /// `TIME_LOCK_TRANSFER` pays its surcharge once per entry
    /// (`docs/spec/assets.md`, sections 2 and 8). This is the floor the node judges by.
    pub fn floor_of(
        &self,
        operation: &Operation,
        length: usize,
        signatures: usize,
    ) -> Result<u128, FeeProblem> {
        self.floor_detailed(
            operation.kind(),
            &FloorDetail::of(operation),
            length,
            signatures,
        )
    }

    /// The least fee in base units of a transaction of `kind` that is `length` bytes long with
    /// `signatures` signatures, where `detail` states the two facts that decide the floor beyond
    /// the kind (see [`FloorDetail`]). It is [`FeeSchedule::floor_of`] for a caller that has the
    /// kind and the facts but not the operation, such as a wallet that asks before it builds.
    pub fn floor_detailed(
        &self,
        kind: OperationKind,
        detail: &FloorDetail,
        length: usize,
        signatures: usize,
    ) -> Result<u128, FeeProblem> {
        let (addon, times) = match kind {
            OperationKind::Burn if !detail.burns_root => (0, 1),
            OperationKind::TimeLockTransfer => (
                u128::from(self.addon_bytes(OperationKind::TimeLockTransfer)),
                u128::from(detail.entries.max(1)),
            ),
            other => {
                if addon_key(other).is_none() {
                    return Ok(0);
                }
                (u128::from(self.addon_bytes(other)), 1)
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
    /// `signatures` signatures, by the kind alone. It is 0 for a ROOT burn and a validator
    /// resignation.
    ///
    /// This is not the floor of every transaction of its kind: for a `BURN` it is the ROOT burn's
    /// floor (0), though a burn of any other asset pays the size term, and for a
    /// `TIME_LOCK_TRANSFER` it counts one entry, though the surcharge is paid once per entry. A
    /// caller that reserves or sets a fee for either operation uses [`FeeSchedule::floor_of`] (with
    /// the operation) or [`FeeSchedule::floor_detailed`] (with the facts): they never understate
    /// it.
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
