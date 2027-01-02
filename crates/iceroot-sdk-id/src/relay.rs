//! The chain an ID profile is bound to, as the node API client (`iceroot_sdk_api::v2`) needs it,
//! and the fee floor read from the node's configuration.
//!
//! The client holds each relay to a [`ChainPin`]: [`pin_of_profile`] takes it from the profile's
//! options (the values the validated constructors checked), [`pin_of_chain`] from a loaded
//! [`IdChain`]. [`check_configuration`] holds a relay's checked configuration to an [`IdChain`]
//! once more (address prefix, network name), [`fee_schedule`] reads the fee floor from the
//! milestone the configuration states, with the same code the builders use, and
//! [`milestone_facts`] reads from it which features of the asset release are on and the name lists' version, and [`tx_rules`] the rules the node's decoder reads a transaction by.

use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::assets::fields::Decimals;
use heartwood_crypto::managers::seedbed::entry_minimum;
use heartwood_crypto::managers::{Milestones, SeedbedFeatures};
use heartwood_crypto::transactions::codec::{TxRules, VoteLimits};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::utils::fee_floor::addon_key;
use heartwood_primitives::address::Hrp as WireHrp;
use iceroot_sdk_api::v2::{AccountDetails, ChainPin, Configuration, Fees, Transaction};
use iceroot_sdk_core::profile::{Capability, Profile};
use serde_json::{Map, Value, json};

use crate::chain::IdChain;
use crate::error::{BuildProblem, ChainProblem, Error, FeeProblem};
use crate::fee::{FeeSchedule, FloorDetail};

const CHAIN_ID_REASON: &str = "a chain id is a decimal number from 1 to 2^64 - 1";

/// The profile pins its address prefix on every configuration read and learns any missing
/// chain id or genesis hash from the first relay it checks.
pub fn pin_of_profile(profile: &Profile) -> Result<ChainPin, Error> {
    profile.require(Capability::Connect)?;
    pin(
        profile,
        profile.chain().pinned_chain_id()?,
        profile.chain().pinned_genesis_hash()?,
    )
}

/// The pin of a loaded chain: its chain id and, if it has a genesis, its genesis hash.
pub fn pin_of_chain(chain: &IdChain) -> Result<ChainPin, Error> {
    chain.profile().require(Capability::Connect)?;
    pin(
        chain.profile(),
        Some(chain.chain_id()),
        chain.genesis_hash(),
    )
}

fn pin(
    profile: &Profile,
    chain_id: Option<u64>,
    genesis_hash: Option<[u8; 32]>,
) -> Result<ChainPin, Error> {
    let pin = ChainPin::new(chain_id, genesis_hash).map_err(|_| {
        iceroot_sdk_core::Error::InvalidProfile {
            reason: CHAIN_ID_REASON,
        }
    })?;
    Ok(match profile.chain().hrp {
        Some(prefix) => pin.with_address_prefix(prefix.as_str()),
        None => pin,
    })
}

/// Whether `configuration` is the configuration of `chain`: its chain id and genesis hash
/// (`IdChain::check_identity`), its network name, address prefix and epoch. The ceremony id is
/// not compared: it is made from the ceremony's nonce, which a network description does not
/// carry.
pub fn check_configuration(chain: &IdChain, configuration: &Configuration) -> Result<(), Error> {
    chain.profile().require(Capability::Connect)?;
    chain.check_identity(
        configuration.chain_id,
        configuration.genesis_hash.as_bytes(),
    )?;
    if configuration.hrp != chain.hrp().as_str() {
        return Err(ChainProblem::Prefix {
            expected: chain.hrp().as_str(),
            actual: hrp_of(&configuration.hrp).map_or("an unknown prefix", WireHrp::as_str),
        }
        .into());
    }
    if configuration.network != chain.name() {
        return Err(ChainProblem::NetworkName.into());
    }
    let network = chain.network();
    if configuration.epoch != network.epoch
        || configuration.epoch_unix != u64::from(network.epoch_seconds)
    {
        return Err(ChainProblem::Epoch.into());
    }
    Ok(())
}

/// The address prefix a configuration names.
fn hrp_of(text: &str) -> Option<WireHrp> {
    match text {
        "ice" => Some(WireHrp::Ice),
        "tice" => Some(WireHrp::Tice),
        _ => None,
    }
}

/// The fee floor the node's configuration states: the milestone in force at the tip, read with
/// [`FeeSchedule::from_params`].
///
/// The values are those of the tip. The next block is judged by the next milestone when the
/// configuration names one at the next height (`next_milestone`): a builder that is about to
/// sign across a milestone reads `/network/fees` and the configuration again.
pub fn fee_schedule(configuration: &Configuration) -> Result<FeeSchedule, Error> {
    Ok(FeeSchedule::from_params(
        tip_milestone(configuration)?.at(1),
    )?)
}

/// The milestone the configuration states, loaded with Heartwood Core's loader as a file of one
/// entry at height 1.
fn tip_milestone(configuration: &Configuration) -> Result<Milestones, Error> {
    let hrp = hrp_of(&configuration.hrp).ok_or(ChainProblem::NoPrefix)?;
    let mut entry: Map<String, Value> = configuration.milestone.clone();
    entry.insert("height".to_owned(), json!(1));
    let document = json!({ "milestones": [Value::Object(entry)] });
    Ok(Milestones::load(&document.to_string(), hrp)?)
}

/// What a builder takes from the milestone in force besides the fee floor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MilestoneFacts {
    /// Whether the asset release's `seedbed.assets` is on: a transfer of another asset than ROOT
    /// is read by the node only then (`IdBuilder::with_assets`).
    pub assets: bool,
    /// The four switches of the asset release (`seedbed.assets`, `.timeLocks`, `.htlc`,
    /// `.swaps`): an operation of the asset group is read by the node only where its switch is
    /// on (`docs/spec/assets.md` section 2).
    pub seedbed: SeedbedFeatures,
    /// The bounds a time-locked transfer is read under (`timeLocks.maxEntries` and the last slot
    /// of the block time in force), when the milestone sets the time-lock parameters.
    pub time_locks: Option<TimeLockBounds>,
    /// `timeLocks.minEntryWholeUnits`: the least amount of one entry of a time-locked transfer,
    /// in whole units of the asset (a rule of the state, `docs/spec/assets.md` section 11; see
    /// [`time_lock_entry_minimum`]).
    pub time_lock_min_entry_whole_units: Option<u64>,
    /// `htlc.minLockBlocks`: the fewest blocks between the next height and a hash lock's expiry
    /// (a rule of the state; see [`check_htlc_expiry`]).
    pub htlc_min_lock_blocks: Option<u32>,
    /// `burn.minimumAmount`: the least amount of a burn of ROOT, in base units (the node's
    /// `burn_below_minimum`; a burn of another asset has no minimum). The node's own configuration
    /// and its `/network/fees` (`burn_minimum`) state it.
    pub burn_minimum: Option<u128>,
    /// The version of the name lists (`names.listVersion`), when the milestone sets one
    /// (`NameRules::for_version`).
    pub name_list_version: Option<u32>,
    /// The milestone's limits on a vote body (`vote.*`), when it sets them: a network with fewer
    /// seats takes votes that the fresh genesis's limits refuse.
    pub votes: Option<VoteLimits>,
    /// The longest transaction in bytes (`block.maxTransactionBytes`), when the milestone sets it.
    pub max_transaction_bytes: Option<usize>,
}

/// The facts of [`MilestoneFacts`] the node's configuration states: the milestone in force at
/// the tip, read with Heartwood Core's loader as [`fee_schedule`] reads it. Like the fee floor,
/// they are the tip's: a builder about to sign across a milestone reads the configuration again.
pub fn milestone_facts(configuration: &Configuration) -> Result<MilestoneFacts, Error> {
    let milestones = tip_milestone(configuration)?;
    let params = milestones.at(1);
    let seedbed = params.seedbed_features();
    let rules = tx_rules(configuration)?;
    Ok(MilestoneFacts {
        votes: params.vote.map(|_| rules.votes),
        max_transaction_bytes: params
            .max_transaction_bytes
            .map(|_| rules.max_transaction_bytes),
        assets: seedbed.assets,
        seedbed,
        time_locks: TimeLockBounds::in_force(params),
        time_lock_min_entry_whole_units: params
            .time_lock_params()
            .map(|parameters| parameters.min_entry_whole_units()),
        htlc_min_lock_blocks: params.htlc_params().map(|htlc| htlc.min_lock_blocks),
        burn_minimum: params.burn_minimum_amount,
        name_list_version: params.names_list_version.map(u32::from),
    })
}

/// The rules Heartwood Core's decoder reads a transaction by, from the milestone the
/// configuration states for the tip: the listed formats, the longest transaction, the most
/// witness entries, the vote limits, whether `EVIDENCE` is taken, the four switches of the asset
/// release and the time-lock bounds. A transaction read with these rules is read as the node
/// reads it: a signed transfer of a native asset, a time lock, a hash lock or a swap decodes
/// only where its switch is on.
///
/// A value the milestone does not set keeps the fresh genesis's ([`TxRules::default`]).
pub fn tx_rules(configuration: &Configuration) -> Result<TxRules, Error> {
    let milestones = tip_milestone(configuration)?;
    let params = milestones.at(1);
    let mut rules = TxRules::default();
    if let Some(formats) = &params.transaction_formats {
        rules.listed_formats.clone_from(formats);
    }
    if let Some(bytes) = params.max_transaction_bytes {
        rules.max_transaction_bytes = usize::try_from(bytes).unwrap_or(rules.max_transaction_bytes);
    }
    if let Some(keys) = params.multisig_max_keys {
        rules.max_witness_entries = keys;
    }
    if let Some(vote) = params.vote {
        rules.votes = VoteLimits {
            min_entries: usize::from(vote.min_entries),
            max_entries: usize::from(vote.max_entries),
            max_basis_points: vote.max_basis_points_per_validator,
            max_content_bytes: usize::from(vote.max_content_bytes),
        };
    }
    rules.evidence_active = params.rules_from == Some(true);
    rules.seedbed = params.seedbed_features();
    rules.time_locks = TimeLockBounds::in_force(params);
    Ok(rules)
}

/// The least amount of one entry of a time-locked transfer of an asset with `decimals`, in base
/// units: `timeLocks.minEntryWholeUnits` x 10^decimals (`docs/spec/assets.md` section 8). The
/// node refuses a smaller entry (`entry_below_minimum`); the builder does not know the asset's
/// decimals, so a wallet checks its entries against this before it builds.
pub fn time_lock_entry_minimum(min_entry_whole_units: u64, decimals: u8) -> Option<u128> {
    let decimals = Decimals::new(decimals).ok()?;
    Some(entry_minimum(min_entry_whole_units, decimals))
}

/// Whether a hash lock may expire at `expiry_height` when the next block is at `next_height`:
/// the node refuses an expiry fewer than `htlc.minLockBlocks` blocks away
/// (`docs/spec/assets.md` section 11).
pub fn check_htlc_expiry(
    next_height: u64,
    expiry_height: u32,
    min_lock_blocks: u32,
) -> Result<(), BuildProblem> {
    let earliest = next_height.saturating_add(u64::from(min_lock_blocks));
    if u64::from(expiry_height) < earliest {
        return Err(BuildProblem::HtlcExpiryTooSoon {
            expiry: expiry_height,
            earliest,
        });
    }
    Ok(())
}

/// Whether a swap's offer has not expired when the next block is at `next_height`: the node takes
/// a swap only while the block height is below the offer's `expiry_height` (`offer_expired`,
/// `docs/spec/assets.md` section 11). It does not see whether the offer was taken or cancelled:
/// that is so once the maker's confirmed nonce is no longer the nonce in the offer
/// (`offer_nonce_mismatch`).
pub fn check_offer_expiry(next_height: u64, expiry_height: u32) -> Result<(), BuildProblem> {
    if next_height >= u64::from(expiry_height) {
        return Err(BuildProblem::OfferExpired {
            expiry: expiry_height,
            height: next_height,
        });
    }
    Ok(())
}

/// The fee floor for the next block, from `/network/fees`: the base rate, the allowance per
/// ML-DSA-65 signature and the surcharge of each operation the answer names (an operation it
/// does not name is an error), with the same [`FeeSchedule`] the builders use.
///
/// Unlike [`fee_schedule`], which states the tip's values, this is the schedule that judges the
/// next block, so it is the one to sign against when `next_milestone` of the configuration is at
/// the next height.
pub fn fee_schedule_for_next_block(fees: &Fees) -> Result<FeeSchedule, Error> {
    let parameters = &fees.fees;
    let mut schedule =
        FeeSchedule::new(parameters.min_fee, parameters.witness_allowance.ml_dsa_65)?;
    for kind in OperationKind::ALL {
        // A ROOT burn, a resignation, the genesis issue and `EVIDENCE` (on a network that enforces
        // finality) have no surcharge key: the answer lists them with 0 and they are skipped,
        // never read as a surcharge to apply or as an operation the schedule is missing.
        if addon_key(kind).is_none() {
            continue;
        }
        // The answer names every operation of the registry; one it leaves out is no schedule.
        let value = parameters
            .add_on_bytes
            .get(kind.name())
            .ok_or(FeeProblem::Unset("dynamicFees.addonBytes"))?;
        let bytes = value.as_u64().ok_or(FeeProblem::AddonRange)?;
        schedule = schedule.with_addon_bytes(kind, bytes)?;
    }
    // The asset release's thirteen surcharges: the answer names them where the release is in
    // force; where it does not, they are left out and no asset operation is built.
    for kind in OperationKind::ASSETS {
        if let Some(value) = parameters.add_on_bytes.get(kind.name()) {
            let bytes = value.as_u64().ok_or(FeeProblem::AddonRange)?;
            schedule = schedule.with_addon_bytes(kind, bytes)?;
        }
    }
    Ok(schedule)
}

/// What a signer needs from the node before it builds a transaction: the nonce, whether the
/// transaction must carry the account's key, and the fee floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningFacts {
    /// The nonce of the next transaction.
    pub nonce: u64,
    /// The account's confirmed nonce (`accountDetails`' `nonce`): the nonce a swap offer names,
    /// which holds only while the account's nonce is still this (`docs/spec/assets.md` section 6).
    /// It is not [`SigningFacts::nonce`], which is the one after the confirmed one and after the
    /// pool's.
    pub confirmed_nonce: u64,
    /// Whether the transaction carries the account key: exactly when its nonce is 1.
    pub carries_key: bool,
    /// The least fee, in base units, of the transaction of the size asked for.
    pub fee_floor: u128,
}

/// The nonce and the fee floor of the account's next transaction of `kind`, `length` bytes long
/// with `signatures` signatures.
///
/// The nonce is one above the highest of the account's nonce in the node's pool
/// (`mempool_nonce`) and the nonces of `pending`, its transactions read from `/mempool/transaction`;
/// the node's pool nonce is local to the node that answered, so with several relays a signer
/// asks each one. The floor is `schedule`'s ([`fee_schedule`] or [`fee_schedule_for_next_block`]).
///
/// The floor is the kind-only one ([`FeeSchedule::floor`]): for a `BURN` it is a ROOT burn's (0)
/// and for a `TIME_LOCK_TRANSFER` it counts one entry, which a burn of another asset and a
/// transfer of several entries understate. For those two kinds use [`signing_facts_for`].
pub fn signing_facts(
    details: &AccountDetails,
    pending: &[Transaction],
    schedule: &FeeSchedule,
    kind: OperationKind,
    length: usize,
    signatures: usize,
) -> Result<SigningFacts, Error> {
    signing_facts_for(
        details,
        pending,
        schedule,
        kind,
        &FloorDetail::default(),
        length,
        signatures,
    )
}

/// [`signing_facts`] with the two facts that decide the floor beyond the kind (see
/// [`FloorDetail`]): whether a `BURN` burns ROOT, and how many entries a `TIME_LOCK_TRANSFER`
/// has. The floor is the one the node judges by ([`FeeSchedule::floor_detailed`]).
pub fn signing_facts_for(
    details: &AccountDetails,
    pending: &[Transaction],
    schedule: &FeeSchedule,
    kind: OperationKind,
    detail: &FloorDetail,
    length: usize,
    signatures: usize,
) -> Result<SigningFacts, Error> {
    let nonce = details
        .next_nonce_with(pending)
        .ok_or(BuildProblem::NonceExhausted)?;
    Ok(SigningFacts {
        nonce,
        confirmed_nonce: details.nonce,
        carries_key: nonce == 1,
        fee_floor: schedule.floor_detailed(kind, detail, length, signatures)?,
    })
}
