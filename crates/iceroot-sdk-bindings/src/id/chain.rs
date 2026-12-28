//! The chain a profile is bound to, the ceremony of a genesis block, the fee schedule, addresses,
//! ROOT amounts and the name rules.

use iceroot_sdk::Profile;
use iceroot_sdk::amount::FormatOptions;
use iceroot_sdk::api::v2::{Configuration, Fees};
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_id::wire::OperationKind;
use iceroot_sdk_id::{
    FeeSchedule, FloorDetail, IdAddress, IdCeremony, IdChain, NameRules, amount, relay,
};
use serde_json::{Map, Value, json};

use super::{
    decimal, decimal_u64, hex_decode, hex_encode, only, parse_address, parse_hrp, parse_public_key,
};
use crate::error::{BindingError, Result};
use crate::json;

/// The network an ID profile is bound to: the network description (`network.json`) read strictly
/// and checked against the profile. The profile it returns has the chain id and, if the network
/// has a genesis, the genesis hash pinned.
#[derive(Debug, Clone)]
pub struct IdChainHandle {
    chain: IdChain,
}

impl IdChainHandle {
    /// The network description `network_json` for `profile`, which must be an IceRoot profile in
    /// the chain's own formats: the address prefix is checked always, the coin type when the file
    /// states one, the chain id and genesis hash when the profile pins them. A mismatch is
    /// `ChainMismatch`, a bad file `InvalidNetwork`.
    pub fn load(profile: &Profile, network_json: &str) -> Result<IdChainHandle> {
        Ok(IdChainHandle {
            chain: IdChain::load(profile, network_json)?,
        })
    }

    /// The chain.
    pub fn chain(&self) -> &IdChain {
        &self.chain
    }

    /// The profile with the chain identity pinned, in the profile object's JSON form.
    pub fn profile_json(&self) -> String {
        crate::profile::to_json(self.chain.profile())
    }

    /// The profile with the chain identity pinned.
    pub fn profile(&self) -> &Profile {
        self.chain.profile()
    }

    /// The chain, in JSON: `{ name, chainId, genesisHash?, hrp, epoch, epochSeconds }`; the chain
    /// id is a decimal string.
    pub fn summary(&self) -> String {
        let network = self.chain.network();
        let mut object = Map::new();
        object.insert("name".into(), json!(network.name));
        object.insert("chainId".into(), json!(network.chain_id.to_string()));
        if let Some(hash) = network.genesis_hash {
            object.insert("genesisHash".into(), json!(hex_encode(&hash)));
        }
        object.insert("hrp".into(), json!(self.chain.hrp().as_str()));
        object.insert("epoch".into(), json!(network.epoch));
        object.insert("epochSeconds".into(), json!(network.epoch_seconds));
        Value::Object(object).to_string()
    }

    /// The address prefix, `tice` or `ice`.
    pub fn hrp(&self) -> Hrp {
        self.chain.hrp()
    }

    /// Whether a node that reports `chain_id` (a decimal string) and `genesis_hash` (64 hex
    /// digits) serves this chain; otherwise `ChainMismatch`.
    pub fn check_identity(&self, chain_id: &str, genesis_hash: &str) -> Result<()> {
        let chain_id = decimal_u64(&Value::String(chain_id.to_owned()), "the chain id")?;
        let hash: [u8; 32] = hex_decode(genesis_hash, "the genesis hash")?
            .try_into()
            .map_err(|_| BindingError::argument("the genesis hash is not 32 bytes"))?;
        Ok(self.chain.check_identity(chain_id, &hash)?)
    }

    /// The address in `text` (this network's prefix), as its 32 bytes in hexadecimal text.
    pub fn parse_address(&self, text: &str) -> Result<String> {
        Ok(hex_encode(self.chain.parse_address(text)?.as_bytes()))
    }

    /// The text of the address with the 32 bytes `address` (hexadecimal text), with this
    /// network's prefix.
    pub fn address_text(&self, address: &str) -> Result<String> {
        Ok(self.chain.address_text(&address_of_hex(address)?))
    }
}

fn address_of_hex(text: &str) -> Result<IdAddress> {
    let bytes: [u8; 32] = hex_decode(text, "an address")?
        .try_into()
        .map_err(|_| BindingError::argument("an address is 32 bytes"))?;
    Ok(IdAddress::from_bytes(bytes))
}

/// The address text for the 32 bytes `address` (hexadecimal text) with the prefix `hrp` (`tice` or
/// `ice`).
pub fn address_text(hrp: &str, address: &str) -> Result<String> {
    Ok(address_of_hex(address)?.to_text(parse_hrp(hrp)?))
}

/// The 32 bytes (hexadecimal text) of the address in `text`, which must carry the prefix `hrp`.
/// The first failing check is the refusal: mixed case, format, checksum, then the prefix, the
/// number of symbols and the padding bits (`InvalidAddress`, with the specification's reason).
pub fn address_bytes(hrp: &str, text: &str) -> Result<String> {
    Ok(hex_encode(parse_address(parse_hrp(hrp)?, text)?.as_bytes()))
}

/// The address text of the ML-DSA-65 public key `public_key` (hexadecimal text) with the prefix
/// `hrp`.
pub fn address_of_public_key(hrp: &str, public_key: &str) -> Result<String> {
    let key = parse_public_key(public_key)?;
    Ok(IdAddress::from_public_key(&key).to_text(parse_hrp(hrp)?))
}

/// The base units, as a decimal string, of the ROOT amount `text` in display form (`1.5`): digits
/// with at most one point and at most 18 after it.
pub fn parse_root(text: &str) -> Result<String> {
    Ok(amount::parse_root(text)?.base_units().to_string())
}

/// The display text of `base_units` (a decimal string) of ROOT. `max_fraction` cuts digits off,
/// never rounding; `grouping` groups the whole part in threes with commas.
pub fn format_root(base_units: &str, max_fraction: Option<u8>, grouping: bool) -> Result<String> {
    let units = parse_base_units(base_units)?;
    Ok(amount::format_root(
        iceroot_sdk::Amount::from_base_units(units),
        FormatOptions {
            max_fraction,
            grouping,
        },
    ))
}

/// The base-unit text `text` of the wire (digits only, no sign, no leading zero, at most 2^128 -
/// 1), as the number it is.
fn parse_base_units(text: &str) -> Result<u128> {
    Ok(amount::parse_base_units(text)?.base_units())
}

/// The base-unit text of the wire for `text`, checked: digits only, no leading zero.
pub fn check_base_units(text: &str) -> Result<String> {
    Ok(parse_base_units(text)?.to_string())
}

/// The asset id in `text` (64 lower-case hexadecimal digits), as `ROOT` for 64 zeros or else as
/// the same text.
pub fn check_asset_id(text: &str) -> Result<String> {
    let id = amount::parse_asset_id(text)?;
    Ok(if id == amount::root_asset() {
        "ROOT".to_owned()
    } else {
        text.to_owned()
    })
}

/// The ceremony of a genesis block: the context its signatures are bound to.
#[derive(Debug, Clone, Copy)]
pub struct Ceremony {
    ceremony: IdCeremony,
    hrp: Hrp,
}

impl Ceremony {
    /// The ceremony of `chain`'s network with the 32-byte nonce `nonce` (hexadecimal text).
    pub fn new(chain: &IdChainHandle, nonce: &str) -> Result<Ceremony> {
        Ok(Ceremony {
            ceremony: IdCeremony::new(chain.chain(), &fixed(nonce, "the ceremony nonce")?)?,
            hrp: chain.hrp(),
        })
    }

    /// The ceremony of the network `network_name` with chain id `chain_id` (a decimal string),
    /// prefix `hrp`, epoch `epoch_seconds` and the 32-byte nonce `nonce` (hexadecimal text).
    pub fn derive(
        chain_id: &str,
        hrp: &str,
        network_name: &str,
        epoch_seconds: u32,
        nonce: &str,
    ) -> Result<Ceremony> {
        let chain_id = decimal_u64(&Value::String(chain_id.to_owned()), "the chain id")?;
        let hrp = parse_hrp(hrp)?;
        Ok(Ceremony {
            ceremony: IdCeremony::derive(
                chain_id,
                hrp,
                network_name,
                epoch_seconds,
                &fixed(nonce, "the ceremony nonce")?,
            )?,
            hrp,
        })
    }

    /// The ceremony with the id `id` (hexadecimal text), as the coordinator publishes it.
    pub fn from_id(chain: &IdChainHandle, id: &str) -> Result<Ceremony> {
        Ok(Ceremony {
            ceremony: IdCeremony::from_id(chain.chain(), fixed(id, "the ceremony id")?),
            hrp: chain.hrp(),
        })
    }

    /// The ceremony id, in hexadecimal text.
    pub fn id(&self) -> String {
        self.ceremony.id_hex()
    }

    /// The ceremony.
    pub fn ceremony(&self) -> &IdCeremony {
        &self.ceremony
    }

    /// The address prefix of the network the ceremony is for.
    pub fn hrp(&self) -> Hrp {
        self.hrp
    }
}

fn fixed(text: &str, what: &str) -> Result<[u8; 32]> {
    hex_decode(text, what)?
        .try_into()
        .map_err(|_| BindingError::argument(format!("{what} is not 32 bytes")))
}

/// The fee floor's values: the base rate, the allowance per signature and the surcharge of each
/// operation.
#[derive(Debug, Clone)]
pub struct FeeScheduleHandle {
    schedule: FeeSchedule,
}

impl FeeScheduleHandle {
    /// The schedule of the specification's first milestone entry.
    pub fn first_milestone() -> FeeScheduleHandle {
        FeeScheduleHandle {
            schedule: FeeSchedule::first_milestone(),
        }
    }

    /// The first milestone's schedule with the surcharges of the asset release at its base rate
    /// (`docs/spec/assets.md` section 8). A live network states its own values: take them from
    /// [`FeeScheduleHandle::from_configuration`] and [`FeeScheduleHandle::from_next_block_fees`];
    /// this one is for tests and for a devnet that follows the specification's table.
    pub fn first_milestone_with_asset_release() -> Result<FeeScheduleHandle> {
        Ok(FeeScheduleHandle {
            schedule: FeeSchedule::first_milestone()
                .with_asset_release()
                .map_err(iceroot_sdk_id::Error::from)?,
        })
    }

    /// The schedule in JSON: `{ minFee, witnessAllowance, addonBytes: { <OPERATION>: bytes } }`,
    /// with the operation type names of the specification (`TRANSFER`, `NAME_REGISTER`, ...) and
    /// the base rate a decimal string.
    pub fn from_json(text: &str) -> Result<FeeScheduleHandle> {
        let object = json::parse_object(text, "the fee schedule")?;
        only(
            &object,
            &["minFee", "witnessAllowance", "addonBytes"],
            "the fee schedule",
        )?;
        let min_fee = decimal(json::member(&object, "minFee")?, "minFee")?;
        let allowance = json::member(&object, "witnessAllowance")?;
        let allowance = match allowance.as_u64() {
            Some(allowance) => allowance,
            None => decimal_u64(allowance, "witnessAllowance")?,
        };
        let mut schedule =
            FeeSchedule::new(min_fee, allowance).map_err(iceroot_sdk_id::Error::from)?;
        if let Some(addon) = json::optional(&object, "addonBytes") {
            for (name, bytes) in json::object(addon, "addonBytes")? {
                let kind = OperationKind::from_name(name)
                    .ok_or_else(|| BindingError::argument(format!("no operation is {name:?}")))?;
                let bytes = bytes
                    .as_u64()
                    .ok_or_else(|| BindingError::argument("a surcharge is a whole number"))?;
                schedule = schedule
                    .with_addon_bytes(kind, bytes)
                    .map_err(iceroot_sdk_id::Error::from)?;
            }
        }
        Ok(FeeScheduleHandle { schedule })
    }

    /// The fee floor the node's `/network/configuration` answer states: the milestone in force at
    /// the tip, as the decoder of that route returns it (`configuration`, in JSON). The values are
    /// the tip's; the schedule that judges the next block comes from
    /// [`FeeScheduleHandle::from_next_block_fees`].
    pub fn from_configuration(configuration: &str) -> Result<FeeScheduleHandle> {
        let configuration: Configuration =
            serde_json::from_str(configuration).map_err(|error| {
                BindingError::argument(format!("the configuration is not an answer: {error}"))
            })?;
        Ok(FeeScheduleHandle {
            schedule: relay::fee_schedule(&configuration)?,
        })
    }

    /// The fee floor for the next block, from the `/network/fees` answer `fees` (in JSON, as the
    /// decoder of that route returns it): the base rate, the allowance and the surcharge of every
    /// operation the answer names. An operation it leaves out is an error (`FeeUnavailable`).
    pub fn from_next_block_fees(fees: &str) -> Result<FeeScheduleHandle> {
        let fees: Fees = serde_json::from_str(fees).map_err(|error| {
            BindingError::argument(format!("the fees are not an answer: {error}"))
        })?;
        Ok(FeeScheduleHandle {
            schedule: relay::fee_schedule_for_next_block(&fees)?,
        })
    }

    /// The schedule, in the JSON that [`FeeScheduleHandle::from_json`] reads. A surcharge that the
    /// schedule does not state is left out, so that it is not read back as a stated 0.
    pub fn to_json(&self) -> String {
        let mut addon = Map::new();
        for kind in OperationKind::ALL.into_iter().chain(OperationKind::ASSETS) {
            if let Some(bytes) = self.schedule.stated_addon_bytes(kind) {
                addon.insert(kind.name().into(), json!(bytes));
            }
        }
        json!({
            "minFee": self.schedule.min_fee().to_string(),
            "witnessAllowance": self.schedule.witness_allowance(),
            "addonBytes": addon,
        })
        .to_string()
    }

    /// The least fee, in base units as a decimal string, of a transaction of `kind` (see
    /// [`super::build::kind_from_text`]) that is `length` bytes long with `signatures`
    /// signatures, by the kind alone.
    ///
    /// For `burn` this is a ROOT burn's floor (0) and for `time-lock-transfer` it counts one entry:
    /// a burn of another asset and a transfer of several entries have a higher floor, which
    /// [`FeeScheduleHandle::floor_detailed`] gives.
    pub fn floor(&self, kind: &str, length: u32, signatures: u32) -> Result<String> {
        self.floor_detailed(kind, length, signatures, None)
    }

    /// [`FeeScheduleHandle::floor`] with the two facts that decide the floor beyond the kind, as
    /// the JSON object `{ burnsRoot?, entries? }`: `burnsRoot` (true or false; true when left out)
    /// is whether a `burn` burns ROOT, and `entries` (1 when left out) the number of entries of a
    /// `time-lock-transfer`. A member that does not apply to `kind` is ignored. With no object this
    /// is the kind-only floor. The answer is the floor the node judges by.
    pub fn floor_detailed(
        &self,
        kind: &str,
        length: u32,
        signatures: u32,
        detail: Option<&str>,
    ) -> Result<String> {
        let kind = super::build::kind_from_text(kind)?;
        let floor = self
            .schedule
            .floor_detailed(
                kind,
                &floor_detail(detail)?,
                usize::try_from(length).unwrap_or(usize::MAX),
                usize::try_from(signatures).unwrap_or(usize::MAX),
            )
            .map_err(iceroot_sdk_id::Error::from)?;
        Ok(floor.to_string())
    }

    /// The schedule.
    pub fn schedule(&self) -> &FeeSchedule {
        &self.schedule
    }
}

/// The facts that decide a fee floor beyond the kind, from the JSON object `{ burnsRoot?,
/// entries? }`; none is the kind-only default.
pub(super) fn floor_detail(detail: Option<&str>) -> Result<FloorDetail> {
    let mut facts = FloorDetail::default();
    let Some(text) = detail else {
        return Ok(facts);
    };
    let object = json::parse_object(text, "the fee floor facts")?;
    if let Some(value) = json::optional(&object, "burnsRoot") {
        facts.burns_root = value
            .as_bool()
            .ok_or_else(|| BindingError::argument("burnsRoot is not true or false"))?;
    }
    if json::optional(&object, "entries").is_some() {
        facts.entries = u32::try_from(json::unsigned(&object, "entries", u64::from(u32::MAX))?)
            .unwrap_or(u32::MAX);
    }
    Ok(facts)
}

/// Whether `name` meets the syntax and the lists of the name list `version` (1 is the fresh
/// genesis's): 1 to 20 letters `a-z`, and not reserved, banned or holding a protected word. With
/// `in_genesis`, the protected words are allowed. The refusal is `InvalidName` with its reason.
pub fn check_name(version: u32, name: &str, in_genesis: bool) -> Result<()> {
    let rules = NameRules::for_version(version)?;
    if in_genesis {
        Ok(rules.check_in_genesis(name)?)
    } else {
        Ok(rules.check(name)?)
    }
}
