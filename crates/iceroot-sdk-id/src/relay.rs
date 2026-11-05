//! The chain an ID profile is bound to, as the node API client (`iceroot_sdk_api::v2`) needs it,
//! and the fee floor read from the node's configuration.
//!
//! The client holds each relay to a [`ChainPin`]: [`pin_of_profile`] takes it from the profile's
//! options (the values the validated constructors checked), [`pin_of_chain`] from a loaded
//! [`IdChain`]. [`check_configuration`] holds a relay's checked configuration to an [`IdChain`]
//! once more (address prefix, network name), and [`fee_schedule`] reads the fee floor from the
//! milestone the configuration states, with the same code the builders use.

use heartwood_crypto_id::managers::Milestones;
use heartwood_primitives_id::address::Hrp as WireHrp;
use iceroot_sdk_api::v2::{ChainPin, Configuration};
use iceroot_sdk_core::profile::Profile;
use serde_json::{Map, Value, json};

use crate::chain::IdChain;
use crate::error::{ChainProblem, Error};
use crate::fee::FeeSchedule;

const CHAIN_ID_REASON: &str = "a chain id is a decimal number from 1 to 2^64 - 1";

/// The pin of a profile: its chain id and genesis hash, whichever it has. A profile with neither
/// pins by the first relay it checks.
pub fn pin_of_profile(profile: &Profile) -> Result<ChainPin, Error> {
    pin(
        profile.chain().pinned_chain_id()?,
        profile.chain().pinned_genesis_hash()?,
    )
}

/// The pin of a loaded chain: its chain id and, if it has a genesis, its genesis hash.
pub fn pin_of_chain(chain: &IdChain) -> Result<ChainPin, Error> {
    pin(Some(chain.chain_id()), chain.genesis_hash())
}

fn pin(chain_id: Option<u64>, genesis_hash: Option<[u8; 32]>) -> Result<ChainPin, Error> {
    ChainPin::new(chain_id, genesis_hash).map_err(|_| {
        iceroot_sdk_core::Error::InvalidProfile {
            reason: CHAIN_ID_REASON,
        }
        .into()
    })
}

/// Whether `configuration` is the configuration of `chain`: its chain id and genesis hash
/// (`IdChain::check_identity`), its network name, address prefix and epoch. The ceremony id is
/// not compared: it is made from the ceremony's nonce, which a network description does not
/// carry.
pub fn check_configuration(chain: &IdChain, configuration: &Configuration) -> Result<(), Error> {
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
    let hrp = hrp_of(&configuration.hrp).ok_or(ChainProblem::NoPrefix)?;
    let mut entry: Map<String, Value> = configuration.milestone.clone();
    entry.insert("height".to_owned(), json!(1));
    let document = json!({ "milestones": [Value::Object(entry)] });
    let milestones = Milestones::load(&document.to_string(), hrp)?;
    Ok(FeeSchedule::from_params(milestones.at(1))?)
}
