//! The finality capability: off in every profile until a relay's configuration says the network
//! enforces finality, and off again when it says the network does not.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use iceroot_sdk_api::v2::FinalityConfiguration;
use iceroot_sdk_core::Error;
use iceroot_sdk_core::profile::{Capabilities, Capability, IdDevnetOptions, Profile};
use serde_json::{Value, json};

const TIP: &str = "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe";

/// What the relay answers, written from the specification's table of `/finality/configuration`.
fn answer(enforced: bool) -> FinalityConfiguration {
    let mut body = json!({
        "block_identifier": { "index": 2, "hash": TIP },
        "timestamp": 1_767_225_608_000_u64,
        "rules_from": enforced,
        "rules_from_height": if enforced { json!(1) } else { Value::Null },
    });
    if enforced {
        for (name, value) in [
            ("threshold", 36),
            ("implied_vote_reach", 24),
            ("seats_per_change", 1),
            ("election_check_rounds", 10),
            ("stall_alert_rounds", 6),
            ("stall_pause_rounds", 20),
            ("jail_election_checks", 2),
            ("withheld_rounds", 30),
        ] {
            body[name] = json!(value);
        }
    }
    serde_json::from_value(body).unwrap()
}

fn profile() -> Profile {
    Profile::id_devnet(IdDevnetOptions::default()).unwrap()
}

#[test]
fn a_profile_has_no_finality_until_the_relay_says_the_network_enforces_it() {
    let profile = profile();
    assert!(!profile.capabilities().has(Capability::Finality));
    assert!(matches!(
        profile.require(Capability::Finality),
        Err(Error::UnsupportedOnNetwork { .. })
    ));

    let enforcing = profile.clone().with_finality(&answer(true));
    assert!(enforcing.capabilities().has(Capability::Finality));
    assert!(enforcing.require(Capability::Finality).is_ok());

    // The rest of the profile is the same.
    let others = |profile: &Profile| -> Vec<Capability> {
        profile
            .capabilities()
            .iter()
            .filter(|capability| *capability != Capability::Finality)
            .collect()
    };
    assert_eq!(others(&enforcing), others(&profile));
    assert_eq!(enforcing.id(), profile.id());
    assert_eq!(enforcing.chain(), profile.chain());
}

#[test]
fn a_network_in_shadow_mode_or_without_finality_has_no_finality_capability() {
    let profile = profile().with_finality(&answer(false));
    assert!(!profile.capabilities().has(Capability::Finality));
    assert!(matches!(
        profile.require(Capability::Finality),
        Err(Error::UnsupportedOnNetwork { .. })
    ));
}

#[test]
fn a_later_answer_that_says_the_network_does_not_enforce_switches_it_off() {
    let on = profile().with_finality(&answer(true));
    assert!(on.capabilities().has(Capability::Finality));
    let off = on.with_finality(&answer(false));
    assert!(!off.capabilities().has(Capability::Finality));
}

#[test]
fn capabilities_switch_one_member_at_a_time() {
    let set = Capabilities::of(&[Capability::Connect, Capability::Transfer]);
    let with = set.with(Capability::Finality, true);
    assert!(with.has(Capability::Finality) && with.has(Capability::Connect));
    assert_eq!(with.with(Capability::Finality, false), set);
    // Switching a member on twice, or off when it is off, changes nothing.
    assert_eq!(with.with(Capability::Finality, true), with);
    assert_eq!(set.with(Capability::Finality, false), set);
}
