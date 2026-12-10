//! The bindings as a browser or a phone builds them, without the cargo feature
//! `validator-builders`: every builder of an ordinary account is there, and nothing of a
//! validator's is. A missing method cannot be called to be tested, so the proofs of possession
//! (which `prove` makes for any role, a validator's keys included) are what this reads: the
//! roles `consensus` and `node` are refused, `account` and `second` are made. The methods
//! themselves (`validator_register`, `validator_update`, `validator_resign`, `share_declare`) are
//! absent from the build: the other tests of this crate call them only under the feature, and
//! `tools/check-deps.sh` and the module's `tests/browser_build.rs` keep it off in the browser's
//! module.
//!
//! Run as `cargo test -p iceroot-sdk-bindings` (the feature is off); a workspace run with
//! `--all-features` turns it on for every member and skips this file's tests.

#![cfg(all(feature = "id", not(feature = "validator-builders")))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use iceroot_sdk::profile::Hrp;
use iceroot_sdk_bindings::id::build::Builder;
use iceroot_sdk_bindings::id::chain::{FeeScheduleHandle, IdChainHandle};
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::profile;
use serde_json::json;

const GENESIS: &str = "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5";

fn chain() -> IdChainHandle {
    let profile = profile::from_json(
        &json!({
            "id": "id-devnet",
            "backend": "iceroot",
            "api": { "relays": ["http://127.0.0.1:4003/api"] },
            "chain": {},
            "keyScheme": "slip10-mldsa65",
            "coinType": 1,
        })
        .to_string(),
    )
    .unwrap();
    let network = format!(
        r#"{{"name":"iceroot-devnet","chainId":27668,"hrp":"tice","genesisHash":"{GENESIS}","epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    );
    IdChainHandle::load(&profile, &network).unwrap()
}

fn key(seed: u8) -> IdKey {
    IdKey::from_seed(&mut [seed; 32]).unwrap()
}

#[test]
fn a_build_without_the_validators_builders_proves_no_validator_key() {
    let (account, other) = (key(1), key(2));
    let builder = Builder::new(
        &chain(),
        &FeeScheduleHandle::first_milestone_with_asset_release().unwrap(),
        &account.address(Hrp::Tice).unwrap(),
        "1",
        "",
    )
    .unwrap();
    // The proofs of an ordinary account's keys are made.
    builder.prove("account", &other).unwrap();
    builder.prove("second", &other).unwrap();
    // A validator's are not, and the refusal says why.
    for role in ["consensus", "node"] {
        let refused = builder.prove(role, &other).unwrap_err();
        assert_eq!(refused.code(), "InvalidArgument", "{role}");
        assert!(
            refused.to_string().contains("no validator keys"),
            "{role}: {refused}"
        );
    }
    // The builders of an account that is not a validator are all there.
    builder
        .second_key_register(&builder.prove("second", &other).unwrap())
        .unwrap();
    builder.vote("[]").unwrap();
    builder.transfer("[]").unwrap_err();
}
