//! Shared helpers of the vector runners.

// Not every test file uses every helper; tests may panic on a broken vector.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use serde_json::Value;

/// The copy of Heartwood Core's ID vectors.
pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/heartwood/id")
}

/// The records of a class file: every line after the meta line.
pub fn records(file: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(vectors_dir().join(file)).unwrap();
    let mut lines = text.lines();
    let meta: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert!(
        meta.get("meta").is_some(),
        "{file} starts with its meta line"
    );
    lines
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A string field of a record part.
pub fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap()
}

/// The public development seed fixture, as the copy holds it.
pub fn fixture() -> Value {
    let path = vectors_dir().join("devnet-fixtures/devnet-seeds.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The 32-byte seed in hex of a vector key label: `dev/account/N` and `dev/val/I/ROLE` come from
/// the development fixture, `vec/NAME` is the SHA-256 of a fixed prefix and the name.
pub fn seed_of_label(label: &str) -> String {
    use sha2::{Digest, Sha256};
    if let Some(name) = label.strip_prefix("vec/") {
        let mut hash = Sha256::new();
        hash.update(b"heartwood vector seed/");
        hash.update(name.as_bytes());
        return hex::encode(hash.finalize());
    }
    let fixture = fixture();
    let parts: Vec<&str> = label.split('/').collect();
    match parts.as_slice() {
        ["dev", "account", index] => {
            let index: usize = index.parse().unwrap();
            text(&fixture["accounts"][index], "seed").to_owned()
        }
        ["dev", "val", index, role] => {
            let index: usize = index.parse().unwrap();
            text(&fixture["validators"][index], role).to_owned()
        }
        _ => panic!("unknown seed label {label}"),
    }
}

/// The network description of a devnet with the given identity.
pub fn network_json(chain_id: u64, genesis_hash: &str) -> String {
    format!(
        r#"{{"name":"iceroot-devnet","chainId":{chain_id},"hrp":"tice","genesisHash":"{genesis_hash}","epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":1}}"#
    )
}

/// The chain of that description, bound to an ID devnet profile. Mainnet's chain id is taken with
/// mainnet's prefix only: its chain is bound to the offline profile.
pub fn id_chain(chain_id: u64, genesis_hash: &str) -> iceroot_sdk_id::IdChain {
    use iceroot_sdk_core::profile::{Hrp, Profile};
    let mut network = network_json(chain_id, genesis_hash);
    let profile = if chain_id == 7668 {
        network = network.replace(r#""tice""#, r#""ice""#);
        Profile::id_offline("7668", genesis_hash, Hrp::Ice)
    } else {
        Profile::id_devnet(Default::default())
    };
    iceroot_sdk_id::IdChain::load(&profile.unwrap(), &network).unwrap()
}

/// The key of the vector seed label `label`.
pub fn key_of(label: &str) -> iceroot_sdk_id::MlDsaKey {
    iceroot_sdk_id::MlDsaKey::from_seed_bytes(&hex::decode(seed_of_label(label)).unwrap()).unwrap()
}
