//! The copy of Heartwood Core's ID vectors under `vectors/heartwood/id`: the manifest's hashes,
//! and the records of the classes this crate touches, replayed through the pinned Heartwood code
//! and this crate's key type.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use heartwood_primitives_id::address::{Address, Hrp};
use heartwood_primitives_id::bech32m;
use heartwood_primitives_id::{AnyPublicKey, SchemeId};
use iceroot_sdk_id::MlDsaKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

use common::{records, seed_of_label, text, vectors_dir};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The classes of the manifest's `operations` table that have a copy here, with their record
/// counts as the manifest states them.
const COPIED: &[(&str, usize)] = &[
    ("I01", 136),
    ("I02", 108),
    ("I03", 132),
    ("I07", 110),
    ("I09", 80),
    ("I10", 48),
    ("I14", 69),
];

#[test]
fn the_manifest_and_every_copied_file_agree() {
    let dir = vectors_dir();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["format"], "heartwood-vectors/2");
    let files = manifest["files"].as_object().unwrap();
    let mut present = BTreeSet::new();
    for (name, entry) in files {
        let path = dir.join(name);
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            bytes.len() as u64,
            entry["bytes"].as_u64().unwrap(),
            "{name}: bytes"
        );
        assert_eq!(
            sha256_hex(&bytes),
            entry["sha256"].as_str().unwrap(),
            "{name}: sha256"
        );
        present.insert(name.clone());
    }
    // Exactly the classes this crate replays (and the README, which the manifest lists with the
    // hash of the text as copied here) are copied, no more and no fewer.
    let mut copied: BTreeSet<String> = COPIED
        .iter()
        .map(|(class, _)| format!("{class}.jsonl"))
        .collect();
    copied.insert("README.md".to_owned());
    assert_eq!(present, copied);
    // Every class file in the directory is one the manifest lists.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".jsonl") {
            assert!(files.contains_key(&name), "{name} is in the manifest");
        }
    }
}

#[test]
fn the_copied_text_names_no_internal_tool_path_or_delivery_id() {
    // The README and the manifest are descriptions: they say what each file is, and no tool,
    // tree or delivery step of the project that made the vectors. The class files and their
    // hashes are untouched (the test above checks every hash).
    let dir = vectors_dir();
    let readme = std::fs::read_to_string(dir.join("README.md")).unwrap();
    let manifest_text = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
    // Split so that this file does not carry the words itself.
    let internal = [
        "tools/".to_owned(),
        ["id", "ref"].concat(),
        ["sign-", "fixtures"].concat(),
        ["diff", "test"].concat(),
        ["hand", "over"].concat(),
        ["heartwood-", "work"].concat(),
    ];
    // A delivery id is a step number ("ID-" and a digit) or a gate name ("G-" and a capital letter).
    let delivery_id = |text: &str| {
        let bytes = text.as_bytes();
        bytes
            .windows(4)
            .any(|w| w.starts_with(b"ID-") && w[3].is_ascii_digit())
            || bytes
                .windows(3)
                .any(|w| w.starts_with(b"G-") && w[2].is_ascii_uppercase())
    };
    for (name, text) in [("README.md", &readme), ("manifest.json", &manifest_text)] {
        for word in &internal {
            assert!(!text.contains(word.as_str()), "{name} names {word:?}");
        }
        assert!(!delivery_id(text), "{name} names a delivery id");
    }
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
    for operation in manifest["operations"].as_array().unwrap() {
        let keys: Vec<&String> = operation.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["class", "op", "provisional", "records", "subject"],
            "{operation}"
        );
    }
}

#[test]
fn the_record_counts_match_the_manifest() {
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(vectors_dir().join("manifest.json")).unwrap())
            .unwrap();
    for (class, count) in COPIED {
        assert_eq!(
            manifest["records"]["perClass"][class], *count,
            "{class}: manifest"
        );
        assert_eq!(
            records(&format!("{class}.jsonl")).len(),
            *count,
            "{class}: file"
        );
    }
}

#[test]
fn the_copy_is_listed_in_the_directory_manifest() {
    // `vectors/heartwood/MANIFEST.sha256` lists every file of the directory, the ID copy
    // included (the directory's runners check that it lists exactly the files present).
    let root = vectors_dir().join("..");
    let sums = std::fs::read_to_string(root.join("MANIFEST.sha256")).unwrap();
    let mut checked = 0;
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        if name.starts_with("id/") {
            let bytes = std::fs::read(root.join(name)).unwrap();
            assert_eq!(sha256_hex(&bytes), sum, "{name}");
            checked += 1;
        }
    }
    // The manifest, the README, seven class files, and the phrase and seeds of the fixture.
    assert_eq!(checked, 11);
}

fn hrp_of(prefix: &str) -> Hrp {
    Hrp::from_text(prefix).unwrap()
}

fn address_of(hex_text: &str) -> Address {
    Address::from_bytes(hex::decode(hex_text).unwrap().try_into().unwrap())
}

#[test]
fn i01_address_from_key_through_the_sdk_key_type() {
    let (mut replayed, mut with_secret) = (0, 0);
    for record in records("I01.jsonl") {
        if record["op"] != "address_from_key" {
            continue;
        }
        let input = &record["input"];
        let output = &record["output"];
        let public_key = AnyPublicKey::from_bytes(
            SchemeId::MlDsa65,
            &hex::decode(text(input, "public_key")).unwrap(),
        )
        .unwrap();
        // A key with a secret is rebuilt from its seed and must give the recorded public key.
        let key_id = match input["seed"].as_str() {
            Some(label) => {
                let seed = hex::decode(seed_of_label(label)).unwrap();
                let key = MlDsaKey::from_seed_bytes(&seed).unwrap();
                assert_eq!(key.public_key(), &public_key, "{label}");
                assert_eq!(
                    key.address().to_wire(),
                    Address::from_public_key(&public_key)
                );
                assert_eq!(hex::encode(key.node_id()), text(output, "node_id"));
                with_secret += 1;
                key.key_id()
            }
            None => public_key.key_id(),
        };
        let address = Address::from_public_key(&public_key);
        assert_eq!(hex::encode(address.as_bytes()), text(output, "address"));
        assert_eq!(hex::encode(key_id.0), text(output, "key_id"));
        assert_eq!(
            hex::encode(heartwood_primitives_id::keyid::node_id(
                SchemeId::MlDsa65,
                public_key.as_bytes()
            )),
            text(output, "node_id")
        );
        assert_eq!(address.to_text(Hrp::Ice), text(output, "text_mainnet"));
        assert_eq!(address.to_text(Hrp::Tice), text(output, "text_other"));
        replayed += 1;
    }
    assert_eq!((replayed, with_secret), (36, 30));
}

#[test]
fn i01_address_text_both_ways() {
    let (mut encoded, mut parsed, mut refused) = (0, 0, 0);
    for record in records("I01.jsonl") {
        let input = &record["input"];
        let output = &record["output"];
        match record["op"].as_str().unwrap() {
            "address_text_encode" => {
                let address = address_of(text(input, "address"));
                let hrp = hrp_of(text(input, "prefix"));
                assert_eq!(
                    address.to_text(hrp),
                    text(output, "text"),
                    "{}",
                    record["note"]
                );
                encoded += 1;
            }
            "address_text_parse" => {
                let hrp = hrp_of(text(input, "network_prefix"));
                match Address::parse(text(input, "text"), hrp) {
                    Ok(address) => {
                        assert_eq!(hex::encode(address.as_bytes()), text(output, "address"));
                        parsed += 1;
                    }
                    Err(error) => {
                        assert_eq!(error.code(), text(output, "refusal"), "{}", record["note"]);
                        refused += 1;
                    }
                }
            }
            _ => {}
        }
    }
    assert_eq!((encoded, parsed + refused), (22, 53));
    assert_eq!(refused, 30);
}

#[test]
fn i01_bech32m_decode() {
    let mut count = 0;
    for record in records("I01.jsonl") {
        if record["op"] != "bech32m_decode" {
            continue;
        }
        let output = &record["output"];
        match bech32m::decode(text(&record["input"], "text")) {
            Ok((hrp, data)) => {
                assert_eq!(hrp, text(output, "hrp"), "{}", record["note"]);
                let expected: Vec<u8> = output["data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|symbol| symbol.as_u64().unwrap() as u8)
                    .collect();
                assert_eq!(data, expected, "{}", record["note"]);
            }
            Err(error) => assert_eq!(error.code(), text(output, "refusal"), "{}", record["note"]),
        }
        count += 1;
    }
    assert_eq!(count, 25);
}
