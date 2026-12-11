//! The mirror of Heartwood Core's crypto and primitives crates under `vendor/heartwood/`.
//!
//! The commit that `SOURCE` records is in Heartwood Core's development repository, which the
//! public repository does not serve. What anyone can check without it is `MANIFEST.sha256`: every
//! file of the mirror with its SHA-256. These tests hold the mirror to it, and hold `SOURCE` to
//! what the mirror really is: the one editorial change it names is the only line that differs
//! from the node's source, and it is made.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::{Path, PathBuf};

use common::check_manifest;

fn mirror() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/heartwood")
}

#[test]
fn every_file_of_the_mirror_is_listed_with_its_hash_and_unchanged_since() {
    check_manifest(&mirror());
}

#[test]
fn the_source_note_names_the_commit_the_public_repository_does_not_serve_and_the_one_edit() {
    let source = std::fs::read_to_string(mirror().join("SOURCE")).expect("SOURCE");
    let commit = source
        .lines()
        .find_map(|line| line.strip_prefix("commit: "))
        .expect("a commit line");
    assert_eq!(commit.len(), 40);
    assert!(commit.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(
        source.contains("MANIFEST.sha256"),
        "the way to check the mirror is named"
    );
    assert!(
        source.contains("development repository, which the public repository does not"),
        "where the commit is, and that it is not public, is said"
    );
    // The edit it names is made, and a mirror that claims no changes is not what is here.
    assert!(
        !source.contains("copied unchanged.\n"),
        "it must not claim no change at all"
    );
    assert!(source.contains("packages/crypto/src/assets/bodies.rs"));
    let bodies = std::fs::read_to_string(mirror().join("packages/crypto/src/assets/bodies.rs"))
        .expect("bodies.rs");
    let first = bodies.lines().next().expect("a first line");
    assert!(
        !first.contains("AC-1"),
        "the label named in SOURCE is still in line 1: {first}"
    );
    assert!(source.contains("\"of AC-1\""));
}
