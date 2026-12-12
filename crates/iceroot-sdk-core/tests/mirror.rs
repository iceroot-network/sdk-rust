//! The mirror of Heartwood Core's crypto and primitives crates under `vendor/heartwood/`.
//!
//! The source note identifies the public commit. The manifest checks the SDK copy, including
//! the standalone Cargo manifests and combined notice.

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
fn the_source_note_identifies_the_public_repository_and_commit() {
    let source = std::fs::read_to_string(mirror().join("SOURCE")).expect("SOURCE");
    let commit = source
        .lines()
        .find_map(|line| line.strip_prefix("commit: "))
        .expect("a commit line");
    assert_eq!(commit.len(), 40);
    assert!(commit.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(
        source.lines().any(|line| {
            line == "repository: https://github.com/iceroot-network/heartwood-core"
        })
    );
    assert!(source.contains("MANIFEST.sha256"));
}
