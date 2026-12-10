//! The browser wallet's module has no validator function: not in its exports (`src/lib.rs` and the
//! built module's export section are compared with an allow-list by other tests) and not in its
//! code. The validator's builders of the bindings (`validator_register`, `validator_update`,
//! `validator_resign`, `share_declare`, and the proofs of a validator's keys) are behind the cargo
//! feature `validator-builders`, which this module never turns on and which no dependency of it
//! turns on. These tests read the module's own dependency resolution: `cargo tree -p
//! iceroot-sdk-wasm`, which resolves the features of this package alone, as a build of the
//! module does. (The workspace-wide `--all-features` run of the CI resolves them for every member
//! at once and turns the feature on for all of them, so the check cannot be a `cfg!` in this
//! test.)

// Native only: it runs cargo, which the module's own WebAssembly test run cannot.
#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

/// The feature list of the package `package` as `cargo tree` resolves it for itself and its
/// dependencies on the host target, one line per package: `name vX.Y.Z (features...)`.
fn resolved(package: &str, extra: &[&str]) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["tree", "--locked", "--offline", "-p", package])
        .args([
            "--prefix",
            "none",
            "-e",
            "normal,build",
            "--format",
            "{p}|{f}",
        ])
        .args(extra)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo tree prints text")
}

fn has_validator_builders(tree: &str) -> bool {
    tree.lines()
        .filter(|line| line.starts_with("iceroot-sdk-bindings "))
        .any(|line| {
            line.rsplit('|')
                .next()
                .is_some_and(|features| features.split(',').any(|f| f == "validator-builders"))
        })
}

#[test]
fn the_browser_module_is_built_without_the_validators_builders() {
    let tree = resolved("iceroot-sdk-wasm", &[]);
    assert!(
        tree.lines()
            .any(|line| line.starts_with("iceroot-sdk-bindings ")),
        "the bindings are in the module's tree:\n{tree}"
    );
    assert!(
        !has_validator_builders(&tree),
        "the browser module must not turn on `validator-builders`:\n{tree}"
    );
    // For the browser's own target as well.
    let wasm = resolved("iceroot-sdk-wasm", &["--target", "wasm32-unknown-unknown"]);
    assert!(!has_validator_builders(&wasm), "{wasm}");
}

/// The control of the check above: where the feature is asked for, the same reading finds it.
#[test]
fn the_check_sees_the_feature_where_it_is_on() {
    let tree = resolved(
        "iceroot-sdk-bindings",
        &["--features", "validator-builders"],
    );
    assert!(has_validator_builders(&tree), "{tree}");
    let off = resolved("iceroot-sdk-bindings", &[]);
    assert!(!has_validator_builders(&off), "{off}");
}

/// The module's own manifest names no validator feature either.
#[test]
fn the_modules_manifest_does_not_ask_for_the_feature() {
    let manifest = include_str!("../Cargo.toml");
    assert!(!manifest.contains("validator-builders"));
}
