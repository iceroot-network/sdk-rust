#!/usr/bin/env bash
# test-wasm.sh: the WebAssembly gates of the browser wallet's module, all in WebAssembly.
#
#   tools/test-wasm.sh
#
#  1. the keystore crate's tests (format, vectors S07) under Node, in wasm;
#  2. the module's operation tests (crates/iceroot-sdk-wasm/tests/flows.rs) under Node, in wasm;
#  3. the built module through its glue, called with real arrays (tests/node/module.test.mjs).
#
# Needs the wasm-bindgen CLI and wasm-bindgen-test-runner at the lockfile's wasm-bindgen version, and
# Node 22 or later. Set CARGO_TARGET_DIR to keep the build out of the tree.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner

cargo test --locked -p iceroot-keystore --release --target wasm32-unknown-unknown
cargo test --locked -p iceroot-sdk-wasm --release --target wasm32-unknown-unknown

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
"$root/tools/build-wasm.sh" nodejs "$scratch/node" >/dev/null
ICEROOT_WASM_DIR="$scratch/node" node --test "$root/crates/iceroot-sdk-wasm/tests/node/"
