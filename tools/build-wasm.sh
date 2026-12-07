#!/usr/bin/env bash
# build-wasm.sh: the browser wallet's module (crates/iceroot-sdk-wasm) for wasm32-unknown-unknown.
#
#   tools/build-wasm.sh [web|nodejs] OUT_DIR
#
# Builds with the `wasm` profile (opt-level s, LTO, one codegen unit, abort on panic, no symbols),
# then runs the wasm-bindgen CLI, whose version must equal the crate's pinned wasm-bindgen
# (0.2.129): the CLI refuses a module of another version. `web` (the default) writes the ES module
# a Worker imports, `nodejs` the CommonJS glue the Node tests load. Writes iceroot_signer.js and
# iceroot_signer_bg.wasm to OUT_DIR and prints their sizes and digests.
#
# Paths of the build host stay out of the module: the workspace, the cargo home and the rustup home
# are remapped.
set -euo pipefail

target=web
if [ "${1:-}" = web ] || [ "${1:-}" = nodejs ]; then
    target=$1
    shift
fi
out=${1:?usage: tools/build-wasm.sh [web|nodejs] OUT_DIR}
root=$(cd "$(dirname "$0")/.." && pwd)
want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' "$root/crates/iceroot-sdk-wasm/Cargo.toml")
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
    echo "wasm-bindgen CLI $have is not the crate's $want" >&2
    exit 1
fi

cd "$root"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup"
cargo build --locked -p iceroot-sdk-wasm --profile wasm --target wasm32-unknown-unknown
target_dir=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
mkdir -p "$out"
wasm-bindgen --target "$target" --no-typescript --out-dir "$out" --out-name iceroot_signer \
    "$target_dir/wasm32-unknown-unknown/wasm/iceroot_sdk_wasm.wasm"
( cd "$out" && sha256sum iceroot_signer.js iceroot_signer_bg.wasm && wc -c iceroot_signer.js iceroot_signer_bg.wasm )
