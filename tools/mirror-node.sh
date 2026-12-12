#!/usr/bin/env bash
# mirror-node.sh: refresh vendor/ from a checkout of Heartwood Core.
#
#   tools/mirror-node.sh PATH-TO-HEARTWOOD-CORE-CHECKOUT
#
# Writes vendor/heartwood/ (the source of the crypto and primitives crates, with the data files
# their non-test code embeds, each crate's own LICENSE, a NOTICE for them, and a manifest each,
# rewritten to stand alone) and vendor/<crate>/ (the ML-DSA-65 verifier's crates, byte for byte). The
# commit the mirror was taken from is written to vendor/heartwood/SOURCE, and the SHA-256 of every file of
# vendor/heartwood/ to vendor/heartwood/MANIFEST.sha256. Nothing is fetched; the
# checkout is only read. Refresh from public prod for a committed mirror. CI also mirrors public
# dev into a temporary checkout for its upstream compatibility check.
#
# This SDK is Apache-2.0, so it mirrors only crates that Heartwood Core licenses under Apache-2.0.
# The script reads the `license` field of each crate in the checkout and stops, before it changes
# anything, if a crate is not Apache-2.0 or has no LICENSE file of its own. heartwood-finality is not
# mirrored: no crate of the SDK uses it.
set -euo pipefail

src=${1:?usage: tools/mirror-node.sh PATH-TO-HEARTWOOD-CORE-CHECKOUT}
root=$(cd "$(dirname "$0")/.." && pwd)
dst="$root/vendor"
[ -d "$src/packages/crypto/src" ] || { echo "not a Heartwood Core checkout: $src" >&2; exit 1; }

commit=$(git -C "$src" rev-parse HEAD)
public_repo="https://github.com/iceroot-network/heartwood-core"
origin=$(git -C "$src" remote get-url origin)
case "${origin%.git}" in
    "$public_repo"|git@github.com:iceroot-network/heartwood-core|ssh://git@github.com/iceroot-network/heartwood-core) ;;
    *) echo "refusing to mirror: origin must be $public_repo" >&2; exit 1 ;;
esac
public_commit=false
for ref in refs/remotes/origin/prod refs/remotes/origin/dev; do
    if git -C "$src" rev-parse --verify --quiet "$ref" >/dev/null &&
        git -C "$src" merge-base --is-ancestor "$commit" "$ref"; then
        public_commit=true
        break
    fi
done
if [ "$public_commit" != true ]; then
    echo "refusing to mirror: the checkout must be on a fetched public dev or prod branch" >&2
    exit 1
fi
if [ -n "$(git -C "$src" status --porcelain --untracked-files=no)" ]; then
    echo "the checkout has uncommitted changes; the mirror records a commit, so it must be clean" >&2
    exit 1
fi

# The licence of a crate of the checkout, as its manifest states it. `license.workspace = true` is
# read from the workspace manifest.
crate_license() {
    local manifest="$src/packages/$1/Cargo.toml" value
    value=$(sed -n 's/^license[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$manifest" | head -n 1)
    if [ -z "$value" ] && grep -Eq '^license\.workspace[[:space:]]*=[[:space:]]*true' "$manifest"; then
        value=$(awk '/^\[workspace\.package\]/ { in_section = 1; next } /^\[/ { in_section = 0 }
            in_section && /^license[[:space:]]*=/ { gsub(/^[^"]*"|".*$/, ""); print; exit }' "$src/Cargo.toml")
    fi
    printf '%s' "$value"
}

# The crates this script mirrors. Each must be Apache-2.0 in the checkout and carry its own LICENSE.
crates="crypto primitives"
for c in $crates; do
    manifest="$src/packages/$c/Cargo.toml"
    [ -f "$manifest" ] || { echo "refusing to mirror: $manifest does not exist" >&2; exit 1; }
    licence=$(crate_license "$c")
    if [ "$licence" != "Apache-2.0" ]; then
        echo "refusing to mirror heartwood-$c: its license is '${licence:-none}', not Apache-2.0" >&2
        exit 1
    fi
    if ! grep -q 'Apache License' "$src/packages/$c/LICENSE" 2>/dev/null; then
        echo "refusing to mirror heartwood-$c: packages/$c/LICENSE is missing or is not the Apache License" >&2
        exit 1
    fi
done
# The credits of Heartwood Core's NOTICE start at this line. The text above it describes the node's
# own licence, which is not the licence of the mirrored crates.
credits_from="Heartwood Core is a new implementation in Rust."
grep -q "^$credits_from" "$src/NOTICE" || {
    echo "refusing to mirror: NOTICE of the checkout has no line starting '$credits_from'" >&2
    exit 1
}

# Only what this script writes is replaced; vendor/heartwood-classical is not the node's and stays.
mkdir -p "$dst"
find "$dst" -mindepth 1 -maxdepth 1 ! -name heartwood-classical -exec rm -rf {} +
mkdir -p "$dst/heartwood/packages" "$dst/heartwood/docs/spec"

# The verifier's crates, as committed in the node.
for d in "$src"/vendor/*/; do
    cp -R "$d" "$dst/$(basename "$d")"
done
cp "$src/vendor/CRATES.txt" "$src/vendor/LOCKED.txt" "$src/vendor/MANIFEST.sha256" "$dst/"

# The node's own crates: source and embedded data only (no tests, benches or test vectors).
for c in $crates; do
    mkdir -p "$dst/heartwood/packages/$c"
    cp -R "$src/packages/$c/src" "$dst/heartwood/packages/$c/src"
    cp "$src/packages/$c/LICENSE" "$dst/heartwood/packages/$c/LICENSE"
done
mkdir -p "$dst/heartwood/packages/primitives/vectors"
cp "$src/packages/primitives/vectors/mldsa-selftest.bin" "$dst/heartwood/packages/primitives/vectors/"
cp "$src/docs/spec/banned-words-v1.txt" "$dst/heartwood/docs/spec/"
# The licence of the mirrored crates (Apache-2.0), not the root LICENSE of the node.
cp "$src/packages/crypto/LICENSE" "$dst/heartwood/LICENSE"
{
    cat <<TXT
Heartwood Core, standalone cryptographic crates
Copyright (C) 2026 Mono Labs R&D LLC

The crates heartwood-primitives and heartwood-crypto in this folder are copied from Heartwood
Core. They are licensed under the Apache License, Version 2.0 (see LICENSE). The other parts of
Heartwood Core, such as the node, have other licences and are not copied here.

Mono Labs R&D LLC
28 Geary St STE 650, Suite 568
San Francisco, CA 94108
legal@mono-labs.org

The names and logos of IceRoot and Heartwood are not licensed.

The credits below are those of Heartwood Core as a whole, copied from its NOTICE. Some of them
name files that are not part of this copy.

TXT
    sed -n "/^$credits_from/,\$p" "$src/NOTICE"
} > "$dst/heartwood/NOTICE"

common='version = "0.1.0"
edition = "2024"
rust-version = "1.98"
license = "Apache-2.0"
publish = false'

cat > "$dst/heartwood/packages/primitives/Cargo.toml" <<TOML
# Generated by tools/mirror-node.sh from packages/primitives/Cargo.toml of the commit in
# ../../SOURCE. Do not edit by hand.
[package]
name = "heartwood-primitives"
description = "Hashes, keys, addresses and signatures of Heartwood Core"
$common

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(keccak_backend, values("soft", "aarch64_sha3", "simd128", "simd256", "simd512"))'] }

[features]
default = []
mldsa-deterministic = []
difftest = []

[dependencies]
getrandom = "=0.4.3"
ml-dsa = { version = "=0.1.1", default-features = false, features = ["alloc", "zeroize"] }
sha2 = { version = "0.11", features = ["zeroize"] }
thiserror = "2"
zeroize = "=1.9.0"
cmov = "=0.5.4"
crypto-common = "=0.2.2"
ctutils = "=0.4.7"
digest = "=0.11.3"
hybrid-array = "=0.4.15"
keccak = "=0.2.2"
module-lattice = "=0.2.3"
shake = "=0.1.0"
signature = "=3.0.0"
sponge-cursor = "=0.1.0"

[target.'cfg(target_arch = "aarch64")'.dependencies]
cpufeatures = "=0.3.1"

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
aws-lc-rs = "=1.18.1"
aws-lc-sys = "=0.45.0"

[target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies]
getrandom = { version = "=0.4.3", features = ["wasm_js"] }
TOML

cat > "$dst/heartwood/packages/crypto/Cargo.toml" <<TOML
# Generated by tools/mirror-node.sh from packages/crypto/Cargo.toml of the commit in
# ../../SOURCE. Do not edit by hand.
[package]
name = "heartwood-crypto"
description = "Byte-exact transactions, blocks, keys, signatures and milestone rules of Heartwood Core"
$common

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(keccak_backend, values("soft", "aarch64_sha3", "simd128", "simd256", "simd512"))'] }

[features]
default = []
difftest = ["heartwood-primitives/difftest"]
mldsa-deterministic = ["heartwood-primitives/mldsa-deterministic"]
migration-drill = []

[dependencies]
heartwood-primitives = { path = "../primitives" }
indexmap = "2.14"
serde_json = { version = "1", features = ["float_roundtrip", "preserve_order"] }
thiserror = "2"
zeroize = "=1.9.0"
TOML

cat > "$dst/heartwood/SOURCE" <<TXT
Mirror of the crypto and primitives crates of Heartwood Core (Apache-2.0).
commit: $commit
repository: $public_repo

The crate sources and embedded data are copied byte for byte. The SDK writes
standalone Cargo manifests and a combined NOTICE. MANIFEST.sha256 lists the
SHA-256 of every file in this directory except itself.
TXT

# Every file of the mirror with its SHA-256, so that the mirror can be checked without the commit.
(cd "$dst/heartwood" && find . -type f ! -name MANIFEST.sha256 | LC_ALL=C sort | sed 's|^\./||' | xargs sha256sum > MANIFEST.sha256)

echo "mirrored $commit into $dst"
