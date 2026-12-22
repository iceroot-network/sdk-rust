#!/usr/bin/env bash
# check-deps.sh: the dependency guard of the SDK workspace.
#
#   tools/check-deps.sh
#
# Fails when:
#   - a consensus or node crate of heartwood-core (heartwood-kernel, heartwood-state,
#     heartwood-transactions, heartwood-p2p-wire, heartwood-logger) is anywhere in the dependency
#     tree, on any target and any edge;
#   - heartwood-crypto is built with a feature outside the allow-list tools/check-deps.allow on a
#     normal or build edge (features that only tests enable do not count); `genesis`, `fixed-aux`
#     and `legacy-schnorr` are refused even if listed;
#   - iceroot-keystore is built with its test-only feature `testing` (the weak bounds and the
#     caller's salt and nonce) on a normal or build edge;
#   - tokio, reqwest or hyper is in the build for wasm32-unknown-unknown;
#   - the browser wallet's module (iceroot-sdk-wasm, resolved on its own, as its build resolves it)
#     is built with the bindings' feature `validator-builders`: a browser or a mobile wallet has no
#     validator function in its code.
#
# The Tauri plugin (crates/tauri-plugin-iceroot) is a workspace of its own; the first three checks
# apply to its tree as well, with its default features (its feature `test-seams` is the test
# build's, which no application enables).
#
# It also fails when a lock file selects a webpki-root-certs older than 1.0.10 (RUSTSEC-2026-0383:
# the earlier root lists trust certificate paths through distrusted emSign intermediates). On
# Android the node API client trusts that crate's list instead of the platform's.
#
# Runs from any directory; needs cargo on PATH.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
allow_file="$root/tools/check-deps.allow"
fail=0

tree() {
    cargo tree --manifest-path "$root/Cargo.toml" --workspace --prefix none "$@"
}

plugin_tree() {
    cargo tree --manifest-path "$root/crates/tauri-plugin-iceroot/Cargo.toml" --prefix none "$@"
}

# Each tree is read into a variable first, so that a failing cargo fails the guard. The plugin's
# edges are checked with the workspace's.
all_edges=$(tree --target all -e all --format '{p}')
all_edges+=$'\n'$(plugin_tree --target all -e all --format '{p}')
normal_edges=$(tree --target all -e normal,build --format '{p}|{f}')
normal_edges+=$'\n'$(plugin_tree --target all -e normal,build --format '{p}|{f}')
wasm_edges=$(tree --target wasm32-unknown-unknown -e normal,build --format '{p}')
wasm_edges+=$'\n'$(tree --target wasm32-wasip1 -e normal,build --format '{p}')

# 1. No consensus or node crate of heartwood-core, anywhere.
forbidden='^(heartwood-kernel|heartwood-state|heartwood-transactions|heartwood-p2p-wire|heartwood-logger) '
if hits=$(grep -E "$forbidden" <<<"$all_edges" | sort -u); then
    echo "FAIL a consensus or node crate of heartwood-core is a dependency:"
    sed 's/^/    /' <<<"$hits"
    fail=1
fi

# 2. heartwood-crypto features on normal and build edges.
allowed=()
if [ -f "$allow_file" ]; then
    while IFS= read -r line; do
        line=${line%%#*}
        line=${line//[[:space:]]/}
        [ -n "$line" ] && allowed+=("$line")
    done <"$allow_file"
fi
if ! grep -q -E '^heartwood-crypto ' <<<"$normal_edges"; then
    echo "FAIL heartwood-crypto is not in the dependency tree"
    fail=1
fi
features=$(grep -E '^heartwood-crypto ' <<<"$normal_edges" | cut -d'|' -f2 | tr ',' '\n' |
    sed '/^$/d' | sort -u || true)
for feature in $features; do
    case "$feature" in
        default) continue ;;
        genesis | fixed-aux | legacy-schnorr)
            echo "FAIL heartwood-crypto is built with the feature '$feature', which is never allowed"
            fail=1
            continue
            ;;
    esac
    ok=0
    for allowed_feature in "${allowed[@]+"${allowed[@]}"}"; do
        [ "$feature" = "$allowed_feature" ] && ok=1
    done
    if [ "$ok" = 0 ]; then
        echo "FAIL heartwood-crypto is built with the feature '$feature', which is not in tools/check-deps.allow"
        fail=1
    fi
done

# 3. The keystore's test-only feature on normal and build edges.
if grep -E '^iceroot-keystore ' <<<"$normal_edges" | cut -d'|' -f2 | tr ',' '\n' | grep -qx 'testing'; then
    echo "FAIL iceroot-keystore is built with the test-only feature 'testing' on a normal or build edge"
    fail=1
fi

# 4. No async runtime or HTTP stack in the WebAssembly build.
if hits=$(grep -E '^(tokio|reqwest|hyper) ' <<<"$wasm_edges" | sort -u); then
    echo "FAIL the wasm32 build contains:"
    sed 's/^/    /' <<<"$hits"
    fail=1
fi

# 5. The browser module holds none of the validator's builders. Resolved for the module alone: a
# workspace-wide resolution (`--all-features`) turns the feature on for every member, the module
# included, which is why the tests of the module do the same check with `cargo tree -p`.
browser_edges=$(cargo tree --manifest-path "$root/Cargo.toml" -p iceroot-sdk-wasm --target wasm32-unknown-unknown \
    --prefix none -e normal,build --format '{p}|{f}')
if ! grep -q -E '^iceroot-sdk-bindings ' <<<"$browser_edges"; then
    echo "FAIL iceroot-sdk-bindings is not in the browser module's dependency tree"
    fail=1
fi
if grep -E '^iceroot-sdk-bindings ' <<<"$browser_edges" | cut -d'|' -f2 | tr ',' '\n' | grep -qx 'validator-builders'; then
    echo "FAIL the browser module is built with the bindings' feature 'validator-builders'"
    fail=1
fi

# 6. The root certificates the Android HTTP build trusts are the vendor's current list (1.0.10 or
# later), in the workspace's lock file and in the plugin's.
minimum_roots=1.0.10
for lock in "$root/Cargo.lock" "$root/crates/tauri-plugin-iceroot/Cargo.lock"; do
    # A lock file can hold more than one version of a package.
    locked=$(awk '$0 == "name = \"webpki-root-certs\"" { getline; gsub(/version = |"/, ""); print }' "$lock")
    if [ -z "$locked" ]; then
        echo "FAIL ${lock#"$root"/} locks no webpki-root-certs"
        fail=1
    fi
    for version in $locked; do
        if [ "$(printf '%s\n%s\n' "$minimum_roots" "$version" | sort -V | head -n 1)" != "$minimum_roots" ]; then
            echo "FAIL ${lock#"$root"/} locks webpki-root-certs $version, older than $minimum_roots (RUSTSEC-2026-0383)"
            fail=1
        fi
    done
done

if [ "$fail" = 1 ]; then
    echo "check-deps: FAILED"
    exit 1
fi
echo "check-deps: passed"
