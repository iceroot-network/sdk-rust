# Contributing to the IceRoot SDK for Rust

First read the [general IceRoot rules](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md): issues, titles, tests, review. This file adds the commands
of this repository. Open your pull request against `dev`.

**Security fault? Do not open an issue or a pull request.** See
[SECURITY.md](https://github.com/iceroot-network/.github/blob/prod/SECURITY.md).

## Set up

Rust 1.98.0 (`rust-toolchain.toml`) with rustfmt, Clippy and the `wasm32-unknown-unknown` target,
clang and llvm-ar with WebAssembly support (the `wasm32-wasip1` checks also need that target and the
WASI C headers), and Node (for the NOTICE check).

## Format

```sh
cargo fmt --all                              # write
cargo fmt --all -- --check                   # check
```

## Before you open a pull request

```sh
cargo fmt --all -- --check &&
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings &&
CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar \
  cargo clippy --locked --workspace --lib --target wasm32-unknown-unknown -- -D warnings &&
cargo clippy --locked -p iceroot-sdk-bindings -p iceroot-sdk-wasm --all-targets -- -D warnings &&
cargo test --locked --workspace --all-features &&
cargo test --locked -p iceroot-sdk-bindings -p iceroot-sdk-wasm &&
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps &&
tools/check-deps.sh &&
node tools/notice.mjs --check
```

If you change `crates/tauri-plugin-iceroot` (a workspace of its own; Linux needs the WebKitGTK and GTK
development packages):

```sh
cd crates/tauri-plugin-iceroot &&
cargo fmt -- --check &&
cargo clippy --locked --all-targets -- -D warnings &&
cargo clippy --locked --all-targets --all-features -- -D warnings &&
cargo test --locked --all-features &&
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
```

If you change the browser wallet module, also run `tools/test-wasm.sh` (needs the wasm-bindgen CLI and
test runner 0.2.129 and Node 22 or later). If you change the Go exports (`iceroot-sdk-ffi`), also run
Clippy for `wasm32-wasip1` as [ci.yml](.github/workflows/ci.yml) does.

CI also builds for Android, macOS and iOS. More in [docs/maintaining.md](docs/maintaining.md).

## Contributor License Agreement

Sign the IceRoot [Contributor License Agreement](https://github.com/iceroot-network/.github/blob/prod/CLA.md) once, on your first pull request, by commenting with the sentence the CLA check asks for. You keep your copyright. If you contribute for an employer, a client or a school, read
[this section of the general rules](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md#contributor-license-agreement)
**before** you open the pull request.
