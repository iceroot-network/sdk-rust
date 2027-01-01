# Maintaining the Rust SDK

## Development checks

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.98.0, as Heartwood Core).

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
tools/check-deps.sh
node tools/notice.mjs --check
# WebAssembly: the legacy proof package builds libsecp256k1, which is C, so a clang with the
# wasm32 target is needed there.
CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar \
  cargo build --workspace --target wasm32-unknown-unknown --release
# The Go SDK's module, the same way for wasm32-wasip1:
CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar \
  cargo build -p iceroot-sdk-ffi --target wasm32-wasip1 --release
# The browser wallet's module, built and tested in WebAssembly (needs the wasm-bindgen CLI and
# wasm-bindgen-test-runner at the lockfile's wasm-bindgen version, 0.2.129, and Node 22 or later):
tools/test-wasm.sh
```

`NOTICE` lists the third-party crates a build links, with their licences, copyright lines and licence texts, and carries the notice of the mirrored Heartwood Core crates. It refuses a first-party crate that is not Apache-2.0. It is generated from `Cargo.lock`: after changing a dependency, run `node tools/notice.mjs` and commit the result.

The Tauri plugin is a workspace of its own and needs the webview's development files on Linux; its checks are in [its README](../crates/tauri-plugin-iceroot/README.md#development). The SDK's TypeScript repository runs its full test suites through the plugin in a Tauri application (`npm run test:tauri-plugin`).

### The end-to-end run

The test against a devnet of the network's own chain is run from the TypeScript repository (`make e2e`, described in its `docs/e2e.md`): Node and Chromium run the scenario, then this repository's native part, `crates/iceroot-sdk/tests/e2e.rs` behind the `e2e` feature of `iceroot-sdk`, and the results are judged together. The native part connects to the relay pinned to the chain, derives the fixture's accounts, funds a new account with a transfer built and signed here, and verifies with Heartwood Core's verifier the sign-in messages and message signatures the TypeScript runs left in the artifacts directory. `make e2e` here calls the TypeScript repository's target (`SDK_TYPESCRIPT_DIR`, default `../sdk-typescript`). Without a chain the native part runs dry: its chain steps are recorded as not run, never as passed.

### Continuous integration

`.github/workflows/ci.yml` runs on pull requests to `dev` and `prod` and on pushes to `prod`: formatting, clippy (native with every feature, and wasm32), the tests, the documentation, the wasm32 build, clippy and the build of the Go SDK's exports for `wasm32-wasip1`, the dependency guard (which checks both WebAssembly targets) and the `NOTICE` check. The Go SDK's own workflow builds its embedded module from this repository and runs these vector runners on `wasm32-wasip1` in Go. The job `tauri-plugin` runs the plugin's formatting, clippy, tests and documentation with the webview's development files installed, and builds it for Android with the runner's NDK, linked as a shared library in which every symbol must resolve (`-z defs`). The job `tauri-plugin-apple` builds it for macOS (`aarch64-apple-darwin`) and iOS (`aarch64-apple-ios`) on a macOS runner with Xcode, each linked as a shared library in which every symbol must resolve. A further job builds and tests against Heartwood Core's `dev` branch, so a change there is seen before the next `heartwood-crypto` tag; it does not block a merge.

The workflows fetch the public Heartwood Core repository over HTTPS without a dependency secret.

### Releasing

1. Set the version in `Cargo.toml` (`[workspace.package]`) on `dev`, write what applications must know about it (changed or removed interfaces) in `release-notes/v<version>.md`, and merge `dev` into `prod` through a pull request. Before that, update `webpki-root-certs` to its newest version in both lock files (`cargo update -p webpki-root-certs` here and in `crates/tauri-plugin-iceroot`, then `node tools/notice.mjs`): on Android the node API client trusts the root certificates of that crate, which change only when it is updated.
2. Tag the merge commit on `prod` with `v` and the version, and push the tag: `git tag -a v0.1.0 -m "IceRoot SDK for Rust 0.1.0"`, then `git push origin v0.1.0`.
3. `.github/workflows/release.yml` runs the tests again and then, in a separate job, publishes the release page with `tools/release.mjs`, which refuses a tag that differs from the version or is not on `prod`. The page carries the version's notes from `release-notes/` and the commits since the previous tag. `node tools/release.mjs --tag v0.1.0 --dry-run` shows the notes without publishing.

Release sdk-rust first: the TypeScript package of the same version is built from this tag.

### Vectors

Vector regeneration uses maintainers' tooling that is not public: the generators need a built checkout of the reference implementation (a private maintainers' repository), the browser wallet checkout and the devnet tooling checkout, so an outside reader cannot repeat the generation. None of them is required to use or test the SDK: the committed vector files are the checked artefacts, each listed with its SHA-256 in a `MANIFEST.sha256` that the tests check, and the tests replay every file in this repository without the generators. Keep the files available to readers who cannot run those generators.

- `vectors/sdk/`: the SDK's own vectors, in the `heartwood-vectors/1` format, with `MANIFEST.sha256`: BIP39 phrases and seeds (`S01-phrases.jsonl`: the published vectors, non-ASCII passphrases and validation), run by `crates/iceroot-sdk-core/tests/sdk_vectors.rs`; the keystore's vectors (`S07-keystore.jsonl`); and the ownership proofs of Solar addresses (`S08-ownership-proofs.jsonl`: the Legacy Signer's own format checks and the reference implementation's keys, Solar addresses and signatures), run by `crates/iceroot-sdk-legacy/tests/vectors.rs`. The classical vector classes of earlier releases (derivation, message signatures, sign-in version 1, transactions, fee floors, account links) went with the code they tested.

  ```sh
  node tools/oracle/gen-sdk-vectors.js <built reference checkout> <browser wallet checkout>
  ```

  The generator still writes the classes of the retired classical formats (`S02` to `S06`); those files are not kept in this repository.

  `vectors/sdk/S07-keystore.jsonl` holds the keystore's vectors (encryption with fixed salts and nonces, decryption, wrong passwords, a change to every field, parameters out of range, the text form), generated from the format specification with an implementation independent of the crate by `tools/oracle/gen-keystore-vectors.js`, and run by `crates/iceroot-keystore/tests/vectors.rs`; see [its README](../crates/iceroot-keystore/README.md).
- `vectors/heartwood/id/`: copies of Heartwood Core's vectors for the network's own chain (`heartwood-vectors/2`, classes `I01` to `I20`), taken from the same Heartwood Core commit as the mirror under `vendor/heartwood`: its `manifest.json` and `README.md`, the class files the SDK replays (so far `I01`, `I02`, `I03`, `I07`, `I09`, `I10` and `I14`), and the public development seed fixture (`devnet-fixtures/`: the phrase and the 32-byte seeds of three accounts and 53 validators). The class files and the fixture are copied byte for byte. The `README.md` and `manifest.json` are Heartwood's with the names of its internal tools and delivery steps taken out of their descriptive text; nothing else differs, and the hash the manifest lists for every class file is Heartwood's (its entry for `README.md` is the hash of the text as copied here). `crates/iceroot-sdk-id/tests/id_vectors.rs` checks the copied manifest's files against its sizes and SHA-256, replays the records of the copied classes (twenty of the `I01` keys are the fixture's own, so those records tie the fixture's seeds to Heartwood's public keys), and checks that the copied text names no internal tool; `tests/builder_vectors.rs` rebuilds the transactions of `I02` that the builders make from each record's fields, attaches the stored witness entries, compares the signing payloads with `I03`, replays the fee floors of `I09`, the name syntax of `I07` and the ceremony ids of `I10`; `tests/derivation.rs` recomputes the whole seed fixture from its phrase with the SDK's derivation. A class is copied when the SDK starts to replay it. The fixture is not in Heartwood's manifest; it is listed, with every other file of the directory, in `vectors/heartwood/MANIFEST.sha256`.
- `vectors/heartwood/ac/transfers.jsonl`: the TRANSFER records of Heartwood Core's asset-layer vectors (`vectors/ac`, `heartwood-vectors/2`) from the same commit as the mirror: every transfer body of `ac-bodies.jsonl`, and every `apply` record of a transfer in `ac-rules.jsonl` whose fee the record states or that the decoder refuses before reading any state. Each record line is copied byte for byte after a meta line naming the commit, the specification's hash and the SHA-256 of both source files as the core's `manifest.json` lists them. `node tools/oracle/extract-ac-transfers.mjs PATH-TO-CHECKOUT` rewrites it from a clean checkout at the mirrored commit (`--check` compares instead); update its line in `vectors/heartwood/MANIFEST.sha256` with it. `crates/iceroot-sdk-id/tests/asset_vectors.rs` rebuilds every replayable record with `IdBuilder::transfer_asset` from its fields alone and holds it to the core's unsigned bytes and id, the transfer bodies, and the decoder's refusals (`asset_not_accepted` before the asset release, zero amounts, a ROOT sum that overflows, nonce 0); the synthetic account keys are derived as the core's `vectors/ac/README.md` defines them.
- `vectors/heartwood/ac/assets.jsonl` and `vectors/heartwood/ac-signed/assets.jsonl`: the records of Heartwood Core's asset-layer vectors (`vectors/ac` and its twin `vectors/ac-signed` with real ML-DSA-65 keys, `heartwood-vectors/2`) that the SDK can rebuild: every body and every accepted `apply` record of the thirteen operations of the asset group, of `VALIDATOR_RESIGN`, of a `BURN` of a native asset and of the swap offers, each copied byte for byte after a meta line naming the source files' SHA-256 (the hashes `transfers.jsonl` records; the extractor refuses a checkout whose files differ). `node tools/oracle/extract-ac-assets.mjs PATH-TO-CHECKOUT` rewrites both files from a checkout of Heartwood Core (`--check` compares instead; its header says what it selects); update their lines in `vectors/heartwood/MANIFEST.sha256` with it. `crates/iceroot-sdk-id/tests/ac_vectors.rs` rebuilds every replayable record with the builders from its fields alone (the signers' keys derived as the core's `vectors/ac/README.md` defines) and holds it to the core's unsigned bytes, id and fee floor, and the decoder's refusals; for the signed twin it attaches the stored witnesses and verifies every signature, the swaps' offer signatures included. The records it skips are named in the test (genesis-only types, late key carry, unordered distributions, role other than 0, hex names and memos); the refusals of the state rules (`reserved_type` per record) are covered by the switch tests in `tests/ac_assets_misc.rs`, with the fee tables (`fees.md`), the offer file and the guards of `asset_exit`, the time-lock minimum and the hash-lock expiry.
- `crates/iceroot-vote/tests/data/`: the vote library's vectors: selections reproduced exactly from fixture, account, mode, count, draw and vote rules (`select-v1.jsonl`), and each mode's pools, weights and rank bands on a synthetic snapshot of 80 validators against an independently computed expected file; see [its README](../crates/iceroot-vote/README.md).

## Consumers

Each row records a tested `prod` commit and its date in UTC. The Rust SDK commit comes from `vendor/iceroot-sdk/SOURCE` in each wallet and `internal/wasm/SOURCE` in the Go SDK.

| Consumer | Consumer commit | sdk-rust commit | Date (UTC) | Test evidence |
| --- | --- | --- | --- | --- |
| Browser wallet | `4c3c781aefeb097010aa534e54e395d70471368a` | `773fa2f376d82ae8c8c7007d03f67802c72cde8c` | 2026-12-15 | Build and verification (run 49467248681) |
| Mobile wallet | `3fc8e208229ec2ef814ddef330a34d838e683f29` | `773fa2f376d82ae8c8c7007d03f67802c72cde8c` | 2026-12-15 | Rust, unit and browser tests (run 49467937456) |
| Desktop wallet | `90a8a4b3d9f6010f7188212220f31c529518c4a8` | `6b7d6db20fb293431bf6e33f800bd6c3795036d4` | 2026-12-14 | [Production builds (run 49226862424)](https://github.com/iceroot-network/desktop-wallet/actions/runs/49226862424) |
| Go SDK | `12645e483c463614617cab810a94243939a1f654` | `0bbb7d918da61df0cffdf76c55bd6519b15a562b` | 2026-12-15 | [SDK checks (run 49466817223)](https://github.com/iceroot-network/sdk-go/actions/runs/49466817223) |

Before the next wallet release, align the browser, mobile and desktop wallets on the same sdk-rust commit and test all three against it.

For every wallet or Go SDK release or tag, update the table and include `built against sdk-rust <40-character commit hash>` in the release notes with a link to the passing test run. Use the full commit hash from the shipped source.

## The node mirror

`vendor/heartwood/` holds Heartwood Core's Apache-2.0 crypto and primitives crates. The verifier crates under `vendor/<crate>/` are copied as committed upstream. Use `tools/mirror-node.sh PATH-TO-CHECKOUT` with a clean checkout from the public Heartwood Core repository on `origin/prod`. The script records the repository and commit in `vendor/heartwood/SOURCE` and writes the SHA-256 of every mirrored file to `vendor/heartwood/MANIFEST.sha256`. The Rust tests check those hashes.

The crate sources and embedded data match that public commit byte for byte. The previous mirror shortened the first documentation line in `packages/crypto/src/assets/bodies.rs`. The refreshed mirror copies that line as published. The script writes standalone Cargo manifests and a combined NOTICE. Review the mirror diff and rerun the vectors and SDK tests after refreshing it. Keep `vendor/heartwood-classical/` at `crypto-v0.1.0` for legacy ownership proofs.

## Two modules named `iceroot-sdk-wasm`

The Rust workspace crate `crates/iceroot-sdk-wasm` is the browser wallet's module: a narrow, exact export allow-list over the bindings, built by `tools/build-wasm.sh`. The TypeScript SDK repository has its own standalone `wasm/` crate with the same package name, which builds the TypeScript SDK's modules. Both are thin export layers over the same SDK crates (`iceroot-sdk` and `iceroot-sdk-bindings`, which the TypeScript repository's crate reaches by path), and they differ in the export layer: this one exports only the wallet's operations through an exact allow-list and has no network code, the other exports the SDK's wider API in modules chosen by feature. They live in different workspaces and are built by different tools, so the name does not clash in a build, but a reader should not take one for the other. When a document says "the wallet module", it means the crate in this repository; when it says "the TypeScript SDK's modules", it means the other.
