![IceRoot SDK for Rust](banner.png)

# IceRoot SDK for Rust

Core Rust SDK for **IceRoot**, a post-quantum Layer 1 blockchain for digital asset continuity using **ML-DSA-65 (FIPS 204)** signatures, **Bech32m** (`ice` / `tice`) addresses, **QDPoS** validator voting, and **Seedbed** fixed-supply native assets.

Provides recovery phrases, ML-DSA-65 account and validator keys, ROOT amounts (18 decimals), transaction builders and signing, a sans-IO and async node API client, vote selection, and **Argon2id + XChaCha20-Poly1305** encrypted keystores on top of Heartwood Core's byte-exact crypto layer. Both the [TypeScript SDK](https://github.com/iceroot-network/sdk-typescript) and [Go SDK](https://github.com/iceroot-network/sdk-go) build on this workspace.

[Website](https://iceroot.com) · [Docs](https://docs.iceroot.com) · [Explorer](https://scan.iceroot.com) · [Downloads](https://iceroot.com/downloads) · [Whitepaper](https://docs.iceroot.com/reference/whitepaper/) · [Telegram](https://t.me/monolabs_org) · [Support](https://iceroot.com/support)

**Guides:** [SDK overview](https://docs.iceroot.com/developers/sdk/) · [Cryptography](https://docs.iceroot.com/core/cryptography/) · [Network status](https://docs.iceroot.com/network/status/) · [Maintaining](docs/maintaining.md)

> **Status:** Early development. The API may change before 1.0, nothing is published to crates.io, and there are no release tags yet. Public devnet is served over HTTPS at `https://api-devnet.iceroot.com/api` (indexer: `https://api-devnet.iceroot.com/indexer/api`).
>
> The public testnet is live. See the [current block height](https://scan.iceroot.com/?net=testnet) and the latest [Heartwood Core release, v0.2.0-testnet.1](https://github.com/iceroot-network/heartwood-core/releases/tag/v0.2.0-testnet.1). Connect to testnet (`chain_id: 17668`, `tice`, `genesis_hash: 355df584875be7a1f2d5c581afc3e6cb161e70fc9ea114922336139c16a9f454`) with `Profile::id_devnet`. Pin the chain ID and genesis hash and use `https://api-testnet.iceroot.com/api` for the relay and `https://api-testnet.iceroot.com/indexer/api` for the indexer. Mainnet remains inactive until launch. Solar ownership proofs live strictly in the separate [`iceroot-sdk-legacy`](crates/iceroot-sdk-legacy/README.md) crate. All other crates carry no classical devnet formats.

---

## Install

Depend on the public `prod` branch until the first tagged release is published:

```toml
[dependencies]
iceroot-sdk = { git = "https://github.com/iceroot-network/sdk-rust", branch = "prod" }
iceroot-sdk-id = { git = "https://github.com/iceroot-network/sdk-rust", branch = "prod" }
```

To pin an exact revision, replace `branch = "prod"` with the same `rev = "<commit>"` for both dependencies (`Cargo.lock` records the resolved commit; no `v0.1.0` tag exists yet). Heartwood Core's Apache-2.0 crypto and primitives crates are vendored under `vendor/` (source commit in `vendor/heartwood/SOURCE`), so building requires no separate `heartwood-core` fetch. The Rust toolchain is pinned in [rust-toolchain.toml](rust-toolchain.toml).

**Cargo features:**

| Feature | Default | Purpose |
| --- | :---: | --- |
| `keystore` | Yes | Encrypted recovery-phrase keystores (`Argon2id` + `XChaCha20-Poly1305`); disable with `default-features = false` |
| `http` | No | Native async HTTP transport for relay and indexer requests |
| `serde` | No | JSON serialization and deserialization for API values |

---

## Quickstart

Generate a recovery phrase, derive an ML-DSA-65 account on the IceRoot devnet profile, and print its Bech32m `tice` address (the profile pins the chain on first contact; none is pinned offline here):

```rust
use iceroot_sdk::{
    keys::AccountOptions,
    phrase::Mnemonic,
    profile::{Hrp, IdDevnetOptions},
    Profile,
};
use iceroot_sdk_id::IdAccount;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = Profile::id_devnet(IdDevnetOptions {
        relays: vec!["https://api-devnet.iceroot.com/api".to_owned()],
        indexer: Some("https://api-devnet.iceroot.com/indexer/api".to_owned()),
        ..IdDevnetOptions::default()
    })?;
    let phrase = Mnemonic::generate()?;
    let account = IdAccount::from_phrase(&profile, &phrase, &AccountOptions::default())?;
    println!("{}", account.address_text(Hrp::Tice));
    Ok(())
}
```

See [`iceroot-sdk-id`](crates/iceroot-sdk-id/README.md) for transaction builders, signing paths, and chain descriptions, and module `v2` of [`iceroot-sdk-api`](crates/iceroot-sdk-api/README.md) for the node API client.

---

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `iceroot-sdk` | Application entry point re-exporting core, API, vote selection, and optional keystore |
| `iceroot-sdk-core` | Network profiles, recovery phrases, amounts, derivation paths, sign-in messages, and plain message rules |
| [`iceroot-sdk-id`](crates/iceroot-sdk-id/README.md) | ML-DSA-65 accounts from phrases, validator keys from seeds, signing, Bech32m addresses, 18-decimal ROOT amounts, chain identity, and builders for transfers, burns, votes, and key operations |
| [`iceroot-sdk-api`](crates/iceroot-sdk-api/README.md) | Sans-IO requests and decoders for the node API and indexer, with optional native HTTP transport and `serde` support |
| [`iceroot-keystore`](crates/iceroot-keystore/README.md) | Password-encrypted recovery-phrase entropy using Argon2id and XChaCha20-Poly1305 |
| [`iceroot-vote`](crates/iceroot-vote/README.md) | Pure functions for four vote selection modes, vote validation, and checks of existing selections |
| [`iceroot-sdk-bindings`](crates/iceroot-sdk-bindings/README.md) | Shared JSON boundary and key handles for cross-language bindings |
| [`iceroot-sdk-wasm`](crates/iceroot-sdk-wasm/README.md) | Browser wallet WebAssembly module: phrase, keystore, and ML-DSA-65 keys behind handles, preview-checked transfers, and prepared relay calls with a strict export allow-list |
| [`iceroot-sdk-ffi`](crates/iceroot-sdk-ffi/README.md) | WebAssembly exports embedded by the Go SDK via `wazero` |
| [`tauri-plugin-iceroot`](crates/tauri-plugin-iceroot/README.md) | Tauri 2 native plugin for recovery phrases, keystores, voting, and legacy ownership proofs (separate workspace) |
| [`iceroot-sdk-legacy`](crates/iceroot-sdk-legacy/README.md) | Isolated Solar address ownership proofs pinned to the last classical release of Heartwood Core |

---

## Development & Verification

```sh
cargo fmt --all -- --check
cargo test --locked --workspace --all-features
cargo doc --locked --workspace --all-features --no-deps
tools/check-deps.sh
node tools/notice.mjs --check
```

See [docs/maintaining.md](docs/maintaining.md) for release steps, vectors, and cross-language checks, and [docs/](docs/) for format specifications ([keystores](docs/keystore-format.md), [ownership proofs](docs/ownership-proofs.md), and [security notes](docs/security-notes.md)).

---

## IceRoot Ecosystem

| Repository | Description |
| --- | --- |
| [heartwood-core](https://github.com/iceroot-network/heartwood-core) | Rust node implementation for IceRoot |
| [desktop-wallet](https://github.com/iceroot-network/desktop-wallet) | Non-custodial post-quantum desktop wallet with native Rust ML-DSA-65 signing |
| [sdk-rust](https://github.com/iceroot-network/sdk-rust) | Rust SDK core (this repository) |
| [sdk-typescript](https://github.com/iceroot-network/sdk-typescript) | TypeScript / JavaScript WebAssembly SDK built from this workspace |
| [sdk-go](https://github.com/iceroot-network/sdk-go) | Pure-Go SDK embedding `iceroot-sdk-ffi` via WebAssembly |
| [programs](https://github.com/iceroot-network/programs) | Public community programs, security bounty record, monthly statements, and payout bindings |

---

## Documentation & Security

- **Documentation:** [SDK guide](https://docs.iceroot.com/developers/sdk/) · [Indexer API](https://docs.iceroot.com/developers/indexer-api/) · [Network status](https://docs.iceroot.com/network/status/) · [Format specs](docs/) · [Telegram](https://t.me/monolabs_org)
- **Security:** Report vulnerabilities privately via [SECURITY.md](https://github.com/iceroot-network/.github/blob/prod/SECURITY.md); do not open public issues. See [docs/security-notes.md](docs/security-notes.md) for in-memory secret handling and its limits.
- **Contributing:** See [CONTRIBUTING.md](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md).

## Contribute

Sign the IceRoot [Contributor License Agreement](https://github.com/iceroot-network/.github/blob/prod/CLA.md) once, on your first pull request, by commenting with the sentence the CLA check asks for. You keep your copyright. If you contribute for an employer, read section 8 of the agreement first.

Issues are welcome. Please open one for a bug, a question or an idea. Private
security reports are welcome too. Send them as
[SECURITY.md](https://github.com/iceroot-network/.github/blob/prod/SECURITY.md)
describes. Do not put exploit details in a public issue.

The licence of every path is in the [License](#license) section below and in [REUSE.toml](REUSE.toml).

## License

The code is licensed under the [Apache License, Version 2.0](LICENSE)
(Apache-2.0). [REUSE.toml](REUSE.toml) lists every path.

The Heartwood Core crates that this SDK carries are the standalone cryptographic
crates (`heartwood-primitives` and `heartwood-crypto`). They are Apache-2.0 too.
[NOTICE](NOTICE) names them and lists the third-party credits. The node itself
has a different licence and is not part of this SDK.

The IceRoot name, the logos and the other brand assets are all rights reserved
and are not covered by this licence. See [TRADEMARK.md](TRADEMARK.md). Copyright
notices are in [COPYRIGHT.md](COPYRIGHT.md).
