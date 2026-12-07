# IceRoot SDK for Rust

The IceRoot SDK for Rust provides recovery phrases, ML-DSA-65 keys, Bech32m addresses, ROOT amounts, transaction builders and signing for the IceRoot chain, a node API client, vote selection and encrypted keystores. It builds on Heartwood Core's byte-exact crypto layer. The [TypeScript SDK](https://github.com/iceroot-network/sdk-typescript) and [Go SDK](https://github.com/iceroot-network/sdk-go) build on this one.

## Status

- Early development. The API may change before 1.0.
- The one chain is the IceRoot network's own: the profile is `id-devnet`. There is no public testnet or mainnet profile yet.
- The public devnet is served over HTTPS: the node API at `https://api-devnet.iceroot.com/api` and the indexer at `https://api-devnet.iceroot.com/indexer/api`. The testnet and mainnet will have the same layout at `api-testnet.iceroot.com` and `api-mainnet.iceroot.com`. The old plain-HTTP addresses of the devnet (ports 27669 and 27670) are being closed; do not use them.
- The ownership proofs of Solar addresses, which the Legacy Signer makes, are the separate crate [`iceroot-sdk-legacy`](crates/iceroot-sdk-legacy/README.md). The other crates carry none of the formats of the earlier, classical devnet.
- Nothing is published to crates.io, and there are no release tags yet.

## Install

Use the public `prod` branch until the first release tag follows:

```toml
[dependencies]
iceroot-sdk = { git = "https://github.com/iceroot-network/sdk-rust", branch = "prod" }
```

For a fixed revision, replace `branch = "prod"` with `rev = "<exact commit>"`. `Cargo.lock` records the resolved commit. The `v0.1.0` tag does not exist yet. The node's crypto, primitives and finality crates are mirrored under `vendor/` (the commit is in `vendor/heartwood/SOURCE`), so building fetches nothing from heartwood-core. The toolchain is pinned in [rust-toolchain.toml](rust-toolchain.toml).

The default `keystore` feature can be disabled with `default-features = false`. Enable `http` for the native async HTTP transport, or `serde` for JSON serialization of API values.

## Quickstart

This function derives an account from a recovery phrase and writes its address. The profile pins the chain on first contact; here none is pinned.

```rust
use iceroot_sdk::{
    keys::AccountOptions,
    phrase::Mnemonic,
    profile::{Hrp, IdDevnetOptions},
    Profile,
};
use iceroot_sdk_id::IdAccount;

fn example() -> Result<(), Box<dyn std::error::Error>> {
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

The builders of the chain's transactions, the signing paths and the chain description are in [`iceroot-sdk-id`](crates/iceroot-sdk-id/README.md); its node API client is the module `v2` of [`iceroot-sdk-api`](crates/iceroot-sdk-api/README.md).

## Crates

| Crate | Purpose |
|---|---|
| `iceroot-sdk` | Application entry point; re-exports the core, API, vote library and optional keystore. |
| `iceroot-sdk-core` | The profile, recovery phrases, amounts, the wallet derivation path, the sign-in message and the rules for plain message signatures. |
| [`iceroot-sdk-api`](crates/iceroot-sdk-api/README.md) | Sans-IO requests and decoders for the chain's node API and indexer, with optional native HTTP transport and JSON serialization. |
| [`iceroot-vote`](crates/iceroot-vote/README.md) | Four vote selection modes, vote validation and checks of existing selections. Pure functions. |
| [`iceroot-sdk-bindings`](crates/iceroot-sdk-bindings/README.md) | Shared JSON boundary and key handles for language bindings. |
| [`tauri-plugin-iceroot`](crates/tauri-plugin-iceroot/README.md) | Tauri 2 plugin with native recovery phrases, keystores, the vote library and the legacy ownership proofs. Separate workspace. |
| [`iceroot-sdk-legacy`](crates/iceroot-sdk-legacy/README.md) | The legacy proof package: the ownership proofs of Solar addresses, pinned to the last classical release of Heartwood Core. |
| [`iceroot-sdk-ffi`](crates/iceroot-sdk-ffi/README.md) | WebAssembly exports embedded by the Go SDK using wazero. |
| [`iceroot-sdk-wasm`](crates/iceroot-sdk-wasm/README.md) | WebAssembly module of the browser wallet: phrase, keystore and ML-DSA-65 key behind handles, the preview-checked transfer, and prepared relay calls, with an exact export allow-list. |
| [`iceroot-keystore`](crates/iceroot-keystore/README.md) | Password-encrypted recovery-phrase entropy with Argon2id and XChaCha20-Poly1305. |
| [`iceroot-sdk-id`](crates/iceroot-sdk-id/README.md) | ML-DSA-65 accounts from recovery phrases, validator keys from seeds, signing, Bech32m addresses, ROOT amounts at 18 decimals, the chain identity and the builders of transfers, burns, votes and key operations with their fee floor, for the network's own chain. In development. |

## Documentation

- [SDK guide](https://docs.iceroot.com/developers/sdk/)
- [Node REST API](https://docs.iceroot.com/developers/rest-api/)
- [Network status](https://docs.iceroot.com/network/status/)
- Format specifications in [docs/](docs/): [ownership proofs](docs/ownership-proofs.md) and [keystores](docs/keystore-format.md).
- [Maintaining the SDK](docs/maintaining.md): development checks, releases and vectors.

## Security

Follow the [security policy](https://github.com/iceroot-network/.github/blob/prod/SECURITY.md). Do not open public issues for vulnerabilities.

How secret key material is held in memory, and the limits of that, is in [docs/security-notes.md](docs/security-notes.md).

## Contributing

See the [contribution guide](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md). Pull requests go against `dev`.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The SDK builds on Heartwood Core, which credits ARK Core (MIT License) and Solar Core (CC-BY-ND-4.0, copyright Solar Network); the copyright holder of Solar Core licenses the code adapted from Solar Core under the Apache License, Version 2.0. Heartwood Core's full notice is in [NOTICE](NOTICE).
