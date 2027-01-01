# iceroot-sdk-bindings

The boundary the IceRoot SDK's bindings share. The SDK's TypeScript interface has two implementations: the WebAssembly module of [sdk-typescript](https://github.com/iceroot-network/sdk-typescript), and the native Tauri plugin [`tauri-plugin-iceroot`](../tauri-plugin-iceroot/README.md). The Go exports in [`iceroot-sdk-ffi`](../iceroot-sdk-ffi/README.md) use this boundary too. All three hand the same calls to the SDK's Rust core, so the code that reads their arguments and writes their answers lives in this crate once.

- Arguments and answers are in the JSON forms of the TypeScript API: camel-case fields, amounts, nonces and other integers a JavaScript number cannot hold as decimal strings.
- Every failure is a `BindingError` with the stable code and structured details of the crate that raised it (the core, the node API client, the vote library, the keystore), plus `InvalidArgument` for a value of the wrong shape.
- Keys are held by the binding (`id::keys::IdKey`, `legacy::ProofKey`) and wiped where they are held on release or drop; secrets given as bytes are overwritten with zeros.
- Relay and indexer sessions refuse a configuration with another address prefix (`WrongChain`) or a token other than ROOT with 18 decimals (`WrongToken`), including on later reads.
- No I/O: `id::api` builds a node request and decodes its answer; the host sends it.

Applications do not depend on this crate. Rust applications use `iceroot-sdk`; web and Tauri applications use the TypeScript package.

The feature `id` (on by default) holds the IceRoot chain's own formats in `id`: ML-DSA-65 keys, Bech32m addresses, the builders of its transactions, the version 2 node API and the version 2 sign-in message. A host that turns default features off, such as the core WebAssembly module of the TypeScript package, links none of it.

The feature `legacy` holds the ownership proofs of Solar addresses in `legacy`, from the legacy proof package (`iceroot-sdk-legacy`, pinned to the last classical release); a host that leaves it off links none of the classical formats.

The features `fixed-aux` and `keystore-testing` are the test seams of the bindings' test builds (fixed randomness for the proofs, the keystore vectors' salts and nonces). No build that ships enables them; `tools/check-deps.sh` refuses them on any normal edge of the workspace.
