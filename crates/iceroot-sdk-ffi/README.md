# iceroot-sdk-ffi

The exports the Go SDK calls. [sdk-go](https://github.com/iceroot-network/sdk-go) embeds this crate built for `wasm32-wasip1` and runs it with wazero, in pure Go, with no cgo. Every operation hands its work to [`iceroot-sdk-bindings`](../iceroot-sdk-bindings/README.md), the boundary the TypeScript module and the Tauri plugin share, so the three bindings read and write the same values. The crate performs no network or file input or output: Go makes the HTTP exchanges the node API client prepares, and hands the answers back to be decoded.

## The boundary

- Four exports: `sdk_alloc(length) -> pointer`, `sdk_call() -> u64`, `sdk_clear()` and `sdk_wipe_stack()`. `sdk_alloc` gives the one input buffer (at most 16 MiB); the host writes a JSON request there and calls `sdk_call`, whose result holds the answer's pointer in its upper 32 bits and its length in the lower 32 bits, or zero when the input or the answer is too large. The host reads the answer before the next call, then calls `sdk_clear`, which overwrites both buffers, and `sdk_wipe_stack`, which overwrites 64 KiB of the stack. No pointer the host passes is ever read.
- A request is `{ op, ...arguments }`; an answer is `{ result }` or `{ error: { code, message, details } }`, with the stable codes of the SDK's errors and `InvalidArgument` for a value of the wrong shape. `src/dispatch.rs` lists the operations. Bytes cross as hex, and amounts, nonces and other wide integers as decimal strings.
- Keys stay in the module behind handles, numbers that are never reused within an instance. Releasing a handle overwrites the key where it is held. Passwords, and phrases the host holds as bytes (`phraseHex`), cross as hex and are decoded into buffers that are overwritten after use; every string of a parsed request is overwritten before the call returns.
- The host calls one operation at a time, supplies randomness through WASI, and closes the instance after a trap or a cancelled call, so no handle outlives an interrupted operation.

`Session::call` runs the same dispatcher natively, and the `json` example reads one request per line and writes one answer per line, for the Go SDK's differential tests against native Rust.

## The host's transport

The module performs no input or output, so the bounds of the node API client's transport are the host's to keep, as they are `HttpClient`'s in Rust and the `fetch` transport's in TypeScript. The Go SDK's transport must keep them:

- It reads at most `maxResponseBytes` (8 MiB) of an answer, through a reader limited to one byte more, and never decompresses it: a relay that declares or sends a longer body is unavailable, like a relay that cannot be reached, and the next relay is tried.
- After HTTP 429 it asks `backoffDelay` for the wait (`attempt` from 0, and `retryAfterMs` from the error's `retryAfterSeconds` when the node sent one). A `null` answer means the relay's retries are spent or the node asked for more than `maxRetryAfterMs` (one minute): the host tries the next relay instead of waiting, and reports `RateLimited` after the last one.

`transportLimits` gives both bounds, so the host reads them from the module rather than repeating them.

## Building

```sh
rustup target add wasm32-wasip1
CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar \
  cargo build --locked -p iceroot-sdk-ffi --release --target wasm32-wasip1
cargo test --locked -p iceroot-sdk-ffi
```

The Go SDK's `scripts/build-wasm.sh` builds the module it embeds from this crate with fixed release settings, so that the same sources give the same bytes. The feature `test-seams` adds the keystore vectors' salts and nonces for the differential tests; it is never enabled in the embedded module, which refuses an `aux` argument. 
The operations whose names begin with `id` are for the IceRoot chain's own formats (`src/id.rs`): `idChainLoad` and `idChainRelease` hold a chain by handle; `idKeySeed` and `idKeyPhrase` make an ML-DSA-65 key behind a handle (`idKeyRelease`), `idKeyPhrase` from a `phrase` text or from `phraseHex`, the phrase as hex bytes that are wiped after use; `idKeyKeystore` opens a keystore (`keystore` as hex, `password` as hex, the BIP39 passphrase as `passphraseHex` or, with the caveat of the crate documentation on text forms, as `passphrase`, an optional `maxMemoryKib`) to the key of an `account` and `index` of the phrase it holds, so that neither the phrase nor the seed reaches the host: the answer is the handle, the public key, the address and the path, as for `idKeyPhrase`; `idSignMessage` is the plain path, which refuses sign-in text of both versions; `idSignInBuild`, `idSignInParse`, `idSignInSign` and `idSignInVerify` build, check, sign and verify the sign-in message of version 2, the signing only after the checks against the asking page's origin and the key's identity; `idVerifyMessage` verifies a message signature.

## Offline transfer rehearsal

Use `idChainLoadOffline` with a local `network` object, independent `chainId` (decimal text), `genesisHash` (64 hex digits) and `hrp` (`ice`). All three pins must match the file. The operation returns the same `handle` and `summary` as `idChainLoad`. Release the handle with `idChainRelease`.

Use a synthetic chain identity and disposable signing keys. This path retains the test coin type, accepts no relay or indexer and cannot start a network session. It does not enable a live mainnet preset.
