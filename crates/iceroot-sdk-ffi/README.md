# iceroot-sdk-ffi

The exports the Go SDK calls. [sdk-go](https://github.com/iceroot-network/sdk-go) embeds this crate built for `wasm32-wasip1` and runs it with wazero, in pure Go, with no cgo. Every operation hands its work to [`iceroot-sdk-bindings`](../iceroot-sdk-bindings/README.md), the boundary the TypeScript module and the Tauri plugin share, so the three bindings read and write the same values. The crate performs no network or file input or output: Go makes the HTTP exchanges the node API client prepares, and hands the answers back to be decoded.

## The boundary

- Four exports: `sdk_alloc(length) -> pointer`, `sdk_call() -> u64`, `sdk_clear()` and `sdk_wipe_stack()`. `sdk_alloc` gives the one input buffer (at most 16 MiB); the host writes a JSON request there and calls `sdk_call`, whose result holds the answer's pointer in its upper 32 bits and its length in the lower 32 bits, or zero when the input or the answer is too large. The host reads the answer before the next call, then calls `sdk_clear`, which overwrites both buffers, and `sdk_wipe_stack`, which overwrites 64 KiB of the stack. No pointer the host passes is ever read.
- A request is `{ op, ...arguments }`; an answer is `{ result }` or `{ error: { code, message, details } }`, with the stable codes of the SDK's errors and `InvalidArgument` for a value of the wrong shape. `src/dispatch.rs` lists the operations. Bytes cross as hex, and amounts, nonces and other wide integers as decimal strings.
- Keys stay in the module behind handles, numbers that are never reused within an instance. Releasing a handle overwrites the key where it is held. Passwords, and phrases the host holds as bytes (`phraseHex`), cross as hex and are decoded into buffers that are overwritten after use; every string of a parsed request is overwritten before the call returns.
- A serialized draft (`draftRead`, `draftSign`) is read with the profile alone, or, when the request also carries `configuration`, on that chain: the one the host's connection loaded. On it, a draft built under another network configuration is refused with `NetworkMismatch` (`details.reason`: `configuration`). The floor is computed at the draft's own height, which the builder chose, so the host also gives `height`, the height of the network's next block as its connection last read it: a fee at that floor reads `floor` when the floor at `height` is the same, and `unverified` when a change of the fee table lies between the two heights. Without `height`, such a fee reads `floor` only when the chain's fee table gives the same floor at every height. With the profile alone, the floor is that of the configuration the draft carries, which the pinned network hash does not cover, so such a fee reads `unverified`. A host shows an `unverified` fee as an amount, never as the network's minimum. A `height` without `configuration` is refused with `InvalidArgument`.
- The host calls one operation at a time, supplies randomness through WASI, and closes the instance after a trap or a cancelled call, so no handle outlives an interrupted operation.

The checks of a profile against the chain a node serves stay in Rust. `Session::call` runs the same dispatcher natively, and the `json` example reads one request per line and writes one answer per line, for the Go SDK's differential tests against native Rust.

## The host's transport

The module performs no input or output, so the bounds of the node API client's transport are the host's to keep, as they are `HttpClient`'s in Rust and the `fetch` transport's in TypeScript. The Go SDK's transport must keep them:

- It reads at most `maxResponseBytes` (8 MiB) of an answer, through a reader limited to one byte more, and never decompresses it: a relay that declares or sends a longer body is unavailable, like a relay that cannot be reached, and the next relay is tried. `apiDecode` refuses a longer body with `BadResponse` as well, but only once the host has read it and sent it in, so that check does not bound the host's memory.
- After HTTP 429 it asks `backoffDelay` for the wait (`attempt` from 0, and `retryAfterMs` from the error's `retryAfterSeconds` when the node sent one). A `null` answer means the relay's retries are spent or the node asked for more than `maxRetryAfterMs` (one minute): the host tries the next relay instead of waiting, and reports `RateLimited` after the last one.

`transportLimits` gives both bounds, so the host reads them from the module rather than repeating them.

## Building

```sh
rustup target add wasm32-wasip1
CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar \
  cargo build --locked -p iceroot-sdk-ffi --release --target wasm32-wasip1
cargo test --locked -p iceroot-sdk-ffi
```

The Go SDK's `scripts/build-wasm.sh` builds the module it embeds from this crate with fixed release settings, so that the same sources give the same bytes. The feature `test-seams` adds fixed signing randomness for the differential tests; it is never enabled in the embedded module, which refuses an `aux` argument. While the core has the classical backend, the build compiles libsecp256k1 from C with clang; the Go program that embeds the module needs no C compiler.

The operation `signMessage` refuses, with `InvalidArgument`, an ownership proof's text and any text the sign-in parser accepts, of version 1 or version 2, for some network, origin, account and time, a lapsed challenge included. A website's sign-in message is signed with `signinSign`, which checks it against the origin of the page that asks and the key's identity first.

The operations whose names begin with `id` are for the IceRoot chain's own formats (`src/id.rs`): `idChainLoad` and `idChainRelease` hold a chain by handle; `idKeySeed` and `idKeyPhrase` make an ML-DSA-65 key behind a handle (`idKeyRelease`), `idKeyPhrase` from a `phrase` text or from `phraseHex`, the phrase as hex bytes that are wiped after use; `idSignMessage` is the plain path, which refuses sign-in text of both versions; `idSignInBuild`, `idSignInParse`, `idSignInSign` and `idSignInVerify` build, check, sign and verify the sign-in message of version 2, the signing only after the checks against the asking page's origin and the key's identity; `idVerifyMessage` verifies a message signature.
