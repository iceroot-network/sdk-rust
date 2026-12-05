# iceroot-sdk-wasm

The WebAssembly module of a browser wallet: a recovery phrase, a keystore and an ML-DSA-65 key that stay inside the module, and transactions (a transfer, a burn, a vote, a name registration and a name claim) that are previewed, confirmed, signed and prepared for a relay, with no network code. It is built for `wasm32-unknown-unknown` with the wasm-bindgen CLI at the version of the crate's pin (0.2.129) and runs in a Worker owned by an extension page. Every rule comes from [`iceroot-sdk-bindings`](../iceroot-sdk-bindings/README.md) (`id::wallet`, `id::signing`, `id::api`), the same code the desktop plugin runs. This module is not the Go module (`iceroot-sdk-ffi`) and shares nothing with the classical release's module.

## The surface

The exports are an exact allow-list: [`exports.txt`](exports.txt) is the module's whole export section, `EXPORTS` in `src/lib.rs` names the functions, and two tests keep them equal (a unit test against the source, a Node test against the built module, which also refuses any import but its own glue). There is no export that calls an operation by name.

| Group | Exports |
|---|---|
| Phrases | `phraseNew` (held by handle), `phraseWords` (once), `phraseVerify`, `phraseDiscard`, `phraseCheck` |
| Wallet | `walletSeal`, `walletSealTyped`, `walletUnlock`, `walletReveal`, `walletChangePassword`, `walletExport`, `walletRestore`, `keyInfo`, `keyRelease`, `lock`, `wipeStack` |
| Amounts | `amountParse`, `amountFormat` |
| Relay (no I/O) | `linkNetworkList`, `linkNew`, `linkConfiguration`, `linkAccept`, `linkPin`, `linkPrepare`, `callDecode`, `callRelease`, `feesNew`, `signingFacts` |
| Transactions | `draftTransfer`, `draftBurn`, `draftVote`, `draftNameRegister`, `draftNameClaim`, `sign`, `draftRelease`, `submitRequest`, `submitOutcome`, `signedRelease` |
| Name authorization | `draftNameAuthorization`, `signNameAuthorization` |
| Message and sign-in | `messageSign`, `signInCheck`, `signInSign` |
| | `walletAbi` (the version of this surface) |

- **Secrets in.** A phrase or password is a `Uint8Array` of UTF-8. The call overwrites it with zeros whatever the outcome (the array is copied in and the zeros are copied back), so the host keeps no copy.
- **Secrets out.** Only `phraseWords` (once) and `walletReveal` return words, as a new `Uint8Array` the host overwrites after use; the module wipes its own copy. No signature, witness or signing payload is ever returned. After every call that handled a key the host calls `wipeStack`; `lock` wipes and forgets every held value, and handle numbers are never reused.
- **Wallet rules** (`iceroot_sdk_bindings::id::wallet`, policy `WEB`): the web preset (64 MiB, 4 passes, 4 lanes) at rest; keystores of up to 256 MiB are opened, anything above is refused from the header before any derivation; a password has at least 12 characters on every write (seal, change, export, a restore that moves a keystore); a keystore is never rewritten with less than it had, except `walletExport` (web preset, by design); every keystore written is opened again and must give the same address first. The keystore format is unchanged.
- **Preview rule.** Every `draft...` export answers `{ draft, preview, digest }`. The preview is text written from the draft's own unsigned bytes and names the network, chain id and genesis hash of the profile's pin; `sign` takes the digest of the preview the holder confirmed, refuses another draft's digest (`PreviewMismatch`), writes the preview again before signing, and reads the signed bytes back with the node's decoder. A chain the profile does not pin builds nothing (`ChainNotPinned`). A name registration and a name claim are judged by the name lists of the milestone the accepted configuration states. A claim is the new account's first transaction: `draftNameClaim` takes the holder's authorization, the holder's confirmed nonce and the next block's height (from `accountDetails`), and refuses a stale or expired authorization.
- **Name authorization.** The holder gives its name to a new account with an off-chain permission: `draftNameAuthorization` previews it (name, holder, claimant, the holder's confirmed nonce, expiry height, and the pinned chain), and `signNameAuthorization` signs it, with the held key as member 0, only with that preview's digest. Its answer, `{ name, holder, claimant, holderNonce, expiry, entries }`, is what the claimant's wallet passes to `draftNameClaim`; its signature is meant for the claimant, like a message signature for a website. `sign` refuses an authorization and `signNameAuthorization` a transaction (`InvalidArgument`).
- **Message rule.** `messageSign(link, key, text)` signs UTF-8 text of at most 4,096 bytes (`MessageTooLong` above); a sign-in message, an ownership proof's text and an account link's text are refused (`InvalidArgument`). `signInCheck` and `signInSign` take the origin the browser reports for the page that asks and the host's clock; the message must be for that exact origin (its URI is the origin's `/login`), this key and address, this network and this time (`InvalidSignIn`), and `signInSign` runs every check again before it signs. Each answer is `{ address, publicKey, signature, algorithm, network }`, all public: the signature is a proof meant for the website. All three need a link whose configuration was accepted and a pinned chain. No format changes.
- **Relay rule.** `linkAccept` holds the relay to the profile's pin (`WrongChain`) and to ROOT with 18 decimals (`WrongToken`) before anything else of it is used; until then only the configuration can be asked (`RelayNotChecked`). `linkPrepare` prepares reads only; a submission exists only as `submitRequest` of a signed handle, and `submitOutcome` reads the answer (`NotSent` with the node's stable refusal code; the signed transaction is kept to be sent again).
- Errors are JavaScript `Error`s whose `name` is the SDK's stable code and whose `details` object carries the fields.

## Build and test

```sh
tools/build-wasm.sh web OUT_DIR   # iceroot_signer.js and iceroot_signer_bg.wasm (profile `wasm`)
tools/test-wasm.sh                # every gate below, in WebAssembly
```

The wasm-bindgen CLI and `wasm-bindgen-test-runner` must be at 0.2.129 (the lockfile's version); Node 22 or later runs them. `tools/test-wasm.sh` runs the keystore crate's tests (including the S07 vectors) in WebAssembly, this crate's `tests/flows.rs` in WebAssembly (and natively with `cargo test -p iceroot-sdk-wasm`), and `tests/node/module.test.mjs` against the built module through its glue: the allow-list, wiped arrays, the one shape of the words, answers without secrets, a scan of the instance's memory after `lock` and `wipeStack` (with a positive control), the Argon2 time at the web preset, and the ROOT check.

Byte fixtures in `tests/data`: `rust-{web,mobile,desktop}.irks` were written by native Rust and open in the module; `wasm-web.irks` was written by the built module (`UPDATE_FIXTURES=1`) and opens in native Rust and in WebAssembly. `devnet-phrase.txt` and the addresses in `flows.rs` are the devnet fixture's accounts 0 to 2 (the last two are the donation addresses of the configuration fixture, an independent check).
