# iceroot-sdk-legacy

The legacy proof package of the IceRoot SDK: the ownership proofs of Solar addresses (version 1), exactly as the SDK made and checked them before it moved to the IceRoot chain's own formats. The [Legacy Signer](https://github.com/iceroot-network/browser-wallet) makes these proofs, and a holder of a Solar key shows one to bind the holding to an IceRoot account. The format is in [docs/ownership-proofs.md](../../docs/ownership-proofs.md).

- `ownership`: `build`, `parse`, `sign` and `verify` for the nine-line proof message and the signed proof (`{type, version, network, address, publicKey, algorithm, message, signature}`); `SolarKey::from_passphrase` (the SHA-256 of the exact text); `source_address` (network byte 63); `IceRootAccount`, the `ice1...` or `tice1...` account a proof names; `OwnershipProof::from_signature`, for a proof signed on a device such as a Ledger.
- `address`: the Base58Check address of the classical release.
- `error`: the one error type, with the codes and details the proofs always had (`InvalidProof` with its `reason`, `InvalidArgument`, `RandomnessUnavailable`, `SigningFailed`, `KeyReleased`).

The package is frozen and small. It depends on `heartwood-crypto` and on nothing else of the SDK, and no other crate of the SDK depends on it except the bindings, behind their `legacy` feature. It is not re-exported by `iceroot-sdk`.

## The pin

The package depends on Heartwood Core's byte-exact layer at the tag `crypto-v0.1.0`, the last classical release, which is what the proofs made so far were made with. The IceRoot chain's tags (from `crypto-id-v1`) have no secp256k1 layer, so no other crate could build against both. The pin deviates from the plan, which names the freeze `pq-final`: that tag does not exist, and the proofs of today are those of `crypto-v0.1.0`.

## Checks

```sh
cargo test -p iceroot-sdk-legacy
```

`tests/vectors.rs` runs the 119 recorded records of `vectors/sdk/S08-ownership-proofs.jsonl` (made by the Legacy Signer's own format checks and the reference implementation's keys, addresses and signatures): 112 records give the recorded output byte for byte, and 7 are documented differences where this package is stricter (a Solar address with a bad checksum or another network byte, a date that does not exist, a typed account with a character outside ASCII). With `LEGACY_VECTORS_DUMP=<file>` set, the test also writes the outcome of every record, one line each, so that two builds can be compared as files.
