# iceroot-sdk-id

Keys and signing for the IceRoot network's own chain, whose accounts and validators use ML-DSA-65.

- `derive`: a 32-byte ML-DSA-65 seed from a BIP39 seed by hardened derivation. The master node is `HMAC-SHA512("ML-DSA-65 seed", seed)`, a step at index `i` (at least 2^31) is `HMAC-SHA512(chain code, 0x00 || key || i)`, and the seed is the key part of the last node. Non-hardened steps do not exist.
- `MlDsaKey`: a seed with its public key, key id, node id and address. It signs messages and transaction witness entries through Heartwood Core, and shows nothing of its seed.
- `IdAccount`: the key at `m/44'/coin'/account'/0'/index'` of a recovery phrase of 18, 21 or 24 words, with the coin type of the profile.

A validator's consensus and node keys are never derived from a phrase: they are made from 32-byte seeds (`MlDsaKey::from_seed`).

The derivation is checked against the reference of Heartwood Core's specification tools: its published vectors, and the whole public development seed fixture (three allocation accounts and the account, consensus and node seeds of 53 validators) in `vectors/heartwood/id/devnet-fixtures/`. The public keys, key ids, node ids and addresses of 30 keys with known seeds are checked against the copy of the `I01` class.

## Status

The keystore does not yet write or read the payload kind `ml-dsa-65-seed` (the kind is reserved in the format; see [the format](../../docs/keystore-format.md)). A phrase account is kept in a keystore as its phrase entropy, as before.
