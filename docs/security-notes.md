# Security notes: how secret key material is held in memory

This page says what the SDK does with account seeds and recovery phrases in memory, and what it cannot do.

## What the SDK does

* An account seed is held in one heap allocation, made once, and wiped when the key is released. Key handles and the tables that hold them carry a pointer to it, never the bytes, so moving a key does not leave a copy behind.
* Request and answer buffers that carry a secret (the seed, the recovery phrase, the passphrase, the text derived from them) are filled in at their final size or written through a buffer that wipes the block it grows out of.
* A key opened from a keystore (the module's `idKeyKeystore`, which the Go package calls as `IDAccountFromKeystore`) is made inside the module: the keystore is decrypted into a buffer that is wiped when it is dropped, the phrase and its entropy are made from it and dropped in the same call, and the host receives the key's handle and public data only, never the phrase or the seed. The password and the BIP39 passphrase cross as hex, are decoded into buffers of their final size and are wiped on success and on every refusal. The memory test opens a keystore and looks for the phrase, its entropy, the password and every step of the derivation, while the key is live and after it is released; after a wrong password it looks for the password and the passphrase (nothing else was made); and it checks the stack after both.
* In the WebAssembly builds (the TypeScript package and the Go package), the module clears a stretch of its own stack after each key generation and each use of a signing key, and the host is told to call `sdk_clear` and `sdk_wipe_stack` after every call. A host that reads the module's memory after a key is released finds no copy of the seed. Tests in `crates/iceroot-sdk-ffi/tests/memory.rs` check this for the seed and for the recovery phrase. The browser wallet's module (`iceroot-sdk-wasm`) does the same: `wipeStack` after every key operation, `lock` wipes every held value, and a Node test scans the instance's memory for the phrase and the password after `lock` (with a positive control that finds a held phrase).

## What it cannot do

The ML-DSA library the SDK uses (through the `heartwood-crypto` crate at the pinned tag) derives the signing key from the seed inside its own functions. Those functions use large stack frames, and they do not clear them on return. The seed and the expanded key can therefore stay in stack memory below the caller until something overwrites it.

* In the WebAssembly builds the SDK's stack clearing covers the depth that was measured, and the memory tests fail if a call writes below the cleared range. The depth depends on the compiler and the library version, so the tests must be re-run when either changes.
* **A native Rust program that links the SDK has the same residue and no such clearing.** Anything that can read the process's memory after a key is made or used (a core dump, a swap file, another process with access) may find the seed or the expanded key. Run key operations in a process that is not dumped or swapped, keep them short-lived, and do not treat released keys as erased from the process image.

The residue is a property of the library, not of the SDK's own code. A fix inside the library, or a wrapper around it that clears its state, is planned for a later release.
