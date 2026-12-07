//! JSON exports over the shared SDK bindings, hosted by Go through WASI.
//!
//! The host owns one serialized session. Keys stay here until released or the instance closes.
//! The ABI accepts no caller-supplied pointers: allocation owns the one input buffer, call reads
//! it, and clear wipes both buffers. Results pack an output pointer in the high 32 bits and its
//! length in the low 32 bits. Requests and responses are limited to 16 MiB.
//!
//! The host must call `sdk_clear` and then `sdk_wipe_stack` after every call, and read nothing of
//! the module's memory in between. The module clears the heap copies it makes of a secret and, where
//! the signer's library is used, the deep part of the stack below it; the shallow frames that carry
//! a 32-byte seed by value (the key's constructor, the derivation, the signer's entry) are left to
//! `sdk_wipe_stack`, which overwrites 64 KiB of the stack below its caller.
//!
//! A key can be made from a keystore (`idKeyKeystore`) without the phrase or the seed reaching the
//! host: the keystore is opened and the phrase dropped inside the call, and the answer is the
//! key's handle and public data. Its password is sent as hex, and its passphrase as `passphraseHex`
//! (or as `passphrase` text, with the caveat below).
//!
//! A secret text (a phrase, a passphrase) is sent as hexadecimal text in `phraseHex` and
//! `passphraseHex`, from a host that holds it as bytes. The text forms `phrase` and `passphrase`
//! are accepted for hosts that cannot; the parser unescapes a JSON string that has an escape
//! (`\"`, `\\`, `\n`, `\u0026`) into a buffer of its own that the module cannot reach, so such a
//! text may leave a copy in freed memory. A request that is not valid JSON, or names a field twice,
//! may leave the part of it that was read in the same way; the hosts of this repository send
//! neither.

mod abi;
mod dispatch;
mod id;
pub use dispatch::Session;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests_id;
