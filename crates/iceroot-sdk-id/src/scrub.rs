//! Clearing what the signer's library leaves in the stack.
//!
//! Key generation and signing run in the ML-DSA library of Heartwood Core, whose frames are
//! large (key generation alone has one of about 146 KiB) and copy the seed and what it expands to
//! (the secret vectors and the signing key) into them. A frame the library leaves is not cleared
//! by the library, and the library cannot be changed here. Where the stack is the module's linear
//! memory (WebAssembly), the host can read those bytes and a later call may not overwrite them for
//! a long time, so each use of the library is followed by [`stack`], which overwrites the stack
//! below its caller with zeros. Natively the stack is not part of any memory a host reads, and
//! its size is the platform's, so nothing is done there.

/// How many bytes of the stack below the caller are overwritten: more than the library reaches
/// (key generation and signing use up to about 340 KB below their caller, measured by the memory
/// test of the Go host module, which fails when a frame of the library lies below this range),
/// and less than the 1 MiB stack of a module with room for the callers.
#[cfg(target_arch = "wasm32")]
const SCRUBBED_BYTES: usize = 448 * 1024;

/// Overwrites with zeros the stack below the caller's frame, so that what a call of the library
/// leaves in its frames does not outlive it.
#[cfg(target_arch = "wasm32")]
#[inline(never)]
pub(crate) fn stack() {
    let mut frame = [0u8; SCRUBBED_BYTES];
    // The array is zero already; handing it out makes the compiler keep the whole frame.
    std::hint::black_box(&mut frame);
}

/// Nothing to clear: the stack is not in memory a host reads.
#[cfg(not(target_arch = "wasm32"))]
#[inline(always)]
pub(crate) fn stack() {}
