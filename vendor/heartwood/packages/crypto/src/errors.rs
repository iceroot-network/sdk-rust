//! Error types of the crate.
//!
//! Each area keeps its error enums in its own file below `errors/`, and this module re-exports
//! them all, so callers write `heartwood_crypto::errors::ConfigError` whatever file defines it.
//! The byte cursors' error is defined here.

use thiserror::Error;

mod config;

pub use self::config::*;

/// A read went past the end of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unexpected end of input at offset {offset}: {needed} bytes needed, {remaining} left")]
pub struct UnexpectedEnd {
    /// Offset of the read that failed.
    pub offset: usize,
    /// Bytes the read needed.
    pub needed: usize,
    /// Bytes that were left.
    pub remaining: usize,
}
