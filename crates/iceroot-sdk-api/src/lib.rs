//! A sans-IO client for the IceRoot chain's node API.
//!
//! The crate builds each request and decodes each answer; the host performs the HTTP exchange
//! with whatever it has (`fetch` in a browser or webview, reqwest natively, `net/http` in Go). One
//! description of the node's resources therefore serves every language the SDK is built for.
//!
//! - [`v2`]: the client of the chain's own node API (API version 2): requests as `POST` bodies,
//!   typed answers in the node's field names, every relay held to the pinned chain id and genesis
//!   hash, the node's errors and the rate limit as typed values, and the indexer's routes and
//!   event stream.
//! - [`Relay`], [`Request`], [`Response`]: the values exchanged with the host's transport.
//! - [`RateLimit`], [`RequestBudget`], [`Backoff`]: keeping to the node's request allowance.
//! - `HttpClient` (feature `http`, native targets only): an async reqwest transport that sends
//!   the calls of [`v2`] to the one checked relay each belongs to (`connect_v2` gives a
//!   `CheckedRelay`, `send_v2` sends through it), waiting once after a rate limit.
//! - [`AssetId`]: the asset id the node API client and the SDK's core share.
//!
//! # Feature `serde`
//!
//! With the feature `serde`, the request values ([`Request`], [`Response`], [`Relay`]) and
//! [`AssetId`] implement `Serialize` and `Deserialize`. The client stays sans-IO: the feature adds
//! no I/O and no dependency, only the JSON form that the SDK's bindings exchange (WebAssembly for
//! TypeScript today). An asset id is `ROOT` or 64 hex digits.

#![forbid(unsafe_code)]

mod call;
mod error;
mod limits;
mod request;
#[cfg(feature = "serde")]
mod serde_repr;
pub mod types;
pub mod v2;

#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
mod http;

pub use error::{ApiError, MAX_NODE_TEXT_CHARS, node_text};
pub use limits::{Backoff, RateLimit, RequestBudget};
pub use request::{MAX_RESPONSE_BYTES, Method, Relay, Request, Response};
pub use types::AssetId;

#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub use http::{CheckedRelay, HttpClient, HttpOptions, V2SendError};
