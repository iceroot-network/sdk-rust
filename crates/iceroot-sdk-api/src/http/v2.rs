//! Sending the calls of the IceRoot chain's own node API (API version 2).
//!
//! A v2 call belongs to one relay: the client that builds it ([`Api`]) was made from that relay's
//! checked configuration, and every answer is held to the pinned chain again. So the transport
//! does not fail over between relays as it does for the Solar-compatible backend; the caller names
//! the relay, which must be one of the client's, and keeps one [`Unchecked`] and one [`Api`] per
//! relay. An [`Unchecked`] relay can only be asked for its configuration
//! ([`HttpClient::connect_v2`]).
//!
//! The rate limit is one wait: HTTP 429 with a wait of at most [`Backoff::MAX_RETRY_AFTER`] is
//! waited for once (the wait the node named, else [`Backoff::initial`](crate::Backoff)), and the
//! call is sent again; a second 429, a wait over a minute or a client whose backoff allows no
//! retry gives [`Error::RateLimited`] with the wait the node asked for. The sans-IO decoders
//! never sleep; only this transport does.

use std::fmt;

use crate::error::ApiError;
use crate::limits::Backoff;
use crate::request::{Relay, Request, Response};
use crate::v2::{Api, Call, Configuration, Error, Unchecked};

use super::HttpClient;

/// Why a v2 call did not give an answer.
#[derive(Debug, Clone, PartialEq)]
pub enum V2SendError {
    /// The relay could not be reached in time, answered with a redirect, or sent a body over the
    /// limit: [`ApiError::NodeUnavailable`] or [`ApiError::Timeout`].
    Transport(ApiError),
    /// The relay answered, and the answer is an error: a node error of its table, a rate limit
    /// that was waited for once already, a relay of another chain, or an answer that is not of the
    /// documented shape.
    Answer(Error),
}

impl V2SendError {
    /// The stable code: the transport's (`NodeUnavailable`, `Timeout`) or the answer's
    /// (`InvalidRequest`, `RateLimited`, `Node`, `WrongChain`, `BadResponse`).
    pub fn code(&self) -> &'static str {
        match self {
            V2SendError::Transport(error) => error.code(),
            V2SendError::Answer(error) => error.code(),
        }
    }
}

impl fmt::Display for V2SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            V2SendError::Transport(error) => write!(f, "{error}"),
            V2SendError::Answer(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for V2SendError {}

impl From<Error> for V2SendError {
    fn from(error: Error) -> Self {
        V2SendError::Answer(error)
    }
}

impl HttpClient {
    /// Sends a v2 call to `relay`, which must be one of [`HttpClient::relays`], and reads the
    /// answer with the call's reader.
    ///
    /// The request is a `POST` of the call's JSON body to its route under the relay's base path.
    /// A rate limit is waited for once as the module documentation says; nothing else is retried,
    /// and no other relay is tried.
    ///
    /// # Errors
    ///
    /// [`V2SendError::Transport`] when the relay gave no answer, [`V2SendError::Answer`] for the
    /// reader's errors, and [`Error::InvalidRequest`] (as an answer error) for a relay that is not
    /// one of the client's.
    pub async fn send_v2<T>(&self, relay: &Relay, call: &Call<T>) -> Result<T, V2SendError> {
        self.exchange_v2(relay, call.request(), |response| call.decode(response))
            .await
    }

    /// Sends `request` to `relay` and reads the answer with `decode`, exactly as
    /// [`HttpClient::send_v2`] sends a call: for a host that keeps its calls in another form, such
    /// as the SDK's bindings, which hold each call with a reader that writes its answer as JSON.
    /// `decode` is called once per answer received, so it may be called again after a rate limit.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send_v2`].
    pub async fn exchange_v2<T>(
        &self,
        relay: &Relay,
        request: &Request,
        decode: impl Fn(&Response) -> Result<T, Error>,
    ) -> Result<T, V2SendError> {
        if !self.relays.contains(relay) {
            return Err(Error::InvalidRequest {
                reason: "the relay is not one of the client's".to_owned(),
            }
            .into());
        }
        let retries = self.backoff.max_retries.min(1);
        let mut waited = 0;
        loop {
            self.spend().await;
            let response = self
                .fetch(relay, request)
                .await
                .map_err(V2SendError::Transport)?;
            match decode(&response) {
                Err(Error::RateLimited { retry_after }) => {
                    let wait = retry_after.unwrap_or(self.backoff.initial);
                    if waited >= retries || wait > Backoff::MAX_RETRY_AFTER {
                        return Err(Error::RateLimited { retry_after }.into());
                    }
                    // Nothing leaves for this client until the wait is over: `spend` sleeps.
                    self.block(wait);
                    waited += 1;
                }
                other => return other.map_err(V2SendError::Answer),
            }
        }
    }

    /// Asks `relay` for its configuration and, if it is the pinned chain's, makes the client of
    /// the relay: the one way from an [`Unchecked`] relay to the routes that need a checked one.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send_v2`], and [`Error::WrongChain`] (as an answer error) when the relay
    /// serves another chain id, genesis hash or network name than `unchecked` is held to.
    pub async fn connect_v2(
        &self,
        relay: &Relay,
        unchecked: &Unchecked,
    ) -> Result<Api, V2SendError> {
        let configuration: Configuration = self.send_v2(relay, &unchecked.configuration()).await?;
        Ok(unchecked.accept(&configuration)?)
    }
}
