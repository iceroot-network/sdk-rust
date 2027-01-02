//! Sending the calls of the IceRoot chain's own node API (API version 2).
//!
//! A v2 call belongs to one relay: the client that builds it ([`Api`]) was made from that relay's
//! checked configuration, and every answer is held to the pinned chain again. So the transport
//! does not fail over between relays, and the types tie the two together: [`HttpClient::connect_v2`] asks a relay for its configuration and gives
//! a [`CheckedRelay`], the relay and the [`Api`] made from its answer in one value, and every
//! other call is sent through it, to that relay and no other. A relay that was not checked can
//! only be asked for its configuration ([`HttpClient::configuration_v2`]) and for the name of its
//! network ([`HttpClient::network_list_v2`]); a host that keeps its calls in another form has
//! [`HttpClient::exchange_v2_unchecked`], which refuses any other route.
//!
//! The rate limit is one wait: HTTP 429 with a wait of at most [`Backoff::MAX_RETRY_AFTER`] is
//! waited for once (the wait the node named, else [`Backoff::initial`](crate::Backoff)), and the
//! call is sent again; a second 429, a wait over a minute or a client whose backoff allows no
//! retry gives [`Error::RateLimited`] with the wait the node asked for. The sans-IO decoders
//! never sleep; only this transport does. A missing history version can instead consume the
//! one retry, after a separate options read on the same server. Each request uses the budget.

use std::fmt;

use crate::error::ApiError;
use crate::limits::Backoff;
use crate::request::{Relay, Request, Response};
use crate::v2::{
    Api, Call, Configuration, Error, HistoryRetry, NetworkList, Unchecked, network_list,
};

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

/// A relay of the client whose configuration was read and held to the pinned chain, with the
/// [`Api`] made from that answer: the only value the other routes are sent through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRelay {
    relay: Relay,
    api: Api,
}

impl CheckedRelay {
    /// The relay the calls of this value go to.
    pub fn relay(&self) -> &Relay {
        &self.relay
    }

    /// The client of this relay: it builds the calls, [`HttpClient::send_v2`] sends them here.
    pub fn api(&self) -> &Api {
        &self.api
    }
}

/// The two routes a relay answers before its configuration is checked.
const UNCHECKED_ROUTES: [&str; 2] = ["/network/configuration", "/network/list"];

impl HttpClient {
    /// Builds a call with the [`Api`] of `checked` and sends it to that relay, then reads the
    /// answer with the call's reader.
    ///
    /// The request is a `POST` of the call's JSON body to its route under the relay's base path.
    /// A rate limit or a required history version permits one retry on the same relay.
    ///
    /// # Errors
    ///
    /// [`V2SendError::Transport`] when the relay gave no answer, [`V2SendError::Answer`] for the
    /// reader's errors, and [`Error::InvalidRequest`] (as an answer error) for a relay that is not
    /// one of the client's.
    pub async fn send_v2<T>(
        &self,
        checked: &CheckedRelay,
        build: impl FnOnce(&Api) -> Call<T>,
    ) -> Result<T, V2SendError> {
        let call = build(&checked.api);
        self.exchange_v2(checked, call.request(), |response| call.decode(response))
            .await
    }

    /// Sends `request` to the checked relay and reads the answer with `decode`, exactly as
    /// [`HttpClient::send_v2`] sends a call: for a host that keeps its calls in another form, such
    /// as the SDK's bindings, which hold each call with a reader that writes its answer as JSON.
    /// `decode` is called once per answer received, so it may be called again after a rate limit.
    /// The request is the host's own: it should come from the [`Api`] of this relay.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send_v2`].
    pub async fn exchange_v2<T>(
        &self,
        checked: &CheckedRelay,
        request: &Request,
        decode: impl Fn(&Response) -> Result<T, Error>,
    ) -> Result<T, V2SendError> {
        self.exchange_to(&checked.relay, Some(&checked.api), request, decode)
            .await
    }

    /// Like [`HttpClient::exchange_v2`] for a relay that was not checked: only the requests for
    /// its configuration and for the name of its network are sent.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send_v2`], and [`Error::InvalidRequest`] (as an answer error) for any
    /// other route, which is refused before anything is sent.
    pub async fn exchange_v2_unchecked<T>(
        &self,
        relay: &Relay,
        request: &Request,
        decode: impl Fn(&Response) -> Result<T, Error>,
    ) -> Result<T, V2SendError> {
        if !UNCHECKED_ROUTES.contains(&request.path()) {
            return Err(Error::InvalidRequest {
                reason: "a relay that was not checked is only asked for its configuration"
                    .to_owned(),
            }
            .into());
        }
        self.exchange_to(relay, None, request, decode).await
    }

    /// Asks `relay`, which was not checked, for its configuration: the request of `unchecked`,
    /// whose reader refuses a relay of another chain id, genesis hash or network name.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send_v2`], and [`Error::WrongChain`] (as an answer error).
    pub async fn configuration_v2(
        &self,
        relay: &Relay,
        unchecked: &Unchecked,
    ) -> Result<Configuration, V2SendError> {
        let call = unchecked.configuration();
        self.exchange_v2_unchecked(relay, call.request(), |response| call.decode(response))
            .await
    }

    /// Asks `relay`, which was not checked, for the name of the network it serves. The answer
    /// carries no fact of the chain; the configuration request needs the name.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send_v2`].
    pub async fn network_list_v2(&self, relay: &Relay) -> Result<NetworkList, V2SendError> {
        let call = network_list();
        self.exchange_v2_unchecked(relay, call.request(), |response| call.decode(response))
            .await
    }

    /// Asks `relay` for its configuration and, if it is the pinned chain's, makes the client of
    /// the relay: the one way from an [`Unchecked`] relay to the routes that need a checked one.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::configuration_v2`].
    pub async fn connect_v2(
        &self,
        relay: &Relay,
        unchecked: &Unchecked,
    ) -> Result<CheckedRelay, V2SendError> {
        let configuration = self.configuration_v2(relay, unchecked).await?;
        let api = unchecked.accept(&configuration)?;
        Ok(CheckedRelay {
            relay: relay.clone(),
            api,
        })
    }

    async fn send_once(&self, relay: &Relay, request: &Request) -> Result<Response, V2SendError> {
        self.spend(relay).await;
        self.fetch(relay, request)
            .await
            .map_err(V2SendError::Transport)
    }

    async fn exchange_to<T>(
        &self,
        relay: &Relay,
        api: Option<&Api>,
        request: &Request,
        decode: impl Fn(&Response) -> Result<T, Error>,
    ) -> Result<T, V2SendError> {
        if !self.relays.contains(relay) {
            return Err(Error::InvalidRequest {
                reason: "the relay is not one of the client's".to_owned(),
            }
            .into());
        }
        let response = self.send_once(relay, request).await?;
        let error = match decode(&response) {
            Ok(answer) => return Ok(answer),
            Err(error) => error,
        };
        let retry;
        let request = match &error {
            Error::RateLimited { retry_after } if response.status() != 400 => {
                let wait = retry_after.unwrap_or(self.backoff.initial);
                if self.backoff.max_retries == 0 || wait > Backoff::MAX_RETRY_AFTER {
                    return Err(error.into());
                }
                self.block(relay, wait);
                request
            }
            _ => {
                let Some(refresh) =
                    api.and_then(|api| HistoryRetry::new(request, &error, || api.options()))
                else {
                    return Err(error.into());
                };
                let options = self.send_once(relay, refresh.options()).await?;
                retry = refresh.retry(&options)?;
                &retry
            }
        };
        decode(&self.send_once(relay, request).await?).map_err(V2SendError::Answer)
    }
}
