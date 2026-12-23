//! Transaction history negotiation for a single checked server.

use std::sync::atomic::Ordering;

use serde_json::{Map, Value, json};

use super::routes::{Api, Call, Context, identifier, read};
use super::{Error, NodeError, Options};
use crate::{Request, Response};

const V1: u32 = 1;
pub(super) const FIELD: &str = "history_version";

fn history_route(request: &Request) -> bool {
    matches!(
        request.path(),
        "/block" | "/block/transaction" | "/search/transactions"
    )
}

impl Options {
    /// The newest history version understood by both this SDK and this server.
    pub fn history_version(&self) -> Option<u32> {
        self.history_versions.as_ref()?.contains(&V1).then_some(V1)
    }
}

impl Api {
    /// The version negotiated by the last successful [options](Self::options) read on this
    /// client. A new client starts without a version. Clones share this in-memory state.
    pub fn history_version(&self) -> Option<u32> {
        self.history.load(Ordering::Relaxed).then_some(V1)
    }

    pub(super) fn history_field(&self, body: &mut Map<String, Value>, version: Option<u32>) {
        if version == Some(V1) && self.history_version() == version {
            body.insert(FIELD.into(), json!(V1));
        }
    }

    /// `/network/options`: the formats and operations a signer reads online. Decoding a
    /// successful answer also updates the history version for subsequent reads on this client.
    pub fn options(&self) -> Call<Options> {
        options_call(self.context())
    }
}

fn options_call(context: Context) -> Call<Options> {
    let body = json!({ "network_identifier": identifier(&context.network) });
    Call::new("/network/options", &body, context, |response, context| {
        let options: Options = read(response)?;
        if options.version.api_version != "2" {
            return Err(Error::bad(response.status(), "the API version is not 2"));
        }
        if let Some(history) = &context.history {
            history.store(options.history_version().is_some(), Ordering::Relaxed);
        }
        Ok(options)
    })
}

impl Context {
    pub(super) fn forget_unknown_version(&self, request: &Request, error: &Error) {
        if let Error::Node(node) = error
            && node.is_unknown_field()
            && node.field.as_deref() == Some(FIELD)
            && history_route(request)
            && let Some(history) = &self.history
        {
            history.store(false, Ordering::Relaxed);
        }
    }
}

impl<T> Call<T> {
    /// On a missing history version, ask this server for its options and retry once.
    /// A sans-IO host sends [the options request](HistoryRetry::options), then the request
    /// returned by [retry](HistoryRetry::retry), and passes the final answer straight to
    /// [decode](Self::decode). Never start another retry for that answer.
    pub fn history_retry(&self, error: &Error) -> Option<HistoryRetry> {
        HistoryRetry::new(self.request(), error, || options_call(self.context.clone()))
    }
}

/// A single refresh of the server's advertised history versions after a refusal.
#[derive(Debug)]
pub struct HistoryRetry {
    options: Call<Options>,
    request: Request,
    refusal: NodeError,
}

impl HistoryRetry {
    pub(crate) fn new(
        request: &Request,
        error: &Error,
        options: impl FnOnce() -> Call<Options>,
    ) -> Option<Self> {
        let Error::Node(node) = error else {
            return None;
        };
        if !node.is_history_version_required() || !history_route(request) {
            return None;
        }
        Some(Self {
            options: options(),
            request: request.clone(),
            refusal: node.clone(),
        })
    }

    /// Send this request to the same server as the refused read.
    pub fn options(&self) -> &Request {
        self.options.request()
    }

    /// Decode the options answer and rebuild the refused request. If history v1 is still
    /// unsupported, return the original refusal without sending anything else.
    pub fn retry(self, response: &Response) -> Result<Request, Error> {
        let options = self.options.decode(response)?;
        let Some(version) = options.history_version() else {
            return Err(Error::Node(self.refusal));
        };
        let mut body: Map<String, Value> =
            serde_json::from_str(self.request.body().unwrap_or_default())
                .map_err(|_| Error::invalid("a history request needs a JSON object"))?;
        body.insert(FIELD.into(), json!(version));
        Ok(Request::post_json(
            self.request.path().into(),
            Value::Object(body).to_string(),
        ))
    }
}
