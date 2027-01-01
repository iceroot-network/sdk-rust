//! The pieces of the node API client the bindings of the IceRoot chain's node API (version 2)
//! share: the request allowance, the wait after a rate limit, the relay URL check, and the
//! JSON forms of a request and a response.
//!
//! The client is sans-IO: the host performs the exchange (`fetch` in TypeScript, reqwest in the
//! Tauri plugin). Answers only leave as JSON; nothing is read back from JSON with `serde`.

use std::time::Duration;

use iceroot_sdk::Error;
#[cfg(feature = "id")]
use iceroot_sdk::api::{ApiError, Request, Response};
use iceroot_sdk::api::{Backoff, RateLimit, Relay, RequestBudget};
#[cfg(feature = "id")]
use serde::Serialize;
#[cfg(feature = "id")]
use serde_json::{Value, json};

#[cfg(feature = "id")]
use crate::error::BindingError;
use crate::error::Result;

/// The node's request allowance, spent before each request (the reference implementation allows
/// 100 requests per 60 seconds per client address by default).
#[derive(Debug, Clone)]
pub struct Budget {
    budget: RequestBudget,
}

impl Budget {
    /// A budget of `requests` per `window_ms` milliseconds.
    pub fn new(requests: u32, window_ms: f64) -> Budget {
        Budget {
            budget: RequestBudget::new(RateLimit {
                requests,
                window: Duration::from_millis(milliseconds(window_ms)),
            }),
        }
    }

    /// Takes one request at `now_ms` (any monotonic clock): 0 when granted, else the milliseconds
    /// to wait before asking again.
    pub fn acquire(&mut self, now_ms: f64) -> f64 {
        match self.budget.acquire(milliseconds(now_ms)) {
            Ok(()) => 0.0,
            Err(wait) => wait_ms(wait),
        }
    }

    /// Records that the node asked to wait `wait_ms` milliseconds at `now_ms`.
    pub fn block_for(&mut self, now_ms: f64, wait_ms: f64) {
        self.budget.block_for(
            milliseconds(now_ms),
            Duration::from_millis(milliseconds(wait_ms)),
        );
    }
}

/// The wait in milliseconds before retry number `attempt` (from 0) after HTTP 429, or `undefined`
/// when the retries are spent or the node's `Retry-After` is longer than a minute (the host then
/// reports the rate limit, or tries another relay, instead of waiting): 2 s doubling up to 30 s,
/// three retries, or the node's own `Retry-After` when that is longer.
pub fn backoff_delay(attempt: u32, retry_after_ms: Option<f64>) -> Option<f64> {
    Backoff::default()
        .delay(
            attempt,
            retry_after_ms.map(|ms| Duration::from_millis(milliseconds(ms))),
        )
        .map(wait_ms)
}

/// `url` as a relay URL: `http` or `https`, a host, no credentials, query string or fragment;
/// trailing slashes removed.
pub fn check_relay(url: &str) -> Result<String> {
    Ok(Relay::parse(url).map_err(Error::from)?.as_str().to_owned())
}

#[cfg(feature = "id")]
/// `value` in the client's JSON form.
pub(crate) fn to_text<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|error| BindingError::argument(error.to_string()))
}

#[cfg(feature = "id")]
/// A response from its status, its headers (a JSON array of `[name, value]` pairs, or empty) and
/// its body.
pub(crate) fn response(status: u16, headers: &str, body: &[u8]) -> Result<Response> {
    // A body longer than the client reads is refused before it is copied.
    if body.len() > iceroot_sdk::api::MAX_RESPONSE_BYTES {
        return Err(Error::from(ApiError::BadResponse {
            status,
            detail: format!(
                "the answer is {} bytes; at most {} are read",
                body.len(),
                iceroot_sdk::api::MAX_RESPONSE_BYTES
            ),
        })
        .into());
    }
    let mut response = Response::new(status, body.to_vec());
    if headers.trim().is_empty() {
        return Ok(response);
    }
    let bad = || BindingError::argument("the response headers are not [name, value] pairs");
    let pairs: Value = serde_json::from_str(headers).map_err(|_| bad())?;
    for pair in pairs.as_array().ok_or_else(bad)? {
        match pair.as_array().map(Vec::as_slice) {
            Some([Value::String(name), Value::String(value)]) => {
                response = response.with_header(name.clone(), value.clone());
            }
            _ => return Err(bad()),
        }
    }
    Ok(response)
}

#[cfg(feature = "id")]
pub(crate) fn request_json(request: &Request) -> Value {
    let mut value = serde_json::to_value(request).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        object.insert("target".into(), Value::String(request.path_and_query()));
        object.insert("headers".into(), json!(request.headers()));
    }
    value
}

/// Milliseconds from JavaScript: negative and non-finite values are 0.
fn milliseconds(value: f64) -> u64 {
    if value.is_finite() && value > 0.0 {
        // A float-to-integer `as` saturates, so no value can overflow.
        value.floor() as u64
    } else {
        0
    }
}

fn wait_ms(wait: Duration) -> f64 {
    let millis = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    // Waits are far below 2^53 milliseconds; a larger one is still a long wait.
    millis as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_backoff_and_relays() {
        let mut budget = Budget::new(2, 10_000.0);
        assert_eq!(budget.acquire(0.0), 0.0);
        assert_eq!(budget.acquire(1_000.0), 0.0);
        assert_eq!(budget.acquire(2_000.0), 8_000.0);
        budget.block_for(10_000.0, 5_000.0);
        assert_eq!(budget.acquire(11_000.0), 4_000.0);
        assert_eq!(budget.acquire(f64::NAN), 15_000.0);
        assert_eq!(backoff_delay(0, None), Some(2_000.0));
        assert_eq!(backoff_delay(1, Some(9_000.0)), Some(9_000.0));
        assert_eq!(backoff_delay(3, None), None);
        // A wait beyond a minute is not waited for, and never blocks a budget longer.
        assert_eq!(backoff_delay(0, Some(60_000.0)), Some(60_000.0));
        assert_eq!(backoff_delay(0, Some(60_001.0)), None);
        assert_eq!(backoff_delay(0, Some(3e12)), None);
        budget.block_for(20_000.0, 3e12);
        assert_eq!(budget.acquire(20_000.0), 60_000.0);
        assert_eq!(
            check_relay("http://127.0.0.1:4003/api/").unwrap(),
            "http://127.0.0.1:4003/api"
        );
        assert_eq!(
            check_relay("http://u:p@h/api").unwrap_err().code(),
            "InvalidRequest"
        );
    }

    #[cfg(feature = "id")]
    #[test]
    fn an_answer_longer_than_the_client_reads_is_refused_before_it_is_copied() {
        use iceroot_sdk::api::MAX_RESPONSE_BYTES;
        let fits = vec![b'x'; MAX_RESPONSE_BYTES];
        assert!(response(200, "[]", &fits).is_ok());
        let long = vec![b'x'; MAX_RESPONSE_BYTES + 1];
        let detail = format!(
            "the answer is {} bytes; at most {MAX_RESPONSE_BYTES} are read",
            MAX_RESPONSE_BYTES + 1
        );
        let error = response(200, "[]", &long).unwrap_err();
        assert_eq!(error.code(), "BadResponse");
        assert_eq!(error.details()["reason"], format!("HTTP 200: {detail}"));
        assert!(!error.message().contains(&detail));
    }
}
