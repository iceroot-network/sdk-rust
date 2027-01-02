//! An async HTTP client over reqwest (feature `http`, native targets only).
//!
//! It sends the calls of the chain's node API ([`crate::v2`]) to a relay it was checked against
//! (see [`CheckedRelay`]): HTTP 429 is waited out once, as the node's `Retry-After` says, and
//! requests are spent against a [`RequestBudget`] before they leave, so a busy client waits instead
//! of being refused.
//!
//! Requests go to the relays and nowhere else: the client never follows a redirect (the node API
//! does not redirect), and a relay that answers with one is skipped like a relay that cannot be
//! reached. An answer is read up to [`MAX_RESPONSE_BYTES`] and never decompressed: a relay that
//! declares or sends a longer body is skipped the same way, so no relay can make the client hold
//! more than that. No proxy is used: a proxy named in the process's environment (`HTTP_PROXY`,
//! `HTTPS_PROXY` or `ALL_PROXY`) or by the system is ignored, and every request goes directly to
//! the relay it was made for.
//!
//! HTTPS certificates are verified by the platform's verifier on Linux, macOS, Windows and iOS
//! (on Linux that verifier has no revocation lists, so it checks no revocation). On Android, where
//! that verifier needs the application's Java environment, the client trusts the Mozilla root
//! certificates it was built with (the `webpki-root-certs` crate) instead, with three consequences
//! there:
//!
//! - a relay whose certificate chains to a private or user-installed authority is refused;
//! - the roots are fixed when the application is built: a root Mozilla adds or distrusts later
//!   reaches the application only when it is rebuilt with a newer `webpki-root-certs` (the version
//!   in the application's `Cargo.lock`; `cargo update -p webpki-root-certs` before each release);
//! - no revocation is checked: a revoked certificate of a relay is accepted until it expires.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ApiError;
use crate::limits::{Backoff, RateLimit, RequestBudget};
use crate::request::{MAX_RESPONSE_BYTES, Method, Relay, Request, Response};

mod v2;

pub use self::v2::{CheckedRelay, V2SendError};

/// Settings of an [`HttpClient`]. Its `Debug` output names the extra headers but never shows
/// their values, which may be tokens.
#[derive(Clone)]
pub struct HttpOptions {
    /// Time allowed for one request, connection included; must be greater than zero. Default 15 s.
    pub timeout: Duration,
    /// The allowance to keep to with each relay (`requests` at least 1, `window` at least 1 ms).
    /// A node counts the requests it gets, so the relays of one client do not share it.
    /// Default: 100 requests a minute.
    pub rate_limit: RateLimit,
    /// The wait after HTTP 429. A call is sent again at most once, to the same relay, after the wait
    /// the node named, else after `initial`: here `max_retries` only says whether it is (not 0) or
    /// not (0), and `max` has no effect.
    pub backoff: Backoff,
    /// The `User-Agent` header.
    pub user_agent: String,
    /// Extra headers sent to every relay with every request, as `(name, value)` pairs: for a
    /// relay behind a proxy that asks for a token. The values never show in the `Debug` output
    /// of the options or of the client (they are marked sensitive). They reach the relays only,
    /// since the client follows no redirect and uses no proxy.
    /// Default: none.
    ///
    /// ```no_run
    /// use iceroot_sdk_api::{HttpClient, HttpOptions, Relay};
    ///
    /// # fn run(token: &str) -> Result<(), iceroot_sdk_api::ApiError> {
    /// let options = HttpOptions {
    ///     headers: vec![("authorization".to_owned(), format!("Bearer {token}"))],
    ///     ..HttpOptions::default()
    /// };
    /// let relays = vec![Relay::parse("https://devnet.example/api")?];
    /// let client = HttpClient::with_options(relays, options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for HttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let headers: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("HttpOptions")
            .field("timeout", &self.timeout)
            .field("rate_limit", &self.rate_limit)
            .field("backoff", &self.backoff)
            .field("user_agent", &self.user_agent)
            .field("headers", &headers)
            .finish()
    }
}

impl Default for HttpOptions {
    fn default() -> Self {
        HttpOptions {
            timeout: Duration::from_secs(15),
            rate_limit: RateLimit::REFERENCE_DEFAULT,
            backoff: Backoff::default(),
            user_agent: concat!("iceroot-sdk-api/", env!("CARGO_PKG_VERSION")).to_owned(),
            headers: Vec::new(),
        }
    }
}

/// Sends the calls of the node API over HTTP.
#[derive(Debug)]
pub struct HttpClient {
    http: reqwest::Client,
    relays: Vec<Relay>,
    /// One allowance for each relay, in the order of `relays`.
    budgets: Mutex<Vec<RequestBudget>>,
    backoff: Backoff,
    started: Instant,
}

impl HttpClient {
    /// A client for `relays` with default options.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidRequest`] without relays; [`ApiError::NodeUnavailable`] when the HTTP
    /// stack cannot be set up (for example no TLS roots).
    pub fn new(relays: Vec<Relay>) -> Result<Self, ApiError> {
        HttpClient::with_options(relays, HttpOptions::default())
    }

    /// A client for `relays` with explicit options.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::new`], and [`ApiError::InvalidRequest`] when `timeout` is zero,
    /// `rate_limit.requests` is zero, `rate_limit.window` is shorter than one millisecond, or an
    /// extra header has a name or value HTTP does not allow (the error names the header, never its
    /// value).
    pub fn with_options(relays: Vec<Relay>, options: HttpOptions) -> Result<Self, ApiError> {
        if relays.is_empty() {
            return Err(ApiError::invalid("at least one relay is needed"));
        }
        if options.timeout.is_zero() {
            return Err(ApiError::invalid(
                "the request timeout must be greater than zero",
            ));
        }
        if options.rate_limit.requests == 0 {
            return Err(ApiError::invalid(
                "the rate limit must allow at least one request per window",
            ));
        }
        if options.rate_limit.window < Duration::from_millis(1) {
            return Err(ApiError::invalid(
                "the rate limit window must be at least one millisecond",
            ));
        }
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in &options.headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| ApiError::invalid(format!("{name:?} is not an HTTP header name")))?;
            let mut value = reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                ApiError::invalid(format!(
                    "the value of the header {name} is not valid in HTTP"
                ))
            })?;
            value.set_sensitive(true);
            headers.append(name, value);
        }
        let builder = reqwest::Client::builder()
            .timeout(options.timeout)
            .user_agent(options.user_agent)
            .default_headers(headers)
            // A redirect would take the request, its headers and its body to a host the relay
            // list does not name; `fetch` skips a relay that answers with one.
            .redirect(reqwest::redirect::Policy::none())
            // The relays are the ones the profile names, and a request goes to them directly: a
            // proxy named by the environment (`HTTP_PROXY`, `ALL_PROXY`) or the system would see
            // every request and answer, and could stand in for the relay.
            .no_proxy()
            // Answers are read as sent, so their size limit holds for what is held in memory,
            // even where another dependency turns reqwest's decompression features on.
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd();
        #[cfg(target_os = "android")]
        let builder = builder.tls_certs_only(bundled_roots());
        let http = builder.build().map_err(|e| ApiError::NodeUnavailable {
            detail: format!("HTTP client: {e}"),
        })?;
        Ok(HttpClient {
            http,
            budgets: Mutex::new(vec![RequestBudget::new(options.rate_limit); relays.len()]),
            relays,
            backoff: options.backoff,
            started: Instant::now(),
        })
    }

    /// The relays of this client. A call goes to the relay it names, and to no other.
    pub fn relays(&self) -> &[Relay] {
        &self.relays
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The place of `relay` in the list, and so of its own allowance: a node counts the requests
    /// it gets, so one relay's limit holds back no call to another.
    fn place(&self, relay: &Relay) -> usize {
        self.relays.iter().position(|r| r == relay).unwrap_or(0)
    }

    async fn spend(&self, relay: &Relay) {
        let place = self.place(relay);
        loop {
            let wait = {
                let mut budgets = match self.budgets.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                match budgets.get_mut(place).map(|b| b.acquire(self.now_ms())) {
                    Some(Err(wait)) => wait,
                    _ => return,
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    fn block(&self, relay: &Relay, wait: Duration) {
        let mut budgets = match self.budgets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(budget) = budgets.get_mut(self.place(relay)) {
            budget.block_for(self.now_ms(), wait);
        }
    }

    async fn fetch(&self, relay: &Relay, call_request: &Request) -> Result<Response, ApiError> {
        let url = relay.url(call_request);
        let mut builder = match call_request.method() {
            Method::Get => self.http.get(&url),
            Method::Post => self.http.post(&url),
        };
        for (name, value) in call_request.headers() {
            builder = builder.header(name, value);
        }
        if let Some(body) = call_request.body() {
            builder = builder.body(body.to_owned());
        }
        let mut answer = builder.send().await.map_err(|e| transport_error(&e))?;
        let status = answer.status().as_u16();
        if answer.status().is_redirection() {
            return Err(ApiError::NodeUnavailable {
                detail: format!(
                    "{url} answered with a redirect (HTTP {status}), which the client does not follow"
                ),
            });
        }
        let headers: Vec<(&str, String)> = ["Retry-After", "X-Block-Height"]
            .into_iter()
            .filter_map(|name| {
                let value = answer.headers().get(name)?.to_str().ok()?;
                Some((name, value.to_owned()))
            })
            .collect();
        let too_long = |length: u64| ApiError::NodeUnavailable {
            detail: format!(
                "{url} answered with a body of {length} bytes or more; at most {MAX_RESPONSE_BYTES} are read"
            ),
        };
        let limit = u64::try_from(MAX_RESPONSE_BYTES).unwrap_or(u64::MAX);
        let declared = answer.content_length();
        if let Some(length) = declared.filter(|length| *length > limit) {
            return Err(too_long(length));
        }
        let expected = declared.map_or(0, |length| usize::try_from(length).unwrap_or(0));
        let mut body = Vec::with_capacity(expected);
        while let Some(chunk) = answer.chunk().await.map_err(|e| transport_error(&e))? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                let read = body.len().saturating_add(chunk.len());
                return Err(too_long(u64::try_from(read).unwrap_or(u64::MAX)));
            }
            body.extend_from_slice(&chunk);
        }
        let mut response = Response::new(status, body);
        for (name, value) in headers {
            response = response.with_header(name, value);
        }
        Ok(response)
    }
}

fn transport_error(error: &reqwest::Error) -> ApiError {
    if error.is_timeout() {
        ApiError::Timeout
    } else {
        ApiError::NodeUnavailable {
            detail: error.to_string(),
        }
    }
}

/// The Mozilla root certificates the crate is built with, which the client trusts on Android.
/// There the platform's verifier (reqwest's default) must first be given the application's Java
/// environment, which a library cannot do; without it, the first TLS handshake panics. The set is
/// the one of the `webpki-root-certs` version the application was built with, and no revocation
/// list is given, so none is checked (see the module documentation).
#[cfg(any(target_os = "android", test))]
fn bundled_roots() -> Vec<reqwest::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_debug_output_names_headers_without_their_values() {
        let options = HttpOptions {
            headers: vec![("x-api-key".to_owned(), "s3cret-token".to_owned())],
            ..HttpOptions::default()
        };
        let shown = format!("{options:?}");
        assert!(shown.contains("x-api-key"), "{shown}");
        assert!(!shown.contains("s3cret-token"), "{shown}");
        let client = HttpClient::with_options(
            vec![Relay::parse("http://127.0.0.1:4003/api").unwrap()],
            options,
        )
        .unwrap();
        assert!(!format!("{client:?}").contains("s3cret-token"));
    }

    #[test]
    fn the_bundled_roots_make_a_client() {
        let roots = bundled_roots();
        assert_eq!(roots.len(), webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
        assert!(roots.len() > 100);
        // Every root is accepted by rustls: the Android client builds.
        reqwest::Client::builder()
            .tls_certs_only(roots)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
    }

    #[test]
    fn options_that_hang_or_disable_pacing_are_refused() {
        let relay = || vec![Relay::parse("http://127.0.0.1:4003/api").unwrap()];
        for options in [
            HttpOptions {
                rate_limit: RateLimit {
                    requests: 0,
                    ..RateLimit::REFERENCE_DEFAULT
                },
                ..HttpOptions::default()
            },
            HttpOptions {
                rate_limit: RateLimit {
                    window: Duration::ZERO,
                    ..RateLimit::REFERENCE_DEFAULT
                },
                ..HttpOptions::default()
            },
            HttpOptions {
                rate_limit: RateLimit {
                    window: Duration::from_micros(999),
                    ..RateLimit::REFERENCE_DEFAULT
                },
                ..HttpOptions::default()
            },
            HttpOptions {
                timeout: Duration::ZERO,
                ..HttpOptions::default()
            },
        ] {
            let err = HttpClient::with_options(relay(), options.clone()).unwrap_err();
            assert!(
                matches!(err, ApiError::InvalidRequest { .. }),
                "{options:?}: {err:?}"
            );
        }

        let minimum = HttpOptions {
            timeout: Duration::from_millis(1),
            rate_limit: RateLimit {
                requests: 1,
                window: Duration::from_millis(1),
            },
            ..HttpOptions::default()
        };
        assert!(HttpClient::with_options(relay(), minimum).is_ok());
    }
}
