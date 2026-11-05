# iceroot-sdk-api

A sans-IO client for the IceRoot chain's node API. The crate builds every request and decodes every answer; the host performs the HTTP exchange with its own stack (`fetch` in browsers and webviews, reqwest natively, `net/http` in Go). One description of the node's resources therefore serves every language the SDK is built for.

## Node API version 2 (`v2`)

The module `v2` is the client for the IceRoot chain's own node API: every route is a `POST` of a JSON object, and the answers are in the node's field names (`docs/spec/api.md` of Heartwood Core).

| Step | Type | Does |
|---|---|---|
| Know the chain | `ChainPin` | the chain id and genesis hash a relay is held to (`unpinned()` pins by the first relay checked) |
| Check a relay | `Unchecked` | one request, `configuration()`; its answer is returned only for the pinned chain id, genesis hash and network name (`Error::WrongChain` otherwise) |
| Use a relay | `Api` | made by `Unchecked::accept` from the checked configuration; builds `status`, `options`, `fees`, `block`, `block_transaction`, `mempool`, `mempool_transaction`, `account_balance`, `account_all_balances` and `account_details` |

Every request is a `Call<T>`: `call.request()` is the `POST` to send under the relay's base path, `call.decode(&response)` reads the answer. A rate limit is `Error::RateLimited { retry_after }` (the transport waits and sends the same call again); an error of the node's table is `Error::Node` with an `ErrorCode`. `AccountDetails::next_nonce` gives the next nonce (the node's pool count plus one); `iceroot_sdk_id::relay::fee_schedule` reads the fee floor from the configuration.

## Rate limit

The node allows 100 requests per 60 seconds per client address and answers HTTP 429 beyond that. `RequestBudget` spends requests against a `RateLimit` before they are sent, and `Backoff` spaces retries after a 429. A `Retry-After` is honoured up to `Backoff::MAX_RETRY_AFTER` (one minute); a longer one ends the retries instead of blocking the client. Both take the time as an argument, so they work in WebAssembly as well.

## Transports

Every transport keeps the same bounds: it reads at most `MAX_RESPONSE_BYTES` (8 MiB) of an answer and never decompresses it, skipping a relay that declares or sends more like one that cannot be reached, and it spaces retries after HTTP 429 with `Backoff`, moving to the next relay when a relay's retries are spent or it asks for more than a minute. `HttpClient` (feature `http`, below) does, and so do the TypeScript package's `fetch` transport and the Tauri plugin, which uses `HttpClient`. The Go SDK embeds the SDK compiled to WebAssembly, which performs no input or output, so its own transport must keep these bounds; the module's exports `transportLimits` and `backoffDelay` give it the limit and the waits (see [`iceroot-sdk-ffi`](../iceroot-sdk-ffi/README.md)). A decoder's own refusal of a longer body comes only after the host has read it, so it bounds nothing the host holds.

## Feature `http`

`HttpClient` sends the calls of `v2` with reqwest (rustls) to a relay it has checked: `connect_v2` asks a relay for its configuration and gives a `CheckedRelay` only for the pinned chain, `send_v2` sends a call to the relay it was made for, and a 429 is waited out once. Requests keep to the request budget. An answer is read up to `MAX_RESPONSE_BYTES` and never decompressed, and the client follows no redirect. A proxy named by `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` in the environment is used, as curl uses it.

```rust,no_run
use iceroot_sdk_api::v2::{ChainPin, Unchecked};
use iceroot_sdk_api::{HttpClient, Relay};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let relay = Relay::parse("http://127.0.0.1:4003/api")?;
let client = HttpClient::new(vec![relay.clone()])?;
let unchecked = Unchecked::new(ChainPin::unpinned(), "iceroot-devnet")?;
let checked = client.connect_v2(&relay, &unchecked).await?;
let status = client.send_v2(&checked, |api| api.status()).await?;
# let _ = status;
# Ok(())
# }
```

## Feature `serde`

With `serde`, the request values (`Request`, `Response`, `Relay`) and `AssetId` implement `Serialize` and `Deserialize`. The client stays sans-IO; the feature adds no dependency. An asset id is written as `ROOT` or 64 hex digits.

## Tests

```sh
cargo test -p iceroot-sdk-api --all-features
```

The routes are tested against the node's recorded answers (`tests/fixtures/v2`), which the specification's examples give, and the transport against a local server.
