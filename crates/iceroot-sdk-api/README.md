# iceroot-sdk-api

A sans-IO client for the IceRoot chain's node API. The crate builds every request and decodes every answer; the host performs the HTTP exchange with its own stack (`fetch` in browsers and webviews, reqwest natively, `net/http` in Go). One description of the node's resources therefore serves every language the SDK is built for.

## Node API version 2 (`v2`)

The module `v2` is the client for the IceRoot chain's own node API: every route is a `POST` of a JSON object, and the answers are in the node's field names (`docs/spec/api.md` of Heartwood Core).

| Step | Type | Does |
|---|---|---|
| Know the chain | `ChainPin` | the chain id and genesis hash a relay is held to (`unpinned()` pins by the first relay checked) |
| Check a relay | `Unchecked` | one request, `configuration()`; its answer is returned only for the pinned chain id, genesis hash and network name (`Error::WrongChain` otherwise) |
| Use a relay | `Api` | made by `Unchecked::accept` from the checked configuration; builds `status`, `options`, `fees`, `block`, `block_transaction`, `mempool`, `mempool_transaction`, `account_balance`, `account_all_balances` and `account_details` |

Every request is a `Call<T>`: `call.request()` is the `POST` to send under the relay's base path, `call.decode(&response)` reads the answer. A rate limit (HTTP 429) is `Error::RateLimited { retry_after }` (the transport waits and sends the same call again); an error of the node's table is `Error::Node` with an `ErrorCode` whose message and HTTP status match the table (`Error::BadResponse` when either disagrees, and an unlisted code is retriable only on HTTP 502, 503 or 504). `AccountDetails::next_nonce` gives the next nonce (one above the highest nonce the node knows of the account, its pool included); `iceroot_sdk_id::relay::fee_schedule_for_next_block` reads the fee floor of the next block from `/network/fees`, and `fee_schedule` the one of the tip from the configuration.

## Transaction history v1

Sealing is not active on any network. Keep a separate checked client per base URL. Decode
`api.options()` for a relay and `indexer.api().options()` for an indexer. Each client remembers
its own advertised version in memory. Until that server advertises version 1, block reads
and transaction searches omit `history_version`. Pool requests always omit it.

The native HTTP client handles a `history_version_required` refusal by reading options again.
It retries the read once if the server advertises version 1. This shares the single retry
with rate limiting. Every request spends budget. An `unknown_field` refusal for
`history_version` clears the cached version and returns the error immediately.

A sans-IO host can perform the same exchange with `Call::history_retry`. Send each request
to the original server and pass the final result to the caller, including during a wait.

```rust,no_run
use iceroot_sdk_api::{Request, Response, v2::{Call, Error}};

fn read<T>(call: &Call<T>, mut send: impl FnMut(&Request) -> Response) -> Result<T, Error> {
    let result = call.decode(&send(call.request()));
    if let Err(error) = &result
        && let Some(refresh) = call.history_retry(error)
    {
        let options = send(refresh.options());
        let retry = refresh.retry(&options)?;
        return call.decode(&send(&retry));
    }
    result
}
```

Inspect each transaction independently, even within one block. A sealed transaction keeps
its operations, body, `unsigned` bytes, `witness_digest` and any `carried_key`. Its `size`
can be unknown. Both `witness` and `raw` are absent even with `include_raw`. Use
`IdTransaction::decode_history` in `iceroot-sdk-id` for a signed row. It returns
`SealedTransaction` when the original signatures are unavailable. Only the transaction's
own `finalized: true` in the block read can finish a wait as final.

## Finality (`v2`)

A network either enforces finality or it does not. On one that does not, no answer carries a finality member, and the client never invents one: a missing member is `None`, never `false` or 0.

| What | Where |
|---|---|
| Whether a block is final | `Block::finalized()` and `Transaction::finalized()` (the `finalized` member of a block's description and of a transaction in a block) |
| The finalized height | `Status::finalized_height()` (the member of `/network/status`; it can step back after a branch switch above it) |
| The tally's figures | `Api::finality_status()`: the mode (`shadow` or `enforced`), the finalized height, the window lag |
| The stall | `Api::finality_stall()`: `StallState::NotEnforced`, or the level `Ok`, `Stalled` or `Paused` with the rounds since progress. It is the chain's state, apart from the state of a connection |
| One validator | `Api::finality_validator()`: the seat, the two ranks, the jail and the pending change |
| The election check | `Api::finality_election()`, a page of the ranking at a time (`FinalityElection::next_paging`) |
| The rules | `Api::finality_configuration()`: whether the network enforces finality and the eight values in force |

The readers hold an answer to what was asked and to the specification's figures: the lag is the tip less the finalized height, a finalized height is never above the tip, a transaction agrees with its block, a transaction of the pool has no finality member, and an answer that says the network does not enforce finality has none of the enforced members. An unknown member a later release adds is kept in `other`. The indexer does not serve the `/finality/*` routes.

The finality capability of a profile is off until a relay's `/finality/configuration` says the network enforces finality: `Profile::with_finality(&configuration)` in `iceroot-sdk-core`. This is provisional: for now it is read from the relay, which can get it wrong; a later release may read it from the network's own description.

### Waiting for a transaction to be final

`WaitFinal` is a state machine that the host drives. It is given the transaction's id and the answers it gets; it says what to ask next and when the transaction is final. It never sleeps and holds no clock: how long to wait between requests and when to give up are the host's.

```rust,no_run
use iceroot_sdk_api::v2::wait::{Next, Want};
use iceroot_sdk_api::v2::{Api, Hash32, WaitFinal};

# fn send(_: &iceroot_sdk_api::Request) -> iceroot_sdk_api::Response { unimplemented!() }
# fn run(api: &Api, id: Hash32) {
let mut wait = WaitFinal::new(id);
loop {
    match wait.next() {
        Next::Ask(Want::Pool) => {
            let call = api.mempool_transaction(id, false);
            wait.pool(&call.decode(&send(call.request())));
        }
        Next::Ask(Want::InBlock(block)) => {
            let call = api.block_transaction(block, id, false);
            // Use the history-aware read helper above.
            wait.in_block(&read(&call, send));
        }
        Next::Ask(Want::Status) => {
            let call = api.status();
            wait.status(&call.decode(&send(call.request())));
        }
        // `Locate` needs an indexer (`search_transactions`); a host without one starts with
        // `WaitFinal::in_block_of` when it knows the block.
        Next::Ask(Want::Locate) => return,
        Next::Final { block } => { let _ = block; return }
        Next::Stop(_) => return,
    }
    // Sleep here, for as long as the host wants, and stop here when it has waited long enough.
}
# }
```

Only the transaction's own `finalized` member, read in its block, makes it final; the finalized height only says when to read it again. A block that is gone sends the machine back to look for the transaction; the machine notices it when the finalized height reaches the block, when the tip is below it, or on a `block.finalized` notice, not on a status answer alone, so a replaced block can be reported late (never a wrong answer). A network that does not enforce finality ends the wait with `Stop::NotEnforced`. A relay whose pool took the transaction out because the tip moved under it says so with a refusal code (`WaitFinal::dropped`), and the wait ends with `Stop::Dropped` once a search finds it in no block. Non-node-error HTTP 502, 503 or 504 answers from a web server in front of the relay keep the wait asking again under the same rules as the node's own 503, while a node error that contradicts its HTTP status still stops the wait. A `block.finalized` notice of the indexer's event stream can be fed with `finalized_block`, and a `/finality/stall` answer with `stall`.

## Rate limit

The node allows 100 requests per 60 seconds per client address and answers HTTP 429 beyond that. `RequestBudget` spends requests against a `RateLimit` before they are sent, and `Backoff` spaces retries after a 429. A `Retry-After` is honoured up to `Backoff::MAX_RETRY_AFTER` (one minute); a longer one ends the retries instead of blocking the client. Both take the time as an argument, so they work in WebAssembly as well.

## Transports

Every transport keeps the same bounds: it reads at most `MAX_RESPONSE_BYTES` (8 MiB) of an answer and never decompresses it, treating a relay that declares or sends more as one that cannot be reached, and it spaces retries after HTTP 429 with `Backoff`. `HttpClient` (feature `http`, below) does, and so do the TypeScript package's `fetch` transport and the Tauri plugin, which uses `HttpClient`: each sends a call to one relay, waits out a 429 once if it asks for a minute at most, and otherwise reports it. Asking another relay is left to the application. The Go SDK embeds the SDK compiled to WebAssembly, which performs no input or output, so its own transport must keep these bounds; the module's exports `transportLimits` and `backoffDelay` give it the limit and the waits (see [`iceroot-sdk-ffi`](../iceroot-sdk-ffi/README.md)). A decoder's own refusal of a longer body comes only after the host has read it, so it bounds nothing the host holds.

## Feature `http`

`HttpClient` sends the calls of `v2` with reqwest (rustls) to a relay it has checked: `connect_v2` asks a relay for its configuration and gives a `CheckedRelay` only for the pinned chain, `send_v2` sends a call to the relay it was made for, and a 429 is waited out once. Requests keep to the request budget, one for each relay; `HttpClient::with_options` refuses a zero timeout, a zero request budget, or a rate-limit window shorter than one millisecond. An answer is read up to `MAX_RESPONSE_BYTES` and never decompressed, and the client follows no redirect. No proxy is used: one named by `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` in the environment is ignored, and requests go directly to the relay.

```rust,no_run
use iceroot_sdk_api::v2::{ChainPin, Unchecked};
use iceroot_sdk_api::{HttpClient, Relay};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let relay = Relay::parse("https://api-devnet.iceroot.com/api")?;
let client = HttpClient::new(vec![relay.clone()])?;
let unchecked = Unchecked::new(ChainPin::unpinned(), "devnet")?;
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
