# Fixtures of the v2 client

Each route has a request body and an answer. Files named `*.answer.json` and `*.request.json` are
the bodies; the first line of each group below says where they come from.

## From the API specification (copied byte for byte from the examples of the specification)

| File | Route or use |
|---|---|
| `request-common.json` | the request of `/network/status`, `/network/options` and `/network/configuration` (a request with only the common fields) |
| `network-list.answer.json` | `/network/list` |
| `network-status.answer.json` | `/network/status` |
| `network-options.answer.json` | `/network/options` (two of the sixteen error entries, as the example shows) |
| `network-configuration.answer.json` | `/network/configuration` |
| `network-fees.answer.json` | `/network/fees` |
| `block-genesis.answer.json`, `block-two.answer.json` | `/block` (blocks 1 and 2) |
| `block-transaction.request.json` | `/block/transaction` request |
| `mempool.answer.json` | `/mempool` |
| `mempool-transaction.answer.json` | `/mempool/transaction` |
| `account-balance.answer.json` | `/account/balance` |
| `account-all-balances.answer.json` | `/account/all-balances` |
| `account-details.answer.json` | `/account/details` |
| `error-transaction-refused.answer.json` | an entry of `invalid` in a submission answer |
| `transaction-submit.answer.json` | `/transaction/submit` (a submission with one transaction accepted and one duplicate refused) |
| `validator-list.answer.json` | `/validator/list` |
| `validator.request.json` | `/validator` request |
| `validator-voters.answer.json` | `/validator/voters` |
| `round-validators.answer.json` | `/round/validators` |
| `name.answer.json` | `/name` |
| `asset.answer.json` | `/asset` |
| `rate-limited.answer.json` | the edge's answer to a client over its limit (HTTP 429) |

## Hand written from the specification's field tables

Plain well-formed JSON written from the tables of the specification, for the routes whose example
shows no request, for answers the specification describes without printing, and for answers of
another chain (a valid answer with another chain id, genesis hash or network name).

`network-list.request.json`, `network-fees.request.json`, `block.request.json`,
`mempool.request.json`, `mempool-transaction.request.json`, `account-balance.request.json`,
`account-all-balances.request.json`, `account-details.request.json`,
`account-details.full.request.json`, `block-transaction.answer.json` (the first transaction of
block 1 in a `transaction` field, as the specification states), `mempool.page.answer.json`,
`mempool.last-page.answer.json`, `account-details.new.answer.json`,
`account-details.full.answer.json`, `mempool-transaction.nonce-five.answer.json` (the example pooled
transaction at nonce 5 with an identifier of its own), `mempool-transaction.other-sender.answer.json`
(the same, sent by the other account of the examples), `network-configuration.full-milestone.answer.json` (the
example with the fee values a real network lists), `network-configuration.other-*.answer.json`,
`network-status.other-*.answer.json`, `network-fees.other-genesis.answer.json`,
`account-balance.other-genesis.answer.json`, `account-all-balances.other-genesis.answer.json`,
`account-details.other-genesis.answer.json` (each the example answer of its route, stamped with the
genesis block of another chain), and the
`error-*.answer.json` files (an error of the table with no example of its own).

Hand written for the second half of the routes: `validator.answer.json` (the validator of the list
example in a `validator` field, as the specification says), `validator.full.answer.json` (with the
public keys, a pending consensus key and terms), `validator-list.request.json`,
`validator-voters.request.json`, `round-validators.request.json`, `name.request.json`,
`asset.request.json`, `asset-list.request.json`, `asset-list.answer.json` (the one ROOT asset of the
example, with a total of 1, as the specification says), `transaction-submit.request.json` (two
signed transactions, opaque bytes the client never reads), `transaction-submit.refusals.answer.json`
(an answer that holds each of the eight pool refusals inside `invalid`, two rule refusals, and both
reasons of `excess`), `transaction-submit.none-accepted.answer.json` (the answer sent with HTTP
422) and the `error-*` files for the validator, name, asset and round routes and the refusal
`bad_name`.

## The indexer client (`indexer-*` files)

Copied byte for byte from the examples of the indexer specification (section 2): the request
`indexer-search-transactions.example.request.json` and `indexer-validator-sharing.example.request.json`,
and the answers `indexer-status`, `indexer-search-transactions`, `indexer-events-blocks`,
`indexer-search-blocks`, `indexer-search-missed-slots`, `indexer-search-votes`,
`indexer-account-received`, `indexer-account-keys`, `indexer-validator-rounds`,
`indexer-validator-terms`, `indexer-validator-sharing`, `indexer-validator-declarations`,
`indexer-validator-funding`, `indexer-validator-reliability` and `indexer-validator-snapshot`
(each `*.answer.json`). The specification marks several of them illustrative. The sharing example
names a voter in its request and prints the voter line in its answer, and the declarations example
is stamped at block 100 and lists the current entry again as the newest entry, with `total_count` 1
(the corrected examples of the specification, copied byte for byte); the tests read both as
consistent answers.

Hand written from the specification's field tables, in the same field names: the variants of the
status (`other-chain-id`, `other-genesis`, `other-ceremony`, `chain-mismatch`, `halted`,
`catching-up`), `indexer-network-status.answer.json` (the relay's status with the lag the indexer
adds), `indexer-events-blocks.removed`, `indexer-search-blocks.two` and `.page`,
`indexer-search-missed-slots.one`, `indexer-account-received.kinds` (the four row kinds), `indexer-account-received.other-genesis` (the example answer with the first block's hash of another chain),
`indexer-account-keys.events` and `.public`, `indexer-validator-rounds.two`,
`indexer-validator-terms.two` (a weekly declaration after a daily one, with the times computed by
the specification's formula), `indexer-validator-sharing.voter` and `.settling`,
`indexer-validator-declarations.full` (the current declaration listed again as the newest entry, with
an unparsed and an incomplete memo), `indexer-validator-funding.zero`,
`indexer-validator-reliability.history` (a window without a figure for lack of seat time next to two with figures, as-of second 8,000,000 so that the three windows are different ranges) and `.no-slots`,
`indexer-validator-snapshot.two` and `.page`, `indexer-validator-penalties` (with `.empty`, `.two` and `.page`), and the three `indexer-error-*` files.

## The event stream (`indexer-events.*`)

`indexer-events.spec.frame.txt` is the specification's example frame (event 3), byte for byte.
`indexer-events.stream.txt` holds ten events in the stream's format: event 3 is that frame, the other
events and the keepalive comment and the `retry` block between them are hand written from the
specification's tables (blocks and transactions applied and reverted, a finality event and an event
the client does not know). The `hello` and `reset` events are written by the tests from the table of
section 4. The tests cut and join these bytes and read them at different positions; none is edited.

`indexer-events.invalid-epoch.answer.json` and `indexer-events.unavailable.answer.json` are
hand written from the error table of the API specification: the answers the stream route gives
instead of a stream (a refusal of `epoch` with the refusal `bad_hex`, and a node that is starting
or overloaded). The tests read them, with `error-rate-limited-no-wait.answer.json` and
`rate-limited.answer.json`, through the head of the response.

## Transaction history v1

[`sealed-v1/`](sealed-v1/) mirrors [Heartwood Core's test vectors](https://github.com/iceroot-network/heartwood-core/tree/f41393038ce1aaa5bf06aeed356a1814aa1f1cc0/vectors/sealed-v1)
byte for byte, including the original captures with sealing off. The relative specification
links and refresh commands in that directory refer to the Core checkout. Run
`sha256sum -c SHA256SUMS` inside the directory to verify the copy.
