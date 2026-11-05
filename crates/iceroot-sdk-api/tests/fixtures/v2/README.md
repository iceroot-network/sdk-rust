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
| `transaction-submit.answer.json` | `/transaction/submit` (read by a later step) |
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
`account-details.full.answer.json`, `network-configuration.full-milestone.answer.json` (the
example with the fee values a real network lists), `network-configuration.other-*.answer.json`,
`network-status.other-*.answer.json`, `block-genesis.other-genesis.answer.json`, and the
`error-*.answer.json` files (an error of the table with no example of its own).
