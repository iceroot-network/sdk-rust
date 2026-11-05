//! A sans-IO client for the IceRoot indexer: history search, the received table, the key
//! history, the validator measurements, the validator snapshot a wallet reads to fill a vote, and
//! the indexer's status. The indexer speaks the same JSON over `POST` as the relay (same
//! conventions, errors and paging), under its own base path. The event stream is a `GET`: it has
//! its own sans-IO state machine ([`Indexer::event_stream`], [`EventStream`]) next to the `POST`
//! routes.
//!
//! # Holding an indexer to the chain
//!
//! An indexer is held to the chain the way a relay is, and one step more, because it can be
//! bound to a chain and still be unusable:
//!
//! 1. An [`IndexerUnchecked`] has two requests: [`IndexerUnchecked::configuration`] (the
//!    indexer serves `/network/configuration` like a relay) and [`IndexerUnchecked::status`]
//!    (`/indexer/status`). Reading either refuses an indexer bound to another chain id or
//!    genesis hash with [`Error::WrongChain`] before anything else of it is returned.
//! 2. [`IndexerUnchecked::accept`] takes both answers. They must name the same chain, genesis
//!    block and ceremony, the pin must hold, and the indexer's state must be `following` or
//!    `catching_up`: a `chain_mismatch` (its relay is of another chain) or a `halted` indexer
//!    is [`Error::Indexer`]. Only then is there an [`Indexer`], the only type that builds the
//!    routes of this module.
//! 3. The height an answer needs is a separate question: [`IndexerStatus::reaches`] says, from a
//!    status read just before, whether the indexer has indexed up to a height
//!    ([`IndexerProblem::Behind`] if not). A request that names a block above the indexed tip
//!    is answered `indexer_behind` (retriable) by the indexer itself.
//!
//! The routes the indexer shares with the relay (`/block`, `/block/transaction`,
//! `/account/balance`, `/account/all-balances`, `/network/*`, `/asset` and `/asset/list`) are
//! built by the checked relay client [`Indexer::api`]; a route the indexer does not serve
//! (the pool and live-state routes) is answered `not_supported` with `served_by` `relay`.
//!
//! # What the readers check
//!
//! Each reader holds an answer to what was asked: the block stamp, the paging rules, the order
//! of a list, the filters that can be tested on the answer (the heights, a validator, a voter,
//! the kinds; for a transaction search under `and`, the transaction conditions and one single
//! operation that meets every operation condition), the genesis block's hash wherever a block of
//! height 1 appears, and the formulas the specification states for a figure (owed, shortfall,
//! ratios, the self-funded share, the effective time of a declaration). An answer that
//! contradicts one is [`Error::BadResponse`], except that an answer of another chain is
//! [`Error::WrongChain`] before any other fact of it is read. The `recipient` condition of a
//! transaction search is the indexer's to hold: the received table it rests on is not part of
//! the answer. Text a validator chose is returned as received and is untrusted: a
//! display escapes it.

mod check;
mod declaration;
mod models;
mod routes;
mod stream;

pub use declaration::{
    Declaration, DeclarationField, DeclarationProblem, MEMO_MAX_BYTES, MEMO_PREFIX,
    VALUE_MAX_BYTES, ValueProblem, escape_for_display,
};
pub use models::*;
pub(super) use routes::Asked;
pub use routes::{Indexer, IndexerUnchecked, MEASUREMENT_WINDOWS};
pub use stream::*;
