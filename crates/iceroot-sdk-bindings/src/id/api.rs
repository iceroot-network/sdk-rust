//! The client of the chain's own node API (version 2): requests built and answers decoded by the
//! SDK's Rust client, as JSON.
//!
//! The client is sans-IO. A [`Session`] holds one relay's state: first the pin the relay is held to
//! (the profile's chain id and genesis hash, as far as it has them), and, once the relay's
//! configuration was read and checked, the client of the routes. Until then the one call that can
//! be prepared is the configuration; every other call is refused with `RelayNotChecked`, so an
//! unchecked relay can only be asked for its configuration. A [`PreparedCall`] gives the request
//! to send (a `POST` of a JSON body to the route under the relay's base path) and decodes the
//! answer the host got. Answers are written as JSON in the node's own field names (the
//! specification's `snake_case`), with 64-bit and wider integers as the node writes them.
//!
//! Errors keep their kind in the code: `InvalidRequest` (an argument the route does not accept),
//! `RateLimited` (HTTP 429; `details.retryAfterSeconds` when the node named a wait: the host
//! waits and sends the same request again, never more than once), `Node` (an error of the node's
//! table: `details` has `status`, `code`, `message`, `retriable`, and `refusal`, `field`,
//! `currentRound`, `servedBy` where the node gave them), `WrongChain` (a relay of another chain id,
//! genesis hash or network: `details.problem` and `expected`/`actual`) and `BadResponse`
//! (`status`, `detail`).
//!
//! | Operation | Arguments | Answer |
//! |---|---|---|
//! | `networkStatus`, `networkOptions`, `networkConfiguration` | | `Status`, `Options`, `Configuration` |
//! | `networkFees` | `estimates?`: `[{ operation, size, signatures, units? }]` (`units`: the entries of a `TIME_LOCK_TRANSFER`, only where the asset release is in force) | `Fees` |
//! | `block` | `block?`: `{ index?, hash? }`, `includeRaw?`, `historyVersion?` | `BlockAnswer` |
//! | `blockTransaction` | `block`: `{ index, hash }`, `transaction` (hash), `includeRaw?`, `historyVersion?` | `TransactionAnswer` |
//! | `mempool` | `page?`: `{ offset?, limit? }` (defaults `0` and `100`) | `MempoolPage` |
//! | `mempoolTransaction` | `transaction`, `includeRaw?`, `historyVersion?` | `TransactionAnswer` |
//! | `accountBalance`, `accountAllBalances` | `address`, `block?`, `currencies?`: `["ROOT"]` | `AccountBalance`, `AllBalances` |
//! | `accountDetails` | `address`, `includeKeys?` | `AccountDetails` |
//! | `submit` | `transactions`: `[hex]` of 1 to 40 signed transactions | `SubmitAnswer` |
//! | `validatorList` | `statuses?`, `page?`, `includeKeys?` | `ValidatorPage` |
//! | `validator`, `validatorVoters` | `name` or `address`, `includeKeys?` / `page?` | `ValidatorAnswer`, `VoterPage` |
//! | `roundValidators` | `round?` | `RoundAnswer` |
//! | `name` | `name` | `NameAnswer` |
//! | `assetList`, `asset` | `page?`, `creator?`, `symbol?` / `assetId` (`ROOT` or 64 hex digits) | `AssetPage`, `AssetAnswer` |
//! | `assetExits` | `assetId`, `page?` | `AssetExits`: what left the chain through `ASSET_EXIT`, with the memo that names the destination |
//! | `lock` | `lockId` (64 hex digits: a time-lock entry's escrow id, or the id of the transaction that opened a hash lock) | `LockAnswer` |
//! | `accountLocks` | `address`, `role?` (`sender` or `recipient`), `kind?` (`time-lock` or `htlc`), `page?` | `AccountLocks`: the open locks of an account |
//! | `finalityStatus`, `finalityStall`, `finalityConfiguration` | | `FinalityStatus`, `FinalityStall`, `FinalityConfiguration` |
//! | `finalityValidator` | `name` or `address` | `FinalityValidator` |
//! | `finalityElection` | `page?` | `FinalityElection` |
//!
//! Decode `networkOptions` on each session separately. Block reads and transaction searches
//! then use version 1 when advertised. The optional `historyVersion` (or `history_version`) must
//! be 1 and cannot enable an unadvertised version. Pool reads accept the argument for callers
//! sharing transaction options but never send it. On `history_version_required` for
//! `history_version`, refresh options and prepare the read again once if advertised.
//! An `unknown_field` for this version clears it and ends the call.
//!
//! The finality routes are the relay's (the indexer answers them `not_supported`). Their answers,
//! and the `finalized` member of a block and of a transaction and the `finalized_height` member of
//! the network status, are only there on a network that enforces finality: a network that does not
//! has none of them, and nothing here supplies one. The wait for a transaction to be final is
//! [`super::wait::FinalityWait`].
//!
//! Blocks and hashes are `{ index, hash }` with the hash in 64 hexadecimal digits; heights in
//! arguments are numbers or decimal strings.
//!
//! The indexer's routes (history search, the validator measurements, the event stream) have their
//! own session in [`super::indexer`], which prepares the routes it shares with a relay by the code of
//! [`Session::prepare`].

use iceroot_sdk::Profile;
use iceroot_sdk::api::v2::{
    AccountDetails, Api, BlockIdentifier, ChainMismatch, ChainPin, Configuration, Currency, Error,
    FeeQuery, FinalityConfiguration, Hash32, IndexerProblem, LockKind, LockRole, Paging,
    PartialBlockIdentifier, Submission, Transaction, Unchecked, ValidatorId, ValidatorStatus,
    network_list,
};
use iceroot_sdk::api::{Request, Response};
use iceroot_sdk_id::relay;
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::build::kind_from_text;
use super::chain::{FeeScheduleHandle, IdChainHandle, floor_detail};
use super::{decimal_u64, hex_decode, only};
use crate::api::{request_json, response};
use crate::error::{BindingError, Result};
use crate::json;

impl From<Error> for BindingError {
    fn from(error: Error) -> BindingError {
        let message = error.to_string();
        let with = |code: &'static str, details: Value| {
            BindingError::with_details(code, message.clone(), details)
        };
        match &error {
            Error::InvalidRequest { .. } => with("InvalidRequest", json!({})),
            Error::RateLimited { retry_after } => with(
                "RateLimited",
                match retry_after {
                    Some(wait) => json!({ "retryAfterSeconds": wait.as_secs() }),
                    None => json!({}),
                },
            ),
            Error::Node(node) => {
                let mut details = Map::new();
                details.insert("status".into(), json!(node.status));
                details.insert("code".into(), json!(node.code.code()));
                if let Some(text) = node.code.message() {
                    details.insert("message".into(), json!(text));
                }
                details.insert("retriable".into(), json!(node.retriable));
                if let Some(refusal) = &node.refusal {
                    details.insert("refusal".into(), json!(refusal));
                }
                if let Some(field) = &node.field {
                    details.insert("field".into(), json!(field));
                }
                if let Some(round) = node.current_round {
                    details.insert("currentRound".into(), json!(round.to_string()));
                }
                if let Some(served_by) = &node.served_by {
                    details.insert("servedBy".into(), json!(served_by));
                }
                if let Some(dropped) = &node.dropped {
                    details.insert("dropped".into(), json!(dropped));
                }
                with("Node", Value::Object(details))
            }
            Error::WrongChain(mismatch) => with("WrongChain", mismatch_details(mismatch)),
            Error::Indexer(problem) => with("Indexer", indexer_details(problem)),
            Error::BadResponse { status, detail } => {
                with("BadResponse", json!({ "status": status, "detail": detail }))
            }
            _ => with("BadResponse", json!({})),
        }
    }
}

/// The details of a chain mismatch: `problem` is `chain-id`, `genesis-hash`, `network`,
/// `address-prefix` or `ceremony-id` (with `expected` and, except for the prefix, `actual`), or
/// `other` for a mismatch a later release adds that this one cannot name.
pub(super) fn mismatch_details(mismatch: &ChainMismatch) -> Value {
    match mismatch {
        ChainMismatch::ChainId { expected, actual } => json!({
            "problem": "chain-id",
            "expected": expected.to_string(),
            "actual": actual.to_string(),
        }),
        ChainMismatch::GenesisHash { expected, actual } => {
            json!({ "problem": "genesis-hash", "expected": expected, "actual": actual })
        }
        ChainMismatch::Network { expected, actual } => {
            json!({ "problem": "network", "expected": expected, "actual": actual })
        }
        ChainMismatch::AddressPrefix { expected } => {
            json!({ "problem": "address-prefix", "expected": expected })
        }
        ChainMismatch::CeremonyId { expected, actual } => {
            json!({ "problem": "ceremony-id", "expected": expected, "actual": actual })
        }
        _ => json!({ "problem": "other" }),
    }
}

/// The details of an indexer that cannot be used: `problem` is `relay-of-other-chain`, `halted`
/// or `behind` (with `needed` and `indexed`, the heights as decimal strings), or `other` for a
/// problem a later release adds that this one cannot name.
fn indexer_details(problem: &IndexerProblem) -> Value {
    match problem {
        IndexerProblem::RelayOfOtherChain => json!({ "problem": "relay-of-other-chain" }),
        IndexerProblem::Halted => json!({ "problem": "halted" }),
        IndexerProblem::Behind { needed, indexed } => json!({
            "problem": "behind",
            "needed": needed.to_string(),
            "indexed": indexed.to_string(),
        }),
        _ => json!({ "problem": "other" }),
    }
}

type Decoder = Box<dyn Fn(&Response) -> std::result::Result<String, Error> + Send + Sync>;

/// One prepared call: the request to send and the decoder of its answer.
pub struct PreparedCall {
    request: Request,
    decode: Decoder,
}

impl std::fmt::Debug for PreparedCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCall")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

pub(super) fn erase<T: Serialize + 'static>(call: iceroot_sdk::api::v2::Call<T>) -> PreparedCall {
    PreparedCall {
        request: call.request().clone(),
        decode: Box::new(move |response| {
            let value = call.decode(response)?;
            serde_json::to_string(&value).map_err(|error| Error::BadResponse {
                status: response.status(),
                detail: error.to_string(),
            })
        }),
    }
}

impl PreparedCall {
    /// `/network/list`: the name of the network a relay serves (no network name is needed to ask).
    /// The answer is a name to start a [`Session`] with and no fact of the chain.
    pub fn network_list() -> PreparedCall {
        erase(network_list())
    }

    /// The request to send, in JSON: `{ method, path, query, body, target, headers }`. `target` is
    /// the path to append to the relay URL; `headers` are the headers the request needs, as
    /// `[name, value]` pairs.
    pub fn request(&self) -> String {
        request_json(&self.request).to_string()
    }

    /// Decodes the answer to [`PreparedCall::request`]: the HTTP status, the response headers as a
    /// JSON array of `[name, value]` pairs (only `Retry-After` is read) and the body. Returns the
    /// answer in JSON.
    pub fn decode(&self, status: u16, headers: &str, body: &[u8]) -> Result<String> {
        let response = response(status, headers, body)?;
        Ok(self.decode_v2(&response)?)
    }

    /// The request, for a host that performs it natively.
    pub fn raw_request(&self) -> &Request {
        &self.request
    }

    /// Decodes a response a native host received, with the client's own error, which tells a
    /// native transport such as `iceroot_sdk_api::HttpClient::exchange_v2` when to wait.
    pub fn decode_v2(&self, response: &Response) -> std::result::Result<String, Error> {
        (self.decode)(response)
    }
}

enum State {
    /// The relay's configuration was not read yet.
    Unchecked(Unchecked),
    /// The configuration was read and held to the pin.
    Checked {
        api: Api,
        configuration: Box<Configuration>,
    },
}

/// The state of one relay: held to the profile's chain, and checked once its configuration was
/// read. Keep one per relay.
pub struct Session {
    state: State,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("checked", &self.is_checked())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A session for a relay of the network `network` (1 to 64 characters from `a-z`, `0-9` and
    /// `-`, from [`PreparedCall::network_list`]) held to the chain id and genesis hash `profile`
    /// pins, whichever it has: a profile with neither pins by the first relay it checks
    /// ([`Session::pin`] says what was found).
    pub fn new(profile: &Profile, network: &str) -> Result<Session> {
        let pin = relay::pin_of_profile(profile)?;
        Ok(Session {
            state: State::Unchecked(Unchecked::new(pin, network)?),
        })
    }

    /// Whether the relay's configuration was read and checked.
    pub fn is_checked(&self) -> bool {
        matches!(self.state, State::Checked { .. })
    }

    /// The configuration request: the one call an unchecked relay can be asked.
    pub fn configuration(&self) -> PreparedCall {
        match &self.state {
            State::Unchecked(unchecked) => erase(unchecked.configuration()),
            State::Checked { api, .. } => erase(api.configuration()),
        }
    }

    /// Reads the answer to [`Session::configuration`]. A relay of another chain id, genesis hash
    /// or network name is refused (`WrongChain`) before anything else of it is returned; otherwise
    /// the session is checked and the configuration is returned in JSON.
    pub fn accept_configuration(
        &mut self,
        status: u16,
        headers: &str,
        body: &[u8],
    ) -> Result<String> {
        let response = response(status, headers, body)?;
        self.accept_response(&response)
    }

    /// As [`Session::accept_configuration`], for a native host's response.
    pub fn accept_response(&mut self, response: &Response) -> Result<String> {
        let configuration = match &self.state {
            State::Unchecked(unchecked) => unchecked.configuration().decode(response)?,
            State::Checked { api, .. } => api.configuration().decode(response)?,
        };
        // The relay's token is held to ROOT with 18 decimals before anything else of it is used.
        super::signing::check_token(&configuration.token.symbol, configuration.token.decimals)?;
        match &mut self.state {
            State::Unchecked(unchecked) => {
                let api = unchecked.accept(&configuration)?;
                self.state = State::Checked {
                    api,
                    configuration: Box::new(configuration.clone()),
                };
            }
            // A later read, held to the pin like the first: the fee values it states are the
            // ones in force now.
            State::Checked {
                configuration: held,
                ..
            } => **held = configuration.clone(),
        }
        serde_json::to_string(&configuration)
            .map_err(|error| BindingError::argument(error.to_string()))
    }

    /// The chain the relay was found to serve, once it is checked, in JSON: `{ chainId,
    /// genesisHash, network, hrp }` with the chain id a decimal string. A first contact keeps it
    /// for the profile.
    pub fn pin(&self) -> Option<String> {
        let State::Checked { api, .. } = &self.state else {
            return None;
        };
        Some(pin_json(api))
    }

    /// The chain the checked configuration describes, for `profile` (an IceRoot profile in the
    /// chain's own formats): the description is made from the configuration the relay gave, held
    /// to the profile (address prefix, coin type, pinned chain id and genesis hash) and to the
    /// SDK's own reading of the configuration. Refused with `RelayNotChecked` until the
    /// configuration was accepted.
    pub fn id_chain(&self, profile: &Profile) -> Result<IdChainHandle> {
        let State::Checked { configuration, .. } = &self.state else {
            return Err(unchecked());
        };
        let description = json!({
            "name": configuration.network,
            "chainId": configuration.chain_id,
            "hrp": configuration.hrp,
            "genesisHash": configuration.genesis_hash.to_hex(),
            "epoch": configuration.epoch,
            "token": {
                "symbol": iceroot_sdk_id::amount::ROOT_SYMBOL,
                "decimals": iceroot_sdk_id::amount::ROOT_DECIMALS,
            },
            "slip44": profile.coin_type(),
        });
        let chain = IdChainHandle::load(profile, &description.to_string())?;
        relay::check_configuration(chain.chain(), configuration)?;
        Ok(chain)
    }

    /// The fee floor the checked configuration states (the milestone in force at the tip). The
    /// schedule that judges the next block comes from the `networkFees` answer
    /// ([`FeeScheduleHandle::from_next_block_fees`]).
    pub fn fee_schedule(&self) -> Result<FeeScheduleHandle> {
        let State::Checked { configuration, .. } = &self.state else {
            return Err(unchecked());
        };
        let text = serde_json::to_string(&**configuration)
            .map_err(|error| BindingError::argument(error.to_string()))?;
        FeeScheduleHandle::from_configuration(&text)
    }

    /// What the milestone the checked configuration states says besides the fee floor: whether
    /// the asset release is on and the name lists' version ([`relay::milestone_facts`]), for
    /// [`super::build::Builder::with_milestone`]. Refused with `RelayNotChecked` until the
    /// configuration was accepted.
    pub fn milestone_facts(&self) -> Result<relay::MilestoneFacts> {
        let State::Checked { configuration, .. } = &self.state else {
            return Err(unchecked());
        };
        Ok(relay::milestone_facts(configuration)?)
    }

    /// Prepares `operation` with its arguments `args` (a JSON object; see the module's table).
    /// Refused with `RelayNotChecked` until the configuration was accepted.
    pub fn prepare(&self, operation: &str, args: &str) -> Result<PreparedCall> {
        let State::Checked { api, .. } = &self.state else {
            return Err(unchecked());
        };
        prepare_relay(api, operation, args)
    }

    /// The checked client, for the pieces of this module's family that decode into typed answers
    /// (the wait for finality). Refused with `RelayNotChecked` until the configuration was accepted.
    pub(super) fn api(&self) -> Result<&Api> {
        match &self.state {
            State::Checked { api, .. } => Ok(api),
            State::Unchecked(_) => Err(unchecked()),
        }
    }
}

/// `profile` with the finality capability read from `configuration`, the answer to
/// `finalityConfiguration` in JSON: on exactly when the answer says the network enforces finality,
/// off for the shadow mode and for a network without finality, and off again when a later answer
/// says so. The capability is never assumed from anything else. Provisional, like the rule it
/// carries: it moves with the decision on where the fact is read.
pub fn profile_with_finality(profile: &Profile, configuration: &str) -> Result<Profile> {
    let configuration: FinalityConfiguration =
        serde_json::from_str(configuration).map_err(|error| {
            BindingError::argument(format!(
                "the configuration is not an answer of finalityConfiguration: {error}"
            ))
        })?;
    Ok(profile.clone().with_finality(&configuration))
}

/// `profile` with the capabilities of the asset release (`assets`, `migration-exit`, `time-locks`,
/// `htlc`, `swaps`) read from `configuration`, the answer to `networkConfiguration` in JSON: each on
/// exactly when the milestone it states has the matching switch on (`seedbed.assets`,
/// `seedbed.timeLocks`, `seedbed.htlc`, `seedbed.swaps`), off otherwise.
pub fn profile_with_milestone(profile: &Profile, configuration: &str) -> Result<Profile> {
    let configuration: Configuration = serde_json::from_str(configuration).map_err(|error| {
        BindingError::argument(format!(
            "the configuration is not an answer of networkConfiguration: {error}"
        ))
    })?;
    let facts = relay::milestone_facts(&configuration)?;
    Ok(profile.clone().with_asset_release(
        facts.seedbed.assets,
        facts.seedbed.time_locks,
        facts.seedbed.htlc,
        facts.seedbed.swaps,
    ))
}

/// Prepares the node API operation `operation` with `args` on a checked client: the operations of
/// [`Session::prepare`], which an indexer's session shares for the routes it has in common with a
/// relay.
pub(super) fn prepare_relay(api: &Api, operation: &str, args: &str) -> Result<PreparedCall> {
    let args = json::parse_object(args, "the arguments")?;
    only(&args, arguments(operation)?, "the arguments")?;
    let page = || paging(&args);
    let include_raw = flag(&args, "includeRaw")?;
    let version = history_version(api, &args)?;
    let include_keys = flag(&args, "includeKeys")?;
    let text = |key: &str| json::string(&args, key);
    Ok(match operation {
        "networkStatus" => erase(api.status()),
        "networkOptions" => erase(api.options()),
        "networkConfiguration" => erase(api.configuration()),
        "networkFees" => erase(api.fees(&estimates(&args)?)?),
        "block" => erase(api.block_with_history(partial_block(&args)?, include_raw, version)),
        "blockTransaction" => {
            let block = json::object(json::member(&args, "block")?, "block")?;
            only(block, &["index", "hash"], "block")?;
            let identifier = BlockIdentifier {
                index: height(json::member(block, "index")?)?,
                hash: hash(json::string(block, "hash")?)?,
            };
            erase(api.block_transaction_with_history(
                identifier,
                hash(text("transaction")?)?,
                include_raw,
                version,
            ))
        }
        "mempool" => erase(api.mempool(page()?)),
        "mempoolTransaction" => {
            erase(api.mempool_transaction(hash(text("transaction")?)?, include_raw))
        }
        "accountBalance" => erase(api.account_balance(
            text("address")?,
            optional_block(&args)?,
            &currencies(&args)?,
        )?),
        "accountAllBalances" => erase(api.account_all_balances(
            text("address")?,
            optional_block(&args)?,
            &currencies(&args)?,
        )?),
        "accountDetails" => erase(api.account_details(text("address")?, include_keys)?),
        "submit" => erase(api.submit(&submissions(&args)?)?),
        "validatorList" => erase(api.validator_list(&statuses(&args)?, page()?, include_keys)),
        "validator" => erase(api.validator(&validator_id(&args)?, include_keys)?),
        "validatorVoters" => erase(api.validator_voters(&validator_id(&args)?, page()?)?),
        "roundValidators" => erase(api.round_validators(round(&args)?)?),
        "name" => erase(api.name(text("name")?)?),
        "assetList" => erase(api.asset_list_filtered(
            page()?,
            json::optional_string(&args, "creator")?,
            json::optional_string(&args, "symbol")?,
        )?),
        "assetExits" => erase(api.asset_exits(asset(text("assetId")?)?, page()?)),
        "lock" => erase(api.lock(hash(text("lockId")?)?)),
        "accountLocks" => erase(api.account_locks(
            text("address")?,
            lock_role(&args)?,
            lock_kind(&args)?,
            page()?,
        )?),
        "asset" => erase(api.asset(asset(text("assetId")?)?)),
        "finalityStatus" => erase(api.finality_status()),
        "finalityStall" => erase(api.finality_stall()),
        "finalityConfiguration" => erase(api.finality_configuration()),
        "finalityValidator" => erase(api.finality_validator(&validator_id(&args)?)?),
        "finalityElection" => erase(api.finality_election(page()?)),
        other => {
            return Err(BindingError::argument(format!(
                "no node API operation is named {other:?}"
            )));
        }
    })
}

/// The pin of a checked client in JSON: `{ chainId, genesisHash, network, hrp }`.
pub(super) fn pin_json(api: &Api) -> String {
    let pin: &ChainPin = api.pin();
    json!({
        "chainId": pin.chain_id().map(|id| id.to_string()),
        "genesisHash": pin.genesis_hash().map(|hash| super::hex_encode(&hash)),
        "network": api.network(),
        "hrp": api.hrp(),
    })
    .to_string()
}

/// The members each operation reads.
fn arguments(operation: &str) -> Result<&'static [&'static str]> {
    Ok(match operation {
        "networkStatus" | "networkOptions" | "networkConfiguration" => &[],
        "networkFees" => &["estimates"],
        "block" => &["block", "includeRaw", "historyVersion", "history_version"],
        "blockTransaction" => &[
            "block",
            "transaction",
            "includeRaw",
            "historyVersion",
            "history_version",
        ],
        "mempool" => &["page"],
        "assetList" => &["page", "creator", "symbol"],
        "assetExits" => &["assetId", "page"],
        "lock" => &["lockId"],
        "accountLocks" => &["address", "role", "kind", "page"],
        "mempoolTransaction" => &[
            "transaction",
            "includeRaw",
            "historyVersion",
            "history_version",
        ],
        "accountBalance" | "accountAllBalances" => &["address", "block", "currencies"],
        "accountDetails" => &["address", "includeKeys"],
        "submit" => &["transactions"],
        "validatorList" => &["statuses", "page", "includeKeys"],
        "validator" => &["name", "address", "includeKeys"],
        "validatorVoters" => &["name", "address", "page"],
        "roundValidators" => &["round"],
        "name" => &["name"],
        "asset" => &["assetId"],
        "finalityStatus" | "finalityStall" | "finalityConfiguration" => &[],
        "finalityValidator" => &["name", "address"],
        "finalityElection" => &["page"],
        other => {
            return Err(BindingError::argument(format!(
                "no node API operation is named {other:?}"
            )));
        }
    })
}

fn unchecked() -> BindingError {
    BindingError::new(
        "RelayNotChecked",
        "the relay's configuration was not read and checked yet; only the configuration can be asked",
    )
}

/// The nonce, whether the transaction carries the account key, and the fee floor of the account's
/// next transaction of `kind` that is `length` bytes long with `signatures` signatures, in JSON:
/// `{ nonce, confirmedNonce, carriesKey, feeFloor }` (the nonces and the floor decimal strings).
/// `nonce` is the nonce of the transaction to build; `confirmedNonce` is the account's confirmed
/// nonce, the one a swap offer names as `makerNonce` (an offer holds while the account's nonce is
/// still that, so the next nonce is the wrong one for it).
///
/// `details` is the `accountDetails` answer; `pending` a JSON array of the account's transactions
/// read with `mempoolTransaction` (the highest nonce among them counts as well, since a node's
/// pool nonce is local to the node that answered); `fees` the schedule to sign against.
///
/// The floor is the kind-only one ([`FeeScheduleHandle::floor`]): for `burn` it is a ROOT burn's
/// floor (0) and for `time-lock-transfer` it counts one entry, which understates a burn of
/// another asset and a transfer of several entries. For those two kinds use [`signing_facts_for`].
pub fn signing_facts(
    details: &str,
    pending: &str,
    fees: &FeeScheduleHandle,
    kind: &str,
    length: u32,
    signatures: u32,
) -> Result<String> {
    signing_facts_for(details, pending, fees, kind, length, signatures, None)
}

/// [`signing_facts`] with the two facts that decide the floor beyond the kind, as the JSON
/// object `{ burnsRoot?, entries? }` ([`FeeScheduleHandle::floor_detailed`]): without it the
/// floor of a `burn` is a ROOT burn's (0) and that of a `time-lock-transfer` counts one entry,
/// which a burn of another asset and a transfer of several entries understate. With it `feeFloor`
/// is the floor the node judges by.
pub fn signing_facts_for(
    details: &str,
    pending: &str,
    fees: &FeeScheduleHandle,
    kind: &str,
    length: u32,
    signatures: u32,
    detail: Option<&str>,
) -> Result<String> {
    let details: AccountDetails = serde_json::from_str(details).map_err(|error| {
        BindingError::argument(format!("the details are not an answer: {error}"))
    })?;
    let pending: Vec<Transaction> = serde_json::from_str(pending).map_err(|error| {
        BindingError::argument(format!("the pending transactions are not answers: {error}"))
    })?;
    let facts = relay::signing_facts_for(
        &details,
        &pending,
        fees.schedule(),
        kind_from_text(kind)?,
        &floor_detail(detail)?,
        usize::try_from(length).unwrap_or(usize::MAX),
        usize::try_from(signatures).unwrap_or(usize::MAX),
    )?;
    Ok(json!({
        "nonce": facts.nonce.to_string(),
        "confirmedNonce": facts.confirmed_nonce.to_string(),
        "carriesKey": facts.carries_key,
        "feeFloor": facts.fee_floor.to_string(),
    })
    .to_string())
}

pub(super) fn history_version(api: &Api, args: &Map<String, Value>) -> Result<Option<u32>> {
    match (args.get("historyVersion"), args.get("history_version")) {
        (None, None) => Ok(api.history_version()),
        (Some(version), None) | (None, Some(version)) if version.as_u64() == Some(1) => Ok(Some(1)),
        _ => Err(BindingError::argument(
            "specify historyVersion once as the number 1",
        )),
    }
}

pub(super) fn flag(args: &Map<String, Value>, key: &str) -> Result<bool> {
    json::optional(args, key)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| BindingError::argument(format!("{key} is not true or false")))
        })
        .transpose()
        .map(|flag| flag.unwrap_or(false))
}

/// A height: a number or a decimal string.
pub(super) fn height(value: &Value) -> Result<u64> {
    match value.as_u64() {
        Some(height) => Ok(height),
        None => decimal_u64(value, "a height"),
    }
}

pub(super) fn hash(text: &str) -> Result<Hash32> {
    Hash32::from_hex(text).ok_or_else(|| BindingError::argument("a hash is 64 hexadecimal digits"))
}

/// Reads the optional `page` object (`{ offset?, limit? }`). Omitted or `null` `offset` defaults
/// to `0` and omitted or `null` `limit` defaults to [`Paging::MAX_LIMIT`] (`100`); an explicit
/// `limit` of `0` is still refused by [`Paging::new`].
pub(super) fn paging(args: &Map<String, Value>) -> Result<Paging> {
    let Some(page) = json::optional(args, "page") else {
        return Ok(Paging::first());
    };
    let page = json::object(page, "page")?;
    only(page, &["offset", "limit"], "page")?;
    let number = |key: &str, default: u32| -> Result<u32> {
        if json::optional(page, key).is_none() {
            return Ok(default);
        }
        u32::try_from(json::unsigned(page, key, u64::from(u32::MAX))?)
            .map_err(|_| BindingError::argument(format!("{key} is out of range")))
    };
    Ok(Paging::new(
        number("offset", 0)?,
        number("limit", Paging::MAX_LIMIT)?,
    )?)
}

fn partial_block(args: &Map<String, Value>) -> Result<PartialBlockIdentifier> {
    let Some(block) = json::optional(args, "block") else {
        return Ok(PartialBlockIdentifier::default());
    };
    let block = json::object(block, "block")?;
    only(block, &["index", "hash"], "block")?;
    Ok(PartialBlockIdentifier {
        index: json::optional(block, "index").map(height).transpose()?,
        hash: json::optional_string(block, "hash")?
            .map(hash)
            .transpose()?,
    })
}

pub(super) fn optional_block(args: &Map<String, Value>) -> Result<Option<PartialBlockIdentifier>> {
    json::optional(args, "block")
        .map(|_| partial_block(args))
        .transpose()
}

/// The currencies of a balance request: `ROOT` (or 64 zeros) is the one currency until further
/// assets are specified.
fn currencies(args: &Map<String, Value>) -> Result<Vec<Currency>> {
    let Some(list) = json::optional(args, "currencies") else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or_else(|| BindingError::argument("currencies is not an array"))?
        .iter()
        .map(|currency| {
            currency_of(
                currency
                    .as_str()
                    .ok_or_else(|| BindingError::argument("a currency is \"ROOT\""))?,
            )
        })
        .collect()
}

/// The currency with the asset id `id` (`ROOT` or 64 hexadecimal digits): ROOT is the one
/// currency until further assets are specified.
pub(super) fn currency_of(id: &str) -> Result<Currency> {
    if asset(id)? == Hash32::from_bytes([0; 32]) {
        Ok(Currency::root())
    } else {
        Err(BindingError::argument(
            "ROOT is the one currency until further assets are specified",
        ))
    }
}

/// An asset id: `ROOT` or 64 hexadecimal digits.
fn asset(text: &str) -> Result<Hash32> {
    if text == "ROOT" {
        return Ok(Hash32::from_bytes([0; 32]));
    }
    hash(text)
}

fn lock_role(args: &Map<String, Value>) -> Result<Option<LockRole>> {
    match json::optional_string(args, "role")? {
        None => Ok(None),
        Some("sender") => Ok(Some(LockRole::Sender)),
        Some("recipient") => Ok(Some(LockRole::Recipient)),
        Some(_) => Err(BindingError::argument(
            "role is \"sender\" or \"recipient\"",
        )),
    }
}

fn lock_kind(args: &Map<String, Value>) -> Result<Option<LockKind>> {
    match json::optional_string(args, "kind")? {
        None => Ok(None),
        Some("time-lock") => Ok(Some(LockKind::TimeLock)),
        Some("htlc") => Ok(Some(LockKind::Htlc)),
        Some(_) => Err(BindingError::argument("kind is \"time-lock\" or \"htlc\"")),
    }
}

fn estimates(args: &Map<String, Value>) -> Result<Vec<FeeQuery>> {
    let Some(list) = json::optional(args, "estimates") else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or_else(|| BindingError::argument("estimates is not an array"))?
        .iter()
        .map(|estimate| {
            let estimate = json::object(estimate, "an estimate")?;
            only(
                estimate,
                &["operation", "size", "signatures", "units"],
                "an estimate",
            )?;
            Ok(FeeQuery {
                operation: json::string(estimate, "operation")?.to_owned(),
                size: json::unsigned(estimate, "size", u64::MAX)?,
                signatures: u32::try_from(json::unsigned(
                    estimate,
                    "signatures",
                    u64::from(u32::MAX),
                )?)
                .map_err(|_| BindingError::argument("signatures is out of range"))?,
                units: json::optional(estimate, "units")
                    .map(|_| json::unsigned(estimate, "units", u64::from(u32::MAX)))
                    .transpose()?
                    .and_then(|units| u32::try_from(units).ok()),
            })
        })
        .collect()
}

fn submissions(args: &Map<String, Value>) -> Result<Vec<Submission>> {
    json::array(args, "transactions")?
        .iter()
        .map(|transaction| {
            let text = transaction
                .as_str()
                .ok_or_else(|| BindingError::argument("a transaction is hexadecimal text"))?;
            Ok(Submission::signed(&hex_decode(text, "a transaction")?)?)
        })
        .collect()
}

fn statuses(args: &Map<String, Value>) -> Result<Vec<ValidatorStatus>> {
    let Some(list) = json::optional(args, "statuses") else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or_else(|| BindingError::argument("statuses is not an array"))?
        .iter()
        .map(|status| match status.as_str() {
            Some("active") => Ok(ValidatorStatus::Active),
            Some("resigned_temporary") => Ok(ValidatorStatus::ResignedTemporary),
            Some("resigned_permanent") => Ok(ValidatorStatus::ResignedPermanent),
            _ => Err(BindingError::argument(
                "a status is \"active\", \"resigned_temporary\" or \"resigned_permanent\"",
            )),
        })
        .collect()
}

fn validator_id(args: &Map<String, Value>) -> Result<ValidatorId> {
    match (
        json::optional_string(args, "name")?,
        json::optional_string(args, "address")?,
    ) {
        (Some(name), None) => Ok(ValidatorId::Name(name.to_owned())),
        (None, Some(address)) => Ok(ValidatorId::Address(address.to_owned())),
        _ => Err(BindingError::argument(
            "a validator is named by exactly one of name and address",
        )),
    }
}

fn round(args: &Map<String, Value>) -> Result<Option<u64>> {
    json::optional(args, "round").map(height).transpose()
}
