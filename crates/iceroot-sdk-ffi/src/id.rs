//! The chain's own formats for the Go host: message signatures and sign-in version 2, and the wait
//! for a transaction to be final.
//!
//! A chain is loaded once and held by handle, as are the ML-DSA-65 keys; a key's secret never
//! leaves the session. Every operation name begins with `id`.
//!
//! The wait for finality is held by handle too. It owns a relay's session, held to the profile's
//! chain, and the state machine of the SDK's node API client; the host (Go) sends every request
//! and sleeps between two of them, and the module never waits. The operations:
//!
//! | Operation | Arguments | Result |
//! |---|---|---|
//! | `idFinalityWaitStart` | `profile`, `network`, `transaction`, `block?` (`{ index, hash }`) | `{ handle, request }`: the relay's configuration request |
//! | `idFinalityWaitConfigure` | `wait`, `status`, `headers`, `body` | the next step, once the relay's answer was read and held to the chain |
//! | `idFinalityWaitRequest` | `wait` | the request for the step that is next |
//! | `idFinalityWaitFeed` | `wait`, `status`, `headers`, `body` | the next step |
//! | `idFinalityWaitRelease` | `wait` | nothing |
//! | `idProfileFinality` | `profile`, `configuration` | `{ capabilities }`: the profile's capabilities once the relay's `finalityConfiguration` answer is read |
//! | `idProfileMilestone` | `profile`, `configuration` | `{ capabilities }`: the profile's capabilities once the relay's `networkConfiguration` answer is read: `assets`, `migration-exit`, `time-locks`, `htlc` and `swaps` follow the milestone's switches |
//! | `idVoteSnapshotFromIndexer` | `pages`, `penalties?`, `roster?`, `listed?` | the vote library's snapshot JSON built from `/validator/snapshot` pages and optional `/validator/penalties`, `/round/validators` and `/validator/list` overlays |
//!
//! A request is `{ method, path, query, body, target, headers }` and a step is the JSON of
//! `iceroot_sdk_bindings::id::wait`. `headers` is a JSON array of `[name, value]` pairs and `body`
//! is the answer's text. The step `locate` asks an indexer, which this module has no client of: the
//! host starts the wait with the block it knows (`block`), and a transaction the pool let go of
//! before the block was known ends the wait for the host to decide.

use std::collections::BTreeMap;

use iceroot_sdk_bindings::id::api::{
    Session as RelaySession, profile_with_finality, profile_with_milestone,
};
use iceroot_sdk_bindings::id::chain::IdChainHandle;
use iceroot_sdk_bindings::id::facts::vote_snapshot_from_indexer_with_overlays;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::id::wait::FinalityWait;
use iceroot_sdk_bindings::id::{hex_encode, parse_hrp, signin};
use iceroot_sdk_bindings::{BindingError, Result};
use serde_json::{Value, json};

use crate::dispatch::{
    bytes, field, number, optional_number, parsed, profile, raw, secret_bytes, secret_text, text,
};

/// The chains and ML-DSA-65 keys of a session, by handle.
#[derive(Default)]
pub(crate) struct IdState {
    keys: BTreeMap<u32, IdKey>,
    chains: BTreeMap<u32, IdChainHandle>,
    waits: BTreeMap<u32, WaitEntry>,
    next: u32,
}

/// One wait for finality: the relay's session it is held to, and the wait itself.
struct WaitEntry {
    session: RelaySession,
    wait: FinalityWait,
}

/// The headers of an answer as the host sent them: a JSON array of pairs, or none.
fn headers_of(v: &Value) -> String {
    v.get("headers").map_or_else(String::new, Value::to_string)
}

fn milliseconds(v: &Value) -> Result<f64> {
    field(v, "now")?
        .as_f64()
        .ok_or_else(|| BindingError::argument("now must be milliseconds"))
}

impl IdState {
    fn handle(&mut self) -> Result<u32> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| BindingError::argument("handles exhausted"))?;
        Ok(self.next)
    }

    fn chain(&self, v: &Value) -> Result<&IdChainHandle> {
        self.chains
            .get(&number(v, "chain")?)
            .ok_or_else(|| BindingError::argument("chain is released or unknown"))
    }

    fn key(&self, v: &Value) -> Result<&IdKey> {
        self.keys.get(&number(v, "key")?).ok_or_else(|| {
            BindingError::new(
                "KeyReleased",
                "key is released or belongs to another session",
            )
        })
    }

    fn wait(&mut self, v: &Value) -> Result<&mut WaitEntry> {
        self.waits
            .get_mut(&number(v, "wait")?)
            .ok_or_else(|| BindingError::argument("wait is released or unknown"))
    }

    fn insert_key(&mut self, key: IdKey, hrp: &str) -> Result<Value> {
        let handle = self.handle()?;
        let result = json!({
            "handle": handle,
            "publicKey": hex_encode(&key.public_key()?),
            "address": key.address(parse_hrp(hrp)?)?,
            "path": key.path(),
        });
        self.keys.insert(handle, key);
        Ok(result)
    }

    /// Runs the operation `op` of the request `v`.
    pub(crate) fn call(&mut self, op: &str, v: &Value) -> Result<Value> {
        match op {
            "idChainLoad" | "idChainLoadOffline" => {
                let p = if op == "idChainLoadOffline" {
                    iceroot_sdk_bindings::id::only(
                        v.as_object().ok_or_else(|| {
                            BindingError::argument("expected an offline chain request")
                        })?,
                        &["op", "chainId", "genesisHash", "hrp", "network"],
                        "offline chain",
                    )?;
                    iceroot_sdk::Profile::id_offline(
                        text(v, "chainId")?,
                        text(v, "genesisHash")?,
                        parse_hrp(text(v, "hrp")?)?,
                    )?
                } else {
                    profile(v)?
                };
                let chain = IdChainHandle::load(&p, &raw(v, "network")?)?;
                let handle = self.handle()?;
                let result = json!({"handle": handle, "summary": parsed(chain.summary())?});
                self.chains.insert(handle, chain);
                Ok(result)
            }
            "idChainRelease" => {
                self.chains.remove(&number(v, "chain")?);
                Ok(Value::Null)
            }
            "idKeyPhrase" => {
                let p = profile(v)?;
                let (account, index) = (number(v, "account")?, number(v, "index")?);
                // A host that holds the phrase and the passphrase as bytes sends them as
                // `phraseHex` and `passphraseHex`, so that it never makes a string of them (a JSON
                // string with an escape is unescaped by the parser into a buffer of its own,
                // which cannot be wiped); the text forms stay for hosts that cannot. Each secret
                // is made, in a buffer that is wiped whatever the outcome, only after every
                // argument that could be refused before it has been read.
                let mut phrase = secret_text(v, "phrase")?;
                let mut passphrase = secret_text(v, "passphrase")?;
                let key =
                    IdKey::from_phrase_secrets(&p, &mut phrase, account, index, &mut passphrase)?;
                self.insert_key(key, text(v, "hrp")?)
            }
            "idKeyKeystore" => {
                // The keystore's phrase is made inside this call and dropped in it; the host
                // gets the key's handle and public data, as from `idKeyPhrase`. The arguments
                // that are not secret are read, and the address prefix checked, before the key
                // derivation that opens the keystore; the password and the passphrase buffers
                // are wiped on every refusal, including a missing or non-hex `passphraseHex`
                // and a passphrase that is not UTF-8.
                let p = profile(v)?;
                let (account, index) = (number(v, "account")?, number(v, "index")?);
                let hrp = text(v, "hrp")?;
                parse_hrp(hrp)?;
                let max_memory_kib = optional_number(v, "maxMemoryKib")?;
                let keystore = bytes(v, "keystore")?;
                let mut password = secret_bytes(v, "password")?;
                let mut passphrase = secret_text(v, "passphrase")?;
                let key = IdKey::from_keystore(
                    &p,
                    &keystore,
                    &mut password,
                    account,
                    index,
                    &mut passphrase,
                    max_memory_kib,
                )?;
                self.insert_key(key, hrp)
            }
            "idKeySeed" => {
                let key = IdKey::from_seed(&mut secret_bytes(v, "seed")?)?;
                self.insert_key(key, text(v, "hrp")?)
            }
            "idKeyRelease" => {
                let id = number(v, "key")?;
                if let Some(key) = self.keys.get_mut(&id) {
                    key.release();
                }
                self.keys.remove(&id);
                Ok(Value::Null)
            }
            "idSignMessage" => parsed(
                self.key(v)?
                    .sign_message(self.chain(v)?, &bytes(v, "message")?)?,
            ),
            "idSignInSign" => parsed(self.key(v)?.sign_sign_in(
                self.chain(v)?,
                text(v, "message")?,
                text(v, "origin")?,
                milliseconds(v)?,
            )?),
            "idSignInBuild" => Ok(json!(signin::build_sign_in(
                self.chain(v)?,
                &raw(v, "request")?
            )?)),
            "idSignInParse" => parsed(signin::parse_sign_in(
                self.chain(v)?,
                text(v, "message")?,
                &raw(v, "expected")?,
                milliseconds(v)?,
            )?),
            "idSignInVerify" => parsed(signin::verify_sign_in(
                self.chain(v)?,
                text(v, "message")?,
                &raw(v, "expected")?,
                milliseconds(v)?,
                text(v, "signature")?,
            )?),
            "idVerifyMessage" => Ok(json!(signin::verify_message(
                self.chain(v)?,
                &bytes(v, "message")?,
                text(v, "publicKey")?,
                text(v, "signature")?,
            ))),
            "idFinalityWaitStart" => {
                let session = RelaySession::new(&profile(v)?, text(v, "network")?)?;
                let transaction = text(v, "transaction")?;
                let wait = match v.get("block") {
                    None | Some(Value::Null) => FinalityWait::new(transaction)?,
                    Some(block) => FinalityWait::in_block_of(transaction, &block.to_string())?,
                };
                let request = parsed(session.configuration().request())?;
                let handle = self.handle()?;
                self.waits.insert(handle, WaitEntry { session, wait });
                Ok(json!({"handle": handle, "request": request}))
            }
            "idFinalityWaitConfigure" => {
                let entry = self.wait(v)?;
                let answer = bytes_of(v, "body")?;
                entry.session.accept_configuration(
                    u16::try_from(number(v, "status")?)
                        .map_err(|_| BindingError::argument("status must be an HTTP status"))?,
                    &headers_of(v),
                    &answer,
                )?;
                parsed(entry.wait.next())
            }
            "idFinalityWaitRequest" => {
                let entry = self.wait(v)?;
                parsed(entry.wait.request(&entry.session)?)
            }
            "idFinalityWaitFeed" => {
                let entry = self.wait(v)?;
                let answer = bytes_of(v, "body")?;
                parsed(
                    entry.wait.feed(
                        u16::try_from(number(v, "status")?)
                            .map_err(|_| BindingError::argument("status must be an HTTP status"))?,
                        &headers_of(v),
                        &answer,
                    )?,
                )
            }
            "idFinalityWaitRelease" => {
                self.waits.remove(&number(v, "wait")?);
                Ok(Value::Null)
            }
            "idProfileFinality" => {
                let with = profile_with_finality(&profile(v)?, text(v, "configuration")?)?;
                Ok(json!({"capabilities": iceroot_sdk_bindings::profile::capabilities(&with)}))
            }
            "idProfileMilestone" => {
                let with = profile_with_milestone(&profile(v)?, text(v, "configuration")?)?;
                Ok(json!({"capabilities": iceroot_sdk_bindings::profile::capabilities(&with)}))
            }
            "idVoteSnapshotFromIndexer" => {
                let object = v
                    .as_object()
                    .ok_or_else(|| BindingError::argument("expected a vote snapshot request"))?;
                iceroot_sdk_bindings::id::only(
                    object,
                    &["op", "pages", "penalties", "roster", "listed"],
                    "vote snapshot",
                )?;
                let pages = raw(v, "pages")?;
                let mut overlays = serde_json::Map::new();
                for key in ["roster", "listed", "penalties"] {
                    if let Some(value) = object.get(key)
                        && !value.is_null()
                    {
                        overlays.insert(key.to_owned(), value.clone());
                    }
                }
                let overlay_json =
                    (!overlays.is_empty()).then(|| Value::Object(overlays).to_string());
                parsed(vote_snapshot_from_indexer_with_overlays(
                    &pages,
                    overlay_json.as_deref(),
                )?)
            }
            _ => Err(BindingError::argument("unknown operation")),
        }
    }
}

/// The text of the answer in `name`, as the bytes the core reads.
fn bytes_of(v: &Value, name: &str) -> Result<Vec<u8>> {
    Ok(text(v, name)?.as_bytes().to_vec())
}
