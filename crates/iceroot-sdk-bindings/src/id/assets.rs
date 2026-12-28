//! The builders of the asset group and of the validator resignation, and the words a preview and
//! a summary use for each operation.
//!
//! Forms, as everywhere in the bindings: amounts, supplies and slots of 64 bits or more are
//! decimal strings, an asset id is 64 hexadecimal digits (`ROOT` is accepted where an asset is
//! named), a lock id, a hash lock and a secret are 64 hexadecimal digits, addresses are Bech32m
//! text with the chain's prefix.
//!
//! | Builder method | Arguments |
//! |---|---|
//! | `Builder::validator_resign` | `kind`: `temporary`, `permanent` or `revoke` (only with the cargo feature `validator-builders`: the SDKs and the desktop; no build of a phone or a browser has it) |
//! | [`Builder::burn_asset`] | `asset`, `amount` |
//! | [`Builder::asset_create`] | `{ name, symbol, decimals, supply, metadata?: { uri, contentHash }, distribution?: [{ address, amount }] }` |
//! | [`Builder::asset_metadata_update`] | `asset`, `metadata`: `{ uri, contentHash }` or `null` to remove the pointer |
//! | [`Builder::authority_propose`] | `asset`, `holder` |
//! | [`Builder::authority_accept`], [`Builder::authority_cancel`], [`Builder::authority_renounce`] | `asset` |
//! | [`Builder::asset_exit`] | `asset`, `amount`; the builder's memo names the destination and an exit without one is refused |
//! | [`Builder::time_lock_transfer`] | `asset`, `entries`: `[{ address, amount, unlockSlot }]` |
//! | [`Builder::time_lock_claim`] | `asset`, `ids`: `[lock id]` |
//! | [`Builder::htlc_lock`] | `asset`, `recipient`, `amount`, `hashLock`, `expiryHeight` |
//! | [`Builder::htlc_claim`], [`Builder::htlc_refund`] | `asset`, `lockId` (and `secret` for the claim) |
//! | [`Builder::swap`] | a [`super::offer::SignedOffer`] |
//!
//! The operations of the group are built only where the milestone's switch for them is on
//! ([`Builder::with_milestone`]); where it is off the refusal is `BuildRefused` with the problem
//! `not-in-force`, the node's `reserved_type`.

use iceroot_sdk::Amount;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk_id::wire::{EscrowId, KeyRole, Operation, ProvenKey, ResignKind, RotateTarget};
use iceroot_sdk_id::{AssetMetadata, IdAddress, NewAsset, TimeLockOutput};
use serde_json::{Map, Value, json};

use super::build::{Builder, Draft};
use super::offer::SignedOffer;
use super::{amount_member, decimal, hex_decode, hex_encode, only, parse_address};
use crate::error::{BindingError, Result};
use crate::json;

fn bytes32(text: &str, what: &str) -> Result<[u8; 32]> {
    hex_decode(text, what)?
        .try_into()
        .map_err(|_| BindingError::argument(format!("{what} is 64 hexadecimal digits")))
}

fn asset_of(text: &str) -> Result<iceroot_sdk::amount::AssetId> {
    Ok(iceroot_sdk_id::amount::parse_asset_id(text)?)
}

fn metadata_of(value: &Value) -> Result<Option<AssetMetadata>> {
    if value.is_null() {
        return Ok(None);
    }
    let object = json::object(value, "the metadata")?;
    only(object, &["uri", "contentHash"], "the metadata")?;
    Ok(Some(AssetMetadata {
        uri: json::string(object, "uri")?.to_owned(),
        content_hash: bytes32(json::string(object, "contentHash")?, "contentHash")?,
    }))
}

fn metadata_json(uri: &str, hash: &[u8; 32]) -> Value {
    json!({ "uri": uri, "contentHash": hex_encode(hash) })
}

impl Builder {
    /// `VALIDATOR_RESIGN`: the account, a validator, resigns for a time (`temporary`), for good
    /// (`permanent`) or revokes a temporary resignation (`revoke`). The fee is 0. The operation of
    /// a validator: a wallet for phones or browsers does not offer it.
    #[cfg(feature = "validator-builders")]
    pub fn validator_resign(&self, kind: &str) -> Result<Draft> {
        let kind = match kind {
            "temporary" => ResignKind::Temporary,
            "permanent" => ResignKind::Permanent,
            "revoke" => ResignKind::Revoke,
            _ => {
                return Err(BindingError::argument(
                    "a resignation is \"temporary\", \"permanent\" or \"revoke\"",
                ));
            }
        };
        Ok(self.draft(self.inner.validator_resign(kind)?))
    }

    /// `BURN` of `amount` base units of `asset`: the units leave the supply for good (to take
    /// them to another chain use [`Builder::asset_exit`]). The asset id of ROOT is the ROOT burn.
    pub fn burn_asset(&self, asset: &str, amount: &str) -> Result<Draft> {
        let units = decimal(&Value::String(amount.to_owned()), "the amount")?;
        Ok(self.draft(
            self.inner
                .burn_asset(asset_of(asset)?, Amount::from_base_units(units))?,
        ))
    }

    /// `ASSET_CREATE`: a new native asset whose authority is the account. `spec` is JSON
    /// `{ name, symbol, decimals, supply, metadata?, distribution? }` (see the module). The whole
    /// supply is credited at the creation. The id of the new asset is [`Draft::created_asset`].
    pub fn asset_create(&self, spec: &str) -> Result<Draft> {
        let object = json::parse_object(spec, "the asset")?;
        only(
            &object,
            &[
                "name",
                "symbol",
                "decimals",
                "supply",
                "metadata",
                "distribution",
            ],
            "the asset",
        )?;
        let metadata = match json::optional(&object, "metadata") {
            Some(value) => metadata_of(value)?,
            None => None,
        };
        let distribution = match json::optional(&object, "distribution") {
            None => Vec::new(),
            Some(list) => list
                .as_array()
                .ok_or_else(|| BindingError::argument("the distribution is not an array"))?
                .iter()
                .map(|entry| {
                    let entry = json::object(entry, "a distribution entry")?;
                    only(entry, &["address", "amount"], "a distribution entry")?;
                    Ok((
                        parse_address(self.hrp, json::string(entry, "address")?)?,
                        amount_member(entry, "amount")?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?,
        };
        let asset = NewAsset {
            name: json::string(&object, "name")?.to_owned(),
            symbol: json::string(&object, "symbol")?.to_owned(),
            decimals: u8::try_from(json::unsigned(&object, "decimals", u64::from(u8::MAX))?)
                .map_err(|_| BindingError::argument("decimals is out of range"))?,
            supply: amount_member(&object, "supply")?,
            metadata,
            distribution,
        };
        Ok(self.draft(self.inner.asset_create(&asset)?))
    }

    /// `ASSET_METADATA_UPDATE`: the pointer to the hosted document of `asset`, which only its
    /// authority may change. `metadata` is JSON `{ uri, contentHash }`, or `null` to remove the
    /// pointer.
    pub fn asset_metadata_update(&self, asset: &str, metadata: &str) -> Result<Draft> {
        let value: Value = serde_json::from_str(metadata).map_err(|error| {
            BindingError::argument(format!("the metadata is not JSON: {error}"))
        })?;
        let metadata = metadata_of(&value)?;
        Ok(self.draft(
            self.inner
                .asset_metadata_update(asset_of(asset)?, metadata.as_ref())?,
        ))
    }

    /// `AUTHORITY_PROPOSE`: the authority of `asset` is offered to `holder` (address text).
    pub fn authority_propose(&self, asset: &str, holder: &str) -> Result<Draft> {
        let holder = parse_address(self.hrp, holder)?;
        Ok(self.draft(self.inner.authority_propose(asset_of(asset)?, holder)?))
    }

    /// `AUTHORITY_ACCEPT`: the account, the holder a proposal names, takes the authority.
    pub fn authority_accept(&self, asset: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.authority_accept(asset_of(asset)?)?))
    }

    /// `AUTHORITY_CANCEL`: the authority withdraws its pending proposal.
    pub fn authority_cancel(&self, asset: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.authority_cancel(asset_of(asset)?)?))
    }

    /// `AUTHORITY_RENOUNCE`: the authority of `asset` is given up for good.
    pub fn authority_renounce(&self, asset: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.authority_renounce(asset_of(asset)?)?))
    }

    /// `ASSET_EXIT`: `amount` of `asset` leaves this chain. The builder's memo is the destination;
    /// an exit without a memo is refused (`BuildRefused`, problem `exit-needs-memo`) because the
    /// units would be lost, and so is a memo that shows nothing: white space, or only invisible
    /// code points (U+200B, U+2800, U+3164 and the rest of the node's refused code points of a
    /// name). ROOT never exits (`root-cannot-exit`).
    pub fn asset_exit(&self, asset: &str, amount: &str) -> Result<Draft> {
        let units = decimal(&Value::String(amount.to_owned()), "the amount")?;
        Ok(self.draft(
            self.inner
                .asset_exit(asset_of(asset)?, Amount::from_base_units(units))?,
        ))
    }

    /// `TIME_LOCK_TRANSFER`: `entries` is `[{ address, amount, unlockSlot }]`, 1 to 256 entries
    /// (the milestone's limit), each held in escrow for its address until its slot. The ids of
    /// the locks are [`Draft::escrow_ids`].
    pub fn time_lock_transfer(&self, asset: &str, entries: &str) -> Result<Draft> {
        let entries = self.lock_entries(entries)?;
        Ok(self.draft(self.inner.time_lock_transfer(asset_of(asset)?, &entries)?))
    }

    fn lock_entries(&self, entries: &str) -> Result<Vec<TimeLockOutput>> {
        let value: Value = serde_json::from_str(entries).map_err(|error| {
            BindingError::argument(format!("the entries are not JSON: {error}"))
        })?;
        value
            .as_array()
            .ok_or_else(|| BindingError::argument("the entries are not an array"))?
            .iter()
            .map(|entry| {
                let entry = json::object(entry, "a lock entry")?;
                only(entry, &["address", "amount", "unlockSlot"], "a lock entry")?;
                Ok(TimeLockOutput {
                    recipient: parse_address(self.hrp, json::string(entry, "address")?)?,
                    amount: amount_member(entry, "amount")?,
                    unlock_slot: u32::try_from(json::unsigned(
                        entry,
                        "unlockSlot",
                        u64::from(u32::MAX),
                    )?)
                    .map_err(|_| BindingError::argument("unlockSlot is out of range"))?,
                })
            })
            .collect()
    }

    /// Whether every entry of `entries` (as for [`Builder::time_lock_transfer`]) is at least the
    /// network's minimum (`timeLocks.minEntryWholeUnits` whole units) for an asset of `decimals`
    /// decimals. The node judges this against the asset's record; read the asset's decimals and
    /// call this before building. Nothing is checked where the milestone's facts were not given.
    pub fn check_time_lock_minimum(&self, decimals: u8, entries: &str) -> Result<()> {
        let entries = self.lock_entries(entries)?;
        Ok(self.inner.check_time_lock_minimum(decimals, &entries)?)
    }

    /// Whether a hash lock may expire at `expiry_height` when the next block is at `next_height`
    /// (a decimal string, from the node): the node refuses an expiry fewer than
    /// `htlc.minLockBlocks` blocks away (`htlc_expiry_too_soon`). Nothing is checked where the
    /// milestone's facts were not given ([`Builder::with_milestone`]). Call this before building.
    pub fn check_htlc_expiry(&self, next_height: &str, expiry_height: u32) -> Result<()> {
        Ok(self
            .inner
            .check_htlc_expiry(height_of(next_height)?, expiry_height)?)
    }

    /// Whether a burn of `amount` (a decimal string of base units) of `asset` meets the network's
    /// minimum: the node refuses a burn of ROOT below `burn.minimumAmount` (0.02 ROOT on the first
    /// milestone; `burn_below_minimum`) after the holder has signed it, and a burn of another
    /// asset has no minimum. The floor is the one the milestone states
    /// ([`Builder::with_milestone`], from the node's configuration); nothing is checked where the
    /// facts were not given. [`Builder::burn`] and [`Builder::burn_asset`] make the check
    /// themselves; a wallet calls this to tell the holder as the amount is typed.
    pub fn check_burn_minimum(&self, asset: &str, amount: &str) -> Result<()> {
        let units = decimal(&Value::String(amount.to_owned()), "the amount")?;
        Ok(self
            .inner
            .check_burn_minimum(asset_of(asset)?, Amount::from_base_units(units))?)
    }

    /// Whether a swap's offer has not expired when the next block is at `next_height` (a decimal
    /// string): the node takes a swap only below the offer's `expiryHeight` (`offer_expired`).
    /// Call this with the expiry of [`Offer`'s file](super::offer::Offer) before building the swap.
    /// An offer that was taken or cancelled passes: compare the maker's confirmed nonce with the
    /// offer's.
    pub fn check_offer_expiry(next_height: &str, expiry_height: u32) -> Result<()> {
        iceroot_sdk_id::relay::check_offer_expiry(height_of(next_height)?, expiry_height)
            .map_err(|problem| BindingError::from(iceroot_sdk_id::Error::from(problem)))
    }

    /// `TIME_LOCK_CLAIM`: `ids` is `[lock id]`, 1 to 256 distinct ids of `asset` that are unlocked.
    pub fn time_lock_claim(&self, asset: &str, ids: &str) -> Result<Draft> {
        let ids = lock_ids(ids)?;
        Ok(self.draft(self.inner.time_lock_claim(asset_of(asset)?, &ids)?))
    }

    /// `HTLC_LOCK`: `amount` of `asset` for `recipient`, claimable with the secret whose SHA-256
    /// is `hash_lock` until `expiry_height`, refundable to the account after it. The id of the
    /// lock is the transaction's id ([`Draft::escrow_ids`]).
    pub fn htlc_lock(
        &self,
        asset: &str,
        recipient: &str,
        amount: &str,
        hash_lock: &str,
        expiry_height: u32,
    ) -> Result<Draft> {
        let units = decimal(&Value::String(amount.to_owned()), "the amount")?;
        Ok(self.draft(self.inner.htlc_lock(
            asset_of(asset)?,
            parse_address(self.hrp, recipient)?,
            Amount::from_base_units(units),
            bytes32(hash_lock, "the hash lock")?,
            expiry_height,
        )?))
    }

    /// `HTLC_CLAIM`: the recipient claims the lock `lock_id` of `asset` with `secret`, which the
    /// claim makes public.
    pub fn htlc_claim(&self, asset: &str, lock_id: &str, secret: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.htlc_claim(
            asset_of(asset)?,
            EscrowId::from_bytes(bytes32(lock_id, "the lock id")?),
            bytes32(secret, "the secret")?,
        )?))
    }

    /// `HTLC_REFUND`: the sender takes back the lock `lock_id` of `asset` after its expiry is
    /// final.
    pub fn htlc_refund(&self, asset: &str, lock_id: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.htlc_refund(
            asset_of(asset)?,
            EscrowId::from_bytes(bytes32(lock_id, "the lock id")?),
        )?))
    }

    /// `SWAP`: the account, the taker, carries the maker's signed offer. The maker cannot be the
    /// taker. The fee counts the offer's signatures too.
    pub fn swap(&self, offer: &SignedOffer) -> Result<Draft> {
        Ok(self.draft(self.inner.swap(offer.inner())?))
    }
}

fn lock_ids(ids: &str) -> Result<Vec<EscrowId>> {
    let value: Value = serde_json::from_str(ids)
        .map_err(|error| BindingError::argument(format!("the ids are not JSON: {error}")))?;
    value
        .as_array()
        .ok_or_else(|| BindingError::argument("the ids are not an array"))?
        .iter()
        .map(|id| {
            let text = id
                .as_str()
                .ok_or_else(|| BindingError::argument("a lock id is 64 hexadecimal digits"))?;
            Ok(EscrowId::from_bytes(bytes32(text, "a lock id")?))
        })
        .collect()
}

impl Draft {
    /// For an `ASSET_CREATE`, the id the new asset gets (64 hexadecimal digits), known before
    /// anyone signs; `None` for every other operation.
    pub fn created_asset(&self) -> Option<String> {
        self.inner
            .created_asset()
            .map(|asset| hex_encode(&asset.to_bytes()))
    }

    /// The ids of the locks a transaction opens, as a JSON array of 64-digit hexadecimal text: one
    /// per entry of a `TIME_LOCK_TRANSFER`, the transaction's own id for an `HTLC_LOCK`, `[]` for
    /// every other operation. A claim or a refund names these.
    pub fn escrow_ids(&self) -> String {
        json!(
            self.inner
                .escrow_ids()
                .iter()
                .map(|id| hex_encode(id.as_bytes()))
                .collect::<Vec<_>>()
        )
        .to_string()
    }
}

/// The words of a preview or a summary for the operations of the asset group, for the key
/// operations (a second key, a rotation, a multisig registration), for a validator's registration,
/// key update and resignation; `null` for an operation that is not one of them.
pub(super) fn asset_operation_json(operation: &Operation, hrp: Hrp) -> Value {
    let text = |bytes: &[u8; 32]| IdAddress::from_bytes(*bytes).to_text(hrp);
    let asset = |id: &[u8; 32]| hex_encode(id);
    match operation {
        Operation::ValidatorResign(kind) => json!({
            "kind": match kind {
                ResignKind::Temporary => "temporary",
                ResignKind::Permanent => "permanent",
                ResignKind::Revoke => "revoke",
            },
        }),
        Operation::AssetCreate(create) => {
            let mut body = Map::new();
            body.insert("name".into(), json!(create.name.as_str()));
            body.insert("symbol".into(), json!(create.symbol.as_str()));
            body.insert("decimals".into(), json!(create.decimals.get()));
            body.insert("supply".into(), json!(create.supply().to_string()));
            body.insert(
                "metadata".into(),
                create.metadata.as_ref().map_or(Value::Null, |metadata| {
                    metadata_json(metadata.uri.as_str(), &metadata.content_hash)
                }),
            );
            body.insert(
                "distribution".into(),
                json!(
                    create
                        .distribution()
                        .iter()
                        .map(|entry| json!({
                            "address": text(entry.recipient.as_bytes()),
                            "amount": entry.amount.to_string(),
                        }))
                        .collect::<Vec<_>>()
                ),
            );
            body.insert(
                "creatorRemainder".into(),
                json!(create.remainder().to_string()),
            );
            Value::Object(body)
        }
        Operation::AssetMetadataUpdate(update) => json!({
            "asset": asset(update.asset.as_bytes()),
            "metadata": update.metadata.as_ref().map_or(Value::Null, |metadata| {
                metadata_json(metadata.uri.as_str(), &metadata.content_hash)
            }),
        }),
        Operation::AuthorityPropose(propose) => json!({
            "asset": asset(propose.asset.as_bytes()),
            "role": propose.role.wire_value(),
            "holder": text(propose.holder.as_bytes()),
        }),
        Operation::AuthorityAccept(target)
        | Operation::AuthorityCancel(target)
        | Operation::AuthorityRenounce(target) => json!({
            "asset": asset(target.asset.as_bytes()),
            "role": target.role.wire_value(),
        }),
        Operation::AssetExit(exit) => json!({
            "asset": asset(exit.asset.as_bytes()),
            "amount": exit.amount().to_string(),
        }),
        Operation::TimeLockTransfer(transfer) => json!({
            "asset": asset(transfer.asset.as_bytes()),
            "entries": transfer.entries().iter().map(|entry| json!({
                "address": text(entry.recipient().as_bytes()),
                "amount": entry.amount().to_string(),
                "unlockSlot": entry.unlock_slot(),
            })).collect::<Vec<_>>(),
        }),
        Operation::TimeLockClaim(claim) => json!({
            "asset": asset(claim.asset.as_bytes()),
            "ids": claim.ids().iter().map(|id| hex_encode(id.as_bytes())).collect::<Vec<_>>(),
        }),
        Operation::HtlcLock(lock) => json!({
            "asset": asset(lock.asset.as_bytes()),
            "recipient": text(lock.recipient.as_bytes()),
            "amount": lock.amount().to_string(),
            "hashLock": hex_encode(&lock.hash_lock),
            "expiryHeight": lock.expiry_height,
        }),
        Operation::HtlcClaim(claim) => json!({
            "asset": asset(claim.asset.as_bytes()),
            "lockId": hex_encode(claim.escrow.as_bytes()),
            "secret": hex_encode(&claim.secret),
        }),
        Operation::HtlcRefund(refund) => json!({
            "asset": asset(refund.asset.as_bytes()),
            "lockId": hex_encode(refund.escrow.as_bytes()),
        }),
        Operation::Swap(swap) => {
            let offer = swap.offer();
            json!({
                "offer": {
                    "id": offer.id().to_hex(),
                    "maker": text(offer.maker().as_bytes()),
                    "give": {
                        "asset": asset(offer.give_asset().as_bytes()),
                        "amount": offer.give_amount().to_string(),
                    },
                    "want": {
                        "asset": asset(offer.want_asset().as_bytes()),
                        "amount": offer.want_amount().to_string(),
                    },
                    "expiryHeight": offer.expiry_height(),
                    "makerNonce": offer.maker_nonce().to_string(),
                },
                "offerSigners": swap.witness().iter().map(|entry| entry.member).collect::<Vec<_>>(),
                "carriedMakerKey": swap.carried_key().is_some(),
            })
        }
        Operation::SecondKeyRegister(second) => json!({
            "keyId": key_id_text(&second.key),
        }),
        Operation::KeyRotate(rotation) => json!({
            "target": match rotation.target {
                RotateTarget::Account => "account",
                RotateTarget::Second => "second",
            },
            "newKeyId": key_id_text(&rotation.key),
        }),
        Operation::MultisigRegister(registration) => json!({
            "threshold": registration.threshold,
            "memberCount": registration.members.len(),
            "members": registration
                .members
                .iter()
                .map(|member| hex_encode(&member.key_id().0))
                .collect::<Vec<_>>(),
        }),
        Operation::ValidatorRegister(registration) => json!({
            "name": registration.name,
            "consensusKeyId": key_id_text(&registration.consensus),
            "nodeKeyId": key_id_text(&registration.node),
        }),
        Operation::ValidatorUpdate(update) => json!({
            "slot": match update.role {
                KeyRole::Node => "node",
                _ => "consensus",
            },
            "keyId": key_id_text(&update.key),
        }),
        _ => Value::Null,
    }
}

/// The id of the key a proven key carries, as the hexadecimal text a key's own listing shows.
fn key_id_text(proven: &ProvenKey) -> String {
    hex_encode(&proven.key.key_id().0)
}

/// A block height given as a decimal string.
fn height_of(text: &str) -> Result<u64> {
    text.parse::<u64>()
        .map_err(|_| BindingError::argument("a height is a decimal string"))
}
