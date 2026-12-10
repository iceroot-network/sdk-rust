//! The bodies of the asset group and of the validator resignation, as the node's view form shows
//! them (`api.md` section 6): what a wallet reads to show a transaction in a history.
//!
//! [`TransactionDetails::body`] stays the node's own JSON, whatever the type is.
//! [`TransactionDetails::typed_body`] reads it into one of these types for the types listed here;
//! for any other type it answers `None`. A body that does not have the shape its type names is an
//! error, never a guess. Members a later release adds are ignored.

use serde::{Deserialize, Serialize};

use super::error::Error;
use super::scalar::{Hash32, dec};
use super::types::{TransactionDetails, WitnessEntry};

/// The pointer to an asset's hosted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataView {
    /// Where the document is hosted.
    pub uri: String,
    /// The SHA-256 of the document.
    pub content_hash: Hash32,
}

/// One entry of the distribution list of an `ASSET_CREATE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributionView {
    /// The recipient's address.
    pub recipient: String,
    /// The amount in the new asset's base units.
    #[serde(with = "dec")]
    pub amount: u128,
}

/// `ASSET_CREATE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetCreateBody {
    /// The name.
    pub name: String,
    /// The symbol.
    pub symbol: String,
    /// The decimals.
    pub decimals: u8,
    /// The whole supply in base units.
    #[serde(with = "dec")]
    pub supply: u128,
    /// The hosted document, if any.
    pub metadata: Option<MetadataView>,
    /// The distribution list, in the byte order of the recipients.
    pub distribution: Vec<DistributionView>,
}

/// `ASSET_METADATA_UPDATE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetMetadataUpdateBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The new pointer, or `None` where it was removed.
    pub metadata: Option<MetadataView>,
}

/// `AUTHORITY_PROPOSE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityProposeBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The role: 0, the asset authority.
    pub role: u8,
    /// The proposed holder's address.
    pub holder: String,
}

/// `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL` and `AUTHORITY_RENOUNCE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The role: 0, the asset authority.
    pub role: u8,
}

/// `ASSET_EXIT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetExitBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
}

/// One entry of a `TIME_LOCK_TRANSFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeLockEntryView {
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
    /// The recipient's address.
    pub recipient: String,
    /// The slot from which the entry can be claimed.
    pub unlock_slot: u64,
}

/// `TIME_LOCK_TRANSFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeLockTransferBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The entries, in body order. The id of each entry's lock is worked out from this
    /// transaction's id and the entry's index (`iceroot-sdk-id`, `EscrowId::time_lock`).
    pub entries: Vec<TimeLockEntryView>,
}

/// `TIME_LOCK_CLAIM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeLockClaimBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The lock ids claimed.
    pub lock_ids: Vec<Hash32>,
}

/// `HTLC_LOCK`. The lock's id is the id of the transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcLockBody {
    /// The asset.
    pub asset_id: Hash32,
    /// Who may claim it with the secret.
    pub recipient: String,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
    /// The SHA-256 of the secret.
    pub hash_lock: Hash32,
    /// The height from which the sender may refund it.
    pub expiry_height: u64,
}

/// `HTLC_CLAIM`. The secret is public from this transaction on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcClaimBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The lock.
    pub lock_id: Hash32,
    /// The secret.
    pub secret: Hash32,
}

/// `HTLC_REFUND`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcRefundBody {
    /// The asset.
    pub asset_id: Hash32,
    /// The lock.
    pub lock_id: Hash32,
}

/// `SWAP`: the maker's signed offer, which the transaction's sender takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapBody {
    /// The offer's version.
    pub offer_version: u32,
    /// The maker's address.
    pub maker: String,
    /// What the maker gives.
    pub give_asset: Hash32,
    /// The amount given, in base units.
    #[serde(with = "dec")]
    pub give_amount: u128,
    /// What the maker wants.
    pub want_asset: Hash32,
    /// The amount wanted, in base units.
    #[serde(with = "dec")]
    pub want_amount: u128,
    /// The height until which the offer holds.
    pub expiry_height: u64,
    /// The maker's nonce the offer holds for.
    #[serde(with = "dec")]
    pub maker_nonce: u64,
    /// The maker's witness entries, as `witness` has them.
    pub offer_witness: Vec<WitnessEntry>,
    /// The offer's id, in the view form only.
    #[serde(default)]
    pub offer_id: Option<Hash32>,
}

/// The kind of a `VALIDATOR_RESIGN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResignKindView {
    /// A temporary resignation.
    Temporary,
    /// A permanent one.
    Permanent,
    /// The revocation of a temporary one.
    Revoke,
}

/// `VALIDATOR_RESIGN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorResignBody {
    /// Which of the three it is.
    pub kind: ResignKindView,
}

/// The body of a transaction of the asset group or of a validator resignation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedBody {
    /// `ASSET_CREATE`.
    AssetCreate(AssetCreateBody),
    /// `ASSET_METADATA_UPDATE`.
    AssetMetadataUpdate(AssetMetadataUpdateBody),
    /// `AUTHORITY_PROPOSE`.
    AuthorityPropose(AuthorityProposeBody),
    /// `AUTHORITY_ACCEPT`.
    AuthorityAccept(AuthorityBody),
    /// `AUTHORITY_CANCEL`.
    AuthorityCancel(AuthorityBody),
    /// `AUTHORITY_RENOUNCE`.
    AuthorityRenounce(AuthorityBody),
    /// `ASSET_EXIT`.
    AssetExit(AssetExitBody),
    /// `TIME_LOCK_TRANSFER`.
    TimeLockTransfer(TimeLockTransferBody),
    /// `TIME_LOCK_CLAIM`.
    TimeLockClaim(TimeLockClaimBody),
    /// `HTLC_LOCK`.
    HtlcLock(HtlcLockBody),
    /// `HTLC_CLAIM`.
    HtlcClaim(HtlcClaimBody),
    /// `HTLC_REFUND`.
    HtlcRefund(HtlcRefundBody),
    /// `SWAP`.
    Swap(Box<SwapBody>),
    /// `VALIDATOR_RESIGN`.
    ValidatorResign(ValidatorResignBody),
}

impl TransactionDetails {
    /// The body read into its type, for the types of the asset group and `VALIDATOR_RESIGN`;
    /// `None` for any other type (read [`TransactionDetails::body`] as before). A body that does
    /// not have the shape of its type is `BadResponse`.
    pub fn typed_body(&self) -> Result<Option<TypedBody>, Error> {
        fn read<T: serde::de::DeserializeOwned>(body: &serde_json::Value) -> Result<T, Error> {
            serde_json::from_value(body.clone())
                .map_err(|_| Error::bad(200, "a transaction's body does not have its type's shape"))
        }
        let body = &self.body;
        Ok(Some(match self.type_name.as_str() {
            "ASSET_CREATE" => TypedBody::AssetCreate(read(body)?),
            "ASSET_METADATA_UPDATE" => TypedBody::AssetMetadataUpdate(read(body)?),
            "AUTHORITY_PROPOSE" => TypedBody::AuthorityPropose(read(body)?),
            "AUTHORITY_ACCEPT" => TypedBody::AuthorityAccept(read(body)?),
            "AUTHORITY_CANCEL" => TypedBody::AuthorityCancel(read(body)?),
            "AUTHORITY_RENOUNCE" => TypedBody::AuthorityRenounce(read(body)?),
            "ASSET_EXIT" => TypedBody::AssetExit(read(body)?),
            "TIME_LOCK_TRANSFER" => TypedBody::TimeLockTransfer(read(body)?),
            "TIME_LOCK_CLAIM" => TypedBody::TimeLockClaim(read(body)?),
            "HTLC_LOCK" => TypedBody::HtlcLock(read(body)?),
            "HTLC_CLAIM" => TypedBody::HtlcClaim(read(body)?),
            "HTLC_REFUND" => TypedBody::HtlcRefund(read(body)?),
            "SWAP" => TypedBody::Swap(Box::new(read(body)?)),
            "VALIDATOR_RESIGN" => TypedBody::ValidatorResign(read(body)?),
            _ => return Ok(None),
        }))
    }
}
