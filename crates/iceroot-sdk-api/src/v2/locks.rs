//! Locks and exits: the routes that show what a time lock or a hash lock holds, what an account
//! has locked, and what left the chain through `ASSET_EXIT` (`api.md` sections 4.12, 4.19 and
//! 4.29). A wallet reads them to show locked balances and to find the ids a claim or a refund
//! names.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::error::Error;
use super::records::Asked;
use super::routes::{Api, Call, Context, Paging, check_page, check_stamp, read};
use super::scalar::{Hash32, dec};
use super::types::{BlockIdentifier, Currency, TransactionIdentifier};

/// The kind of a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockKind {
    /// A `TIME_LOCK_TRANSFER` entry.
    #[serde(rename = "time-lock")]
    TimeLock,
    /// An `HTLC_LOCK`.
    #[serde(rename = "htlc")]
    Htlc,
}

/// Which side of a lock an account is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockRole {
    /// The account opened the lock.
    Sender,
    /// The lock is payable to the account.
    Recipient,
}

/// Where a lock stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockState {
    /// Not yet claimed or refunded.
    Open,
    /// Claimed.
    Claimed,
    /// Refunded to its sender.
    Refunded,
}

/// A transaction and the height of its block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtHeight {
    /// The transaction.
    pub transaction_identifier: TransactionIdentifier,
    /// The height of its block.
    pub height: u64,
}

/// A lock, as `/lock` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lock {
    /// The escrow id.
    pub lock_id: Hash32,
    /// `time-lock` or `htlc`.
    pub kind: LockKind,
    /// The asset's currency.
    pub currency: Currency,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
    /// The sender's address.
    pub sender: String,
    /// The recipient's address.
    pub recipient: String,
    /// `open`, `claimed` or `refunded`.
    pub state: LockState,
    /// The transaction that opened it.
    pub created: AtHeight,
    /// The claim or refund, `None` while open.
    #[serde(default)]
    pub closed: Option<AtHeight>,
    /// The secret a claim of an `htlc` revealed, in hexadecimal.
    #[serde(default)]
    pub secret: Option<Hash32>,
    /// Time lock only: the slot from which the lock can be claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_slot: Option<u64>,
    /// Time lock only: the seconds after the network epoch that slot starts at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_time: Option<u64>,
    /// Hash lock only: the hash of the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_lock: Option<Hash32>,
    /// Hash lock only: the height from which the sender may refund.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_height: Option<u64>,
    /// Hash lock only: whether the finalized height has reached the expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_final: Option<bool>,
    /// Hash lock only: the recipient's safe deadline, equal to `expiry_height`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_claim_until_height: Option<u64>,
}

/// `/lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockAnswer {
    /// The block it was read at.
    pub block_identifier: BlockIdentifier,
    /// Its time.
    pub timestamp: u64,
    /// The lock.
    pub lock: Lock,
}

/// One entry of `/account/locks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLock {
    /// The escrow id.
    pub lock_id: Hash32,
    /// `time-lock` or `htlc`.
    pub kind: LockKind,
    /// The side the account is on.
    pub role: LockRole,
    /// The asset's currency.
    pub currency: Currency,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
    /// The sender's address.
    pub sender: String,
    /// The recipient's address.
    pub recipient: String,
    /// Whether the account may claim it in the block after the tip (a hash lock's claim also
    /// needs the secret).
    pub claimable_now: bool,
}

/// `/account/locks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLocks {
    /// The block it was read at.
    pub block_identifier: BlockIdentifier,
    /// Its time.
    pub timestamp: u64,
    /// A page of open locks, in the order they were opened.
    pub locks: Vec<AccountLock>,
    /// The number of locks, exact.
    pub total_count: u64,
    /// Where the next page starts, present only when entries remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

/// The memo of an exit: the opaque bytes of the transaction, as text and as hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitMemo {
    /// The text (the envelope requires UTF-8).
    pub text: String,
    /// The bytes in hexadecimal.
    pub hex: String,
}

impl ExitMemo {
    /// Whether the text and the hexadecimal name the same bytes, written as the node writes them.
    fn agrees(&self) -> bool {
        self.text.len().checked_mul(2) == Some(self.hex.len())
            && (self.text.bytes().zip(self.hex.as_bytes().chunks(2)))
                .all(|(byte, digits)| format!("{byte:02x}").as_bytes() == digits)
    }
}

/// One exit of an asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetExit {
    /// The exiting transaction.
    pub transaction_identifier: TransactionIdentifier,
    /// The height of its block.
    pub height: u64,
    /// The sender's address.
    pub sender: String,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
    /// The memo, which names the destination and which the chain never checks.
    pub memo: ExitMemo,
}

/// `/asset/exits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetExits {
    /// The block it was read at.
    pub block_identifier: BlockIdentifier,
    /// Its time.
    pub timestamp: u64,
    /// The asset.
    pub asset_id: Hash32,
    /// The units that left, a decimal string.
    #[serde(with = "dec")]
    pub migrated_out: u128,
    /// A page of exits, oldest first.
    pub exits: Vec<AssetExit>,
    /// The number of exits, exact.
    pub total_count: u64,
    /// Where the next page starts, present only when entries remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    /// `the chain does not check the memo or the destination` (for ROOT: `ROOT never exits
    /// (root_cannot_exit)`).
    pub note: String,
}

/// The open locks of an account in `/account/details`: the first 100 of each role and how many
/// there are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLockSummary {
    /// Locks payable to the account.
    pub as_recipient: Vec<RecipientLock>,
    /// Locks the account opened.
    pub as_sender: Vec<SenderLock>,
    /// How many there are as recipient.
    pub recipient_count: u64,
    /// How many there are as sender.
    pub sender_count: u64,
}

/// A lock payable to the account, in `/account/details`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientLock {
    /// The escrow id.
    pub lock_id: Hash32,
    /// The asset's currency.
    pub currency: Currency,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
    /// Whether the account may claim it in the block after the tip.
    pub claimable_now: bool,
}

/// A lock the account opened, in `/account/details`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderLock {
    /// The escrow id.
    pub lock_id: Hash32,
    /// The asset's currency.
    pub currency: Currency,
    /// The amount in base units.
    #[serde(with = "dec")]
    pub amount: u128,
}

fn disagree(text: &'static str) -> Error {
    Error::bad(200, text)
}

fn lock_ok(lock: &Lock) -> Result<(), Error> {
    let time = lock.kind == LockKind::TimeLock;
    let consistent = lock.amount > 0
        && (lock.state == LockState::Open) == lock.closed.is_none()
        && (lock.secret.is_none() || (!time && lock.state == LockState::Claimed))
        && if time {
            lock.unlock_slot.is_some() && lock.hash_lock.is_none() && lock.expiry_height.is_none()
        } else {
            lock.hash_lock.is_some() && lock.expiry_height.is_some() && lock.unlock_slot.is_none()
        };
    if consistent {
        Ok(())
    } else {
        Err(disagree(
            "a lock's fields do not agree with its kind and state",
        ))
    }
}

impl Api {
    /// `/lock`: one lock by its escrow id (a time-lock entry's id, or the id of the transaction
    /// that opened a hash lock; `iceroot-sdk-id` works both out before the transaction is
    /// sent). Served where a lock feature is in force; elsewhere the node answers
    /// `route_not_found`, and an id that never existed `lock_not_found`.
    pub fn lock(&self, lock_id: Hash32) -> Call<LockAnswer> {
        let mut body = self.common();
        body.insert("lock_id".to_owned(), json!(lock_id));
        let context = Context {
            asked: Asked {
                lock: Some(lock_id),
                ..Asked::default()
            },
            ..self.context()
        };
        Call::new(
            "/lock",
            &Value::Object(body),
            context,
            |response, context| {
                let answer: LockAnswer = read(response)?;
                check_stamp(context, &answer.block_identifier)?;
                lock_ok(&answer.lock)?;
                if Some(answer.lock.lock_id) == context.asked.lock {
                    Ok(answer)
                } else {
                    Err(disagree("the lock is not the one asked for"))
                }
            },
        )
    }

    /// `/account/locks`: the open locks of an account, a page at a time, in the order they were
    /// opened. `role` keeps one side (absent means both: a lock the account holds in both roles
    /// appears once for each) and `kind` one kind.
    pub fn account_locks(
        &self,
        address: &str,
        role: Option<LockRole>,
        kind: Option<LockKind>,
        paging: Paging,
    ) -> Result<Call<AccountLocks>, Error> {
        let address = self.address(address)?;
        let mut body = self.common();
        body.insert(
            "account_identifier".to_owned(),
            json!({ "address": address }),
        );
        if let Some(role) = role {
            body.insert("role".to_owned(), json!(role));
        }
        if let Some(kind) = kind {
            body.insert("kind".to_owned(), json!(kind));
        }
        body.insert("offset".to_owned(), json!(paging.offset()));
        body.insert("limit".to_owned(), json!(paging.limit()));
        let context = Context {
            address,
            paging: Some(paging),
            asked: Asked {
                lock_role: role,
                lock_kind: kind,
                ..Asked::default()
            },
            ..self.context()
        };
        Ok(Call::new(
            "/account/locks",
            &Value::Object(body),
            context,
            |response, context| {
                let answer: AccountLocks = read(response)?;
                check_stamp(context, &answer.block_identifier)?;
                let asked = context.paging.unwrap_or_else(Paging::first);
                check_page(
                    asked,
                    answer.locks.len(),
                    answer.total_count,
                    answer.next_offset,
                )?;
                let held = answer.locks.iter().all(|lock| {
                    let mine = match lock.role {
                        LockRole::Sender => lock.sender.eq_ignore_ascii_case(&context.address),
                        LockRole::Recipient => {
                            lock.recipient.eq_ignore_ascii_case(&context.address)
                        }
                    };
                    mine && lock.amount > 0
                        && context.asked.lock_role.is_none_or(|role| role == lock.role)
                        && context.asked.lock_kind.is_none_or(|kind| kind == lock.kind)
                });
                if held {
                    Ok(answer)
                } else {
                    Err(disagree("a lock is not one the account holds as asked"))
                }
            },
        ))
    }

    /// `/asset/exits`: what left the chain through `ASSET_EXIT`, oldest first, a page at a time.
    /// Served where the asset layer is in force. For ROOT the answer is empty.
    pub fn asset_exits(&self, asset_id: Hash32, paging: Paging) -> Call<AssetExits> {
        let mut body = self.common();
        body.insert("asset_id".to_owned(), json!(asset_id));
        body.insert("offset".to_owned(), json!(paging.offset()));
        body.insert("limit".to_owned(), json!(paging.limit()));
        let context = Context {
            paging: Some(paging),
            asked: Asked {
                asset: Some(asset_id),
                ..Asked::default()
            },
            ..self.context()
        };
        Call::new(
            "/asset/exits",
            &Value::Object(body),
            context,
            |response, context| {
                let answer: AssetExits = read(response)?;
                check_stamp(context, &answer.block_identifier)?;
                let asked = context.paging.unwrap_or_else(Paging::first);
                check_page(
                    asked,
                    answer.exits.len(),
                    answer.total_count,
                    answer.next_offset,
                )?;
                let listed: u128 = answer
                    .exits
                    .iter()
                    .try_fold(0u128, |sum, exit| sum.checked_add(exit.amount))
                    .unwrap_or(u128::MAX);
                // The text is what a person reads as the destination: it must be the recorded bytes.
                if !answer.exits.iter().all(|exit| exit.memo.agrees()) {
                    return Err(disagree("the text of a memo is not its bytes"));
                }
                let one_page = u64::try_from(answer.exits.len()).ok() == Some(answer.total_count);
                // A page that holds every exit adds up to the counter.
                let adds_up = !one_page || listed == answer.migrated_out;
                if Some(answer.asset_id) == context.asked.asset && adds_up {
                    Ok(answer)
                } else {
                    Err(disagree("the exits are not those of the asset asked for"))
                }
            },
        )
    }
}
