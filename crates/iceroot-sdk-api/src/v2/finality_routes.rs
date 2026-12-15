//! The requests of the `/finality/*` routes and the readers of their answers.
//!
//! Every answer of these routes is stamped with the block it was read at. The stamp is held to
//! the pinned chain like the stamp of any other answer: a block of height 1 must be the pinned
//! genesis block. The readers hold an answer to what was asked and to the specification's
//! figures: `window_lag` is the tip's height less `finalized_height`, and a finalized height is
//! never above the tip. A relay that cannot say (`unavailable`) is an error the host may repeat;
//! the indexer does not serve these routes (`not_supported`, `served_by` `relay`).

use serde_json::{Value, json};

use super::error::Error;
use super::finality::{
    FinalityConfiguration, FinalityElection, FinalityStall, FinalityStatus, FinalityValidator,
};
use super::records::ValidatorId;
use super::routes::{Api, Call, Paging, check_page, check_stamp, read};
use super::types::{Block, FINALIZED, FINALIZED_HEIGHT, Status, Transaction, TransactionMetadata};

impl FinalityElection {
    /// The page that follows this one (asked for as `asked`), or `None` when the ranking ends, the
    /// round was not checked or the network does not enforce finality.
    pub fn next_paging(&self, asked: Paging) -> Option<Paging> {
        let next = self.detail.as_ref()?.ranking.as_ref()?.next_offset?;
        Paging::new(u32::try_from(next).ok()?, asked.limit()).ok()
    }
}

fn disagree(detail: &str) -> Error {
    Error::bad(200, detail)
}

impl Api {
    /// `/finality/status`: the figures of the node's finality tally at the tip, in the shadow mode
    /// and in the enforced mode. Served by the relay.
    pub fn finality_status(&self) -> Call<FinalityStatus> {
        let body = Value::Object(self.common());
        Call::new(
            "/finality/status",
            &body,
            self.context(),
            |response, context| {
                let status: FinalityStatus = read(response)?;
                check_stamp(context, &status.block_identifier)?;
                let tip = status.block_identifier.index;
                if status.finalized_height > tip
                    || status.window_lag != tip - status.finalized_height
                {
                    return Err(disagree(
                        "the finalized height and the window lag do not agree with the tip",
                    ));
                }
                Ok(status)
            },
        )
    }

    /// `/finality/stall`: the stall rule's level at the tip. On a network that does not enforce
    /// finality the answer says so ([`StallState::NotEnforced`](super::StallState)) and is not an
    /// error. Served by the relay.
    pub fn finality_stall(&self) -> Call<FinalityStall> {
        let body = Value::Object(self.common());
        Call::new(
            "/finality/stall",
            &body,
            self.context(),
            |response, context| {
                let stall: FinalityStall = read(response)?;
                check_stamp(context, &stall.block_identifier)?;
                Ok(stall)
            },
        )
    }

    /// `/finality/validator`: whether a validator holds a seat, its ranks, its jail and its
    /// pending change. Served by the relay; an unknown validator is `validator_not_found`.
    pub fn finality_validator(&self, id: &ValidatorId) -> Result<Call<FinalityValidator>, Error> {
        let mut body = self.common();
        body.insert(
            "validator_identifier".to_owned(),
            self.validator_identifier(id)?,
        );
        let context = self.validator_context(id)?;
        Ok(Call::new(
            "/finality/validator",
            &Value::Object(body),
            context,
            |response, context| {
                let answer: FinalityValidator = read(response)?;
                check_stamp(context, &answer.block_identifier)?;
                Ok(answer)
            },
        ))
    }

    /// `/finality/election`: the election check of the tip's round, a page of its ranking at a
    /// time. The relay holds one round: a reader of several pages compares the stamps and starts
    /// again when the round changed. Served by the relay.
    pub fn finality_election(&self, paging: Paging) -> Call<FinalityElection> {
        let mut body = self.common();
        body.insert("offset".to_owned(), json!(paging.offset()));
        body.insert("limit".to_owned(), json!(paging.limit()));
        let context = super::routes::Context {
            paging: Some(paging),
            ..self.context()
        };
        Call::new(
            "/finality/election",
            &Value::Object(body),
            context,
            |response, context| {
                let answer: FinalityElection = read(response)?;
                check_stamp(context, &answer.block_identifier)?;
                if let Some(ranking) = answer.detail.as_ref().and_then(|d| d.ranking.as_ref()) {
                    let asked = context.paging.unwrap_or_else(Paging::first);
                    check_page(
                        asked,
                        ranking.entries.len(),
                        ranking.total_count,
                        ranking.next_offset,
                    )?;
                }
                Ok(answer)
            },
        )
    }

    /// `/finality/configuration`: whether the network's milestone values enforce finality and the
    /// values in force. Served by the relay. This is where the finality capability is read.
    pub fn finality_configuration(&self) -> Call<FinalityConfiguration> {
        let body = Value::Object(self.common());
        Call::new(
            "/finality/configuration",
            &body,
            self.context(),
            |response, context| {
                let answer: FinalityConfiguration = read(response)?;
                check_stamp(context, &answer.block_identifier)?;
                Ok(answer)
            },
        )
    }
}

/// The finality members of a status answer are what the specification says: `finalized_height`
/// is a number from 1 to the tip, or it is not there.
pub(super) fn status_ok(status: &Status) -> Result<(), Error> {
    let Some(member) = status.metadata.other.get(FINALIZED_HEIGHT) else {
        return Ok(());
    };
    match member.as_u64() {
        Some(height) if (1..=status.current_block_identifier.index).contains(&height) => Ok(()),
        _ => Err(disagree(
            "the finalized height is not a height from 1 to the tip",
        )),
    }
}

/// The finality members of a block answer: `finalized` is a boolean or it is not there, and every
/// transaction of an account in the block says what the block says (the member is "whether the
/// block is at or below the finalized height", the same for all of them), or says nothing when
/// the block says nothing. Sealed rows obey the same rule. Never fill in a missing
/// transaction flag from its block.
pub(super) fn block_ok(block: &Block) -> Result<(), Error> {
    let member = block.metadata.other.get(FINALIZED);
    if member.is_some_and(|value| !value.is_boolean()) {
        return Err(disagree("the finalized member of a block is a boolean"));
    }
    let block_says = block.finalized();
    for transaction in &block.transactions {
        if let TransactionMetadata::Transaction(details) = &transaction.metadata
            && details.finalized != block_says
        {
            return Err(disagree(
                "a transaction and its block do not agree on being finalized",
            ));
        }
    }
    Ok(())
}

/// A transaction of the pool has no finality member: it is not in a block.
pub(super) fn pool_transaction_ok(transaction: &Transaction) -> Result<(), Error> {
    if matches!(&transaction.metadata, TransactionMetadata::Transaction(details) if details.is_sealed())
    {
        return Err(disagree("a transaction of the pool cannot be sealed"));
    }
    if transaction.finalized().is_some() {
        return Err(disagree("a transaction of the pool is not finalized"));
    }
    Ok(())
}
