//! Names: the rules a new name must meet, and the authorization of a name claim.
//!
//! A name is 1 to 20 letters `a` to `z`. A name offered to a registration is also judged by the
//! lists of the milestone in force: it holds neither `iceroot` nor `heartwood` (except in the
//! genesis block), it is not one of the eleven reserved names, and it holds no root of the banned
//! list. [`NameRules`] applies those in that order with Heartwood Core's lists, so a client
//! refuses a name before it pays a fee for it. Whether another account already holds the name is
//! a rule of the chain's state, which only a node can judge.
//!
//! A name moves by a claim. The holder signs an authorization off chain ([`NameAuthorization`]):
//! it names the recipient, the holder's nonce and an expiry height. The recipient is a fresh
//! account and the claim is its first transaction (`IdBuilder::name_claim`).

use heartwood_crypto_id::managers::Params;
use heartwood_crypto_id::transactions::types::AuthorizationEntry;
use heartwood_crypto_id::validation::names::{
    NameError, NameRules as Lists, check_name, check_syntax,
};
use heartwood_primitives_id::Name;
use heartwood_primitives_id::signing::{SigningMessage, SigningScope, name_transfer_message};

use crate::address::IdAddress;
use crate::chain::IdChain;
use crate::error::{BuildProblem, Error};
use crate::key::MlDsaKey;

/// The list version of the fresh genesis (`names.listVersion` 1).
pub const FIRST_LIST_VERSION: u32 = 1;

/// The reserved names and the banned list of one list version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRules(Lists);

impl NameRules {
    /// The rules of list version `version`: the value of the milestone key `names.listVersion`
    /// in force. A version this release does not know is refused ([`Error::NameList`]).
    pub fn for_version(version: u32) -> Result<NameRules, Error> {
        Ok(NameRules(Lists::for_version(version)?))
    }

    /// The rules of the milestone `params`, as the node's configuration gives them: the value of
    /// `names.listVersion` in force at the next block's height. A milestone that does not set it
    /// is refused ([`BuildProblem::MilestoneUnset`]).
    pub fn from_params(params: &Params) -> Result<NameRules, Error> {
        let version = params
            .names_list_version
            .ok_or(BuildProblem::MilestoneUnset("names.listVersion"))?;
        NameRules::for_version(u32::from(version))
    }

    /// The rules of the fresh genesis, list version 1. A builder starts with them; a network
    /// whose milestone sets another version needs [`NameRules::from_params`] or
    /// [`NameRules::for_version`] and `IdBuilder::with_name_rules`.
    pub fn first() -> Result<NameRules, Error> {
        NameRules::for_version(FIRST_LIST_VERSION)
    }

    /// The list version.
    pub fn version(&self) -> u32 {
        self.0.version()
    }

    /// Whether `name` may be registered after the genesis block: its syntax, then the substring
    /// rule, the reserved names and the banned list. The first failure is the error ([`Error::Name`];
    /// its code is `bad_name`, `name_forbidden_substring`, `name_reserved` or `name_banned`).
    pub fn check(&self, name: &str) -> Result<(), Error> {
        Ok(check_name(name, &self.0, false)?)
    }

    /// The same inside the genesis block, where the substring rule is lifted.
    pub fn check_in_genesis(&self, name: &str) -> Result<(), Error> {
        Ok(check_name(name, &self.0, true)?)
    }
}

/// The holder's authorization of a name claim.
///
/// The authorization is bound to the name, the holder, the claimant, the holder's nonce and an
/// expiry height, on one chain. Its message ([`NameAuthorization::message`]) is signed by the
/// members of the holder's authentication record, each on its own device if need be: the account
/// key (member 0), the account key and the second key (members 0 and 1), or at least the
/// threshold of a multisig account's members. Any transaction of the holder moves its nonce on
/// and voids the authorization ([`NameAuthorization::check_current`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameAuthorization {
    name: Name,
    holder: IdAddress,
    claimant: IdAddress,
    holder_nonce: u64,
    expiry: u32,
    scope: SigningScope,
    entries: Vec<AuthorizationEntry>,
}

impl NameAuthorization {
    /// An authorization of `claimant` to claim `name` from `holder`, valid while the holder's
    /// nonce is `holder_nonce` and the height is below `expiry`, with no signature yet. The chain
    /// must have a genesis hash. A name only needs its syntax here: the lists were applied when
    /// it was registered.
    pub fn new(
        chain: &IdChain,
        name: &str,
        holder: IdAddress,
        claimant: IdAddress,
        holder_nonce: u64,
        expiry: u32,
    ) -> Result<NameAuthorization, Error> {
        check_syntax(name.as_bytes())?;
        if holder == claimant {
            return Err(BuildProblem::SelfClaim.into());
        }
        Ok(NameAuthorization {
            name: Name::new(name).map_err(|_| NameError::BadName)?,
            holder,
            claimant,
            holder_nonce,
            expiry,
            scope: chain.signing_scope()?,
            entries: Vec::new(),
        })
    }

    /// The message each signing member signs: the name-transfer tag, the chain id, the genesis
    /// hash and the digest of the name, the holder, the claimant, the holder's nonce and the
    /// expiry.
    pub fn message(&self) -> Vec<u8> {
        self.signing_message().as_bytes().to_vec()
    }

    fn signing_message(&self) -> SigningMessage {
        name_transfer_message(
            &self.name,
            &self.holder.to_wire(),
            &self.claimant.to_wire(),
            self.holder_nonce,
            self.expiry,
            &self.scope.chain,
            self.scope.context,
        )
    }

    /// The entry of `member` made with `key`: the signature of [`NameAuthorization::message`].
    pub fn entry(&self, member: u8, key: &MlDsaKey) -> Result<AuthorizationEntry, Error> {
        Ok(AuthorizationEntry {
            member,
            signature: key.sign(&self.signing_message())?,
        })
    }

    /// The authorization with `entries`, collected from the members in any order. They are put in
    /// increasing member order; at least one is needed and no member may sign twice. The members'
    /// range and the most entries are the rules' to judge, when the claim is built.
    pub fn with_entries(
        mut self,
        entries: &[AuthorizationEntry],
    ) -> Result<NameAuthorization, Error> {
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|entry| entry.member);
        if sorted.is_empty() {
            return Err(BuildProblem::NoAuthorization.into());
        }
        if sorted
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a.member == b.member))
        {
            return Err(BuildProblem::AuthorizationMembers.into());
        }
        self.entries = sorted;
        Ok(self)
    }

    /// The authorization signed by `keys`, given as (member, key).
    pub fn sign(self, keys: &[(u8, &MlDsaKey)]) -> Result<NameAuthorization, Error> {
        let entries = keys
            .iter()
            .map(|(member, key)| self.entry(*member, key))
            .collect::<Result<Vec<_>, _>>()?;
        self.with_entries(&entries)
    }

    /// Whether the authorization still holds: the holder's nonce is the one it is bound to, and
    /// `next_height` (the height of the next block) is below the expiry. The holder's nonce and
    /// the height come from the node.
    pub fn check_current(&self, holder_nonce_now: u64, next_height: u64) -> Result<(), Error> {
        if holder_nonce_now != self.holder_nonce {
            return Err(BuildProblem::StaleAuthorization {
                signed_for: self.holder_nonce,
                current: holder_nonce_now,
            }
            .into());
        }
        if next_height >= u64::from(self.expiry) {
            return Err(BuildProblem::AuthorizationExpired {
                expiry: self.expiry,
                height: next_height,
            }
            .into());
        }
        Ok(())
    }

    /// The name.
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// The account that holds the name.
    pub fn holder(&self) -> IdAddress {
        self.holder
    }

    /// The account that may claim it.
    pub fn claimant(&self) -> IdAddress {
        self.claimant
    }

    /// The holder's nonce the authorization is bound to.
    pub fn holder_nonce(&self) -> u64 {
        self.holder_nonce
    }

    /// The height from which the authorization is void.
    pub fn expiry(&self) -> u32 {
        self.expiry
    }

    /// The entries, by increasing member.
    pub fn entries(&self) -> &[AuthorizationEntry] {
        &self.entries
    }

    /// The scope the entries are bound to.
    pub(crate) fn scope(&self) -> &SigningScope {
        &self.scope
    }
}
