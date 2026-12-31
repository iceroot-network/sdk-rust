//! The errors of this crate.

use heartwood_crypto::errors::ConfigError;
use heartwood_crypto::transactions::builders::BuildError;
use heartwood_crypto::transactions::codec::DecodeError;
use heartwood_crypto::transactions::types::BodyError;
use heartwood_crypto::transactions::verifier::VerifyError;
use heartwood_crypto::validation::names::{NameError, RulesError};
use heartwood_primitives::errors::{AddressError, AmountError, AssetError};

/// Why a path was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PathProblem {
    /// The path does not start with `m` and a step.
    #[error("the path does not start with m/ and at least one step")]
    Shape,
    /// A step is not a number below 2^31 followed by `'` or `h`.
    #[error("a step is not a number below 2^31 followed by ' or h")]
    Step,
    /// A step is not hardened. Only hardened steps exist.
    #[error("a step is not hardened")]
    NotHardened,
}

/// Why a network is not the one a profile is bound to, or cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChainProblem {
    /// The profile has no address prefix.
    #[error("the profile has no address prefix")]
    NoPrefix,
    /// Another address prefix.
    #[error("the address prefix is {actual}, not {expected}")]
    Prefix {
        /// The profile's prefix.
        expected: &'static str,
        /// The network's.
        actual: &'static str,
    },
    /// Another coin type.
    #[error("the coin type is {actual}, not {expected}")]
    CoinType {
        /// The profile's coin type.
        expected: u32,
        /// The network's.
        actual: u32,
    },
    /// Another chain id.
    #[error("the chain id is {actual}, not {expected}")]
    ChainId {
        /// The pinned (or loaded) chain id.
        expected: u64,
        /// The one found.
        actual: u64,
    },
    /// Another genesis hash.
    #[error("the genesis hash is {actual}, not {expected}")]
    GenesisHash {
        /// The pinned (or loaded) genesis hash, in hex.
        expected: String,
        /// The one found, in hex.
        actual: String,
    },
    /// The network has no genesis hash yet, so nothing can be bound to it.
    #[error("the network has no genesis hash yet")]
    NoGenesis,
    /// A relay serves a network of another name than the loaded one.
    #[error("the network's name is not the loaded network's")]
    NetworkName,
    /// A relay states another network epoch than the loaded network.
    #[error("the network's epoch is not the loaded network's")]
    Epoch,
    /// The network's name cannot be part of a ceremony id (1 to 255 ASCII bytes).
    #[error("the network's name cannot be part of a ceremony id")]
    CeremonyName,
}

impl ChainProblem {
    /// A stable string for the problem: `no-prefix`, `prefix`, `coin-type`,
    /// `chain-id`, `genesis-hash`, `no-genesis`, `network-name`, `epoch` or `ceremony-name`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ChainProblem::NoPrefix => "no-prefix",
            ChainProblem::Prefix { .. } => "prefix",
            ChainProblem::CoinType { .. } => "coin-type",
            ChainProblem::ChainId { .. } => "chain-id",
            ChainProblem::GenesisHash { .. } => "genesis-hash",
            ChainProblem::NoGenesis => "no-genesis",
            ChainProblem::NetworkName => "network-name",
            ChainProblem::Epoch => "epoch",
            ChainProblem::CeremonyName => "ceremony-name",
        }
    }
}

/// Why a fee could not be worked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FeeProblem {
    /// The base rate is 0; the specification requires an integer above 0.
    #[error("the base rate of the fee is 0")]
    MinFeeZero,
    /// A value the milestone should set is not set.
    #[error("the milestone does not set {0}")]
    Unset(&'static str),
    /// The operation has no surcharge to set (a ROOT burn, a resignation, the genesis issuance).
    #[error("the operation has no surcharge")]
    NoSurcharge,
    /// A surcharge is above 2^40 bytes, the most the configuration allows.
    #[error("a surcharge is above 2^40 bytes")]
    AddonRange,
    /// The floor does not fit 128 bits.
    #[error("the fee floor does not fit 128 bits")]
    Overflow,
    /// The fee asked for is below the floor.
    #[error("the fee {fee} is below the floor {floor}")]
    BelowFloor {
        /// The floor, in base units.
        floor: u128,
        /// The fee asked for, in base units.
        fee: u128,
    },
}

/// Why a transaction could not be put together, apart from Heartwood Core's own refusals.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildProblem {
    /// A transaction of an account has a nonce from 1; 0 belongs to the genesis issuance.
    #[error("a nonce starts at 1")]
    NonceZero,
    /// The account's highest nonce is the largest there is, so it has no next nonce.
    #[error("the account's nonces are used up")]
    NonceExhausted,
    /// The signing members must be one or more, each below the most a milestone allows, no
    /// member twice, and member 0 at the account's first transaction.
    #[error(
        "the signing members are none, too many, out of range, repeated or lack member 0 at nonce 1"
    )]
    Signers,
    /// The witness entries are not those of the members the builder planned the fee for.
    #[error("the witness is for members {given:?}, the fee was worked out for {planned:?}")]
    WitnessMembers {
        /// The members the builder planned for.
        planned: Vec<u8>,
        /// The members of the entries given.
        given: Vec<u8>,
    },
    /// The genesis block admits only a multisig registration, a name registration and a
    /// validator registration.
    #[error("{operation} is not admitted in the genesis block")]
    NotInGenesis {
        /// The operation's type name.
        operation: &'static str,
    },
    /// Every transaction of the genesis block pays no fee.
    #[error("a transaction of the genesis block pays no fee")]
    GenesisFee,
    /// A name claim is the first transaction of the claimant: its nonce is 1.
    #[error("a name claim is the claimant's first transaction (nonce 1)")]
    ClaimNotFirst,
    /// The authorization names another claimant than the account that sends the claim.
    #[error("the authorization is for another claimant")]
    ClaimantMismatch,
    /// The authorization was made for another chain.
    #[error("the authorization was made for another chain")]
    ForeignAuthorization,
    /// The holder and the claimant are the same account; a claim moves a name to a fresh one.
    #[error("the holder and the claimant are the same account")]
    SelfClaim,
    /// The milestone does not set a value the builder reads.
    #[error("the milestone does not set {0}")]
    MilestoneUnset(&'static str),
    /// The authorization holds no signature.
    #[error("the authorization holds no signature")]
    NoAuthorization,
    /// A member signs the authorization twice, or a member is out of range.
    #[error("the authorization names a member twice or one out of range")]
    AuthorizationMembers,
    /// The holder's nonce has moved on since the authorization was made.
    #[error("the authorization is for nonce {signed_for}, the holder is at {current}")]
    StaleAuthorization {
        /// The holder's nonce the authorization is bound to.
        signed_for: u64,
        /// The holder's nonce now.
        current: u64,
    },
    /// An `ASSET_EXIT` without a memo. The memo is the destination of the units on another
    /// chain, which the chain never reads; an exit with none is valid on this chain and the units
    /// are lost (`docs/spec/assets.md` section 4.10), so a builder of this SDK refuses it, as a
    /// wallet refuses to sign it.
    #[error("an exit needs a memo that names the destination: without one the units are lost")]
    ExitNeedsMemo,
    /// A hash lock expires sooner than `htlc.minLockBlocks` blocks from the next block.
    #[error(
        "the hash lock expires at height {expiry}; the earliest the network accepts is {earliest}"
    )]
    HtlcExpiryTooSoon {
        /// The expiry height asked for.
        expiry: u32,
        /// The earliest expiry the next block accepts.
        earliest: u64,
    },
    /// A swap's offer has expired: the node refuses it (`offer_expired`) from the height at which
    /// the offer expires.
    #[error("the offer expires at height {expiry}; the next block is {height}")]
    OfferExpired {
        /// The offer's expiry height.
        expiry: u32,
        /// The height of the next block.
        height: u64,
    },
    /// A time-locked entry is below the network's minimum for the asset.
    #[error("a time-locked entry of {amount} is below the minimum of {minimum} base units")]
    TimeLockEntryBelowMinimum {
        /// The entry's amount in base units.
        amount: u128,
        /// The least amount of one entry in base units.
        minimum: u128,
    },
    /// A burn of ROOT is below the network's minimum (`burn.minimumAmount`): the node refuses it
    /// (`burn_below_minimum`).
    #[error("a burn of {amount} is below the minimum of {minimum} base units")]
    BurnBelowMinimum {
        /// The amount of the burn in base units.
        amount: u128,
        /// The least amount of a burn of ROOT in base units.
        minimum: u128,
    },
    /// A witness entry of a transaction does not hold for the keys it is checked against.
    #[error("the transaction's witness does not hold: {0}")]
    WitnessVerify(VerifyError),
    /// The operation is of the asset group and its switch is off in the milestone the builder was
    /// given: the node reads the pair as `reserved_type` and refuses it.
    #[error("{operation} is not taken by this network yet (reserved_type)")]
    NotInForce {
        /// The operation's name.
        operation: &'static str,
    },
    /// An `ASSET_EXIT` of ROOT, which never exits (`root_cannot_exit`).
    #[error("ROOT never exits")]
    RootCannotExit,
    /// The signatures of a swap offer do not hold for the maker's keys.
    #[error("the offer's signatures do not hold: {0}")]
    OfferSignature(VerifyError),
    /// The offer was made for another maker than the account that signs it.
    #[error("the offer's maker is not the account that signs it")]
    OfferMaker,
    /// A swap's taker is the maker of the offer.
    #[error("the taker of a swap cannot be the offer's maker")]
    SwapSelfTrade,
    /// A swap whose two sides need more witness entries than a transaction may carry.
    #[error("the swap does not fit a transaction: the two witnesses are too large together")]
    SwapTooLarge,
    /// The offer file is not valid; the text is the specification's refusal code.
    #[error("the offer file is refused: {0}")]
    OfferFile(&'static str),
    /// The authorization's expiry height has been reached.
    #[error("the authorization expired at height {expiry}, the next block is {height}")]
    AuthorizationExpired {
        /// The height from which the authorization is void.
        expiry: u32,
        /// The height of the next block.
        height: u64,
    },
}

/// The errors of keys and accounts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A path was refused.
    #[error("the path was refused: {0}")]
    Path(#[from] PathProblem),
    /// A phrase, passphrase or account number was refused, or the profile does not use ML-DSA-65
    /// keys.
    #[error(transparent)]
    Core(#[from] iceroot_sdk_core::Error),
    /// A seed is not 32 bytes long.
    #[error("a seed has {actual} bytes, not 32")]
    SeedLength {
        /// The length given.
        actual: usize,
    },
    /// A seed holds zero bytes only, as an array does once a call has wiped it.
    #[error(
        "the seed is zero bytes only, as an array is once a call has wiped it; give each call an array of its own"
    )]
    WipedSeed,
    /// The key derivation failed.
    #[error("the key derivation failed")]
    Derivation,
    /// No randomness was available for a new seed.
    #[error("no random bytes available")]
    Randomness,
    /// A signature could not be made.
    #[error("signing failed")]
    Signing,
    /// Address text was refused.
    #[error(transparent)]
    Address(#[from] AddressError),
    /// A base-unit amount text was refused.
    #[error(transparent)]
    Amount(#[from] AmountError),
    /// An asset id text was refused.
    #[error(transparent)]
    Asset(#[from] AssetError),
    /// The network description was refused.
    #[error("the network description was refused: {}", .0.code())]
    Network(#[from] ConfigError),
    /// The network is not the one the profile is bound to, or has no genesis yet.
    #[error("the network is not the profile's: {0}")]
    Chain(#[from] ChainProblem),
    /// The fee could not be worked out or is below the floor.
    #[error("fee: {0}")]
    Fee(#[from] FeeProblem),
    /// A transaction could not be put together.
    #[error("transaction: {0}")]
    Problem(#[from] BuildProblem),
    /// A name breaks the syntax or a rule of the list: the code is [`NameError::code`].
    #[error("the name was refused: {0}")]
    Name(#[from] NameError),
    /// This release has no name list of that version.
    #[error("the name list is not available: {0}")]
    NameList(#[from] RulesError),
    /// Heartwood Core's builder refused the transaction; the code of the refusal is
    /// [`heartwood_crypto::transactions::builders::BuildError::code`].
    #[error("the transaction was refused: {0}")]
    Build(#[from] BuildError),
    /// A sealed history record has no signed bytes to decode or verify.
    #[error("the transaction is sealed and its original signatures cannot be verified")]
    SealedTransaction,
    /// The row has no usable signed bytes for its transaction id.
    #[error("the history row lacks matching raw transaction bytes")]
    InvalidHistoryBytes,
    /// Heartwood Core's decoder refused transaction bytes; the code of the refusal is
    /// [`DecodeError::code`].
    #[error("the transaction bytes were refused: {0}")]
    Decode(#[from] DecodeError<BodyError>),
}
