//! Network profiles and their capabilities.
//!
//! A [`Profile`] binds the SDK to one chain: which backend talks to it, where its relays are, how
//! its keys are derived and how its chain is identified. The profile decides what the SDK may do
//! there, through its [`Capabilities`]: a transaction a network lacks is not built and fails with
//! [`Error::UnsupportedOnNetwork`] naming the [`Capability`], and is never faked. The operations of
//! the asset release follow the switches of the network's milestone, which the builder is given.
//!
//! The built-in profile is [`Profile::id_devnet`]: the IceRoot chain's own formats, with the
//! capabilities of the builders this release has for them. The chain is a fresh one: the SDK talks
//! to no other.
//!
//! The public testnet and mainnet have no profile of their own here. For the public testnet, pin its
//! chain id and genesis hash with [`IdDevnetOptions`]. A profile without them takes the identity of the
//! first network it meets, so an application shows that identity and has it confirmed. Mainnet gets its
//! compiled-in identity in the release made when its genesis is fixed; its chain id is taken only
//! together with its address prefix, never by a test network.

use std::fmt;

use iceroot_sdk_api::Relay;
use iceroot_sdk_api::v2::FinalityConfiguration;

use crate::error::Error;

/// The backend that talks to a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Backend {
    /// The IceRoot backend: the IceRoot formats, node API and indexer.
    IceRoot,
}

impl Backend {
    /// The stable string form: `iceroot`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Backend::IceRoot => "iceroot",
        }
    }
}

/// The format stage of a chain, chosen by its milestones for the next block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Stage {
    /// The IceRoot formats from the fresh genesis: Bech32m addresses and 128-bit amounts.
    Id,
}

impl Stage {
    /// The stable string form: `id`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Stage::Id => "id",
        }
    }
}

/// How new keys are derived from a recovery phrase. The scheme is hardened-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyScheme {
    /// BIP39 seed, a SLIP-0010-style master key for ML-DSA-65 and hardened steps at
    /// `m/44'/coin'/account'/0'/index'`.
    Slip10MlDsa65,
}

impl KeyScheme {
    /// The stable string form: `slip10-mldsa65`.
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyScheme::Slip10MlDsa65 => "slip10-mldsa65",
        }
    }
}

/// The human-readable prefix of IceRoot Bech32m addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hrp {
    /// `ice`: mainnet only.
    Ice,
    /// `tice`: every other network, the public testnet and every devnet.
    Tice,
}

impl Hrp {
    /// The prefix text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Hrp::Ice => "ice",
            Hrp::Tice => "tice",
        }
    }
}

/// Something a network can do. Applications hide a feature when its capability is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Capability {
    /// The SDK can load this network's configuration and build for it.
    Connect,
    /// Accounts from recovery phrases.
    PhraseAccounts,
    /// Transfers to one or more recipients, with a memo.
    Transfer,
    /// Burns.
    Burn,
    /// Votes for validators.
    Vote,
    /// Validator registration.
    ValidatorRegistration,
    /// Validator resignation and its revoke.
    ValidatorResignation,
    /// A second key that co-signs every transaction.
    SecondKey,
    /// Key rotation.
    KeyRotation,
    /// Multisignature accounts.
    Multisig,
    /// Names for any account.
    Names,
    /// Validator names only.
    ValidatorNames,
    /// Declared reward sharing.
    ShareDeclare,
    /// Native assets.
    Assets,
    /// Swaps.
    Swaps,
    /// Hashed time-locked contracts.
    Htlc,
    /// Time-locked transfers.
    TimeLocks,
    /// Finality.
    Finality,
    /// History search.
    HistorySearch,
    /// Live updates that the network pushes (server-sent events from an indexer). Without it, an
    /// application refreshes by polling the node.
    LiveEvents,
    /// A transaction id known before signing.
    TransactionIdBeforeSigning,
    /// Message signing.
    MessageSigning,
    /// Migration exits.
    MigrationExit,
}

impl Capability {
    /// Every capability, in declaration order.
    pub const ALL: [Capability; 23] = [
        Capability::Connect,
        Capability::PhraseAccounts,
        Capability::Transfer,
        Capability::Burn,
        Capability::Vote,
        Capability::ValidatorRegistration,
        Capability::ValidatorResignation,
        Capability::SecondKey,
        Capability::KeyRotation,
        Capability::Multisig,
        Capability::Names,
        Capability::ValidatorNames,
        Capability::ShareDeclare,
        Capability::Assets,
        Capability::Swaps,
        Capability::Htlc,
        Capability::TimeLocks,
        Capability::Finality,
        Capability::HistorySearch,
        Capability::LiveEvents,
        Capability::TransactionIdBeforeSigning,
        Capability::MessageSigning,
        Capability::MigrationExit,
    ];

    /// The stable string form, for example `validator-registration`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Capability::Connect => "connect",
            Capability::PhraseAccounts => "phrase-accounts",
            Capability::Transfer => "transfer",
            Capability::Burn => "burn",
            Capability::Vote => "vote",
            Capability::ValidatorRegistration => "validator-registration",
            Capability::ValidatorResignation => "validator-resignation",
            Capability::SecondKey => "second-key",
            Capability::KeyRotation => "key-rotation",
            Capability::Multisig => "multisig",
            Capability::Names => "names",
            Capability::ValidatorNames => "validator-names",
            Capability::ShareDeclare => "share-declare",
            Capability::Assets => "assets",
            Capability::Swaps => "swaps",
            Capability::Htlc => "htlc",
            Capability::TimeLocks => "time-locks",
            Capability::Finality => "finality",
            Capability::HistorySearch => "history-search",
            Capability::LiveEvents => "live-events",
            Capability::TransactionIdBeforeSigning => "transaction-id-before-signing",
            Capability::MessageSigning => "message-signing",
            Capability::MigrationExit => "migration-exit",
        }
    }

    /// The capability with the string form `text`.
    pub fn parse(text: &str) -> Option<Capability> {
        Capability::ALL
            .into_iter()
            .find(|capability| capability.as_str() == text)
    }

    const fn bit(self) -> u32 {
        1 << (self as u32)
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A set of capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Capabilities(u32);

impl Capabilities {
    /// No capability at all.
    pub const NONE: Capabilities = Capabilities(0);

    /// The set of `capabilities`.
    pub fn of(capabilities: &[Capability]) -> Capabilities {
        Capabilities(
            capabilities
                .iter()
                .fold(0, |bits, capability| bits | capability.bit()),
        )
    }

    /// Whether the set has `capability`.
    pub const fn has(self, capability: Capability) -> bool {
        self.0 & capability.bit() != 0
    }

    /// The same set with `capability` switched on (`on`) or off.
    pub const fn with(self, capability: Capability, on: bool) -> Capabilities {
        if on {
            Capabilities(self.0 | capability.bit())
        } else {
            Capabilities(self.0 & !capability.bit())
        }
    }

    /// The capabilities in the set, in declaration order.
    pub fn iter(self) -> impl Iterator<Item = Capability> {
        Capability::ALL
            .into_iter()
            .filter(move |capability| self.has(*capability))
    }
}

/// What identifies a profile's chain. Unset fields are unknown until the first contact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ChainIdentity {
    /// The Bech32m prefix (IceRoot formats).
    pub hrp: Option<Hrp>,
    /// The chain id (IceRoot formats).
    pub chain_id: Option<String>,
    /// The genesis hash (IceRoot formats).
    pub genesis_hash: Option<String>,
}

impl ChainIdentity {
    /// The pinned chain id as a number, if one is pinned. A value that is not a chain id (see
    /// [`parse_chain_id`]) is refused with [`Error::InvalidProfile`].
    pub fn pinned_chain_id(&self) -> Result<Option<u64>, Error> {
        self.chain_id
            .as_deref()
            .map(|text| parse_chain_id(text).ok_or(CHAIN_ID_REASON))
            .transpose()
            .map_err(|reason| Error::InvalidProfile { reason })
    }

    /// The pinned genesis hash as 32 bytes, if one is pinned. A value that is not 64 hex digits
    /// is refused with [`Error::InvalidProfile`].
    pub fn pinned_genesis_hash(&self) -> Result<Option<[u8; 32]>, Error> {
        self.genesis_hash
            .as_deref()
            .map(|text| parse_genesis_hash(text).ok_or(GENESIS_HASH_REASON))
            .transpose()
            .map_err(|reason| Error::InvalidProfile { reason })
    }
}

const CHAIN_ID_REASON: &str = "a chain id is a decimal number from 1 to 2^64 - 1";
const GENESIS_HASH_REASON: &str = "a genesis hash is 64 hex digits";
const RELAY_REASON: &str =
    "a relay URL is http or https with a host, and no credentials, query or fragment";
const INDEXER_REASON: &str =
    "the indexer URL is http or https with a host, and no credentials, query or fragment";

/// The chain id in `text`: ASCII digits without a leading zero, from 1 to 2^64 - 1.
pub fn parse_chain_id(text: &str) -> Option<u64> {
    if text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok().filter(|id| *id != 0)
}

/// The genesis hash in `text`: 64 hex digits in either case.
pub fn parse_genesis_hash(text: &str) -> Option<[u8; 32]> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() || pairs.len() != 32 {
        return None;
    }
    let nibble = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut hash = [0u8; 32];
    for (slot, [high, low]) in hash.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(hash)
}

/// Where a profile's node API is served.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Endpoints {
    /// Relay base URLs, each including the API base path (for example `http://127.0.0.1:4003/api`).
    pub relays: Vec<String>,
    /// The indexer base URL (IceRoot formats).
    pub indexer: Option<String>,
}

/// Options of [`Profile::id_devnet`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdDevnetOptions {
    /// Node API base URLs.
    pub relays: Vec<String>,
    /// The indexer base URL.
    pub indexer: Option<String>,
    /// The chain id pinned at an earlier contact, if any.
    pub chain_id: Option<String>,
    /// The genesis hash pinned at an earlier contact, if any.
    pub genesis_hash: Option<String>,
}

/// The SLIP-44 coin type of devnets and the public testnet: the shared test coin type.
pub const TEST_COIN_TYPE: u32 = 1;

/// A network profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Profile {
    id: String,
    backend: Backend,
    stage: Stage,
    endpoints: Endpoints,
    chain: ChainIdentity,
    key_scheme: KeyScheme,
    coin_type: u32,
    capabilities: Capabilities,
}

impl Profile {
    /// A fresh-genesis devnet in the IceRoot formats, with the `tice` prefix that every network but
    /// mainnet uses. The capabilities are those of the builders this release has for the IceRoot
    /// formats: connecting, phrase accounts, transfers, burns, votes, validator registration, the
    /// second key, key rotation, multisignature accounts, names, declared reward sharing and the
    /// transaction id before signing. The rest stay off: validator resignation (no builder),
    /// validator names (names are for any account here), native assets, swaps, hashed time-locks
    /// and time-locks (not in these formats), finality, history search and live events (the
    /// indexer's), message signing and migration exits.
    ///
    /// The options are checked here, and the first bad one is refused with
    /// [`Error::InvalidProfile`]: each relay and the indexer must be an `http` or `https` URL with
    /// a host and no credentials, query or fragment (the form [`iceroot_sdk_api::Relay`]
    /// accepts), the chain id a decimal number from 1 to 2^64 - 1 (see [`parse_chain_id`]), and
    /// the genesis hash 64 hex digits in either case (see [`parse_genesis_hash`]; it is kept in
    /// lower case). Options are checked in the order relays, indexer, chain id, genesis hash.
    pub fn id_devnet(options: IdDevnetOptions) -> Result<Profile, Error> {
        if options
            .relays
            .iter()
            .any(|relay| Relay::parse(relay).is_err())
        {
            return Err(Error::InvalidProfile {
                reason: RELAY_REASON,
            });
        }
        if let Some(indexer) = &options.indexer
            && Relay::parse(indexer).is_err()
        {
            return Err(Error::InvalidProfile {
                reason: INDEXER_REASON,
            });
        }
        let chain_id = options
            .chain_id
            .map(|text| {
                parse_chain_id(&text)
                    .map(|number| number.to_string())
                    .ok_or(Error::InvalidProfile {
                        reason: CHAIN_ID_REASON,
                    })
            })
            .transpose()?;
        let genesis_hash = options
            .genesis_hash
            .map(|text| {
                parse_genesis_hash(&text)
                    .map(|hash| hash.iter().map(|byte| format!("{byte:02x}")).collect())
                    .ok_or(Error::InvalidProfile {
                        reason: GENESIS_HASH_REASON,
                    })
            })
            .transpose()?;
        Ok(Profile {
            id: "id-devnet".to_owned(),
            backend: Backend::IceRoot,
            stage: Stage::Id,
            endpoints: Endpoints {
                relays: options.relays,
                indexer: options.indexer,
            },
            chain: ChainIdentity {
                hrp: Some(Hrp::Tice),
                chain_id,
                genesis_hash,
            },
            key_scheme: KeyScheme::Slip10MlDsa65,
            coin_type: TEST_COIN_TYPE,
            capabilities: Capabilities::of(&[
                Capability::Connect,
                Capability::PhraseAccounts,
                Capability::Transfer,
                Capability::Burn,
                Capability::Vote,
                Capability::ValidatorRegistration,
                Capability::ValidatorResignation,
                Capability::SecondKey,
                Capability::KeyRotation,
                Capability::Multisig,
                Capability::Names,
                Capability::ShareDeclare,
                Capability::TransactionIdBeforeSigning,
            ]),
        })
    }

    /// A local transfer rehearsal with mainnet-format addresses and an independently
    /// pinned synthetic chain. Use disposable keys. This keeps the test coin type, has
    /// no endpoints and cannot open a network session.
    pub fn id_offline(chain_id: &str, genesis_hash: &str, hrp: Hrp) -> Result<Profile, Error> {
        if hrp != Hrp::Ice {
            return Err(Error::InvalidProfile {
                reason: "an offline transfer rehearsal requires the ice prefix",
            });
        }
        let mut profile = Self::id_devnet(IdDevnetOptions {
            chain_id: Some(chain_id.to_owned()),
            genesis_hash: Some(genesis_hash.to_owned()),
            ..IdDevnetOptions::default()
        })?;
        profile.id = "id-offline".to_owned();
        profile.chain.hrp = Some(hrp);
        profile.capabilities =
            Capabilities::of(&[Capability::Transfer, Capability::TransactionIdBeforeSigning]);
        Ok(profile)
    }

    /// The same profile under another id, for custom development profiles. The id is carried in
    /// serialized drafts, so both sides must use the same one.
    pub fn with_id(mut self, id: &str) -> Profile {
        id.clone_into(&mut self.id);
        self
    }

    /// The same profile with the chain id `chain_id` pinned (see [`parse_chain_id`]). A value that
    /// is not a chain id is refused with [`Error::InvalidProfile`].
    pub fn with_chain_id(mut self, chain_id: &str) -> Result<Profile, Error> {
        let number = parse_chain_id(chain_id).ok_or(Error::InvalidProfile {
            reason: CHAIN_ID_REASON,
        })?;
        self.chain.chain_id = Some(number.to_string());
        Ok(self)
    }

    /// The same profile with the genesis hash `genesis_hash` pinned (64 hex digits, in either
    /// case, kept in lower case). A value that is not a genesis hash is refused with
    /// [`Error::InvalidProfile`].
    pub fn with_genesis_hash(mut self, genesis_hash: &str) -> Result<Profile, Error> {
        let hash = parse_genesis_hash(genesis_hash).ok_or(Error::InvalidProfile {
            reason: GENESIS_HASH_REASON,
        })?;
        self.chain.genesis_hash = Some(hash.iter().map(|byte| format!("{byte:02x}")).collect());
        Ok(self)
    }

    /// The same profile with the finality capability read from the relay's answer to
    /// `/finality/configuration` ([`Api::finality_configuration`](iceroot_sdk_api::v2::Api::finality_configuration)):
    /// on exactly when the network's milestone values enforce finality (`rules_from`), off on a
    /// network that only runs the shadow mode and on one that does not lift the finality fields.
    /// The capability is never assumed: a profile that has not been given an answer keeps it
    /// off, and a later answer that says the network does not enforce finality switches it off
    /// again.
    ///
    /// Provisional: for now the fact is read from the relay's answer, which a relay can get
    /// wrong (a wrong answer can only hide the capability or show `finalized`, which a client
    /// believes a relay about in any case). A later release may read it from the network's own
    /// description instead and, where both are known and differ, report the description's value
    /// together with the difference.
    pub fn with_finality(self, configuration: &FinalityConfiguration) -> Profile {
        let capabilities = self
            .capabilities
            .with(Capability::Finality, configuration.enforced());
        Profile {
            capabilities,
            ..self
        }
    }

    /// The same profile with the capabilities of the asset release read from the four switches of
    /// the milestone the relay's configuration states: [`Capability::Assets`] and
    /// [`Capability::MigrationExit`] with `assets` (native assets, their authority and the exit),
    /// [`Capability::TimeLocks`], [`Capability::Htlc`] and [`Capability::Swaps`]. Never assumed:
    /// a profile that has not been given a configuration keeps them off, and a later one that
    /// switches a feature off switches the capability off again. The builders refuse an operation
    /// whose switch is off in any case.
    pub fn with_asset_release(
        self,
        assets: bool,
        time_locks: bool,
        htlc: bool,
        swaps: bool,
    ) -> Profile {
        let capabilities = self
            .capabilities
            .with(Capability::Assets, assets)
            .with(Capability::MigrationExit, assets)
            .with(Capability::TimeLocks, time_locks)
            .with(Capability::Htlc, htlc)
            .with(Capability::Swaps, swaps);
        Profile {
            capabilities,
            ..self
        }
    }

    /// The profile id: `id-devnet` or a custom id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The backend.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// The format stage the profile starts at.
    pub fn stage(&self) -> Stage {
        self.stage
    }

    /// The node API endpoints.
    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// The chain identity, as far as it is known.
    pub fn chain(&self) -> &ChainIdentity {
        &self.chain
    }

    /// The key scheme of new accounts.
    pub fn key_scheme(&self) -> KeyScheme {
        self.key_scheme
    }

    /// The SLIP-44 coin type of new accounts (1 on devnets and the public testnet).
    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// The capabilities.
    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// `Ok` when the profile has `capability`, else [`Error::UnsupportedOnNetwork`].
    pub fn require(&self, capability: Capability) -> Result<(), Error> {
        if self.capabilities.has(capability) {
            Ok(())
        } else {
            Err(Error::UnsupportedOnNetwork {
                capability,
                profile: self.id.clone(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_asset_capabilities_follow_the_switches_of_the_milestone() {
        let id = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
        let on = id.clone().with_asset_release(true, true, false, true);
        for capability in [
            Capability::Assets,
            Capability::MigrationExit,
            Capability::TimeLocks,
            Capability::Swaps,
        ] {
            assert!(on.capabilities().has(capability), "{capability}");
        }
        assert!(!on.capabilities().has(Capability::Htlc));
        // A later configuration that switches them off switches the capabilities off again.
        let off = on.with_asset_release(false, false, false, false);
        assert_eq!(off.capabilities(), id.capabilities());
    }

    #[test]
    fn the_id_profile_has_the_capabilities_of_its_builders() {
        let id = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
        assert_eq!(id.id(), "id-devnet");
        assert_eq!(id.backend().as_str(), "iceroot");
        assert_eq!(id.stage().as_str(), "id");
        assert_eq!(id.key_scheme().as_str(), "slip10-mldsa65");
        let on: Vec<&str> = id.capabilities().iter().map(Capability::as_str).collect();
        assert_eq!(
            on,
            [
                "connect",
                "phrase-accounts",
                "transfer",
                "burn",
                "vote",
                "validator-registration",
                "validator-resignation",
                "second-key",
                "key-rotation",
                "multisig",
                "names",
                "share-declare",
                "transaction-id-before-signing",
            ]
        );
        for off in [
            Capability::ValidatorNames,
            Capability::Assets,
            Capability::TimeLocks,
            Capability::Htlc,
            Capability::Swaps,
            Capability::Finality,
            Capability::HistorySearch,
            Capability::LiveEvents,
            Capability::MessageSigning,
            Capability::MigrationExit,
        ] {
            assert!(!id.capabilities().has(off), "{off}");
        }
        assert_eq!(id.backend(), Backend::IceRoot);
        assert_eq!(id.chain().hrp, Some(Hrp::Tice));
        assert_eq!(id.coin_type(), 1);
        let error = id.require(Capability::Finality).unwrap_err();
        assert_eq!(
            error,
            Error::UnsupportedOnNetwork {
                capability: Capability::Finality,
                profile: "id-devnet".into()
            }
        );
    }

    #[test]
    fn capability_names_round_trip() {
        for capability in Capability::ALL {
            assert_eq!(Capability::parse(capability.as_str()), Some(capability));
        }
        assert_eq!(Capability::parse("teleport"), None);
    }

    #[test]
    fn chain_identity_is_pinned_and_read_back() {
        let profile = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
        assert_eq!(profile.chain().pinned_chain_id(), Ok(None));
        assert_eq!(profile.chain().pinned_genesis_hash(), Ok(None));
        let hash = "aB".repeat(32);
        let pinned = profile
            .with_chain_id("27668")
            .unwrap()
            .with_genesis_hash(&hash)
            .unwrap();
        assert_eq!(pinned.chain().pinned_chain_id(), Ok(Some(27668)));
        assert_eq!(pinned.chain().chain_id.as_deref(), Some("27668"));
        assert_eq!(
            pinned.chain().genesis_hash.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(pinned.chain().pinned_genesis_hash(), Ok(Some([0xab; 32])));
        let largest = Profile::id_devnet(IdDevnetOptions::default())
            .unwrap()
            .with_chain_id("18446744073709551615")
            .unwrap();
        assert_eq!(largest.chain().pinned_chain_id(), Ok(Some(u64::MAX)));
    }

    #[test]
    fn chain_identity_refusals() {
        let id = || Profile::id_devnet(IdDevnetOptions::default()).unwrap();
        for text in [
            "",
            "0",
            "007",
            "+1",
            "-1",
            "1.0",
            "1e3",
            " 1",
            "18446744073709551616",
        ] {
            assert_eq!(
                id().with_chain_id(text),
                Err(Error::InvalidProfile {
                    reason: CHAIN_ID_REASON
                }),
                "{text:?}"
            );
        }
        for text in [
            "",
            "12",
            &"zz".repeat(32),
            &"ab".repeat(33),
            &"ab".repeat(31),
        ] {
            assert_eq!(
                id().with_genesis_hash(text),
                Err(Error::InvalidProfile {
                    reason: GENESIS_HASH_REASON
                }),
                "{text:?}"
            );
        }
    }

    fn refused(options: IdDevnetOptions, reason: &'static str) {
        assert_eq!(
            Profile::id_devnet(options),
            Err(Error::InvalidProfile { reason })
        );
    }

    #[test]
    fn a_bad_relay_is_refused_at_construction() {
        // Well formed text, but not a relay: no host, a scheme the API is not served on, a query.
        for relay in [
            "http:///api",
            "ftp://node.example/api",
            "http://node.example/api?x=1",
        ] {
            refused(
                IdDevnetOptions {
                    relays: vec!["http://127.0.0.1:4003/api".to_owned(), relay.to_owned()],
                    ..IdDevnetOptions::default()
                },
                RELAY_REASON,
            );
        }
        let good = Profile::id_devnet(IdDevnetOptions {
            relays: vec!["http://127.0.0.1:4003/api/".to_owned()],
            ..IdDevnetOptions::default()
        })
        .unwrap();
        assert_eq!(good.endpoints().relays, ["http://127.0.0.1:4003/api/"]);
    }

    #[test]
    fn a_bad_indexer_is_refused_at_construction() {
        for indexer in [
            "indexer.example",
            "http://user:pass@indexer.example",
            "https://",
        ] {
            refused(
                IdDevnetOptions {
                    indexer: Some(indexer.to_owned()),
                    ..IdDevnetOptions::default()
                },
                INDEXER_REASON,
            );
        }
        let good = Profile::id_devnet(IdDevnetOptions {
            indexer: Some("https://indexer.example".to_owned()),
            ..IdDevnetOptions::default()
        })
        .unwrap();
        assert_eq!(
            good.endpoints().indexer.as_deref(),
            Some("https://indexer.example")
        );
    }

    #[test]
    fn a_bad_chain_id_is_refused_at_construction() {
        // A number, but not a chain id: zero, a leading zero, one past 2^64 - 1.
        for chain_id in ["0", "007", "18446744073709551616"] {
            refused(
                IdDevnetOptions {
                    chain_id: Some(chain_id.to_owned()),
                    ..IdDevnetOptions::default()
                },
                CHAIN_ID_REASON,
            );
        }
        let good = Profile::id_devnet(IdDevnetOptions {
            chain_id: Some("27668".to_owned()),
            ..IdDevnetOptions::default()
        })
        .unwrap();
        assert_eq!(good.chain().pinned_chain_id(), Ok(Some(27668)));
    }

    #[test]
    fn a_bad_genesis_hash_is_refused_at_construction() {
        // Hex, but not 64 digits: one short, one over.
        for genesis_hash in [
            &"ab".repeat(31),
            &"ab".repeat(33),
            &format!("{}a", "ab".repeat(31)),
        ] {
            refused(
                IdDevnetOptions {
                    genesis_hash: Some(genesis_hash.clone()),
                    ..IdDevnetOptions::default()
                },
                GENESIS_HASH_REASON,
            );
        }
        let good = Profile::id_devnet(IdDevnetOptions {
            genesis_hash: Some("AB".repeat(32)),
            ..IdDevnetOptions::default()
        })
        .unwrap();
        assert_eq!(
            good.chain().genesis_hash.as_deref(),
            Some("ab".repeat(32).as_str())
        );
    }

    #[test]
    fn the_first_bad_option_is_the_one_named() {
        refused(
            IdDevnetOptions {
                relays: vec!["ftp://node.example/api".to_owned()],
                indexer: Some("indexer.example".to_owned()),
                chain_id: Some("0".to_owned()),
                genesis_hash: Some("ab".to_owned()),
            },
            RELAY_REASON,
        );
    }
}
