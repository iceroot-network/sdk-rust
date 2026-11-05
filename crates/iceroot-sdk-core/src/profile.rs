//! Network profiles and their capabilities.
//!
//! A [`Profile`] binds the SDK to one chain: which backend talks to it, where its relays are, how
//! its keys are derived and how its chain is identified. The profile decides what the SDK may do
//! there, through its [`Capabilities`]: an operation a network lacks fails with
//! [`Error::UnsupportedOnNetwork`] naming the [`Capability`], and is never faked.
//!
//! Built-in profiles:
//!
//! - [`Profile::devnet`]: a devnet in today's formats, served by the backend of the reference
//!   implementation's formats and relay API.
//!   This is the profile the SDK fully supports now.
//! - [`Profile::devnet_pq`]: the post-quantum stage of today's backend, declared so that
//!   applications can list and select it. Every capability is off until the SDK release that
//!   supports the stage, so any use fails with [`Error::UnsupportedOnNetwork`].
//! - [`Profile::id_devnet`]: the IceRoot chain's own formats, with the capabilities of the
//!   builders this release has for them.
//!
//! The public testnet and mainnet have no profile yet: each gets its compiled-in chain identity in
//! the release made when its genesis is fixed, so no application can point at a guessed identity.

use std::fmt;

use iceroot_sdk_api::Relay;

use crate::error::Error;
use crate::utils::is_lower_hex;

/// The backend that talks to a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Backend {
    /// The backend compatible with the reference implementation: today's formats and its relay
    /// API.
    SolarCompatible,
    /// The IceRoot backend: the IceRoot formats, node API and indexer.
    IceRoot,
}

impl Backend {
    /// The stable string form: `solar-compat` or `iceroot`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Backend::SolarCompatible => "solar-compat",
            Backend::IceRoot => "iceroot",
        }
    }
}

/// The format stage of a chain, chosen by its milestones for the next block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Stage {
    /// Today's formats: secp256k1 keys, BIP340 signatures and Base58Check addresses.
    S1,
    /// The post-quantum formats: ML-DSA-65 keys and signatures.
    Pq,
    /// The IceRoot formats from the fresh genesis: Bech32m addresses and 128-bit amounts.
    Id,
}

impl Stage {
    /// The stable string form: `s1`, `pq` or `id`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Stage::S1 => "s1",
            Stage::Pq => "pq",
            Stage::Id => "id",
        }
    }
}

/// How new keys are derived from a recovery phrase. Both schemes are hardened-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyScheme {
    /// BIP39 seed, BIP32 master key and hardened secp256k1 steps at
    /// `m/44'/coin'/account'/0'/index'`.
    Bip32Secp256k1,
    /// BIP39 seed, a SLIP-0010-style master key for ML-DSA-65 and hardened steps at
    /// `m/44'/coin'/account'/0'/index'`.
    Slip10MlDsa65,
}

impl KeyScheme {
    /// The stable string form: `bip32-secp256k1` or `slip10-mldsa65`.
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyScheme::Bip32Secp256k1 => "bip32-secp256k1",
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
    /// The legacy passphrase import (the reference's passphrase keys).
    LegacyPassphraseImport,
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
    pub const ALL: [Capability; 24] = [
        Capability::Connect,
        Capability::PhraseAccounts,
        Capability::LegacyPassphraseImport,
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
            Capability::LegacyPassphraseImport => "legacy-passphrase-import",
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
    /// The address network byte (today's and the post-quantum formats): 90 on devnets.
    pub network_byte: Option<u8>,
    /// The Bech32m prefix (IceRoot formats).
    pub hrp: Option<Hrp>,
    /// The network hash (today's and the post-quantum formats), pinned at the first contact on a
    /// devnet.
    pub nethash: Option<String>,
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

/// Options of [`Profile::devnet`] and [`Profile::devnet_pq`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DevnetOptions {
    /// Relay base URLs, each including the API base path.
    pub relays: Vec<String>,
    /// The network hash pinned at an earlier contact, if any.
    pub nethash: Option<String>,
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

/// The network byte of every devnet in today's formats.
pub const DEVNET_NETWORK_BYTE: u8 = 90;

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
    /// A devnet in today's formats (network byte 90), served by the backend compatible with the
    /// reference implementation.
    ///
    /// Devnets are generated again from time to time, so their network hash is not compiled in:
    /// the first contact pins it ([`crate::chain::Chain::load`]), and pass the pinned value back
    /// in `options.nethash` on later runs so that a different chain is refused.
    pub fn devnet(options: DevnetOptions) -> Profile {
        Profile {
            id: "devnet".to_owned(),
            backend: Backend::SolarCompatible,
            stage: Stage::S1,
            endpoints: Endpoints {
                relays: options.relays,
                indexer: None,
            },
            chain: ChainIdentity {
                network_byte: Some(DEVNET_NETWORK_BYTE),
                nethash: options.nethash.map(|hash| hash.to_ascii_lowercase()),
                ..ChainIdentity::default()
            },
            key_scheme: KeyScheme::Bip32Secp256k1,
            coin_type: TEST_COIN_TYPE,
            capabilities: Capabilities::of(&[
                Capability::Connect,
                Capability::PhraseAccounts,
                Capability::LegacyPassphraseImport,
                Capability::Transfer,
                Capability::Burn,
                Capability::Vote,
                Capability::ValidatorRegistration,
                Capability::ValidatorResignation,
                Capability::SecondKey,
                Capability::ValidatorNames,
                Capability::HistorySearch,
                Capability::MessageSigning,
            ]),
        }
    }

    /// The same devnet chain after its post-quantum milestone, served by the same backend and
    /// relay API as [`Profile::devnet`]. Declared only: every capability is off until the SDK
    /// release that supports the post-quantum formats.
    pub fn devnet_pq(options: DevnetOptions) -> Profile {
        Profile {
            id: "devnet-pq".to_owned(),
            stage: Stage::Pq,
            key_scheme: KeyScheme::Slip10MlDsa65,
            capabilities: Capabilities::NONE,
            ..Profile::devnet(options)
        }
    }

    /// A fresh-genesis devnet in the IceRoot formats, with the `tice` prefix that every network but
    /// mainnet uses. The capabilities are those of the builders this release has for the IceRoot
    /// formats: connecting, phrase accounts, transfers, burns, votes, validator registration, the
    /// second key, key rotation, multisignature accounts, names, declared reward sharing and the
    /// transaction id before signing. The rest stay off: validator resignation (no builder),
    /// validator names (names are for any account here), native assets, swaps, hashed time-locks
    /// and time-locks (not in these formats), finality, history search and live events (the
    /// indexer's), message signing, the legacy passphrase import and migration exits.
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
                ..ChainIdentity::default()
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
                Capability::SecondKey,
                Capability::KeyRotation,
                Capability::Multisig,
                Capability::Names,
                Capability::ShareDeclare,
                Capability::TransactionIdBeforeSigning,
            ]),
        })
    }

    /// The same profile under another id, for custom development profiles. The id is carried in
    /// serialized drafts, so both sides must use the same one.
    pub fn with_id(mut self, id: &str) -> Profile {
        id.clone_into(&mut self.id);
        self
    }

    /// The same profile with the address network byte `network_byte`, for a custom development
    /// devnet generated with another byte than [`DEVNET_NETWORK_BYTE`]. Profiles without today's
    /// address format are returned unchanged.
    pub fn with_network_byte(mut self, network_byte: u8) -> Profile {
        if self.chain.network_byte.is_some() {
            self.chain.network_byte = Some(network_byte);
        }
        self
    }

    /// The same profile with the chain id `chain_id` pinned (see [`parse_chain_id`]), for a
    /// profile in the IceRoot formats. Anything else is refused with [`Error::InvalidProfile`].
    pub fn with_chain_id(mut self, chain_id: &str) -> Result<Profile, Error> {
        self.require_chain_identity()?;
        let number = parse_chain_id(chain_id).ok_or(Error::InvalidProfile {
            reason: CHAIN_ID_REASON,
        })?;
        self.chain.chain_id = Some(number.to_string());
        Ok(self)
    }

    /// The same profile with the genesis hash `genesis_hash` pinned (64 hex digits, in either
    /// case, kept in lower case), for a profile in the IceRoot formats. Anything else is refused
    /// with [`Error::InvalidProfile`].
    pub fn with_genesis_hash(mut self, genesis_hash: &str) -> Result<Profile, Error> {
        self.require_chain_identity()?;
        let hash = parse_genesis_hash(genesis_hash).ok_or(Error::InvalidProfile {
            reason: GENESIS_HASH_REASON,
        })?;
        self.chain.genesis_hash = Some(hash.iter().map(|byte| format!("{byte:02x}")).collect());
        Ok(self)
    }

    fn require_chain_identity(&self) -> Result<(), Error> {
        if self.backend == Backend::IceRoot {
            Ok(())
        } else {
            Err(Error::InvalidProfile {
                reason: "this profile has no chain id or genesis hash",
            })
        }
    }

    /// The same profile with the network hash `nethash` pinned (64 hex digits, in either case).
    /// Anything else is refused with [`Error::InvalidProfile`].
    pub fn with_nethash(mut self, nethash: &str) -> Result<Profile, Error> {
        if nethash.len() != 64 || !nethash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::InvalidProfile {
                reason: "a network hash is 64 hex digits",
            });
        }
        self.chain.nethash = Some(nethash.to_ascii_lowercase());
        Ok(self)
    }

    /// The profile id: `devnet`, `devnet-pq`, `id-devnet` or a custom id.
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

    /// The network byte of today's address format, for profiles that have one.
    pub(crate) fn network_byte(&self) -> Result<u8, Error> {
        match self.chain.network_byte {
            Some(byte) if self.capabilities.has(Capability::Connect) => Ok(byte),
            _ => Err(Error::UnsupportedOnNetwork {
                capability: Capability::Connect,
                profile: self.id.clone(),
            }),
        }
    }

    /// The network name that message signatures and sign-in messages carry, for example
    /// `heartwood-devnet-v90`.
    pub fn message_network(&self) -> Result<String, Error> {
        // `of_message_network` reads this name back: a name it cannot read would let plain
        // message signing sign that network's sign-in messages.
        self.require(Capability::MessageSigning)?;
        Ok(format!("heartwood-devnet-v{}", self.network_byte()?))
    }

    /// A profile whose [`Profile::message_network`] is `name`, with that network's addresses, or
    /// `None` when no profile has that name. Text such as a sign-in message names its network, so
    /// the text is read on that network without the reader's profile.
    pub(crate) fn of_message_network(name: &str) -> Option<Profile> {
        let byte = name
            .strip_prefix("heartwood-devnet-v")?
            .parse::<u8>()
            .ok()?;
        let profile = Profile::devnet(DevnetOptions::default()).with_network_byte(byte);
        (profile.message_network().ok()? == name).then_some(profile)
    }

    /// Whether `nethash` is this profile's pinned network hash, or the profile has none pinned.
    pub(crate) fn accepts_nethash(&self, nethash: &str) -> bool {
        self.chain
            .nethash
            .as_deref()
            .is_none_or(|pinned| pinned.eq_ignore_ascii_case(nethash))
    }

    /// The same profile with `nethash` pinned; only called once the hash is known to be valid.
    pub(crate) fn pinned(&self, nethash: &str) -> Profile {
        let mut profile = self.clone();
        profile.chain.nethash = Some(nethash.to_ascii_lowercase());
        profile
    }

    /// Whether `text` is a network hash in the form the SDK pins: 64 lowercase hex digits.
    pub(crate) fn is_nethash(text: &str) -> bool {
        text.len() == 64 && is_lower_hex(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devnet_capabilities() {
        let profile = Profile::devnet(DevnetOptions::default());
        assert_eq!(profile.id(), "devnet");
        assert_eq!(profile.backend().as_str(), "solar-compat");
        assert_eq!(profile.stage().as_str(), "s1");
        assert_eq!(profile.key_scheme().as_str(), "bip32-secp256k1");
        assert_eq!(profile.coin_type(), 1);
        assert_eq!(profile.chain().network_byte, Some(90));
        let caps = profile.capabilities();
        for capability in [
            Capability::Transfer,
            Capability::Vote,
            Capability::Burn,
            Capability::SecondKey,
            Capability::ValidatorNames,
            Capability::MessageSigning,
            Capability::LegacyPassphraseImport,
        ] {
            assert!(caps.has(capability), "{capability}");
        }
        for capability in [
            Capability::Names,
            Capability::Finality,
            Capability::KeyRotation,
            Capability::Multisig,
            Capability::Swaps,
            Capability::LiveEvents,
            Capability::TransactionIdBeforeSigning,
        ] {
            assert!(!caps.has(capability), "{capability}");
        }
        assert_eq!(
            profile.message_network().unwrap(),
            "heartwood-devnet-v90".to_owned()
        );
    }

    #[test]
    fn the_post_quantum_profile_has_no_capability_and_the_id_profile_has_its_builders() {
        let pq = Profile::devnet_pq(DevnetOptions::default());
        let id = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
        assert_eq!(pq.capabilities().iter().count(), 0);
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
                "second-key",
                "key-rotation",
                "multisig",
                "names",
                "share-declare",
                "transaction-id-before-signing",
            ]
        );
        for off in [
            Capability::ValidatorResignation,
            Capability::ValidatorNames,
            Capability::Assets,
            Capability::Finality,
            Capability::HistorySearch,
            Capability::LiveEvents,
            Capability::MessageSigning,
            Capability::LegacyPassphraseImport,
            Capability::MigrationExit,
        ] {
            assert!(!id.capabilities().has(off), "{off}");
        }
        assert_eq!(pq.backend(), Backend::SolarCompatible);
        assert_eq!(pq.chain().network_byte, Some(DEVNET_NETWORK_BYTE));
        assert_eq!(id.backend(), Backend::IceRoot);
        assert_eq!(id.chain().hrp, Some(Hrp::Tice));
        assert_eq!(id.coin_type(), 1);
        let error = pq.require(Capability::Transfer).unwrap_err();
        assert_eq!(
            error,
            Error::UnsupportedOnNetwork {
                capability: Capability::Transfer,
                profile: "devnet-pq".into()
            }
        );
        assert!(id.network_byte().is_err());
        assert!(pq.message_network().is_err());
    }

    #[test]
    fn every_message_network_name_is_read_back() {
        for byte in 0..=u8::MAX {
            let profile = Profile::devnet(DevnetOptions::default()).with_network_byte(byte);
            let name = profile.message_network().unwrap();
            let read = Profile::of_message_network(&name).unwrap();
            assert_eq!(read.message_network().unwrap(), name);
            assert_eq!(read.network_byte().unwrap(), byte);
        }
        for name in [
            "",
            "heartwood-devnet-v",
            "heartwood-devnet-v090",
            "heartwood-devnet-v+90",
            "heartwood-devnet-v-1",
            "heartwood-devnet-v256",
            "heartwood-devnet-v90 ",
            "Heartwood-devnet-v90",
            "heartwood-testnet-v90",
        ] {
            assert!(Profile::of_message_network(name).is_none(), "{name}");
        }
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
        // A profile in today's formats has no such identity.
        let devnet = Profile::devnet(DevnetOptions::default());
        assert!(devnet.clone().with_chain_id("27668").is_err());
        assert!(devnet.with_genesis_hash(&"ab".repeat(32)).is_err());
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

    #[test]
    fn pinning() {
        let hash = "ab".repeat(32);
        let profile = Profile::devnet(DevnetOptions::default())
            .with_nethash(&hash.to_uppercase())
            .unwrap();
        assert_eq!(profile.chain().nethash.as_deref(), Some(hash.as_str()));
        assert!(profile.accepts_nethash(&hash));
        assert!(!profile.accepts_nethash(&"cd".repeat(32)));
        for bad in ["12", &"zz".repeat(32), &"ab".repeat(33)] {
            let error = Profile::devnet(DevnetOptions::default())
                .with_nethash(bad)
                .unwrap_err();
            assert_eq!(
                error,
                Error::InvalidProfile {
                    reason: "a network hash is 64 hex digits"
                }
            );
            assert_eq!(error.code().group(), crate::error::ErrorGroup::Input);
        }
    }
}
