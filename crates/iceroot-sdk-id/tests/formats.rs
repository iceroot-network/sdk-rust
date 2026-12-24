//! The formats of the network's own chain at the SDK's level: Bech32m account addresses with the
//! `tice` and `ice` prefixes, ROOT amounts of 128 bits at 18 decimals, and the chain identity of
//! a profile. The stored records of the copied classes `I01` (addresses, Bech32m) and `I14`
//! (amount text, asset ids, ROOT's constants) are replayed through the SDK's own types.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use heartwood_primitives::address::Hrp as WireHrp;
use heartwood_primitives::mldsa::{self, CrossCheckPolicy, InputKind, Sampling};
use heartwood_primitives::signing::offchain_message;
use heartwood_primitives::{AnyPublicKey, SchemeId};
use iceroot_sdk_core::Profile;
use iceroot_sdk_core::amount::{Amount, AssetId, FormatOptions};
use iceroot_sdk_core::profile::{Hrp, IdDevnetOptions};
use iceroot_sdk_id::amount::{
    ONE_ROOT, ROOT_DECIMALS, base_units_text, format_root, parse_asset_id, parse_base_units,
    parse_root, root_asset, to_wire,
};
use iceroot_sdk_id::{ChainProblem, Error, IdAddress, IdChain, MlDsaKey};
use zeroize::Zeroizing;

use common::{records, seed_of_label, text};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: mldsa::AfterAccept,
};

fn hrp_of(prefix: &str) -> Hrp {
    match prefix {
        "ice" => Hrp::Ice,
        "tice" => Hrp::Tice,
        other => panic!("prefix {other}"),
    }
}

fn address_of(hex_text: &str) -> IdAddress {
    IdAddress::from_bytes(hex::decode(hex_text).unwrap().try_into().unwrap())
}

// ---- addresses ---------------------------------------------------------------------------

#[test]
fn i01_address_operations_through_the_sdk_address_type() {
    let (mut from_key, mut encoded, mut parsed, mut refused) = (0, 0, 0, 0);
    for record in records("I01.jsonl") {
        let input = &record["input"];
        let output = &record["output"];
        match record["op"].as_str().unwrap() {
            "address_from_key" => {
                let public_key = AnyPublicKey::from_bytes(
                    SchemeId::MlDsa65,
                    &hex::decode(text(input, "public_key")).unwrap(),
                )
                .unwrap();
                let address = IdAddress::from_public_key(&public_key);
                assert_eq!(hex::encode(address.as_bytes()), text(output, "address"));
                assert_eq!(address.to_text(Hrp::Ice), text(output, "text_mainnet"));
                assert_eq!(address.to_text(Hrp::Tice), text(output, "text_other"));
                // A key with a known seed gives the same address through the SDK key type.
                if let Some(label) = input["seed"].as_str() {
                    let seed = hex::decode(seed_of_label(label)).unwrap();
                    let key = MlDsaKey::from_seed_bytes(&seed).unwrap();
                    assert_eq!(key.address(), address, "{label}");
                }
                from_key += 1;
            }
            "address_text_encode" => {
                let address = address_of(text(input, "address"));
                assert_eq!(
                    address.to_text(hrp_of(text(input, "prefix"))),
                    text(output, "text"),
                    "{}",
                    record["note"]
                );
                encoded += 1;
            }
            "address_text_parse" => {
                let hrp = hrp_of(text(input, "network_prefix"));
                match IdAddress::parse(text(input, "text"), hrp) {
                    Ok(address) => {
                        assert_eq!(hex::encode(address.as_bytes()), text(output, "address"));
                        // What parses prints back in lower case, whatever case it came in.
                        assert_eq!(
                            address.to_text(hrp),
                            text(input, "text").to_ascii_lowercase()
                        );
                        parsed += 1;
                    }
                    Err(Error::Address(error)) => {
                        assert_eq!(error.code(), text(output, "refusal"), "{}", record["note"]);
                        refused += 1;
                    }
                    Err(other) => panic!("{}: {other:?}", record["note"]),
                }
            }
            _ => {}
        }
    }
    assert_eq!((from_key, encoded, parsed, refused), (36, 22, 23, 30));
}

#[test]
fn i01_bip350_strings_are_judged_the_same_by_the_address_parser() {
    // The valid and invalid strings of BIP-350 are not addresses (other prefixes and lengths),
    // but a string the Bech32m layer refuses is refused by the address parser with the same code.
    let (mut accepted, mut refused) = (0, 0);
    for record in records("I01.jsonl") {
        if record["op"] != "bech32m_decode" {
            continue;
        }
        let input = text(&record["input"], "text");
        let result = IdAddress::parse(input, Hrp::Tice);
        let output = &record["output"];
        match output["refusal"].as_str() {
            Some(code) => {
                match result {
                    Err(Error::Address(error)) => {
                        // A prefix that is neither of ours is reported after the checksum, never
                        // before: the code is the Bech32m layer's whenever that layer refuses.
                        assert_eq!(error.code(), code, "{input}");
                    }
                    other => panic!("{input}: {other:?}"),
                }
                refused += 1;
            }
            None => {
                // The text is valid Bech32m. It is an address of this network only with the
                // prefix `tice` and 52 symbols; with the prefix `ice` it is the other network's,
                // with any other prefix it is not in the address format.
                let hrp = text(output, "hrp");
                match (hrp, result) {
                    ("tice", Ok(_)) => {}
                    ("ice", Err(Error::Address(error))) => {
                        assert_eq!(error.code(), "wrong_network", "{input}");
                    }
                    (_, Err(Error::Address(error))) => {
                        assert_eq!(error.code(), "bad_format", "{input}");
                    }
                    (_, other) => panic!("{input}: {other:?}"),
                }
                accepted += 1;
            }
        }
    }
    assert_eq!((accepted + refused), 25);
    assert!(accepted > 0 && refused > 0);
}

#[test]
fn an_address_is_written_for_one_network_and_read_back_only_there() {
    let key = MlDsaKey::from_seed(Zeroizing::new([7; 32]));
    let address = key.address();
    let tice = address.to_text(Hrp::Tice);
    let ice = address.to_text(Hrp::Ice);
    assert!(tice.starts_with("tice1") && tice.len() == 63);
    assert!(ice.starts_with("ice1") && ice.len() == 62);
    assert_eq!(IdAddress::parse(&tice, Hrp::Tice).unwrap(), address);
    assert_eq!(IdAddress::parse(&ice, Hrp::Ice).unwrap(), address);
    assert_eq!(
        IdAddress::parse(&tice.to_ascii_uppercase(), Hrp::Tice).unwrap(),
        address
    );
    // The other network's prefix is a refusal of its own.
    match IdAddress::parse(&tice, Hrp::Ice) {
        Err(Error::Address(error)) => assert_eq!(error.code(), "wrong_network"),
        other => panic!("{other:?}"),
    }
    // A Base58Check address of today's formats is not an address here: it mixes letter cases,
    // which is the first refusal of the specification's order.
    match IdAddress::parse("D5cYQjCFVMkaFZ8CG1n6CRNFyJUyFkXaTH", Hrp::Tice) {
        Err(Error::Address(error)) => assert_eq!(error.code(), "mixed_case"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn addresses_follow_the_profile() {
    let id = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
    let address = IdAddress::from_bytes([3; 32]);
    let text = address.to_text_for(&id).unwrap();
    assert!(text.starts_with("tice1"));
    assert_eq!(IdAddress::parse_for(&id, &text).unwrap(), address);
}

#[test]
fn the_debug_form_shows_the_bytes_and_the_zero_address_text_is_specified() {
    assert_eq!(
        IdAddress::ZERO.to_text(Hrp::Ice),
        "ice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdauwdc"
    );
    assert_eq!(
        IdAddress::ZERO.to_text(Hrp::Tice),
        "tice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mcvt"
    );
    assert_eq!(
        format!("{:?}", IdAddress::from_bytes([0xab; 32])),
        format!("IdAddress({})", "ab".repeat(32))
    );
}

// ---- amounts -----------------------------------------------------------------------------

#[test]
fn i14_amount_text_and_asset_ids_through_the_sdk_functions() {
    let (mut parsed, mut refused, mut formatted, mut assets, mut constants) = (0, 0, 0, 0, 0);
    for record in records("I14.jsonl") {
        let input = &record["input"];
        let output = &record["output"];
        match record["op"].as_str().unwrap() {
            "amount_text_parse" => match parse_base_units(text(input, "text")) {
                Ok(amount) => {
                    assert_eq!(amount.base_units().to_string(), text(output, "amount"));
                    parsed += 1;
                }
                Err(Error::Amount(error)) => {
                    assert_eq!(error.code(), text(output, "refusal"), "{input}");
                    refused += 1;
                }
                Err(other) => panic!("{input}: {other:?}"),
            },
            "amount_text_format" => {
                let amount = Amount::from_base_units(text(input, "amount").parse().unwrap());
                assert_eq!(base_units_text(amount), text(output, "text"));
                assert_eq!(
                    hex::encode(to_wire(amount).to_le_bytes()),
                    text(output, "le16")
                );
                assert_eq!(parse_base_units(&base_units_text(amount)).unwrap(), amount);
                formatted += 1;
            }
            "asset_id_parse" => match parse_asset_id(text(input, "text")) {
                Ok(asset) => {
                    assert_eq!(hex::encode(asset.to_bytes()), text(output, "asset_id"));
                    assert_eq!(asset.is_root(), output["is_root"].as_bool().unwrap());
                    assets += 1;
                }
                Err(Error::Asset(error)) => {
                    assert_eq!(error.code(), text(output, "refusal"), "{input}");
                    assets += 1;
                }
                Err(other) => panic!("{input}: {other:?}"),
            },
            "root_constants" => {
                assert_eq!(
                    hex::encode(root_asset().to_bytes()),
                    text(output, "asset_id")
                );
                assert_eq!(
                    u64::from(ROOT_DECIMALS),
                    output["decimals"].as_u64().unwrap()
                );
                assert_eq!(ONE_ROOT.base_units().to_string(), text(output, "one_root"));
                let supply = parse_root(text(output, "supply_root")).unwrap();
                assert_eq!(supply.base_units().to_string(), text(output, "supply"));
                constants += 1;
            }
            other => panic!("operation {other}"),
        }
    }
    assert_eq!(
        (parsed, refused, formatted, assets, constants),
        (11, 28, 17, 12, 1)
    );
}

#[test]
fn display_text_is_eighteen_decimals_and_the_two_texts_differ() {
    let plain = FormatOptions::default();
    assert_eq!(parse_root("1").unwrap(), ONE_ROOT);
    assert_eq!(
        parse_root("1.5").unwrap().base_units(),
        1_500_000_000_000_000_000
    );
    assert_eq!(parse_root("0.000000000000000001").unwrap().base_units(), 1);
    assert_eq!(
        format_root(Amount::from_base_units(1), plain),
        "0.000000000000000001"
    );
    assert_eq!(format_root(ONE_ROOT, plain), "1");
    // 100,000,000 ROOT, the genesis supply, and the largest amount, both fit in 128 bits.
    assert_eq!(
        parse_root("100000000").unwrap().base_units(),
        100_000_000 * 10u128.pow(18)
    );
    assert_eq!(
        format_root(Amount::from_base_units(u128::MAX), plain),
        "340282366920938463463.374607431768211455"
    );
    assert_eq!(
        parse_root("340282366920938463463.374607431768211455").unwrap(),
        Amount::from_base_units(u128::MAX)
    );
    // Display text: a ninteenth decimal and a value above 128 bits are refused.
    assert!(parse_root("0.0000000000000000001").is_err());
    assert!(parse_root("340282366920938463463.374607431768211456").is_err());
    // The wire's base-unit text has no point: the same words are refused there.
    assert!(parse_base_units("1.5").is_err());
    assert!(parse_base_units("01").is_err());
    assert_eq!(
        base_units_text(parse_root("1.5").unwrap()),
        "1500000000000000000"
    );
    // An amount keeps all its bits across the conversion to Heartwood's value.
    let large = Amount::from_base_units((1u128 << 100) + 12345);
    assert_eq!(to_wire(large).units(), large.base_units());
}

#[test]
fn root_is_the_zero_asset_and_the_strict_asset_text_is_lower_case() {
    assert_eq!(root_asset(), AssetId::ROOT);
    assert!(parse_asset_id(&"00".repeat(32)).unwrap().is_root());
    assert!(parse_asset_id(&"AB".repeat(32)).is_err());
}

// ---- chain identity ----------------------------------------------------------------------

const GENESIS: &str = "9b8f2c4e1d7a63508fe1c2b4a69d3057e8c1f4a2b6d90357ac1e8f2d4b6a7c35";

fn network_json(chain_id: u64, hrp: &str, genesis: Option<&str>, slip44: u32) -> String {
    let genesis = genesis.map_or("null".to_owned(), |hash| format!("\"{hash}\""));
    format!(
        r#"{{"name":"iceroot-devnet","chainId":{chain_id},"hrp":"{hrp}","genesisHash":{genesis},"epoch":"2026-01-01T00:00:00Z","token":{{"symbol":"ROOT","decimals":18}},"slip44":{slip44}}}"#
    )
}

fn profile() -> Profile {
    Profile::id_devnet(IdDevnetOptions::default()).unwrap()
}

fn problem(result: Result<IdChain, Error>) -> ChainProblem {
    match result {
        Err(Error::Chain(problem)) => problem,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_first_load_pins_the_chain_and_a_later_load_of_another_chain_is_refused() {
    let json = network_json(27668, "tice", Some(GENESIS), 1);
    let chain = IdChain::load(&profile(), &json).unwrap();
    assert_eq!(chain.chain_id(), 27668);
    assert_eq!(chain.name(), "iceroot-devnet");
    assert_eq!(chain.hrp(), Hrp::Tice);
    assert_eq!(hex::encode(chain.genesis_hash().unwrap()), GENESIS);
    // The pinned profile carries the identity in its own fields.
    let pinned = chain.profile().clone();
    assert_eq!(pinned.chain().chain_id.as_deref(), Some("27668"));
    assert_eq!(pinned.chain().genesis_hash.as_deref(), Some(GENESIS));
    assert_eq!(IdChain::load(&pinned, &json).unwrap(), chain);
    // Another chain id, then the same chain id with another genesis, are refused.
    let other_id = network_json(17668, "tice", Some(GENESIS), 1);
    assert_eq!(
        problem(IdChain::load(&pinned, &other_id)),
        ChainProblem::ChainId {
            expected: 27668,
            actual: 17668
        }
    );
    let other_genesis = "01".repeat(32);
    let again = network_json(27668, "tice", Some(&other_genesis), 1);
    assert_eq!(
        problem(IdChain::load(&pinned, &again)).as_str(),
        "genesis-hash"
    );
    // A network that has no genesis yet cannot be the pinned chain.
    let none = network_json(27668, "tice", None, 1);
    assert_eq!(
        problem(IdChain::load(&pinned, &none)),
        ChainProblem::NoGenesis
    );
}

#[test]
fn the_loader_and_the_profile_agree_on_the_chain_id_range() {
    for chain_id in [1, 27668, u64::MAX] {
        let json = network_json(chain_id, "tice", Some(GENESIS), 1);
        let chain = IdChain::load(&profile(), &json).unwrap();
        assert_eq!(
            chain.profile().chain().pinned_chain_id(),
            Ok(Some(chain_id))
        );
    }
    // The file's own rule: 0 is not a chain id.
    assert!(matches!(
        IdChain::load(&profile(), &network_json(0, "tice", Some(GENESIS), 1)),
        Err(Error::Network(_))
    ));
}

#[test]
fn a_network_without_genesis_pins_the_chain_id_and_the_genesis_is_pinned_once_it_exists() {
    let early = IdChain::load(&profile(), &network_json(27668, "tice", None, 1)).unwrap();
    let pinned = early.profile().clone();
    assert_eq!(pinned.chain().pinned_chain_id(), Ok(Some(27668)));
    assert_eq!(pinned.chain().pinned_genesis_hash(), Ok(None));
    let later = IdChain::load(&pinned, &network_json(27668, "tice", Some(GENESIS), 1)).unwrap();
    assert_eq!(
        later.profile().chain().genesis_hash.as_deref(),
        Some(GENESIS)
    );
    // Once pinned, a network without the genesis is refused.
    assert_eq!(
        problem(IdChain::load(
            later.profile(),
            &network_json(27668, "tice", None, 1)
        )),
        ChainProblem::NoGenesis
    );
}

#[test]
fn the_profile_and_the_network_must_agree_on_prefix_and_coin_type() {
    let mainnet = network_json(7668, "ice", Some(GENESIS), 1);
    assert_eq!(
        problem(IdChain::load(&profile(), &mainnet)).as_str(),
        "prefix"
    );
    let coin = network_json(27668, "tice", Some(GENESIS), 2);
    assert_eq!(
        problem(IdChain::load(&profile(), &coin)),
        ChainProblem::CoinType {
            expected: 1,
            actual: 2
        }
    );
    // A network file with an old key is refused by Heartwood's strict reader.
    let old =
        r#"{"name":"x","networkByte":90,"chainId":1,"hrp":"tice","epoch":"2026-01-01T00:00:00Z"}"#;
    match IdChain::load(&profile(), old) {
        Err(Error::Network(error)) => assert_eq!(error.code(), "renamed_key"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn mainnets_chain_id_is_taken_with_mainnets_prefix_only() {
    // A test network that gives itself mainnet's identity: its signatures would be valid there.
    let posing = network_json(7668, "tice", Some(GENESIS), 1);
    let refused = ChainProblem::Prefix {
        expected: "ice",
        actual: "tice",
    };
    let pinned = profile().with_chain_id("7668").unwrap();
    for profile in [profile(), pinned] {
        assert_eq!(problem(IdChain::load(&profile, &posing)), refused);
    }
    // The same without a genesis, which would be pinned later.
    let early = network_json(7668, "tice", None, 1);
    assert_eq!(problem(IdChain::load(&profile(), &early)), refused);
    // With its own prefix it is taken, and so is the public testnet.
    let rehearsal = Profile::id_offline("7668", GENESIS, Hrp::Ice).unwrap();
    let own = network_json(7668, "ice", Some(GENESIS), 1);
    assert_eq!(IdChain::load(&rehearsal, &own).unwrap().chain_id(), 7668);
    let testnet = network_json(17668, "tice", Some(GENESIS), 1);
    assert_eq!(
        IdChain::load(&profile(), &testnet).unwrap().chain_id(),
        17668
    );
}

#[test]
fn the_signing_scope_is_the_chain_id_and_the_genesis_hash() {
    let chain = IdChain::load(&profile(), &network_json(27668, "tice", Some(GENESIS), 1)).unwrap();
    let scope = chain.signing_scope().unwrap();
    assert_eq!(scope.chain.chain_id, 27668);
    assert_eq!(hex::encode(scope.chain.genesis_hash), GENESIS);
    assert_eq!(scope.chain.hrp, WireHrp::Tice);
    // A message signed under the scope carries the chain id (8 bytes, little-endian) and the
    // genesis hash before its digest, and verifies under the signing key.
    let key = MlDsaKey::from_seed(Zeroizing::new([9; 32]));
    let message = offchain_message(&scope.chain, scope.context, "sign in to the app");
    let bytes = message.as_bytes();
    let end = bytes.len();
    assert_eq!(bytes[end - 72..end - 64], 27668u64.to_le_bytes());
    assert_eq!(hex::encode(&bytes[end - 64..end - 32]), GENESIS);
    let signature = key.sign(&message).unwrap();
    mldsa::selftest::run().unwrap();
    assert!(mldsa::verify(
        &POLICY,
        InputKind::Transaction,
        key.public_key(),
        bytes,
        &signature
    ));
    // A network with no genesis has no scope.
    let early = IdChain::load(&profile(), &network_json(27668, "tice", None, 1)).unwrap();
    assert!(early.profile().chain().genesis_hash.is_none());
    assert_eq!(
        match early.signing_scope() {
            Err(Error::Chain(problem)) => problem,
            other => panic!("{other:?}"),
        },
        ChainProblem::NoGenesis
    );
}

#[test]
fn a_relay_is_held_to_the_chain_id_and_the_genesis_hash() {
    let chain = IdChain::load(&profile(), &network_json(27668, "tice", Some(GENESIS), 1)).unwrap();
    let genesis: [u8; 32] = hex::decode(GENESIS).unwrap().try_into().unwrap();
    chain.check_identity(27668, &genesis).unwrap();
    assert!(matches!(
        chain.check_identity(27669, &genesis),
        Err(Error::Chain(ChainProblem::ChainId { .. }))
    ));
    assert!(matches!(
        chain.check_identity(27668, &[1; 32]),
        Err(Error::Chain(ChainProblem::GenesisHash { .. }))
    ));
    // Addresses are read and written with the network's prefix.
    let address = IdAddress::from_bytes([4; 32]);
    let text = chain.address_text(&address);
    assert!(text.starts_with("tice1"));
    assert_eq!(chain.parse_address(&text).unwrap(), address);
    assert!(chain.parse_address(&address.to_text(Hrp::Ice)).is_err());
}
