//! The derivation of ML-DSA-65 seeds against the reference (`derive.py` of Heartwood's
//! specification tools): the published vectors W0 to W2, and the public development seed fixture
//! (three allocation accounts, and the account, consensus and node seeds of 53 validators)
//! recomputed from its phrase.

// Tests may panic on a broken vector or fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use iceroot_sdk_core::derivation::DerivationPath;
use iceroot_sdk_core::phrase::Mnemonic;
use iceroot_sdk_core::profile::{IdDevnetOptions, Profile};
use iceroot_sdk_core::{AccountOptions, Error as CoreError};
use iceroot_sdk_id::derive::{HARDENED, parse_path, seed_at, seed_at_bytes};
use iceroot_sdk_id::error::PathProblem;
use iceroot_sdk_id::{Error, IdAccount, MlDsaKey};

use common::{fixture, text, vectors_dir};

// The published vectors W0 to W2 of the wallet derivation, as the reference states them: the all-zero entropy phrase with the empty passphrase.
const W0_SEED: &str = "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70\
                       5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840";
const W0_MASTER_K: &str = "c0986540a85591a12b8ce6de0d311e77073e46e61cba8ac9a48729ad057a29ec";
const W1_XI: &str = "56e7e31d79d82ab9109f066c554eebe031b02ff11ed3f5cef42622c2ccd08e29";
const W2_XI: &str = "4512f6bbb5433afe3a56628ac749effed73bc097fdd8058f1b648054e4a386bb";

fn w0_phrase() -> Mnemonic {
    let text = format!("{}art", "abandon ".repeat(23));
    Mnemonic::parse(&text).unwrap()
}

fn id_profile() -> Profile {
    Profile::id_devnet(IdDevnetOptions::default()).unwrap()
}

fn at(seed: &iceroot_sdk_core::phrase::Seed, path: &str) -> String {
    hex::encode(
        seed_at(seed, &parse_path(path).unwrap())
            .unwrap()
            .as_slice(),
    )
}

/// Whether `account`'s key is the key of the 32-byte seed in `seed_hex`.
fn is_key_of(account: &IdAccount, seed_hex: &str) -> bool {
    let expected = MlDsaKey::from_seed_bytes(&hex::decode(seed_hex).unwrap()).unwrap();
    account.key().public_key() == expected.public_key()
}

#[test]
fn w0_to_w2() {
    let phrase = w0_phrase();
    let seed = phrase.seed("").unwrap();
    assert_eq!(hex::encode(seed.as_bytes()), W0_SEED);
    // No steps: the master node's key.
    assert_eq!(
        hex::encode(seed_at(&seed, &[]).unwrap().as_slice()),
        W0_MASTER_K
    );
    assert_eq!(at(&seed, "m/44'/1'/0'/0'/0'"), W1_XI);
    assert_eq!(at(&seed, "m/44'/1'/0'/0'/1'"), W2_XI);
    // `h` marks a hardened step as well as the apostrophe.
    assert_eq!(at(&seed, "m/44h/1h/0h/0h/1h"), W2_XI);
}

#[test]
fn the_account_at_account_zero_is_w1_and_w2() {
    let phrase = w0_phrase();
    let account = |index| {
        let options = AccountOptions {
            account: 0,
            index,
            passphrase: "",
        };
        IdAccount::from_phrase(&id_profile(), &phrase, &options).unwrap()
    };
    assert!(is_key_of(&account(0), W1_XI));
    assert!(is_key_of(&account(1), W2_XI));
    assert_eq!(account(1).path().to_string(), "m/44'/1'/0'/0'/1'");
}

#[test]
fn a_passphrase_gives_other_keys() {
    let phrase = w0_phrase();
    let with = |passphrase| {
        let options = AccountOptions {
            account: 0,
            index: 0,
            passphrase,
        };
        IdAccount::from_phrase(&id_profile(), &phrase, &options).unwrap()
    };
    assert_ne!(with("").key().public_key(), with("x").key().public_key());
    assert_eq!(with("x").address(), with("x").address());
}

#[test]
fn the_development_fixture_is_recomputed_bit_for_bit() {
    let phrase_text =
        std::fs::read_to_string(vectors_dir().join("devnet-fixtures/devnet-phrase.txt")).unwrap();
    let phrase = Mnemonic::parse(phrase_text.trim()).unwrap();
    assert_eq!(phrase.word_count(), 24);
    let seed = phrase.seed("").unwrap();
    let fixture = fixture();
    assert_eq!(fixture["format"], "idref-devnet-seeds/1");
    assert_eq!(fixture["coinType"], 1);

    let mut checked = 0;
    let mut all = Vec::new();

    // The three allocation accounts at m/44'/1'/0'/0'/i'.
    let accounts = fixture["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 3);
    for (i, account) in accounts.iter().enumerate() {
        let path = format!("m/44'/1'/0'/0'/{i}'");
        assert_eq!(text(account, "path"), path);
        assert_eq!(at(&seed, &path), text(account, "seed"), "account {i}");
        all.push(text(account, "seed").to_owned());
        checked += 1;
    }

    // The 53 validators: the account key at m/44'/1'/0'/0'/(3+i)', the consensus key at
    // m/44'/1'/1002'/i' and the node key at m/44'/1'/1003'/i'.
    let validators = fixture["validators"].as_array().unwrap();
    assert_eq!(validators.len(), 53);
    for (i, validator) in validators.iter().enumerate() {
        let name = format!(
            "validator{}{}",
            char::from(b'a' + (i / 26) as u8),
            char::from(b'a' + (i % 26) as u8)
        );
        assert_eq!(text(validator, "name"), name);
        let paths = [
            (
                "account",
                format!("m/44'/1'/0'/0'/{}'", 3 + i),
                "accountPath",
            ),
            ("consensus", format!("m/44'/1'/1002'/{i}'"), "consensusPath"),
            ("node", format!("m/44'/1'/1003'/{i}'"), "nodePath"),
        ];
        for (role, path, path_field) in paths {
            assert_eq!(text(validator, path_field), path, "{name} {role}");
            assert_eq!(at(&seed, &path), text(validator, role), "{name} {role}");
            all.push(text(validator, role).to_owned());
            checked += 1;
        }
    }
    assert_eq!(checked, 3 + 53 * 3);

    // Every seed is different from every other.
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 3 + 53 * 3);

    // The account keys also come out of the account API: allocation account i is account 0 at
    // index i, and validator i's account key is account 0 at index 3 + i.
    let account_at = |index: u32| {
        let options = AccountOptions {
            account: 0,
            index,
            passphrase: "",
        };
        IdAccount::from_phrase(&id_profile(), &phrase, &options).unwrap()
    };
    for (i, account) in accounts.iter().enumerate() {
        let made = account_at(i as u32);
        assert!(is_key_of(&made, text(account, "seed")), "account {i}");
    }
    for (i, validator) in validators.iter().enumerate() {
        let made = account_at(3 + i as u32);
        assert!(
            is_key_of(&made, text(validator, "account")),
            "validator {i}"
        );
    }
}

#[test]
fn a_path_is_hardened_throughout() {
    assert_eq!(
        parse_path("m/44'/1'/0'/0'/0'").unwrap(),
        [44 | HARDENED, 1 | HARDENED, HARDENED, HARDENED, HARDENED]
    );
    assert_eq!(parse_path("m"), Err(PathProblem::Shape));
    assert_eq!(parse_path("44'/1'"), Err(PathProblem::Shape));
    assert_eq!(parse_path("m/44'/1/0'"), Err(PathProblem::NotHardened));
    assert_eq!(parse_path("m//0'"), Err(PathProblem::NotHardened));
    assert_eq!(parse_path("m/'"), Err(PathProblem::Step));
    assert_eq!(parse_path("m/2147483648'"), Err(PathProblem::Step));
    assert_eq!(parse_path("m/x'"), Err(PathProblem::Step));
    assert_eq!(parse_path("m/2147483647'").unwrap(), [u32::MAX]);
    // The derivation itself refuses a step that is not hardened.
    assert!(matches!(
        seed_at_bytes(&[0; 64], &[44]),
        Err(Error::Path(PathProblem::NotHardened))
    ));
}

#[test]
fn no_phrase_of_fewer_than_eighteen_words_can_make_an_account() {
    // Accounts take a checked phrase, and a valid phrase of 12 or 15 words is not accepted as one.
    let twelve = format!("{}about", "abandon ".repeat(11));
    assert!(matches!(
        Mnemonic::parse(&twelve),
        Err(CoreError::PhraseTooShort { words: 12, .. })
    ));
    let fifteen = iceroot_sdk_core::phrase::bip39::entropy_to_mnemonic(&[0u8; 20]).unwrap();
    assert_eq!(fifteen.split(' ').count(), 15);
    assert!(matches!(
        Mnemonic::parse(&fifteen),
        Err(CoreError::PhraseTooShort { words: 15, .. })
    ));
    assert!(Mnemonic::from_entropy(&[0x11; 16]).is_err());
    // Phrases of 18, 21 and 24 words make accounts.
    for length in [24, 28, 32] {
        let phrase = Mnemonic::from_entropy(&vec![0x11; length]).unwrap();
        let options = AccountOptions {
            account: 0,
            index: 0,
            passphrase: "",
        };
        assert!(IdAccount::from_phrase(&id_profile(), &phrase, &options).is_ok());
    }
}

#[test]
fn the_coin_type_is_a_step_of_the_path() {
    let phrase = w0_phrase();
    let options = AccountOptions {
        account: 0,
        index: 0,
        passphrase: "",
    };
    let profile = id_profile();
    let account = IdAccount::from_phrase(&profile, &phrase, &options).unwrap();
    assert_eq!(account.path().coin_type(), profile.coin_type());
    // Another coin type (the profile of mainnet will have one) gives another key, at the path
    // that names it.
    let mainnet_like = DerivationPath::new(1034, 0, 0).unwrap();
    let other = IdAccount::from_phrase_at(&phrase, &mainnet_like, "").unwrap();
    assert_eq!(other.path().to_string(), "m/44'/1034'/0'/0'/0'");
    assert_ne!(other.key().public_key(), account.key().public_key());
    let seed = phrase.seed("").unwrap();
    assert!(is_key_of(&other, &at(&seed, "m/44'/1034'/0'/0'/0'")));
    // The same path through the profile's way gives the profile's account.
    let same = DerivationPath::new(profile.coin_type(), 0, 0).unwrap();
    let again = IdAccount::from_phrase_at(&phrase, &same, "").unwrap();
    assert_eq!(again.key().public_key(), account.key().public_key());
}

#[test]
fn the_numbers_stay_below_two_to_the_31() {
    let phrase = w0_phrase();
    let too_big = AccountOptions {
        account: 1 << 31,
        index: 0,
        passphrase: "",
    };
    assert!(matches!(
        IdAccount::from_phrase(&id_profile(), &phrase, &too_big),
        Err(Error::Core(CoreError::InvalidPath { .. }))
    ));
}

#[test]
fn the_id_profile_is_the_one_set_of_formats_the_account_code_is_written_for() {
    use iceroot_sdk_core::profile::{Backend, KeyScheme, Stage};
    // `IdAccount::from_phrase` and `IdChain::from_network` match these three values without a
    // wildcard arm, so this test and the build stop together when one of the enums grows.
    let profile = id_profile();
    assert_eq!(
        (profile.backend(), profile.stage(), profile.key_scheme()),
        (Backend::IceRoot, Stage::Id, KeyScheme::Slip10MlDsa65)
    );
    let account = IdAccount::from_phrase(&profile, &w0_phrase(), &AccountOptions::default());
    assert!(account.is_ok());
}
