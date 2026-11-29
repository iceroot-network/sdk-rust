//! The wallet's rules, called as the commands call them: the password rule, the presets, the
//! memory ceiling, no move to weaker parameters, and a keystore that is opened again before it
//! is trusted. Argon2id at the desktop preset is slow on purpose, so a few tests carry several
//! checks.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use iceroot_sdk::Profile;
use iceroot_sdk::keystore::{self, Params, Payload, Preset};
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk::profile::IdDevnetOptions;
use serde_json::json;

use super::*;

const PHRASE: &str =
    include_str!("../../../../vectors/heartwood/id/devnet-fixtures/devnet-phrase.txt");
const PASSWORD: &str = "correct horse battery";

fn secret(text: &str) -> Secret {
    serde_json::from_value(json!(text.as_bytes())).unwrap()
}

fn profile() -> Profile {
    Profile::id_devnet(IdDevnetOptions::default()).unwrap()
}

fn header_of(text: &str) -> Params {
    let bytes = keystore::dearmor(text).unwrap();
    keystore::inspect(&bytes).unwrap().params()
}

/// A keystore of the fixture phrase at `params`, written by the keystore crate directly.
fn keystore_at(params: Params) -> String {
    keystore_at_under(params, PASSWORD)
}

fn keystore_at_under(params: Params, password: &str) -> String {
    let mnemonic = Mnemonic::parse(PHRASE.trim()).unwrap();
    let payload = Payload::bip39_entropy(mnemonic.entropy()).unwrap();
    keystore::armor(&keystore::encrypt(&payload, password, params).unwrap())
}

#[test]
fn a_new_phrase_is_shown_once_sealed_by_its_number_and_the_password_rule_is_native() {
    let state = Iceroot::default();
    let page = state.page("main", "main");
    let number = phrase_new(&state, &page).unwrap();
    let words = phrase_words(&state, "main", number).unwrap();
    assert_eq!(words.0.split(' ').count(), 24);
    assert_eq!(
        phrase_words(&state, "main", number).unwrap_err().code(),
        "AlreadyShown"
    );
    // Another webview has no such phrase.
    assert_eq!(
        phrase_words(&state, "other", number).unwrap_err().code(),
        "KeyReleased"
    );
    // 11 characters, however many bytes: refused before any work, and the phrase is kept.
    let held = state.copy_phrase("main", number).unwrap();
    for short in ["elevenchars", "ééééééééééé", ""] {
        let refused = seal(&profile(), &held, &secret(short)).unwrap_err();
        assert_eq!(refused.code(), "InvalidPassword");
    }
    // 12 characters of two bytes each are 12 characters.
    let sealed = seal(&profile(), &held, &secret(PASSWORD)).unwrap();
    assert_eq!(header_of(&sealed.keystore), WRITTEN.params());
    assert!(sealed.address.starts_with("tice1"));
    let shown = serde_json::to_string(&sealed).unwrap();
    assert!(!shown.contains(held.phrase()) && !shown.contains(PASSWORD));
    // A lock drops the held phrase.
    state.lock_wallets("main");
    assert_eq!(
        state.copy_phrase("main", number).unwrap_err().code(),
        "KeyReleased"
    );
}

#[test]
fn a_typed_phrase_is_sealed_at_the_desktop_preset_and_opens_only_to_its_own_address() {
    let sealed = seal_typed(&profile(), secret(PHRASE.trim()), &secret(PASSWORD)).unwrap();
    assert_eq!(header_of(&sealed.keystore), WRITTEN.params());
    // The keystore opens to that address, at that index, with that password.
    let key = derive(
        &profile(),
        &sealed.keystore,
        secret(PASSWORD),
        0,
        &sealed.address,
    )
    .unwrap();
    assert_eq!(
        key.address(hrp_of(&profile()).unwrap()).unwrap(),
        sealed.address
    );
    // A wrong password gives the stable refusal, another address is another wallet, and a wrong
    // index is another address.
    assert_eq!(
        derive(
            &profile(),
            &sealed.keystore,
            secret("not the password"),
            0,
            &sealed.address
        )
        .err()
        .unwrap()
        .code(),
        "WrongPasswordOrCorrupt"
    );
    assert_eq!(
        derive(
            &profile(),
            &sealed.keystore,
            secret(PASSWORD),
            1,
            &sealed.address
        )
        .err()
        .unwrap()
        .code(),
        "WrongWallet"
    );
    // The words come back only behind the password and the saved address.
    let words = reveal(
        &profile(),
        &sealed.keystore,
        secret(PASSWORD),
        0,
        &sealed.address,
    )
    .unwrap();
    assert_eq!(&*words.0, PHRASE.trim());
    assert_eq!(
        reveal(
            &profile(),
            &sealed.keystore,
            secret(PASSWORD),
            0,
            &profile_other_address()
        )
        .unwrap_err()
        .code(),
        "WrongWallet"
    );
}

fn profile_other_address() -> String {
    "tice1notthisaddress".to_owned()
}

#[test]
fn a_keystore_whose_header_is_not_a_preset_is_refused_before_any_key_derivation() {
    // Valid for the format, and cheap, but not one of this wallet's three presets.
    let odd = keystore_at(Params::new(32 * 1024, 5, 4));
    for result in [
        derive(&profile(), &odd, secret(PASSWORD), 0, "x")
            .err()
            .unwrap(),
        reveal(&profile(), &odd, secret(PASSWORD), 0, "x").unwrap_err(),
        export(&odd, secret(PASSWORD)).unwrap_err(),
        restore(&profile(), &odd, secret(PASSWORD)).unwrap_err(),
    ] {
        assert_eq!(result.code(), "ParamsOutOfRange");
    }
}

#[test]
fn a_weaker_keystore_moves_up_and_is_opened_again_a_kept_one_and_an_export_move_as_they_should() {
    let web = keystore_at(Preset::Web.params());
    let restored = restore(&profile(), &web, secret(PASSWORD)).unwrap();
    assert!(restored.moved);
    assert_eq!(header_of(&restored.keystore), WRITTEN.params());
    // The moved keystore opens to the address restore reported.
    derive(
        &profile(),
        &restored.keystore,
        secret(PASSWORD),
        0,
        &restored.address,
    )
    .unwrap();
    // A keystore at this build's preset is kept byte for byte.
    let again = restore(&profile(), &restored.keystore, secret(PASSWORD)).unwrap();
    assert!(!again.moved);
    assert_eq!(again.keystore, restored.keystore);
    assert_eq!(again.address, restored.address);
    // The export for another wallet is the web preset and opens to the same address.
    let exported = export(&restored.keystore, secret(PASSWORD)).unwrap();
    assert_eq!(header_of(&exported), Preset::Web.params());
    let reopened = restore(&profile(), &exported, secret(PASSWORD)).unwrap();
    assert_eq!(reopened.address, restored.address);
}

#[test]
fn a_keystore_is_written_only_under_a_password_of_at_least_twelve_characters() {
    // A keystore opened with a short password (a file from another wallet) is read, never written
    // again: not exported and not moved to a stronger preset.
    let mnemonic = Mnemonic::parse(PHRASE.trim()).unwrap();
    let payload = Payload::bip39_entropy(mnemonic.entropy()).unwrap();
    let short = "short pass";
    let weak = keystore::armor(&keystore::encrypt(&payload, short, Preset::Web.params()).unwrap());
    assert_eq!(
        export(&weak, secret(short)).unwrap_err().code(),
        "InvalidPassword"
    );
    assert_eq!(
        restore(&profile(), &weak, secret(short))
            .unwrap_err()
            .code(),
        "InvalidPassword"
    );
    // At this build's preset nothing moves, so restore only reads.
    let strong = keystore::armor(&keystore::encrypt(&payload, short, WRITTEN.params()).unwrap());
    assert!(!restore(&profile(), &strong, secret(short)).unwrap().moved);
}

/// The desktop build opens a mobile or web keystore and keeps a desktop one; the mobile build's
/// rules are in the tests below.
#[cfg(not(feature = "mobile"))]
#[test]
fn the_desktop_build_writes_the_desktop_preset_and_opens_the_mobile_one() {
    assert_eq!(WRITTEN, Preset::Desktop);
    assert_eq!(ceiling_kib(), 256 * 1024);
    let mobile = keystore_at(Preset::Mobile.params());
    let restored = restore(&profile(), &mobile, secret(PASSWORD)).unwrap();
    assert!(restored.moved);
    assert_eq!(header_of(&restored.keystore), Preset::Desktop.params());
}

/// A new keystore is the mobile preset, the ceiling is its memory, a desktop-preset keystore is
/// refused before any key derivation by every command that opens one, and nothing it holds moves.
#[cfg(feature = "mobile")]
#[test]
fn the_mobile_build_writes_the_mobile_preset_and_refuses_a_desktop_keystore_before_any_derivation()
{
    assert_eq!(WRITTEN, Preset::Mobile);
    assert_eq!(ceiling_kib(), 128 * 1024);
    let sealed = seal_typed(&profile(), secret(PHRASE.trim()), &secret(PASSWORD)).unwrap();
    assert_eq!(header_of(&sealed.keystore), Preset::Mobile.params());
    // The desktop preset is a known preset and the right password, and still refused: with a wrong
    // password the code is the params refusal, so nothing was derived.
    let desktop = keystore_at(Preset::Desktop.params());
    for refused in [
        derive(&profile(), &desktop, secret("wrong password!"), 0, "x")
            .err()
            .unwrap(),
        reveal(&profile(), &desktop, secret("wrong password!"), 0, "x").unwrap_err(),
        export(&desktop, secret(PASSWORD)).unwrap_err(),
        restore(&profile(), &desktop, secret(PASSWORD)).unwrap_err(),
    ] {
        assert_eq!(refused.code(), "ParamsOutOfRange");
        assert!(!refused.message().contains(PASSWORD));
    }
}

/// A web keystore opens and moves UP to the mobile preset and is reopened; a mobile keystore is
/// kept byte for byte; the export for another wallet stays the web preset, whatever this build
/// writes.
#[cfg(feature = "mobile")]
#[test]
fn the_mobile_build_moves_a_web_keystore_up_never_down_and_exports_at_the_web_preset() {
    let web = keystore_at(Preset::Web.params());
    let restored = restore(&profile(), &web, secret(PASSWORD)).unwrap();
    assert!(restored.moved);
    assert_eq!(header_of(&restored.keystore), Preset::Mobile.params());
    derive(
        &profile(),
        &restored.keystore,
        secret(PASSWORD),
        0,
        &restored.address,
    )
    .unwrap();
    let kept = restore(&profile(), &restored.keystore, secret(PASSWORD)).unwrap();
    assert!(!kept.moved);
    assert_eq!(kept.keystore, restored.keystore);
    let exported = export(&restored.keystore, secret(PASSWORD)).unwrap();
    assert_eq!(header_of(&exported), Preset::Web.params());
    assert_eq!(
        restore(&profile(), &exported, secret(PASSWORD))
            .unwrap()
            .address,
        restored.address
    );
    // The words behind a mobile keystore are the real phrase (real code, not a mock).
    let words = reveal(
        &profile(),
        &restored.keystore,
        secret(PASSWORD),
        0,
        &restored.address,
    )
    .unwrap();
    assert_eq!(&*words.0, PHRASE.trim());
}

#[test]
fn a_short_multibyte_password_is_refused_on_the_move_path_and_the_keystore_is_not_moved() {
    // Six characters of two bytes each: 12 bytes, fewer than 12 characters. It opens the weak
    // keystore, but cannot protect a moved one (the rule runs on the password as typed, not on the
    // bytes the open overwrote).
    let short = "éééééé";
    let web = keystore_at_under(Preset::Web.params(), short);
    let refused = restore(&profile(), &web, secret(short)).unwrap_err();
    assert_eq!(refused.code(), "InvalidPassword");
    // A keystore already at this build's preset is kept, whatever the password length.
    let kept = keystore_at_under(WRITTEN.params(), short);
    let again = restore(&profile(), &kept, secret(short)).unwrap();
    assert!(!again.moved);
}
