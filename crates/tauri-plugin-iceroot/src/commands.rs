//! The plugin's commands: the SDK's TypeScript interface, natively.
//!
//! Each command reads the same arguments and writes the same answers as the WebAssembly module's
//! export of the same function, through the shared bindings (`iceroot-sdk-bindings`), so the
//! TypeScript guest code (`@iceroot-network/sdk/tauri`) converts them with the same code as the
//! WebAssembly wrapper. Bytes cross as lowercase hex, secrets as UTF-8 bytes, structured values as
//! JSON text; Solar keys stay in the plugin and cross as numbers ([`crate::state`]).
//!
//! Commands whose work is slow on purpose (the keystore's Argon2id) run on a blocking thread, so
//! the application's async runtime keeps serving other calls.

use iceroot_sdk::Profile;
use iceroot_sdk_bindings::legacy::{self, ProofKey};
use iceroot_sdk_bindings::{keystore, phrase, profile as profiles, vote};
use serde::Serialize;
use tauri::{Runtime, State, Webview, command};
use zeroize::Zeroizing;

use crate::codec::{Secret, SecretBytes, SecretText, from_hex, to_hex};
use crate::error::{Error, Result};
use crate::state::{Iceroot, Page};

/// Runs `f` on a blocking thread and waits for it.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|error| Error::argument(format!("the call did not complete: {error}")))?
}

fn profile(json: &str) -> Result<Profile> {
    Ok(profiles::from_json(json)?)
}

/// The page `webview` shows now, recorded with the window it is in.
fn page_of<R: Runtime>(state: &Iceroot, webview: &Webview<R>) -> Page {
    state.page(webview.label(), webview.window().label())
}

// ---- the plugin ---------------------------------------------------------------------------------

/// The plugin's version, and whether it was built with the test seams.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Version {
    plugin: &'static str,
    test_seams: bool,
}

/// The plugin's version.
#[command]
pub(crate) async fn version() -> Result<Version> {
    Ok(Version {
        plugin: env!("CARGO_PKG_VERSION"),
        test_seams: cfg!(feature = "test-seams"),
    })
}

// ---- profiles and phrases ----------------------------------------------------------------------

/// The capabilities of a profile (JSON), by name.
#[command]
pub(crate) async fn profile_capabilities(profile: String) -> Result<Vec<String>> {
    Ok(profiles::capabilities(&self::profile(&profile)?))
}

/// A new 24-word recovery phrase, to show the holder once to write down. The plugin's copy of the
/// answer is overwritten with zeros once it is written into the IPC message.
#[command]
pub(crate) async fn phrase_generate() -> Result<SecretText> {
    let mnemonic = phrase::generate_phrase()?;
    Ok(SecretText(Zeroizing::new(mnemonic.phrase().to_owned())))
}

/// What is wrong with `text` as a recovery phrase, in JSON.
#[command]
pub(crate) async fn phrase_check(text: Secret) -> Result<String> {
    Ok(phrase::check_phrase(text.into_string("the phrase")?))
}

// ---- the vote library -----------------------------------------------------------------------

/// One of the vote library's JSON functions, as the WebAssembly module's `voteCall`.
#[command]
pub(crate) async fn vote_call(
    operation: String,
    first: String,
    second: String,
    third: String,
) -> Result<String> {
    blocking(move || Ok(vote::vote_call(&operation, &first, &second, &third)?)).await
}

// ---- the keystore ---------------------------------------------------------------------------

/// A new keystore (hex) of a recovery phrase under a password.
#[command]
pub(crate) async fn keystore_encrypt(
    phrase: Secret,
    password: Secret,
    params: String,
) -> Result<String> {
    blocking(move || {
        let (mut phrase, mut password) = (phrase, password);
        let stored = keystore::keystore_encrypt(phrase.bytes_mut(), password.bytes_mut(), &params)?;
        Ok(to_hex(&stored))
    })
    .await
}

/// The recovery phrase a keystore holds, as UTF-8 bytes. The page that asks sees the phrase, so
/// the default permission set does not allow this command.
#[command]
pub(crate) async fn keystore_decrypt(
    keystore: String,
    password: Secret,
    max_memory_kib: Option<u32>,
) -> Result<SecretBytes> {
    let stored = from_hex(&keystore, "the keystore")?;
    blocking(move || {
        let mut password = password;
        let mnemonic =
            self::keystore::keystore_decrypt(&stored, password.bytes_mut(), max_memory_kib)?;
        Ok(SecretBytes(Zeroizing::new(
            mnemonic.phrase().as_bytes().to_vec(),
        )))
    })
    .await
}

/// A keystore's header, in JSON.
#[command]
pub(crate) async fn keystore_inspect(keystore: String) -> Result<String> {
    Ok(self::keystore::keystore_inspect(&from_hex(
        &keystore,
        "the keystore",
    )?)?)
}

/// The keystore encrypted again under a new password. `max_memory_kib` lowers the memory the old
/// keystore and the new parameters may ask for, as for `keystore_decrypt`.
#[command]
pub(crate) async fn keystore_change_password(
    keystore: String,
    old_password: Secret,
    new_password: Secret,
    params: String,
    max_memory_kib: Option<u32>,
) -> Result<String> {
    let stored = from_hex(&keystore, "the keystore")?;
    blocking(move || {
        let (mut old, mut new) = (old_password, new_password);
        let changed = self::keystore::keystore_change_password_with_bounds(
            &stored,
            old.bytes_mut(),
            new.bytes_mut(),
            &params,
            max_memory_kib,
        )?;
        Ok(to_hex(&changed))
    })
    .await
}

/// The keystore encrypted again under the same password with new parameters. `max_memory_kib`
/// as for `keystore_change_password`.
#[command]
pub(crate) async fn keystore_reencrypt(
    keystore: String,
    password: Secret,
    params: String,
    max_memory_kib: Option<u32>,
) -> Result<String> {
    let stored = from_hex(&keystore, "the keystore")?;
    blocking(move || {
        let mut password = password;
        let changed = self::keystore::keystore_reencrypt_with_bounds(
            &stored,
            password.bytes_mut(),
            &params,
            max_memory_kib,
        )?;
        Ok(to_hex(&changed))
    })
    .await
}

/// The text form of a keystore.
#[command]
pub(crate) async fn keystore_armor(keystore: String) -> Result<String> {
    Ok(self::keystore::keystore_armor(&from_hex(
        &keystore,
        "the keystore",
    )?))
}

/// The bytes (hex) of a keystore's text form.
#[command]
pub(crate) async fn keystore_dearmor(text: String) -> Result<String> {
    Ok(to_hex(&self::keystore::keystore_dearmor(&text)?))
}

/// Checks keystore parameters (JSON) against the format's bounds.
#[command]
pub(crate) async fn keystore_check_params(
    params: String,
    max_memory_kib: Option<u32>,
) -> Result<()> {
    Ok(self::keystore::keystore_check_params(
        &params,
        max_memory_kib,
    )?)
}

/// Whether keystore parameters are weaker than others.
#[command]
pub(crate) async fn keystore_is_weaker(params: String, than: String) -> Result<bool> {
    Ok(self::keystore::keystore_is_weaker(&params, &than)?)
}

// ---- ownership proofs -----------------------------------------------------------------------

/// One of the ownership proof functions, as the WebAssembly module's `ownershipCall`.
#[command]
pub(crate) async fn ownership_call(
    operation: String,
    first: String,
    second: String,
    now_ms: f64,
) -> Result<String> {
    Ok(legacy::ownership_call(&operation, &first, &second, now_ms)?)
}

/// A Solar key the plugin holds, as the webview sees it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofKeyInfo {
    key: u64,
    address: String,
    public_key: String,
}

/// The Solar key of a passphrase, held by the plugin.
#[command]
pub(crate) async fn proof_key_from_passphrase<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Iceroot>,
    passphrase: Secret,
) -> Result<ProofKeyInfo> {
    // The page the call came from is read first: a key made after the page went away is dropped.
    let page = page_of(&state, &webview);
    let mut passphrase = passphrase;
    let key = ProofKey::from_passphrase(passphrase.bytes_mut())?;
    let address = key.address()?;
    let public_key = key.public_key()?;
    Ok(ProofKeyInfo {
        key: state.add_proof_key(&page, key)?,
        address,
        public_key,
    })
}

/// An ownership proof (JSON) signed with a Solar key the plugin holds.
#[command]
pub(crate) async fn proof_key_sign<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Iceroot>,
    key: u64,
    message: String,
    now_ms: f64,
) -> Result<String> {
    state.with_proof_key(webview.label(), key, |key| {
        Ok(key.sign_proof(&message, now_ms)?)
    })
}

/// Wipes a Solar key the plugin holds.
#[command]
pub(crate) async fn proof_key_release<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Iceroot>,
    key: u64,
) -> Result<()> {
    state.release_proof_key(webview.label(), key);
    Ok(())
}
