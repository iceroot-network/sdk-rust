//! The work of the ID chain commands: post-quantum keys that stay here, transactions (a transfer,
//! a burn, a vote, a name registration and a name claim) built and previewed from the unsigned
//! bytes, signed here and sent to the profile's relay, and a holder's name authorization previewed
//! and signed for its claimant.
//!
//! The commands in [`crate::commands`] are thin: each reads its arguments and calls one function
//! of this module with the plugin's state and the page it was called from, so a native test calls
//! exactly the code a webview reaches.
//!
//! What crosses to the page is a handle (a number), an address, a public key, an id and display
//! text. A phrase or password comes in as a [`Secret`] and is wiped when the call ends; a signing
//! payload, a signature and a witness never go out: the page cannot ask for them, and the
//! summary of a signed transaction is built without them.
//!
//! The preview rule: the page shows what [`Draft::preview`] wrote from the unsigned transaction,
//! and [`sign`] signs only the draft that preview came from, then reads the signed bytes back with
//! the node's decoder and refuses (`PreviewMismatch`) when the id, the operation, the sender, the
//! nonce, the fee or the memo differ from what the holder was shown.

use iceroot_sdk::Profile;
use iceroot_sdk_bindings::id::build::{Authorization, Builder, Draft};
use iceroot_sdk_bindings::id::hex_encode;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::id::signing::sign_checked;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::codec::Secret;
use crate::error::{Error, Result};
use crate::link::{self, Link, hrp_of};
use crate::state::{HeldDraft, HeldSigned, Iceroot, Page, Pending};

/// A key the plugin holds, as the page sees it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyInfo {
    pub(crate) key: u64,
    pub(crate) address: String,
    pub(crate) public_key: String,
}

/// A draft the plugin holds and what the holder is to be shown before confirming it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftInfo {
    pub(crate) draft: u64,
    /// JSON: `{ id, kind, sender, nonce, fee, feeFloor, memo, operation, network, chainId }`,
    /// amounts in base units as decimal strings.
    pub(crate) preview: String,
}

/// A transaction signed here.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignedInfo {
    pub(crate) signed: u64,
    pub(crate) id: String,
    /// The decoded signed bytes, in JSON (`Signed.summary`): no signature in it.
    pub(crate) summary: String,
}

/// The node's answer to a submission.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubmitInfo {
    pub(crate) id: String,
    /// Whether the relay also passed the transaction on to its peers.
    pub(crate) broadcast: bool,
}

/// A ROOT amount in both of its texts.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AmountInfo {
    /// Base units as decimal digits: what a transfer's `outputs` carry.
    pub(crate) base_units: String,
    /// The amount as ROOT, without trailing zeros: what the holder reads.
    pub(crate) display: String,
}

/// The amount of the ROOT text `text` (at most 18 decimals; the most is 2^128 - 1 base units).
pub(crate) fn amount_parse(text: &str) -> Result<AmountInfo> {
    let amount = iceroot_sdk_id::amount::parse_root(text)
        .map_err(iceroot_sdk_bindings::BindingError::from)?;
    Ok(AmountInfo {
        base_units: iceroot_sdk_id::amount::base_units_text(amount),
        display: iceroot_sdk_id::amount::format_root(amount, Default::default()),
    })
}

/// The ROOT text of the base-unit text `base_units`.
pub(crate) fn amount_format(base_units: &str) -> Result<String> {
    let amount = iceroot_sdk_id::amount::parse_base_units(base_units)
        .map_err(iceroot_sdk_bindings::BindingError::from)?;
    Ok(iceroot_sdk_id::amount::format_root(
        amount,
        Default::default(),
    ))
}

pub(crate) fn hold_key(
    state: &Iceroot,
    page: &Page,
    key: IdKey,
    profile: &Profile,
) -> Result<KeyInfo> {
    let hrp = hrp_of(profile)?;
    let address = key.address(hrp)?;
    let public_key = hex_encode(&key.public_key()?);
    Ok(KeyInfo {
        key: state.add_id_key_for(page, key, crate::link::profile_tag(profile))?,
        address,
        public_key,
    })
}

/// The account at `account` and `index` of a recovery phrase, held by the plugin. This creates an
/// account from a phrase `phrase_generate` made and the holder wrote down, and imports one the
/// holder typed. The phrase is wiped when the call ends. No BIP39 passphrase is used.
pub(crate) fn key_from_phrase(
    state: &Iceroot,
    page: &Page,
    profile: &Profile,
    mut phrase: Secret,
    account: u32,
    index: u32,
) -> Result<KeyInfo> {
    let key = IdKey::from_phrase_secrets(profile, phrase.bytes_mut(), account, index, &mut [])?;
    hold_key(state, page, key, profile)
}

/// The key at `account` and `index` of the phrase a keystore holds, opened with `password` (kind
/// 1, Argon2id): the phrase is made and wiped inside this call, and only the key comes out, to be
/// held with [`hold_key`]. `max_memory_kib` lowers the memory the keystore may ask for. The key
/// derivation is slow on purpose: call this off the async runtime.
pub(crate) fn derive_from_keystore(
    profile: &Profile,
    keystore: &[u8],
    mut password: Secret,
    account: u32,
    index: u32,
    max_memory_kib: Option<u32>,
) -> Result<IdKey> {
    Ok(IdKey::from_keystore(
        profile,
        keystore,
        password.bytes_mut(),
        account,
        index,
        &mut [],
        max_memory_kib,
    )?)
}

/// The address (with the prefix `hrp`) and public key of a held key.
pub(crate) fn key_info(
    state: &Iceroot,
    label: &str,
    key: u64,
    hrp: &str,
) -> Result<(String, String)> {
    let hrp = iceroot_sdk_bindings::id::parse_hrp(hrp)?;
    state.with_id_key(label, key, |key| {
        Ok((key.address(hrp)?, hex_encode(&key.public_key()?)))
    })
}

/// The link on which `key` builds a transaction for `page`, and the key's address there: the
/// chain must be pinned, and the key opened for the link's profile.
fn link_for(state: &Iceroot, page: &Page, link_number: u64, key: u64) -> Result<(Link, String)> {
    let link = state.link(&page.label, link_number)?;
    // A transaction is built only on the chain the holder pinned: the preview names that chain, not
    // the one the relay says it is.
    if link.pin.is_none() {
        return Err(Error::coded(
            "ChainNotPinned",
            "the network's chain is not pinned: connect to it and confirm its chain first",
        ));
    }
    // The key and the link must come from the same profile: a key opened for one wallet is never
    // used on the relay of another.
    if state.key_tag(&page.label, key)? != link.tag {
        return Err(Error::coded(
            "InvalidProfile",
            "this key was not opened for this network's profile",
        ));
    }
    let sender = state.with_id_key(&page.label, key, |key| Ok(key.address(link.hrp)?))?;
    Ok((link, sender))
}

/// Holds `pending` with its `preview` for `page` and answers its number and the preview's text.
fn hold(
    state: &Iceroot,
    page: &Page,
    link: &Link,
    link_number: u64,
    key: u64,
    pending: Pending,
    preview: Value,
) -> Result<DraftInfo> {
    let text = preview.to_string();
    let number = state.add_draft(
        page,
        HeldDraft {
            pending,
            key,
            chain: link.chain.clone(),
            link: link_number,
            preview,
        },
    )?;
    Ok(DraftInfo {
        draft: number,
        preview: text,
    })
}

/// How a draft's builder is set up besides the sender, the nonce and the memo.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Milestone {
    /// The builder's own rules (a transfer of ROOT, a burn, a vote).
    Builder,
    /// The rules the milestone of the relay's configuration states (a name).
    Relay,
}

/// Builds a transaction of the held key's account with `make`: reads the account's next nonce
/// (pending transactions counted) and the next block's fee floor from the link's relay, builds the
/// transaction at the floor, and previews it. `memo` is at most 255 bytes.
async fn draft_with(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    memo: Option<&str>,
    milestone: Milestone,
    make: impl FnOnce(&Builder, &Link) -> Result<Draft>,
) -> Result<DraftInfo> {
    let (link, sender) = link_for(state, page, link_number, key)?;
    let nonce = link.next_nonce(&sender).await?;
    let fees = link.next_block_fees().await?;
    let facts = match milestone {
        Milestone::Builder => None,
        Milestone::Relay => Some(link.milestone_facts().await?),
    };
    let options = match memo {
        Some(memo) => json!({ "memo": memo }).to_string(),
        None => String::new(),
    };
    let mut builder = Builder::new(&link.chain, &fees, &sender, &nonce.to_string(), &options)?;
    if let Some(facts) = facts {
        builder = builder.with_milestone(facts)?;
    }
    let draft = make(&builder, &link)?;
    let preview = state.with_id_key(&page.label, key, |held| preview_of(&draft, &link, held))?;
    hold(
        state,
        page,
        &link,
        link_number,
        key,
        Pending::Transaction(Box::new(draft)),
        preview,
    )
}

/// Builds a transfer of ROOT from the held key's account and previews it. `outputs` is JSON,
/// `[{ address, amount }]` with amounts as decimal strings of base units. See [`draft_with`].
pub(crate) async fn draft_transfer(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    outputs: &str,
    memo: Option<&str>,
) -> Result<DraftInfo> {
    draft_with(
        state,
        page,
        link_number,
        key,
        memo,
        Milestone::Builder,
        |builder, _| Ok(builder.transfer(outputs)?),
    )
    .await
}

/// Builds a transfer of the asset `asset` (its id, 64 lower-case hexadecimal digits) and previews
/// it, the asset named in the preview's operation. Another asset than ROOT is built only when the
/// milestone the relay's configuration states has the asset release on. See [`draft_with`].
pub(crate) async fn draft_asset_transfer(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    asset: &str,
    outputs: &str,
    memo: Option<&str>,
) -> Result<DraftInfo> {
    draft_with(
        state,
        page,
        link_number,
        key,
        memo,
        Milestone::Relay,
        |builder, _| Ok(builder.transfer_asset(asset, outputs)?),
    )
    .await
}

/// Builds a burn of `amount` (base units as a decimal string) of ROOT and previews it. See
/// [`draft_with`].
pub(crate) async fn draft_burn(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    amount: &str,
    memo: Option<&str>,
) -> Result<DraftInfo> {
    draft_with(
        state,
        page,
        link_number,
        key,
        memo,
        Milestone::Builder,
        |builder, _| Ok(builder.burn(amount)?),
    )
    .await
}

/// Builds the account's vote and previews it: `entries` is JSON `[{ validator, basisPoints }]`,
/// 20 to 53 validators summing to 10,000 basis points; `[]` withdraws the vote. See
/// [`draft_with`].
pub(crate) async fn draft_vote(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    entries: &str,
    memo: Option<&str>,
) -> Result<DraftInfo> {
    draft_with(
        state,
        page,
        link_number,
        key,
        memo,
        Milestone::Builder,
        |builder, _| Ok(builder.vote(entries)?),
    )
    .await
}

/// Builds the registration of `name` and previews it, judged by the name lists of the milestone
/// the relay's configuration states. See [`draft_with`].
pub(crate) async fn draft_name_register(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    name: &str,
    memo: Option<&str>,
) -> Result<DraftInfo> {
    draft_with(
        state,
        page,
        link_number,
        key,
        memo,
        Milestone::Relay,
        |builder, _| Ok(builder.name_register(name)?),
    )
    .await
}

/// Builds the claim of the name `authorization` (JSON `{ name, holder, claimant, holderNonce,
/// expiry, entries }`, as [`sign_name_authorization`] answers it on the holder's side) gives the
/// held key's account, and previews it. The claim is the account's first transaction. The
/// holder's confirmed nonce and the next block's height are read from the relay: a stale or
/// expired authorization is refused here. See [`draft_with`].
pub(crate) async fn draft_name_claim(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    authorization: &str,
    memo: Option<&str>,
) -> Result<DraftInfo> {
    let link = state.link(&page.label, link_number)?;
    let authorization = Authorization::from_json(&link.chain, authorization)?;
    let (holder_nonce, next_height) = link
        .account_facts(&authorization.holder(&link.chain))
        .await?;
    draft_with(
        state,
        page,
        link_number,
        key,
        memo,
        Milestone::Relay,
        |builder, _| {
            Ok(builder.name_claim(
                &authorization,
                &holder_nonce.to_string(),
                &next_height.to_string(),
            )?)
        },
    )
    .await
}

/// Prepares the held key's account's permission for `claimant` (address text) to claim its name
/// `name`, void from the height `expiry`, and previews it. It is bound to the account's confirmed
/// nonce, read from the relay. Nothing is signed until [`sign_name_authorization`].
pub(crate) async fn draft_name_authorization(
    state: &Iceroot,
    page: &Page,
    link_number: u64,
    key: u64,
    name: &str,
    claimant: &str,
    expiry: u32,
) -> Result<DraftInfo> {
    let (link, holder) = link_for(state, page, link_number, key)?;
    let (holder_nonce, _) = link.account_facts(&holder).await?;
    let authorization = Authorization::new(
        &link.chain,
        name,
        &holder,
        claimant,
        &holder_nonce.to_string(),
        expiry,
    )?;
    let preview = chain_preview(&authorization.preview(&link.chain), &link)?;
    hold(
        state,
        page,
        &link,
        link_number,
        key,
        Pending::Authorization(Box::new(authorization)),
        preview,
    )
}

fn preview_of(draft: &Draft, link: &Link, key: &IdKey) -> Result<Value> {
    chain_preview(&draft.preview_for(link.hrp.as_str(), Some(key))?, link)
}

/// The preview `text` with the chain the profile pins.
fn chain_preview(text: &str, link: &Link) -> Result<Value> {
    let mut preview: Map<String, Value> = serde_json::from_str(text)
        .map_err(|_| Error::coded("BadResponse", "the preview could not be read"))?;
    // The chain the preview names is the profile's pin (checked against the relay when the link
    // opened), never a value the relay or the page gave for this draft.
    let (chain_id, genesis) = link
        .pin
        .ok_or_else(|| Error::coded("ChainNotPinned", "the network's chain is not pinned"))?;
    preview.insert("network".to_owned(), json!(link.network));
    preview.insert("chainId".to_owned(), json!(chain_id.to_string()));
    preview.insert("genesisHash".to_owned(), json!(hex_encode(&genesis)));
    Ok(Value::Object(preview))
}

/// Signs the draft with the key it was made for, after the holder confirmed its preview, and
/// holds the signed transaction. The draft is spent. Refuses (`PreviewMismatch`) when the signed
/// bytes do not read back as what the preview said, and (`InvalidSignature`) when the signature
/// does not verify.
pub(crate) fn sign(state: &Iceroot, page: &Page, draft: u64) -> Result<SignedInfo> {
    let (signed, link, summary) = state.with(&page.label, |handles| {
        let held = handles.drafts.get(&draft).ok_or_else(Error::key_released)?;
        let Pending::Transaction(transaction) = &held.pending else {
            return Err(Error::argument(
                "this draft is a name authorization: it is signed by id_name_authorization_sign",
            ));
        };
        let key = handles
            .id_keys
            .get(&held.key)
            .ok_or_else(Error::key_released)?;
        let (signed, read) =
            sign_checked(transaction, key, &held.chain, &held.preview).map_err(Error::from)?;
        let link = held.link;
        handles.drafts.remove(&draft);
        Ok::<_, Error>((signed, link, read.to_string()))
    })?;
    let id = signed.id();
    let number = state.add_signed(page, HeldSigned { signed, link })?;
    Ok(SignedInfo {
        signed: number,
        id,
        summary,
    })
}

/// The members a name authorization's preview is written with, which must still hold when it is
/// signed.
const AUTHORIZATION_SHARED: [&str; 6] = [
    "kind",
    "name",
    "holder",
    "claimant",
    "holderNonce",
    "expiry",
];

/// A name authorization signed here, as the claimant's wallet takes it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthorizationInfo {
    /// JSON `{ name, holder, claimant, holderNonce, expiry, entries }`: the entry's signature is
    /// meant for the claimant, like a message signature for a website.
    pub(crate) authorization: String,
}

/// Signs the name authorization the holder confirmed with the key it was made for, as member 0.
/// The draft is spent. Refuses (`PreviewMismatch`) when the authorization no longer reads as its
/// preview.
pub(crate) fn sign_name_authorization(
    state: &Iceroot,
    page: &Page,
    draft: u64,
) -> Result<AuthorizationInfo> {
    let authorization = state.with(&page.label, |handles| {
        let held = handles.drafts.get(&draft).ok_or_else(Error::key_released)?;
        let Pending::Authorization(authorization) = &held.pending else {
            return Err(Error::argument(
                "this draft is a transaction: it is signed by id_draft_sign",
            ));
        };
        // The preview is written again from the authorization and must still be the one shown.
        let again: Value = serde_json::from_str(&authorization.preview(&held.chain))
            .map_err(|_| Error::coded("BadResponse", "the preview could not be read"))?;
        if AUTHORIZATION_SHARED
            .iter()
            .any(|member| again.get(member) != held.preview.get(member))
        {
            return Err(Error::coded(
                "PreviewMismatch",
                "the authorization is not the one that was shown: nothing was signed",
            ));
        }
        let key = handles
            .id_keys
            .get(&held.key)
            .ok_or_else(Error::key_released)?;
        let signed = authorization
            .sign(&[(0, key)])
            .map_err(Error::from)?
            .to_json(&held.chain);
        handles.drafts.remove(&draft);
        Ok::<_, Error>(signed)
    })?;
    state.deliver(page, AuthorizationInfo { authorization })
}

/// Sends the signed transaction to its link's relay. On success the signed transaction is spent;
/// on any failure it is kept, so the holder can send the same bytes again (a transaction the node
/// already has is refused, never applied twice).
pub(crate) async fn submit(state: &Iceroot, page: &Page, signed: u64) -> Result<SubmitInfo> {
    let (bytes, id, link) = state.with(&page.label, |handles| {
        handles
            .signed
            .get(&signed)
            .map(|held| (held.signed.bytes(), held.signed.id(), held.link))
            .ok_or_else(Error::key_released)
    })?;
    let link = state.link(&page.label, link)?;
    // The relay is asked who it is once more before it gets a transaction: the signed bytes stay
    // held when it answers as another chain.
    // The send holds a switch that a lock turns on, so a lock that runs while the relay is asked, or
    // while a request waits or is retried, stops it: nothing is sent after the lock. The switch is
    // registered together with the check that the signed transaction is still held.
    let cancel = state.begin_send(page, signed)?;
    let sent = cancel
        .run(async {
            link.recheck().await?;
            link.submit(&bytes, &id).await
        })
        .await;
    state.end_send(&page.label, signed);
    let broadcast = match sent {
        Some(result) => result?,
        None => {
            return Err(iceroot_sdk_bindings::BindingError::with_details(
                "KeyReleased",
                "the wallet was locked while the transaction was being sent: it may have reached the node, so check the activity before sending again",
                json!({ "maybeSent": true }),
            )
            .into());
        }
    };
    // A lock that ran after the reply but before this point has released the transaction already.
    state.release_signed(&page.label, signed);
    Ok(SubmitInfo { id, broadcast })
}

/// The next nonce of `address` at the link's relay, pending transactions counted.
pub(crate) async fn pending_nonce(
    state: &Iceroot,
    label: &str,
    link: u64,
    address: &str,
) -> Result<String> {
    let link = state.link(label, link)?;
    let address = link.chain.parse_address(address)?;
    let address = link.chain.address_text(&address)?;
    Ok(link.next_nonce(&address).await?.to_string())
}

/// Opens a link to the profile's relay; see [`link::open`].
pub(crate) async fn link_open(
    state: &Iceroot,
    page: &Page,
    profile: &Profile,
) -> Result<link::LinkInfo> {
    link::open(state, page, profile).await
}
