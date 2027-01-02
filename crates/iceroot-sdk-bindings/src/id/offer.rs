//! A swap offer: the maker's terms and signature, which a taker puts into a `SWAP`.
//!
//! The maker makes an [`Offer`], signs it ([`Offer::sign`], or one witness entry at a time with
//! [`Offer::witness`] for a multisig maker) and hands the [`SignedOffer`] to a taker as bytes
//! ([`SignedOffer::to_bytes`]) or as an offer file ([`SignedOffer::to_file`], the portable form of
//! `docs/spec/assets.md` section 6). The taker reads it back ([`SignedOffer::from_file`],
//! [`SignedOffer::from_bytes`]), verifies it ([`SignedOffer::verify`]) and builds
//! [`super::build::Builder::swap`]. The offer is signed under its own tag, so no signature of a
//! transaction can be mistaken for an offer's.

use iceroot_sdk::Amount;
use iceroot_sdk_id::wire::{Authentication, CrossCheckPolicy, Sampling, TxRules, mldsa};
use iceroot_sdk_id::{IdOffer, IdSignedOffer};
use serde_json::{Value, json};

use super::build::{witness_json, witness_of};
use super::chain::IdChainHandle;
use super::keys::IdKey;
use super::{decimal, decimal_u64, hex_encode, only, parse_address};
use crate::error::{BindingError, Result};
use crate::json;

fn max_entries() -> u8 {
    TxRules::default().max_witness_entries
}

fn asset_of(text: &str) -> Result<iceroot_sdk::amount::AssetId> {
    Ok(iceroot_sdk_id::amount::parse_asset_id(text)?)
}

fn units(text: &str, what: &str) -> Result<Amount> {
    decimal(&Value::String(text.to_owned()), what).map(Amount::from_base_units)
}

/// A maker's terms with no signature yet.
#[derive(Debug, Clone)]
pub struct Offer {
    inner: IdOffer,
    chain: IdChainHandle,
}

impl Offer {
    /// The offer in JSON: `{ maker, give: { asset, amount }, want: { asset, amount },
    /// expiryHeight, makerNonce }`. The maker is address text; assets are 64 hexadecimal digits
    /// (the id of ROOT is 64 zeros); amounts and the nonce are decimal strings in base units; the
    /// offer holds while the maker's nonce is `makerNonce` and until the height `expiryHeight`.
    /// **`makerNonce` is the maker's confirmed nonce** (`nonce` of the node's account details,
    /// `confirmedNonce` of the signing facts), not the nonce of its next transaction, which is one
    /// more: the node refuses an offer of any other nonce at the swap (`offer_nonce_mismatch`).
    /// Any transaction of the maker that confirms raises its nonce and so cancels the offer, so a
    /// maker with a transaction in the pool waits for it before it signs an offer (a nonce of the
    /// account that does not exist yet is 0).
    pub fn new(chain: &IdChainHandle, terms: &str) -> Result<Offer> {
        let object = json::parse_object(terms, "the offer")?;
        only(
            &object,
            &["maker", "give", "want", "expiryHeight", "makerNonce"],
            "the offer",
        )?;
        let side = |key: &str| -> Result<(iceroot_sdk::amount::AssetId, Amount)> {
            let side = json::object(json::member(&object, key)?, key)?;
            only(side, &["asset", "amount"], key)?;
            Ok((
                asset_of(json::string(side, "asset")?)?,
                units(
                    json::string(side, "amount")?,
                    &format!("the amount of {key}"),
                )?,
            ))
        };
        let (give_asset, give_amount) = side("give")?;
        let (want_asset, want_amount) = side("want")?;
        let nonce = decimal_u64(json::member(&object, "makerNonce")?, "makerNonce")?;
        let expiry = u32::try_from(json::unsigned(
            &object,
            "expiryHeight",
            u64::from(u32::MAX),
        )?)
        .map_err(|_| BindingError::argument("expiryHeight is out of range"))?;
        Ok(Offer {
            inner: IdOffer::new(
                parse_address(chain.hrp(), json::string(&object, "maker")?)?,
                give_asset,
                give_amount,
                want_asset,
                want_amount,
                expiry,
                nonce,
            )?,
            chain: chain.clone(),
        })
    }

    /// The offer's id in hexadecimal text.
    pub fn id(&self) -> String {
        self.inner.id_hex()
    }

    /// What signing the offer commits the maker to, in the words of a summary: `{ kind: "offer",
    /// id, maker, give: { asset, amount }, want: { asset, amount }, expiryHeight, makerNonce }`.
    /// Written from the offer that is signed (the id the signature covers is in it).
    pub fn preview(&self) -> String {
        let offer = self.inner;
        json!({
            "kind": "offer",
            "id": offer.id_hex(),
            "maker": self.chain.chain().address_text(&offer.maker()),
            "give": {
                "asset": hex_encode(&offer.give_asset().to_bytes()),
                "amount": offer.give_amount().base_units().to_string(),
            },
            "want": {
                "asset": hex_encode(&offer.want_asset().to_bytes()),
                "amount": offer.want_amount().base_units().to_string(),
            },
            "expiryHeight": offer.expiry_height(),
            "makerNonce": offer.maker_nonce().to_string(),
        })
        .to_string()
    }

    /// The message every signing key of the maker signs.
    pub fn signing_payload(&self) -> Result<Vec<u8>> {
        Ok(self.inner.signing_payload(self.chain.chain())?)
    }

    /// The witness entry of `member` made with `key`, as `{ member, publicKey?, signature }`;
    /// `carry_key` is for a maker whose account has no keys on chain yet.
    pub fn witness(&self, member: u8, key: &IdKey, carry_key: bool) -> Result<String> {
        let entry = self
            .inner
            .witness(self.chain.chain(), member, key.key()?, carry_key)?;
        Ok(witness_json(&entry).to_string())
    }

    /// The offer signed with `keys` (member, key).
    pub fn sign(&self, keys: &[(u8, &IdKey)], carry_key: bool) -> Result<SignedOffer> {
        let held = keys
            .iter()
            .map(|(member, key)| Ok((*member, key.key()?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(SignedOffer {
            inner: self
                .inner
                .sign(self.chain.chain(), &held, carry_key, max_entries())?,
            chain: self.chain.clone(),
        })
    }

    /// The offer with witness entries (a JSON array) made elsewhere.
    pub fn with_witness(&self, witnesses: &str) -> Result<SignedOffer> {
        let value: Value = serde_json::from_str(witnesses)
            .map_err(|error| BindingError::argument(format!("the witness is not JSON: {error}")))?;
        let entries = value
            .as_array()
            .ok_or_else(|| BindingError::argument("the witness is not an array"))?
            .iter()
            .map(witness_of)
            .collect::<Result<Vec<_>>>()?;
        Ok(SignedOffer {
            inner: self.inner.with_witness(entries, max_entries())?,
            chain: self.chain.clone(),
        })
    }
}

/// An offer with its maker's witness.
#[derive(Debug, Clone)]
pub struct SignedOffer {
    inner: IdSignedOffer,
    chain: IdChainHandle,
}

impl SignedOffer {
    pub(super) fn inner(&self) -> &IdSignedOffer {
        &self.inner
    }

    /// Reads the body of a `SWAP` (the 141 bytes of the offer and its witness) strictly.
    pub fn from_bytes(chain: &IdChainHandle, bytes: &[u8]) -> Result<SignedOffer> {
        Ok(SignedOffer {
            inner: IdSignedOffer::from_bytes(bytes, max_entries())?,
            chain: chain.clone(),
        })
    }

    /// Reads an offer file made for this chain, with the specification's codes (`BuildRefused`
    /// with the problem `offer-file:<code>`). The signatures are not checked: see
    /// [`SignedOffer::verify`].
    pub fn from_file(chain: &IdChainHandle, text: &str) -> Result<SignedOffer> {
        Ok(SignedOffer {
            inner: IdSignedOffer::from_file(chain.chain(), text, max_entries())?,
            chain: chain.clone(),
        })
    }

    /// The body of a `SWAP`'s offer part.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes()
    }

    /// The offer file, a JSON object with sorted keys.
    pub fn to_file(&self) -> String {
        self.inner.to_file(self.chain.chain())
    }

    /// What the offer says, in JSON: `{ id, maker, give: { asset, amount }, want: { asset, amount
    /// }, expiryHeight, makerNonce, signers, carriedKey }`.
    pub fn summary(&self) -> String {
        let offer = self.inner.offer();
        json!({
            "id": offer.id_hex(),
            "maker": self.chain.chain().address_text(&offer.maker()),
            "give": {
                "asset": hex_encode(&offer.give_asset().to_bytes()),
                "amount": offer.give_amount().base_units().to_string(),
            },
            "want": {
                "asset": hex_encode(&offer.want_asset().to_bytes()),
                "amount": offer.want_amount().base_units().to_string(),
            },
            "expiryHeight": offer.expiry_height(),
            "makerNonce": offer.maker_nonce().to_string(),
            "signers": self.inner.witness().iter().map(|entry| entry.member).collect::<Vec<_>>(),
            "carriedKey": self.inner.carried_key().is_some(),
        })
        .to_string()
    }

    /// Verifies the maker's signatures over the offer: against `key` (the maker's account key),
    /// with `second` the second key of an account that has one; with neither, against the key the
    /// offer carries. The first failure is `InvalidSignature`.
    pub fn verify(&self, key: Option<&IdKey>, second: Option<&IdKey>) -> Result<()> {
        let refused = |reason: &str| BindingError::new("InvalidSignature", reason.to_owned());
        let record = match (key, second) {
            (Some(account), Some(second)) => Authentication::KeyAndSecond {
                account: account.key()?.public_key().clone(),
                second: second.key()?.public_key().clone(),
            },
            (Some(account), None) => Authentication::Key(account.key()?.public_key().clone()),
            (None, None) => Authentication::Key(
                self.inner
                    .carried_key()
                    .ok_or_else(|| refused("the offer carries no key and none is on record"))?
                    .clone(),
            ),
            (None, Some(_)) => return Err(refused("a second key needs the account key")),
        };
        if !mldsa::self_test_has_passed() {
            mldsa::selftest::run()
                .map_err(|_| refused("the signature verifier could not be started"))?;
        }
        let policy = CrossCheckPolicy {
            transactions: Sampling { every: 1 },
            consensus_objects: mldsa::AfterAccept,
        };
        self.inner
            .verify(self.chain.chain(), &record, &policy)
            .map_err(|_| refused("a signature of the offer does not verify"))
    }
}

/// The hash lock of `secret` (64 hexadecimal digits): its plain SHA-256, as 64 hexadecimal digits.
pub fn hash_lock(secret: &str) -> Result<String> {
    let bytes: [u8; 32] = super::hex_decode(secret, "the secret")?
        .try_into()
        .map_err(|_| BindingError::argument("the secret is 64 hexadecimal digits"))?;
    Ok(hex_encode(&iceroot_sdk_id::htlc::hash_lock(&bytes)))
}

/// A new random secret for a hash lock, as 64 hexadecimal digits. Keep it private until the claim.
pub fn new_secret() -> Result<String> {
    let secret = iceroot_sdk_id::htlc::new_secret()?;
    Ok(hex_encode(secret.as_ref()))
}
