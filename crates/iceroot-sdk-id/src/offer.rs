//! Swap offers: the maker's side of an atomic swap.
//!
//! A maker states what it gives and what it wants ([`IdOffer`]), signs it with every key its
//! account requires ([`IdOffer::sign`]) and hands the signed offer ([`IdSignedOffer`]) to a taker
//! off chain, as a file ([`IdSignedOffer::to_file`], the offer file of `docs/spec/assets.md`
//! section 6). The taker reads it ([`IdSignedOffer::from_file`]), checks it against the maker's
//! keys ([`IdSignedOffer::verify`]) and builds a `SWAP` that carries it
//! ([`crate::IdBuilder::swap`]). The chain keeps no offers: the offer executes while the
//! maker's nonce is still the one it names, and at most once.
//!
//! The offer's id, its signing message and the rules of its fields are Heartwood Core's; this
//! module reads and writes the file and holds the maker's signing path (the message is the
//! offer message `SM("heartwood/sign/offer/v1", offer id)`, never a transaction's).

use heartwood_crypto::assets::{AssetBodyError, OfferId, Swap, SwapOffer};
use heartwood_crypto::transactions::codec::Witness;
use heartwood_crypto::transactions::verifier::{Authentication, verify_offer_witness};
use heartwood_primitives::amount::Amount as WireAmount;
use heartwood_primitives::mldsa::CrossCheckPolicy;
use heartwood_primitives::signing::{SigningScope, SigningTag};
use heartwood_primitives::{Address, AnyPublicKey, AssetId as WireAsset, SchemeId};
use iceroot_sdk_core::amount::{Amount, AssetId};
use serde_json::{Map, Value, json};

use crate::address::IdAddress;
use crate::amount::{from_wire, to_wire};
use crate::chain::IdChain;
use crate::error::{BuildProblem, Error};
use crate::key::{MlDsaKey, hex};

/// A swap offer's terms: the maker gives `give_amount` of `give_asset` for `want_amount` of
/// `want_asset`, until `expiry_height`, while its nonce is `maker_nonce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdOffer {
    inner: SwapOffer,
}

fn asset_of(wire: &WireAsset) -> AssetId {
    AssetId::from_bytes(*wire.as_bytes())
}

fn refusal(error: AssetBodyError) -> Error {
    Error::Build(heartwood_crypto::transactions::builders::BuildError::Body(
        heartwood_crypto::transactions::types::BodyError::Asset(error),
    ))
}

impl IdOffer {
    /// An offer by `maker`. `maker_nonce` is the maker's **confirmed** nonce when it signs, the
    /// `nonce` of the node's account details and not the nonce of the maker's next transaction
    /// (one more): the offer executes only while the maker's nonce is still this, and a
    /// transaction of the maker that confirms in between cancels it. An offer of the next nonce
    /// is refused by the node at the swap (`offer_nonce_mismatch`). The two assets differ and both amounts are at least 1, with the reader's
    /// codes (`amount_zero`, `swap_same_asset`).
    pub fn new(
        maker: IdAddress,
        give_asset: AssetId,
        give_amount: Amount,
        want_asset: AssetId,
        want_amount: Amount,
        expiry_height: u32,
        maker_nonce: u64,
    ) -> Result<IdOffer, Error> {
        let inner = SwapOffer::new(
            maker.to_wire(),
            WireAsset::from_bytes(give_asset.to_bytes()),
            give_amount.base_units(),
            WireAsset::from_bytes(want_asset.to_bytes()),
            want_amount.base_units(),
            expiry_height,
            maker_nonce,
        )
        .map_err(refusal)?;
        Ok(IdOffer { inner })
    }

    /// Heartwood Core's offer.
    pub fn to_wire(&self) -> SwapOffer {
        self.inner
    }

    /// The maker.
    pub fn maker(&self) -> IdAddress {
        IdAddress::from_bytes(*self.inner.maker().as_bytes())
    }

    /// The asset the maker gives.
    pub fn give_asset(&self) -> AssetId {
        asset_of(self.inner.give_asset())
    }

    /// The amount the maker gives, in base units.
    pub fn give_amount(&self) -> Amount {
        Amount::from_base_units(self.inner.give_amount())
    }

    /// The asset the maker wants.
    pub fn want_asset(&self) -> AssetId {
        asset_of(self.inner.want_asset())
    }

    /// The amount the maker wants, in base units.
    pub fn want_amount(&self) -> Amount {
        Amount::from_base_units(self.inner.want_amount())
    }

    /// The first height at which the offer no longer executes.
    pub fn expiry_height(&self) -> u32 {
        self.inner.expiry_height()
    }

    /// The maker's nonce the offer is bound to.
    pub fn maker_nonce(&self) -> u64 {
        self.inner.maker_nonce()
    }

    /// The offer's id: `TH("heartwood/offer-id/v1", the 141 unsigned bytes)`.
    pub fn id(&self) -> OfferId {
        self.inner.id()
    }

    /// The offer's id in lower-case hexadecimal.
    pub fn id_hex(&self) -> String {
        self.inner.id().to_hex()
    }

    /// The 141 unsigned bytes.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        self.inner.unsigned_bytes()
    }

    /// The message every signing key of the maker signs: the offer signing message of `chain`,
    /// which no transaction's signing message can equal.
    pub fn signing_payload(&self, chain: &IdChain) -> Result<Vec<u8>, Error> {
        Ok(self
            .scope_message(&chain.signing_scope()?)
            .as_bytes()
            .to_vec())
    }

    fn scope_message(&self, scope: &SigningScope) -> heartwood_primitives::signing::SigningMessage {
        scope.message(SigningTag::Offer, self.inner.id().as_bytes())
    }

    /// The witness entry of `member` made with `key`: member 0 the account key, 1 the second
    /// key, or a multisig member. `carry_key` says whether the entry carries the public key,
    /// which is exactly when the maker's account has no signing keys on chain (it has only ever
    /// received): the first entry then carries member 0's key, whose address must be the maker.
    pub fn witness(
        &self,
        chain: &IdChain,
        member: u8,
        key: &MlDsaKey,
        carry_key: bool,
    ) -> Result<Witness, Error> {
        let message = self.scope_message(&chain.signing_scope()?);
        Ok(Witness {
            scheme: SchemeId::MlDsa65,
            member,
            public_key: (carry_key && member == 0).then(|| key.public_key().clone()),
            signature: key.sign(&message)?,
        })
    }

    /// The signed offer: every key in `keys` (member, key) signs. Heartwood Core's reader
    /// judges the witness (at most `max_witness_entries` entries, members in increasing
    /// order). A key that carries itself must hash to the maker
    /// ([`BuildProblem::OfferMaker`]).
    pub fn sign(
        self,
        chain: &IdChain,
        keys: &[(u8, &MlDsaKey)],
        carry_key: bool,
        max_witness_entries: u8,
    ) -> Result<IdSignedOffer, Error> {
        let mut entries = keys
            .iter()
            .map(|(member, key)| self.witness(chain, *member, key, carry_key))
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.member);
        self.with_witness(entries, max_witness_entries)
    }

    /// The offer with the witness entries `witness`, collected from the members in any order. A
    /// carried key must hash to the maker; the entries are checked as the reader checks them
    /// (members strictly increasing, at most `max_witness_entries`), their signatures are not
    /// (see [`IdSignedOffer::verify`]).
    pub fn with_witness(
        self,
        mut witness: Vec<Witness>,
        max_witness_entries: u8,
    ) -> Result<IdSignedOffer, Error> {
        witness.sort_by_key(|entry| entry.member);
        if let Some(key) = witness.first().and_then(|entry| entry.public_key.as_ref())
            && IdAddress::from_public_key(key) != self.maker()
        {
            return Err(BuildProblem::OfferMaker.into());
        }
        let swap = Swap::new(self.inner, witness, max_witness_entries).map_err(refusal)?;
        Ok(IdSignedOffer { swap })
    }
}

/// The node's check of a carried key (`offer_key_mismatch`, `handlers/swap.rs`): the key's address
/// is the offer's maker.
fn ensure_carried_key_is_maker(swap: &Swap) -> Result<(), Error> {
    match swap.carried_key() {
        Some(key) if Address::from_public_key(key) != *swap.offer().maker() => {
            Err(BuildProblem::OfferMaker.into())
        }
        _ => Ok(()),
    }
}

/// An offer with the maker's witness: what a `SWAP` carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdSignedOffer {
    swap: Swap,
}

impl IdSignedOffer {
    /// The offer's terms.
    pub fn offer(&self) -> IdOffer {
        IdOffer {
            inner: *self.swap.offer(),
        }
    }

    /// The witness entries, by increasing member.
    pub fn witness(&self) -> &[Witness] {
        self.swap.witness()
    }

    /// The key the first entry carries, when the maker's account has none on chain.
    pub fn carried_key(&self) -> Option<&AnyPublicKey> {
        self.swap.carried_key()
    }

    /// Heartwood Core's swap body.
    pub fn to_wire(&self) -> &Swap {
        &self.swap
    }

    /// The body of a `SWAP`: the 141 unsigned bytes of the offer, then its witness.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.swap.to_bytes()
    }

    /// Reads the body of a `SWAP` strictly, and judges the carried key as the node does
    /// (`offer_key_mismatch`): a key the offer carries must hash to the maker, or the body is
    /// refused with [`BuildProblem::OfferMaker`]. Whether the maker's account has a key on chain,
    /// which makes any carried key a mismatch, only the node's account details tell; the
    /// signatures are checked by [`IdSignedOffer::verify`].
    pub fn from_bytes(bytes: &[u8], max_witness_entries: u8) -> Result<IdSignedOffer, Error> {
        let swap = Swap::from_bytes(bytes, max_witness_entries).map_err(refusal)?;
        ensure_carried_key_is_maker(&swap)?;
        Ok(IdSignedOffer { swap })
    }

    /// Checks the offer's signatures against the maker's authentication record `record` (the
    /// account key; the account key and the second key; or a multisig account's members, from
    /// the node's account details), over the offer message of `chain`. For a maker whose account
    /// has no keys on chain, the record is the key the offer carries
    /// ([`IdSignedOffer::carried_key`]). Whatever the record, a carried key whose address is not
    /// the maker is refused first with [`BuildProblem::OfferMaker`] (the node's
    /// `offer_key_mismatch`), so an offer that names one account and carries another's key is
    /// never verified.
    pub fn verify(
        &self,
        chain: &IdChain,
        record: &Authentication,
        policy: &CrossCheckPolicy,
    ) -> Result<(), Error> {
        // The key the offer carries is the maker's, as the node requires, whatever the record is.
        ensure_carried_key_is_maker(&self.swap)?;
        crate::key::ensure_self_test()?;
        verify_offer_witness(&self.swap, record, &chain.signing_scope()?, policy)
            .map_err(|error| BuildProblem::OfferSignature(error).into())
    }

    /// The offer file (`docs/spec/assets.md` section 6): a JSON object with the keys in sorted
    /// order and no spaces, addresses as Bech32m text with the prefix of `chain`, asset ids and
    /// the witness in lower-case hexadecimal, amounts as decimal strings. It carries the offer
    /// id, which a reader recomputes.
    pub fn to_file(&self, chain: &IdChain) -> String {
        let offer = self.offer();
        let bytes = self.swap.to_bytes();
        let witness = bytes.get(UNSIGNED_LEN..).unwrap_or_default();
        // Keys in sorted order, as the specification's reference writes them.
        let mut file = Map::new();
        file.insert("expiryHeight".into(), json!(offer.expiry_height()));
        file.insert(
            "give".into(),
            json!({
                "amount": to_wire(offer.give_amount()).to_string(),
                "assetId": hex(&offer.give_asset().to_bytes()),
            }),
        );
        file.insert("maker".into(), json!(chain.address_text(&offer.maker())));
        file.insert("makerNonce".into(), json!(offer.maker_nonce()));
        file.insert("offerId".into(), json!(offer.id_hex()));
        file.insert("version".into(), json!(1));
        file.insert(
            "want".into(),
            json!({
                "amount": to_wire(offer.want_amount()).to_string(),
                "assetId": hex(&offer.want_asset().to_bytes()),
            }),
        );
        file.insert("witness".into(), json!(hex(witness)));
        Value::Object(file).to_string()
    }

    /// Reads an offer file (see [`IdSignedOffer::to_file`]) made for `chain`, with the codes of
    /// the specification, in its order: the shape (`offer_file_malformed`), then `version`
    /// (`invalid_offer_version`), `maker` (the address codes, `wrong_network` for the other
    /// network's prefix), `give` and `want` (the asset id's `bad_hex` and `bad_length`, the amount's
    /// `bad_amount_text` and `amount_overflow`), `expiryHeight`, `makerNonce` and `witness`
    /// (`bad_hex`, then the framing codes of a witness, `max_witness_entries` entries at most);
    /// then the offer's own rules (`swap_same_asset`, `amount_zero`); last the offer id, which
    /// if present must be the recomputed one (`offer_id_mismatch`). Extra keys are ignored. The
    /// offer's signatures are not checked ([`IdSignedOffer::verify`]).
    pub fn from_file(
        chain: &IdChain,
        text: &str,
        max_witness_entries: u8,
    ) -> Result<IdSignedOffer, Error> {
        let code = |code: &'static str| Error::Problem(BuildProblem::OfferFile(code));
        let malformed = || code("offer_file_malformed");
        let value: Value = iceroot_sdk_json::from_str(text).map_err(|_| malformed())?;
        let object = value.as_object().ok_or_else(malformed)?;
        // The fields are read one by one in the order of the specification, each one's shape and
        // then its value, so that the first fault in that order is the one reported.
        let integer = |key: &str| -> Result<&serde_json::Number, Error> {
            match object.get(key) {
                Some(Value::Number(number)) if number.is_i64() || number.is_u64() => Ok(number),
                _ => Err(malformed()),
            }
        };
        let text_of = |value: Option<&Value>| -> Result<String, Error> {
            value
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(malformed)
        };
        let asset = |text: &str| -> Result<AssetId, Error> {
            crate::amount::parse_asset_id(text).map_err(|error| match error {
                Error::Asset(error) => code(error.code()),
                other => other,
            })
        };
        let amount = |text: &str| -> Result<Amount, Error> {
            WireAmount::parse(text)
                .map(from_wire)
                .map_err(|error| code(error.code()))
        };
        // A side: `{"assetId": text, "amount": text}`, the asset read before the amount.
        let side = |key: &str| -> Result<(AssetId, Amount), Error> {
            let side = object
                .get(key)
                .and_then(Value::as_object)
                .ok_or_else(malformed)?;
            let asset_text = text_of(side.get("assetId"))?;
            let amount_text = text_of(side.get("amount"))?;
            Ok((asset(&asset_text)?, amount(&amount_text)?))
        };

        if integer("version")?.as_u64() != Some(1) {
            return Err(refusal(AssetBodyError::InvalidOfferVersion));
        }
        let maker_text = text_of(object.get("maker"))?;
        let maker = IdAddress::parse(&maker_text, chain.hrp()).map_err(|error| match error {
            Error::Address(error) => code(error.code()),
            other => other,
        })?;
        let (give_asset, give_amount) = side("give")?;
        let (want_asset, want_amount) = side("want")?;
        let expiry = integer("expiryHeight")?
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(malformed)?;
        let nonce = integer("makerNonce")?.as_u64().ok_or_else(malformed)?;
        let witness_text = text_of(object.get("witness"))?;
        let witness = decode_witness_hex(&witness_text).ok_or_else(|| code("bad_hex"))?;

        // The witness's framing is judged by the reader that judges a swap's witness, over a
        // placeholder offer, so that the offer's own rules come after it as the file's order says.
        let placeholder = SwapOffer::new(
            heartwood_primitives::Address::ZERO,
            WireAsset::from_bytes([1; 32]),
            1,
            WireAsset::from_bytes([2; 32]),
            1,
            0,
            0,
        )
        .map_err(refusal)?;
        let mut framed = placeholder.unsigned_bytes();
        framed.extend_from_slice(&witness);
        let framed = Swap::from_bytes(&framed, max_witness_entries).map_err(refusal)?;

        let offer = IdOffer::new(
            maker,
            give_asset,
            give_amount,
            want_asset,
            want_amount,
            expiry,
            nonce,
        )?;
        let signed = offer.with_witness(framed.witness().to_vec(), max_witness_entries)?;
        // An `offerId` is informational: when present it is exactly the recomputed id.
        if let Some(claimed) = object.get("offerId")
            && claimed.as_str() != Some(offer.id_hex().as_str())
        {
            return Err(code("offer_id_mismatch"));
        }
        Ok(signed)
    }
}

/// The length of an offer's unsigned bytes: the witness follows them in a swap body.
const UNSIGNED_LEN: usize = 141;

/// Lower-case hexadecimal of even length; `None` for anything else.
fn decode_witness_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs
        .iter()
        .map(|[high, low]| Some((digit(*high)? << 4) | digit(*low)?))
        .collect()
}
