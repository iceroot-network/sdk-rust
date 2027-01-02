//! Building and signing the chain's transactions.
//!
//! A [`Builder`] holds what every transaction of one account shares (the chain, the fee schedule,
//! the sender and its nonce, the memo, the fee choice and the members that will sign) and makes a
//! [`Draft`] of each operation: the unsigned transaction with its fee already worked out. Signing
//! is split from building. [`Draft::signing_payload`] is the one message every member signs;
//! each signer makes its own witness entry ([`Draft::witness`], in any order and offline); and
//! [`Draft::attach`] puts the entries together into the [`Signed`] transaction that Heartwood's
//! decoder accepts. [`Draft::sign`] does the three for keys held here.
//!
//! Forms: a witness entry is `{ member, publicKey?, signature }` (the key is carried exactly when
//! the entry is member 0 of a transaction with nonce 1); a key with its proof of possession is
//! `{ publicKey, proof }`; a name authorization's entry is `{ member, signature }`; keys,
//! signatures and addresses' bytes are hexadecimal text; amounts, nonces and the fee are decimal
//! strings.

use iceroot_sdk::Amount;
use iceroot_sdk::profile::Hrp;
#[cfg(feature = "validator-builders")]
use iceroot_sdk_id::ValidatorKey;
use iceroot_sdk_id::relay::MilestoneFacts;
use iceroot_sdk_id::wire::{
    AnyPublicKey, AnySignature, Authentication, AuthorizationEntry, BuildError, CrossCheckPolicy,
    KeyRole, Operation, OperationKind, ProvenKey, RotateTarget, Sampling, SchemeId, TxRules,
    Witness, encode_unsigned, mldsa,
};
use iceroot_sdk_id::{
    Fee, IdAddress, IdBuilder, IdDraft, IdTransaction, NameAuthorization, NameRules,
};
use serde_json::{Map, Value, json};

use super::chain::{Ceremony, FeeScheduleHandle, IdChainHandle};
use super::keys::IdKey;
use super::{
    amount_member, decimal, decimal_u64, hex_decode, hex_encode, only, parse_address,
    parse_public_key,
};
use crate::error::{BindingError, Result};
use crate::json;

/// The kind of an operation as the bindings write it: the specification's type name in lower case
/// with hyphens (`transfer`, `second-key-register`, `name-claim`, ...).
pub fn kind_text(kind: OperationKind) -> String {
    kind.name().to_ascii_lowercase().replace('_', "-")
}

/// The operation named by `text` in either form (`name-register` or `NAME_REGISTER`).
pub fn kind_from_text(text: &str) -> Result<OperationKind> {
    OperationKind::from_name(&text.to_ascii_uppercase().replace('-', "_"))
        .ok_or_else(|| BindingError::argument(format!("no operation is named {text:?}")))
}

fn role_from_text(text: &str) -> Result<KeyRole> {
    match text {
        "account" => Ok(KeyRole::Account),
        "second" => Ok(KeyRole::Second),
        // A validator's own keys are proved only by a build that has the validator's builders.
        #[cfg(feature = "validator-builders")]
        "consensus" => Ok(KeyRole::Consensus),
        #[cfg(feature = "validator-builders")]
        "node" => Ok(KeyRole::Node),
        #[cfg(feature = "validator-builders")]
        _ => Err(BindingError::argument(
            "a key role is \"account\", \"second\", \"consensus\" or \"node\"",
        )),
        #[cfg(not(feature = "validator-builders"))]
        _ => Err(BindingError::argument(
            "a key role is \"account\" or \"second\": this build has no validator keys",
        )),
    }
}

fn refused_preview() -> BindingError {
    BindingError::new(
        "PreviewMismatch",
        "the transaction could not be read back from its bytes: it was not signed",
    )
}

/// A key with its proof of possession, as `{ publicKey, proof }`.
fn proven_json(proven: &ProvenKey) -> String {
    json!({
        "publicKey": hex_encode(proven.key.as_bytes()),
        "proof": hex_encode(proven.proof.as_bytes()),
    })
    .to_string()
}

fn signature(text: &str) -> Result<AnySignature> {
    AnySignature::from_bytes(SchemeId::MlDsa65, &hex_decode(text, "a signature")?)
        .map_err(|_| BindingError::new("InvalidSignature", "a signature is 3,309 bytes"))
}

fn proven_of(text: &str) -> Result<ProvenKey> {
    let object = json::parse_object(text, "the key with its proof")?;
    only(&object, &["publicKey", "proof"], "the key with its proof")?;
    Ok(ProvenKey {
        key: parse_public_key(json::string(&object, "publicKey")?)?,
        proof: signature(json::string(&object, "proof")?)?,
    })
}

fn member_of(object: &Map<String, Value>) -> Result<u8> {
    u8::try_from(json::unsigned(object, "member", u64::from(u8::MAX))?)
        .map_err(|_| BindingError::argument("member is out of range"))
}

pub(super) fn witness_json(witness: &Witness) -> Value {
    let mut object = Map::new();
    object.insert("member".into(), json!(witness.member));
    if let Some(key) = &witness.public_key {
        object.insert("publicKey".into(), json!(hex_encode(key.as_bytes())));
    }
    object.insert(
        "signature".into(),
        json!(hex_encode(witness.signature.as_bytes())),
    );
    Value::Object(object)
}

pub(super) fn witness_of(value: &Value) -> Result<Witness> {
    let object = json::object(value, "a witness entry")?;
    only(
        object,
        &["member", "publicKey", "signature"],
        "a witness entry",
    )?;
    let public_key = json::optional_string(object, "publicKey")?
        .map(parse_public_key)
        .transpose()?;
    Ok(Witness {
        scheme: SchemeId::MlDsa65,
        member: member_of(object)?,
        public_key,
        signature: signature(json::string(object, "signature")?)?,
    })
}

fn entry_json(entry: &AuthorizationEntry) -> Value {
    json!({ "member": entry.member, "signature": hex_encode(entry.signature.as_bytes()) })
}

fn entry_of(value: &Value) -> Result<AuthorizationEntry> {
    let object = json::object(value, "an authorization entry")?;
    only(object, &["member", "signature"], "an authorization entry")?;
    Ok(AuthorizationEntry {
        member: member_of(object)?,
        signature: signature(json::string(object, "signature")?)?,
    })
}

/// The fee choice: `{ kind: "floor" }` (the default), `{ kind: "exact", amount }` (at least the
/// floor) or `{ kind: "unchecked", amount }` (whatever the amount, for making the refusal of a
/// fee below the floor observable).
fn fee_of(value: &Value) -> Result<Fee> {
    let object = json::object(value, "the fee")?;
    match json::string(object, "kind")? {
        "floor" => {
            only(object, &["kind"], "the fee")?;
            Ok(Fee::Floor)
        }
        "exact" => {
            only(object, &["kind", "amount"], "the fee")?;
            Ok(Fee::Exact(amount_member(object, "amount")?))
        }
        "unchecked" => {
            only(object, &["kind", "amount"], "the fee")?;
            Ok(Fee::Unchecked(amount_member(object, "amount")?))
        }
        other => Err(BindingError::argument(format!("no fee kind is {other:?}"))),
    }
}

fn nonce_of(text: &str) -> Result<u64> {
    decimal_u64(&Value::String(text.to_owned()), "the nonce")
}

/// The builder of the transactions of one account at one nonce.
#[derive(Debug, Clone)]
pub struct Builder {
    pub(super) inner: IdBuilder,
    pub(super) hrp: Hrp,
}

impl Builder {
    /// A builder for a transaction of `sender` (address text) with `nonce` (a decimal string, the
    /// account's next nonce, from 1) on `chain`, paying fees by `fees`. `options` is a JSON object
    /// (or empty text): `{ memo?, fee?, signers?, nameListVersion?, assets? }` with the memo at
    /// most 255 bytes, the fee choice (see [`Builder`]'s module), the members that will sign
    /// (default `[0]`), the version of the name lists in force (default 1) and whether the asset
    /// release is in force (default `false`). The transaction rules are otherwise the fresh
    /// genesis's.
    pub fn new(
        chain: &IdChainHandle,
        fees: &FeeScheduleHandle,
        sender: &str,
        nonce: &str,
        options: &str,
    ) -> Result<Builder> {
        let sender = parse_address(chain.hrp(), sender)?;
        let inner = IdBuilder::new(
            chain.chain(),
            fees.schedule().clone(),
            sender,
            nonce_of(nonce)?,
        )?;
        Builder::configured(inner, chain.hrp(), options)
    }

    /// A builder for a transaction of the genesis block of `ceremony`: `sender` registers a
    /// validator, a name or a multisig account. Every signature and proof is bound to the ceremony
    /// id, the fee is 0, and no other operation is admitted.
    pub fn for_ceremony(
        ceremony: &Ceremony,
        sender: &str,
        nonce: &str,
        options: &str,
    ) -> Result<Builder> {
        let sender = parse_address(ceremony.hrp(), sender)?;
        let inner = IdBuilder::for_ceremony(ceremony.ceremony(), sender, nonce_of(nonce)?)?;
        Builder::configured(inner, ceremony.hrp(), options)
    }

    fn configured(mut inner: IdBuilder, hrp: Hrp, options: &str) -> Result<Builder> {
        if options.trim().is_empty() {
            return Ok(Builder { inner, hrp });
        }
        let options = json::parse_object(options, "the options")?;
        only(
            &options,
            &["memo", "fee", "signers", "nameListVersion", "assets"],
            "the options",
        )?;
        if let Some(assets) = json::optional(&options, "assets") {
            match assets.as_bool() {
                Some(true) => inner = inner.with_assets(),
                Some(false) => {}
                None => return Err(BindingError::argument("assets is not true or false")),
            }
        }
        if let Some(version) = json::optional(&options, "nameListVersion") {
            let version = version
                .as_u64()
                .and_then(|version| u32::try_from(version).ok())
                .ok_or_else(|| BindingError::argument("nameListVersion is not a whole number"))?;
            inner = inner.with_name_rules(NameRules::for_version(version)?);
        }
        if let Some(memo) = json::optional_string(&options, "memo")? {
            inner = inner.with_memo(memo)?;
        }
        if let Some(fee) = json::optional(&options, "fee") {
            inner = inner.with_fee(fee_of(fee)?);
        }
        if let Some(signers) = json::optional(&options, "signers") {
            let members = signers
                .as_array()
                .ok_or_else(|| BindingError::argument("signers is not an array"))?
                .iter()
                .map(|member| {
                    member
                        .as_u64()
                        .and_then(|member| u8::try_from(member).ok())
                        .ok_or_else(|| BindingError::argument("a member is a number from 0 to 255"))
                })
                .collect::<Result<Vec<u8>>>()?;
            inner = inner.with_signers(&members)?;
        }
        Ok(Builder { inner, hrp })
    }

    /// The same builder with what the milestone in force says
    /// ([`iceroot_sdk_id::relay::milestone_facts`] of the relay's checked configuration): the name
    /// lists of its `names.listVersion`, when it sets one; the four switches of the asset release
    /// (`seedbed.assets`, `.timeLocks`, `.htlc`, `.swaps`), so that an operation whose switch is
    /// off is refused as the node refuses it (`reserved_type`); the time-lock bounds; and the
    /// minimums the builder can check before anything is signed. A version of the name lists this
    /// release does not know is refused.
    pub fn with_milestone(mut self, facts: MilestoneFacts) -> Result<Builder> {
        self.inner = self.inner.with_milestone(&facts)?;
        Ok(self)
    }

    /// The proof of possession of `key` for the slot `role` (`account`, `second`, `consensus` or
    /// `node`), bound to this builder's sender, nonce and chain, as `{ publicKey, proof }`. The
    /// proof goes into a second key, a key rotation, a validator registration or an update.
    pub fn prove(&self, role: &str, key: &IdKey) -> Result<String> {
        Ok(proven_json(
            &self.inner.prove(role_from_text(role)?, key.key()?)?,
        ))
    }

    pub(super) fn draft(&self, draft: IdDraft) -> Draft {
        Draft {
            inner: draft,
            hrp: self.hrp,
        }
    }

    /// `TRANSFER` of ROOT: `outputs` is `[{ address, amount }]`, 1 to 256 recipients in the order
    /// given, each amount above 0.
    pub fn transfer(&self, outputs: &str) -> Result<Draft> {
        let lines = self.outputs(outputs)?;
        Ok(self.draft(self.inner.transfer(&lines)?))
    }

    /// `TRANSFER` of the asset `asset` (its id: 64 lower-case hexadecimal digits): `outputs` as
    /// for [`Builder::transfer`], each amount in the asset's base units. The fee is in ROOT, at a
    /// transfer's floor. Another asset than ROOT is built only under the asset release (the
    /// milestone's `seedbed.assets`, [`Builder::with_milestone`], or the option `assets`), as
    /// Heartwood's decoder reads it; before it the refusal is `BuildRefused` with the problem
    /// `asset_not_accepted`. The asset id of ROOT gives the transfer of ROOT.
    pub fn transfer_asset(&self, asset: &str, outputs: &str) -> Result<Draft> {
        let asset = iceroot_sdk_id::amount::parse_asset_id(asset)?;
        let lines = self.outputs(outputs)?;
        Ok(self.draft(self.inner.transfer_asset(asset, &lines)?))
    }

    fn outputs(&self, outputs: &str) -> Result<Vec<(IdAddress, Amount)>> {
        let value: Value = serde_json::from_str(outputs).map_err(|error| {
            BindingError::argument(format!("the outputs are not JSON: {error}"))
        })?;
        value
            .as_array()
            .ok_or_else(|| BindingError::argument("the outputs are not an array"))?
            .iter()
            .map(|line| {
                let line = json::object(line, "an output")?;
                only(line, &["address", "amount"], "an output")?;
                Ok((
                    parse_address(self.hrp, json::string(line, "address")?)?,
                    amount_member(line, "amount")?,
                ))
            })
            .collect()
    }

    /// `BURN` of `amount` (a decimal string) of ROOT.
    pub fn burn(&self, amount: &str) -> Result<Draft> {
        let units = decimal(&Value::String(amount.to_owned()), "the amount")?;
        Ok(self.draft(self.inner.burn(Amount::from_base_units(units))?))
    }

    /// `VOTE`: `entries` is `[{ validator, basisPoints }]`, put in the name order the wire
    /// requires. A vote names 20 to 53 validators with 1 to 500 basis points each, summing to
    /// 10,000; no entries at all withdraws the account's vote.
    pub fn vote(&self, entries: &str) -> Result<Draft> {
        let value: Value = serde_json::from_str(entries).map_err(|error| {
            BindingError::argument(format!("the entries are not JSON: {error}"))
        })?;
        let rows = value
            .as_array()
            .ok_or_else(|| BindingError::argument("the entries are not an array"))?
            .iter()
            .map(|entry| {
                let entry = json::object(entry, "a vote entry")?;
                only(entry, &["validator", "basisPoints"], "a vote entry")?;
                let basis_points = u16::try_from(json::unsigned(entry, "basisPoints", 10_000)?)
                    .map_err(|_| BindingError::argument("basisPoints is out of range"))?;
                Ok((json::string(entry, "validator")?.to_owned(), basis_points))
            })
            .collect::<Result<Vec<(String, u16)>>>()?;
        let borrowed: Vec<(&str, u16)> =
            rows.iter().map(|(name, bp)| (name.as_str(), *bp)).collect();
        Ok(self.draft(self.inner.vote(&borrowed)?))
    }

    /// `SECOND_KEY_REGISTER`: the account's second key, as `{ publicKey, proof }` made by
    /// [`Builder::prove`] with the role `second`.
    pub fn second_key_register(&self, key: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.second_key_register(proven_of(key)?)?))
    }

    /// `KEY_ROTATE` of the `account` key or the `second` key, with the new key as `{ publicKey,
    /// proof }` proved for that role.
    pub fn key_rotate(&self, target: &str, key: &str) -> Result<Draft> {
        let target = match target {
            "account" => RotateTarget::Account,
            "second" => RotateTarget::Second,
            _ => {
                return Err(BindingError::argument(
                    "a rotation target is \"account\" or \"second\"",
                ));
            }
        };
        Ok(self.draft(self.inner.key_rotate(target, proven_of(key)?)?))
    }

    /// `MULTISIG_REGISTER`: the account becomes `threshold` of `members`, a JSON array of public
    /// keys in hexadecimal text, whose order is the member numbering.
    pub fn multisig_register(&self, threshold: u8, members: &str) -> Result<Draft> {
        let value: Value = serde_json::from_str(members).map_err(|error| {
            BindingError::argument(format!("the members are not JSON: {error}"))
        })?;
        let keys = value
            .as_array()
            .ok_or_else(|| BindingError::argument("the members are not an array"))?
            .iter()
            .map(|member| {
                member
                    .as_str()
                    .ok_or_else(|| BindingError::argument("a member is not text"))
                    .and_then(parse_public_key)
            })
            .collect::<Result<Vec<AnyPublicKey>>>()?;
        Ok(self.draft(self.inner.multisig_register(threshold, &keys)?))
    }

    /// `NAME_REGISTER` of `name`, judged by the name lists in force before it is built.
    pub fn name_register(&self, name: &str) -> Result<Draft> {
        Ok(self.draft(self.inner.name_register(name)?))
    }

    /// `NAME_CLAIM`: the sender, a fresh account at nonce 1 signing with its one key, takes the
    /// name `authorization` gives it. `holder_nonce_now` (a decimal string) and `next_height`
    /// (the next block's height, a decimal string) come from the node: a stale or expired
    /// authorization is refused here.
    pub fn name_claim(
        &self,
        authorization: &Authorization,
        holder_nonce_now: &str,
        next_height: &str,
    ) -> Result<Draft> {
        let height = decimal_u64(&Value::String(next_height.to_owned()), "the height")?;
        Ok(self.draft(self.inner.name_claim(
            &authorization.inner,
            nonce_of(holder_nonce_now)?,
            height,
        )?))
    }

    #[cfg(feature = "validator-builders")]
    /// `SHARE_DECLARE`: a validator's reward-sharing terms, `share_basis_points` 0 to 10,000,
    /// `interval_days` 1 or 7, paid from the address `payout`.
    pub fn share_declare(
        &self,
        share_basis_points: u16,
        interval_days: u8,
        payout: &str,
    ) -> Result<Draft> {
        let payout = parse_address(self.hrp, payout)?;
        Ok(self.draft(
            self.inner
                .share_declare(share_basis_points, interval_days, payout)?,
        ))
    }

    #[cfg(feature = "validator-builders")]
    /// `VALIDATOR_REGISTER` with the `consensus` and `node` keys, each as `{ publicKey, proof }`
    /// proved for its role. `name` is the name to register with the validator, or `None` for an
    /// account that holds one already.
    pub fn validator_register(
        &self,
        name: Option<&str>,
        consensus: &str,
        node: &str,
    ) -> Result<Draft> {
        Ok(self.draft(self.inner.validator_register(
            name,
            proven_of(consensus)?,
            proven_of(node)?,
        )?))
    }

    #[cfg(feature = "validator-builders")]
    /// `VALIDATOR_UPDATE`: the key of `slot` (`consensus` or `node`) becomes `key`, proved for the
    /// slot's role.
    pub fn validator_update(&self, slot: &str, key: &str) -> Result<Draft> {
        let slot = match slot {
            "consensus" => ValidatorKey::Consensus,
            "node" => ValidatorKey::Node,
            _ => {
                return Err(BindingError::argument(
                    "a validator key slot is \"consensus\" or \"node\"",
                ));
            }
        };
        Ok(self.draft(self.inner.validator_update(slot, proven_of(key)?)?))
    }
}

/// The fields of an operation a person reads before signing: a transfer (`{ outputs: [{ address,
/// amount }] }`), a burn (`{ amount }`, with `asset` for a native asset), a vote (`{ entries }`),
/// a name registration (`{ name }`), a name claim (`{ name, holder, holderNonce, expiry }`), a
/// share declaration, the asset group's operations and the key operations (see
/// `asset_operation_json`); `null` for the others. Shared by [`Draft::preview`] and
/// [`Signed::summary`], so both write the same operation from the same code.
pub(super) fn operation_json(operation: &Operation, hrp: Hrp) -> Value {
    let text = |bytes: &[u8; 32]| IdAddress::from_bytes(*bytes).to_text(hrp);
    match operation {
        Operation::Transfer(transfer) => {
            let mut body = Map::new();
            // A transfer of ROOT reads as it always has; any other asset is named, so that a
            // holder never takes it for ROOT.
            if transfer.asset_id != [0; 32] {
                body.insert("asset".into(), json!(hex_encode(&transfer.asset_id)));
            }
            body.insert(
                "outputs".into(),
                json!(
                    transfer
                        .lines
                        .iter()
                        .map(|line| json!({
                            "address": text(&line.recipient),
                            "amount": line.amount.to_string(),
                        }))
                        .collect::<Vec<_>>()
                ),
            );
            Value::Object(body)
        }
        Operation::Burn(burn) => {
            let mut body = Map::new();
            // A burn of ROOT reads as it always has; any other asset is named, as in a transfer,
            // so that a holder never takes the burn of a native asset for the burn of ROOT.
            if burn.asset_id != [0; 32] {
                body.insert("asset".into(), json!(hex_encode(&burn.asset_id)));
            }
            body.insert("amount".into(), json!(burn.amount.to_string()));
            Value::Object(body)
        }
        Operation::Vote(vote) => json!({
            "entries": vote.entries.iter().map(|entry| json!({
                "validator": entry.name,
                "basisPoints": entry.basis_points,
            })).collect::<Vec<_>>(),
        }),
        Operation::NameRegister(name) => json!({ "name": name }),
        Operation::NameClaim(claim) => json!({
            "name": claim.name,
            "holder": text(&claim.holder),
            "holderNonce": claim.holder_nonce.to_string(),
            "expiry": claim.expiry,
        }),
        Operation::ShareDeclare(terms) => json!({
            "shareBasisPoints": terms.share_basis_points,
            "intervalDays": terms.interval_days,
            "payout": text(&terms.payout),
        }),
        other => super::assets::asset_operation_json(other, hrp),
    }
}

/// A transaction built and ready to sign.
#[derive(Debug, Clone)]
pub struct Draft {
    pub(super) inner: IdDraft,
    pub(super) hrp: Hrp,
}

impl Draft {
    /// What the draft is, in JSON: `{ id, kind, fee, feeFloor, length, signatureCount, members,
    /// signingPayload }`. `id` and `signingPayload` are hexadecimal text, the amounts decimal
    /// strings, `length` the length of the signed transaction.
    pub fn summary(&self) -> String {
        json!({
            "id": hex_encode(&self.inner.id().0),
            "kind": kind_text(self.inner.kind()),
            "fee": self.inner.fee().base_units().to_string(),
            "feeFloor": self.inner.fee_floor().base_units().to_string(),
            "length": self.inner.length(),
            "signatureCount": self.inner.signature_count(),
            "members": self.inner.members(),
            "signingPayload": hex_encode(&self.inner.signing_payload()),
        })
        .to_string()
    }

    /// The transaction id in hexadecimal text, fixed before anyone signs.
    pub fn id(&self) -> String {
        hex_encode(&self.inner.id().0)
    }

    /// The message every member signs.
    pub fn signing_payload(&self) -> Vec<u8> {
        self.inner.signing_payload()
    }

    /// The unsigned transaction's bytes, whose hash is the transaction id.
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>> {
        encode_unsigned(self.inner.unsigned()).map_err(|error| {
            BindingError::from(iceroot_sdk_id::Error::Build(BuildError::Refused(error)))
        })
    }

    /// The witness entry of `member` made with `key`, as `{ member, publicKey?, signature }`.
    pub fn witness(&self, member: u8, key: &IdKey) -> Result<String> {
        let witness = self.inner.witness(member, key.key()?)?;
        Ok(witness_json(&witness).to_string())
    }

    /// Puts the witness entries (a JSON array, in any order) together with the draft. Their
    /// members must be exactly the ones the fee was worked out for.
    pub fn attach(&self, witnesses: &str) -> Result<Signed> {
        let value: Value = serde_json::from_str(witnesses)
            .map_err(|error| BindingError::argument(format!("the witness is not JSON: {error}")))?;
        let entries = value
            .as_array()
            .ok_or_else(|| BindingError::argument("the witness is not an array"))?
            .iter()
            .map(witness_of)
            .collect::<Result<Vec<Witness>>>()?;
        Ok(Signed {
            inner: self.inner.attach(&entries)?,
        })
    }

    /// Signs with `keys`, given as (member, key), and returns the transaction.
    pub fn sign(&self, keys: &[(u8, &IdKey)]) -> Result<Signed> {
        let held = keys
            .iter()
            .map(|(member, key)| Ok((*member, key.key()?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Signed {
            inner: self.inner.sign(&held)?,
        })
    }

    /// What signing this draft will commit to, read from the unsigned transaction and written in
    /// the words [`Signed::summary`] uses, in JSON: `{ id, kind, sender, nonce, fee, feeFloor,
    /// memo, operation }`, the sender and the addresses of `operation` as text with the prefix
    /// `hrp` (`tice` or `ice`), amounts, nonce and fees decimal strings. Nothing of a signature
    /// is in it: none exists yet. The `id` is the id the signed transaction will have, so a
    /// preview and the transaction signed from the same draft agree on every member they share
    /// (`id`, `kind`, `sender`, `nonce`, `fee`, `memo`, `operation`).
    pub fn preview(&self, hrp: &str) -> Result<String> {
        self.preview_for(hrp, None)
    }

    /// [`Draft::preview`] with the key that will sign. The first transaction of an account
    /// (nonce 1) carries the account's key in its witness entry, and the decoder holds the key to
    /// the sender's address, so only with `key` can the bytes be read back; without it, a
    /// first transaction is previewed from the builder's own fields.
    pub fn preview_for(&self, hrp: &str, key: Option<&IdKey>) -> Result<String> {
        let hrp = super::parse_hrp(hrp)?;
        let first = self.inner.unsigned().nonce == 1;
        if first && key.is_none() {
            return Ok(self.preview_unread(hrp));
        }
        // What the holder reads is what Heartwood's decoder reads back from the canonical unsigned
        // bytes, never the builder's own struct: the bytes are written out, put together with
        // placeholder witnesses (zeros, never a signature) and decoded again, and the decoded
        // transaction must carry the id and the unsigned bytes of this draft.
        let bytes = self.unsigned_bytes()?;
        let witnesses: Vec<Witness> = self
            .inner
            .members()
            .iter()
            .map(|member| {
                let carried = self.inner.unsigned().nonce == 1 && *member == 0;
                Ok(Witness {
                    scheme: SchemeId::MlDsa65,
                    member: *member,
                    public_key: if carried {
                        Some(key.ok_or_else(refused_preview)?.key()?.public_key().clone())
                    } else {
                        None
                    },
                    signature: AnySignature::from_bytes(
                        SchemeId::MlDsa65,
                        &[0u8; mldsa::SIGNATURE_LEN],
                    )
                    .map_err(|_| refused_preview())?,
                })
            })
            .collect::<Result<_>>()?;
        let decoded = self
            .inner
            .attach(&witnesses)
            .map_err(|_| refused_preview())?;
        if decoded.id_hex() != self.id() || decoded.inner().unsigned_bytes() != bytes.as_slice() {
            return Err(refused_preview());
        }
        let unsigned = decoded.inner().unsigned();
        Ok(json!({
            "id": decoded.id_hex(),
            "kind": kind_text(unsigned.operation.kind()),
            "sender": IdAddress::from_bytes(unsigned.sender).to_text(hrp),
            "nonce": unsigned.nonce.to_string(),
            "fee": unsigned.fee.to_string(),
            "feeFloor": self.inner.fee_floor().base_units().to_string(),
            "memo": unsigned.memo.as_str(),
            "operation": operation_json(&unsigned.operation, hrp),
        })
        .to_string())
    }

    /// The preview as the builder's own fields give it (a first transaction with no key to read
    /// it back with).
    fn preview_unread(&self, hrp: Hrp) -> String {
        let unsigned = self.inner.unsigned();
        json!({
            "id": hex_encode(&self.inner.id().0),
            "kind": kind_text(unsigned.operation.kind()),
            "sender": IdAddress::from_bytes(unsigned.sender).to_text(hrp),
            "nonce": unsigned.nonce.to_string(),
            "fee": unsigned.fee.to_string(),
            "feeFloor": self.inner.fee_floor().base_units().to_string(),
            "memo": unsigned.memo.as_str(),
            "operation": operation_json(&unsigned.operation, hrp),
        })
        .to_string()
    }

    /// The address prefix the draft's addresses are written with.
    pub fn hrp(&self) -> Hrp {
        self.hrp
    }
}

/// The record the signatures of `signers` are verified against: the account key alone as member
/// 0, or a multisig record whose threshold is the number of signers. A member that is not among
/// the signers holds the key of another signer: no entry is made for it, so the key is never
/// used.
fn authentication_of(signers: &[(u8, &IdKey)]) -> Result<Authentication> {
    let keys = signers
        .iter()
        .map(|(member, key)| Ok((*member, key.key()?.public_key().clone())))
        .collect::<Result<Vec<_>>>()?;
    if let [(0, key)] = keys.as_slice() {
        return Ok(Authentication::Key(key.clone()));
    }
    let (Some((_, first)), Some(top)) = (
        keys.first(),
        keys.iter().map(|(member, _)| usize::from(*member)).max(),
    ) else {
        return Err(BindingError::argument("no key signs"));
    };
    let mut members = vec![first.clone(); top + 1];
    for (member, key) in &keys {
        if let Some(slot) = members.get_mut(usize::from(*member)) {
            *slot = key.clone();
        }
    }
    Ok(Authentication::Multisig {
        threshold: u8::try_from(keys.len())
            .map_err(|_| BindingError::argument("too many signers"))?,
        members,
    })
}

/// A signed transaction: one that Heartwood's decoder accepts.
#[derive(Debug, Clone)]
pub struct Signed {
    pub(super) inner: IdTransaction,
}

impl Signed {
    /// Reads one node transaction (JSON) under the fresh genesis rules. A sealed row returns
    /// `SealedTransaction` even when the call requested raw bytes.
    pub fn decode_history(transaction: &str) -> Result<Signed> {
        let row = serde_json::from_str(transaction)
            .map_err(super::bad_answer("the transaction is not an answer"))?;
        Ok(Signed {
            inner: IdTransaction::decode_history(&row, &TxRules::default())?,
        })
    }

    /// Reads signed `bytes` with Heartwood's decoder under the transaction rules of the fresh genesis. A
    /// refusal is `DecodeRefused` with the decoder's reason.
    pub fn decode(bytes: &[u8]) -> Result<Signed> {
        Ok(Signed {
            inner: IdTransaction::decode(bytes, &TxRules::default())?,
        })
    }

    /// Reads `bytes` under the rules of the milestone `facts` states (the switches of the asset
    /// release, the time-lock bounds, and the limits on a vote and on the length of a
    /// transaction), which a wallet needs to read a transaction from history. A double-sign
    /// record (`EVIDENCE`) is read too; it has no signature, so [`Signed::verify`] refuses it.
    /// [`Signed::decode`] reads under the fresh genesis's rules and refuses every operation of
    /// the asset group, and `EVIDENCE`, as `reserved_type`.
    pub fn decode_under(bytes: &[u8], facts: &MilestoneFacts) -> Result<Signed> {
        let mut rules = TxRules {
            seedbed: facts.seedbed,
            time_locks: facts.time_locks,
            // The relay's configuration does not state `finality.rulesFrom`. A reader takes the
            // type everywhere: only a network that enforces finality has such a transaction.
            evidence_active: true,
            ..TxRules::default()
        };
        // The facts are the tip's and history is older: a limit is the wider of the stated one
        // and the fresh genesis's, so that a changed limit refuses no transaction of before.
        if let Some(stated) = facts.votes {
            let votes = &mut rules.votes;
            votes.min_entries = votes.min_entries.min(stated.min_entries);
            votes.max_entries = votes.max_entries.max(stated.max_entries);
            votes.max_basis_points = votes.max_basis_points.max(stated.max_basis_points);
            votes.max_content_bytes = votes.max_content_bytes.max(stated.max_content_bytes);
        }
        if let Some(stated) = facts.max_transaction_bytes {
            rules.max_transaction_bytes = rules.max_transaction_bytes.max(stated);
        }
        Ok(Signed {
            inner: IdTransaction::decode(bytes, &rules)?,
        })
    }

    /// The wire bytes.
    pub fn bytes(&self) -> Vec<u8> {
        self.inner.bytes().to_vec()
    }

    /// The wire bytes in lower-case hexadecimal text.
    pub fn to_hex(&self) -> String {
        self.inner.to_hex()
    }

    /// The transaction id in hexadecimal text.
    pub fn id(&self) -> String {
        self.inner.id_hex()
    }

    /// Verifies the transaction's signatures with Heartwood's verifier: every witness entry
    /// against the key on record (`key`, or, when `None`, the key the transaction carries), in the
    /// scope of `chain` (the genesis hash) or, when `ceremony` is given, of the genesis block's
    /// ceremony; and the proof of possession of every key the operation introduces (a second key,
    /// a rotation, a validator's keys). The first failure is `InvalidSignature`; a transaction
    /// that carries no key with none on record is the same code.
    ///
    /// For an application, this is the check that a transaction made on another device is the
    /// one its key signed, before it is submitted.
    pub fn verify(
        &self,
        chain: &IdChainHandle,
        ceremony: Option<&Ceremony>,
        key: Option<&IdKey>,
    ) -> Result<()> {
        let record = match key {
            Some(key) => Some(Authentication::Key(key.key()?.public_key().clone())),
            None => None,
        };
        self.verify_record(chain, ceremony, record)
    }

    /// [`Signed::verify`] for a transaction signed by several keys, given as (member, key): a
    /// second key (members 0 and 1) or the members of a multisig account. Every witness entry is
    /// verified against the key of its member, and the members present must be exactly the ones
    /// given. A different set of member numbers returns `InvalidSignature` in any order of the
    /// supplied keys. A single key as member 0 is the same check as [`Signed::verify`] with that key.
    ///
    /// The threshold of a multisig account is the node's to judge, from the account's record:
    /// here the members that signed are the members that were meant to.
    pub fn verify_signers(&self, chain: &IdChainHandle, signers: &[(u8, &IdKey)]) -> Result<()> {
        let record = authentication_of(signers)?;
        let mut members: Vec<_> = signers.iter().map(|(member, _)| *member).collect();
        members.sort_unstable();
        let entries = self.inner.inner().witnesses();
        if !entries.iter().map(|entry| entry.member).eq(members) {
            return Err(BindingError::new(
                "InvalidSignature",
                "the witness members do not match the signers",
            ));
        }
        self.verify_record(chain, None, Some(record))
    }

    fn verify_record(
        &self,
        chain: &IdChainHandle,
        ceremony: Option<&Ceremony>,
        record: Option<Authentication>,
    ) -> Result<()> {
        let refused = |reason: &str| BindingError::new("InvalidSignature", reason.to_owned());
        let scope = match ceremony {
            Some(ceremony) => ceremony.ceremony().signing_scope(),
            None => chain.chain().signing_scope()?,
        };
        let transaction = self.inner.inner();
        let record = match record {
            Some(record) => record,
            None => Authentication::from_carried_key(transaction)
                .ok_or_else(|| refused("the transaction carries no key and none is on record"))?,
        };
        // The self-test runs once per process: a pass is remembered, and it need not be repeated.
        if !mldsa::self_test_has_passed() {
            mldsa::selftest::run()
                .map_err(|_| refused("the signature verifier could not be started"))?;
        }
        let policy = CrossCheckPolicy {
            transactions: Sampling { every: 1 },
            consensus_objects: mldsa::AfterAccept,
        };
        transaction
            .verify_witness(&record, &scope, &policy)
            .map_err(|_| refused("a signature of the transaction does not verify"))?;
        let unsigned = transaction.unsigned();
        let sender = unsigned.sender;
        let proofs: Vec<(&ProvenKey, KeyRole)> = match &unsigned.operation {
            Operation::SecondKeyRegister(second) => vec![(&second.key, KeyRole::Second)],
            Operation::KeyRotate(rotation) => {
                vec![(&rotation.key, rotation.target.proof_role())]
            }
            Operation::ValidatorRegister(registration) => vec![
                (&registration.consensus, KeyRole::Consensus),
                (&registration.node, KeyRole::Node),
            ],
            Operation::ValidatorUpdate(update) => vec![(&update.key, update.role)],
            _ => Vec::new(),
        };
        for (proven, role) in proofs {
            proven
                .verify(&policy, role, &sender, unsigned.nonce, &scope)
                .map_err(|_| refused("a proof of possession does not verify"))?;
        }
        Ok(())
    }

    /// What the transaction is, in JSON: `{ id, kind, sender, nonce, fee, memo, length,
    /// signatureCount, members, carriedKey, operation }`, the sender as address text with the
    /// prefix `hrp` (`tice` or `ice`). `operation` holds the fields of a transfer
    /// (`{ outputs: [{ address, amount }] }`), a burn (`{ amount }`, with `asset` for a native
    /// asset), a vote (`{ entries }`), a name registration (`{ name }`), a name claim (`{ name,
    /// holder, holderNonce, expiry }`), a share declaration, the asset group's operations, a
    /// second key (`{ keyId }`), a key rotation (`{ target, newKeyId }`), a multisig registration
    /// (`{ threshold, memberCount, members }`, the members' key ids) and a validator's
    /// registration or key update; it is `null` for the others.
    pub fn summary(&self, hrp: &str) -> Result<String> {
        let hrp = super::parse_hrp(hrp)?;
        let transaction = self.inner.inner();
        let unsigned = transaction.unsigned();
        let operation = operation_json(&unsigned.operation, hrp);
        Ok(json!({
            "id": self.inner.id_hex(),
            "kind": kind_text(unsigned.operation.kind()),
            "sender": IdAddress::from_bytes(unsigned.sender).to_text(hrp),
            "nonce": unsigned.nonce.to_string(),
            "fee": unsigned.fee.to_string(),
            "memo": unsigned.memo.as_str(),
            "length": self.inner.len(),
            "signatureCount": self.inner.signature_count(),
            "members": transaction.witnesses().iter().map(|entry| entry.member).collect::<Vec<_>>(),
            "carriedKey": transaction.carried_key().is_some(),
            "operation": operation,
        })
        .to_string())
    }
}

/// The holder's signed permission for a name claim.
#[derive(Debug, Clone)]
pub struct Authorization {
    inner: NameAuthorization,
}

impl Authorization {
    /// An authorization of `claimant` (address text) to claim `name` from `holder` (address text),
    /// valid while the holder's nonce is `holder_nonce` (a decimal string) and the height is below
    /// `expiry`, with no signature yet. The chain must have a genesis hash.
    pub fn new(
        chain: &IdChainHandle,
        name: &str,
        holder: &str,
        claimant: &str,
        holder_nonce: &str,
        expiry: u32,
    ) -> Result<Authorization> {
        Ok(Authorization {
            inner: NameAuthorization::new(
                chain.chain(),
                name,
                parse_address(chain.hrp(), holder)?,
                parse_address(chain.hrp(), claimant)?,
                nonce_of(holder_nonce)?,
                expiry,
            )?,
        })
    }

    /// The message each signing member signs.
    pub fn message(&self) -> Vec<u8> {
        self.inner.message()
    }

    /// The entry of `member` made with `key`, as `{ member, signature }`.
    pub fn entry(&self, member: u8, key: &IdKey) -> Result<String> {
        Ok(entry_json(&self.inner.entry(member, key.key()?)?).to_string())
    }

    /// The authorization with the entries (a JSON array of `{ member, signature }`), collected
    /// from the members in any order.
    pub fn with_entries(&self, entries: &str) -> Result<Authorization> {
        let value: Value = serde_json::from_str(entries).map_err(|error| {
            BindingError::argument(format!("the entries are not JSON: {error}"))
        })?;
        let entries = value
            .as_array()
            .ok_or_else(|| BindingError::argument("the entries are not an array"))?
            .iter()
            .map(entry_of)
            .collect::<Result<Vec<AuthorizationEntry>>>()?;
        Ok(Authorization {
            inner: self.inner.clone().with_entries(&entries)?,
        })
    }

    /// The authorization signed by `keys`, given as (member, key).
    pub fn sign(&self, keys: &[(u8, &IdKey)]) -> Result<Authorization> {
        let held = keys
            .iter()
            .map(|(member, key)| Ok((*member, key.key()?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Authorization {
            inner: self.inner.clone().sign(&held)?,
        })
    }

    /// Whether the authorization still holds: the holder's nonce is the one it is bound to and
    /// the next block's height is below the expiry (both decimal strings from the node).
    pub fn check_current(&self, holder_nonce_now: &str, next_height: &str) -> Result<()> {
        let height = decimal_u64(&Value::String(next_height.to_owned()), "the height")?;
        Ok(self
            .inner
            .check_current(nonce_of(holder_nonce_now)?, height)?)
    }

    /// The entries made so far, as a JSON array of `{ member, signature }`.
    pub fn entries(&self) -> String {
        Value::Array(self.inner.entries().iter().map(entry_json).collect()).to_string()
    }

    /// The authorization as the holder hands it to the claimant, in JSON: `{ name, holder,
    /// claimant, holderNonce, expiry, entries }`, the addresses as text with the prefix of the
    /// chain the authorization was made on, the holder's nonce a decimal string and the expiry a
    /// number. [`Authorization::from_json`] reads it back.
    pub fn to_json(&self, chain: &IdChainHandle) -> String {
        let hrp = chain.hrp();
        json!({
            "name": self.inner.name(),
            "holder": self.inner.holder().to_text(hrp),
            "claimant": self.inner.claimant().to_text(hrp),
            "holderNonce": self.inner.holder_nonce().to_string(),
            "expiry": self.inner.expiry(),
            "entries": self.inner.entries().iter().map(entry_json).collect::<Vec<_>>(),
        })
        .to_string()
    }

    /// The authorization of [`Authorization::to_json`]'s form, on `chain`, with its entries (at
    /// least one). The entries are not verified here: the node verifies them against the holder's
    /// keys when the claim is applied.
    pub fn from_json(chain: &IdChainHandle, text: &str) -> Result<Authorization> {
        let object = json::parse_object(text, "the authorization")?;
        only(
            &object,
            &[
                "name",
                "holder",
                "claimant",
                "holderNonce",
                "expiry",
                "entries",
            ],
            "the authorization",
        )?;
        let expiry = u32::try_from(json::unsigned(&object, "expiry", u64::from(u32::MAX))?)
            .map_err(|_| BindingError::argument("expiry is out of range"))?;
        let authorization = Authorization::new(
            chain,
            json::string(&object, "name")?,
            json::string(&object, "holder")?,
            json::string(&object, "claimant")?,
            json::string(&object, "holderNonce")?,
            expiry,
        )?;
        let entries = json::member(&object, "entries")?.to_string();
        authorization.with_entries(&entries)
    }

    /// What the holder reads before signing the authorization, in JSON: `{ kind:
    /// "name-authorization", name, holder, claimant, holderNonce, expiry }`, in the words of
    /// [`Authorization::to_json`]. Nothing of a signature is in it.
    pub fn preview(&self, chain: &IdChainHandle) -> String {
        let hrp = chain.hrp();
        json!({
            "kind": "name-authorization",
            "name": self.inner.name(),
            "holder": self.inner.holder().to_text(hrp),
            "claimant": self.inner.claimant().to_text(hrp),
            "holderNonce": self.inner.holder_nonce().to_string(),
            "expiry": self.inner.expiry(),
        })
        .to_string()
    }

    /// The holder's address.
    pub fn holder(&self, chain: &IdChainHandle) -> String {
        self.inner.holder().to_text(chain.hrp())
    }
}
