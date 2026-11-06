//! The chain's own formats for the Go host: message signatures and sign-in version 2.
//!
//! A chain is loaded once and held by handle, as are the ML-DSA-65 keys; a key's secret never
//! leaves the session. Every operation name begins with `id`.

use std::collections::BTreeMap;

use iceroot_sdk_bindings::id::chain::IdChainHandle;
use iceroot_sdk_bindings::id::keys::IdKey;
use iceroot_sdk_bindings::id::{hex_encode, parse_hrp, signin};
use iceroot_sdk_bindings::{BindingError, Result};
use serde_json::{Value, json};

use crate::dispatch::{
    bytes, field, number, optional_number, parsed, profile, raw, secret_bytes, secret_text, text,
};

/// The chains and ML-DSA-65 keys of a session, by handle.
#[derive(Default)]
pub(crate) struct IdState {
    keys: BTreeMap<u32, IdKey>,
    chains: BTreeMap<u32, IdChainHandle>,
    next: u32,
}

fn milliseconds(v: &Value) -> Result<f64> {
    field(v, "now")?
        .as_f64()
        .ok_or_else(|| BindingError::argument("now must be milliseconds"))
}

impl IdState {
    fn handle(&mut self) -> Result<u32> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| BindingError::argument("handles exhausted"))?;
        Ok(self.next)
    }

    fn chain(&self, v: &Value) -> Result<&IdChainHandle> {
        self.chains
            .get(&number(v, "chain")?)
            .ok_or_else(|| BindingError::argument("chain is released or unknown"))
    }

    fn key(&self, v: &Value) -> Result<&IdKey> {
        self.keys.get(&number(v, "key")?).ok_or_else(|| {
            BindingError::new(
                "KeyReleased",
                "key is released or belongs to another session",
            )
        })
    }

    fn insert_key(&mut self, key: IdKey, hrp: &str) -> Result<Value> {
        let handle = self.handle()?;
        let result = json!({
            "handle": handle,
            "publicKey": hex_encode(&key.public_key()?),
            "address": key.address(parse_hrp(hrp)?)?,
            "path": key.path(),
        });
        self.keys.insert(handle, key);
        Ok(result)
    }

    /// Runs the operation `op` of the request `v`.
    pub(crate) fn call(&mut self, op: &str, v: &Value) -> Result<Value> {
        match op {
            "idChainLoad" => {
                let chain = IdChainHandle::load(&profile(v)?, &raw(v, "network")?)?;
                let handle = self.handle()?;
                let result = json!({"handle": handle, "summary": parsed(chain.summary())?});
                self.chains.insert(handle, chain);
                Ok(result)
            }
            "idChainRelease" => {
                self.chains.remove(&number(v, "chain")?);
                Ok(Value::Null)
            }
            "idKeyPhrase" => {
                let p = profile(v)?;
                let (account, index) = (number(v, "account")?, number(v, "index")?);
                // A host that holds the phrase and the passphrase as bytes sends them as
                // `phraseHex` and `passphraseHex`, so that it never makes a string of them (a JSON
                // string with an escape is unescaped by the parser into a buffer of its own,
                // which cannot be wiped); the text forms stay for hosts that cannot. Each secret
                // is made, in a buffer that is wiped whatever the outcome, only after every
                // argument that could be refused before it has been read.
                let mut phrase = secret_text(v, "phrase")?;
                let mut passphrase = secret_text(v, "passphrase")?;
                let key =
                    IdKey::from_phrase_secrets(&p, &mut phrase, account, index, &mut passphrase)?;
                self.insert_key(key, text(v, "hrp")?)
            }
            "idKeyKeystore" => {
                // The keystore's phrase is made inside this call and dropped in it; the host
                // gets the key's handle and public data, as from `idKeyPhrase`. The arguments
                // that are not secret are read, and the address prefix checked, before the key
                // derivation that opens the keystore; the password and the passphrase buffers
                // are wiped on every refusal, including a missing or non-hex `passphraseHex`
                // and a passphrase that is not UTF-8.
                let p = profile(v)?;
                let (account, index) = (number(v, "account")?, number(v, "index")?);
                let hrp = text(v, "hrp")?;
                parse_hrp(hrp)?;
                let max_memory_kib = optional_number(v, "maxMemoryKib")?;
                let keystore = bytes(v, "keystore")?;
                let mut password = secret_bytes(v, "password")?;
                let mut passphrase = secret_text(v, "passphrase")?;
                let key = IdKey::from_keystore(
                    &p,
                    &keystore,
                    &mut password,
                    account,
                    index,
                    &mut passphrase,
                    max_memory_kib,
                )?;
                self.insert_key(key, hrp)
            }
            "idKeySeed" => {
                let key = IdKey::from_seed(&mut secret_bytes(v, "seed")?)?;
                self.insert_key(key, text(v, "hrp")?)
            }
            "idKeyRelease" => {
                let id = number(v, "key")?;
                if let Some(key) = self.keys.get_mut(&id) {
                    key.release();
                }
                self.keys.remove(&id);
                Ok(Value::Null)
            }
            "idSignMessage" => parsed(
                self.key(v)?
                    .sign_message(self.chain(v)?, &bytes(v, "message")?)?,
            ),
            "idSignInSign" => parsed(self.key(v)?.sign_sign_in(
                self.chain(v)?,
                text(v, "message")?,
                text(v, "origin")?,
                milliseconds(v)?,
            )?),
            "idSignInBuild" => Ok(json!(signin::build_sign_in(
                self.chain(v)?,
                &raw(v, "request")?
            )?)),
            "idSignInParse" => parsed(signin::parse_sign_in(
                self.chain(v)?,
                text(v, "message")?,
                &raw(v, "expected")?,
                milliseconds(v)?,
            )?),
            "idSignInVerify" => parsed(signin::verify_sign_in(
                self.chain(v)?,
                text(v, "message")?,
                &raw(v, "expected")?,
                milliseconds(v)?,
                text(v, "signature")?,
            )?),
            "idVerifyMessage" => Ok(json!(signin::verify_message(
                self.chain(v)?,
                &bytes(v, "message")?,
                text(v, "publicKey")?,
                text(v, "signature")?,
            ))),
            _ => Err(BindingError::argument("unknown operation")),
        }
    }
}
