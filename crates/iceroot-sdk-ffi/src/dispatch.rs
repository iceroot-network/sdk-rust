use iceroot_sdk::Profile;
use iceroot_sdk::api::{Backoff, MAX_RESPONSE_BYTES};
use iceroot_sdk_bindings::{self as b, BindingError, Result};
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

use crate::id::IdState;

/// An isolated set of opaque keys and chains. Calls must be serialized by the host.
#[derive(Default)]
pub struct Session {
    ids: IdState,
}

pub(crate) fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value> {
    v.get(name)
        .ok_or_else(|| BindingError::argument(format!("missing {name}")))
}
pub(crate) fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| BindingError::argument(format!("{name} must be text")))
}
pub(crate) fn number(v: &Value, name: &str) -> Result<u32> {
    field(v, name)?
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| BindingError::argument(format!("{name} must be a u32")))
}
/// A u32 argument that may be left out, or given as null.
pub(crate) fn optional_number(v: &Value, name: &str) -> Result<Option<u32>> {
    match v.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => number(v, name).map(Some),
    }
}
pub(crate) fn bytes(v: &Value, name: &str) -> Result<Vec<u8>> {
    hex::decode(text(v, name)?).map_err(|_| BindingError::argument(format!("{name} must be hex")))
}
/// The bytes of a hex argument that is a secret: decoded into a buffer made at its final size, so
/// that no growing vector leaves a shorter copy behind, and wiped when it is dropped, whatever the
/// outcome.
pub(crate) fn secret_bytes(v: &Value, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let hex_text = text(v, name)?;
    let mut out = Zeroizing::new(vec![0u8; hex_text.len() / 2]);
    hex::decode_to_slice(hex_text, out.as_mut_slice())
        .map_err(|_| BindingError::argument(format!("{name} must be hex")))?;
    Ok(out)
}
/// The bytes of the secret text `name`, sent as hex in `<name>Hex` or else as text in `<name>`; in a
/// buffer of its own that is wiped when it is dropped. Text is copied into a buffer of its final
/// size.
pub(crate) fn secret_text(v: &Value, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let hex_name = format!("{name}Hex");
    if v.get(&hex_name).is_some() {
        secret_bytes(v, &hex_name)
    } else {
        Ok(Zeroizing::new(text(v, name)?.as_bytes().to_vec()))
    }
}
pub(crate) fn raw(v: &Value, name: &str) -> Result<String> {
    Ok(field(v, name)?.to_string())
}
/// A wait in whole milliseconds.
fn milliseconds(wait: Duration) -> u64 {
    u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
}
pub(crate) fn parsed(s: String) -> Result<Value> {
    serde_json::from_str(&s).map_err(|_| BindingError::argument("invalid JSON response"))
}
pub(crate) fn profile(v: &Value) -> Result<Profile> {
    b::profile::from_json(&raw(v, "profile")?)
}
/// What the host gets when an answer cannot be written: it never happens, as the answer is JSON.
const FAILED: &str = r#"{"error":{"code":"InvalidArgument","message":"the answer could not be written","details":{}}}"#;

/// A buffer an answer is written into. When it is full it moves to a larger block and wipes the
/// block it leaves: a vector that grows leaves the bytes it held, in whole, in the freed block, and
/// an answer can be a recovery phrase.
#[derive(Default)]
struct Growing(Vec<u8>);

impl std::io::Write for Growing {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.write_all(data)?;
        Ok(data.len())
    }
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.0.capacity() - self.0.len() < data.len() {
            let wanted = (self.0.len() + data.len())
                .max(self.0.capacity().saturating_mul(2))
                .max(256);
            let mut larger = Vec::with_capacity(wanted);
            larger.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = larger;
        }
        self.0.extend_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => (),
    }
}
impl Session {
    /// Calls a JSON request `{op, ...arguments}` and returns `{result}` or `{error}`.
    /// Parsed strings are wiped before returning. The host must wipe its original input too.
    pub fn call(&mut self, input: &[u8]) -> String {
        let result = match serde_json::from_slice::<Value>(input) {
            Ok(mut v) => {
                let result = self.dispatch(&v);
                wipe(&mut v);
                result
            }
            Err(_) => Err(BindingError::argument("invalid JSON request")),
        };
        let mut envelope = match result {
            Ok(result) => {
                Value::Object(serde_json::Map::from_iter([("result".to_owned(), result)]))
            }
            Err(e) => {
                json!({"error":{"code":e.code(),"message":e.message(),"details":e.details()}})
            }
        };
        let mut out = Growing::default();
        let written = serde_json::to_writer(&mut out, &envelope);
        wipe(&mut envelope);
        match (written, String::from_utf8(out.0)) {
            (Ok(()), Ok(output)) => output,
            (_, Ok(mut output)) => {
                output.zeroize();
                FAILED.to_owned()
            }
            (_, Err(error)) => {
                error.into_bytes().zeroize();
                FAILED.to_owned()
            }
        }
    }

    fn dispatch(&mut self, v: &Value) -> Result<Value> {
        match text(v, "op")? {
            "profile" => {
                let p = profile(v)?;
                Ok(
                    json!({"profile":parsed(b::profile::to_json(&p))?,"capabilities":b::profile::capabilities(&p)}),
                )
            }
            "phraseGenerate" => Ok(Value::String(
                b::phrase::generate_phrase()?.phrase().to_owned(),
            )),
            "phraseCheck" => parsed(b::phrase::check_phrase(text(v, "phrase")?.into())),
            "keystoreEncrypt" => Ok(json!(hex::encode(b::keystore::keystore_encrypt(
                &mut secret_bytes(v, "phrase")?,
                &mut secret_bytes(v, "password")?,
                &raw(v, "params")?
            )?))),
            "keystoreInspect" => parsed(b::keystore::keystore_inspect(&bytes(v, "keystore")?)?),
            "keystoreReencrypt" => Ok(json!(hex::encode(
                b::keystore::keystore_reencrypt_with_bounds(
                    &bytes(v, "keystore")?,
                    &mut secret_bytes(v, "password")?,
                    &raw(v, "params")?,
                    optional_number(v, "maxMemoryKib")?,
                )?
            ))),
            "keystoreChangePassword" => Ok(json!(hex::encode(
                b::keystore::keystore_change_password_with_bounds(
                    &bytes(v, "keystore")?,
                    &mut secret_bytes(v, "password")?,
                    &mut secret_bytes(v, "newPassword")?,
                    &raw(v, "params")?,
                    optional_number(v, "maxMemoryKib")?,
                )?
            ))),
            "keystoreArmor" => Ok(json!(b::keystore::keystore_armor(&bytes(v, "keystore")?))),
            "keystoreDearmor" => Ok(json!(hex::encode(b::keystore::keystore_dearmor(text(
                v, "text"
            )?)?))),
            "vote" => {
                let operation = text(v, "operation")?;
                let result = b::vote::vote_call(
                    operation,
                    text(v, "first")?,
                    text(v, "second")?,
                    text(v, "third")?,
                )?;
                if result.is_empty() {
                    Ok(Value::Null)
                } else if operation == "voter" {
                    // One word (`validator` or `ordinary`), not JSON.
                    Ok(json!(result))
                } else {
                    parsed(result)
                }
            }
            "relay" => Ok(json!(b::api::check_relay(text(v, "url")?)?)),
            // The host's transport keeps to the client's bounds: it reads at most
            // `maxResponseBytes` of an answer, and waits after HTTP 429 as `backoffDelay` says.
            "transportLimits" => Ok(json!({
                "maxResponseBytes": MAX_RESPONSE_BYTES,
                "maxRetryAfterMs": milliseconds(Backoff::MAX_RETRY_AFTER),
            })),
            "backoffDelay" => {
                let retry_after = match v.get("retryAfterMs") {
                    None | Some(Value::Null) => None,
                    Some(ms) => Some(Duration::from_millis(ms.as_u64().ok_or_else(|| {
                        BindingError::argument("retryAfterMs must be whole milliseconds")
                    })?)),
                };
                Ok(Backoff::default()
                    .delay(number(v, "attempt")?, retry_after)
                    .map_or(Value::Null, |wait| json!(milliseconds(wait))))
            }
            op if op.starts_with("id") => self.ids.call(op, v),
            _ => Err(BindingError::argument("unknown operation")),
        }
    }
}
