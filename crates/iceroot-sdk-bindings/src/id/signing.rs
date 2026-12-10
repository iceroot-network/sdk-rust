//! The rules that stand between a preview and a signature, and the check of a relay's token,
//! shared by every wallet host.
//!
//! The preview rule: the holder is shown what [`Draft::preview_for`] wrote from the draft's
//! unsigned bytes. [`sign_checked`] signs only a draft whose preview, written again from its own
//! unsigned bytes, still agrees with what was shown, then reads the signed bytes back with the
//! node's decoder and refuses (`PreviewMismatch`) when the id, the operation, the sender, the
//! nonce, the fee or the memo differ. A signature that does not verify is `InvalidSignature`.
//!
//! The relay rule: amounts are parsed and written with 18 decimals, so a relay that states
//! another token symbol or scale is refused ([`check_token`], `WrongToken`) before anything else
//! of it is used.

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::build::{Draft, Signed};
use super::chain::IdChainHandle;
use super::hex_encode;
use super::keys::IdKey;
use crate::error::{BindingError, Result};

/// The members a preview and the transaction signed from its draft must agree on.
pub const SHARED: [&str; 7] = ["id", "kind", "sender", "nonce", "fee", "memo", "operation"];

fn mismatch() -> BindingError {
    BindingError::new(
        "PreviewMismatch",
        "the signed transaction is not the one that was shown: it was not sent",
    )
}

/// The digest of a preview's text: what a confirmation carries, so that a confirmation of one
/// preview can never sign another draft.
pub fn preview_digest(preview: &str) -> String {
    hex_encode(&Sha256::digest(preview.as_bytes()))
}

/// Refuses (`WrongToken`) a relay whose token is not ROOT with 18 decimals.
pub fn check_token(symbol: &str, decimals: u32) -> Result<()> {
    if symbol != iceroot_sdk_id::amount::ROOT_SYMBOL
        || decimals != u32::from(iceroot_sdk_id::amount::ROOT_DECIMALS)
    {
        return Err(BindingError::new(
            "WrongToken",
            "the relay's token is not ROOT with 18 decimals: nothing was read from it",
        ));
    }
    Ok(())
}

/// Signs `draft` with `signers`, given as (member, key), after the holder confirmed the preview
/// `shown`, and gives the signed transaction with its decoded summary (no signature in it). The
/// members must be the ones the draft's fee was worked out for (`BuildRefused`, problem
/// `witness-members`, when they are not). The first transaction of an account is previewed with
/// the key of member 0, which it carries.
pub fn sign_checked(
    draft: &Draft,
    signers: &[(u8, &IdKey)],
    chain: &IdChainHandle,
    shown: &Value,
) -> Result<(Signed, Value)> {
    let hrp = draft.hrp();
    let key = signers
        .iter()
        .find_map(|(member, key)| (*member == 0).then_some(*key));
    // The preview is written again from the draft's own unsigned bytes and must still be the one
    // the holder was shown.
    let again: Value = serde_json::from_str(&draft.preview_for(hrp.as_str(), key)?)
        .map_err(|_| BindingError::new("BadResponse", "the preview could not be read"))?;
    for member in SHARED {
        if again.get(member) != shown.get(member) {
            return Err(mismatch());
        }
    }
    let signed = draft.sign(signers)?;
    signed.verify_signers(chain, signers)?;
    let read: Value = serde_json::from_str(&signed.summary(hrp.as_str())?).map_err(|_| {
        BindingError::new("BadResponse", "the signed transaction could not be read")
    })?;
    for member in SHARED {
        if read.get(member) != shown.get(member) {
            return Err(mismatch());
        }
    }
    Ok((signed, read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_with_eighteen_decimals_passes() {
        assert!(check_token("ROOT", 18).is_ok());
        assert_eq!(check_token("ROOT", 8).unwrap_err().code(), "WrongToken");
        assert_eq!(check_token("COIN", 18).unwrap_err().code(), "WrongToken");
    }

    #[test]
    fn a_digest_is_sha256_hex() {
        assert_eq!(
            preview_digest(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
