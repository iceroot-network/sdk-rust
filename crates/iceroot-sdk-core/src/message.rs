//! The text a plain message signature may cover.
//!
//! Off-chain messages are signed by the IceRoot chain's own format (`iceroot-sdk-id`), which asks
//! this module first what may be signed as a plain message, so that every format refuses the same
//! text:
//!
//! - Bytes that are not UTF-8 text are refused. A transaction's bytes never are text: they start
//!   with a header byte of 0xff.
//! - An ownership proof of a Solar address (`iceroot-sdk-legacy`) is signed exactly as a message
//!   is, so a plain signature of its text would be a valid proof. Text whose first line is the
//!   proof's title is refused: a proof is made only by the legacy package.
//! - A sign-in message ([`crate::signin`]) is the one text a wallet signs for a website, and it
//!   is signed only for the page that asks. Text that [`crate::signin::is_sign_in_text`] reads is
//!   refused, whichever version, network, origin, account and time it names, and whether or not
//!   it has lapsed: a challenge that a page of another origin fetched for the holder's key and
//!   relayed would give that page a valid sign-in.
//! - The text of an account link or its revocation, a format the SDK no longer makes, is refused
//!   all the same: text whose first line is a link's or a revocation's is never signed as a
//!   message, so that no plain signature can stand for one.

use crate::error::Error;

/// The first line of an ownership proof of a Solar address.
const PROOF_TITLE: &str = "IceRoot migration ownership proof";
/// The first line of an account link.
const LINK_TITLE: &str = "IceRoot account link";
/// The first line of an account link's revocation.
const LINK_REVOCATION_TITLE: &str = "IceRoot account link revocation";

/// Why a message given as bytes is refused.
const NOT_TEXT: &str = "a message is signed only as UTF-8 text";
/// Why an ownership proof's text is refused as a message.
const PROOF_TEXT: &str = "an ownership proof is signed only as a proof, never as a message";
/// Why an account link's or revocation's text is refused as a message.
const LINK_TEXT: &str = "an account link is never signed as a plain message";
/// Why a sign-in message is refused as a plain message.
const SIGN_IN_TEXT: &str =
    "a sign-in message is signed only for the page that asks for it, never as a plain message";

/// The first line of `text`.
fn first_line(text: &str) -> Option<&str> {
    text.split('\n').next()
}

/// `message` as the text a plain message signature may cover, in any profile: UTF-8 text that is
/// not an ownership proof's, an account link's or a sign-in message's of either version (see
/// [`crate::signin::is_sign_in_text`]). The signers of the formats call this before they sign, so
/// every profile refuses the same text.
///
/// # Errors
///
/// [`Error::InvalidArgument`] with the reason of the refusal.
pub fn plain_text(message: &[u8]) -> Result<&str, Error> {
    let Ok(text) = std::str::from_utf8(message) else {
        return Err(Error::InvalidArgument { reason: NOT_TEXT });
    };
    if first_line(text) == Some(PROOF_TITLE) {
        return Err(Error::InvalidArgument { reason: PROOF_TEXT });
    }
    if matches!(first_line(text), Some(LINK_TITLE | LINK_REVOCATION_TITLE)) {
        return Err(Error::InvalidArgument { reason: LINK_TEXT });
    }
    if crate::signin::is_sign_in_text(text) {
        return Err(Error::InvalidArgument {
            reason: SIGN_IN_TEXT,
        });
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signin::v2::{self, Fields};

    #[test]
    fn ordinary_text_is_signed_and_bytes_that_are_not_text_are_not() {
        assert_eq!(plain_text(b"hello"), Ok("hello"));
        assert_eq!(plain_text(b""), Ok(""));
        assert_eq!(plain_text("ünïcödé ✓".as_bytes()), Ok("ünïcödé ✓"));
        assert_eq!(
            plain_text(&[0xff, 0x00]),
            Err(Error::InvalidArgument { reason: NOT_TEXT })
        );
    }

    #[test]
    fn the_titles_of_the_retired_formats_are_refused() {
        let proof = format!("{PROOF_TITLE}\nVersion: 1");
        assert_eq!(
            plain_text(proof.as_bytes()),
            Err(Error::InvalidArgument { reason: PROOF_TEXT })
        );
        for title in [LINK_TITLE, LINK_REVOCATION_TITLE] {
            assert_eq!(
                plain_text(format!("{title}\nVersion: 1").as_bytes()),
                Err(Error::InvalidArgument { reason: LINK_TEXT })
            );
        }
        // Only the first line decides: the title further down is ordinary text.
        assert!(plain_text(format!("note\n{PROOF_TITLE}").as_bytes()).is_ok());
    }

    #[test]
    fn sign_in_text_of_version_two_is_refused_whatever_it_names() {
        let issued = 1_790_426_096;
        let key = "ab".repeat(v2::PUBLIC_KEY_HEX_LENGTH / 2);
        let address = format!("tice1{}", "q".repeat(58));
        let fields = Fields {
            origin: "https://validators.example",
            network: "iceroot-devnet",
            public_key: &key,
            address: &address,
            nonce: &"ab".repeat(32),
            issued_at: issued,
            expires_at: issued + 300,
        };
        let text = v2::compose(&fields).unwrap();
        let lapsed = v2::compose(&Fields {
            issued_at: 1_577_836_800,
            expires_at: 1_577_837_100,
            ..fields.clone()
        })
        .unwrap();
        let other_origin = v2::compose(&Fields {
            origin: "https://other.example",
            ..fields
        })
        .unwrap();
        let refused = Error::InvalidArgument {
            reason: SIGN_IN_TEXT,
        };
        for text in [text, lapsed, other_origin] {
            assert_eq!(plain_text(text.as_bytes()).unwrap_err(), refused);
        }
    }
}
