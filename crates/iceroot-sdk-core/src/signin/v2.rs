//! The sign-in message, version 2: the challenge of a website for a wallet of the IceRoot
//! network's own chain.
//!
//! It has thirteen lines, separated by `\n` with no newline at the end. Version 1's lines keep
//! their places; version 2 names the network by the chain's own name, names the signature
//! algorithm, and carries the 1,952-byte ML-DSA-65 public key and the Bech32m address:
//!
//! ```text
//! IceRoot Validator Portal sign-in
//! Version: 2
//! Origin: <origin>
//! URI: <origin>/login
//! Network: <the network's name: 1 to 64 characters from a-z, 0-9 and ->
//! Algorithm: ml-dsa-65
//! Public key: <3,904 lowercase hexadecimal digits>
//! Address: <ice1... or tice1...>
//! Nonce: <64 lowercase hex digits>
//! Issued at: <RFC 3339 time>
//! Expires at: <RFC 3339 time>
//! Intent: Sign in to manage your validator proposal and contributions.
//! No transaction or transfer is authorized.
//! ```
//!
//! This module holds what needs no cryptography: the text, its forms and its times, which are
//! the same rules as version 1's. It cannot tell that the address is the key's or that the
//! network is the reader's chain; `iceroot_sdk_id::signin` (which has the key types and the
//! chain) checks those, and signs. Both ends of a sign-in use the same code, so they cannot
//! disagree. Plain message signing refuses any text [`parse_text`] accepts
//! ([`super::is_sign_in_text`]).

use super::{INTENT_LINE, NO_TRANSACTION_LINE, TITLE, check_times, is_allowed_origin, problem};
use crate::error::{Error, SignInProblem};
use crate::time::format_rfc3339_seconds;
use crate::utils::is_lower_hex;

/// The second line.
pub const VERSION_LINE: &str = "Version: 2";
/// The algorithm of the signature, as the SDK names it, and the sixth line without its label.
pub const ALGORITHM: &str = "ml-dsa-65";
/// The longest message, in bytes: the 3,904 digits of the public key and the other lines.
pub const MAX_LENGTH: usize = 8192;
/// The length of the public key's text: 1,952 bytes in lowercase hexadecimal.
pub const PUBLIC_KEY_HEX_LENGTH: usize = 3904;

/// What a server puts in a new version 2 sign-in message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields<'a> {
    /// The website's origin, for example `https://validators.example`.
    pub origin: &'a str,
    /// The network's name (`network.json`'s `name`).
    pub network: &'a str,
    /// The signer's public key: 1,952 bytes as 3,904 lowercase hexadecimal digits.
    pub public_key: &'a str,
    /// The signer's address in its Bech32m text.
    pub address: &'a str,
    /// A single-use nonce: 64 lowercase hex digits from 32 random bytes.
    pub nonce: &'a str,
    /// When the message is issued, in seconds since 1970-01-01T00:00:00Z.
    pub issued_at: i64,
    /// When it expires, in seconds since 1970-01-01T00:00:00Z; 1 to 300 seconds later.
    pub expires_at: i64,
}

/// A version 2 message's fields after the checks of its form and times.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Challenge {
    /// The website's origin.
    pub origin: String,
    /// The origin's `/login`.
    pub uri: String,
    /// The network's name.
    pub network: String,
    /// The signer's public key, lowercase hex.
    pub public_key: String,
    /// The signer's address.
    pub address: String,
    /// The nonce.
    pub nonce: String,
    /// When the message was issued, in milliseconds since 1970-01-01T00:00:00Z.
    pub issued_at_ms: i64,
    /// When it expires, in milliseconds since 1970-01-01T00:00:00Z.
    pub expires_at_ms: i64,
}

/// The version 2 message of `fields`. Each field is checked in the form [`parse_text`] reads.
///
/// # Errors
///
/// [`Error::InvalidSignIn`] with the problem of the first field that breaks its form.
pub fn compose(fields: &Fields<'_>) -> Result<String, Error> {
    let lifetime = fields.expires_at.checked_sub(fields.issued_at);
    if !lifetime.is_some_and(|lifetime| (1..=300).contains(&lifetime)) {
        return Err(problem(SignInProblem::Expired));
    }
    let (Some(issued), Some(expires)) = (
        format_rfc3339_seconds(fields.issued_at),
        format_rfc3339_seconds(fields.expires_at),
    ) else {
        return Err(problem(SignInProblem::Expired));
    };
    let text = [
        TITLE.to_owned(),
        VERSION_LINE.to_owned(),
        format!("Origin: {}", fields.origin),
        format!("URI: {}/login", fields.origin),
        format!("Network: {}", fields.network),
        format!("Algorithm: {ALGORITHM}"),
        format!("Public key: {}", fields.public_key),
        format!("Address: {}", fields.address),
        format!("Nonce: {}", fields.nonce),
        format!("Issued at: {issued}"),
        format!("Expires at: {expires}"),
        INTENT_LINE.to_owned(),
        NO_TRANSACTION_LINE.to_owned(),
    ]
    .join("\n");
    // The text is read back by the reader's own parser, so a server cannot make a message that
    // a wallet would refuse for its form.
    parse_text(&text, Some(fields.issued_at.saturating_mul(1000)))?;
    Ok(text)
}

/// Read the version 2 `message`: its lines, forms and times, at the reader's time `now_ms`
/// (milliseconds since 1970-01-01T00:00:00Z), or at its own issue time when `now_ms` is `None`.
/// Nothing is compared with what the reader expects: that is the checked path's.
///
/// # Errors
///
/// [`Error::InvalidSignIn`] with the reason: `format` (the number of lines, a fixed line or the
/// length), `field` (a missing label), `origin`, `network` (not a network name), `identity` (the
/// key, address or nonce in the wrong form) or `expired`.
pub fn parse_text(message: &str, now_ms: Option<i64>) -> Result<Challenge, Error> {
    if message.len() > MAX_LENGTH || message.contains('\r') {
        return Err(problem(SignInProblem::Format));
    }
    let lines: Vec<&str> = message.split('\n').collect();
    let [
        title,
        version,
        origin,
        uri,
        network,
        algorithm,
        public_key,
        address,
        nonce,
        issued_at,
        expires_at,
        intent,
        no_transaction,
    ] = lines.as_slice()
    else {
        return Err(problem(SignInProblem::Format));
    };
    let algorithm_line = format!("Algorithm: {ALGORITHM}");
    if *title != TITLE
        || *version != VERSION_LINE
        || *algorithm != algorithm_line
        || *intent != INTENT_LINE
        || *no_transaction != NO_TRANSACTION_LINE
    {
        return Err(problem(SignInProblem::Format));
    }
    let field = |line: &str, prefix: &str| -> Result<String, Error> {
        line.strip_prefix(prefix)
            .map(str::to_owned)
            .ok_or(problem(SignInProblem::Field))
    };
    let origin = field(origin, "Origin: ")?;
    let uri = field(uri, "URI: ")?;
    let network = field(network, "Network: ")?;
    let public_key = field(public_key, "Public key: ")?;
    let address = field(address, "Address: ")?;
    let nonce = field(nonce, "Nonce: ")?;
    let issued_at = field(issued_at, "Issued at: ")?;
    let expires_at = field(expires_at, "Expires at: ")?;

    if !is_allowed_origin(&origin) || uri != format!("{origin}/login") {
        return Err(problem(SignInProblem::Origin));
    }
    if !is_network_name(&network) {
        return Err(problem(SignInProblem::Network));
    }
    if public_key.len() != PUBLIC_KEY_HEX_LENGTH
        || !is_lower_hex(&public_key)
        || !is_address_text(&address)
        || nonce.len() != 64
        || !is_lower_hex(&nonce)
    {
        return Err(problem(SignInProblem::Identity));
    }
    let (issued_at_ms, expires_at_ms) = check_times(&issued_at, &expires_at, now_ms)?;
    Ok(Challenge {
        origin,
        uri,
        network,
        public_key,
        address,
        nonce,
        issued_at_ms,
        expires_at_ms,
    })
}

/// Whether `name` has the form of a network's name: 1 to 64 characters from `a-z`, `0-9` and `-`.
pub fn is_network_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `text` has the form of an address: the prefix `ice` or `tice`, the separator `1` and
/// 58 symbols of the Bech32 alphabet (52 of data and the six of the checksum), in lowercase. The
/// checksum is the address parser's to judge.
pub fn is_address_text(text: &str) -> bool {
    const ALPHABET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let Some(symbols) = text
        .strip_prefix("tice1")
        .or_else(|| text.strip_prefix("ice1"))
    else {
        return false;
    };
    symbols.len() == 58 && symbols.chars().all(|symbol| ALPHABET.contains(symbol))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ab";
    const ISSUED: i64 = 1_790_426_096;

    fn key_text() -> String {
        KEY.repeat(PUBLIC_KEY_HEX_LENGTH / 2)
    }

    fn address() -> String {
        format!("tice1{}", "q".repeat(58))
    }

    fn fields<'a>(key: &'a str, address: &'a str) -> Fields<'a> {
        Fields {
            origin: "https://validators.example",
            network: "iceroot-devnet",
            public_key: key,
            address,
            nonce: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            issued_at: ISSUED,
            expires_at: ISSUED + 300,
        }
    }

    fn problem_of<T: std::fmt::Debug>(result: Result<T, Error>) -> SignInProblem {
        match result {
            Err(Error::InvalidSignIn { problem }) => problem,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn compose_then_parse() {
        let (key, address) = (key_text(), address());
        let text = compose(&fields(&key, &address)).unwrap();
        assert_eq!(text.lines().count(), 13);
        assert!(text.starts_with(
            "IceRoot Validator Portal sign-in\nVersion: 2\nOrigin: https://validators.example\n\
             URI: https://validators.example/login\nNetwork: iceroot-devnet\n\
             Algorithm: ml-dsa-65\nPublic key: abab"
        ));
        assert!(text.ends_with(
            "Issued at: 2026-09-26T12:34:56Z\nExpires at: 2026-09-26T12:39:56Z\n\
             Intent: Sign in to manage your validator proposal and contributions.\n\
             No transaction or transfer is authorized."
        ));
        let challenge = parse_text(&text, Some(ISSUED * 1000 + 1000)).unwrap();
        assert_eq!(challenge.network, "iceroot-devnet");
        assert_eq!(challenge.address, address);
        assert_eq!(challenge.public_key, key);
        assert_eq!(challenge.issued_at_ms, ISSUED * 1000);
        assert_eq!(challenge.expires_at_ms, (ISSUED + 300) * 1000);
        assert_eq!(challenge.uri, "https://validators.example/login");
        // Without a clock the message is read at its issue time.
        assert!(parse_text(&text, None).is_ok());
        assert!(super::super::is_sign_in_text(&text));
    }

    #[test]
    fn rules_broken_by_a_well_formed_message() {
        let (key, address) = (key_text(), address());
        let good = fields(&key, &address);
        let now = Some(ISSUED * 1000 + 1000);
        let refused = |fields: Fields<'_>| problem_of(compose(&fields));
        assert_eq!(
            refused(Fields {
                origin: "http://validators.example",
                ..good.clone()
            }),
            SignInProblem::Origin
        );
        assert_eq!(
            refused(Fields {
                network: "Iceroot Devnet",
                ..good.clone()
            }),
            SignInProblem::Network
        );
        assert_eq!(
            refused(Fields {
                public_key: "abab",
                ..good.clone()
            }),
            SignInProblem::Identity
        );
        assert_eq!(
            refused(Fields {
                address: "dEHxjxZybRiykTqqZUgfQoMqZZ3RxVj1dt",
                ..good.clone()
            }),
            SignInProblem::Identity
        );
        assert_eq!(
            refused(Fields {
                nonce: "abc",
                ..good.clone()
            }),
            SignInProblem::Identity
        );
        assert_eq!(
            refused(Fields {
                expires_at: ISSUED + 301,
                ..good.clone()
            }),
            SignInProblem::Expired
        );
        let text = compose(&good).unwrap();
        assert_eq!(
            problem_of(parse_text(&text, Some(ISSUED * 1000 + 400_000))),
            SignInProblem::Expired
        );
        // Version 1's text is not version 2's, and the reverse.
        let version_one = text.replacen("Version: 2", "Version: 1", 1);
        assert_eq!(
            problem_of(parse_text(&version_one, now)),
            SignInProblem::Format
        );
        assert_eq!(problem_of(parse_text("hello", now)), SignInProblem::Format);
        let other_algorithm = text.replacen("ml-dsa-65", "ml-dsa-87", 1);
        assert_eq!(
            problem_of(parse_text(&other_algorithm, now)),
            SignInProblem::Format
        );
        let unlabelled = text.replacen("Nonce: ", "Number: ", 1);
        assert_eq!(
            problem_of(parse_text(&unlabelled, now)),
            SignInProblem::Field
        );
    }

    #[test]
    fn forms() {
        assert!(is_network_name("iceroot-devnet-2"));
        for name in ["", "UPPER", "with space", "under_score", &"a".repeat(65)] {
            assert!(!is_network_name(name), "{name}");
        }
        assert!(is_address_text(&address()));
        assert!(is_address_text(&format!("ice1{}", "q".repeat(58))));
        assert!(!is_address_text(&format!("tice1{}", "Q".repeat(58))));
        assert!(!is_address_text(&format!("tice1{}", "b".repeat(58))));
        assert!(!is_address_text(&format!("tice1{}", "q".repeat(57))));
        assert!(!is_address_text(&format!("nice1{}", "q".repeat(58))));
    }
}
