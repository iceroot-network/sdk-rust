//! The sign-in message, the challenge a website asks a wallet to sign. Version 2, for the IceRoot
//! network's own chain, is [`v2`]; the SDK builds and checks no other. [`is_sign_in_text`] reads
//! both versions, because a plain message signature is refused for the text of either (see
//! [`crate::message`]).
//!
//! This module holds what the versions share: the fixed lines, the times a message may carry
//! (`check_times`), the secure origins a website may have ([`is_allowed_origin`]) and what a
//! reader expects of a message ([`SignInExpected`]).

pub mod v2;

use crate::error::{Error, SignInProblem};
use crate::time::parse_rfc3339_ms;

/// The first line.
pub const TITLE: &str = "IceRoot Validator Portal sign-in";
/// The eleventh line.
pub const INTENT_LINE: &str =
    "Intent: Sign in to manage your validator proposal and contributions.";
/// The last line.
pub const NO_TRANSACTION_LINE: &str = "No transaction or transfer is authorized.";
/// The longest a message may be valid, and the oldest it may be, in milliseconds.
pub const MAX_LIFETIME_MS: i64 = 305_000;
/// How far ahead of the reader's clock a message may be issued, in milliseconds.
pub const MAX_CLOCK_AHEAD_MS: i64 = 30_000;

/// What a reader expects of a sign-in message. Unset fields are not compared, as in the format's
/// published checks, so a wallet sets every field: the origin of the page that asks (as the
/// browser reports it, never one the page claims) and the selected identity's public key and
/// address. Otherwise a message made for another website or another identity passes. The
/// TypeScript SDK requires all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignInExpected<'a> {
    /// The origin of the website that asks.
    pub origin: Option<&'a str>,
    /// The public key of the identity selected in the wallet, lowercase hex.
    pub public_key: Option<&'a str>,
    /// The address of that identity.
    pub address: Option<&'a str>,
}

pub(crate) fn problem(problem: SignInProblem) -> Error {
    Error::InvalidSignIn { problem }
}

/// The issue and expiry times of a message in milliseconds, once they are real dates and pass the
/// rules at the reader's time `now_ms`. Version 2 reads its times the same way.
///
/// Without the reader's clock, the times are read at the issue time: a challenge whose times pass
/// at some time also pass then, so a lapsed challenge is sign-in text too.
pub(crate) fn check_times(
    issued_at: &str,
    expires_at: &str,
    now_ms: Option<i64>,
) -> Result<(i64, i64), Error> {
    let (Some(issued), Some(expires)) = (parse_rfc3339_ms(issued_at), parse_rfc3339_ms(expires_at))
    else {
        return Err(problem(SignInProblem::Expired));
    };
    let now_ms = now_ms.unwrap_or(issued);
    let valid_times = expires > now_ms
        && issued <= now_ms.saturating_add(MAX_CLOCK_AHEAD_MS)
        && expires > issued
        && expires - issued <= MAX_LIFETIME_MS
        && now_ms.saturating_sub(issued) <= MAX_LIFETIME_MS;
    if !valid_times {
        return Err(problem(SignInProblem::Expired));
    }
    Ok((issued, expires))
}

/// The labels of the version 1 message's lines from the third on, in order.
const VERSION_ONE_LABELS: [&str; 8] = [
    "Origin: ",
    "URI: ",
    "Network: ",
    "Public key: ",
    "Address: ",
    "Nonce: ",
    "Issued at: ",
    "Expires at: ",
];

/// Whether `text` has the shape of a sign-in message of version 1, the format the SDK no longer
/// makes: twelve lines, the fixed ones as the format writes them and each field line with its
/// label. The values are not read, since reading the address needs the retired address format; a
/// text of this shape whose values would be refused is refused as plain text too.
fn is_version_one_shape(text: &str) -> bool {
    let lines: Vec<&str> = text.split('\n').collect();
    let [title, version, fields @ .., intent, no_transaction] = lines.as_slice() else {
        return false;
    };
    *title == TITLE
        && *version == "Version: 1"
        && *intent == INTENT_LINE
        && *no_transaction == NO_TRANSACTION_LINE
        && fields.len() == VERSION_ONE_LABELS.len()
        && fields
            .iter()
            .zip(VERSION_ONE_LABELS)
            .all(|(line, label)| line.starts_with(label))
}

/// Whether `text` is a sign-in message of any version: of the shape of version 1 (see above), or
/// version 2 (see [`v2`]) in its structure. Version 2 is read for any origin, account, network and
/// time, a lapsed challenge included. Plain message signing refuses such text, in every profile.
pub fn is_sign_in_text(text: &str) -> bool {
    is_version_one_shape(text) || v2::parse_text(text, None).is_ok()
}

/// Whether `origin` is a secure web origin in its serialized form: `https://host[:port]`, or
/// `http://` on `localhost`, `127.0.0.1` or `[::1]`, with a lowercase host, no path, no user
/// name and no default port.
pub fn is_allowed_origin(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.ends_with(':') && !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let default_port = match scheme {
        "https" => "443",
        "http" => "80",
        _ => return false,
    };
    if let Some(port) = port {
        let valid = !port.is_empty()
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && !port.starts_with('0')
            && port.parse::<u32>().is_ok_and(|port| port <= 65_535)
            && port != default_port;
        if !valid {
            return false;
        }
    }
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    match scheme {
        "http" => loopback,
        _ => loopback || is_ipv4(host) || is_domain(host),
    }
}

/// Whether `host` is an IPv4 address in its serialized form.
fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

/// Whether `host` is a lowercase domain name that a URL keeps as it is: labels of `a-z`, `0-9`
/// and inner hyphens, at most 63 characters each and 253 in all, with a last label that is not a
/// number (a URL would read such a host as an IPv4 address).
fn is_domain(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let numeric = |label: &str| {
        label.bytes().all(|byte| byte.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
    };
    labels.iter().all(label_ok) && labels.last().is_some_and(|last| !numeric(last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        for good in [
            "https://validators.example",
            "https://a.b.example:8443",
            "https://localhost",
            "https://1.2.3.4",
            "https://intranet",
            "http://localhost:3000",
            "http://127.0.0.1:8080",
            "http://[::1]:5173",
            "http://localhost",
        ] {
            assert!(is_allowed_origin(good), "{good}");
        }
        for bad in [
            "http://validators.example",
            "https://validators.example/",
            "https://validators.example/login",
            "https://Validators.example",
            "https://validators.example:443",
            "http://localhost:80",
            "https://user@validators.example",
            "https://validators.example:0",
            "https://validators.example:65536",
            "https://validators.example:08443",
            "https://validators.example:",
            "https://-bad.example",
            "https://a..example",
            "https://example.123",
            "https://01.2.3.4",
            "ftp://validators.example",
            "https://",
            "validators.example",
            "https://validators.example?x",
            "https://validators.example#x",
            "https://*.example",
        ] {
            assert!(!is_allowed_origin(bad), "{bad}");
        }
    }

    #[test]
    fn version_one_is_recognised_by_its_shape() {
        let text = [
            TITLE,
            "Version: 1",
            "Origin: https://validators.example",
            "URI: https://validators.example/login",
            "Network: heartwood-devnet-v90",
            "Public key: 034151a3ec46b5670a682b0a63394f863587d1bc97483b1b6c70eb58e7f0aed192",
            "Address: dEHxjxZybRiykTqqZUgfQoMqZZ3RxVj1dt",
            "Nonce: 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "Issued at: 2026-09-26T12:34:56Z",
            "Expires at: 2026-09-26T12:39:56Z",
            INTENT_LINE,
            NO_TRANSACTION_LINE,
        ]
        .join("\n");
        assert!(is_sign_in_text(&text));
        // A line more or less, or a title further down, is no sign-in message.
        assert!(!is_sign_in_text(&format!("{text}\n")));
        assert!(!is_sign_in_text(&format!("{text}\nExtra line")));
        assert!(!is_sign_in_text(&format!("note\n{text}")));
        assert!(!is_sign_in_text(&format!("{TITLE}\nVersion: 1")));
        assert!(!is_sign_in_text("hello"));
    }
}
