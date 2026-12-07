//! The asset id, the one value the node API client and the SDK's core share.
//!
//! The IceRoot chain's own answers are typed in [`crate::v2`], in the node's field names. With
//! the feature `serde`, an asset id is written as its text (`ROOT` or 64 hex digits).

use std::fmt;

/// Identifies an asset. Assets are always identified by id, never by symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssetId([u8; 32]);

impl AssetId {
    /// The native asset, ROOT.
    pub const ROOT: AssetId = AssetId([0; 32]);

    /// An asset id from its 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        AssetId(bytes)
    }

    /// The 32 bytes of the id.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Whether this is [`AssetId::ROOT`].
    pub fn is_root(self) -> bool {
        self == AssetId::ROOT
    }

    /// The asset id written as `text`: `ROOT`, or 64 hex digits in either case, as
    /// [`Display`](fmt::Display) writes it. `None` for anything else.
    pub fn parse(text: &str) -> Option<AssetId> {
        if text == "ROOT" {
            return Some(AssetId::ROOT);
        }
        if text.len() != 64 {
            return None;
        }
        let digit = |c: u8| {
            char::from(c)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        let mut bytes = [0u8; 32];
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (digit(*high)? << 4) | digit(*low)?;
        }
        Some(AssetId(bytes))
    }
}

impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str("ROOT");
        }
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(AssetId::ROOT.to_string(), "ROOT");
        assert_eq!(AssetId::from_bytes([1; 32]).to_string(), "01".repeat(32));
        assert_eq!(AssetId::parse("ROOT"), Some(AssetId::ROOT));
        assert_eq!(
            AssetId::parse(&"0A".repeat(32)),
            Some(AssetId::from_bytes([10; 32]))
        );
        for bad in [
            "root",
            "",
            "0a",
            "+a".repeat(32).as_str(),
            "gg".repeat(32).as_str(),
        ] {
            assert_eq!(AssetId::parse(bad), None, "{bad}");
        }
    }
}
