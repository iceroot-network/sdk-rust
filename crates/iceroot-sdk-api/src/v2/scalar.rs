//! The scalar forms of the node API: 64-digit hashes and decimal strings.

use std::fmt;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};

/// A hash, id or key id: 32 bytes, written as 64 lowercase hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash32([u8; 32]);

impl Hash32 {
    /// The hash from its bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Hash32(bytes)
    }

    /// The hash from 64 lowercase hexadecimal digits; upper case and any other length are refused.
    pub fn from_hex(text: &str) -> Option<Self> {
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        if !rest.is_empty() || pairs.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (slot, [high, low]) in bytes.iter_mut().zip(pairs) {
            *slot = (nibble(*high)? << 4) | nibble(*low)?;
        }
        Some(Hash32(bytes))
    }

    /// The bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The 64 lowercase hexadecimal digits.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({})", self.to_hex())
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Hash32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Hash32::from_hex(&text)
            .ok_or_else(|| de::Error::custom("a hash is 64 lowercase hexadecimal digits"))
    }
}

/// The digits of a decimal string of the node API: `0`, or a non-zero digit and more digits.
pub(crate) fn parse_decimal(text: &str) -> Option<u128> {
    let bytes = text.as_bytes();
    let plain = !bytes.is_empty()
        && bytes.iter().all(u8::is_ascii_digit)
        && (bytes.len() == 1 || bytes.first() != Some(&b'0'));
    if plain { text.parse().ok() } else { None }
}

/// A decimal string as a `u64` (nonces, fees' counters).
pub(crate) mod dec_u64 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_decimal(&text)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| de::Error::custom("a decimal string of at most 64 bits"))
    }
}

/// A decimal string as a `u128` (amounts, fees).
pub(crate) mod dec_u128 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_decimal(&text)
            .ok_or_else(|| de::Error::custom("a decimal string of at most 128 bits"))
    }
}

/// A signed amount of the node API: a decimal string of base units that may begin with one `-`
/// before a non-zero magnitude (a debit in an operation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AmountValue {
    /// Whether the amount is a debit.
    pub negative: bool,
    /// The magnitude, at most 2^128 - 1.
    pub magnitude: u128,
}

impl AmountValue {
    /// The amount from its text, by the digit rules of the node API.
    pub fn parse(text: &str) -> Option<Self> {
        let (negative, digits) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let magnitude = parse_decimal(digits)?;
        if negative && magnitude == 0 {
            return None;
        }
        Some(AmountValue {
            negative,
            magnitude,
        })
    }

    /// The value when it is not a debit.
    pub const fn non_negative(&self) -> Option<u128> {
        if self.negative {
            None
        } else {
            Some(self.magnitude)
        }
    }
}

impl fmt::Display for AmountValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("-")?;
        }
        write!(f, "{}", self.magnitude)
    }
}

impl Serialize for AmountValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AmountValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        AmountValue::parse(&text)
            .ok_or_else(|| de::Error::custom("an amount is a decimal string of base units"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_decimals_follow_the_digit_rules() {
        let text = "ab".repeat(32);
        assert_eq!(Hash32::from_hex(&text).unwrap().to_hex(), text);
        assert!(Hash32::from_hex(&"AB".repeat(32)).is_none());
        assert!(Hash32::from_hex(&"ab".repeat(31)).is_none());
        assert_eq!(parse_decimal("0"), Some(0));
        assert_eq!(parse_decimal("10"), Some(10));
        for bad in ["", "01", "+1", "1.0", " 1", "-1"] {
            assert_eq!(parse_decimal(bad), None, "{bad:?}");
        }
        assert_eq!(parse_decimal(&u128::MAX.to_string()), Some(u128::MAX));
        assert_eq!(parse_decimal(&format!("{}0", u128::MAX)), None);
        assert_eq!(
            AmountValue::parse("-5"),
            Some(AmountValue {
                negative: true,
                magnitude: 5
            })
        );
        assert_eq!(AmountValue::parse("-0"), None);
        assert_eq!(AmountValue::parse("-").map(|a| a.magnitude), None);
        assert_eq!(AmountValue::parse("7").unwrap().non_negative(), Some(7));
    }
}
