//! The declaration memo: who runs a validator, stated in the memo of a transaction the
//! validator's account sends.
//!
//! The memo is the ASCII text `iceroot:decl:v1` followed by zero or more ` name=value` fields,
//! the names `operator`, `host` and `country` each at most once. A value is written with the
//! unreserved characters (`ALPHA`, `DIGIT`, `-`, `.`, `_`, `~`) and `%XX` escapes. Decoded it is
//! 1 to 64 bytes of UTF-8 with no character of the Unicode categories Cc, Cf, Zl, Zp or Zs other
//! than the space U+0020, and neither begins nor ends with a space; `country` is two ASCII
//! capital letters. The whole memo is at most 255 bytes.
//!
//! [`Declaration::parse`] judges a memo the way the indexer does and says why it refuses one;
//! [`Declaration::build`] writes the memo of a declaration after the same rules. The text of
//! `operator` and `host` is the validator's own statement and no verified fact; a display
//! escapes it.
//!
//! Whether a memo counts (the sender is a registered validator's account, the block lies in its
//! registered period) and which one applies (the newest parsed one) are questions of the chain's
//! history, which the indexer answers (`validator_declarations`); this module judges one memo.

use thiserror::Error;

use crate::v2::types::{Transaction, TransactionMetadata};

/// The text every declaration memo starts with.
pub const MEMO_PREFIX: &str = "iceroot:decl:v1";

/// The longest memo a transaction carries, in bytes.
pub const MEMO_MAX_BYTES: usize = 255;

/// The longest decoded value, in bytes.
pub const VALUE_MAX_BYTES: usize = 64;

/// The code points of the Unicode general categories Cc, Cf, Zl, Zp and Zs, except U+0020, as
/// inclusive ranges in order. They are the same in the character database versions 15.0 and
/// 15.1, the version the specification names.
const REFUSED: [(u32, u32); 25] = [
    (0x0000, 0x001f),
    (0x007f, 0x00a0),
    (0x00ad, 0x00ad),
    (0x0600, 0x0605),
    (0x061c, 0x061c),
    (0x06dd, 0x06dd),
    (0x070f, 0x070f),
    (0x0890, 0x0891),
    (0x08e2, 0x08e2),
    (0x1680, 0x1680),
    (0x180e, 0x180e),
    (0x2000, 0x200f),
    (0x2028, 0x202f),
    (0x205f, 0x2064),
    (0x2066, 0x206f),
    (0x3000, 0x3000),
    (0xfeff, 0xfeff),
    (0xfff9, 0xfffb),
    (0x1_10bd, 0x1_10bd),
    (0x1_10cd, 0x1_10cd),
    (0x1_3430, 0x1_343f),
    (0x1_bca0, 0x1_bca3),
    (0x1_d173, 0x1_d17a),
    (0xe_0001, 0xe_0001),
    (0xe_0020, 0xe_007f),
];

/// Whether a declared value may hold this character: it is U+0020 or outside the refused
/// categories.
fn character_ok(character: char) -> bool {
    let code = u32::from(character);
    code == 0x20 || !in_ranges(&REFUSED, code)
}

/// The code points that are drawn as nothing, or as a blank, in addition to the refused categories:
/// the table of the asset specification (`assets.md`, section 3, 22 ranges, 4,245 code points) as
/// inclusive ranges in order. It holds the controls, every code point of the Unicode 15.1 property
/// `Default_Ignorable_Code_Point` (the bidirectional controls, the zero-width characters, the
/// variation selectors, the Hangul fillers, the tag characters and the rest), the line and
/// paragraph separators, the interlinear annotation characters and the braille blank U+2800. It is
/// written out here and never taken from a Unicode library, so a later Unicode version changes
/// nothing. It only widens what a display writes out: what a declaration may hold is `REFUSED`.
const HIDDEN: [(u32, u32); 22] = [
    (0x0000, 0x001f),
    (0x007f, 0x009f),
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    (0x061c, 0x061c),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x200b, 0x200f),
    (0x2028, 0x2029),
    (0x202a, 0x202e),
    (0x2060, 0x206f),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0f),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff0, 0xfff8),
    (0xfff9, 0xfffb),
    (0x1_bca0, 0x1_bca3),
    (0x1_d173, 0x1_d17a),
    (0xe_0000, 0xe_0fff),
];

/// Whether `code` lies in one of the inclusive `ranges`, which are in order.
fn in_ranges(ranges: &[(u32, u32)], code: u32) -> bool {
    ranges
        .binary_search_by(|&(first, last)| {
            if last < code {
                core::cmp::Ordering::Less
            } else if first > code {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Whether a display shows this character as it is: it is U+0020, or it is in neither the refused
/// categories nor the table of code points that are drawn as nothing or as a blank.
fn character_shown(character: char) -> bool {
    let code = u32::from(character);
    code == 0x20 || !(in_ranges(&REFUSED, code) || in_ranges(&HIDDEN, code))
}

/// A text safe to show: every character that a reader could not see is written as `\u{XXXX}`, and a
/// backslash as `\\`. That is every character of the categories a declaration refuses (control,
/// format, line and paragraph separators, space separators other than U+0020), every code point
/// of the Unicode 15.1 property `Default_Ignorable_Code_Point` (the variation selectors, the Hangul
/// fillers, the combining grapheme joiner, the tag characters and the rest) and the braille
/// blank U+2800. A display shows a memo, or any text a validator chose, through this and never as
/// it came.
pub fn escape_for_display(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        if character == '\\' {
            shown.push_str("\\\\");
        } else if character_shown(character) {
            shown.push(character);
        } else {
            shown.push_str(&format!("\\u{{{:04X}}}", u32::from(character)));
        }
    }
    shown
}

/// One of the three fields of a declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationField {
    /// The person or organisation running the validator.
    Operator,
    /// The hosting provider.
    Host,
    /// The country, two capital letters.
    Country,
}

impl DeclarationField {
    /// The field's name in the memo.
    pub const fn name(self) -> &'static str {
        match self {
            DeclarationField::Operator => "operator",
            DeclarationField::Host => "host",
            DeclarationField::Country => "country",
        }
    }

    fn from_name(name: &str) -> Option<DeclarationField> {
        [
            DeclarationField::Operator,
            DeclarationField::Host,
            DeclarationField::Country,
        ]
        .into_iter()
        .find(|field| field.name() == name)
    }
}

/// Why a value breaks the rules of the declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueProblem {
    /// The decoded value has no byte.
    Empty,
    /// The decoded value has more than 64 bytes.
    TooLong,
    /// The decoded bytes are not well-formed UTF-8.
    NotUtf8,
    /// The value holds a control, format, line or paragraph separator or space separator
    /// character (other than U+0020).
    Character(char),
    /// The value begins or ends with a space.
    EdgeSpace,
    /// `country` is not two ASCII capital letters.
    NotCountryCode,
}

/// Why a memo is not a declaration, or why a declaration cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeclarationProblem {
    /// The memo does not begin with `iceroot:decl:v1` (another version included).
    #[error("the memo does not begin with the declaration prefix")]
    Prefix,
    /// The memo has more than 255 bytes.
    #[error("the memo has more than 255 bytes")]
    TooLong,
    /// The memo holds a byte that is not ASCII (a value escapes such bytes).
    #[error("the memo holds a character that is not ASCII")]
    NotAscii,
    /// The memo breaks the grammar: a field that is not ` name=value`, an empty value, a
    /// character outside the unreserved set, or a `%` not followed by two hexadecimal digits.
    #[error("the memo breaks the grammar of a declaration")]
    Grammar,
    /// A field name that is not `operator`, `host` or `country`.
    #[error("the memo names a field that is not operator, host or country")]
    UnknownField,
    /// A field occurs twice.
    #[error("the memo repeats a field")]
    DuplicateField(DeclarationField),
    /// A value breaks a rule of the values.
    #[error("a value of the memo breaks the rules of the values")]
    Value {
        /// The field.
        field: DeclarationField,
        /// The rule.
        problem: ValueProblem,
    },
}

/// What a declaration memo states: a field it leaves out is not declared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declaration {
    /// The operator (text the validator chose).
    pub operator: Option<String>,
    /// The hosting provider (text the validator chose).
    pub host: Option<String>,
    /// The country, two ASCII capital letters.
    pub country: Option<String>,
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// Whether a decoded value follows the rules of the values for `field`.
pub(in crate::v2) fn value_problem(field: DeclarationField, text: &str) -> Option<ValueProblem> {
    if text.is_empty() {
        return Some(ValueProblem::Empty);
    }
    if text.len() > VALUE_MAX_BYTES {
        return Some(ValueProblem::TooLong);
    }
    if let Some(character) = text.chars().find(|c| !character_ok(*c)) {
        return Some(ValueProblem::Character(character));
    }
    if text.starts_with(' ') || text.ends_with(' ') {
        return Some(ValueProblem::EdgeSpace);
    }
    if field == DeclarationField::Country
        && !(text.len() == 2 && text.bytes().all(|byte| byte.is_ascii_uppercase()))
    {
        return Some(ValueProblem::NotCountryCode);
    }
    None
}

/// Percent-decodes a written value; `None` when it breaks the grammar of a value.
fn decode_value(written: &str) -> Option<Vec<u8>> {
    if written.is_empty() {
        return None;
    }
    let mut bytes = written.bytes();
    let mut decoded = Vec::with_capacity(written.len());
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let high = hex_digit(bytes.next()?)?;
                let low = hex_digit(bytes.next()?)?;
                decoded.push((high << 4) | low);
            }
            b'-' | b'.' | b'_' | b'~' => decoded.push(byte),
            other if other.is_ascii_alphanumeric() => decoded.push(other),
            _ => return None,
        }
    }
    Some(decoded)
}

/// Writes a value: the unreserved characters as they are, every other byte as `%XX`.
fn encode_value(text: &str, into: &mut String) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            into.push(char::from(byte));
        } else {
            into.push('%');
            for nibble in [byte >> 4, byte & 0x0f] {
                into.extend(
                    char::from_digit(u32::from(nibble), 16).map(|c| c.to_ascii_uppercase()),
                );
            }
        }
    }
}

impl Declaration {
    /// Whether all three fields are declared.
    pub fn complete(&self) -> bool {
        self.operator.is_some() && self.host.is_some() && self.country.is_some()
    }

    /// Whether the declaration states nothing (the memo is the prefix alone).
    pub fn is_empty(&self) -> bool {
        self.operator.is_none() && self.host.is_none() && self.country.is_none()
    }

    fn fields(&self) -> [(DeclarationField, Option<&String>); 3] {
        [
            (DeclarationField::Operator, self.operator.as_ref()),
            (DeclarationField::Host, self.host.as_ref()),
            (DeclarationField::Country, self.country.as_ref()),
        ]
    }

    /// Judges one memo: the declaration it makes, or the first rule it breaks (a memo that
    /// breaks one is unparsed: it exists in history and does not apply).
    pub fn parse(memo: &str) -> Result<Declaration, DeclarationProblem> {
        if !memo.is_ascii() {
            return Err(DeclarationProblem::NotAscii);
        }
        if memo.len() > MEMO_MAX_BYTES {
            return Err(DeclarationProblem::TooLong);
        }
        let rest = memo
            .strip_prefix(MEMO_PREFIX)
            .ok_or(DeclarationProblem::Prefix)?;
        let mut declaration = Declaration::default();
        if rest.is_empty() {
            return Ok(declaration);
        }
        let fields = rest.strip_prefix(' ').ok_or(DeclarationProblem::Grammar)?;
        for part in fields.split(' ') {
            let (name, written) = part.split_once('=').ok_or(DeclarationProblem::Grammar)?;
            let field =
                DeclarationField::from_name(name).ok_or(DeclarationProblem::UnknownField)?;
            let slot = match field {
                DeclarationField::Operator => &mut declaration.operator,
                DeclarationField::Host => &mut declaration.host,
                DeclarationField::Country => &mut declaration.country,
            };
            if slot.is_some() {
                return Err(DeclarationProblem::DuplicateField(field));
            }
            let decoded = decode_value(written).ok_or(DeclarationProblem::Grammar)?;
            let text = String::from_utf8(decoded).map_err(|_| DeclarationProblem::Value {
                field,
                problem: ValueProblem::NotUtf8,
            })?;
            if let Some(problem) = value_problem(field, &text) {
                return Err(DeclarationProblem::Value { field, problem });
            }
            *slot = Some(text);
        }
        Ok(declaration)
    }

    /// The memo of this declaration: the prefix, then the fields it states in the order
    /// operator, host, country, each value written with `%XX` for every byte outside the
    /// unreserved set. [`Declaration::parse`] reads it back as this declaration.
    ///
    /// # Errors
    ///
    /// A value that breaks the rules of the values, or a memo of more than 255 bytes.
    pub fn build(&self) -> Result<String, DeclarationProblem> {
        let mut memo = String::from(MEMO_PREFIX);
        for (field, text) in self.fields() {
            let Some(text) = text else { continue };
            if let Some(problem) = value_problem(field, text) {
                return Err(DeclarationProblem::Value { field, problem });
            }
            memo.push(' ');
            memo.push_str(field.name());
            memo.push('=');
            encode_value(text, &mut memo);
        }
        if memo.len() > MEMO_MAX_BYTES {
            return Err(DeclarationProblem::TooLong);
        }
        Ok(memo)
    }

    /// The declaration the memo of a transaction makes, read back from a transaction answer.
    ///
    /// `None` for a transaction with no memo and for the block-level transaction: neither is
    /// a candidate declaration. `Some(Err(..))` is a memo that is unparsed. That the sender is a
    /// validator's account, and whether this memo is the one that applies, are questions of the
    /// chain's history ([`Indexer::validator_declarations`](super::Indexer)).
    pub fn from_transaction(
        transaction: &Transaction,
    ) -> Option<Result<Declaration, DeclarationProblem>> {
        match &transaction.metadata {
            TransactionMetadata::Transaction(details) if !details.memo.is_empty() => {
                Some(Declaration::parse(&details.memo))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refused_ranges_are_ordered_and_apart() {
        assert!(REFUSED.windows(2).all(|pair| matches!(
            pair,
            [(_, first_last), (second_first, _)] if first_last < second_first
        )));
        for (first, last) in REFUSED {
            assert!(first <= last);
        }
        assert!(character_ok(' '));
        assert!(character_ok('a'));
        assert!(!character_ok('\u{a0}'));
        assert!(!character_ok('\u{202e}'));
        assert!(character_ok('\u{e0}'));
        assert!(character_ok('\u{10ffff}'));
    }

    #[test]
    fn the_hidden_ranges_are_ordered_apart_and_the_table_of_the_specification() {
        assert!(HIDDEN.windows(2).all(|pair| matches!(
            pair,
            [(_, first_last), (second_first, _)] if first_last < second_first
        )));
        assert!(HIDDEN.iter().all(|&(first, last)| first <= last));
        assert_eq!(HIDDEN.len(), 22);
        let points: u32 = HIDDEN.iter().map(|&(first, last)| last - first + 1).sum();
        assert_eq!(points, 4245);
        // Every refused character is hidden or a space separator: a display never shows less than a declaration refuses.
        for (first, last) in REFUSED {
            for code in first..=last {
                let character = char::from_u32(code).unwrap();
                assert!(!character_shown(character), "{code:04X}");
            }
        }
    }

    #[test]
    fn what_a_declaration_may_hold_is_unchanged_by_the_wider_display() {
        // The rules of the indexer are the refused categories only: the Hangul filler is a value the indexer accepts.
        assert!(character_ok('\u{3164}'));
        assert!(!character_shown('\u{3164}'));
        assert!(character_ok('\u{2800}'));
        assert!(!character_shown('\u{2800}'));
    }
}
