//! The declaration memo (`iceroot:decl:v1`): reading it, writing it, and reading it back from a
//! transaction answer. The memos are plain text: the table is the specification's own, and the
//! other texts are values that follow or break the rules of the values (character classes and
//! lengths), with no key, signature or encoded byte of the chain in them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use iceroot_sdk_api::Response;
use iceroot_sdk_api::v2::{
    Api, BlockIdentifier, ChainPin, Declaration, DeclarationField, DeclarationProblem, Hash32,
    MEMO_MAX_BYTES, VALUE_MAX_BYTES, ValueProblem, escape_for_display,
};
use serde_json::Value;

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";

fn bytes(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2");
    fs::read(path.join(name)).unwrap()
}

fn declared(operator: Option<&str>, host: Option<&str>, country: Option<&str>) -> Declaration {
    Declaration {
        operator: operator.map(str::to_owned),
        host: host.map(str::to_owned),
        country: country.map(str::to_owned),
    }
}

fn value_problem(field: DeclarationField, problem: ValueProblem) -> DeclarationProblem {
    DeclarationProblem::Value { field, problem }
}

/// The memos of the table of section 5 of the specification, with the reading it gives.
#[test]
fn the_specifications_table_of_memos_is_read_as_it_says() {
    use DeclarationField::{Country, Operator};
    let parsed: [(&str, Declaration, bool); 4] = [
        (
            "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE",
            declared(
                Some("Example Operator"),
                Some("Example Hosting"),
                Some("DE"),
            ),
            true,
        ),
        (
            "iceroot:decl:v1 country=DE",
            declared(None, None, Some("DE")),
            false,
        ),
        ("iceroot:decl:v1", Declaration::default(), false),
        (
            "iceroot:decl:v1 operator=A%20B",
            declared(Some("A B"), None, None),
            false,
        ),
    ];
    for (memo, declaration, complete) in parsed {
        let read = Declaration::parse(memo).unwrap();
        assert_eq!(read, declaration, "{memo}");
        assert_eq!(read.complete(), complete, "{memo}");
        // Written out again, the declaration gives the memo.
        assert_eq!(declaration.build().unwrap(), memo);
    }
    let unparsed: [(&str, DeclarationProblem); 9] = [
        (
            "iceroot:decl:v1 country=de",
            value_problem(Country, ValueProblem::NotCountryCode),
        ),
        (
            "iceroot:decl:v1 operator=A operator=B",
            DeclarationProblem::DuplicateField(Operator),
        ),
        ("iceroot:decl:v1 operator=A,B", DeclarationProblem::Grammar),
        (
            "iceroot:decl:v1 operator=%C2%A0x",
            value_problem(Operator, ValueProblem::Character('\u{a0}')),
        ),
        (
            "iceroot:decl:v1 operator=%0A",
            value_problem(Operator, ValueProblem::Character('\n')),
        ),
        (
            "iceroot:decl:v1 operator=%20",
            value_problem(Operator, ValueProblem::EdgeSpace),
        ),
        (
            "iceroot:decl:v1 operator=A%20",
            value_problem(Operator, ValueProblem::EdgeSpace),
        ),
        (
            "iceroot:decl:v1 operator=%E2%80%AE",
            value_problem(Operator, ValueProblem::Character('\u{202e}')),
        ),
        ("iceroot:decl:v2 operator=A", DeclarationProblem::Prefix),
    ];
    for (memo, problem) in unparsed {
        assert_eq!(Declaration::parse(memo), Err(problem), "{memo}");
    }
}

/// Texts that follow the grammar's shape and break one rule of the values, and the writing of the
/// grammar's other corners (the escape in either case, the order of the fields).
#[test]
fn the_rules_of_the_values_and_of_the_grammar() {
    use DeclarationField::{Host, Operator};
    // A hexadecimal escape is read in either case; the writer uses capitals.
    assert_eq!(
        Declaration::parse("iceroot:decl:v1 host=Gr%c3%bc%C3%9Fe").unwrap(),
        declared(None, Some("Grüße"), None)
    );
    assert_eq!(
        declared(None, Some("Grüße"), None).build().unwrap(),
        "iceroot:decl:v1 host=Gr%C3%BC%C3%9Fe"
    );
    // The fields may come in any order; the writer's order is operator, host, country.
    let any_order = Declaration::parse("iceroot:decl:v1 country=NL host=H operator=O").unwrap();
    assert_eq!(
        any_order.build().unwrap(),
        "iceroot:decl:v1 operator=O host=H country=NL"
    );
    // Unreserved characters stay as they are, every other byte is escaped.
    assert_eq!(
        declared(Some("a-b.c_d~E9"), Some("x/y"), None)
            .build()
            .unwrap(),
        "iceroot:decl:v1 operator=a-b.c_d~E9 host=x%2Fy"
    );
    let grammar = [
        "iceroot:decl:v1 ",
        "iceroot:decl:v1  operator=A",
        "iceroot:decl:v1x operator=A",
        "iceroot:decl:v1 operator=",
        "iceroot:decl:v1 operator",
        "iceroot:decl:v1 operator=%4",
        "iceroot:decl:v1 operator=%4G",
        "iceroot:decl:v1 operator=A=B",
        "iceroot:decl:v1 operator=A\tB",
        "iceroot:decl:v1 operator=A host=B ",
    ];
    for memo in grammar {
        assert_eq!(
            Declaration::parse(memo),
            Err(DeclarationProblem::Grammar),
            "{memo}"
        );
    }
    assert_eq!(
        Declaration::parse("iceroot:decl:v1 other=A"),
        Err(DeclarationProblem::UnknownField)
    );
    assert_eq!(Declaration::parse(""), Err(DeclarationProblem::Prefix));
    assert_eq!(
        Declaration::parse("iceroot:decl:v1 operator=é"),
        Err(DeclarationProblem::NotAscii)
    );
    // Not UTF-8 after decoding: a lone continuation byte.
    assert_eq!(
        Declaration::parse("iceroot:decl:v1 operator=%80"),
        Err(value_problem(Operator, ValueProblem::NotUtf8))
    );
    // Characters of the categories the rule names, one of each, and U+0020 inside.
    for (escape, character) in [
        ("%00", '\u{0}'),
        ("%7F", '\u{7f}'),
        ("%C2%80", '\u{80}'),
        ("%C2%AD", '\u{ad}'),
        ("%E1%9A%80", '\u{1680}'),
        ("%E2%80%80", '\u{2000}'),
        ("%E2%80%8B", '\u{200b}'),
        ("%E2%80%A8", '\u{2028}'),
        ("%E2%80%A9", '\u{2029}'),
        ("%E2%81%A0", '\u{2060}'),
        ("%E3%80%80", '\u{3000}'),
        ("%EF%BB%BF", '\u{feff}'),
        ("%F3%A0%80%81", '\u{e0001}'),
    ] {
        assert_eq!(
            Declaration::parse(&format!("iceroot:decl:v1 host=a{escape}b")),
            Err(value_problem(Host, ValueProblem::Character(character))),
            "{character:?}"
        );
    }
    assert!(Declaration::parse("iceroot:decl:v1 host=a%20%20b").is_ok());
    // Characters next to the refused ones are fine.
    assert!(Declaration::parse("iceroot:decl:v1 host=%C2%A1%C2%AE%E2%80%90%F0%9F%99%82").is_ok());
}

#[test]
fn the_length_of_a_value_and_of_a_memo_are_counted_in_bytes() {
    use DeclarationField::{Host, Operator};
    // The two bounds as the specification states them, not as the constants happen to be.
    assert_eq!(VALUE_MAX_BYTES, 64);
    assert_eq!(MEMO_MAX_BYTES, 255);
    assert!(declared(Some(&"a".repeat(64)), None, None).build().is_ok());
    assert_eq!(
        declared(Some(&"a".repeat(65)), None, None).build(),
        Err(value_problem(Operator, ValueProblem::TooLong))
    );
    let longest = "a".repeat(VALUE_MAX_BYTES);
    assert!(declared(Some(&longest), None, None).build().is_ok());
    let over = "a".repeat(VALUE_MAX_BYTES + 1);
    assert_eq!(
        declared(Some(&over), None, None).build(),
        Err(value_problem(Operator, ValueProblem::TooLong))
    );
    assert_eq!(
        Declaration::parse(&format!("iceroot:decl:v1 operator={over}")),
        Err(value_problem(Operator, ValueProblem::TooLong))
    );
    // 32 letters of two bytes make 64 bytes; 33 make 66.
    assert!(declared(None, Some(&"é".repeat(32)), None).build().is_ok());
    assert_eq!(
        declared(None, Some(&"é".repeat(33)), None).build(),
        Err(value_problem(Host, ValueProblem::TooLong))
    );
    assert_eq!(
        declared(Some(""), None, None).build(),
        Err(value_problem(Operator, ValueProblem::Empty))
    );
    // The whole memo is at most 255 bytes: 64 commas are 192 bytes once escaped.
    let commas = ",".repeat(64);
    let exactly = declared(Some(&commas), Some(&",".repeat(7)), Some("DE"))
        .build()
        .unwrap();
    assert_eq!(exactly.len(), MEMO_MAX_BYTES);
    assert!(Declaration::parse(&exactly).is_ok());
    let one_more = declared(
        Some(&commas),
        Some(&format!("{}a", ",".repeat(7))),
        Some("DE"),
    );
    assert_eq!(one_more.build(), Err(DeclarationProblem::TooLong));
    let memo = format!("{exactly}a");
    assert_eq!(Declaration::parse(&memo), Err(DeclarationProblem::TooLong));
}

#[test]
fn a_declaration_that_breaks_a_rule_is_not_written() {
    use DeclarationField::{Country, Host, Operator};
    for (declaration, problem) in [
        (
            declared(Some(" lead"), None, None),
            value_problem(Operator, ValueProblem::EdgeSpace),
        ),
        (
            declared(None, Some("trail "), None),
            value_problem(Host, ValueProblem::EdgeSpace),
        ),
        (
            declared(Some("tab\there"), None, None),
            value_problem(Operator, ValueProblem::Character('\t')),
        ),
        (
            declared(Some("zero\u{200b}width"), None, None),
            value_problem(Operator, ValueProblem::Character('\u{200b}')),
        ),
        (
            declared(None, None, Some("de")),
            value_problem(Country, ValueProblem::NotCountryCode),
        ),
        (
            declared(None, None, Some("DEU")),
            value_problem(Country, ValueProblem::NotCountryCode),
        ),
        (
            declared(None, None, Some("D1")),
            value_problem(Country, ValueProblem::NotCountryCode),
        ),
    ] {
        assert_eq!(declaration.build(), Err(problem), "{declaration:?}");
    }
}

#[test]
fn a_built_memo_is_read_back_as_the_declaration_it_was_built_from() {
    for declaration in [
        Declaration::default(),
        declared(Some("Op"), None, None),
        declared(
            Some("Müller & Söhne"),
            Some("Hosting AG, Zürich"),
            Some("CH"),
        ),
        declared(Some("株式会社 例"), Some("🙂 hosting"), Some("JP")),
        declared(Some("a b  c"), Some("~._-"), None),
        declared(Some("100%"), Some("50/50 = fair"), Some("US")),
    ] {
        let memo = declaration.build().unwrap();
        assert!(memo.is_ascii() && memo.len() <= MEMO_MAX_BYTES);
        assert_eq!(Declaration::parse(&memo).unwrap(), declaration, "{memo}");
        // Writing the reading again gives the same memo.
        assert_eq!(Declaration::parse(&memo).unwrap().build().unwrap(), memo);
    }
    assert!(Declaration::default().is_empty());
    assert!(!declared(None, None, Some("DE")).is_empty());
}

#[test]
fn the_memo_of_a_transaction_answer_is_read_back_plain_text_edit_of_the_memo_field() {
    let pin = ChainPin::new(
        Some(27668),
        Some(*Hash32::from_hex(GENESIS).unwrap().as_bytes()),
    )
    .unwrap();
    let unchecked = iceroot_sdk_api::v2::Unchecked::new(pin, "iceroot-devnet").unwrap();
    let configuration = unchecked
        .configuration()
        .decode(&Response::new(
            200,
            bytes("network-configuration.answer.json"),
        ))
        .unwrap();
    let api: Api = unchecked.accept(&configuration).unwrap();
    let fixture: Value = serde_json::from_slice(&bytes("block-transaction.answer.json")).unwrap();
    let hash = fixture["transaction"]["transaction_identifier"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let genesis = BlockIdentifier {
        index: 1,
        hash: Hash32::from_hex(GENESIS).unwrap(),
    };
    let call = api.block_transaction(genesis, Hash32::from_hex(&hash).unwrap(), false);
    // The transaction of the specification's example carries no memo: it is no declaration.
    let plain = call
        .decode(&Response::new(200, bytes("block-transaction.answer.json")))
        .unwrap();
    assert_eq!(Declaration::from_transaction(&plain.transaction), None);
    // The same answer with a memo text in the memo field (a plain text edit; no hash, key or
    // signature is touched).
    let memo = declared(
        Some("Example Operator"),
        Some("Example Hosting"),
        Some("DE"),
    )
    .build()
    .unwrap();
    let mut edited = fixture.clone();
    edited["transaction"]["metadata"]["memo"] = Value::String(memo.clone());
    let read = call
        .decode(&Response::new(200, edited.to_string()))
        .unwrap();
    assert_eq!(
        Declaration::from_transaction(&read.transaction),
        Some(Ok(declared(
            Some("Example Operator"),
            Some("Example Hosting"),
            Some("DE")
        )))
    );
    // A memo that is no declaration is reported as one that does not apply.
    edited["transaction"]["metadata"]["memo"] = Value::String("invoice 1042".to_owned());
    let read = call
        .decode(&Response::new(200, edited.to_string()))
        .unwrap();
    assert_eq!(
        Declaration::from_transaction(&read.transaction),
        Some(Err(DeclarationProblem::Prefix))
    );
}

#[test]
fn a_text_a_validator_chose_is_shown_escaped() {
    assert_eq!(escape_for_display("Example Operator"), "Example Operator");
    assert_eq!(escape_for_display("a\u{202e}b"), "a\\u{202E}b");
    assert_eq!(
        escape_for_display("line\nbreak\ttab"),
        "line\\u{000A}break\\u{0009}tab"
    );
    assert_eq!(escape_for_display("back\\slash"), "back\\\\slash");
    assert_eq!(escape_for_display("no\u{a0}break"), "no\\u{00A0}break");
    assert_eq!(escape_for_display("Zürich 🙂"), "Zürich 🙂");
}

#[test]
fn a_text_that_is_drawn_as_nothing_or_as_a_blank_is_shown_escaped() {
    // The characters that a reader sees as blank or not at all, though they are not control, format or separator characters.
    for (character, written) in [
        ('\u{3164}', "\\u{3164}"),
        ('\u{ffa0}', "\\u{FFA0}"),
        ('\u{2800}', "\\u{2800}"),
        ('\u{115f}', "\\u{115F}"),
        ('\u{1160}', "\\u{1160}"),
        ('\u{180b}', "\\u{180B}"),
        ('\u{180c}', "\\u{180C}"),
        ('\u{180d}', "\\u{180D}"),
        ('\u{fe0f}', "\\u{FE0F}"),
        ('\u{34f}', "\\u{034F}"),
        ('\u{e0100}', "\\u{E0100}"),
    ] {
        assert_eq!(
            escape_for_display(&format!("42{character}")),
            format!("42{written}")
        );
    }
    // Ordinary text, accents and an emoji without a selector are shown as they are.
    assert_eq!(escape_for_display("Zu\u{308}rich"), "Zu\u{308}rich");
    assert_eq!(
        escape_for_display("Hello, world 123 \u{f1} \u{e9} \u{65e5}\u{672c}\u{8a9e}"),
        "Hello, world 123 \u{f1} \u{e9} \u{65e5}\u{672c}\u{8a9e}"
    );
}

/// The table of the asset specification (`assets.md`, section 3): no code point of it is ever shown as it is.
#[test]
fn every_code_point_of_the_specification_table_is_escaped() {
    const TABLE: [(u32, u32); 22] = [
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
        (0x1bca0, 0x1bca3),
        (0x1d173, 0x1d17a),
        (0xe0000, 0xe0fff),
    ];
    let mut checked = 0;
    for (first, last) in TABLE {
        for code in first..=last {
            let character = char::from_u32(code).expect("a scalar value");
            let shown = escape_for_display(&format!("42{character}"));
            assert_eq!(shown, format!("42\\u{{{code:04X}}}"), "{code:04X}");
            checked += 1;
        }
    }
    assert_eq!(checked, 4245);
}
