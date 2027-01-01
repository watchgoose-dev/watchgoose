// SPDX-License-Identifier: MPL-2.0

use crate::{
    codec::{Encoded, ReadProgress, StringForm, ValueSeed},
    value::Value,
};
use serde::{Serialize, de::DeserializeSeed};
use serde_json::{Deserializer, Error, Serializer, ser::PrettyFormatter};
use std::io::{self, Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    Compact,
    Pretty,
}

// <llm-prose>
/// This makes many small writes to `out`, so wrap a file or socket in a `BufWriter`.
// </llm-prose>
pub fn write<W: Write>(out: &mut W, value: &Value, style: Style) -> io::Result<()> {
    let encoded = Encoded { value, strings: StringForm::Text };
    match style {
        Style::Compact => encoded.serialize(&mut Serializer::new(out))?,
        Style::Pretty => {
            let formatter = PrettyFormatter::with_indent(b"    ");
            encoded.serialize(&mut Serializer::with_formatter(out, formatter))?;
        }
    }
    Ok(())
}

// <llm-prose>
/// Parses a single value, failing if it exceeds `max_values` including nested values.
// </llm-prose>
pub fn parse(text: &[u8], max_values: usize) -> Result<Value, Error> {
    parse_with(text, &ReadProgress::new(max_values))
}

pub fn parse_with(text: &[u8], progress: &ReadProgress) -> Result<Value, Error> {
    let mut deserializer = Deserializer::from_slice(text);
    let value = ValueSeed(progress).deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

pub fn read_with(reader: impl Read, progress: &ReadProgress) -> Result<Value, Error> {
    ValueSeed(progress).deserialize(&mut Deserializer::from_reader(reader))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::value::testing::{Strings, untabled, values};
    use hegel::{TestCase, generators as gs};

    fn encode(value: &Value, style: Style) -> io::Result<String> {
        let mut text = Vec::new();
        write(&mut text, value, style)?;
        Ok(String::from_utf8(text).expect("JSON is UTF-8"))
    }

    #[hegel::test(test_cases = 3000)]
    fn values_round_trip(tc: TestCase) {
        let value = tc.draw(values());
        for style in [Style::Compact, Style::Pretty] {
            let encoded = encode(&value, style);
            if !value.is_utf8() {
                encoded.expect_err("a string isn't UTF-8");
                continue;
            }
            let text = encoded.expect("every string is UTF-8");
            if style == Style::Compact {
                assert!(!text.contains('\n'), "{text}");
            }
            let parsed = parse(text.as_bytes(), usize::MAX).expect("the text is valid");
            assert_eq!(parsed, untabled(value.clone(), Strings::PreferText));
        }
    }

    #[test]
    fn json_looks_like_this() {
        let value = Value::object([
            ("b", Value::Array(vec![Value::Real(1.0), Value::Null])),
            ("a", Value::text("\u{1}\n\"é\u{7f}")),
            ("c", Value::Array(Vec::new())),
        ]);
        let compact = "{\"a\":\"\\u0001\\n\\\"é\u{7f}\",\"b\":[1.0,null],\"c\":[]}";
        assert_eq!(encode(&value, Style::Compact).expect("it is UTF-8"), compact);
        let pretty = "{\n    \"a\": \"\\u0001\\n\\\"é\u{7f}\",\n    \"b\": [\n        \
                      1.0,\n        null\n    ],\n    \"c\": []\n}";
        assert_eq!(encode(&value, Style::Pretty).expect("it is UTF-8"), pretty);
    }

    #[test]
    fn some_requests_are_easy_to_misread() {
        for (text, expected) in [
            (r#"{"a": 1, "a": 2}"#, Value::object([("a", Value::Int(2))])),
            ("9223372036854775807", Value::Int(i64::MAX)),
            ("-9223372036854775808", Value::Int(i64::MIN)),
            ("1.0", Value::Real(1.0)),
            ("-0", Value::Real(-0.0)),
            ("18446744073709551616", Value::Real(18_446_744_073_709_551_616.0)),
            (r#""\ud83d\ude00""#, Value::text("\u{1f600}")),
            (r#""\\udcff""#, Value::text("\\udcff")),
        ] {
            let parsed = parse(text.as_bytes(), usize::MAX).expect("the text is valid");
            assert_eq!(parsed, expected, "{text}");
        }
        for (text, expected) in [
            (&b"9223372036854775808"[..], "a number is out of range at line 1 column 19"),
            (b"1e999", "number out of range at line 1 column 5"),
            (b"NaN", "expected value at line 1 column 1"),
            (b"[] []", "trailing characters at line 1 column 4"),
            (b"[1,]", "trailing comma at line 1 column 4"),
            (b"\"\xff\"", "invalid unicode code point at line 1 column 2"),
            (b"\"\\udcff\"", "lone leading surrogate in hex escape at line 1 column 7"),
            (b"\"\\ud83d\"", "unexpected end of hex escape at line 1 column 8"),
            (b"", "EOF while parsing a value at line 1 column 0"),
        ] {
            let error = parse(text, usize::MAX).expect_err("the text is invalid");
            assert_eq!(error.to_string(), expected, "{}", text.escape_ascii());
        }
    }

    #[test]
    fn nesting_and_the_number_of_values_have_limits() {
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        let parsed = parse(nested(127).as_bytes(), 127).expect("this is allowed");
        assert_eq!(parsed.depth(), 127);
        for (text, max_values, expected) in [
            (nested(127), 126, "the message has too many values at line 1 column 126"),
            (nested(128), usize::MAX, "recursion limit exceeded at line 1 column 128"),
            (
                "[".repeat(1_000_000),
                usize::MAX,
                "recursion limit exceeded at line 1 column 128",
            ),
        ] {
            let error = parse(text.as_bytes(), max_values).expect_err("it is too much");
            assert_eq!(error.to_string(), expected);
        }
    }

    #[hegel::test(test_cases = 5000)]
    fn arbitrary_bytes_parse_or_fail_cleanly(tc: TestCase) {
        let bytes = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(50));
        if let Ok(value) = parse(&bytes, usize::MAX) {
            assert!(value.is_utf8(), "{value:?}");
        }
    }
}
