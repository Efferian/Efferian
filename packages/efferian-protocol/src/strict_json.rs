//! JSON embedded in a request, a definition or a process stream.
//! Reject duplicate object members before a map can overwrite earlier values.

use std::fmt;

use serde::{
    Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

use crate::ValidationError;

pub const MAX_JSON_DEPTH: usize = 64;

/// Check nested container depth directly on an existing `serde_json::Value`.
pub(crate) fn within_depth(value: &Value, remaining: usize) -> bool {
    match value {
        Value::Object(fields) => {
            remaining > 0 && fields.values().all(|v| within_depth(v, remaining - 1))
        }
        Value::Array(items) => {
            remaining > 0 && items.iter().all(|v| within_depth(v, remaining - 1))
        }
        _ => true,
    }
}

/// Normalize floating-point zeros (`0.0` / `-0.0`) to integer `0` so
/// canonical JSON serialization and `serde_json::Value` equality agree.
pub(crate) fn normalize_zero_numbers(value: &mut Value) {
    match value {
        Value::Object(fields) => fields.values_mut().for_each(normalize_zero_numbers),
        Value::Array(items) => items.iter_mut().for_each(normalize_zero_numbers),
        Value::Number(number) if number.as_f64().is_some_and(|v| v == 0.0) => {
            *number = serde_json::Number::from(0_u64);
        }
        _ => {}
    }
}

/// Read one complete JSON value with at most 64 nested containers.
pub fn parse_strict_json(bytes: &[u8]) -> Result<Value, ValidationError> {
    parse::<true, true>(bytes)
}

/// Read one complete strict JSON value while preserving float `0.0` (so typed
/// deserializers reject `0.0` / `-0.0` in integer DTO fields).
pub(crate) fn parse_strict_json_preserving_float_zero(
    bytes: &[u8],
) -> Result<Value, ValidationError> {
    parse::<true, false>(bytes)
}

/// Validate a complete stream without retaining a second copy of its payload.
/// Only the keys of currently open objects are needed to detect duplicates.
pub fn validate_strict_json(bytes: &[u8]) -> Result<(), ValidationError> {
    parse::<false, true>(bytes).map(drop)
}

fn parse<const KEEP: bool, const ZERO_INT: bool>(bytes: &[u8]) -> Result<Value, ValidationError> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = Json::<KEEP, ZERO_INT>(MAX_JSON_DEPTH)
        .deserialize(&mut decoder)
        .map_err(|_| ValidationError::InvalidJson)?;
    decoder.end().map_err(|_| ValidationError::InvalidJson)?;
    validate_json_numbers(bytes)?;
    Ok(value)
}

/// Verify every number token in valid RFC 8259 JSON preserves its exact value
/// in `serde_json::Value` (`i64`, `u64`, or shortest-roundtrip `f64`).
fn validate_json_numbers(bytes: &[u8]) -> Result<(), ValidationError> {
    match first_lossy_number_offset(bytes) {
        None => Ok(()),
        Some(_) => Err(ValidationError::InvalidJson),
    }
}

/// Return the byte offset of the first number token in valid RFC 8259 JSON that
/// loses precision when represented as `i64`, `u64`, or shortest-roundtrip `f64`.
pub fn first_lossy_json_number_offset(bytes: &[u8]) -> Option<usize> {
    first_lossy_number_offset(bytes)
}

/// Find the RFC 6901 JSON Pointer of the first lossy number in valid RFC 8259
/// JSON, truncating overly long keys and stopping at `redact_root` if given.
pub fn find_lossy_json_number_path(
    bytes: &[u8],
    max_key_len: usize,
    redact_root: Option<&str>,
) -> Option<String> {
    let offset = first_lossy_number_offset(bytes)?;
    Some(pointer_at_offset(bytes, offset, max_key_len, redact_root))
}

/// Verify that a valid RFC 8259 JSON number token preserves its exact value
/// when represented as `i64`, `u64`, or IEEE 754 `f64` shortest roundtrip,
/// without silently rounding an `i64`/`u64`-range integer into a different
/// binary64 integer.
pub fn is_exact_json_number(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let is_float = token.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'));
    if !is_float {
        return token == "-0" || token.parse::<u64>().is_ok() || token.parse::<i64>().is_ok();
    }
    let Ok(raw_f) = token.parse::<f64>() else {
        return false;
    };
    if !raw_f.is_finite() {
        return false;
    }
    let normalized = if raw_f == 0.0 { 0.0 } else { raw_f };
    let Some(number) = serde_json::Number::from_f64(normalized) else {
        return false;
    };
    let mut rendered = StackBuf::new();
    if serde_json::to_writer(&mut rendered, &number).is_err() {
        return false;
    }
    let Ok(rendered) = std::str::from_utf8(rendered.as_bytes()) else {
        return false;
    };
    let exact_roundtrip = token == rendered
        || DecimalRepr::parse(token)
            .zip(DecimalRepr::parse(rendered))
            .is_some_and(|(a, b)| a == b);
    exact_roundtrip && is_exact_f64_in_int_range(normalized, rendered)
}

/// For float tokens that parse to an integer `f64` in `[i64::MIN, 2^64)` with
/// `|f| >= 2^53`, `serde_json` stores the binary64 integer (`f as i64` / `f as u64`),
/// while shortest-roundtrip formatting may emit a different decimal integer
/// (e.g. `1.0000000000000001e18` parses as `1_000_000_000_000_000_128.0` while
/// formatting back as `1.0000000000000001e18`). Require exact equality with the
/// stored 64-bit integer so all JSON Schema keywords and wire JSON agree.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn is_exact_f64_in_int_range(value: f64, rendered: &str) -> bool {
    const SAFE_INT_F64: f64 = 9_007_199_254_740_992.0; // 2^53
    const I64_MIN_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63
    const U64_UPPER_F64: f64 = 18_446_744_073_709_551_616.0; // 2^64
    if value.abs() < SAFE_INT_F64 || !(I64_MIN_F64..U64_UPPER_F64).contains(&value) {
        return true;
    }
    let mut exact_int = StackBuf::new();
    let ok = if value >= 0.0 {
        serde_json::to_writer(&mut exact_int, &(value as u64)).is_ok()
    } else {
        serde_json::to_writer(&mut exact_int, &(value as i64)).is_ok()
    };
    let Some(exact_int) = ok
        .then(|| std::str::from_utf8(exact_int.as_bytes()).ok())
        .flatten()
    else {
        return false;
    };
    DecimalRepr::parse(rendered)
        .zip(DecimalRepr::parse(exact_int))
        .is_some_and(|(a, b)| a == b)
}

pub fn deserialize_strict_json_with_depth<'de, D: Deserializer<'de>>(
    d: D,
    max_depth: usize,
) -> Result<Value, D::Error> {
    // Preserve float `0.0` (while still normalizing `-0.0`) so callers that
    // decode typed structs from the resulting `Value` (such as YAML operation
    // files) still reject float zeros on integer fields like `max_output_bytes`.
    // Embedded JSON payloads (`HttpBodyBinding::LiteralJson`, `input_schema`,
    // `arguments`) subsequently pass through `deserialize_value` (`ZERO_INT = true`).
    Json::<true, false>(max_depth).deserialize(d)
}

/// Streaming strict-JSON validation (`max_depth` and duplicate object keys)
/// without allocating a `serde_json::Value` tree.
pub fn validate_strict_json_with_depth<'de, D: Deserializer<'de>>(
    d: D,
    max_depth: usize,
) -> Result<(), D::Error> {
    Json::<false, false>(max_depth).deserialize(d).map(drop)
}

/// Deserialize one strict JSON value (`MAX_JSON_DEPTH`, duplicate keys
/// rejected, `0.0` / `-0.0` normalized to integer `0`). Callers must still
/// reject lossy numbers via [`find_lossy_json_number_path`] or
/// [`first_lossy_json_number_offset`].
pub fn deserialize_strict_json<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    deserialize_value(d)
}

pub(crate) fn deserialize_value<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    Json::<true, true>(MAX_JSON_DEPTH).deserialize(d)
}

pub(crate) fn deserialize_optional_value<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Value>, D::Error> {
    // Missing fields get None from serde(default). An explicit JSON null is a value.
    deserialize_value(d).map(Some)
}

pub(crate) fn deserialize_arguments<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Map<String, Value>, D::Error> {
    match deserialize_value(d)? {
        Value::Object(object) => Ok(object),
        _ => Err(de::Error::custom("expected a JSON object")),
    }
}

#[derive(Clone, Copy)]
struct Json<const KEEP: bool, const ZERO_INT: bool = true>(usize);

impl<const KEEP: bool, const ZERO_INT: bool> Json<KEEP, ZERO_INT> {
    fn nested<E: de::Error>(self) -> Result<Self, E> {
        self.0
            .checked_sub(1)
            .map(Self)
            .ok_or_else(|| E::custom("JSON nesting limit exceeded"))
    }
}

impl<'de, const KEEP: bool, const ZERO_INT: bool> DeserializeSeed<'de> for Json<KEEP, ZERO_INT> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de, const KEEP: bool, const ZERO_INT: bool> Visitor<'de> for Json<KEEP, ZERO_INT> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        if value == 0.0 {
            if ZERO_INT {
                return Ok(0u64.into());
            }
            return serde_json::Number::from_f64(0.0)
                .map(Value::Number)
                .ok_or_else(|| E::custom("non-finite number"));
        }
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(if KEEP { value.into() } else { Value::Null })
    }

    fn visit_string<E: de::Error>(self, mut value: String) -> Result<Value, E> {
        if KEEP {
            Ok(Value::String(value))
        } else {
            crate::wire::zeroize_string(&mut value);
            Ok(Value::Null)
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let item = self.nested()?;
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(item)? {
            if KEEP {
                values.push(value);
            }
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        struct StrictStringKey(String);

        impl<'de> serde::Deserialize<'de> for StrictStringKey {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct KeyVisitor;

                impl<'de> Visitor<'de> for KeyVisitor {
                    type Value = StrictStringKey;

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("a string key")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                        Ok(StrictStringKey(value.to_owned()))
                    }

                    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                        Ok(StrictStringKey(value))
                    }
                }

                deserializer.deserialize_any(KeyVisitor)
            }
        }

        let field = self.nested()?;
        if !KEEP {
            #[derive(PartialEq, Eq, Hash)]
            struct ZeroizingKey(String);

            impl Drop for ZeroizingKey {
                fn drop(&mut self) {
                    crate::wire::zeroize_string(&mut self.0);
                }
            }

            let mut keys = std::collections::HashSet::new();
            while let Some(StrictStringKey(key)) = map.next_key::<StrictStringKey>()? {
                if !keys.insert(ZeroizingKey(key)) {
                    return Err(de::Error::custom("duplicate JSON member"));
                }
                map.next_value_seed(field)?;
            }
            return Ok(Value::Null);
        }
        let mut values = Map::new();
        while let Some(StrictStringKey(key)) = map.next_key::<StrictStringKey>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON member"));
            }
            values.insert(key, map.next_value_seed(field)?);
        }
        Ok(Value::Object(values))
    }
}

/// Verify in place with zero heap allocations that `bytes` is a canonical
/// compact strict-JSON object (`MAX_JSON_DEPTH`, lexicographically ascending
/// unique keys, minimal `serde_json` string escapes, normalized exact numbers).
///
/// On failure, classifies invalid JSON, non-object JSON, and non-canonical
/// objects using streaming validation (`KEEP = false`) so no unzeroized
/// `serde_json::Value` tree is ever allocated.
pub(crate) fn validate_canonical_json_object(bytes: &[u8]) -> Result<(), ValidationError> {
    if is_canonical_json_object_no_alloc(bytes) {
        return Ok(());
    }
    validate_strict_json(bytes)?;
    let first_non_ws = bytes
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    if first_non_ws != Some(b'{') {
        return Err(ValidationError::InvalidField("stdin object"));
    }
    Err(ValidationError::InvalidField("canonical stdin"))
}

fn is_canonical_json_object_no_alloc(bytes: &[u8]) -> bool {
    enum Frame<'a> {
        Object { prev_key: Option<&'a [u8]> },
        Array,
    }

    fn lower_hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    fn scan_canonical_string<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
        if bytes.get(*pos) != Some(&b'"') {
            return None;
        }
        *pos += 1;
        let start = *pos;
        while let Some(&b) = bytes.get(*pos) {
            match b {
                b'"' => {
                    let content = &bytes[start..*pos];
                    *pos += 1;
                    return Some(content);
                }
                0x00..=0x1f => return None,
                b'\\' => {
                    *pos += 1;
                    match bytes.get(*pos).copied()? {
                        b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => *pos += 1,
                        b'u' => {
                            if bytes.get(*pos + 1) != Some(&b'0')
                                || bytes.get(*pos + 2) != Some(&b'0')
                            {
                                return None;
                            }
                            let hi = lower_hex(*bytes.get(*pos + 3)?)?;
                            let lo = lower_hex(*bytes.get(*pos + 4)?)?;
                            let code = (hi << 4) | lo;
                            if code >= 0x20 || matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d) {
                                return None;
                            }
                            *pos += 5;
                        }
                        _ => return None,
                    }
                }
                _ => *pos += 1,
            }
        }
        None
    }

    fn next_decoded_byte(encoded: &[u8], idx: &mut usize) -> Option<u8> {
        let b = *encoded.get(*idx)?;
        if b != b'\\' {
            *idx += 1;
            return Some(b);
        }
        let esc = *encoded.get(*idx + 1)?;
        match esc {
            b'"' => {
                *idx += 2;
                Some(b'"')
            }
            b'\\' => {
                *idx += 2;
                Some(b'\\')
            }
            b'b' => {
                *idx += 2;
                Some(0x08)
            }
            b'f' => {
                *idx += 2;
                Some(0x0c)
            }
            b'n' => {
                *idx += 2;
                Some(0x0a)
            }
            b'r' => {
                *idx += 2;
                Some(0x0d)
            }
            b't' => {
                *idx += 2;
                Some(0x09)
            }
            b'u' => {
                let hi = lower_hex(*encoded.get(*idx + 4)?)?;
                let lo = lower_hex(*encoded.get(*idx + 5)?)?;
                *idx += 6;
                Some((hi << 4) | lo)
            }
            _ => None,
        }
    }

    fn cmp_canonical_str(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        let (mut ia, mut ib) = (0usize, 0usize);
        loop {
            match (next_decoded_byte(a, &mut ia), next_decoded_byte(b, &mut ib)) {
                (Some(ba), Some(bb)) if ba == bb => continue,
                (Some(ba), Some(bb)) => return ba.cmp(&bb),
                (None, None) => return std::cmp::Ordering::Equal,
                (None, Some(_)) => return std::cmp::Ordering::Less,
                (Some(_), None) => return std::cmp::Ordering::Greater,
            }
        }
    }

    fn scan_canonical_number(text: &str, bytes: &[u8], pos: &mut usize) -> bool {
        let start = *pos;
        if bytes.get(*pos) == Some(&b'-') {
            *pos += 1;
        }
        match bytes.get(*pos).copied() {
            Some(b'0') => *pos += 1,
            Some(b'1'..=b'9') => {
                *pos += 1;
                while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                    *pos += 1;
                }
            }
            _ => return false,
        }
        let mut is_float = false;
        if bytes.get(*pos) == Some(&b'.') {
            is_float = true;
            *pos += 1;
            let frac = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
            if *pos == frac {
                return false;
            }
        }
        if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
            is_float = true;
            *pos += 1;
            if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
                *pos += 1;
            }
            let exp = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
            if *pos == exp {
                return false;
            }
        }
        let token = &text[start..*pos];
        if !is_float {
            return token != "-0" && (token.parse::<u64>().is_ok() || token.parse::<i64>().is_ok());
        }
        let Ok(raw_f) = token.parse::<f64>() else {
            return false;
        };
        if !raw_f.is_finite() || raw_f == 0.0 {
            return false;
        }
        let Some(number) = serde_json::Number::from_f64(raw_f) else {
            return false;
        };
        let mut rendered = StackBuf::new();
        serde_json::to_writer(&mut rendered, &number).is_ok()
            && rendered.as_bytes() == token.as_bytes()
            && is_exact_f64_in_int_range(raw_f, token)
    }

    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if bytes.first() != Some(&b'{') {
        return false;
    }

    let mut stack: [Option<Frame<'_>>; MAX_JSON_DEPTH] = [const { None }; MAX_JSON_DEPTH];
    let mut depth = 0usize;
    let mut pos = 0usize;

    'value: loop {
        match bytes.get(pos).copied() {
            Some(b'{') => {
                if depth == MAX_JSON_DEPTH {
                    return false;
                }
                pos += 1;
                if bytes.get(pos) == Some(&b'}') {
                    pos += 1;
                } else {
                    let Some(key) = scan_canonical_string(bytes, &mut pos) else {
                        return false;
                    };
                    if bytes.get(pos) != Some(&b':') {
                        return false;
                    }
                    pos += 1;
                    stack[depth] = Some(Frame::Object {
                        prev_key: Some(key),
                    });
                    depth += 1;
                    continue 'value;
                }
            }
            Some(b'[') => {
                if depth == MAX_JSON_DEPTH {
                    return false;
                }
                pos += 1;
                if bytes.get(pos) == Some(&b']') {
                    pos += 1;
                } else {
                    stack[depth] = Some(Frame::Array);
                    depth += 1;
                    continue 'value;
                }
            }
            Some(b'"') => {
                if scan_canonical_string(bytes, &mut pos).is_none() {
                    return false;
                }
            }
            Some(b't') => {
                if !bytes[pos..].starts_with(b"true") {
                    return false;
                }
                pos += 4;
            }
            Some(b'f') => {
                if !bytes[pos..].starts_with(b"false") {
                    return false;
                }
                pos += 5;
            }
            Some(b'n') => {
                if !bytes[pos..].starts_with(b"null") {
                    return false;
                }
                pos += 4;
            }
            Some(b'-' | b'0'..=b'9') => {
                if !scan_canonical_number(text, bytes, &mut pos) {
                    return false;
                }
            }
            _ => return false,
        }

        loop {
            if depth == 0 {
                return pos == bytes.len();
            }
            match stack[depth - 1] {
                Some(Frame::Array) => match bytes.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        continue 'value;
                    }
                    Some(b']') => {
                        pos += 1;
                        depth -= 1;
                        stack[depth] = None;
                    }
                    _ => return false,
                },
                Some(Frame::Object { prev_key }) => match bytes.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        let Some(key) = scan_canonical_string(bytes, &mut pos) else {
                            return false;
                        };
                        if let Some(prev) = prev_key
                            && cmp_canonical_str(prev, key) != std::cmp::Ordering::Less
                        {
                            return false;
                        }
                        if bytes.get(pos) != Some(&b':') {
                            return false;
                        }
                        pos += 1;
                        stack[depth - 1] = Some(Frame::Object {
                            prev_key: Some(key),
                        });
                        continue 'value;
                    }
                    Some(b'}') => {
                        pos += 1;
                        depth -= 1;
                        stack[depth] = None;
                    }
                    _ => return false,
                },
                None => return false,
            }
        }
    }
}

struct StackBuf {
    buf: [u8; 40],
    len: usize,
}

impl StackBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 40],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl std::io::Write for StackBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let end = self
            .len
            .checked_add(data.len())
            .ok_or(std::io::ErrorKind::WriteZero)?;
        if end > self.buf.len() {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        self.buf[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct DecimalRepr {
    negative: bool,
    digits: [u8; 24],
    len: usize,
    exp: i64,
}

impl DecimalRepr {
    fn parse(token: &str) -> Option<Self> {
        let (negative, rest) = match token.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        let (mantissa, exp_part) = match rest.find(['e', 'E']) {
            Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
            None => (rest, None),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((int_part, frac_part)) => (int_part, frac_part),
            None => (mantissa, ""),
        };
        if int_part.is_empty()
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let mut first_nz: Option<usize> = None;
        let mut last_nz: usize = 0;
        for (idx, b) in int_part.bytes().chain(frac_part.bytes()).enumerate() {
            if b != b'0' {
                if first_nz.is_none() {
                    first_nz = Some(idx);
                }
                last_nz = idx;
            }
        }
        let Some(first_nz) = first_nz else {
            return Some(Self {
                negative: false,
                digits: [0; 24],
                len: 0,
                exp: 0,
            });
        };
        let raw_exp: i64 = match exp_part {
            Some(s) => s.parse().ok()?,
            None => 0,
        };
        let sig_len = last_nz - first_nz + 1;
        if sig_len > 24 {
            return None;
        }
        let mut digits = [0u8; 24];
        for (dst, b) in digits[..sig_len]
            .iter_mut()
            .zip(int_part.bytes().chain(frac_part.bytes()).skip(first_nz))
        {
            *dst = b;
        }
        let total_len = int_part.len() + frac_part.len();
        let trailing_zeros = (total_len - 1) - last_nz;
        let exp = raw_exp
            .checked_sub(i64::try_from(frac_part.len()).ok()?)?
            .checked_add(i64::try_from(trailing_zeros).ok()?)?;
        Some(Self {
            negative,
            digits,
            len: sig_len,
            exp,
        })
    }
}

fn skip_json_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = i.saturating_add(2),
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn first_lossy_number_offset(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_json_string(bytes, i),
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                let Ok(token) = std::str::from_utf8(&bytes[start..i]) else {
                    return Some(start);
                };
                if !is_exact_json_number(token) {
                    return Some(start);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn pointer_at_offset(
    bytes: &[u8],
    target: usize,
    max_key_len: usize,
    redact_root: Option<&str>,
) -> String {
    enum Frame {
        Object {
            key: Option<String>,
            expect_key: bool,
        },
        Array {
            index: usize,
        },
    }

    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    while i < target && i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                stack.push(Frame::Object {
                    key: None,
                    expect_key: true,
                });
                i += 1;
            }
            b'[' => {
                stack.push(Frame::Array { index: 0 });
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                i += 1;
            }
            b':' => {
                if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = false;
                }
                i += 1;
            }
            b',' => {
                match stack.last_mut() {
                    Some(Frame::Object { key, expect_key }) => {
                        *key = None;
                        *expect_key = true;
                    }
                    Some(Frame::Array { index }) => *index += 1,
                    None => {}
                }
                i += 1;
            }
            b'"' => {
                let end = skip_json_string(bytes, i);
                if let Some(Frame::Object {
                    key,
                    expect_key: true,
                }) = stack.last_mut()
                {
                    *key = serde_json::from_slice::<String>(&bytes[i..end]).ok();
                }
                i = end;
            }
            _ => i += 1,
        }
    }

    let mut path = String::new();
    for frame in &stack {
        match frame {
            Frame::Array { index } => {
                path.push('/');
                path.push_str(&index.to_string());
            }
            Frame::Object { key: Some(key), .. } => {
                let escaped = crate::validation_error::pointer_key(key);
                if escaped.len() > max_key_len {
                    break;
                }
                path.push('/');
                path.push_str(&escaped);
            }
            Frame::Object { .. } => break,
        }
        if redact_root.is_some_and(|root| path == root) {
            break;
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retaining_and_streaming_decoders_agree_at_the_depth_boundary() {
        for depth in [MAX_JSON_DEPTH - 1, MAX_JSON_DEPTH, MAX_JSON_DEPTH + 1] {
            for (open, close) in [("[", "]"), (r#"{"key":"#, "}")] {
                let input = format!("{}null{}", open.repeat(depth), close.repeat(depth));
                assert_eq!(
                    parse_strict_json(input.as_bytes()).is_ok(),
                    depth <= MAX_JSON_DEPTH
                );
                assert_eq!(
                    validate_strict_json(input.as_bytes()).is_ok(),
                    depth <= MAX_JSON_DEPTH
                );
            }
        }
        for input in [
            br#"{"x":[{"key":1,"\u006bey":0}]}"#.as_slice(),
            br#"{"k":[],"k":{}}"#,
            b"null true",
            b"\"unfinished",
            b"\xff",
            b"1e500",
            b"{} \0",
        ] {
            assert!(parse_strict_json(input).is_err());
            assert!(validate_strict_json(input).is_err());
        }
        let input = br#" [ {"x":null}, {"x":"\u0000"}, true, -1.5, 18446744073709551615 ] "#;
        assert!(validate_strict_json(input).is_ok());
        assert_eq!(
            parse_strict_json(input),
            Ok(serde_json::json!([
                {"x":null}, {"x":"\0"}, true, -1.5, u64::MAX
            ]))
        );
    }

    #[test]
    fn rejects_lossy_json_numbers_normalizes_negative_zero_and_locates_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        for exact in [
            "0",
            "-0",
            "0.0",
            "-0.0",
            "18446744073709551615",
            "-9223372036854775808",
            "9007199254740993",
            "9007199254740992.0",
            "0.1",
            "1.50e2",
            "1e-323",
            "0.12345678901234568",
            "1.7976931348623157e308",
        ] {
            assert!(
                parse_strict_json(exact.as_bytes()).is_ok(),
                "expected exact: {exact}"
            );
            assert!(validate_strict_json(exact.as_bytes()).is_ok());
        }
        for lossy in [
            "18446744073709551616",
            "18446744073709551617",
            "-9223372036854775809",
            "99999999999999999999999999999999999999",
            "9007199254740993.0",
            "0.12345678901234567890123",
            "1e-324",
            "1e-500",
            "-1e-500",
            "18446744073709551617e0",
        ] {
            assert!(
                parse_strict_json(lossy.as_bytes()).is_err(),
                "expected lossy rejection: {lossy}"
            );
            assert!(validate_strict_json(lossy.as_bytes()).is_err());
        }
        for zero_input in [
            b"{\"z\":0}".as_slice(),
            b"{\"z\":-0}",
            b"{\"z\":0.0}",
            b"{\"z\":-0.0}",
        ] {
            let parsed = parse_strict_json(zero_input)?;
            assert_eq!(crate::canonical_json_bytes(&parsed)?, b"{\"z\":0}");
        }
        let raw = br#"{"arguments":{"a/b~c":[1,18446744073709551617]}}"#;
        assert_eq!(
            find_lossy_json_number_path(raw, 128, Some("/secret")).as_deref(),
            Some("/arguments/a~1b~0c/1")
        );
        let escaped_overflow = format!("{{\"arguments\":{{\"{}\":1e-500}}}}", "~".repeat(65));
        assert_eq!(
            find_lossy_json_number_path(escaped_overflow.as_bytes(), 128, Some("/secret"))
                .as_deref(),
            Some("/arguments")
        );
        let secret = br#"{"secret":{"entries":{"MY_KEY":1e-500}}}"#;
        assert_eq!(
            find_lossy_json_number_path(secret, 128, Some("/secret")).as_deref(),
            Some("/secret")
        );
        Ok(())
    }

    #[test]
    fn canonical_json_object_validator_matches_strict_parse_without_ast() {
        use crate::digest::SortedObject;

        let legacy_check = |bytes: &[u8]| -> Result<(), ValidationError> {
            let parsed = parse_strict_json(bytes)?;
            let object = parsed
                .as_object()
                .ok_or(ValidationError::InvalidField("stdin object"))?;
            let rendered = serde_json::to_vec(&SortedObject(object))
                .map_err(|_| ValidationError::InvalidField("canonical stdin"))?;
            if rendered.as_slice() != bytes {
                return Err(ValidationError::InvalidField("canonical stdin"));
            }
            Ok(())
        };

        let d64_empty = format!(
            "{}{{}}{}",
            r#"{"a":"#.repeat(MAX_JSON_DEPTH - 1),
            "}".repeat(MAX_JSON_DEPTH - 1)
        );
        let d64_scalar = format!(
            "{}1{}",
            r#"{"a":"#.repeat(MAX_JSON_DEPTH),
            "}".repeat(MAX_JSON_DEPTH)
        );
        let d65_empty = format!(
            "{}{{}}{}",
            r#"{"a":"#.repeat(MAX_JSON_DEPTH),
            "}".repeat(MAX_JSON_DEPTH)
        );

        let cases: &[&str] = &[
            "{}",
            r#"{"a":1,"b":"ok","c":true,"d":false,"e":null,"f":[]}"#,
            r#"{"\u0000":0,"\t":1,"\u001f":2," ":3,"\"":4,"\\":5,"a":6,"é":7}"#,
            r#"{" ":1,"\t":2}"#,
            r#"{"b":1,"a":2}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"s":"\b\f\n\r\t\"\\\u0000\u0001\u000b\u001f/é"}"#,
            r#"{"s":"\/"}"#,
            r#"{"s":"\u000A"}"#,
            r#"{"s":"\u000a"}"#,
            r#"{"s":"\u000B"}"#,
            r#"{"s":"\u0041"}"#,
            r#"{"s":"raw	tab"}"#,
            r#"{"a":0,"b":-1,"c":-9223372036854775808,"d":18446744073709551615,"e":1.0,"f":1.5,"g":1e+21,"h":5e-324}"#,
            r#"{"z":1e21}"#,
            r#"{"z":-0}"#,
            r#"{"z":0.0}"#,
            r#"{"z":-0.0}"#,
            r#"{"z":1.00}"#,
            r#"{"z":1e0}"#,
            r#"{"z":1E21}"#,
            r#"{"z":18446744073709551616}"#,
            r#"{"z":9007199254740993.5}"#,
            r#"{"z":1.0000000000000001e18}"#,
            r#"{"z":1.0000000000000001e+18}"#,
            r#"{"z":-9.223372036854776e18}"#,
            r#"{"z":-9.223372036854776e+18}"#,
            r#"{"z":1.844674407370955e19}"#,
            r#"{"z":1.844674407370955e+19}"#,
            r#"{"z":1e18}"#,
            r#"{"z":1e+18}"#,
            r#"{"z":9007199254740992.0}"#,
            r#"{"z":1.8e19}"#,
            r#" {"a":1}"#,
            r#"{"a": 1}"#,
            r#"{"a":1} "#,
            r#"[1,2]"#,
            r#""str""#,
            r#"123"#,
            r#"null"#,
            r#"{"a":1}{}"#,
            r#"{"a":"#,
            &d64_empty,
            &d64_scalar,
            &d65_empty,
        ];
        for case in cases {
            assert_eq!(
                validate_canonical_json_object(case.as_bytes()),
                legacy_check(case.as_bytes()),
                "mismatch for {case:?}"
            );
        }
        for valid in [
            "{}",
            r#"{"a":1,"b":"ok","c":true,"d":false,"e":null,"f":[]}"#,
            r#"{"a":0,"b":-1,"c":-9223372036854775808,"d":18446744073709551615,"e":1.0,"f":1.5,"g":1e+21,"h":5e-324}"#,
            &d64_empty,
            &d64_scalar,
        ] {
            assert_eq!(
                validate_canonical_json_object(valid.as_bytes()),
                Ok(()),
                "expected canonical acceptance for {valid:?}"
            );
        }
        for lossy_canonical in [
            r#"{"z":1.0000000000000001e+18}"#,
            r#"{"z":-9.223372036854776e+18}"#,
            r#"{"z":1.844674407370955e+19}"#,
        ] {
            assert_eq!(
                validate_canonical_json_object(lossy_canonical.as_bytes()),
                Err(ValidationError::InvalidJson),
                "expected InvalidJson for lossy canonical float {lossy_canonical}"
            );
        }
        assert_eq!(
            validate_canonical_json_object(b"\xff"),
            Err(ValidationError::InvalidJson)
        );
        // Float tokens in `[i64::MIN, 2^64)` whose shortest-roundtrip decimal
        // differs from their binary64 integer must be rejected as lossy, while
        // exact powers/multiples and plain `u64`/`i64` literals remain accepted.
        for lossy in [
            "1.0000000000000001e18",
            "-9.223372036854776e18",
            "1.844674407370955e19",
            "1.0000000000000002e17",
            "1.000000000000000128e18",
        ] {
            assert!(!is_exact_json_number(lossy), "expected lossy: {lossy}");
        }
        for exact in [
            "1000000000000000100",
            "1000000000000000128",
            "-9223372036854775808",
            "18446744073709551615",
            "1e16",
            "1e18",
            "1e19",
            "-1e18",
            "9007199254740992.0",
            "9007199254740994.0",
            "1.8e19",
            "1e20",
            "1e308",
            "5e-324",
            "0.3",
        ] {
            assert!(is_exact_json_number(exact), "expected exact: {exact}");
        }
    }
}
