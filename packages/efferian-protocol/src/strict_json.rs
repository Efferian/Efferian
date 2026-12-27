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

/// Read one complete JSON value with at most 64 nested containers.
pub fn parse_strict_json(bytes: &[u8]) -> Result<Value, ValidationError> {
    parse::<true>(bytes)
}

/// Validate a complete stream without retaining a second copy of its payload.
/// Only the keys of currently open objects are needed to detect duplicates.
pub fn validate_strict_json(bytes: &[u8]) -> Result<(), ValidationError> {
    parse::<false>(bytes).map(drop)
}

fn parse<const KEEP: bool>(bytes: &[u8]) -> Result<Value, ValidationError> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = Json::<KEEP>(MAX_JSON_DEPTH)
        .deserialize(&mut decoder)
        .map_err(|_| ValidationError::InvalidJson)?;
    decoder.end().map_err(|_| ValidationError::InvalidJson)?;
    Ok(value)
}

pub fn deserialize_strict_json<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    deserialize_value(d)
}

pub(crate) fn deserialize_value<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    Json::<true>(MAX_JSON_DEPTH).deserialize(d)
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
struct Json<const KEEP: bool>(usize);

impl<const KEEP: bool> Json<KEEP> {
    fn nested<E: de::Error>(self) -> Result<Self, E> {
        self.0
            .checked_sub(1)
            .map(Self)
            .ok_or_else(|| E::custom("JSON nesting limit exceeded"))
    }
}

impl<'de, const KEEP: bool> DeserializeSeed<'de> for Json<KEEP> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de, const KEEP: bool> Visitor<'de> for Json<KEEP> {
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
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(if KEEP { value.into() } else { Value::Null })
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(if KEEP {
            Value::String(value)
        } else {
            Value::Null
        })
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
        let field = self.nested()?;
        if !KEEP {
            let mut keys = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key) {
                    return Err(de::Error::custom("duplicate JSON member"));
                }
                map.next_value_seed(field)?;
            }
            return Ok(Value::Null);
        }
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON member"));
            }
            values.insert(key, map.next_value_seed(field)?);
        }
        Ok(Value::Object(values))
    }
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
}
