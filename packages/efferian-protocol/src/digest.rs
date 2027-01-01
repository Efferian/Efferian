use std::{collections::BTreeMap, io, num::NonZeroU64};

use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{EditionId, InvokeKind, ProfileId, Target, ToolId};

#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    #[error("inconsistent invocation digest fields")]
    InvalidInvocation,
    #[error("cannot serialize canonical JSON")]
    Serialization(#[from] serde_json::Error),
}

/// Serializes compact JSON with lexicographically sorted object keys at every depth.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, DigestError> {
    Ok(serde_json::to_vec(&SortedJson(value))?)
}

/// Checks whether the raw compact `serde_json` encoding of `value` matches
/// `expected` byte-for-byte without allocating an intermediate output buffer.
/// Does not recursively sort nested `serde_json::Value` maps or normalize
/// `-0.0`/`0.0`; callers must pass a canonically ordered type such as
/// `BTreeMap<String, String>` or a struct with lexicographically ordered scalar
/// fields.
pub fn compact_json_matches(value: &impl Serialize, expected: &[u8]) -> Result<bool, DigestError> {
    struct ExactMatchWriter<'a> {
        remaining: &'a [u8],
        mismatch: bool,
    }

    impl io::Write for ExactMatchWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let Some(rest) = self.remaining.strip_prefix(buf) else {
                self.mismatch = true;
                return Err(io::Error::other("canonical mismatch"));
            };
            self.remaining = rest;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut writer = ExactMatchWriter {
        remaining: expected,
        mismatch: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.remaining.is_empty()),
        Err(_) if writer.mismatch => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Checks whether the canonical JSON encoding of `value` matches `expected`
/// byte-for-byte without allocating an intermediate output buffer.
pub(crate) fn canonical_json_matches(value: &Value, expected: &[u8]) -> Result<bool, DigestError> {
    compact_json_matches(&SortedJson(value), expected)
}

/// Incremental SHA-256 hasher for canonical JSON documents built piece by piece.
#[derive(Default)]
pub struct CanonicalHasher(Sha256);

impl CanonicalHasher {
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    pub fn update_raw(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub fn update_value(&mut self, value: &Value) -> Result<(), DigestError> {
        let mut writer = Sha256Writer {
            hasher: &mut self.0,
            written: 0,
        };
        serde_json::to_writer(&mut writer, &SortedJson(value))?;
        Ok(())
    }

    pub fn update_object(&mut self, object: &Map<String, Value>) -> Result<(), DigestError> {
        let mut writer = Sha256Writer {
            hasher: &mut self.0,
            written: 0,
        };
        serde_json::to_writer(&mut writer, &SortedObject(object))?;
        Ok(())
    }

    pub fn update_str(&mut self, text: &str) -> Result<(), DigestError> {
        let mut writer = Sha256Writer {
            hasher: &mut self.0,
            written: 0,
        };
        serde_json::to_writer(&mut writer, text)?;
        Ok(())
    }

    pub(crate) fn update_serialized(&mut self, value: &impl Serialize) -> Result<(), DigestError> {
        let mut writer = Sha256Writer {
            hasher: &mut self.0,
            written: 0,
        };
        serde_json::to_writer(&mut writer, value)?;
        Ok(())
    }

    pub fn finish(self) -> String {
        let hash: [u8; 32] = self.0.finalize().into();
        encode_hex_lower(&hash)
    }
}

/// Lowercase hexadecimal SHA-256 of already-canonical bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let hash: [u8; 32] = Sha256::digest(bytes).into();
    encode_hex_lower(&hash)
}

pub(crate) struct SortedJson<'a>(pub(crate) &'a Value);

impl Serialize for SortedJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(object) => SortedObject(object).serialize(serializer),
            Value::Array(array) => serializer.collect_seq(array.iter().map(Self)),
            Value::Number(number) if number.as_f64().is_some_and(|value| value == 0.0) => {
                serializer.serialize_u64(0)
            }
            primitive => primitive.serialize(serializer),
        }
    }
}

pub(crate) struct SortedObject<'a>(pub(crate) &'a Map<String, Value>);

impl Serialize for SortedObject<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let sorted: BTreeMap<_, _> = self.0.iter().collect();
        let mut map = serializer.serialize_map(Some(sorted.len()))?;
        for (key, value) in sorted {
            map.serialize_entry(key, &SortedJson(value))?;
        }
        map.end()
    }
}

struct Sha256Writer<'a> {
    hasher: &'a mut Sha256,
    written: usize,
}

impl io::Write for Sha256Writer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hasher.update(bytes);
        self.written = self.written.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn canonical_json_sha256(value: &Value) -> Result<String, DigestError> {
    let mut hasher = Sha256::new();
    let mut writer = Sha256Writer {
        hasher: &mut hasher,
        written: 0,
    };
    serde_json::to_writer(&mut writer, &SortedJson(value))?;
    let hash: [u8; 32] = hasher.finalize().into();
    Ok(encode_hex_lower(&hash))
}

fn encode_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for &byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    encoded
}

pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The exact action that an idempotency key identifies, independent of wait policy.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RequestDigestInput<'a> {
    pub invoke_kind: InvokeKind,
    pub profile_id: Option<ProfileId>,
    pub edition_id: Option<EditionId>,
    pub public_name: &'a str,
    pub tool_id: ToolId,
    pub tool_version: NonZeroU64,
    pub target: Target,
    pub binding_ref: Option<&'a str>,
    pub arguments: &'a Map<String, Value>,
}

/// The canonical suffix of a request after its prepared arguments.
/// Keep fields in lexicographical order, including the tagged target's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RequestDigestMetadata<'a> {
    pub binding_ref: Option<&'a str>,
    pub edition_id: Option<EditionId>,
    pub invoke_kind: InvokeKind,
    pub profile_id: Option<ProfileId>,
    pub public_name: &'a str,
    pub target: Target,
    pub tool_id: ToolId,
    pub tool_version: NonZeroU64,
}

/// Pre-hashed prefix (`{"arguments":<canonical>`) of [`RequestDigestInput`].
/// Allows callers to canonicalize and hash large argument payloads outside a
/// serialized writer thread, then finish the digest once catalog metadata is resolved.
#[derive(Clone, Debug)]
pub struct PreparedArgumentsDigest {
    hasher: Sha256,
    canonical_bytes: usize,
}

impl PreparedArgumentsDigest {
    pub fn new(arguments: &Map<String, Value>) -> Result<Self, DigestError> {
        let mut hasher = Sha256::new();
        hasher.update(br#"{"arguments":"#);
        let mut writer = Sha256Writer {
            hasher: &mut hasher,
            written: 0,
        };
        serde_json::to_writer(&mut writer, &SortedObject(arguments))?;
        let canonical_bytes = writer.written;
        Ok(Self {
            hasher,
            canonical_bytes,
        })
    }

    pub const fn canonical_bytes(&self) -> usize {
        self.canonical_bytes
    }

    pub fn finish(&self, metadata: &RequestDigestMetadata<'_>) -> Result<String, DigestError> {
        if !matches!(
            (
                metadata.invoke_kind,
                metadata.profile_id,
                metadata.edition_id
            ),
            (InvokeKind::Profile, Some(_), Some(_)) | (InvokeKind::ToolTest, None, None)
        ) {
            return Err(DigestError::InvalidInvocation);
        }

        let mut hasher = self.hasher.clone();
        let mut tail = serde_json::to_vec(metadata)?;
        // Replace leading '{' from the serialized tail object with ',' to continue the outer object.
        if let Some(first) = tail.first_mut() {
            *first = b',';
        }
        hasher.update(&tail);
        let hash: [u8; 32] = hasher.finalize().into();
        Ok(encode_hex_lower(&hash))
    }
}

pub fn compute_request_digest(input: &RequestDigestInput<'_>) -> Result<String, DigestError> {
    PreparedArgumentsDigest::new(input.arguments)?.finish(&RequestDigestMetadata {
        invoke_kind: input.invoke_kind,
        profile_id: input.profile_id,
        tool_id: input.tool_id,
        public_name: input.public_name,
        edition_id: input.edition_id,
        tool_version: input.tool_version,
        target: input.target,
        binding_ref: input.binding_ref,
    })
}

pub fn compute_input_schema_sha256(schema: &Value) -> Result<String, DigestError> {
    canonical_json_sha256(schema)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Serialize, Serializer};

    use super::{DigestError, compact_json_matches};

    struct FailingSerialize;

    impl Serialize for FailingSerialize {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("boom"))
        }
    }

    #[test]
    fn compact_json_matches_checks_exact_bytes_and_propagates_errors() {
        let headers = BTreeMap::from([("a", "1"), ("b", "2")]);
        assert!(matches!(
            compact_json_matches(&headers, br#"{"a":"1","b":"2"}"#),
            Ok(true)
        ));
        assert!(matches!(
            compact_json_matches(&headers, br#"{"a":"1","b":"2"} "#),
            Ok(false)
        ));
        assert!(matches!(
            compact_json_matches(&headers, br#"{"a":"1","b":"2""#),
            Ok(false)
        ));
        assert!(matches!(
            compact_json_matches(&headers, br#"{"a": "1","b":"2"}"#),
            Ok(false)
        ));
        assert!(matches!(
            compact_json_matches(&headers, br#"{"b":"2","a":"1"}"#),
            Ok(false)
        ));
        assert!(matches!(
            compact_json_matches(&FailingSerialize, b"{}"),
            Err(DigestError::Serialization(_))
        ));
    }
}
