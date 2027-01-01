use std::{
    borrow::Cow,
    collections::BTreeMap,
    fmt, io,
    ops::{Deref, DerefMut},
};

use serde::{
    Deserialize, Deserializer,
    de::{
        DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, Visitor,
        value::MapAccessDeserializer,
    },
};
use serde_json::{Map, Value};
use zeroize::Zeroize;

/// Owned byte buffer whose entire allocation (both initialized bytes and spare
/// capacity) is scrubbed on drop via `<[u8] as Zeroize>` (`memset` + compiler
/// barrier) rather than `zeroize`'s generic byte-by-byte volatile `Vec<u8>`
/// iterator loop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    pub fn zeroed(len: usize) -> Self {
        Self(vec![0; len])
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    fn reserve_scrubbed(&mut self, additional: usize) {
        let needed = self.0.len().saturating_add(additional);
        if needed <= self.0.capacity() {
            return;
        }
        let next_cap = self.0.capacity().saturating_mul(2).max(needed);
        let mut next = Self::with_capacity(next_cap);
        next.0.extend_from_slice(&self.0);
        // Dropping the replaced buffer bulk-zeroizes the old allocation.
        *self = next;
    }

    /// Append incoming bytes without relying on `Vec`'s unzeroized `realloc` or
    /// amortized overshoot past `limit`. Returns `false` without mutating the
    /// buffer if the combined length would exceed `limit`. Whenever growth is
    /// needed, a fresh buffer capped at `cap_ceiling.max(needed).min(limit)`
    /// receives the existing prefix and the superseded buffer is bulk-scrubbed
    /// on drop.
    pub fn append_capped(&mut self, data: &[u8], cap_ceiling: usize, limit: usize) -> bool {
        let needed = self.0.len().saturating_add(data.len());
        if needed > limit {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        if needed > self.0.capacity() {
            let ceiling = cap_ceiling.max(needed).min(limit);
            let next_cap = self.0.capacity().saturating_mul(2).max(needed).min(ceiling);
            let mut next = Self::with_capacity(next_cap);
            next.0.extend_from_slice(&self.0);
            *self = next;
        }
        self.0.extend_from_slice(data);
        true
    }

    pub fn extend_from_slice(&mut self, data: &[u8]) {
        self.reserve_scrubbed(data.len());
        self.0.extend_from_slice(data);
    }

    pub fn push(&mut self, byte: u8) {
        self.reserve_scrubbed(1);
        self.0.push(byte);
    }

    pub(crate) fn into_utf8_string(mut self) -> Result<String, std::str::Utf8Error> {
        String::from_utf8(std::mem::take(&mut self.0)).map_err(|err| {
            let utf8_err = err.utf8_error();
            let _scrub = Self(err.into_bytes());
            utf8_err
        })
    }
}

impl Zeroize for ZeroizingBytes {
    fn zeroize(&mut self) {
        #[cfg(test)]
        let had_bytes = !self.0.is_empty();
        self.0.as_mut_slice().zeroize();
        self.0.spare_capacity_mut().zeroize();
        #[cfg(test)]
        if had_bytes && self.0.iter().all(|&b| b == 0) {
            ZEROIZED_NON_EMPTY_BYTES.with(|count| count.set(count.get() + 1));
        }
        self.0.clear();
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZeroizingBytes([redacted; {}])", self.0.len())
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for ZeroizingBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl PartialEq<[u8]> for ZeroizingBytes {
    fn eq(&self, other: &[u8]) -> bool {
        self.0.as_slice() == other
    }
}

impl PartialEq<&[u8]> for ZeroizingBytes {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for ZeroizingBytes {
    fn eq(&self, other: &Vec<u8>) -> bool {
        &self.0 == other
    }
}

impl io::Write for ZeroizingBytes {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static ZEROIZED_NON_EMPTY_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    pub(crate) static ZEROIZED_NON_EMPTY_STRINGS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Scrub a `String`'s entire heap allocation using bulk `<[u8] as Zeroize>`
/// (`memset` + barrier) instead of `zeroize`'s byte-by-byte volatile loop.
pub fn zeroize_string(text: &mut String) {
    let mut bytes = std::mem::take(text).into_bytes();
    #[cfg(test)]
    let had_bytes = !bytes.is_empty();
    bytes.as_mut_slice().zeroize();
    bytes.spare_capacity_mut().zeroize();
    #[cfg(test)]
    if had_bytes && bytes.iter().all(|&b| b == 0) {
        ZEROIZED_NON_EMPTY_STRINGS.with(|count| count.set(count.get() + 1));
    }
    bytes.clear();
}

/// Decode an explicit optional field while rejecting JSON `null`.
pub(crate) fn deserialize_present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Parse an already decoded wire tag with the enum's regular string decoder.
pub(crate) fn parse_tag<'de, T: Deserialize<'de>>(
    value: &'de str,
) -> Result<T, serde::de::value::Error> {
    T::deserialize(serde::de::value::StrDeserializer::new(value))
}

/// Decode named fields from a wire object, rejecting positional sequences.
pub fn deserialize_object<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
}

struct ObjectVisitor<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map))
    }
}

pub(crate) struct WireString<'a>(pub(crate) Cow<'a, str>);

impl<'de> Deserialize<'de> for WireString<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct WireStringVisitor;

        impl<'de> Visitor<'de> for WireStringVisitor {
            type Value = WireString<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                value: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(WireString(Cow::Borrowed(value)))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(WireString(Cow::Owned(value.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(WireString(Cow::Owned(value)))
            }
        }

        deserializer.deserialize_str(WireStringVisitor)
    }
}

// Internally tagged enums may be nested inside Serde's buffered content, where
// numeric identifiers can mean variant indexes. Enforce text at the tag field
// before handing it to the derive, preserving duplicate fields and key order.
pub(crate) struct TaggedMap<'a, A> {
    first: Option<Cow<'a, str>>,
    map: A,
    tag: &'static str,
    known_fields: &'static [&'static str],
    reading_tag: bool,
    unknown_field: Option<Cow<'a, str>>,
}

impl<'a, A> TaggedMap<'a, A> {
    pub(crate) fn with_first(
        first: Cow<'a, str>,
        map: A,
        tag: &'static str,
        known_fields: &'static [&'static str],
    ) -> Self {
        Self {
            first: Some(first),
            map,
            tag,
            known_fields,
            reading_tag: false,
            unknown_field: None,
        }
    }
}

struct RejectUnknownField<'a> {
    field: &'a str,
    expected: &'static [&'static str],
}

impl<'de> DeserializeSeed<'de> for RejectUnknownField<'_> {
    type Value = serde::de::IgnoredAny;

    fn deserialize<D: Deserializer<'de>>(self, _deserializer: D) -> Result<Self::Value, D::Error> {
        Err(serde::de::Error::unknown_field(self.field, self.expected))
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for TaggedMap<'de, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let key = if let Some(first) = self.first.take() {
            first
        } else {
            let Some(WireString(key)) = self.map.next_key()? else {
                return Ok(None);
            };
            key
        };
        if key == self.tag {
            self.reading_tag = true;
            self.unknown_field = None;
        } else if !self.known_fields.contains(&key.as_ref()) {
            self.reading_tag = false;
            self.unknown_field = Some(key.clone());
        } else {
            self.reading_tag = false;
            self.unknown_field = None;
        }
        seed.deserialize(key.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        if let Some(field) = self.unknown_field.take() {
            // Pass a zero-allocation rejecting seed into `self.map` so
            // `serde_path_to_error` still records this member's exact path
            // without reading or buffering the unknown field's value into
            // Serde's `Content` buffer.
            let _ = self.map.next_value_seed(RejectUnknownField {
                field: field.as_ref(),
                expected: self.known_fields,
            })?;
            return Err(serde::de::Error::unknown_field(
                field.as_ref(),
                self.known_fields,
            ));
        }
        if self.reading_tag {
            let WireString(tag) = self.map.next_value()?;
            seed.deserialize(tag.into_deserializer())
        } else {
            self.map.next_value_seed(seed)
        }
    }
}

pub(crate) fn matches_variant_tag(wire: &str, pascal: &str) -> bool {
    let mut w = wire.bytes();
    for (idx, b) in pascal.bytes().enumerate() {
        if b.is_ascii_uppercase() {
            if idx != 0 && w.next() != Some(b'_') {
                return false;
            }
            if w.next() != Some(b.to_ascii_lowercase()) {
                return false;
            }
        } else if w.next() != Some(b) {
            return false;
        }
    }
    w.next().is_none()
}

/// Deserializer wrapper over `&serde_json::Value` that yields `"kind"` first
/// in every JSON object so `strict_enum!` streams fields directly without
/// losing `serde_path_to_error` paths.
#[derive(Clone, Copy)]
pub struct KindFirstValue<'a>(pub &'a Value);

impl<'de> Deserializer<'de> for KindFirstValue<'de> {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Null => visitor.visit_unit(),
            Value::Bool(b) => visitor.visit_bool(*b),
            Value::Number(n) => n.deserialize_any(visitor),
            Value::String(s) => visitor.visit_borrowed_str(s),
            Value::Array(items) => visitor.visit_seq(KindFirstSeq { iter: items.iter() }),
            Value::Object(map) => visitor.visit_map(KindFirstMap::new(map)),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(map) => visitor.visit_map(KindFirstMap::new(map)),
            other => other.deserialize_enum(name, variants, visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct
        identifier ignored_any
    }
}

struct KindFirstSeq<'a> {
    iter: std::slice::Iter<'a, Value>,
}

impl<'de> SeqAccess<'de> for KindFirstSeq<'de> {
    type Error = serde_json::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.iter.next() {
            Some(value) => seed.deserialize(KindFirstValue(value)).map(Some),
            None => Ok(None),
        }
    }
}

struct KindFirstMap<'a> {
    kind: Option<(&'a String, &'a Value)>,
    iter: serde_json::map::Iter<'a>,
    value: Option<&'a Value>,
}

impl<'a> KindFirstMap<'a> {
    fn new(map: &'a Map<String, Value>) -> Self {
        let kind = map.get_key_value("kind");
        Self {
            kind,
            iter: map.iter(),
            value: None,
        }
    }
}

impl<'de> MapAccess<'de> for KindFirstMap<'de> {
    type Error = serde_json::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if let Some((k, v)) = self.kind.take() {
            self.value = Some(v);
            return seed.deserialize(k.as_str().into_deserializer()).map(Some);
        }
        for (k, v) in self.iter.by_ref() {
            if k == "kind" {
                continue;
            }
            self.value = Some(v);
            return seed.deserialize(k.as_str().into_deserializer()).map(Some);
        }
        Ok(None)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let value = self
            .value
            .take()
            .ok_or_else(|| serde::de::Error::custom("missing map value"))?;
        seed.deserialize(KindFirstValue(value))
    }
}

/// Reject a specific tag value while keeping `serde_path_to_error` positioned
/// on the tag field itself (e.g. `.../spec/kind`).
pub(crate) fn deserialize_object_forbidding_tag<'de, T, D>(
    deserializer: D,
    tag: &'static str,
    forbidden: &'static str,
    message: &'static str,
) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    deserialize_object_checking_tag(deserializer, tag, TagRule::Forbid(forbidden), message)
}

/// Require a specific tag value while keeping `serde_path_to_error` positioned
/// on the tag field itself (e.g. `.../spec/kind`).
pub(crate) fn deserialize_object_requiring_tag<'de, T, D>(
    deserializer: D,
    tag: &'static str,
    required: &'static str,
    message: &'static str,
) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    deserialize_object_checking_tag(deserializer, tag, TagRule::Require(required), message)
}

#[derive(Clone, Copy)]
enum TagRule {
    Forbid(&'static str),
    Require(&'static str),
}

impl TagRule {
    fn accepts(self, value: &str) -> bool {
        match self {
            Self::Forbid(forbidden) => value != forbidden,
            Self::Require(required) => value == required,
        }
    }
}

fn deserialize_object_checking_tag<'de, T, D>(
    deserializer: D,
    tag: &'static str,
    rule: TagRule,
    message: &'static str,
) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct CheckTagVisitor<T> {
        tag: &'static str,
        rule: TagRule,
        message: &'static str,
        target: std::marker::PhantomData<T>,
    }

    struct CheckTagMap<A> {
        map: A,
        tag: &'static str,
        rule: TagRule,
        message: &'static str,
        reading_tag: bool,
    }

    impl<'de, A: MapAccess<'de>> MapAccess<'de> for CheckTagMap<A> {
        type Error = A::Error;

        fn next_key_seed<K: DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            self.reading_tag = false;
            struct KeySeed<'a, K> {
                tag: &'static str,
                reading_tag: &'a mut bool,
                inner: K,
            }
            impl<'de, K: DeserializeSeed<'de>> DeserializeSeed<'de> for KeySeed<'_, K> {
                type Value = K::Value;

                fn deserialize<D: Deserializer<'de>>(
                    self,
                    deserializer: D,
                ) -> Result<Self::Value, D::Error> {
                    let WireString(key) = WireString::deserialize(deserializer)?;
                    *self.reading_tag = key == self.tag;
                    self.inner.deserialize(key.into_deserializer())
                }
            }
            self.map.next_key_seed(KeySeed {
                tag: self.tag,
                reading_tag: &mut self.reading_tag,
                inner: seed,
            })
        }

        fn next_value_seed<V: DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            if self.reading_tag {
                struct CheckTagSeed<V> {
                    rule: TagRule,
                    message: &'static str,
                    inner: V,
                }
                impl<'de, V: DeserializeSeed<'de>> DeserializeSeed<'de> for CheckTagSeed<V> {
                    type Value = V::Value;

                    fn deserialize<D: Deserializer<'de>>(
                        self,
                        deserializer: D,
                    ) -> Result<Self::Value, D::Error> {
                        let WireString(value) = WireString::deserialize(deserializer)?;
                        if !self.rule.accepts(value.as_ref()) {
                            return Err(serde::de::Error::custom(self.message));
                        }
                        self.inner.deserialize(value.into_deserializer())
                    }
                }
                self.map.next_value_seed(CheckTagSeed {
                    rule: self.rule,
                    message: self.message,
                    inner: seed,
                })
            } else {
                self.map.next_value_seed(seed)
            }
        }
    }

    impl<'de, T: Deserialize<'de>> Visitor<'de> for CheckTagVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(CheckTagMap {
                map,
                tag: self.tag,
                rule: self.rule,
                message: self.message,
                reading_tag: false,
            }))
        }
    }

    deserializer.deserialize_map(CheckTagVisitor {
        tag,
        rule,
        message,
        target: std::marker::PhantomData,
    })
}

/// Unit variants have a single JSON representation: their declared string.
macro_rules! string_enum {
    (
        $(#[$attr:meta])* $vis:vis enum $name:ident {
            $($(#[$variant_attr:meta])* $variant:ident => $wire:tt),+ $(,)?
        }
    ) => {
        $(#[$attr])*
        #[derive(serde::Serialize)]
        $vis enum $name {
            $($(#[$variant_attr])* #[serde(rename = $wire)] $variant),+
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let $crate::wire::WireString(tag) = serde::Deserialize::deserialize(d)?;
                match tag.as_ref() {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(serde::de::Error::unknown_variant(&tag, &[$($wire),+])),
                }
            }
        }
    };
}

pub(crate) use string_enum;

pub fn deserialize_version<'de, D>(deserializer: D) -> Result<std::num::NonZeroU64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = std::num::NonZeroU64::deserialize(deserializer)?;
    if value.get() > i64::MAX as u64 {
        return Err(serde::de::Error::custom("version exceeds maximum int64"));
    }
    Ok(value)
}

pub fn deserialize_nonneg_i64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    if value > i64::MAX as u64 {
        return Err(serde::de::Error::custom("value exceeds maximum int64"));
    }
    Ok(value)
}

pub(crate) fn deserialize_optional_nonneg_i64<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<u64>::deserialize(deserializer)?;
    if value.is_some_and(|v| v > i64::MAX as u64) {
        return Err(serde::de::Error::custom("value exceeds maximum int64"));
    }
    Ok(value)
}

pub(crate) fn deserialize_optional_version<'de, D>(
    deserializer: D,
) -> Result<Option<std::num::NonZeroU64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<std::num::NonZeroU64>::deserialize(deserializer)?;
    if value.is_some_and(|version| version.get() > i64::MAX as u64) {
        return Err(serde::de::Error::custom("version exceeds maximum int64"));
    }
    Ok(value)
}

pub(crate) fn deserialize_unique_map<'de, V, D>(
    deserializer: D,
) -> Result<BTreeMap<String, V>, D::Error>
where
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct UniqueMap<V>(std::marker::PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for UniqueMap<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with unique keys")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some(key) = map.next_key()? {
                if entries.contains_key(&key) {
                    return Err(serde::de::Error::custom("duplicate map key"));
                }
                entries.insert(key, map.next_value()?);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(UniqueMap(std::marker::PhantomData))
}

/// Define a named, closed object with the same fields in Serde and OpenAPI.
macro_rules! strict_struct {
    ($($definition:tt)*) => {
        $crate::wire::wire_struct!([#[serde(deny_unknown_fields)]] $($definition)*);
    };
}

pub(crate) use strict_struct;

/// Decode named fields from a map. The caller chooses the unknown-field policy.
macro_rules! wire_struct {
    (
        [$($unknown_fields:tt)*]
        $(#[$attr:meta])*
        $vis:vis struct $name:ident {
            $($(#[$field_attr:meta])* $field_vis:vis $field:ident: $type:ty $(=> ($($schema:tt)*))?),* $(,)?
        }
    ) => {
        $(#[$attr])*
        #[derive(serde::Serialize)]
        $($unknown_fields)*
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        $vis struct $name {
            $($(#[$field_attr])* $(#[cfg_attr(feature = "openapi", schema($($schema)*))])? $field_vis $field: $type),*
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                $($unknown_fields)*
                struct Fields {
                    $($(#[$field_attr])* $field: $type),*
                }

                let Fields { $($field),* } = $crate::wire::deserialize_object(deserializer)?;
                Ok(Self { $($field),* })
            }
        }
    };
}

pub(crate) use wire_struct;

/// Utoipa derives the variants and their tags but leaves variant objects open.
/// Close those objects after deriving the shape from the Serde fields.
macro_rules! strict_enum {
    (
        // Forward the tag as a token so Utoipa can read a literal directly.
        tag = $tag:tt,
        decode = $decode:ident,
        $(#[$attr:meta])*
        $vis:vis enum $name:ident {
            $($variant:ident $({ $($(#[$field_attr:meta])* $field:ident: $type:ty $(=> ($($schema:tt)*))?),* $(,)? })?),+ $(,)?
        }
    ) => {
        $(#[$attr])*
        #[derive(serde::Serialize)]
        #[serde(tag = $tag, rename_all = "snake_case", deny_unknown_fields)]
        $vis enum $name {
            $($variant $({ $($(#[$field_attr])* $field: $type),* })?),+
        }

        const _: () = {
            $crate::wire::strict_enum!(@wire $decode $tag {
                $($variant { $($($(#[$field_attr])* $(#[cfg_attr(feature = "openapi", schema($($schema)*))])? $field: $type),*)? }),+
            });

            $crate::wire::strict_enum!(@decode $decode $tag $name { $($variant $({ $($(#[$field_attr])* $field: $type),* })?),+ });

            #[cfg(feature = "openapi")]
            impl utoipa::PartialSchema for $name {
                fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
                    $crate::wire::schema::close_tagged_variants(<Wire as utoipa::PartialSchema>::schema())
                }
            }

            #[cfg(feature = "openapi")]
            impl utoipa::ToSchema for $name {
                fn schemas(schemas: &mut Vec<(String, utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>)>) {
                    <Wire as utoipa::ToSchema>::schemas(schemas);
                }
            }
        };
    };

    (@wire custom $tag:tt { $($body:tt)* }) => {
        #[cfg(feature = "openapi")]
        #[derive(serde::Serialize, utoipa::ToSchema)]
        #[serde(tag = $tag, rename_all = "snake_case", deny_unknown_fields)]
        #[allow(dead_code, clippy::large_enum_variant)]
        enum Wire {
            $($body)*
        }
    };

    (@wire object $tag:tt { $($body:tt)* }) => {
        #[derive(serde::Deserialize)]
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        #[serde(tag = $tag, rename_all = "snake_case", deny_unknown_fields)]
        #[allow(dead_code, clippy::large_enum_variant)]
        enum Wire {
            $($body)*
        }
    };

    (@decode custom $tag:tt $name:ident { $($fields:tt)* }) => {};

    (@decode object $tag:tt $name:ident { $($variant:ident $({ $($(#[$field_attr:meta])* $field:ident: $type:ty),* })?),+ }) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct StreamingVisitor;

                #[derive(Clone, Copy)]
                enum Tag {
                    $($variant),+
                }

                struct TagSeed;

                impl<'de> serde::de::DeserializeSeed<'de> for TagSeed {
                    type Value = Tag;

                    fn deserialize<D: serde::Deserializer<'de>>(
                        self,
                        deserializer: D,
                    ) -> Result<Self::Value, D::Error> {
                        let $crate::wire::WireString(raw) =
                            serde::Deserialize::deserialize(deserializer)?;
                        $(
                            if $crate::wire::matches_variant_tag(raw.as_ref(), stringify!($variant)) {
                                return Ok(Tag::$variant);
                            }
                        )+
                        Err(serde::de::Error::custom("unknown variant"))
                    }
                }

                impl<'de> serde::de::Visitor<'de> for StreamingVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("an object")
                    }

                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<$name, A::Error> {
                        let Some($crate::wire::WireString(first_key)) = map.next_key()? else {
                            return Err(serde::de::Error::missing_field($tag));
                        };
                        if first_key == $tag {
                            let tag = map.next_value_seed(TagSeed)?;
                            let rest = serde::de::value::MapAccessDeserializer::new(map);
                            return match tag {
                                $(
                                    Tag::$variant => {
                                        #[derive(serde::Deserialize)]
                                        #[serde(deny_unknown_fields)]
                                        struct Fields {
                                            $($($(#[$field_attr])* $field: $type),*)?
                                        }
                                        let Fields { $($($field),*)? } =
                                            serde::Deserialize::deserialize(rest)?;
                                        Ok($name::$variant $({ $($field),* })?)
                                    }
                                )+
                            };
                        }
                        const KNOWN_FIELDS: &[&str] = &[$($($(stringify!($field),)*)?)+];
                        let wire: Wire = serde::Deserialize::deserialize(
                            serde::de::value::MapAccessDeserializer::new(
                                $crate::wire::TaggedMap::with_first(
                                    first_key,
                                    map,
                                    $tag,
                                    KNOWN_FIELDS,
                                ),
                            ),
                        )?;
                        Ok(match wire {
                            $(Wire::$variant { $($($field),*)? } => $name::$variant $({ $($field),* })?),+
                        })
                    }
                }

                deserializer.deserialize_map(StreamingVisitor)
            }
        }
    };
}

pub(crate) use strict_enum;

#[cfg(feature = "openapi")]
pub(crate) mod schema {
    use utoipa::openapi::{
        RefOr,
        schema::{AdditionalProperties, ObjectBuilder, Schema, Type},
    };

    pub(crate) fn closed_object() -> ObjectBuilder {
        ObjectBuilder::new().additional_properties(Some(AdditionalProperties::FreeForm(false)))
    }

    pub(crate) fn string_tag(tag: &str) -> ObjectBuilder {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .enum_values(Some([tag]))
    }

    pub(crate) fn close_tagged_variants(mut schema: RefOr<Schema>) -> RefOr<Schema> {
        if let RefOr::T(Schema::OneOf(variants)) = &mut schema {
            for variant in &mut variants.items {
                if let RefOr::T(Schema::Object(object)) = variant {
                    object.additional_properties =
                        Some(Box::new(AdditionalProperties::FreeForm(false)));
                }
            }
        }
        schema
    }
}

#[derive(Debug)]
pub(crate) enum BoundedJsonError {
    TooLarge,
    Serialization,
}

/// Check the serialized byte budget without allocating a JSON buffer.
pub fn json_fits_byte_limit(value: &impl serde::Serialize, limit: usize) -> bool {
    json_byte_len(value, limit).is_some()
}

/// Return the exact serialized length without allocating or exceeding the limit.
pub fn json_byte_len(value: &impl serde::Serialize, limit: usize) -> Option<usize> {
    bounded_json_len(limit, |writer| serde_json::to_writer(writer, value)).ok()
}

/// Count the serialized bytes before allocating the final, non-growing buffer.
/// A stateful serializer changing length between passes must fail closed.
pub(crate) fn encode_json(
    value: &impl serde::Serialize,
    limit: usize,
) -> Result<ZeroizingBytes, BoundedJsonError> {
    let len = bounded_json_len(limit, |writer| serde_json::to_writer(writer, value))?;
    let mut bytes = ZeroizingBytes::zeroed(len);
    let mut remaining = bytes.as_mut_slice();
    serde_json::to_writer(&mut remaining, value).map_err(|_| BoundedJsonError::Serialization)?;
    if !remaining.is_empty() {
        return Err(BoundedJsonError::Serialization);
    }
    Ok(bytes)
}

/// Count the serialized bytes without retaining their contents.
pub(crate) fn bounded_json_len(
    limit: usize,
    serialize: impl FnOnce(&mut ByteCounter) -> serde_json::Result<()>,
) -> Result<usize, BoundedJsonError> {
    let mut counter = ByteCounter {
        remaining: limit,
        overflow: false,
    };
    serialize(&mut counter).map_err(|_| {
        if counter.overflow {
            BoundedJsonError::TooLarge
        } else {
            BoundedJsonError::Serialization
        }
    })?;
    Ok(limit - counter.remaining)
}

pub(crate) struct ByteCounter {
    remaining: usize,
    overflow: bool,
}

impl std::io::Write for ByteCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let Some(remaining) = self.remaining.checked_sub(bytes.len()) else {
            self.overflow = true;
            return Err(std::io::ErrorKind::FileTooLarge.into());
        };
        self.remaining = remaining;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ZeroizingBytes;

    #[test]
    fn zeroizing_bytes_into_utf8_string_handles_valid_and_invalid_utf8() {
        let count = || super::ZEROIZED_NON_EMPTY_BYTES.with(std::cell::Cell::get);

        let before_ok = count();
        let mut ok = ZeroizingBytes::with_capacity(5);
        ok.extend_from_slice(b"hello");
        let ptr = ok.as_ptr();
        let text = ok.into_utf8_string();
        assert_eq!(text.as_deref().ok(), Some("hello"));
        assert_eq!(text.as_ref().ok().map(|s| s.as_ptr()), Some(ptr));
        assert_eq!(count(), before_ok);

        let before_bad = count();
        let mut bad = ZeroizingBytes::with_capacity(4);
        bad.extend_from_slice(&[0xff, 0xfe, b'a']);
        let err: Result<String, std::str::Utf8Error> = bad.into_utf8_string();
        assert_eq!(err.err().map(|e| e.valid_up_to()), Some(0));
        assert_eq!(count(), before_bad + 1);
    }
}
