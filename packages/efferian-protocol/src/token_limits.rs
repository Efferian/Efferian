//! Serde adapter for an optional, bounded list of token limits.
//! Null leaves the token unfiltered. An empty list denies all targets.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{Limit, MAX_TOKEN_LIMITS};

const TOO_MANY: &str = "too many token limits";

pub fn serialize<S: Serializer>(
    value: &Option<Vec<Limit>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if value
        .as_ref()
        .is_some_and(|limits| limits.len() > MAX_TOKEN_LIMITS)
    {
        return Err(serde::ser::Error::custom(TOO_MANY));
    }
    value.serialize(serializer)
}

pub fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Limit>>, D::Error> {
    Ok(Option::<Limits>::deserialize(deserializer)?.map(|limits| limits.0))
}

struct Limits(Vec<Limit>);

impl<'de> Deserialize<'de> for Limits {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Limits;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an array of at most {MAX_TOKEN_LIMITS} limits")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Limits, A::Error> {
                let mut limits = Vec::new();
                while let Some(limit) = seq.next_element()? {
                    if limits.len() == MAX_TOKEN_LIMITS {
                        return Err(de::Error::custom(TOO_MANY));
                    }
                    limits.push(limit);
                }
                Ok(Limits(limits))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}
