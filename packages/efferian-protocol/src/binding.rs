use crate::wire::strict_enum;

use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value};

use crate::{
    ValidationError,
    digest::SortedJson,
    validate::spend_action_bytes,
    wire::{BoundedJsonError, deserialize_object_forbidding_tag, encode_json},
};

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ValueBinding {
        Literal { value: String },
        Arg { name: String },
        Secret { key: String },
    }
}

strict_enum! {
    tag = "kind",
    decode = custom,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ArgBinding {
        Literal { value: String },
        Arg { name: String },
    }
}

impl TryFrom<ValueBinding> for ArgBinding {
    type Error = ValidationError;

    fn try_from(binding: ValueBinding) -> Result<Self, Self::Error> {
        match binding {
            ValueBinding::Literal { value } => Ok(Self::Literal { value }),
            ValueBinding::Arg { name } => Ok(Self::Arg { name }),
            ValueBinding::Secret { .. } => Err(ValidationError::SecretForbiddenInArgv),
        }
    }
}

impl<'de> Deserialize<'de> for ArgBinding {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_object_forbidding_tag::<ValueBinding, _>(
            d,
            "kind",
            "secret",
            "ValueBinding::Secret is forbidden in argv and HTTP fields",
        )?
        .try_into()
        .map_err(de::Error::custom)
    }
}

impl ArgBinding {
    pub fn resolve_text(
        &self,
        args: &Map<String, Value>,
        remaining: &mut usize,
    ) -> Result<String, ValidationError> {
        match self {
            Self::Literal { value } => copy_text(value, remaining),
            Self::Arg { name } => resolve_text(argument(args, name)?, remaining),
        }
    }
}

strict_enum! {
    tag = "kind",
    decode = custom,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum EnvBinding {
        Literal { value: String },
        Secret { key: String },
    }
}

impl TryFrom<ValueBinding> for EnvBinding {
    type Error = ValidationError;

    fn try_from(binding: ValueBinding) -> Result<Self, Self::Error> {
        match binding {
            ValueBinding::Literal { value } => Ok(Self::Literal { value }),
            ValueBinding::Secret { key } => Ok(Self::Secret { key }),
            ValueBinding::Arg { .. } => Err(ValidationError::ArgForbiddenInEnv),
        }
    }
}

impl<'de> Deserialize<'de> for EnvBinding {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_object_forbidding_tag::<ValueBinding, _>(
            d,
            "kind",
            "arg",
            "ValueBinding::Arg is forbidden in env",
        )?
        .try_into()
        .map_err(de::Error::custom)
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Debug, PartialEq)]
    pub enum HttpBodyBinding {
        LiteralText { value: String },
        LiteralJson {
            #[serde(deserialize_with = "crate::strict_json::deserialize_value")]
            value: Value,
        },
        ArgText { name: String },
        ArgJson { name: String },
    }
}

impl HttpBodyBinding {
    pub fn resolve(
        &self,
        args: &Map<String, Value>,
        remaining: &mut usize,
    ) -> Result<String, ValidationError> {
        match self {
            Self::LiteralText { value } => copy_text(value, remaining),
            Self::ArgText { name } => resolve_text(argument(args, name)?, remaining),
            Self::LiteralJson { value } => resolve_json(&SortedJson(value), remaining),
            Self::ArgJson { name } => resolve_json(&SortedJson(argument(args, name)?), remaining),
        }
    }
}

fn argument<'a>(args: &'a Map<String, Value>, name: &str) -> Result<&'a Value, ValidationError> {
    args.get(name).ok_or(ValidationError::MissingArgument)
}

pub(crate) fn copy_text(text: &str, remaining: &mut usize) -> Result<String, ValidationError> {
    spend_action_bytes(remaining, text.len())?;
    Ok(text.to_owned())
}

fn resolve_text(value: &Value, remaining: &mut usize) -> Result<String, ValidationError> {
    match value {
        Value::String(text) => copy_text(text, remaining),
        Value::Bool(true) => copy_text("true", remaining),
        Value::Bool(false) => copy_text("false", remaining),
        Value::Number(number) => {
            if number.as_f64().is_some_and(|value| value == 0.0) {
                return copy_text("0", remaining);
            }
            let text = number.to_string();
            spend_action_bytes(remaining, text.len())?;
            Ok(text)
        }
        _ => Err(ValidationError::InvalidTextArgument),
    }
}

pub(crate) fn resolve_json(
    value: &impl serde::Serialize,
    remaining: &mut usize,
) -> Result<String, ValidationError> {
    let mut bytes = encode_json(value, *remaining).map_err(|error| match error {
        BoundedJsonError::TooLarge => ValidationError::ActionLimit,
        BoundedJsonError::Serialization => ValidationError::InvalidJson,
    })?;
    spend_action_bytes(remaining, bytes.len())?;
    String::from_utf8(std::mem::take(&mut *bytes)).map_err(|_| ValidationError::InvalidJson)
}
