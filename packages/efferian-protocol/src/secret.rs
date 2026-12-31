use crate::wire::strict_enum;

use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, de};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    AccountKind, ValidationError,
    validate::{
        validate_env_var_value, validate_http_header_value, validate_secret_header_name,
        validate_secret_key,
    },
};

/// A secret backed by a bulk-zeroizing string (`zeroize_string` on drop).
/// Serde explicitly reads and writes its wire value.
#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl Drop for SecretString {
    fn drop(&mut self) {
        crate::wire::zeroize_string(&mut self.0);
    }
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_zeroizing(mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut self.0))
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretString {}

#[cfg(feature = "openapi")]
impl utoipa::PartialSchema for SecretString {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::schema::{KnownFormat, ObjectBuilder, SchemaFormat, Type};
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Password)))
            .write_only(Some(true))
            .into()
    }
}

#[cfg(feature = "openapi")]
impl utoipa::ToSchema for SecretString {}

strict_enum! {
    tag = "kind",
    decode = custom,
    #[derive(Clone, PartialEq, Eq)]
    pub enum HttpAuthSecret {
        Bearer {
            token: SecretString,
        },
        Header {
            name: String,
            value: SecretString,
        },
        Basic {
            username: String,
            password: SecretString,
        },
    }
}

// Direct zeroizing deserializer so out-of-order `"kind"` never buffers
// plaintext secret values into Serde's non-zeroized internal `Content`.
impl<'de> Deserialize<'de> for HttpAuthSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = HttpAuthSecret;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an HTTP auth secret object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut kind: Option<String> = None;
                let mut token: Option<SecretString> = None;
                let mut name: Option<String> = None;
                let mut value: Option<SecretString> = None;
                let mut username: Option<String> = None;
                let mut password: Option<SecretString> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "token" => {
                            if token.is_some() {
                                return Err(de::Error::duplicate_field("token"));
                            }
                            token = Some(map.next_value()?);
                        }
                        "name" => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        "value" => {
                            if value.is_some() {
                                return Err(de::Error::duplicate_field("value"));
                            }
                            value = Some(map.next_value()?);
                        }
                        "username" => {
                            if username.is_some() {
                                return Err(de::Error::duplicate_field("username"));
                            }
                            username = Some(map.next_value()?);
                        }
                        "password" => {
                            if password.is_some() {
                                return Err(de::Error::duplicate_field("password"));
                            }
                            password = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &["kind", "token", "name", "value", "username", "password"],
                            ));
                        }
                    }
                }
                match kind.as_deref() {
                    Some("bearer") => {
                        if name.is_some()
                            || value.is_some()
                            || username.is_some()
                            || password.is_some()
                        {
                            return Err(de::Error::custom("unexpected field for bearer secret"));
                        }
                        Ok(HttpAuthSecret::Bearer {
                            token: token.ok_or_else(|| de::Error::missing_field("token"))?,
                        })
                    }
                    Some("header") => {
                        if token.is_some() || username.is_some() || password.is_some() {
                            return Err(de::Error::custom("unexpected field for header secret"));
                        }
                        Ok(HttpAuthSecret::Header {
                            name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                            value: value.ok_or_else(|| de::Error::missing_field("value"))?,
                        })
                    }
                    Some("basic") => {
                        if token.is_some() || name.is_some() || value.is_some() {
                            return Err(de::Error::custom("unexpected field for basic secret"));
                        }
                        Ok(HttpAuthSecret::Basic {
                            username: username
                                .ok_or_else(|| de::Error::missing_field("username"))?,
                            password: password
                                .ok_or_else(|| de::Error::missing_field("password"))?,
                        })
                    }
                    Some(other) => Err(de::Error::unknown_variant(
                        other,
                        &["bearer", "header", "basic"],
                    )),
                    None => Err(de::Error::missing_field("kind")),
                }
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

impl fmt::Debug for HttpAuthSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            Self::Bearer { .. } => "HttpAuthSecret::Bearer",
            Self::Header { .. } => "HttpAuthSecret::Header",
            Self::Basic { .. } => "HttpAuthSecret::Basic",
        };
        f.debug_struct(variant).finish_non_exhaustive()
    }
}

impl HttpAuthSecret {
    pub fn ct_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bearer { token: a }, Self::Bearer { token: b }) => a.ct_eq(b),
            (Self::Header { name: a, value: av }, Self::Header { name: b, value: bv }) => {
                av.ct_eq(bv) & (a == b)
            }
            (
                Self::Basic {
                    username: a,
                    password: av,
                },
                Self::Basic {
                    username: b,
                    password: bv,
                },
            ) => av.ct_eq(bv) & (a == b),
            _ => false,
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Bearer { token } => {
                if token.is_empty() {
                    return Err(ValidationError::InvalidField("bearer token"));
                }
                validate_http_header_value(token.expose_secret())
            }
            Self::Header { name, value } => {
                validate_secret_header_name(name)?;
                validate_http_header_value(value.expose_secret())
            }
            Self::Basic { username, password } => {
                if username.contains(':') {
                    return Err(ValidationError::InvalidField("Basic username"));
                }
                validate_http_header_value(username)?;
                validate_http_header_value(password.expose_secret())
            }
        }
    }

    pub fn header_name(&self) -> &str {
        match self {
            Self::Bearer { .. } | Self::Basic { .. } => "authorization",
            Self::Header { name, .. } => name,
        }
    }

    /// Materialize the credential after accounting for the exact header bytes.
    pub fn resolve_header(
        &self,
        remaining: &mut usize,
    ) -> Result<(String, SecretString), ValidationError> {
        use crate::validate::spend_action_bytes;

        self.validate()?;
        let name = self.header_name();
        spend_action_bytes(remaining, name.len())?;
        let value = match self {
            Self::Bearer { token } => {
                spend_action_bytes(remaining, "Bearer ".len().saturating_add(token.len()))?;
                let mut value = SecretString(String::with_capacity("Bearer ".len() + token.len()));
                value.0.push_str("Bearer ");
                value.0.push_str(token.expose_secret());
                value
            }
            Self::Header { value, .. } => {
                spend_action_bytes(remaining, value.len())?;
                value.clone()
            }
            Self::Basic { username, password } => {
                let raw_len = username
                    .len()
                    .saturating_add(1)
                    .saturating_add(password.len());
                let encoded_len =
                    base64::encoded_len(raw_len, true).ok_or(ValidationError::ActionLimit)?;
                spend_action_bytes(remaining, "Basic ".len().saturating_add(encoded_len))?;
                let mut raw = SecretString(String::with_capacity(raw_len));
                raw.0.push_str(username);
                raw.0.push(':');
                raw.0.push_str(password.expose_secret());
                let mut value = SecretString(String::with_capacity("Basic ".len() + encoded_len));
                value.0.push_str("Basic ");
                STANDARD.encode_string(raw.0.as_bytes(), &mut value.0);
                value
            }
        };
        Ok((name.to_owned(), value))
    }
}

pub const MAX_SECRET_KV_ENTRIES: usize = 128;

strict_enum! {
    tag = "kind",
    decode = custom,
    #[derive(Clone, PartialEq, Eq)]
    pub enum AccountSecretPayload {
        HttpAuth {
            auth: HttpAuthSecret,
        },
        SshKey {
            private_key_pem: SecretString,
        },
        SecretKv {
            entries: BTreeMap<String, SecretString>,
        },
    }
}

// Direct zeroizing deserializer so out-of-order `"kind"` never buffers
// plaintext secret values into Serde's non-zeroized internal `Content`.
impl<'de> Deserialize<'de> for AccountSecretPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueEntries;

        impl<'de> de::Visitor<'de> for UniqueEntries {
            type Value = BTreeMap<String, SecretString>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object of secret entries")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if entries.len() >= MAX_SECRET_KV_ENTRIES {
                        return Err(de::Error::custom("too many secret_kv entries"));
                    }
                    let value = map.next_value::<SecretString>()?;
                    if entries.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(entries)
            }
        }

        impl<'de> de::DeserializeSeed<'de> for UniqueEntries {
            type Value = BTreeMap<String, SecretString>;

            fn deserialize<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_map(self)
            }
        }

        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = AccountSecretPayload;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an account secret payload object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut kind: Option<String> = None;
                let mut auth: Option<HttpAuthSecret> = None;
                let mut private_key_pem: Option<SecretString> = None;
                let mut entries: Option<BTreeMap<String, SecretString>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "auth" => {
                            if auth.is_some() {
                                return Err(de::Error::duplicate_field("auth"));
                            }
                            auth = Some(map.next_value()?);
                        }
                        "private_key_pem" => {
                            if private_key_pem.is_some() {
                                return Err(de::Error::duplicate_field("private_key_pem"));
                            }
                            private_key_pem = Some(map.next_value()?);
                        }
                        "entries" => {
                            if entries.is_some() {
                                return Err(de::Error::duplicate_field("entries"));
                            }
                            entries = Some(map.next_value_seed(UniqueEntries)?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &["kind", "auth", "private_key_pem", "entries"],
                            ));
                        }
                    }
                }
                match kind.as_deref() {
                    Some("http_auth") => {
                        if private_key_pem.is_some() || entries.is_some() {
                            return Err(de::Error::custom("unexpected field for http_auth secret"));
                        }
                        Ok(AccountSecretPayload::HttpAuth {
                            auth: auth.ok_or_else(|| de::Error::missing_field("auth"))?,
                        })
                    }
                    Some("ssh_key") => {
                        if auth.is_some() || entries.is_some() {
                            return Err(de::Error::custom("unexpected field for ssh_key secret"));
                        }
                        Ok(AccountSecretPayload::SshKey {
                            private_key_pem: private_key_pem
                                .ok_or_else(|| de::Error::missing_field("private_key_pem"))?,
                        })
                    }
                    Some("secret_kv") => {
                        if auth.is_some() || private_key_pem.is_some() {
                            return Err(de::Error::custom("unexpected field for secret_kv secret"));
                        }
                        Ok(AccountSecretPayload::SecretKv {
                            entries: entries.ok_or_else(|| de::Error::missing_field("entries"))?,
                        })
                    }
                    Some(other) => Err(de::Error::unknown_variant(
                        other,
                        &["http_auth", "ssh_key", "secret_kv"],
                    )),
                    None => Err(de::Error::missing_field("kind")),
                }
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

impl fmt::Debug for AccountSecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSecretPayload")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl AccountSecretPayload {
    pub const fn kind(&self) -> AccountKind {
        match self {
            Self::HttpAuth { .. } => AccountKind::HttpAuth,
            Self::SshKey { .. } => AccountKind::SshKey,
            Self::SecretKv { .. } => AccountKind::SecretKv,
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::HttpAuth { auth } => auth.validate(),
            Self::SshKey { private_key_pem } => {
                crate::ssh_key::validate_ssh_private_key_pem(private_key_pem.expose_secret())
            }
            Self::SecretKv { entries } => {
                if !(1..=MAX_SECRET_KV_ENTRIES).contains(&entries.len()) {
                    return Err(ValidationError::InvalidField("secret entries count"));
                }
                entries.iter().try_for_each(|(key, value)| {
                    validate_secret_key(key)?;
                    validate_env_var_value(value.expose_secret())
                })
            }
        }
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::HttpAuth { auth: a }, Self::HttpAuth { auth: b }) => a.ct_eq(b),
            (Self::SshKey { private_key_pem: a }, Self::SshKey { private_key_pem: b }) => {
                a.ct_eq(b)
            }
            (Self::SecretKv { entries: a }, Self::SecretKv { entries: b }) => {
                if a.len() != b.len() {
                    return false;
                }
                a.iter().zip(b).fold(true, |equal, ((ak, av), (bk, bv))| {
                    equal & (ak == bk) & av.ct_eq(bv)
                })
            }
            _ => false,
        }
    }
}
