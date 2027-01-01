//! Administrative registration and explicit discovery of Streamable HTTP upstreams.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroU64,
};

use crate::{
    AccountPin, DiscoveredUpstreamTool, MAX_HTTP_URL_BYTES, Outcome, SsrfError, UpstreamId,
    ValidationError, is_sha256_hex, json_fits_byte_limit, validate_egress_url_syntax,
    validate_http_header_value, validate_slug, validate_upstream_mcp_header_name,
    wire::{strict_enum, strict_struct, string_enum},
};

pub const MAX_DISCOVERED_TOOLS: usize = 512;
pub const MAX_DISCOVERED_BYTES: usize = 1024 * 1024;
/// Leave space for protocol and transport headers even when HeaderMap
/// grows early under high collision pressure.
pub const MAX_UPSTREAM_HEADERS: usize = 4096;

fn parse_destination(raw: &str) -> Result<url::Url, SsrfError> {
    if raw.len() > MAX_HTTP_URL_BYTES {
        return Err(SsrfError::InvalidUrl);
    }
    let url = validate_egress_url_syntax(raw)?;
    // The transport builds http::Uri from the percent-encoded URL.
    if url.as_str().len() > MAX_HTTP_URL_BYTES {
        return Err(SsrfError::InvalidUrl);
    }
    Ok(url)
}

string_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
    pub enum RegistrationMode {
        StreamableHttp => "streamable_http",
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum UpstreamExpected {
        Absent,
        Existing {
            upstream_id: UpstreamId,
            #[serde(deserialize_with = "crate::wire::deserialize_version")]
            config_version: NonZeroU64 => (value_type = u64, minimum = 1),
        },
    }
}

strict_struct! {
    #[derive(Clone, PartialEq, Eq)]
    pub struct UpstreamPutRequest {
        pub expected: UpstreamExpected,
        pub url: String,
        pub registration_mode: RegistrationMode,
        #[serde(default, deserialize_with = "crate::wire::deserialize_unique_map")]
        pub headers: BTreeMap<String, String>,
        pub context_approved: bool,
    }
}

impl fmt::Debug for UpstreamPutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamPutRequest")
            .field("expected", &self.expected)
            .field("registration_mode", &self.registration_mode)
            .field("context_approved", &self.context_approved)
            .finish_non_exhaustive()
    }
}

impl UpstreamPutRequest {
    fn canonical_headers(&self) -> Result<Cow<'_, BTreeMap<String, String>>, ValidationError> {
        if self
            .headers
            .keys()
            .all(|key| !key.bytes().any(|b| b.is_ascii_uppercase()))
        {
            return Ok(Cow::Borrowed(&self.headers));
        }
        let mut headers = BTreeMap::new();
        for (name, value) in &self.headers {
            if headers
                .insert(name.to_ascii_lowercase(), value.clone())
                .is_some()
            {
                return Err(ValidationError::HeaderCollision);
            }
        }
        Ok(Cow::Owned(headers))
    }

    /// Validate local syntax without resolving DNS or assuming a Hub egress policy.
    pub fn normalize(&mut self) -> Result<(), ValidationError> {
        if let UpstreamExpected::Existing { config_version, .. } = self.expected
            && i64::try_from(config_version.get()).is_err()
        {
            return Err(ValidationError::InvalidField(
                "upstream configuration version",
            ));
        }
        parse_destination(&self.url)?;
        if self.headers.len() > MAX_UPSTREAM_HEADERS {
            return Err(ValidationError::InvalidField("upstream header count"));
        }
        for (name, value) in &self.headers {
            validate_upstream_mcp_header_name(name)?;
            validate_http_header_value(value)?;
        }
        if let Cow::Owned(headers) = self.canonical_headers()? {
            self.headers = headers;
        }
        Ok(())
    }

    /// Show the parsed destination and path without disclosing query parameters.
    pub fn address(&self) -> Result<String, ValidationError> {
        let mut url = parse_destination(&self.url)?;
        url.set_query(None);
        Ok(url.into())
    }

    /// The exact URL, including its query, and header values are part of the
    /// recipient's identity. Operator approval is a separate mutable decision.
    pub fn destination_digest(&self) -> Result<String, ValidationError> {
        upstream_destination_digest(self.registration_mode, &self.url, &self.headers)
    }
}

/// Compute the canonical destination digest for a Streamable HTTP upstream.
/// Already-lowercase header maps are streamed directly into SHA-256 without
/// allocation; mixed-case maps are folded into borrowed `&str` values and
/// reject case-insensitive duplicates with [`ValidationError::HeaderCollision`].
pub fn upstream_destination_digest(
    registration_mode: RegistrationMode,
    url: &str,
    headers: &BTreeMap<String, String>,
) -> Result<String, ValidationError> {
    // Emit the object directly in canonical key order straight into SHA-256
    // without materializing an unzeroized JSON buffer of query/header values.
    #[derive(serde::Serialize)]
    struct Destination<'a, H: serde::Serialize> {
        headers: H,
        registration_mode: RegistrationMode,
        url: &'a str,
    }
    let mut hasher = crate::CanonicalHasher::new();
    if headers
        .keys()
        .all(|key| !key.bytes().any(|b| b.is_ascii_uppercase()))
    {
        let destination = Destination {
            headers,
            registration_mode,
            url,
        };
        hasher
            .update_serialized(&destination)
            .map_err(|_| ValidationError::InvalidJson)?;
    } else {
        let mut folded = BTreeMap::new();
        for (name, value) in headers {
            if folded
                .insert(name.to_ascii_lowercase(), value.as_str())
                .is_some()
            {
                return Err(ValidationError::HeaderCollision);
            }
        }
        let destination = Destination {
            headers: &folded,
            registration_mode,
            url,
        };
        hasher
            .update_serialized(&destination)
            .map_err(|_| ValidationError::InvalidJson)?;
    }
    Ok(hasher.finish())
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Upstream {
        pub slug: String,
        pub upstream_id: UpstreamId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub config_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub registration_mode: RegistrationMode,
        pub context_approved: bool,
        pub available: bool,
        pub address: String,
        pub destination_digest: String => (pattern = "^[0-9a-f]{64}$"),
    }
}

/// Validate the public query-free canonical address projected from an upstream URL.
pub fn validate_upstream_address(address: &str) -> Result<(), ValidationError> {
    let parsed = parse_destination(address)?;
    if parsed.query().is_some() || parsed.as_str() != address {
        return Err(ValidationError::InvalidField("upstream metadata"));
    }
    Ok(())
}

impl Upstream {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_slug(&self.slug)?;
        validate_upstream_address(&self.address)?;
        if !is_sha256_hex(&self.destination_digest)
            || i64::try_from(self.config_version.get()).is_err()
        {
            return Err(ValidationError::InvalidField("upstream metadata"));
        }
        Ok(())
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpstreamPutResponse {
        pub outcome: Outcome,
        pub upstream: Upstream,
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UpstreamDiscoverRequest {
        pub upstream_id: UpstreamId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub config_version: NonZeroU64 => (value_type = u64, minimum = 1),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub account: Option<AccountPin> => (nullable = false),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpstreamContract {
        pub tool: DiscoveredUpstreamTool,
        pub contract_digest: String => (pattern = "^[0-9a-f]{64}$"),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpstreamDetail {
        pub upstream: Upstream,
        #[serde(deserialize_with = "Option::deserialize")]
        pub discovered_at_ms: Option<i64> => (required = true),
        pub tools: Vec<UpstreamContract> => (max_items = 512),
    }
}

impl UpstreamDetail {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.upstream.validate()?;
        if self.tools.len() > MAX_DISCOVERED_TOOLS
            || (self.discovered_at_ms.is_none() && !self.tools.is_empty())
        {
            return Err(ValidationError::InvalidField("upstream catalog"));
        }
        let mut names = BTreeSet::new();
        let mut tools = Vec::with_capacity(self.tools.len());
        for contract in &self.tools {
            let tool = &contract.tool;
            tool.validate_shape()?;
            if !names.insert(&tool.name) || tool.contract_digest()? != contract.contract_digest {
                return Err(ValidationError::InvalidField("upstream contract"));
            }
            tools.push(tool);
        }
        if !json_fits_byte_limit(&tools, MAX_DISCOVERED_BYTES) {
            return Err(ValidationError::BodyLimit);
        }
        Ok(())
    }
}
