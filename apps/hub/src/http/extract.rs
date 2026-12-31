use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use efferian_protocol::{NodeId, TokenId, ZeroizingBytes, error_codes as code};
use http::{
    HeaderMap, StatusCode,
    header::{CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING},
    request::Parts,
};
use http_body_util::BodyExt;
use hyper::body::Body as _;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};

use crate::vault::auth::{AuthenticatedApi, AuthenticatedEnrollment, VerifiedCredential};

use super::{ApiError, ApiResult, AppState, OperatorScope, require_authenticated_operator};

pub const ENROLLMENT_LIMIT: usize = 16 * 1024;
pub const API_LIMIT: usize = efferian_protocol::MAX_API_BODY_BYTES;

#[derive(Clone, Copy)]
pub(super) struct BodyTier(pub usize);

#[derive(Clone, Copy)]
pub(super) struct AdminDecodeTier;

#[derive(Clone)]
pub struct ApiCaller(pub AuthenticatedApi);

#[derive(Clone)]
pub struct EnrollmentCaller(pub AuthenticatedEnrollment);

#[derive(Clone)]
pub struct NodeCaller(pub VerifiedCredential<NodeId>);

macro_rules! extract_caller {
    ($name:ty) => {
        impl<S: Send + Sync> FromRequestParts<S> for $name {
            type Rejection = ApiError;

            async fn from_request_parts(parts: &mut Parts, _: &S) -> ApiResult<Self> {
                parts
                    .extensions
                    .remove::<Self>()
                    .ok_or_else(ApiError::internal)
            }
        }
    };
}

extract_caller!(ApiCaller);
extract_caller!(EnrollmentCaller);
extract_caller!(NodeCaller);

// Pre-body authorization extractors run before `ApiJson` polls untrusted
// bodies. Resource snapshots and writer transactions still recheck
// authorization independently.
pub(crate) struct Admin(pub VerifiedCredential<TokenId>);

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let ApiCaller(caller) = ApiCaller::from_request_parts(parts, state).await?;
        caller.admin_authz?;
        Ok(Self(caller.credential))
    }
}

macro_rules! extract_operator {
    ($name:ident, $scope:expr) => {
        pub(crate) struct $name(pub VerifiedCredential<TokenId>);

        impl<S: Send + Sync> FromRequestParts<S> for $name {
            type Rejection = ApiError;

            async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
                let ApiCaller(caller) = ApiCaller::from_request_parts(parts, state).await?;
                require_authenticated_operator(&caller, $scope)?;
                Ok(Self(caller.credential))
            }
        }
    };
}

extract_operator!(SubjectOperatorCaller, OperatorScope::SubjectOperator);
extract_operator!(TokenMintCaller, OperatorScope::TokenMint);
extract_operator!(NodeOperatorCaller, OperatorScope::NodeOperator);

pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let Path(value) = Path::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::bad_input())?;
        Ok(Self(value))
    }
}

/// Pre-body path slug validator so malformed slugs fail before polling JSON or
/// `EmptyBody` request bodies.
pub(crate) struct ApiSlug(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ApiSlug {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let ApiPath(slug) = ApiPath::<String>::from_request_parts(parts, state).await?;
        efferian_protocol::validate_slug(&slug).map_err(|error| {
            ApiError::bad_input()
                .with_extension("path", "/slug".into())
                .with_validation_error(error)
        })?;
        Ok(Self(slug))
    }
}

/// Pre-body resource name validator for named principal mutations.
pub(crate) struct ApiResourceName(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ApiResourceName {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let ApiPath(name) = ApiPath::<String>::from_request_parts(parts, state).await?;
        efferian_protocol::validate_resource_name(&name).map_err(|_| ApiError::bad_input())?;
        Ok(Self(name))
    }
}

pub struct ApiQuery<T>(pub T);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoQuery {}

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let Query(value) = Query::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::bad_input())?;
        Ok(Self(value))
    }
}

pub struct ApiJson<T>(pub T);

pub(crate) struct SizedApiJson<T>(pub T, pub usize);

/// Bounded raw JSON request body for candidate endpoints (`POST /plan`,
/// `PUT /tools`) that reserves a `candidate_pending` slot before reading body
/// bytes so slow-trickle bursts fail fast with `503 overloaded` and zero bytes
/// buffered, and `bytes` always drops before `pending` releases the queue slot.
pub(crate) struct CandidateRawJson {
    bytes: ZeroizingBytes,
    pending: tokio::sync::OwnedSemaphorePermit,
}

impl CandidateRawJson {
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn into_parts(self) -> (ZeroizingBytes, tokio::sync::OwnedSemaphorePermit) {
        (self.bytes, self.pending)
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8], pending: tokio::sync::OwnedSemaphorePermit) -> Self {
        let mut buf = ZeroizingBytes::with_capacity(bytes.len());
        let _ = buf.append_capped(bytes, bytes.len(), bytes.len());
        Self {
            bytes: buf,
            pending,
        }
    }
}

impl FromRequest<AppState> for CandidateRawJson {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<Self> {
        let limit = body_limit(&request);
        check_json_content_type(request.headers())?;
        let declared = declared_length(request.headers(), limit)?;
        let pending = state.schemas.try_reserve_candidate_pending()?;
        let bytes = read_bounded_json_body(request, declared, limit).await?;
        Ok(Self { bytes, pending })
    }
}

/// Bounded raw JSON request body for `POST /test` that checks admission
/// acceptance and reserves a `test_prepare_pending` slot before reading body
/// bytes so slow-trickle bursts fail fast with `503` and zero bytes buffered,
/// and `bytes` always drops before `pending` releases the queue slot.
pub(crate) struct TestRawJson {
    bytes: ZeroizingBytes,
    pending: tokio::sync::OwnedSemaphorePermit,
}

impl TestRawJson {
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn into_parts(self) -> (ZeroizingBytes, tokio::sync::OwnedSemaphorePermit) {
        (self.bytes, self.pending)
    }
}

impl FromRequest<AppState> for TestRawJson {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<Self> {
        let limit = body_limit(&request);
        check_json_content_type(request.headers())?;
        let declared = declared_length(request.headers(), limit)?;
        if !state.is_accepting() {
            return Err(ApiError::admission_closed());
        }
        let pending = state.schemas.try_reserve_test_prepare_pending()?;
        let bytes = read_bounded_json_body(request, declared, limit).await?;
        Ok(Self { bytes, pending })
    }
}

pub(crate) fn decode_raw_api_json<T: DeserializeOwned>(bytes: ZeroizingBytes) -> ApiResult<T> {
    decode_api_json::<T>(bytes).map(|ApiJson(value)| value)
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ApiJson<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        efferian_protocol::deserialize_object(deserializer).map(Self)
    }
}

impl<T> FromRequest<AppState> for ApiJson<T>
where
    T: DeserializeOwned + Send + 'static,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<Self> {
        extract_api_json(request, state)
            .await
            .map(|(value, _)| value)
    }
}

impl<T> FromRequest<AppState> for SizedApiJson<T>
where
    T: DeserializeOwned + Send + 'static,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<Self> {
        extract_api_json(request, state)
            .await
            .map(|(ApiJson(value), len)| Self(value, len))
    }
}

/// Owns a raw request body alongside its optional pending decode permit so
/// `bytes` always drops before `_pending` releases the queue slot.
struct HeldDecodeBody {
    bytes: ZeroizingBytes,
    _pending: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Owns a large raw request body alongside both active and pending bulkhead
/// permits so `bytes` is completely scrubbed and freed before either slot is
/// released, including on dropped closures.
struct HeldActiveDecode {
    bytes: ZeroizingBytes,
    _active: tokio::sync::OwnedSemaphorePermit,
    _pending: Option<tokio::sync::OwnedSemaphorePermit>,
}

async fn read_bounded_json_body(
    request: Request,
    declared: Option<u64>,
    limit: usize,
) -> ApiResult<ZeroizingBytes> {
    let cap_ceiling = declared.map_or(limit, |len| (len as usize).min(limit));
    let mut bytes = ZeroizingBytes::new();
    let mut body = request.into_body();
    while !body.is_end_stream() {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|error| ApiError::body_error(&error))?;
        if let Some(data) = frame.data_ref() {
            append_zeroizing_capped(&mut bytes, data, cap_ceiling, limit)?;
        }
    }
    Ok(bytes)
}

async fn read_raw_api_json(
    request: Request,
    bulkhead: &super::DecodeBulkhead,
) -> ApiResult<HeldDecodeBody> {
    let limit = body_limit(&request);
    check_json_content_type(request.headers())?;
    let declared = declared_length(request.headers(), limit)?;
    let mut pending = if declared.is_some_and(|len| len as usize >= super::JSON_OFFLOAD_BYTES) {
        Some(bulkhead.try_reserve_pending()?)
    } else {
        None
    };
    let cap_ceiling = declared.map_or(limit, |len| (len as usize).min(limit));
    let mut bytes = ZeroizingBytes::new();
    let mut body = request.into_body();
    while !body.is_end_stream() {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|error| ApiError::body_error(&error))?;
        if let Some(data) = frame.data_ref() {
            if pending.is_none()
                && bytes.len().saturating_add(data.len()) >= super::JSON_OFFLOAD_BYTES
                && bytes.len().saturating_add(data.len()) <= limit
            {
                pending = Some(bulkhead.try_reserve_pending()?);
            }
            append_zeroizing_capped(&mut bytes, data, cap_ceiling, limit)?;
        }
    }
    Ok(HeldDecodeBody {
        bytes,
        _pending: pending,
    })
}

async fn extract_api_json<T>(request: Request, state: &AppState) -> ApiResult<(ApiJson<T>, usize)>
where
    T: DeserializeOwned + Send + 'static,
{
    let bulkhead = if request.extensions().get::<AdminDecodeTier>().is_some() {
        &state.admin_large_json_decodes
    } else {
        &state.large_json_decodes
    };
    let held = read_raw_api_json(request, bulkhead).await?;
    let body_len = held.bytes.len();
    let value = if body_len < super::JSON_OFFLOAD_BYTES {
        decode_api_json(held.bytes)?
    } else {
        let mut shutdown = state.shutdown_receiver();
        let active = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Err(ApiError::overloaded()),
            permit = bulkhead.acquire_active() => permit?,
        };
        let HeldDecodeBody { bytes, _pending } = held;
        let held_active = HeldActiveDecode {
            bytes,
            _active: active,
            _pending,
        };
        state
            .run_cpu(move || {
                let held_active = held_active;
                let result = decode_api_json(held_active.bytes);
                drop(held_active._active);
                drop(held_active._pending);
                result
            })
            .await??
    };
    Ok((value, body_len))
}

/// Append incoming body bytes into a `ZeroizingBytes` buffer without relying on
/// `Vec`'s unzeroized `realloc` or amortized overshoot past `limit`. Whenever
/// growth is needed, a fresh `ZeroizingBytes` buffer capped at `limit` receives
/// the existing prefix and the superseded buffer is bulk-scrubbed on drop.
pub(super) fn append_zeroizing_capped(
    bytes: &mut ZeroizingBytes,
    data: &[u8],
    cap_ceiling: usize,
    limit: usize,
) -> ApiResult<()> {
    if bytes.append_capped(data, cap_ceiling, limit) {
        Ok(())
    } else {
        Err(ApiError::too_large())
    }
}

fn decode_api_json<T: DeserializeOwned>(bytes: ZeroizingBytes) -> ApiResult<ApiJson<T>> {
    let mut decoder = serde_json::Deserializer::from_slice(&bytes);
    let value: ApiJson<T> = match serde_path_to_error::deserialize(&mut decoder) {
        Ok(value) => value,
        Err(error) => return Err(refine_json_rejection::<ApiJson<T>>(&bytes, &error)),
    };
    decoder.end().map_err(|error| json_rejection(&error))?;
    if let Some(path) = efferian_protocol::find_lossy_json_number_path(
        &bytes,
        efferian_protocol::MAX_ERROR_PATH_SEGMENT_BYTES,
        Some("/secret"),
    ) {
        return Err(ApiError::bad_input().with_extension("path", path.into()));
    }
    Ok(value)
}

fn check_json_content_type(headers: &HeaderMap) -> ApiResult<()> {
    let unsupported = || {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code::UNSUPPORTED_MEDIA_TYPE,
        )
    };
    let value = super::single_header(headers, CONTENT_TYPE)?.ok_or_else(unsupported)?;
    let (media, params) = match value.split_once(';') {
        Some((media, params)) => (media, Some(params)),
        None => (value, None),
    };
    let essence = media.trim_end_matches([' ', '\t']);
    let Some((kind, subtype)) = essence.split_once('/') else {
        return Err(unsupported());
    };
    let is_json = kind.eq_ignore_ascii_case("application")
        && is_http_token(subtype)
        && (subtype.eq_ignore_ascii_case("json")
            || subtype.rsplit_once('+').is_some_and(|(prefix, suffix)| {
                !prefix.is_empty() && suffix.eq_ignore_ascii_case("json")
            }));
    if !is_json || !params.is_none_or(valid_media_parameters) {
        return Err(unsupported());
    }
    Ok(())
}

fn is_http_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(is_tchar)
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

// RFC 9110 §8.3.1 / §5.6.6 media-type parameters after the first `;`.
// Rejects empty segments, missing `=`, non-token names/values and unterminated quotes.
fn valid_media_parameters(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && is_tchar(bytes[i]) {
            i += 1;
        }
        if i == name_start || i >= bytes.len() || bytes[i] != b'=' {
            return false;
        }
        i += 1;
        if i >= bytes.len() {
            return false;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => {
                        i += 1;
                        let Some(&escaped) = bytes.get(i) else {
                            return false;
                        };
                        if escaped != b'\t' && !(0x20..=0x7E).contains(&escaped) && escaped < 0x80 {
                            return false;
                        }
                        i += 1;
                    }
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b if b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80 => i += 1,
                    _ => return false,
                }
            }
            if !closed {
                return false;
            }
        } else {
            let val_start = i;
            while i < bytes.len() && is_tchar(bytes[i]) {
                i += 1;
            }
            if i == val_start {
                return false;
            }
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i == bytes.len() {
            return true;
        }
        if bytes[i] != b';' {
            return false;
        }
        i += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvelopePos {
    Root,
    Candidate,
    Definition,
    Spec,
    Body,
}

const MAX_REFINEMENT_VALUES: usize = 2_048;
const REFINEMENT_BUDGET_EXCEEDED: &str = "refinement value budget exceeded";

fn charge_refinement_value<E: serde::de::Error>(remaining: &mut usize) -> Result<(), E> {
    let Some(next) = remaining.checked_sub(1) else {
        return Err(E::custom(REFINEMENT_BUDGET_EXCEEDED));
    };
    *remaining = next;
    Ok(())
}

struct BoundedStrictValueSeed<'a> {
    depth: usize,
    remaining: &'a mut usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedStrictValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        charge_refinement_value(self.remaining)?;
        deserializer.deserialize_any(BoundedStrictValueVisitor {
            depth: self.depth,
            remaining: self.remaining,
        })
    }
}

struct BoundedStrictValueVisitor<'a> {
    depth: usize,
    remaining: &'a mut usize,
}

impl<'de> serde::de::Visitor<'de> for BoundedStrictValueVisitor<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        let normalized = if value == 0.0 { 0.0 } else { value };
        serde_json::Number::from_f64(normalized)
            .map(serde_json::Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let Some(next_depth) = self.depth.checked_sub(1) else {
            return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
        };
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(BoundedStrictValueSeed {
            depth: next_depth,
            remaining: self.remaining,
        })? {
            items.push(item);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Some(next_depth) = self.depth.checked_sub(1) else {
            return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
        };
        let mut entries = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            let value = map.next_value_seed(BoundedStrictValueSeed {
                depth: next_depth,
                remaining: self.remaining,
            })?;
            entries.insert(key, value);
        }
        Ok(serde_json::Value::Object(entries))
    }
}

struct StrictDiscardSeed;

impl<'de> serde::de::DeserializeSeed<'de> for StrictDiscardSeed {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        efferian_protocol::validate_strict_json_with_depth(
            deserializer,
            efferian_protocol::MAX_JSON_DEPTH,
        )
    }
}

struct EnvelopeDiscardSeed(EnvelopePos);

impl<'de> serde::de::DeserializeSeed<'de> for EnvelopeDiscardSeed {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(EnvelopeDiscardVisitor(self.0))
    }
}

struct EnvelopeDiscardVisitor(EnvelopePos);

impl<'de> serde::de::Visitor<'de> for EnvelopeDiscardVisitor {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            if matches!(self.0, EnvelopePos::Root) && key == "secret" {
                let _: serde::de::IgnoredAny = map.next_value()?;
                continue;
            }
            match (self.0, key.as_str()) {
                (EnvelopePos::Root, "candidate") => {
                    map.next_value_seed(EnvelopeDiscardSeed(EnvelopePos::Candidate))?
                }
                (EnvelopePos::Candidate, "definition") => {
                    map.next_value_seed(EnvelopeDiscardSeed(EnvelopePos::Definition))?
                }
                (EnvelopePos::Definition, "spec") => {
                    map.next_value_seed(EnvelopeDiscardSeed(EnvelopePos::Spec))?
                }
                (EnvelopePos::Spec, "body") => {
                    map.next_value_seed(EnvelopeDiscardSeed(EnvelopePos::Body))?
                }
                _ => map.next_value_seed(StrictDiscardSeed)?,
            }
        }
        Ok(())
    }
}

struct StrictDiscard;

impl<'de> Deserialize<'de> for StrictDiscard {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(EnvelopeDiscardVisitor(EnvelopePos::Root))
            .map(|()| Self)
    }
}

#[derive(Clone, Copy)]
pub(super) enum TargetSegment<'a> {
    Key(&'a str),
    Index(usize),
}

struct KindTagSeed;

impl<'de> serde::de::DeserializeSeed<'de> for KindTagSeed {
    type Value = Option<serde_json::Value>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct TagVisitor;

        impl<'de> serde::de::Visitor<'de> for TagVisitor {
            type Value = Option<serde_json::Value>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok((v.len() <= 64).then(|| serde_json::Value::String(v.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok((v.len() <= 64).then_some(serde_json::Value::String(v)))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(None)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(TagVisitor)
    }
}

struct EnvelopeSeed<'a>(EnvelopePos, &'a mut usize);

impl<'de> serde::de::DeserializeSeed<'de> for EnvelopeSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        charge_refinement_value(self.1)?;
        deserializer.deserialize_map(EnvelopeVisitor(self.0, self.1))
    }
}

struct EnvelopeVisitor<'a>(EnvelopePos, &'a mut usize);

impl<'de> serde::de::Visitor<'de> for EnvelopeVisitor<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            let value = match (self.0, key.as_str()) {
                (EnvelopePos::Candidate, "definition") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Definition, self.1))?
                }
                (EnvelopePos::Definition, "spec") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Spec, self.1))?
                }
                (EnvelopePos::Spec, "body") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Body, self.1))?
                }
                _ => map.next_value_seed(BoundedStrictValueSeed {
                    depth: efferian_protocol::MAX_JSON_DEPTH,
                    remaining: self.1,
                })?,
            };
            entries.insert(key, value);
        }
        Ok(serde_json::Value::Object(entries))
    }
}

/// Zero-AST streaming probe checking whether the JSON object at `segments` is
/// a non-kind-first tagged enum (its first key is NOT `"kind"` and a later key
/// IS `"kind"`). Rejects non-enum structs (such as `/candidate/definition`
/// and root structs missing a field) as well as
/// already-streamed kind-first tagged enums without allocating any `Value` AST.
pub(super) fn target_is_non_kind_first_enum(bytes: &[u8], segments: &[TargetSegment<'_>]) -> bool {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let seed = TargetEnumProbeSeed { segments, depth: 0 };
    matches!(
        serde::de::DeserializeSeed::deserialize(seed, &mut decoder),
        Ok(true)
    )
}

struct TargetEnumProbeSeed<'a> {
    segments: &'a [TargetSegment<'a>],
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for TargetEnumProbeSeed<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let Some((&head, rest)) = self.segments.split_first() else {
            return deserializer.deserialize_map(TargetObjectProbeVisitor);
        };
        match head {
            TargetSegment::Key(want_key) => deserializer.deserialize_map(TargetProbeMapVisitor {
                want_key,
                rest,
                depth: self.depth,
            }),
            TargetSegment::Index(want_idx) => deserializer.deserialize_seq(TargetProbeSeqVisitor {
                want_idx,
                rest,
                depth: self.depth,
            }),
        }
    }
}

struct TargetObjectProbeVisitor;

impl<'de> serde::de::Visitor<'de> for TargetObjectProbeVisitor {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut first_key = true;
        let mut has_later_kind = false;
        while let Some(key) = map.next_key::<String>()? {
            let is_first = std::mem::replace(&mut first_key, false);
            if is_first && key == "kind" {
                return Err(serde::de::Error::custom("already kind-first"));
            }
            if !is_first && key == "kind" {
                has_later_kind = true;
            }
            let _: serde::de::IgnoredAny = map.next_value()?;
        }
        Ok(has_later_kind)
    }
}

struct TargetProbeMapVisitor<'a> {
    want_key: &'a str,
    rest: &'a [TargetSegment<'a>],
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for TargetProbeMapVisitor<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut matched = false;
        let mut seen_want = false;
        while let Some(key) = map.next_key::<String>()? {
            if self.depth == 0 && key == "secret" {
                let _: serde::de::IgnoredAny = map.next_value()?;
                continue;
            }
            if key == self.want_key && !seen_want {
                seen_want = true;
                matched = map.next_value_seed(TargetEnumProbeSeed {
                    segments: self.rest,
                    depth: self.depth + 1,
                })?;
            } else {
                let _: serde::de::IgnoredAny = map.next_value()?;
            }
        }
        Ok(matched)
    }
}

struct TargetProbeSeqVisitor<'a> {
    want_idx: usize,
    rest: &'a [TargetSegment<'a>],
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for TargetProbeSeqVisitor<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON array")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut matched = false;
        let mut index = 0usize;
        loop {
            if index == self.want_idx {
                let Some(found) = seq.next_element_seed(TargetEnumProbeSeed {
                    segments: self.rest,
                    depth: self.depth + 1,
                })?
                else {
                    break;
                };
                matched = found;
            } else if seq.next_element::<serde::de::IgnoredAny>()?.is_none() {
                break;
            }
            index += 1;
        }
        Ok(matched)
    }
}

/// Materialize only the JSON subtree located at `segments` (plus any short
/// `"kind"` tag strings on enclosing objects so tagged ancestors still dispatch
/// to the target field), skipping all unrelated sibling fields with
/// `IgnoredAny` so rejection refinement never builds a 256 KiB `Value` AST for
/// discarded siblings.
struct TargetPathSeed<'a, 'b> {
    segments: &'a [TargetSegment<'a>],
    depth: usize,
    target_envelope: Option<EnvelopePos>,
    remaining: &'b mut usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for TargetPathSeed<'_, '_> {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let Some((&head, rest)) = self.segments.split_first() else {
            return match self.target_envelope {
                Some(pos) => EnvelopeSeed(pos, self.remaining).deserialize(deserializer),
                None => BoundedStrictValueSeed {
                    depth: efferian_protocol::MAX_JSON_DEPTH,
                    remaining: self.remaining,
                }
                .deserialize(deserializer),
            };
        };
        match head {
            TargetSegment::Key(want_key) => deserializer.deserialize_map(TargetMapVisitor {
                want_key,
                rest,
                depth: self.depth,
                target_envelope: self.target_envelope,
                remaining: self.remaining,
            }),
            TargetSegment::Index(want_idx) => deserializer.deserialize_seq(TargetSeqVisitor {
                want_idx,
                rest,
                depth: self.depth,
                target_envelope: self.target_envelope,
                remaining: self.remaining,
            }),
        }
    }
}

struct TargetMapVisitor<'a, 'b> {
    want_key: &'a str,
    rest: &'a [TargetSegment<'a>],
    depth: usize,
    target_envelope: Option<EnvelopePos>,
    remaining: &'b mut usize,
}

impl<'de> serde::de::Visitor<'de> for TargetMapVisitor<'_, '_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = serde_json::Map::new();
        let mut first_key = true;
        while let Some(key) = map.next_key::<String>()? {
            let is_first = std::mem::replace(&mut first_key, false);
            if self.depth == 0 && key == "secret" {
                let _: serde::de::IgnoredAny = map.next_value()?;
                continue;
            }
            if key == self.want_key {
                if entries.contains_key(&key) {
                    return Err(serde::de::Error::custom("duplicate object key"));
                }
                let value = map.next_value_seed(TargetPathSeed {
                    segments: self.rest,
                    depth: self.depth + 1,
                    target_envelope: self.target_envelope,
                    remaining: self.remaining,
                })?;
                entries.insert(key, value);
            } else if is_first && key == "kind" {
                // By `strict_enum!` invariant, a streaming tagged ancestor
                // can only descend into `want_key` if `"kind"` was its very
                // first key; any later `"kind"` sibling or duplicate cannot be
                // the streaming ancestor tag and must not hijack `KindFirstValue`.
                if let Some(tag) = map.next_value_seed(KindTagSeed)? {
                    entries.insert(key, tag);
                }
            } else {
                let _: serde::de::IgnoredAny = map.next_value()?;
            }
        }
        Ok(serde_json::Value::Object(entries))
    }
}

struct TargetSeqVisitor<'a, 'b> {
    want_idx: usize,
    rest: &'a [TargetSegment<'a>],
    depth: usize,
    target_envelope: Option<EnvelopePos>,
    remaining: &'b mut usize,
}

impl<'de> serde::de::Visitor<'de> for TargetSeqVisitor<'_, '_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON array")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // Skip all elements before and after `want_idx` with `IgnoredAny` so
        // refining a tail element in a large array (`args[7500]`) never
        // materializes 0..want_idx `Value` ASTs. `extract_json_path_remapped`
        // maps the compressed index `0` back to `want_idx`.
        let mut items = Vec::with_capacity(1);
        let mut index = 0usize;
        loop {
            if index == self.want_idx {
                let Some(value) = seq.next_element_seed(TargetPathSeed {
                    segments: self.rest,
                    depth: self.depth + 1,
                    target_envelope: self.target_envelope,
                    remaining: self.remaining,
                })?
                else {
                    break;
                };
                items.push(value);
            } else if seq.next_element::<serde::de::IgnoredAny>()?.is_none() {
                break;
            }
            index += 1;
        }
        Ok(serde_json::Value::Array(items))
    }
}

fn byte_offset_of(bytes: &[u8], line: usize, column: usize) -> Option<usize> {
    if line == 0 {
        return None;
    }
    let mut start_of_line = 0usize;
    let mut current_line = 1usize;
    while current_line < line {
        let rel = bytes[start_of_line..].iter().position(|&b| b == b'\n')?;
        start_of_line += rel + 1;
        current_line += 1;
    }
    let offset = start_of_line.checked_add(column)?;
    (offset <= bytes.len()).then_some(offset)
}

fn prev_non_ws_byte(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes
        .get(..offset)?
        .iter()
        .rev()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

const STRICT_VALUE_PREFIXES: [&str; 4] = [
    "/candidate/example",
    "/candidate/definition/input_schema",
    "/candidate/definition/spec/body/value",
    "/arguments",
];

fn is_strict_value_path(path: &str) -> bool {
    STRICT_VALUE_PREFIXES.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn is_descendant_path(candidate: &str, ancestor: &str) -> bool {
    if ancestor.is_empty() {
        !candidate.is_empty()
    } else {
        candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn refine_json_rejection<T: DeserializeOwned>(
    bytes: &[u8],
    primary: &serde_path_to_error::Error<serde_json::Error>,
) -> ApiError {
    let (primary_path, primary_truncated) = extract_json_path(primary);
    let syntax_or_eof = primary.inner().is_syntax() || primary.inner().is_eof();
    if primary_path == "/secret" {
        return ApiError::bad_input().with_extension("path", primary_path.into());
    }
    // For syntax/EOF errors, only check whether a buffered non-kind-first enum
    // skipped an earlier strict-JSON violation (duplicate key / depth > 64)
    // using the streaming `StrictDiscard` validator (zero `Value` AST).
    if syntax_or_eof {
        let mut strict_decoder = serde_json::Deserializer::from_slice(bytes);
        let path = match serde_path_to_error::deserialize::<_, StrictDiscard>(&mut strict_decoder) {
            Ok(StrictDiscard) => primary_path,
            Err(strict_error) => {
                let (strict_path, _) = extract_json_path(&strict_error);
                let strict_pos = (strict_error.inner().line(), strict_error.inner().column());
                let primary_pos = (primary.inner().line(), primary.inner().column());
                if strict_error.inner().is_data() && strict_pos <= primary_pos {
                    strict_path
                } else {
                    primary_path
                }
            }
        };
        return ApiError::bad_input().with_extension("path", path.into());
    }
    // `KindFirstValue` can only refine `primary_path` to a strict descendant
    // when primary deserialization failed after buffering a complete non-kind-first
    // tagged enum JSON object (`prev_non_ws_byte == Some(b'}')`). Direct
    // streaming struct unknown fields (failing before `:`), scalar type
    // mismatches, and map-for-scalar mismatches fail before closing `}` and
    // already carry their exact member pointer.
    let ended_object = byte_offset_of(bytes, primary.inner().line(), primary.inner().column())
        .and_then(|offset| prev_non_ws_byte(bytes, offset))
        == Some(b'}');
    if !primary.inner().is_data()
        || !ended_object
        || primary_truncated
        || is_strict_value_path(&primary_path)
    {
        return ApiError::bad_input().with_extension("path", primary_path.into());
    }
    let mut segments = Vec::new();
    for part in primary.path() {
        match part {
            serde_path_to_error::Segment::Map { key } => segments.push(TargetSegment::Key(key)),
            serde_path_to_error::Segment::Seq { index } => {
                segments.push(TargetSegment::Index(*index))
            }
            serde_path_to_error::Segment::Enum { .. } => {}
            serde_path_to_error::Segment::Unknown => {
                return ApiError::bad_input().with_extension("path", primary_path.into());
            }
        }
    }
    if !target_is_non_kind_first_enum(bytes, &segments) {
        return ApiError::bad_input().with_extension("path", primary_path.into());
    }
    let target_envelope = match primary_path.as_str() {
        "/candidate" => Some(EnvelopePos::Candidate),
        "/candidate/definition/spec" => Some(EnvelopePos::Spec),
        "/candidate/definition/spec/body" => Some(EnvelopePos::Body),
        _ => None,
    };
    let mut target_decoder = serde_json::Deserializer::from_slice(bytes);
    let mut track = serde_path_to_error::Track::new();
    let mut remaining = MAX_REFINEMENT_VALUES;
    let seed = TargetPathSeed {
        segments: &segments,
        depth: 0,
        target_envelope,
        remaining: &mut remaining,
    };
    let path = match serde::de::DeserializeSeed::deserialize(
        seed,
        serde_path_to_error::Deserializer::new(&mut target_decoder, &mut track),
    ) {
        Ok(value) => {
            if target_decoder.end().is_err() {
                primary_path
            } else {
                match serde_path_to_error::deserialize::<_, T>(efferian_protocol::KindFirstValue(
                    &value,
                )) {
                    Err(refined) => {
                        let (refined_path, _) = extract_json_path_remapped(&refined, &segments);
                        if is_descendant_path(&refined_path, &primary_path) {
                            refined_path
                        } else {
                            primary_path
                        }
                    }
                    Ok(_) => primary_path,
                }
            }
        }
        Err(err) if err.to_string().contains(REFINEMENT_BUDGET_EXCEEDED) => {
            let mut strict_decoder = serde_json::Deserializer::from_slice(bytes);
            match serde_path_to_error::deserialize::<_, StrictDiscard>(&mut strict_decoder) {
                Err(strict_error) => {
                    let (strict_path, _) = extract_json_path(&strict_error);
                    if is_descendant_path(&strict_path, &primary_path) {
                        strict_path
                    } else {
                        primary_path
                    }
                }
                Ok(StrictDiscard) => primary_path,
            }
        }
        Err(err) => {
            let strict_error = serde_path_to_error::Error::new(track.path(), err);
            let (strict_path, _) = extract_json_path(&strict_error);
            if is_descendant_path(&strict_path, &primary_path) {
                strict_path
            } else {
                primary_path
            }
        }
    };
    ApiError::bad_input().with_extension("path", path.into())
}

// Extract the Serde path. Keep only the location and never return the
// offending value, a validator message or secret key names.
fn json_rejection(error: &(dyn std::error::Error + 'static)) -> ApiError {
    ApiError::bad_input().with_extension("path", extract_json_path(error).0.into())
}

fn extract_json_path(error: &(dyn std::error::Error + 'static)) -> (String, bool) {
    extract_json_path_remapped(error, &[])
}

fn extract_json_path_remapped(
    error: &(dyn std::error::Error + 'static),
    remap: &[TargetSegment<'_>],
) -> (String, bool) {
    use serde_path_to_error::Segment;
    let mut current = Some(error);
    let mut path = String::new();
    let mut truncated = false;
    while let Some(cause) = current {
        if let Some(data) = cause.downcast_ref::<serde_path_to_error::Error<serde_json::Error>>() {
            let mut remap_pos = 0usize;
            for part in data.path() {
                let key = match part {
                    Segment::Seq { index } => {
                        let resolved = if let Some(&TargetSegment::Index(want_idx)) =
                            remap.get(remap_pos)
                            && *index == 0
                        {
                            remap_pos += 1;
                            want_idx
                        } else {
                            remap_pos = remap.len();
                            *index
                        };
                        resolved.to_string()
                    }
                    Segment::Map { key } => {
                        if let Some(&TargetSegment::Key(want_key)) = remap.get(remap_pos)
                            && key == want_key
                        {
                            remap_pos += 1;
                        } else {
                            remap_pos = remap.len();
                        }
                        let escaped = key.replace('~', "~0").replace('/', "~1");
                        if escaped.len() > efferian_protocol::MAX_ERROR_PATH_SEGMENT_BYTES {
                            truncated = true;
                            break;
                        }
                        escaped
                    }
                    _ => break,
                };
                path.push('/');
                path.push_str(&key);
                if path == "/secret" {
                    break;
                }
            }
            break;
        }
        current = cause.source();
    }
    (path, truncated)
}

/// Reject a bodyless mutation as soon as the request declares or delivers bytes.
pub struct EmptyBody;

impl<S: Send + Sync> FromRequest<S> for EmptyBody {
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> ApiResult<Self> {
        match declared_length(request.headers(), body_limit(&request))? {
            Some(0) => return Ok(Self),
            Some(_) => return Err(ApiError::bad_input()),
            None => {}
        }
        let mut body = request.into_body();
        while !body.is_end_stream() {
            let Some(frame) = body.frame().await else {
                break;
            };
            let frame = frame.map_err(|error| ApiError::body_error(&error))?;
            if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                return Err(ApiError::bad_input());
            }
        }
        Ok(Self)
    }
}

fn body_limit(request: &Request) -> usize {
    request
        .extensions()
        .get::<BodyTier>()
        .map_or(API_LIMIT, |tier| tier.0)
}

fn declared_length(headers: &HeaderMap, limit: usize) -> ApiResult<Option<u64>> {
    let Some(value) = super::single_header(headers, CONTENT_LENGTH)? else {
        return Ok(None);
    };
    if headers.contains_key(TRANSFER_ENCODING)
        || value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ApiError::bad_input());
    }
    let length = value.parse::<u64>().map_err(|_| ApiError::too_large())?;
    if length > limit as u64 {
        return Err(ApiError::too_large());
    }
    Ok(Some(length))
}
