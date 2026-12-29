use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use efferian_protocol::{NodeId, TokenId, error_codes as code};
use http::{
    HeaderMap, StatusCode,
    header::{CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING},
    request::Parts,
};
use http_body_util::BodyExt;
use hyper::body::Body as _;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::vault::auth::{AuthenticatedApi, AuthenticatedEnrollment, VerifiedCredential};

use super::{ApiError, ApiResult, AppState, OperatorScope, require_authenticated_operator};

pub const ENROLLMENT_LIMIT: usize = 16 * 1024;
pub const API_LIMIT: usize = efferian_protocol::MAX_API_BODY_BYTES;

#[derive(Clone, Copy)]
pub(super) struct BodyTier(pub usize);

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

async fn extract_api_json<T>(request: Request, state: &AppState) -> ApiResult<(ApiJson<T>, usize)>
where
    T: DeserializeOwned + Send + 'static,
{
    let limit = body_limit(&request);
    check_json_content_type(request.headers())?;
    let declared = declared_length(request.headers(), limit)?;
    let capacity = declared.map_or(0, |len| len as usize).min(limit);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    let mut body = request.into_body();
    while !body.is_end_stream() {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|error| ApiError::body_error(&error))?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > limit {
                return Err(ApiError::too_large());
            }
            bytes.extend_from_slice(data);
        }
    }
    let body_len = bytes.len();
    let value = if body_len < super::JSON_OFFLOAD_BYTES {
        decode_api_json(bytes)?
    } else {
        state.run_cpu(move || decode_api_json(bytes)).await??
    };
    Ok((value, body_len))
}

fn decode_api_json<T: DeserializeOwned>(bytes: Zeroizing<Vec<u8>>) -> ApiResult<ApiJson<T>> {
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

struct StrictDoc(serde_json::Value);

#[derive(Clone, Copy)]
enum EnvelopePos {
    Root,
    Candidate,
    Definition,
    Spec,
    Body,
}

struct StrictValueSeed;

impl<'de> serde::de::DeserializeSeed<'de> for StrictValueSeed {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        efferian_protocol::deserialize_strict_json_with_depth(
            deserializer,
            efferian_protocol::MAX_JSON_DEPTH,
        )
    }
}

struct EnvelopeSeed(EnvelopePos);

impl<'de> serde::de::DeserializeSeed<'de> for EnvelopeSeed {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(EnvelopeVisitor(self.0))
    }
}

struct EnvelopeVisitor(EnvelopePos);

impl<'de> serde::de::Visitor<'de> for EnvelopeVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = serde_json::Map::new();
        let mut saw_secret = false;
        while let Some(key) = map.next_key::<String>()? {
            if matches!(self.0, EnvelopePos::Root) && key == "secret" {
                if saw_secret {
                    return Err(serde::de::Error::custom("duplicate object key"));
                }
                saw_secret = true;
                let _: serde::de::IgnoredAny = map.next_value()?;
                continue;
            }
            if entries.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            let value = match (self.0, key.as_str()) {
                (EnvelopePos::Root, "candidate") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Candidate))?
                }
                (EnvelopePos::Candidate, "definition") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Definition))?
                }
                (EnvelopePos::Definition, "spec") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Spec))?
                }
                (EnvelopePos::Spec, "body") => {
                    map.next_value_seed(EnvelopeSeed(EnvelopePos::Body))?
                }
                _ => map.next_value_seed(StrictValueSeed)?,
            };
            entries.insert(key, value);
        }
        Ok(serde_json::Value::Object(entries))
    }
}

impl<'de> Deserialize<'de> for StrictDoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(EnvelopeVisitor(EnvelopePos::Root))
            .map(Self)
    }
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
    let unknown_field_at_path = !syntax_or_eof
        && primary.inner().is_data()
        && matches!(
            primary.path().iter().next_back(),
            Some(serde_path_to_error::Segment::Map { key })
                if primary
                    .inner()
                    .to_string()
                    .starts_with(&format!("unknown field `{key}`"))
        );
    // Strict JSON payload fields already validate duplicate keys and the exact
    // `MAX_JSON_DEPTH` limit during primary deserialization, unless buffering a
    // non-kind-first tagged enum skipped an earlier strict-JSON violation before
    // hitting a syntax error, serde_json's recursion limit (128), or premature EOF.
    // Struct-level unknown fields already record their exact member path and
    // need not build a full `StrictDoc` Value AST for their discarded value.
    if primary_path == "/secret"
        || unknown_field_at_path
        || (!syntax_or_eof && (primary_truncated || is_strict_value_path(&primary_path)))
    {
        return ApiError::bad_input().with_extension("path", primary_path.into());
    }
    let mut strict_decoder = serde_json::Deserializer::from_slice(bytes);
    let path = match serde_path_to_error::deserialize::<_, StrictDoc>(&mut strict_decoder) {
        Ok(StrictDoc(value)) => {
            if strict_decoder.end().is_err() || primary_truncated {
                primary_path
            } else {
                match serde_path_to_error::deserialize::<_, T>(efferian_protocol::KindFirstValue(
                    &value,
                )) {
                    Err(refined) => {
                        let (refined_path, _) = extract_json_path(&refined);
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
        Err(strict_error) => {
            let (strict_path, _) = extract_json_path(&strict_error);
            let strict_pos = (strict_error.inner().line(), strict_error.inner().column());
            let primary_pos = (primary.inner().line(), primary.inner().column());
            let earlier_strict_violation =
                syntax_or_eof && strict_error.inner().is_data() && strict_pos <= primary_pos;
            if earlier_strict_violation
                || (!primary_truncated && is_descendant_path(&strict_path, &primary_path))
            {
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
    use serde_path_to_error::Segment;
    let mut current = Some(error);
    let mut path = String::new();
    let mut truncated = false;
    while let Some(cause) = current {
        if let Some(data) = cause.downcast_ref::<serde_path_to_error::Error<serde_json::Error>>() {
            for part in data.path() {
                let key = match part {
                    Segment::Seq { index } => index.to_string(),
                    Segment::Map { key } => {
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
