use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use efferian_protocol::{NodeId, error_codes as code};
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

use super::{ApiError, ApiResult};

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

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ApiJson<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        efferian_protocol::deserialize_object(deserializer).map(Self)
    }
}

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> ApiResult<Self> {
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
        let mut decoder = serde_json::Deserializer::from_slice(&bytes);
        let value: Self = serde_path_to_error::deserialize(&mut decoder)
            .map_err(|error| json_rejection(&error))?;
        decoder.end().map_err(|error| json_rejection(&error))?;
        Ok(value)
    }
}

fn check_json_content_type(headers: &HeaderMap) -> ApiResult<()> {
    let unsupported = || {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code::UNSUPPORTED_MEDIA_TYPE,
        )
    };
    let value = super::single_header(headers, CONTENT_TYPE)?.ok_or_else(unsupported)?;
    let essence = value.split(';').next().unwrap_or("").trim();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return Err(unsupported());
    };
    let is_json = kind.eq_ignore_ascii_case("application")
        && (subtype.eq_ignore_ascii_case("json")
            || subtype.rsplit_once('+').is_some_and(|(prefix, suffix)| {
                !prefix.is_empty() && suffix.eq_ignore_ascii_case("json")
            }));
    if !is_json {
        return Err(unsupported());
    }
    Ok(())
}

// Axum wraps the Serde path in its rejection. Keep only the location and
// never return the offending value, a validator message or secret key names.
fn json_rejection(error: &(dyn std::error::Error + 'static)) -> ApiError {
    use serde_path_to_error::Segment;
    let mut current = Some(error);
    let mut path = String::new();
    while let Some(cause) = current {
        if let Some(data) = cause.downcast_ref::<serde_path_to_error::Error<serde_json::Error>>() {
            for part in data.path() {
                let key = match part {
                    Segment::Seq { index } => index.to_string(),
                    Segment::Map { key } if key.len() <= 128 => {
                        key.replace('~', "~0").replace('/', "~1")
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
    ApiError::bad_input().with_extension("path", path.into())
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
