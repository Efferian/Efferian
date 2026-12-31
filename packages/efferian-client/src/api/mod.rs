mod identity;
mod profiles;
mod tools;
mod upstreams;

use std::time::Duration;

use bytes::Bytes;
use efferian_protocol::{
    API_CONTRACT_VERSION, MAX_API_BODY_BYTES, ValidationError, encode_api_body,
    json_fits_byte_limit, validate_slug,
};
use reqwest::{
    Method, RequestBuilder, StatusCode as Status,
    header::{CONTENT_TYPE, ETAG, IF_NONE_MATCH},
};
use serde::{Deserialize, Serialize};

use crate::{
    AdminStatus, ClientError, HubClient, HubHealth, HubInfo, OpenApiResponse,
    transport::{
        Auth, RequestTimeout, bounded_body, decode_object, decode_strict_json_object, expect_status,
    },
};

const OK: &[Status] = &[Status::OK];
const UPSERT: &[Status] = &[Status::OK, Status::CREATED];
const CREATED: &[Status] = &[Status::CREATED];
const NO_CONTENT: &[Status] = &[Status::NO_CONTENT];

fn check_slug(slug: &str) -> Result<(), ClientError> {
    validate_slug(slug).map_err(|_| ClientError::InvalidPathSegment)
}

// Bound the copy used to expand defaults. catalog_request checks the normalized bytes too.
fn bounded_copy<T: Serialize + Clone>(body: &T) -> Result<T, ClientError> {
    if !json_fits_byte_limit(body, MAX_API_BODY_BYTES) {
        return Err(ClientError::InvalidRequest(ValidationError::BodyLimit));
    }
    Ok(body.clone())
}

impl HubClient {
    async fn catalog_request(
        &self,
        method: Method,
        path: &[&str],
        body: &impl Serialize,
    ) -> Result<RequestBuilder, ClientError> {
        // Check the final JSON byte count before any network call. Keep the
        // zeroizing buffer as the owner of the actual bytes sent to the Hub.
        let bytes = encode_api_body(body).map_err(ClientError::InvalidRequest)?;
        Ok(self
            .request(method, path, Auth::PinnedApi)
            .await?
            .header(CONTENT_TYPE, "application/json")
            .body(Bytes::from_owner(bytes)))
    }

    /// Check whether the Hub is alive.
    pub async fn health(&self) -> Result<HubHealth, ClientError> {
        let request = self.public_get("health")?;
        self.json(request, OK).await
    }

    /// Check the Hub contract and any configured pins without sending credentials.
    pub async fn info(&self) -> Result<HubInfo, ClientError> {
        self.info_with_timeout(self.json_timeout()).await
    }

    pub(crate) async fn info_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<HubInfo, ClientError> {
        // Check the version before applying this contract's required fields.
        // An older Hub may have no history ID at all.
        #[derive(Deserialize)]
        struct Contract {
            #[serde(default, deserialize_with = "crate::dto::present")]
            contract_version: Option<u32>,
        }

        let response = self
            .send(
                self.public_get("info")?.timeout(timeout),
                RequestTimeout::Json,
            )
            .await?;
        let body = bounded_body(expect_status(response, OK).await?, 16 * 1024).await?;
        let declared: Contract = decode_object(&body)?;
        if declared.contract_version != Some(API_CONTRACT_VERSION) {
            return Err(ClientError::IncompatibleContract {
                expected: API_CONTRACT_VERSION,
                found: declared.contract_version,
            });
        }
        let info: HubInfo = decode_object(&body)?;
        self.check_identity(info.hub_id, info.history_id)?;
        Ok(info)
    }

    /// Fetch storage and runtime counters as an administrator.
    pub async fn admin_status(&self) -> Result<AdminStatus, ClientError> {
        let request = self
            .request(Method::GET, &["admin", "status"], Auth::Api)
            .await?;
        let status: AdminStatus = self.json(request, OK).await?;
        self.check_identity(status.hub_id, status.history_id)?;
        Ok(status)
    }

    /// Fetch the OpenAPI document or check whether a known ETag has changed.
    pub async fn openapi(
        &self,
        if_none_match: Option<&str>,
    ) -> Result<OpenApiResponse, ClientError> {
        let mut request = self.public_get("openapi.json")?;
        if let Some(etag) = if_none_match {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let response = self.send(request, RequestTimeout::Json).await?;
        let response = expect_status(response, &[Status::OK, Status::NOT_MODIFIED]).await?;
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        if response.status() == Status::NOT_MODIFIED {
            return Ok(OpenApiResponse::NotModified { etag });
        }

        let document = decode_strict_json_object(response).await?;
        Ok(OpenApiResponse::Document { etag, document })
    }
}
