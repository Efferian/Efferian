mod catalog;
mod execution;
mod identity;

use reqwest::{
    Method, StatusCode as Status,
    header::{ETAG, IF_NONE_MATCH},
};

use crate::{
    AdminStatus, ClientError, HubClient, HubHealth, HubInfo, OpenApiResponse,
    transport::{Auth, RequestTimeout, decode_json, expect_status},
};

const OK: &[Status] = &[Status::OK];
const UPSERT: &[Status] = &[Status::OK, Status::CREATED];
const CREATED: &[Status] = &[Status::CREATED];
const NO_CONTENT: &[Status] = &[Status::NO_CONTENT];

// The Hub caps authored JSON request bodies and standard list pages at these
// sizes. Catalog pages can aggregate many independently authored resources.
const HUB_API_REQUEST_BYTES: usize = 256 * 1024;
const PAGE_ENVELOPE_BYTES: usize = 1024;

fn page_response_limit(requested_limit: Option<u16>, bytes_per_item: usize) -> usize {
    let items = usize::from(requested_limit.unwrap_or(50).clamp(1, 200));
    PAGE_ENVELOPE_BYTES + items * bytes_per_item
}

impl HubClient {
    /// Check whether the Hub is alive.
    pub async fn health(&self) -> Result<HubHealth, ClientError> {
        let request = self.request(Method::GET, &["health"], Auth::Public)?;
        self.json(request, OK).await
    }

    /// Get the Hub's identity and version without sending a bearer credential.
    pub async fn info(&self) -> Result<HubInfo, ClientError> {
        let request = self.request(Method::GET, &["info"], Auth::Public)?;
        self.json(request, OK).await
    }

    /// Fetch storage and runtime counters as an administrator.
    pub async fn admin_status(&self) -> Result<AdminStatus, ClientError> {
        let request = self.request(Method::GET, &["admin", "status"], Auth::Api)?;
        self.json(request, OK).await
    }

    /// Fetch the OpenAPI document or check whether a known ETag has changed.
    pub async fn openapi(
        &self,
        if_none_match: Option<&str>,
    ) -> Result<OpenApiResponse, ClientError> {
        let mut request = self.request(Method::GET, &["openapi.json"], Auth::Public)?;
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

        let document = decode_json(response).await?;
        Ok(OpenApiResponse::Document { etag, document })
    }
}
