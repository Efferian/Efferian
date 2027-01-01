use std::num::NonZeroU64;

use efferian_protocol::{AccountKind, MAX_JSON_DEPTH, Outcome, ValidationError};
use reqwest::{Method, RequestBuilder, StatusCode as Status};

use super::{OK, UPSERT, bounded_copy, check_slug};
use crate::{
    ClientError, HubClient, UpstreamDetail, UpstreamDiscoverRequest, UpstreamExpected,
    UpstreamPutRequest, UpstreamPutResponse,
    transport::{Auth, RequestTimeout, decode_json_with_depth, expect_status},
};

impl HubClient {
    /// Register an immutable destination or change its context approval at a known version.
    /// A different destination requires a new slug, ID and credential.
    pub async fn put_upstream(
        &self,
        slug: &str,
        body: &UpstreamPutRequest,
    ) -> Result<UpstreamPutResponse, ClientError> {
        check_slug(slug)?;
        let mut body = bounded_copy(body)?;
        body.normalize().map_err(ClientError::InvalidRequest)?;
        let digest = body
            .destination_digest()
            .map_err(ClientError::InvalidRequest)?;
        let address = body.address().map_err(ClientError::InvalidRequest)?;
        let request = self
            .catalog_request(Method::PUT, &["upstreams", slug], &body)
            .await?;
        let (status, result): (_, UpstreamPutResponse) =
            self.json_with_status(request, UPSERT).await?;
        let upstream = &result.upstream;
        let expected_matches = match body.expected {
            UpstreamExpected::Absent => {
                matches!(result.outcome, Outcome::Created | Outcome::Unchanged)
                    && upstream.config_version == NonZeroU64::MIN
            }
            UpstreamExpected::Existing {
                upstream_id,
                config_version,
            } => {
                upstream_id == upstream.upstream_id
                    && match result.outcome {
                        Outcome::Updated => {
                            config_version.checked_add(1) == Some(upstream.config_version)
                        }
                        Outcome::Unchanged => config_version == upstream.config_version,
                        Outcome::Created => false,
                    }
            }
        };
        if (status == Status::CREATED) != (result.outcome == Outcome::Created)
            || !expected_matches
            || upstream.validate().is_err()
            || upstream.slug != slug
            || !upstream.available
            || upstream.registration_mode != body.registration_mode
            || upstream.context_approved != body.context_approved
            || upstream.address != address
            || upstream.destination_digest != digest
        {
            return Err(ClientError::ResponseMismatch("upstream write outcome"));
        }
        Ok(result)
    }

    /// Read a registration and its last successful catalog without contacting the provider.
    pub async fn get_upstream(&self, slug: &str) -> Result<UpstreamDetail, ClientError> {
        check_slug(slug)?;
        let request = self
            .request(Method::GET, &["upstreams", slug], Auth::PinnedApi)
            .await?;
        self.upstream_detail(slug, request).await
    }

    /// Refresh the complete catalog at the pinned destination. This can contact
    /// the provider using a shared HTTP credential. The client sends one POST.
    pub async fn discover_upstream(
        &self,
        slug: &str,
        body: &UpstreamDiscoverRequest,
    ) -> Result<UpstreamDetail, ClientError> {
        check_slug(slug)?;
        if i64::try_from(body.config_version.get()).is_err() {
            return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                "upstream configuration version",
            )));
        }
        if body.account.is_some_and(|pin| {
            pin.kind != AccountKind::HttpAuth || i64::try_from(pin.secret_version.get()).is_err()
        }) {
            return Err(ClientError::InvalidRequest(ValidationError::InvalidAccount));
        }
        let request = self
            .catalog_request(Method::POST, &["upstreams", slug, "discover"], body)
            .await?;
        let detail = self.upstream_detail(slug, request).await?;
        if detail.upstream.upstream_id != body.upstream_id
            || detail.upstream.config_version != body.config_version
            || !detail.upstream.available
            || detail.discovered_at_ms.is_none()
        {
            return Err(ClientError::ResponseMismatch("upstream discovery identity"));
        }
        Ok(detail)
    }

    async fn upstream_detail(
        &self,
        slug: &str,
        request: RequestBuilder,
    ) -> Result<UpstreamDetail, ClientError> {
        let response = self.send(request, RequestTimeout::Json).await?;
        // Each schema has its own depth budget inside detail.tools[i].tool.
        let detail: UpstreamDetail =
            decode_json_with_depth(expect_status(response, OK).await?, MAX_JSON_DEPTH + 4).await?;
        if detail.upstream.slug != slug || detail.validate().is_err() {
            return Err(ClientError::ResponseMismatch("upstream detail"));
        }
        Ok(detail)
    }
}
