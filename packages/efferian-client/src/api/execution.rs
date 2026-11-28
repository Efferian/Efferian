use efferian_protocol::{ExecutionId, MAX_TOOL_DEFINITION_BYTES, validate_public_tool_name};
use reqwest::{Method, RequestBuilder, StatusCode as Status};

use super::{HUB_API_REQUEST_BYTES, OK, page_response_limit};
use crate::{
    Cancellation, ClientError, DiscoveredProfileTool, DiscoveredProfileToolDetail, ExecutionDetail,
    ExecutionMetadata, ExecutionQuery, ExecutionReadQuery, HubClient, Invocation, Page,
    ProfileInvokeRequest, ProfileToolQuery, ToolTestRequest,
    transport::{Auth, RequestTimeout, decode_json, expect_status},
};

const EXECUTION_STATUSES: &[Status] = &[Status::OK, Status::ACCEPTED];

impl HubClient {
    /// List tools visible to the caller in a profile's published edition.
    pub async fn list_profile_tools(
        &self,
        slug: &str,
        query: &ProfileToolQuery,
    ) -> Result<Page<DiscoveredProfileTool>, ClientError> {
        let request = self
            .request(Method::GET, &["profiles", slug, "tools"], Auth::Api)?
            .query(query);
        // Descriptions and annotations can come from every tool revision.
        // Profile-level description overrides also fit in one authored draft.
        let limit = page_response_limit(query.page.limit, MAX_TOOL_DEFINITION_BYTES + 1024)
            + HUB_API_REQUEST_BYTES;
        self.json_bounded(request, OK, limit).await
    }

    /// Inspect a published tool's schema and available targets.
    pub async fn get_profile_tool(
        &self,
        slug: &str,
        public_name: &str,
    ) -> Result<DiscoveredProfileToolDetail, ClientError> {
        validate_public_tool_name(public_name).map_err(|_| ClientError::InvalidPathSegment)?;
        let request = self.request(
            Method::GET,
            &["profiles", slug, "tools", public_name],
            Auth::Api,
        )?;
        self.json(request, OK).await
    }

    /// Invoke a published tool. An omitted wait time uses the profile binding's policy.
    pub async fn invoke_profile(
        &self,
        slug: &str,
        body: &ProfileInvokeRequest,
    ) -> Result<Invocation, ClientError> {
        let request = self
            .request(Method::POST, &["profiles", slug, "invoke"], Auth::Api)?
            .json(body);
        self.invocation(request).await
    }

    /// Test a catalog tool as an administrator. An omitted version uses the current revision.
    pub async fn test_tool(
        &self,
        slug: &str,
        version: Option<u64>,
        body: &ToolTestRequest,
    ) -> Result<Invocation, ClientError> {
        let mut request = self
            .request(Method::POST, &["tools", slug, "test"], Auth::Api)?
            .json(body);
        if let Some(version) = version {
            request = request.query(&[("version", version)]);
        }
        self.invocation(request).await
    }

    async fn invocation(&self, request: RequestBuilder) -> Result<Invocation, ClientError> {
        let response = self.send(request, RequestTimeout::Json).await?;
        let response = expect_status(response, EXECUTION_STATUSES).await?;
        if response.status() == Status::ACCEPTED {
            decode_json(response).await.map(Invocation::Accepted)
        } else {
            decode_json(response).await.map(Invocation::Finished)
        }
    }

    pub async fn list_executions(
        &self,
        query: &ExecutionQuery,
    ) -> Result<Page<ExecutionMetadata>, ClientError> {
        let request = self
            .request(Method::GET, &["executions"], Auth::Api)?
            .query(query);
        self.json(request, OK).await
    }

    /// Read an execution. Requesting sensitive output still requires Hub authorization.
    pub async fn get_execution(
        &self,
        id: ExecutionId,
        query: &ExecutionReadQuery,
    ) -> Result<ExecutionDetail, ClientError> {
        let request = self
            .request(Method::GET, &["executions", &id.to_string()], Auth::Api)?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn cancel_execution(&self, id: ExecutionId) -> Result<Cancellation, ClientError> {
        let request = self.request(
            Method::POST,
            &["executions", &id.to_string(), "cancel"],
            Auth::Api,
        )?;
        let response = self.send(request, RequestTimeout::Json).await?;
        let response = expect_status(response, EXECUTION_STATUSES).await?;
        let accepted = response.status() == Status::ACCEPTED;
        let execution = decode_json(response).await?;
        Ok(if accepted {
            Cancellation::Accepted(execution)
        } else {
            Cancellation::Finished(execution)
        })
    }
}
