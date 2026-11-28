use efferian_protocol::ToolDefinition;
use reqwest::Method;

use super::{HUB_API_REQUEST_BYTES, NO_CONTENT, OK, UPSERT, page_response_limit};
use crate::{
    AccountBindingMetadata, AccountBindingPut, AccountBindingPutResponse, AccountBindingQuery,
    AccountListQuery, AccountMetadata, AccountPut, AccountPutResponse, AccountScope, ClientError,
    DiscoverResponse, DiscoverSelection, HubClient, Page, PageQuery, PrincipalRef, ProfileDetail,
    ProfilePut, ProfilePutResponse, ProfileSummary, PublishResponse, PutUpstream,
    PutUpstreamResponse, ToolDetail, ToolPutResponse, ToolSummary, UpstreamDetail, UpstreamSummary,
    transport::{Auth, RequestTimeout, decode_json, expect_status},
};

impl HubClient {
    pub async fn list_accounts(
        &self,
        query: &AccountListQuery,
    ) -> Result<Page<AccountMetadata>, ClientError> {
        let request = self
            .request(Method::GET, &["accounts"], Auth::Api)?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn get_account(
        &self,
        slug: &str,
        scope: &AccountScope,
    ) -> Result<AccountMetadata, ClientError> {
        let request = self
            .request(Method::GET, &["accounts", slug], Auth::Api)?
            .query(scope);
        self.json(request, OK).await
    }

    pub async fn put_account(
        &self,
        slug: &str,
        scope: &AccountScope,
        body: &AccountPut,
    ) -> Result<AccountPutResponse, ClientError> {
        let request = self
            .request(Method::PUT, &["accounts", slug], Auth::Api)?
            .query(scope)
            .json(body);
        self.json(request, UPSERT).await
    }

    pub async fn delete_account(
        &self,
        slug: &str,
        scope: &AccountScope,
    ) -> Result<(), ClientError> {
        let request = self
            .request(Method::DELETE, &["accounts", slug], Auth::Api)?
            .query(scope);
        self.empty(request, NO_CONTENT).await
    }

    pub async fn list_account_bindings(
        &self,
        query: &AccountBindingQuery,
    ) -> Result<Page<AccountBindingMetadata>, ClientError> {
        let request = self
            .request(Method::GET, &["account-bindings"], Auth::Api)?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn put_account_binding(
        &self,
        principal: PrincipalRef,
        upstream_slug: &str,
        body: &AccountBindingPut,
    ) -> Result<AccountBindingPutResponse, ClientError> {
        let request = self
            .request(
                Method::PUT,
                &["account-bindings", &principal.to_string(), upstream_slug],
                Auth::Api,
            )?
            .json(body);
        self.json(request, UPSERT).await
    }

    pub async fn delete_account_binding(
        &self,
        principal: PrincipalRef,
        upstream_slug: &str,
    ) -> Result<(), ClientError> {
        let request = self.request(
            Method::DELETE,
            &["account-bindings", &principal.to_string(), upstream_slug],
            Auth::Api,
        )?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn list_upstreams(
        &self,
        query: &PageQuery,
    ) -> Result<Page<UpstreamSummary>, ClientError> {
        let request = self
            .request(Method::GET, &["upstreams"], Auth::Api)?
            .query(query);
        // The canonical URL can percent-encode a byte into three ASCII bytes.
        // Allow room for the row's generated IDs, counters, and timestamps.
        let limit = page_response_limit(query.limit, 3 * HUB_API_REQUEST_BYTES + 1024);
        self.json_bounded(request, OK, limit).await
    }

    pub async fn get_upstream(&self, slug: &str) -> Result<UpstreamDetail, ClientError> {
        let request = self.request(Method::GET, &["upstreams", slug], Auth::Api)?;
        self.json(request, OK).await
    }

    pub async fn put_upstream(
        &self,
        slug: &str,
        body: &PutUpstream,
    ) -> Result<PutUpstreamResponse, ClientError> {
        let request = self
            .request(Method::PUT, &["upstreams", slug], Auth::Api)?
            .json(body);
        self.json(request, UPSERT).await
    }

    /// Refresh the upstream's discovered tool catalog.
    pub async fn discover_upstream(
        &self,
        slug: &str,
        body: &DiscoverSelection,
    ) -> Result<DiscoverResponse, ClientError> {
        let request = self
            .request(Method::POST, &["upstreams", slug, "discover"], Auth::Api)?
            .json(body);
        let response = self.send(request, RequestTimeout::Discover).await?;
        decode_json(expect_status(response, OK).await?).await
    }

    pub async fn disable_upstream(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::POST, &["upstreams", slug, "disable"], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn enable_upstream(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::POST, &["upstreams", slug, "enable"], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn delete_upstream(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::DELETE, &["upstreams", slug], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn list_tools(&self, query: &PageQuery) -> Result<Page<ToolSummary>, ClientError> {
        let request = self
            .request(Method::GET, &["tools"], Auth::Api)?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn get_tool(&self, slug: &str) -> Result<ToolDetail, ClientError> {
        let request = self.request(Method::GET, &["tools", slug], Auth::Api)?;
        self.json(request, OK).await
    }

    pub async fn put_tool(
        &self,
        slug: &str,
        body: &ToolDefinition,
    ) -> Result<ToolPutResponse, ClientError> {
        let request = self
            .request(Method::PUT, &["tools", slug], Auth::Api)?
            .json(body);
        self.json(request, UPSERT).await
    }

    pub async fn disable_tool(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::POST, &["tools", slug, "disable"], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn enable_tool(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::POST, &["tools", slug, "enable"], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn delete_tool(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::DELETE, &["tools", slug], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn list_profiles(
        &self,
        query: &PageQuery,
    ) -> Result<Page<ProfileSummary>, ClientError> {
        let request = self
            .request(Method::GET, &["profiles"], Auth::Api)?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn get_profile(&self, slug: &str) -> Result<ProfileDetail, ClientError> {
        let request = self.request(Method::GET, &["profiles", slug], Auth::Api)?;
        self.json(request, OK).await
    }

    /// Replace a profile's draft and leave the published edition in service.
    pub async fn put_profile(
        &self,
        slug: &str,
        body: &ProfilePut,
    ) -> Result<ProfilePutResponse, ClientError> {
        let request = self
            .request(Method::PUT, &["profiles", slug], Auth::Api)?
            .json(body);
        self.json(request, UPSERT).await
    }

    /// Publish the current draft as an edition.
    pub async fn publish_profile(&self, slug: &str) -> Result<PublishResponse, ClientError> {
        let request = self.request(Method::POST, &["profiles", slug, "publish"], Auth::Api)?;
        self.json(request, UPSERT).await
    }

    pub async fn disable_profile(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::POST, &["profiles", slug, "disable"], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn enable_profile(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::POST, &["profiles", slug, "enable"], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn disable_profile_version(
        &self,
        slug: &str,
        version: u64,
    ) -> Result<(), ClientError> {
        let request = self.request(
            Method::POST,
            &[
                "profiles",
                slug,
                "versions",
                &version.to_string(),
                "disable",
            ],
            Auth::Api,
        )?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn delete_profile(&self, slug: &str) -> Result<(), ClientError> {
        let request = self.request(Method::DELETE, &["profiles", slug], Auth::Api)?;
        self.empty(request, NO_CONTENT).await
    }
}
